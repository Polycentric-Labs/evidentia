"""FastAPI application factory.

The module-level ``app`` is the canonical instance that uvicorn references.
For testing (TestClient), prefer :func:`create_app` which accepts overrides.

All API routes live under ``/api/*``. Static assets (the bundled React SPA)
are mounted at ``/`` and serve ``index.html`` for every non-``/api/*`` path
to support client-side routing (React Router).

In v0.4.0 the static directory is populated at wheel-build time by the
frontend build hook in ``.github/workflows/release.yml`` (it runs
``npm run build`` in ``packages/evidentia-ui`` and copies ``dist/*``
into ``src/evidentia_api/static/``). When the directory is empty at
runtime (e.g. fresh dev install without a build), a placeholder JSON
response is returned instead of 404 so the error is self-explanatory.

Offline mode: the ``evidentia --offline serve`` CLI entry point sets
``EVIDENTIA_API_OFFLINE=1`` in the subprocess env. This module reads
that at import time to flip the process-wide air-gap guard before any
router handler runs.
"""

from __future__ import annotations

import logging
import os
import sys
import threading
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from pathlib import Path
from typing import TYPE_CHECKING, Any

from evidentia_core.schema_version import NewerFormatError
from evidentia_core.security.paths import (
    PathTraversalError,
    validate_within,
)
from fastapi import FastAPI, Request, Response
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import ValidationError
from starlette.exceptions import HTTPException as StarletteHTTPException

from evidentia_api import __version__
from evidentia_api._collect_response import COMPLETE_HEADER, REASON_HEADER
from evidentia_api.errors import body_parse_error_handler, newer_format_handler, request_validation_error_handler

if TYPE_CHECKING:
    from evidentia_collectors.enterprise_retention._profiles import ProfileRegistry
    from evidentia_collectors.incident_clock._profiles import ProfileStore
    from evidentia_core.plugins.auth import AuthProvider

logger = logging.getLogger(__name__)

# The size that Python itself picks for the threads of a macOS build.
_THREAD_STACK_SIZE = 16 * 1024 * 1024


def _give_threads_enough_stack() -> None:
    """Let nested JSON end in an error, and not in a crash of the whole server.

    A route that is no coroutine runs in a thread. Python 3.12 and 3.13 refuse nested JSON after about
    10,000 levels, which take almost 3 MB of stack, and do not check that a thread has as much. On
    Alpine and in our container image it has 1 MB.
    """
    # Windows would set the whole size aside for every thread, and Python refuses JSON much earlier there.
    if sys.platform == "win32":
        return
    # Without an argument, stack_size() would not only tell the size but also reset it.
    before = threading.stack_size(_THREAD_STACK_SIZE)
    if before > _THREAD_STACK_SIZE:
        threading.stack_size(before)


def _initialize_enterprise_retention_profiles(app: FastAPI) -> None:
    """Load one trusted profile snapshot only when the feature is installed."""
    from evidentia_api.routers.enterprise_retention import ENTERPRISE_RETENTION_AVAILABLE

    if not ENTERPRISE_RETENTION_AVAILABLE:
        app.state.enterprise_retention_profiles = None
        return
    try:
        from evidentia_collectors.enterprise_retention._profiles import (
            ProfileRegistry,
            load_profile_registry,
            validated_registry,
        )

        injected = app.state._enterprise_retention_profiles_input
        if injected is not None:
            registry = validated_registry(injected)
        else:
            configured = os.environ.get("EVIDENTIA_ENTERPRISE_RETENTION_PROFILES_FILE")
            registry = load_profile_registry(Path(configured)) if configured else ProfileRegistry()
        app.state.enterprise_retention_profiles = registry
    except NewerFormatError as refusal:
        raise RuntimeError(f"Enterprise retention profile configuration could not be loaded. {refusal}") from None
    except Exception:
        raise RuntimeError("Enterprise retention profile configuration could not be loaded.") from None


@asynccontextmanager
async def _auth_lifespan(app: FastAPI) -> AsyncIterator[None]:
    """Read the token file at startup, so that a server with an unusable one does not start.

    Importing this module and calling :func:`create_app` read no token file,
    which keeps both safe for tooling that serves no request (OpenAPI
    generation, mypy plugin scans, doc builds). A provider passed as
    ``create_app(auth_provider=...)`` takes precedence over the file.

    A server that never runs this code asks for the token all the same: see
    :func:`evidentia_api.auth_middleware.load_auth_provider`.
    """
    from evidentia_api.auth_middleware import configured_token_file, load_auth_provider

    try:
        load_auth_provider(app)
    except (OSError, RuntimeError, ValueError):
        logger.error(
            "AuthProvider construction failed at startup (token file %s)",
            configured_token_file(),
        )
        raise
    _initialize_enterprise_retention_profiles(app)
    yield


STATIC_DIR = Path(__file__).parent / "static"
"""Absolute path to the bundled SPA assets (populated at build time)."""


# Operations with these tags read no stored data, or their answers have a closed list of codes. A route that is an
# exception describes the 409 itself.
_TAGS_WITHOUT_NEWER_FORMAT_409 = frozenset(
    {"collectors", "init", "llm", "metrics", "oscal", "release-cadence", "traceability"}
)


def _describe_shared_answers(schema: dict[str, Any]) -> None:
    """Add the answers that an operation gives although its route declares none of them.

    The auth middleware sends the 401 and the 403, and ``newer_format_handler`` the 409. An answer that a route
    declares itself stays as it is.
    """
    from evidentia_api.auth_middleware import is_open_path
    from evidentia_api.errors import AUTHENTICATION_REQUIRED_401, NEWER_FORMAT_409, RBAC_DENIED_403, error_responses

    declared = {
        401: AUTHENTICATION_REQUIRED_401,
        **error_responses({403: RBAC_DENIED_403, 409: NEWER_FORMAT_409}),
    }
    shared = {
        str(status): {
            "description": answer["description"],
            "content": {"application/json": {"schema": {"$ref": f"#/components/schemas/{answer['model'].__name__}"}}},
        }
        for status, answer in declared.items()
    }
    without_409 = {status: answer for status, answer in shared.items() if status != "409"}
    for path, operations in schema["paths"].items():
        if is_open_path({"path": path}):
            continue
        for operation in operations.values():
            never_409 = _TAGS_WITHOUT_NEWER_FORMAT_409.intersection(operation.get("tags", ()))
            answers = (without_409 if never_409 else shared) | operation["responses"]
            operation["responses"] = dict(sorted(answers.items()))


def _declare_bearer_security(app: FastAPI) -> None:
    """Advertise the bearer scheme in the OpenAPI document (v0.13.0 review, probe-4).

    The auth middleware enforces ``Authorization: Bearer`` on every ``/api``
    route when a token file is configured, but the generated schema declared
    no security scheme, so generated clients and the interactive docs could
    not discover it. The scheme is always declared; the global requirement is
    added only when an AuthProvider is configured, because without one a local
    caller gets in with no credential and a schema that claimed otherwise
    would be wrong (and the DAST ``ignored_auth`` check would rightly object).
    The unauthenticated probe paths are opted out. The document also gets the
    answers of :func:`_describe_shared_answers`. Nothing here changes runtime
    behavior.
    """
    from evidentia_api.auth_middleware import UNAUTHENTICATED_PATHS, is_auth_configured

    original_openapi = app.openapi

    def openapi_with_bearer() -> dict[str, Any]:
        if app.openapi_schema:
            return app.openapi_schema
        schema = original_openapi()
        _describe_shared_answers(schema)
        configured = is_auth_configured(app)
        components = schema.setdefault("components", {})
        components.setdefault("securitySchemes", {})["bearerAuth"] = {
            "type": "http",
            "scheme": "bearer",
            "description": (
                "Required on every /api route once the server is started with "
                "--auth-token-file (EVIDENTIA_API_AUTH_TOKEN_FILE); the liveness, "
                "version and schema paths stay open. "
                + (
                    "Enforced on this server."
                    if configured
                    else "Not enforced on this server: without a token file it answers "
                    "only callers on the same machine."
                )
            ),
        }
        if configured:
            schema["security"] = [{"bearerAuth": []}]
            for path in UNAUTHENTICATED_PATHS:
                for operation in schema.get("paths", {}).get(path, {}).values():
                    if isinstance(operation, dict):
                        operation["security"] = []
        app.openapi_schema = schema
        return schema

    app.openapi = openapi_with_bearer  # type: ignore[method-assign]


def create_app(
    *,
    offline: bool = False,
    dev_mode: bool = False,
    cors_origins: list[str] | None = None,
    security_headers: bool | None = None,
    auth_provider: AuthProvider | None = None,
    enterprise_retention_profiles: ProfileRegistry | None = None,
    incident_clock_profiles: ProfileStore | None = None,
    trust_proxy_headers: bool | None = None,
    loopback_role: str | None = None,
) -> FastAPI:
    """Build and return a FastAPI application.

    Threads that the process starts afterwards get a stack of at least 16 MB,
    except on Windows. Nested JSON in a request needs more than some builds of
    Python give a thread.

    Parameters
    ----------
    offline
        When True, flips the process-wide air-gap guard at app creation.
        Every LLM/network call then refuses non-loopback targets.
    dev_mode
        When True, CORS is permissive to support the Vite dev server
        (http://127.0.0.1:5173) without a proxy.
    cors_origins
        Explicit allow-list override. Default: restrictive localhost-only.
    security_headers
        When True, attach :class:`SecurityHeadersMiddleware` so every
        response carries CSP / X-Frame-Options / X-Content-Type-Options
        / Referrer-Policy / Strict-Transport-Security / Permissions-
        Policy headers. When None (default), reads the
        ``EVIDENTIA_API_SECURITY_HEADERS`` env var (``"1"`` → on; any
        other value → off). The CLI ``evidentia serve`` flag wires the
        env var on the operator's behalf with auto-detection per
        bind-host. Closes v0.7.8 F-V08-DAST-2 LOW finding (CWE-693).
    auth_provider
        Optional :class:`AuthProvider` from ``evidentia_core.plugins.auth``.
        With one, every ``/api/*`` route needs a credential it accepts.
        Without one, only a caller on the same machine gets in; see
        :mod:`evidentia_api.caller` for what counts as one. The liveness and
        schema paths in ``UNAUTHENTICATED_PATHS`` stay open either way. When
        None, the server uses the token file that
        ``EVIDENTIA_API_AUTH_TOKEN_FILE`` names, if the variable is set. It
        reads the file at startup or, where no startup code runs, at the
        first request for data.
    enterprise_retention_profiles
        Optional trusted registry injection, validated and detached at startup.
        When omitted, startup loads EVIDENTIA_ENTERPRISE_RETENTION_PROFILES_FILE
        or an empty registry. An absent collector never consumes this value.
    incident_clock_profiles
        Optional trusted incident clock profiles. The route validates this value
        after authentication, read permission and bounded request validation.
        When omitted, the route reads EVIDENTIA_INCIDENT_CLOCK_PROFILES_FILE.
    trust_proxy_headers
        v0.9.5 P1.6: when True, auto-wires uvicorn's
        :class:`ProxyHeadersMiddleware` so ``X-Forwarded-For`` is
        honored when determining the client IP. Use when Evidentia
        sits behind a reverse proxy / ingress controller that
        terminates TLS and forwards the client IP via the standard
        ``X-Forwarded-*`` headers (NGINX, Traefik, Envoy, AWS ALB,
        GCP HTTPS LB, Cloudflare). When None (default), reads the
        ``EVIDENTIA_TRUST_PROXY_HEADERS`` env var (``"1"`` → on; any
        other value → off). Default off MUST be honored when there
        is no proxy in front, because honoring ``X-Forwarded-For``
        in that scenario lets clients spoof their IP for rate-limit
        bypass + audit-log evasion. Closes the v0.9.4 docstring
        deferral noted in ``rate_limit.py``.

        ``forwarded_allow_ips``: trusted as ``"*"`` when enabled;
        operators wanting tighter control should configure their
        proxy to strip + re-add ``X-Forwarded-For`` so the Evidentia
        process only sees trusted values.
    loopback_role
        What a caller on the same machine may do while there is neither an
        AuthProvider nor a policy file: ``"deny"``, ``"reader"``,
        ``"editor"`` or ``"admin"``. When None (default), reads the
        ``EVIDENTIA_API_LOOPBACK_ROLE`` env var, and without one uses
        ``"editor"``. Any other value raises ValueError.
    """
    _give_threads_enough_stack()

    if offline:
        from evidentia_core.network_guard import set_offline

        set_offline(True)

    if security_headers is None:
        security_headers = os.environ.get("EVIDENTIA_API_SECURITY_HEADERS") == "1"

    if trust_proxy_headers is None:
        trust_proxy_headers = os.environ.get("EVIDENTIA_TRUST_PROXY_HEADERS") == "1"

    from evidentia_api.roles import resolve_loopback_role

    resolved_loopback_role = resolve_loopback_role(loopback_role)

    # The policy is read once, here. Without one the caller's kind decides what it may do (see
    # evidentia_api.rbac_dependency); the permissive DEFAULT_POLICY of the CLI is never used.
    #
    # v0.9.8 P1.4 (finding F-V98-02): use the shared
    # load_rbac_policy_auto so the API auto-detects a multi-tenant
    # policy file (top-level ``tenants:`` key) exactly as the CLI does.
    # Without this the API always loaded a single-tenant RBACPolicy and
    # the multi-tenant dispatch in rbac_dependency.require_role was
    # unreachable on the REST surface.
    from evidentia_core.rbac import load_rbac_policy_auto

    rbac_policy: object = None
    release_policy_provenance = "default"
    rbac_policy_file_env = os.environ.get("EVIDENTIA_RBAC_POLICY_FILE", "").strip()
    if rbac_policy_file_env:
        try:
            rbac_policy = load_rbac_policy_auto(Path(rbac_policy_file_env))
            release_policy_provenance = "loaded"
        except (FileNotFoundError, ValueError) as exc:
            # v0.13.0 review H1 (CWE-636): an operator who set the variable
            # expects it honoured. Starting without the policy would give
            # callers a role that the operator did not choose; the CLI
            # already fails closed in the same situation
            # (evidentia.cli._rbac_lifecycle.load_rbac_policy).
            logger.error("RBAC policy load failed (%s); refusing to start without it", exc)
            raise RuntimeError(
                "EVIDENTIA_RBAC_POLICY_FILE is set but the policy could not be "
                f"loaded ({exc.__class__.__name__}: {exc}). Fix the path or the "
                "file, or unset the variable to run without a policy."
            ) from exc

    app = FastAPI(
        title="Evidentia API",
        description=(
            "REST API for the Evidentia GRC tool. All endpoints mirror "
            "CLI capabilities. Binds to 127.0.0.1 by default for localhost "
            "web-UI use."
        ),
        version=__version__,
        docs_url="/api/docs",
        redoc_url="/api/redoc",
        openapi_url="/api/openapi.json",
        # Reads the token file unless auth_provider was passed.
        lifespan=_auth_lifespan,
    )

    # 2026-07-06 stateful-DAST finding (H-2 Step 4): normalize FastAPI's
    # own hardcoded body-decode 400 ("There was an error parsing the
    # body", raised from fastapi.routing's generic Exception catch-all
    # before any route code runs) to the same structured ErrorEnvelope
    # shape every deliberate api_error(...) 400 in this API carries. See
    # evidentia_api.errors.body_parse_error_handler's docstring for the
    # full mechanism. MUST register under starlette.exceptions.
    # HTTPException (not fastapi.HTTPException) - that generic-Exception
    # catch-all in fastapi/routing.py raises the STARLETTE base class
    # directly, and FastAPI's own default handler is itself registered
    # under that same base-class key (fastapi/applications.py imports
    # HTTPException from starlette.exceptions), so this is the exact
    # dict key that must be overwritten for the handler to fire at all.
    app.add_exception_handler(StarletteHTTPException, body_parse_error_handler)
    # v0.13.0 review: FastAPI's default 422 echoes the rejected input; a lone
    # surrogate in it could not be encoded and the route answered 500.
    app.add_exception_handler(RequestValidationError, request_validation_error_handler)
    app.add_exception_handler(NewerFormatError, newer_format_handler)
    app.add_exception_handler(ValidationError, newer_format_handler)

    # Pre-populate app.state.auth_provider with the explicit-injection
    # value (if any). The token file is only used while this is None.
    # Set BEFORE middleware add so the dispatch path reads a
    # consistent state during cold-start.
    app.state.auth_provider = auth_provider
    app.state._enterprise_retention_profiles_input = enterprise_retention_profiles
    app.state.enterprise_retention_profiles = None
    app.state.incident_clock_profiles = incident_clock_profiles

    # CORS: dev_mode is permissive for Vite HMR; prod is localhost-only.
    if cors_origins is None:
        cors_origins = (
            [
                "http://127.0.0.1:5173",
                "http://localhost:5173",
                "http://127.0.0.1:8000",
                "http://localhost:8000",
            ]
            if dev_mode
            else ["http://127.0.0.1:8000", "http://localhost:8000"]
        )
    app.add_middleware(
        CORSMiddleware,
        allow_origins=cors_origins,
        allow_credentials=True,
        allow_methods=["GET", "POST", "PUT", "DELETE"],
        allow_headers=["*"],
        expose_headers=[COMPLETE_HEADER, REASON_HEADER],
    )

    # Defense-in-depth security headers (v0.7.9 F-V08-DAST-2 carry-over).
    # Off by default; on when host is non-loopback or when explicitly
    # enabled via --security-headers / EVIDENTIA_API_SECURITY_HEADERS=1.
    if security_headers:
        from evidentia_api.security_headers import SecurityHeadersMiddleware

        app.add_middleware(SecurityHeadersMiddleware)

    # Always attached: it also decides who may come in while no
    # AuthProvider is configured. It looks the provider up on every
    # guarded request, which decouples attachment (must happen at app
    # build time per Starlette) from reading the token file (which
    # waits for startup or for the first such request). Attaches BEFORE the
    # security-headers middleware in the FastAPI middleware
    # stack (Starlette runs middleware in reverse-add order, so
    # this becomes the OUTER ring - auth check fires before
    # any security-header logic).
    from evidentia_api.auth_middleware import (
        AuthProviderMiddleware,
    )

    app.add_middleware(AuthProviderMiddleware)

    # v0.9.4 P1.3: per-client-IP token-bucket rate limiter on the
    # AI gov mutating endpoints (POST /classify + POST /register).
    # Closes v0.9.3 F-V93-S10 LOW (no rate limit + unbounded
    # registry growth from a single authenticated client). Default
    # 60 req/min/client + burst of 10 - comfortably above any
    # legitimate interactive UI pattern, restrictive enough to
    # blunt a register-flood. Process-local; multi-worker
    # deployments share-nothing (acceptable for v0.9.4 OSS).
    from evidentia_api.rate_limit import RateLimitMiddleware

    app.add_middleware(RateLimitMiddleware)

    # v0.9.5 P1.6: auto-wire uvicorn's ProxyHeadersMiddleware so
    # rate-limit + audit-log identification use the real client IP
    # when behind a reverse proxy. MUST be added AFTER the rate-
    # limit middleware (Starlette runs middleware in reverse-add
    # order, so this becomes the OUTER ring and runs FIRST on the
    # request path - replacing scope["client"] with the forwarded
    # IP before any downstream middleware reads it).
    #
    # Default off because honoring X-Forwarded-For without a proxy
    # in front lets clients spoof their IP. Operators opt in via
    # ``trust_proxy_headers=True`` (programmatic) or
    # ``EVIDENTIA_TRUST_PROXY_HEADERS=1`` (env-var).
    #
    # Closes the v0.9.4 docstring deferral noted in
    # ``rate_limit.py`` module docstring. Reference: uvicorn
    # implementation honors X-Forwarded-For + X-Forwarded-Proto +
    # X-Forwarded-Host. `forwarded_allow_ips="*"` trusts ANY
    # upstream - operators wanting tighter control should
    # configure their proxy to strip + re-add the headers so the
    # Evidentia process only sees trusted values, or set the env
    # var only in proxy-fronted deployments.
    if trust_proxy_headers:
        from uvicorn.middleware.proxy_headers import (
            ProxyHeadersMiddleware,
        )

        app.add_middleware(ProxyHeadersMiddleware, trusted_hosts="*")

    # Attach flags to app state so every router dep can consult them.
    # NOTE: app.state.auth_provider was set above (pre-FastAPI-init
    # path) so the dispatch path is consistent during cold start.
    app.state.offline = offline
    app.state.dev_mode = dev_mode
    app.state.security_headers = security_headers
    app.state.trust_proxy_headers = trust_proxy_headers
    app.state.rbac_policy = rbac_policy
    app.state.loopback_role = resolved_loopback_role
    from evidentia_api._release_cadence_authority import _record_policy

    _record_policy(app, rbac_policy, release_policy_provenance)

    # Register routers. Each router is a focused module - see routers/*.py.
    # Imports are deferred so module-load errors in one router don't take
    # down the whole server.
    from evidentia_api.routers import (
        ai_gov as ai_gov_router,
    )
    from evidentia_api.routers import (
        catalog as catalog_router,
    )
    from evidentia_api.routers import (
        collectors as collectors_router,
    )
    from evidentia_api.routers import (
        config as config_router,
    )
    from evidentia_api.routers import (
        conmon as conmon_router,
    )
    from evidentia_api.routers import (
        doctor as doctor_router,
    )
    from evidentia_api.routers import (
        evidence as evidence_router,
    )
    from evidentia_api.routers import (
        explain as explain_router,
    )
    from evidentia_api.routers import (
        frameworks as frameworks_router,
    )
    from evidentia_api.routers import (
        gaps as gaps_router,
    )
    from evidentia_api.routers import (
        governance as governance_router,
    )
    from evidentia_api.routers import (
        health as health_router,
    )
    from evidentia_api.routers import (
        init_wizard as init_wizard_router,
    )
    from evidentia_api.routers import (
        integrations as integrations_router,
    )
    from evidentia_api.routers import (
        llm_status as llm_status_router,
    )
    from evidentia_api.routers import (
        metrics as metrics_router,
    )
    from evidentia_api.routers import (
        model_risk as model_risk_router,
    )
    from evidentia_api.routers import (
        oscal as oscal_router,
    )
    from evidentia_api.routers import (
        poam as poam_router,
    )
    from evidentia_api.routers import (
        retention as retention_router,
    )
    from evidentia_api.routers import (
        risks as risks_router,
    )
    from evidentia_api.routers import (
        scap as scap_router,
    )
    from evidentia_api.routers import (
        tprm as tprm_router,
    )
    from evidentia_api.routers import (
        traceability as traceability_router,
    )

    app.include_router(health_router.router, prefix="/api", tags=["health"])
    app.include_router(metrics_router.router, prefix="/api", tags=["metrics"])
    app.include_router(config_router.router, prefix="/api", tags=["config"])
    app.include_router(doctor_router.router, prefix="/api", tags=["doctor"])
    app.include_router(llm_status_router.router, prefix="/api", tags=["llm"])
    app.include_router(frameworks_router.router, prefix="/api", tags=["frameworks"])
    app.include_router(gaps_router.router, prefix="/api", tags=["gaps"])
    app.include_router(risks_router.router, prefix="/api", tags=["risks"])
    app.include_router(explain_router.router, prefix="/api", tags=["explain"])
    app.include_router(init_wizard_router.router, prefix="/api", tags=["init"])
    app.include_router(integrations_router.router, prefix="/api", tags=["integrations"])
    app.include_router(collectors_router.router, prefix="/api", tags=["collectors"])
    app.include_router(scap_router.router, prefix="/api", tags=["collectors"])
    from evidentia_api.routers import release_cadence as release_cadence_router

    app.include_router(release_cadence_router.router, prefix="/api", tags=["release-cadence"])
    app.include_router(tprm_router.router, prefix="/api", tags=["tprm"])
    app.include_router(model_risk_router.router, prefix="/api", tags=["model-risk"])
    app.include_router(poam_router.router, prefix="/api", tags=["poam"])
    app.include_router(conmon_router.router, prefix="/api", tags=["conmon"])
    app.include_router(ai_gov_router.router, prefix="/api", tags=["ai-gov"])
    # v0.10.12 Wave 1 - local-store CRUD areas (governance / retention /
    # evidence). Evidence is the first router to adopt per-route RBAC
    # (require_role), mirroring its CLI @require_role_cli gates; governance +
    # retention gate mutations write/admin per the v0.10.12 threat-model.
    app.include_router(governance_router.router, prefix="/api", tags=["governance"])
    app.include_router(retention_router.router, prefix="/api", tags=["retention"])
    app.include_router(evidence_router.router, prefix="/api", tags=["evidence"])
    # v0.10.12 Wave 2 - catalog management verbs (crosswalk/where/license-info
    # reads + import/remove local writes). Distinct from the read-only
    # `frameworks` browse router.
    app.include_router(catalog_router.router, prefix="/api", tags=["catalog"])
    # v0.10.12 Wave 3 - read-only OSCAL verify + unsigned traceability emit
    # (signing stays CLI-only; these back the read-mostly GUI views).
    app.include_router(oscal_router.router, prefix="/api", tags=["oscal"])
    app.include_router(traceability_router.router, prefix="/api", tags=["traceability"])

    # Static SPA mount - everything that isn't /api/* falls through to index.html.
    _mount_spa(app)

    _declare_bearer_security(app)

    return app


def _mount_spa(app: FastAPI) -> None:
    """Mount the bundled React SPA at the root.

    If the static directory is missing or empty (common in fresh dev checkouts
    before ``npm run build`` has been executed), serve a helpful placeholder
    instead of 404 so users can self-diagnose.
    """
    if STATIC_DIR.is_dir() and (STATIC_DIR / "index.html").is_file():
        # Mount static/assets first for JS/CSS/fonts; then SPA fallback.
        assets_dir = STATIC_DIR / "assets"
        if assets_dir.is_dir():
            app.mount(
                "/assets",
                StaticFiles(directory=assets_dir),
                name="spa-assets",
            )

        @app.get("/{full_path:path}", include_in_schema=False)
        async def _spa_fallback(full_path: str, request: Request) -> Response:
            """Serve index.html for every non-API path so React Router owns routing."""
            if full_path.startswith("api/"):
                # An unknown API path is an API 404, not the SPA shell: with
                # the console built this used to answer text/html (v0.13.0
                # review, probe-8), so clients saw two 404 shapes.
                return JSONResponse(
                    status_code=404,
                    content={"detail": {"error": "not_found", "message": f"No API route at /{full_path}."}},
                )
            # full_path is user-controlled (URL path component), and every file of the
            # console lies below STATIC_DIR. An address that leaves it by its text gets
            # index.html before the system hears of it. That is ``../../etc/passwd``, but also
            # ``//host/share/x``: Windows signs in to the host of a share as soon as somebody
            # asks about a path there. validate_within then looks at the links.
            address = os.path.abspath(os.path.join(STATIC_DIR, full_path))
            if not address.startswith(os.path.join(os.path.abspath(STATIC_DIR), "")):
                return FileResponse(STATIC_DIR / "index.html")
            try:
                target = validate_within(Path(address), STATIC_DIR)
            except PathTraversalError:
                return FileResponse(STATIC_DIR / "index.html")
            if target.is_file():
                return FileResponse(target)
            return FileResponse(STATIC_DIR / "index.html")

    else:
        logger.info(
            "Static SPA directory is empty at %s - serving dev placeholder. "
            "Run `npm run build` in packages/evidentia-ui/ to populate.",
            STATIC_DIR,
        )

        @app.get("/{full_path:path}", include_in_schema=False)
        async def _dev_placeholder(full_path: str) -> JSONResponse:
            if full_path.startswith("api/"):
                return JSONResponse(status_code=404, content={"detail": "Not Found"})
            return JSONResponse(
                status_code=503,
                content={
                    "error": "spa_not_built",
                    "message": (
                        "The Evidentia web UI is not bundled in this install. "
                        "If you are developing, run `npm install && npm run dev` "
                        "in packages/evidentia-ui/ and use `evidentia "
                        "serve --dev`. If you are an end user, please reinstall "
                        "with `pip install --force-reinstall evidentia[gui]`."
                    ),
                    "api_docs": "/api/docs",
                },
            )


# Read env-var flags set by ``evidentia serve`` subprocess launch.
# EVIDENTIA_API_OFFLINE=1     -> offline mode
# EVIDENTIA_API_DEV=1         -> permissive CORS for Vite dev server
# EVIDENTIA_API_AUTH_TOKEN_FILE -> path to token file for the
#     LocalTokenAuthProvider. Read at startup, not at module
#     import. See ``_auth_lifespan`` above.
# EVIDENTIA_API_LOOPBACK_ROLE -> role of a local caller. create_app
#     reads it (see evidentia_api.roles).
_env_offline = os.environ.get("EVIDENTIA_API_OFFLINE", "").strip().lower() in {
    "1",
    "true",
    "yes",
}
_env_dev = os.environ.get("EVIDENTIA_API_DEV", "").strip().lower() in {
    "1",
    "true",
    "yes",
}

# Default instance for `uvicorn evidentia_api.app:app` usage.
# auth_provider is left None here, so the token file is not read
# before the server starts, and tooling can import this module
# (OpenAPI generation, mypy plugin scans, doc builds).
app = create_app(
    offline=_env_offline,
    dev_mode=_env_dev,
)
