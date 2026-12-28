"""The check in front of every data route: who is calling, and may they come in.

The middleware asks :mod:`evidentia_api.caller` who sent each request, stores the answer on
``request.state.caller`` and refuses an unauthenticated caller with a 401. A caller whose role is ``deny``,
by the policy file or by the loopback role, gets a 403, and so does a page of another site that wants to
change something with a credential that a proxy adds. It runs for every HTTP request, routes and static
files alike, and it alone decides which paths are open:

- :data:`UNAUTHENTICATED_PATHS`: the liveness probes and the schema, which orchestrators, load balancers
  and API tooling read without a credential;
- everything outside ``/api/``: the console's static files, which hold no data.

An operator configures a credential in code::

    from evidentia_api.app import create_app
    from evidentia_core.plugins.auth.local_token import LocalTokenAuthProvider

    app = create_app(auth_provider=LocalTokenAuthProvider(token_file="/etc/evidentia/api-token"))

or names the token file with ``evidentia serve --auth-token-file``. That flag sets
``EVIDENTIA_API_AUTH_TOKEN_FILE``, which works the same way under any other ASGI server, and for an application
that is mounted in another one.

An operator whose own login does not use the ``Authorization`` header configures neither. Middleware added to
the application after ``create_app()`` runs before this one, and whoever it names in
``request.state.identity`` counts as authenticated.
"""

from __future__ import annotations

import logging
import os
from collections.abc import Awaitable, Callable
from typing import TYPE_CHECKING

from evidentia_core.audit import get_logger
from fastapi import Request
from fastapi.responses import JSONResponse

# The router's own function. A copy could drift from it, and any difference is a way around this check.
from starlette._utils import get_route_path
from starlette.middleware.base import BaseHTTPMiddleware

from evidentia_api.actor import audit_fields
from evidentia_api.caller import CallerKind, classify, why_cross_origin, why_not_local
from evidentia_api.errors import authentication_required, cross_origin_refused
from evidentia_api.rbac_dependency import is_allowed
from evidentia_api.roles import rbac_denied

if TYPE_CHECKING:
    from evidentia_core.plugins.auth import AuthProvider
    from starlette.applications import Starlette
    from starlette.responses import Response
    from starlette.types import Scope

logger = logging.getLogger(__name__)
_audit = get_logger("evidentia.api.auth")

TOKEN_FILE_ENV = "EVIDENTIA_API_AUTH_TOKEN_FILE"

UNAUTHENTICATED_PATHS: frozenset[str] = frozenset(
    {
        "/api/health",
        "/api/version",
        "/api/openapi.json",
        "/api/docs",
        "/api/redoc",
    }
)

_READING_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})

# These routes ask the policy themselves, before they read the body. They tell a caller it denies (403) from a
# policy they cannot rely on (503), such as one that names no tenant for the caller. A check in front of them
# would turn the second answer into the first.
SELF_AUTHORIZING_PATHS: frozenset[str] = frozenset(
    {
        "/api/collect/release-cadence",
        "/api/conmon/release-series",
    }
)


def is_open_path(scope: Scope) -> bool:
    """Return whether anybody may request this path."""
    path = get_route_path(scope)
    return path in UNAUTHENTICATED_PATHS or not path.startswith("/api/")


def configured_token_file() -> str:
    """Return the token file that the environment names, or an empty string."""
    return os.environ.get(TOKEN_FILE_ENV, "").strip()


def is_auth_configured(app: Starlette) -> bool:
    """Return whether callers need a credential.

    A token file counts as soon as the variable names it, read or not. While it cannot be read, nobody can
    prove who they are, so nobody gets in.
    """
    return getattr(app.state, "auth_provider", None) is not None or bool(configured_token_file())


def load_auth_provider(app: Starlette) -> AuthProvider | None:
    """Return the application's AuthProvider, and build it from the token file if there is none yet.

    Startup calls this, so that a server with an unusable file does not start. Not every server runs the startup
    code, though: ``uvicorn --lifespan off`` does not, and neither does an application that mounts this one. The
    middleware therefore calls it as well.
    """
    provider: AuthProvider | None = getattr(app.state, "auth_provider", None)
    token_file = configured_token_file()
    if provider is None and token_file:
        from evidentia_core.plugins.auth.local_token import LocalTokenAuthProvider

        provider = app.state.auth_provider = LocalTokenAuthProvider(token_file=token_file)
    return provider


class AuthProviderMiddleware(BaseHTTPMiddleware):
    """Classify every caller, and refuse the unauthenticated ones and those who may not read.

    The provider is looked up on every guarded request, because Starlette wants the middleware attached when the
    app is built, while the token file is read later. It is asked once per guarded request and never on an open
    path. Nothing here caches its answer: a custom provider that calls a remote service adds that latency to
    every request and should cache verifiable tokens itself.
    """

    def __init__(self, app: object) -> None:
        # Match the SecurityHeadersMiddleware pattern: take
        # `app: object` + type-ignore the super() call to
        # satisfy Starlette's overly-strict middleware factory
        # protocol.
        super().__init__(app)  # type: ignore[arg-type]

    async def dispatch(
        self,
        request: Request,
        call_next: Callable[[Request], Awaitable[Response]],
    ) -> Response:
        guarded = not is_open_path(request.scope)
        auth_configured = is_auth_configured(request.app)
        provider: AuthProvider | None = None
        result = None
        if guarded and auth_configured:
            try:
                # Read once: authenticate() may replace the provider on app.state, and everything below has to
                # use the one that gave the answer.
                provider = load_auth_provider(request.app)
            except (OSError, RuntimeError, ValueError) as error:
                # The class and not the text of the error, which can quote a byte of the file.
                logger.error(
                    "Refused an unauthenticated request: %s names %s, which cannot be used (%s). It has to be a "
                    "readable UTF-8 file that holds the token, and not a symbolic link.",
                    TOKEN_FILE_ENV,
                    configured_token_file(),
                    type(error).__name__,
                )
        if provider is not None:
            result = provider.authenticate(authorization_header=request.headers.get("Authorization"))

        caller = classify(request, result, auth_configured=auth_configured)
        request.state.caller = caller
        accepted_by_provider = result is not None and result.authenticated
        if accepted_by_provider:
            request.state.auth_principal = caller.principal
            request.state.auth_provider = provider
        if not guarded:
            return await call_next(request)
        if caller.kind is CallerKind.UNAUTHENTICATED:
            if provider is not None and result is not None:
                name = provider.name()
                # Escaped and cut: the reason of a custom provider can quote what the caller sent.
                logger.warning("Refused an unauthenticated request: %s answered %.200s.", name, ascii(result.reason))
                body = authentication_required(reason=result.reason, provider=name)
            else:
                if not auth_configured:
                    logger.warning("Refused an unauthenticated request: %s.", why_not_local(request.scope))
                body = authentication_required()
            return JSONResponse(
                status_code=401,
                content=body,
                # RFC 9110 section 11.6.1: a 401 names the scheme to use.
                headers={"WWW-Authenticate": 'Bearer realm="evidentia"'},
            )
        # A local caller has passed the stricter rule in why_not_local().
        if caller.kind is CallerKind.AUTHENTICATED and request.method not in _READING_METHODS:
            foreign = why_cross_origin(request, getattr(request.app.state, "cors_origins", ()))
            if foreign is not None:
                logger.warning("Refused a request that carries a credential: %s.", foreign)
                return JSONResponse(status_code=403, content=cross_origin_refused())
        # Most reads have no role gate of their own, so "deny" has to be enforced here to mean it.
        route_decides = accepted_by_provider and get_route_path(request.scope) in SELF_AUTHORIZING_PATHS
        # Every audit event of this request says who sent it, those of the check included.
        with _audit.scope(**audit_fields(request)):
            if not route_decides and not is_allowed(request, "read"):
                return JSONResponse(status_code=403, content={"detail": rbac_denied(request, "read", caller.principal)})
            return await call_next(request)
