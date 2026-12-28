"""Collectors router — AWS + GitHub evidence endpoints.

All endpoints are POST-only — running a collector has non-trivial
side-effects (AWS API calls, GitHub rate limits) so a GET shouldn't
trigger them. Response is a list of :class:`SecurityFinding` objects,
with headers that say whether the run was complete (see
:mod:`evidentia_api._collect_response`).

Credentials:
- AWS: boto3's standard chain (env, ~/.aws/credentials, instance profile)
- GitHub: $GITHUB_TOKEN environment variable on the server

No credential values ever flow through request/response bodies.

The routes are plain functions, because FastAPI runs those in a thread and a
slow source system then does not hold up other requests. Each route checks the
address of its source and connects to it in that one thread. They must stay
together: :mod:`evidentia_core.network_guard` pins a checked address for the
current thread only.
"""

from __future__ import annotations

import json
import logging
import os
import re
import reprlib
from datetime import datetime
from typing import Any

from evidentia_core.audit import CollectionManifest, Result, note, nothing_to_record
from evidentia_core.conmon.calendar import get_cadence
from evidentia_core.evidence_store import get_evidence_store_dir, save_evidence
from evidentia_core.models.finding import SecurityFinding
from evidentia_core.schema_version import NewerFormatError
from evidentia_core.security.egress import EgressTarget
from fastapi import APIRouter, Request
from pydantic import BaseModel, ValidationError
from starlette.concurrency import run_in_threadpool
from starlette.requests import ClientDisconnect

from evidentia_api._collect_response import CollectAnswer, CollectBody, collect_responses
from evidentia_api._credential_env import prefix_of, resolve_credential_env_name
from evidentia_api._egress import (
    HOST_403,
    account_target,
    aws_profile,
    http_target,
    key_file,
    require_listed,
    sql_target,
)
from evidentia_api.errors import (
    AUTHENTICATION_REQUIRED_401,
    EVIDENCE_STORE_MODE_503,
    ErrorEnvelope,
    api_error,
    error_responses,
    newer_request_data,
)
from evidentia_api.rbac_dependency import require_role
from evidentia_api.routers import enterprise_retention, incident_clock, registry, storage_retention

logger = logging.getLogger(__name__)
router = APIRouter()
router.include_router(storage_retention.router)
router.include_router(enterprise_retention.router)
router.include_router(registry.router)
router.include_router(incident_clock.router)


try:
    from evidentia_collectors.entra_m365 import (
        EntraM365Collector,
        EntraM365CollectRequest,
        EntraM365CollectResult,
        EntraM365InputError,
    )
    from evidentia_collectors.entra_m365._contracts import parse_strict_json
except ModuleNotFoundError as error:
    if error.name not in {"evidentia_collectors", "evidentia_collectors.entra_m365"}:
        raise
    _ENTRA_M365_AVAILABLE = False
else:
    _ENTRA_M365_AVAILABLE = True

_ENTRA_M365_BODY_LIMIT = 8_388_608

if _ENTRA_M365_AVAILABLE:

    def _collect_entra_m365(request: EntraM365CollectRequest) -> EntraM365CollectResult:
        with EntraM365Collector() as collector:
            return EntraM365CollectResult.model_validate_json(
                collector.collect_v2(request).model_dump_json(warnings="error")
            )

    @router.post(
        "/collectors/entra-m365/collect",
        response_model=EntraM365CollectResult,
        dependencies=[require_role("read")],
        responses={
            **error_responses(
                {
                    400: "Invalid JSON or bounded request fields.",
                    403: "Read permission denied or API authentication is not configured for Graph collection.",
                    413: "The request body exceeds the cumulative byte limit.",
                    415: "Only application/json is supported.",
                    500: "Collection could not produce a valid result.",
                }
            ),
            401: AUTHENTICATION_REQUIRED_401,
        },
        openapi_extra={
            "requestBody": {
                "required": True,
                "content": {"application/json": {"schema": EntraM365CollectRequest.model_json_schema()}},
            }
        },
    )
    async def entra_m365_collect(request: Request) -> EntraM365CollectResult:
        """Return findings and completeness for the operator-declared scope."""
        media_type = request.headers.get("content-type", "").partition(";")[0].strip().lower()
        if media_type != "application/json":
            raise api_error(415, "unsupported_format", "An application/json body is required.")
        body = bytearray()
        try:
            async for chunk in request.stream():
                if len(chunk) > _ENTRA_M365_BODY_LIMIT - len(body):
                    raise api_error(413, "response_limit", "Request body exceeds the size limit.")
                body.extend(chunk)
        except ClientDisconnect:
            raise api_error(400, "invalid_body", "The request body is incomplete.") from None
        try:
            payload = parse_strict_json(bytes(body), max_bytes=_ENTRA_M365_BODY_LIMIT)
        except ValueError:
            raise api_error(400, "invalid_body", "A valid JSON object is required.") from None
        if not isinstance(payload, dict):
            raise api_error(400, "invalid_body", "A JSON object is required.")
        try:
            validated = EntraM365CollectRequest.model_validate(payload)
        except ValidationError:
            raise api_error(400, "invalid_field", "One or more request fields are invalid.") from None
        if (
            any(name != "dlp-export" for name in validated.capabilities)
            and getattr(request.app.state, "auth_provider", None) is None
        ):
            raise api_error(403, "auth_not_configured", "Graph collection requires configured API authentication.")
        try:
            return await run_in_threadpool(_collect_entra_m365, validated)
        except NewerFormatError:
            raise newer_request_data("The DLP export", field="dlp_content") from None
        except EntraM365InputError as error:
            raise api_error(400, error.code, "The supplied collection input is invalid.") from None
        except Exception:
            raise api_error(500, "collector_failed", "Collection could not produce a valid result.") from None
else:

    @router.post(
        "/collectors/entra-m365/collect",
        status_code=503,
        response_model=ErrorEnvelope,
        dependencies=[require_role("read")],
        responses=error_responses({403: "Read permission denied.", 503: "The Entra/M365 collector is not installed."}),
    )
    async def entra_m365_unavailable() -> ErrorEnvelope:
        """Refuse collection when the optional feature is absent."""
        raise api_error(503, "feature_unavailable", "The Entra/M365 collector is not installed.")


def _block_private_ips(body: dict[str, Any], target: EgressTarget, field: str) -> bool:
    """Parse the optional ``block_private_ips`` body flag (default True).

    Every networked collector endpoint refuses, by default, a host that
    resolves to a private / loopback / link-local / metadata address
    (threat-model T2). ``{"block_private_ips": false}`` turns that off for
    a host that the operator listed, and is refused for any other. Any
    other value (missing, None, true) keeps the guard on.
    """
    if body.get("block_private_ips", True) is not False:
        return True
    require_listed(target, field)
    return False


def _active_write_test(body: dict[str, Any], *, offered: bool = True) -> bool:
    """Read the optional ``active_write_test`` body flag (default False).

    It makes a collector write to the database it inspects, so a value that
    is no boolean decides nothing and is refused. So is ``true`` for an
    adapter that has no such test: the caller would believe that it ran.
    """
    asked = body.get("active_write_test")
    if asked is not None and not isinstance(asked, bool):
        raise api_error(
            400,
            "invalid_field",
            f"active_write_test must be true or false; got {reprlib.repr(asked)}",
            field="active_write_test",
        )
    if asked and not offered:
        raise api_error(
            400,
            "invalid_field",
            "active_write_test is offered for PostgreSQL and MySQL only.",
            field="active_write_test",
        )
    return bool(asked)


def _limit(
    body: dict[str, Any], field: str, *, low: int = 1, high: int | None = 100_000, error: str = "invalid_field"
) -> int | None:
    """Read an optional limit from the body. None means that the caller set none."""
    raw = body.get(field)
    if raw is None:
        return None
    # Shortened, because repr() gives up on a value that is nested deeply enough.
    got = reprlib.repr(raw)
    try:
        # int() makes 1 of true and of 1.9, a limit that nobody asked for.
        if isinstance(raw, bool) or (isinstance(raw, float) and not raw.is_integer()):
            raise ValueError
        limit = int(raw)
    except (TypeError, ValueError) as e:
        raise api_error(400, error, f"{field} must be int; got {got}", field=field) from e
    if limit < low or (high is not None and limit > high):
        allowed = f"at least {low}" if high is None else f"in [{low}, {high}]"
        raise api_error(400, error, f"{field} must be {allowed}; got {got}", field=field)
    return limit


@router.post(
    "/collectors/aws/collect",
    dependencies=[require_role("read")],
    response_model=CollectBody,
    responses=collect_responses(
        {
            400: "Invalid ``max_findings`` body field (``error: invalid_field``).",
            403: (
                "Read permission denied (``error: rbac_denied``), or the operator of the server has not listed "
                "this ``profile`` (``error: not_allowed_by_operator``)."
            ),
            500: ("Unexpected collector failure (``error: collector_failed``)."),
            503: (
                "AWS collector not installed or AWS unreachable "
                "(``error: feature_unavailable`` / "
                "``error: upstream_error``)."
            ),
        }
    ),
)
def aws_collect(answer: CollectAnswer, payload: dict[str, Any] | None = None) -> CollectBody:
    """Run the AWS collector (Config + Security Hub).

    Request body (optional):

    - ``region``: override region
    - ``profile``: optional AWS profile name. The operator lists the
      names that a request can choose in
      ``EVIDENTIA_COLLECTOR_ALLOWED_AWS_PROFILES``. Without this field
      the server uses its own credentials.
    - ``include_config``: bool (default True)
    - ``include_security_hub``: bool (default True)
    - ``max_findings``: read at most this many Security Hub findings
      (default 1000). If there are more, the run is incomplete.
    """
    try:
        from evidentia_collectors.aws import AwsCollector, AwsCollectorError
    except ImportError as e:
        raise api_error(
            503,
            "feature_unavailable",
            ("AWS collector not installed. Run `pip install 'evidentia-collectors[aws]'`."),
        ) from e

    body = payload or {}
    region = body.get("region") if isinstance(body.get("region"), str) else None
    profile = aws_profile(body.get("profile") if isinstance(body.get("profile"), str) else None, "profile")
    include_config = bool(body.get("include_config", True))
    include_security_hub = bool(body.get("include_security_hub", True))
    max_findings = _limit(body, "max_findings") or 1000

    try:
        collector = AwsCollector(region=region, profile=profile)
        collector.test_connection()
    except AwsCollectorError as e:
        raise api_error(503, "upstream_error", str(e)) from e

    try:
        findings, manifest = collector.collect_all_v2(
            include_config=include_config,
            include_security_hub=include_security_hub,
            max_findings=max_findings,
        )
    except Exception as e:
        logger.exception("AWS collector failed")
        raise api_error(500, "collector_failed", f"AWS collector failed: {e}") from e

    return answer(findings, manifest)


@router.post(
    "/collectors/github/collect",
    dependencies=[require_role("read")],
    response_model=CollectBody,
    responses=collect_responses(
        {
            403: HOST_403,
            400: (
                "Missing or malformed ``repo`` body field (``error: missing_field``), or a ``base_url`` that is "
                "not a plain URL (``error: invalid_field``)."
            ),
            404: "Repository not found (``error: not_found``).",
            502: "GitHub API call failed (``error: upstream_error``).",
            503: ("GitHub collector import failed (``error: feature_unavailable``)."),
        }
    ),
)
def github_collect(answer: CollectAnswer, payload: dict[str, Any]) -> CollectBody:
    """Run the GitHub collector.

    Request body (required):

    - ``repo``: repository in 'owner/repo' format

    Optional:

    - ``base_url``: API address of a GitHub Enterprise instance that the
      operator lists in ``EVIDENTIA_COLLECTOR_ALLOWED_HOSTS`` (default
      ``https://api.github.com``).

    Credentials are sourced from the server's ``$GITHUB_TOKEN`` env var.
    """
    try:
        from evidentia_collectors.github import (
            GitHubApiError,
            GitHubCollector,
            GitHubCollectorError,
        )
        from evidentia_collectors.github.client import REPOSITORY_NAME
    except ImportError as e:
        raise api_error(
            503,
            "feature_unavailable",
            f"GitHub collector import failed: {e}",
        ) from e

    repo = str(payload.get("repo") or "").strip()
    owner, _, repo_name = repo.partition("/")
    if not re.fullmatch(REPOSITORY_NAME, owner) or not re.fullmatch(REPOSITORY_NAME, repo_name):
        raise api_error(
            400,
            "missing_field",
            "Request body must include 'repo' in 'owner/repo' format.",
            field="repo",
        )
    base_url = payload.get("base_url") if isinstance(payload.get("base_url"), str) else None
    target = http_target("github", (base_url or "").strip() or "https://api.github.com", "base_url")
    block_private_ips = _block_private_ips(payload, target, "base_url")
    token = os.environ.get("GITHUB_TOKEN")

    try:
        with GitHubCollector(
            owner=owner,
            repo=repo_name,
            token=token,
            base_url=target.url,
            block_private_ips=block_private_ips,
        ) as collector:
            findings, manifest = collector.collect_v2()
    except GitHubCollectorError as e:
        raise api_error(404, "not_found", str(e), resource="github_repo") from e
    except GitHubApiError as e:
        raise api_error(502, "upstream_error", str(e)) from e

    return answer(findings, manifest)


@router.post(
    "/collectors/okta/collect",
    dependencies=[require_role("read")],
    response_model=CollectBody,
    responses=collect_responses(
        {
            403: HOST_403,
            400: (
                "Missing ``org_url`` or invalid ``org_url`` / ``inactive_threshold_days`` / "
                "``max_users`` / ``max_mfa_users`` body field "
                "(``error: missing_field`` / ``error: invalid_field``)."
            ),
            500: ("Unexpected collector failure (``error: collector_failed``)."),
            503: (
                "Collector import failed, ``OKTA_API_TOKEN`` unset, "
                "or Okta unreachable (``error: feature_unavailable`` "
                "/ ``error: credentials_missing`` / "
                "``error: upstream_error``)."
            ),
        }
    ),
)
def okta_collect(answer: CollectAnswer, payload: dict[str, Any]) -> CollectBody:
    """Run the Okta collector (v0.7.7 C1).

    Request body (required):

    - ``org_url``: ``https://your-org.okta.com``, without a path. A custom
      domain needs an entry of the operator in
      ``EVIDENTIA_COLLECTOR_ALLOWED_HOSTS``.

    Optional:

    - ``inactive_threshold_days``: int, default 90
    - ``max_users``: int, default 10000
    - ``max_mfa_users``: check the MFA factors of at most this many
      active users, which takes one request each (default: all of
      them). If there are more, the run is incomplete.

    Credentials are sourced from the server's ``$OKTA_API_TOKEN``
    env var. The token MUST be read-only; the request body never
    accepts a token value.
    """
    try:
        from evidentia_collectors.okta import (
            OktaCollector,
            OktaCollectorError,
        )
    except ImportError as e:
        raise api_error(
            503,
            "feature_unavailable",
            f"Okta collector import failed: {e}",
        ) from e

    org_url = str(payload.get("org_url") or "").strip()
    if not org_url:
        raise api_error(
            400,
            "missing_field",
            "Request body must include 'org_url'.",
            field="org_url",
        )
    target = http_target("okta", org_url, "org_url")
    block_private_ips = _block_private_ips(payload, target, "org_url")
    inactive_threshold_days = _limit(payload, "inactive_threshold_days") or 90
    # No upper end, as in the CLI: a larger org needs a larger number.
    max_users = _limit(payload, "max_users", high=None) or 10_000
    max_mfa_users = _limit(payload, "max_mfa_users")

    api_token = os.environ.get("OKTA_API_TOKEN")
    if api_token is None:
        raise api_error(
            503,
            "credentials_missing",
            "OKTA_API_TOKEN env var not set on the server.",
            env_var="OKTA_API_TOKEN",
        )

    try:
        with OktaCollector(
            org_url=target.url,
            api_token=api_token,
            inactive_threshold_days=inactive_threshold_days,
            max_users=max_users,
            max_mfa_users=max_mfa_users,
            block_private_ips=block_private_ips,
        ) as collector:
            findings, manifest = collector.collect_v2()
    except OktaCollectorError as e:
        raise api_error(503, "upstream_error", str(e)) from e
    except Exception as e:
        logger.exception("Okta collector failed")
        raise api_error(500, "collector_failed", f"Okta collector failed: {e}") from e

    return answer(findings, manifest)


@router.post(
    "/collectors/google-workspace/collect",
    dependencies=[require_role("read")],
    response_model=CollectBody,
    responses=collect_responses(
        {
            403: HOST_403,
            400: (
                "Invalid ``base_url`` / ``customer`` / ``inactive_threshold_days`` / "
                "``max_users`` / ``login_window_days`` / "
                "``max_login_events`` body field "
                "(``error: invalid_field``)."
            ),
            500: ("Unexpected collector failure (``error: collector_failed``)."),
            503: (
                "Collector not installed, token env var unset, or "
                "Google Workspace unreachable "
                "(``error: feature_unavailable`` / "
                "``error: credentials_missing`` / "
                "``error: upstream_error``)."
            ),
        }
    ),
)
def google_workspace_collect(
    answer: CollectAnswer,
    payload: dict[str, Any] | None = None,
) -> CollectBody:
    """Run the Google Workspace collector (v0.13 batch 7).

    Request body (optional):

    - ``customer``: Directory API customer id (default ``my_customer``).
    - ``base_url``: override the Admin SDK base URL (default
      ``https://admin.googleapis.com``) with a host that the operator
      lists in ``EVIDENTIA_COLLECTOR_ALLOWED_HOSTS``.
    - ``inactive_threshold_days``: int from 1 to 100000, default 90.
    - ``max_users``: int from 1 to 100000, default 10000.
    - ``login_window_days``: int from 0 to 180, default 30; 0 skips the
      Reports API entirely (no login-activity finding).
    - ``max_login_events``: int from 1 to 100000, default 10000.
    - ``token_env``: name of the env var holding a pre-minted Google
      Workspace OAuth 2.0 access token (default
      ``GOOGLE_WORKSPACE_ACCESS_TOKEN``). The API server reads this env
      var server-side; the token NEVER flows through the request body.

    Auth: a pre-minted OAuth 2.0 access token carrying
    admin.directory.user.readonly, and admin.reports.audit.readonly
    when login_window_days is greater than 0. The token MUST come
    from a server-side env var.

    Response: list of SecurityFinding objects covering six evidence
    sources: user inventory, inactive accounts, admin accounts, super
    admin 2-Step Verification enrollment, tenant-wide 2-Step
    Verification enrollment, and login activity.

    Mappings: NIST 800-53 AC-2, AC-6, IA-2, AU-6, AC-7, SI-4.
    """
    try:
        from evidentia_collectors.google_workspace import (
            GoogleWorkspaceCollector,
            GoogleWorkspaceCollectorError,
        )
    except ImportError as e:
        raise api_error(
            503,
            "feature_unavailable",
            (
                "Google Workspace collector not installed. The "
                "collector is part of the base evidentia-collectors "
                "install; if this fires, check the package install "
                "completed cleanly."
            ),
        ) from e

    body = payload or {}
    base_url = str(body.get("base_url") or "").strip() or "https://admin.googleapis.com"
    target = http_target("google-workspace", base_url, "base_url")
    block_private_ips = _block_private_ips(body, target, "base_url")
    customer = str(body.get("customer") or "my_customer").strip()
    if not customer:
        raise api_error(
            400,
            "invalid_field",
            "customer must not be blank.",
            field="customer",
        )

    inactive_threshold_days = _limit(body, "inactive_threshold_days") or 90
    max_users = _limit(body, "max_users") or 10_000
    login_window_days = _limit(body, "login_window_days", low=0, high=180)
    if login_window_days is None:
        login_window_days = 30
    max_login_events = _limit(body, "max_login_events") or 10_000

    token_env = resolve_credential_env_name(
        body, "token_env", "GOOGLE_WORKSPACE_ACCESS_TOKEN", allowed_prefixes=("GOOGLE_WORKSPACE_",)
    )
    api_token = os.environ.get(token_env)
    if not api_token:
        raise api_error(
            503,
            "credentials_missing",
            (
                f"Env var '{token_env}' is not set or is empty. "
                "Set it server-side before invoking this endpoint. "
                "The Google Workspace token MUST NOT flow through the "
                "request body."
            ),
            env_var=token_env,
        )

    try:
        with GoogleWorkspaceCollector(
            api_token=api_token,
            base_url=target.url,
            customer=customer,
            inactive_threshold_days=inactive_threshold_days,
            max_users=max_users,
            login_window_days=login_window_days,
            max_login_events=max_login_events,
            block_private_ips=block_private_ips,
        ) as collector:
            findings, manifest = collector.collect_v2()
    except GoogleWorkspaceCollectorError as e:
        raise api_error(503, "upstream_error", str(e)) from e
    except Exception as e:
        logger.exception("Google Workspace collector failed")
        raise api_error(
            500,
            "collector_failed",
            f"Google Workspace collector failed: {e}",
        ) from e

    return answer(findings, manifest)


@router.post(
    "/collectors/sql/postgres/collect",
    dependencies=[require_role("read")],
    response_model=CollectBody,
    responses=collect_responses(
        {
            403: HOST_403,
            400: (
                "Missing ``connection_uri`` (``error: missing_field``), or a ``connection_uri`` that does not name "
                "exactly one host or sets an option that a request cannot set, or an invalid ``active_write_test`` "
                "(``error: invalid_field``)."
            ),
            500: ("Unexpected collector failure (``error: collector_failed``)."),
            503: (
                "Collector not installed, password env var unset, or "
                "database unreachable (``error: feature_unavailable`` "
                "/ ``error: credentials_missing`` / "
                "``error: upstream_error``)."
            ),
        }
    ),
)
def postgres_collect(answer: CollectAnswer, payload: dict[str, Any]) -> CollectBody:
    """Run the PostgreSQL collector (v0.7.7 P0.1).

    Request body (required):

    - ``connection_uri``: Database URI WITHOUT embedded password
      (e.g., ``postgres://reader@db.example.com/app?sslmode=require``).
    - ``password_env``: env-var name to read the password from.
      Default: ``EVIDENTIA_POSTGRES_PASSWORD``. The password value
      MUST NOT come through the request body.
    - ``active_write_test``: optional, default ``false``. ``true`` also
      creates a temporary table on the server to test for write rights,
      and rolls it back.

    The operator lists the host in ``EVIDENTIA_COLLECTOR_ALLOWED_HOSTS``;
    there is no default.
    A certificate or key that the URI names must be in the
    folder of ``EVIDENTIA_COLLECTOR_KEY_DIR``.

    Response: list of SecurityFinding objects. The run reads the catalog
    and changes nothing unless ``active_write_test`` asks for it. If the
    login holds rights to write, an EVIDENTIA-WRITE-PRIV-DETECTED finding
    (NIST AC-6) names them and says how they were found.
    """
    try:
        from evidentia_collectors.sql.postgres import (
            PostgresCollector,
            PostgresCollectorError,
        )
    except ImportError as e:
        raise api_error(
            503,
            "feature_unavailable",
            ("PostgreSQL collector not installed. Run `pip install 'evidentia-collectors[sql-postgres]'`."),
        ) from e

    active_write_test = _active_write_test(payload)
    connection_uri = str(payload.get("connection_uri") or "").strip()
    if not connection_uri:
        raise api_error(
            400,
            "missing_field",
            "Request body must include 'connection_uri'.",
            field="connection_uri",
        )
    target = sql_target("postgres", connection_uri, "connection_uri")
    block_private_ips = _block_private_ips(payload, target, "connection_uri")
    password_env = resolve_credential_env_name(
        payload,
        "password_env",
        "EVIDENTIA_POSTGRES_PASSWORD",
        allowed_prefixes=(prefix_of("EVIDENTIA_POSTGRES_PASSWORD"),),
    )
    password = os.environ.get(password_env)
    if password is None:
        raise api_error(
            503,
            "credentials_missing",
            (f"Environment variable {password_env!r} not set on the server. Set it before invoking this endpoint."),
            env_var=password_env,
        )

    try:
        with PostgresCollector(
            connection_uri=target.url,
            password=password,
            block_private_ips=block_private_ips,
            active_write_test=active_write_test,
        ) as collector:
            findings, manifest = collector.collect_v2()
    except PostgresCollectorError as e:
        # Constructor / auth / connection / TLS failure — 503 because
        # the API surface is up but the upstream DB isn't reachable
        # with the supplied credentials.
        raise api_error(503, "upstream_error", str(e)) from e
    except Exception as e:
        logger.exception("Postgres collector failed")
        raise api_error(500, "collector_failed", f"Postgres collector failed: {e}") from e

    return answer(findings, manifest)


@router.post(
    "/collectors/sql/mysql/collect",
    dependencies=[require_role("read")],
    response_model=CollectBody,
    responses=collect_responses(
        {
            403: HOST_403,
            400: (
                "Missing ``connection_uri`` (``error: missing_field``), or a ``connection_uri`` that does not name "
                "exactly one host or sets an option that a request cannot set, or an invalid ``active_write_test`` "
                "(``error: invalid_field``)."
            ),
            500: ("Unexpected collector failure (``error: collector_failed``)."),
            503: (
                "Collector not installed, password env var unset, or "
                "database unreachable (``error: feature_unavailable`` "
                "/ ``error: credentials_missing`` / "
                "``error: upstream_error``)."
            ),
        }
    ),
)
def mysql_collect(answer: CollectAnswer, payload: dict[str, Any]) -> CollectBody:
    """Run the MySQL / MariaDB collector (v0.7.7 P0.2).

    Request body (required):

    - ``connection_uri``: ``mysql://user@host:3306/dbname`` WITHOUT
      embedded password.
    - ``password_env``: env-var name to read the password from.
      Default: ``EVIDENTIA_MYSQL_PASSWORD``.
    - ``active_write_test``: optional, default ``false``. ``true`` also
      creates a temporary table on the server to test for write rights,
      and drops it again.

    The operator lists the host in ``EVIDENTIA_COLLECTOR_ALLOWED_HOSTS``;
    there is no default.

    The run reads the grants of the login and changes nothing unless
    ``active_write_test`` asks for it. If the login holds rights to
    write, an EVIDENTIA-WRITE-PRIV-DETECTED finding (NIST AC-6) names
    them and says how they were found.
    """
    try:
        from evidentia_collectors.sql.mysql import (
            MySQLCollector,
            MySQLCollectorError,
        )
    except ImportError as e:
        raise api_error(
            503,
            "feature_unavailable",
            ("MySQL collector not installed. Run `pip install 'evidentia-collectors[sql-mysql]'`."),
        ) from e

    active_write_test = _active_write_test(payload)
    connection_uri = str(payload.get("connection_uri") or "").strip()
    if not connection_uri:
        raise api_error(
            400,
            "missing_field",
            "Request body must include 'connection_uri'.",
            field="connection_uri",
        )
    target = sql_target("mysql", connection_uri, "connection_uri")
    block_private_ips = _block_private_ips(payload, target, "connection_uri")
    password_env = resolve_credential_env_name(
        payload, "password_env", "EVIDENTIA_MYSQL_PASSWORD", allowed_prefixes=(prefix_of("EVIDENTIA_MYSQL_PASSWORD"),)
    )
    password = os.environ.get(password_env)
    if password is None:
        raise api_error(
            503,
            "credentials_missing",
            (f"Environment variable {password_env!r} not set on the server."),
            env_var=password_env,
        )

    try:
        with MySQLCollector(
            connection_uri=target.url,
            password=password,
            block_private_ips=block_private_ips,
            active_write_test=active_write_test,
        ) as collector:
            findings, manifest = collector.collect_v2()
    except MySQLCollectorError as e:
        raise api_error(503, "upstream_error", str(e)) from e
    except Exception as e:
        logger.exception("MySQL collector failed")
        raise api_error(500, "collector_failed", f"MySQL collector failed: {e}") from e

    return answer(findings, manifest)


@router.post(
    "/collectors/sql/mssql/collect",
    dependencies=[require_role("read")],
    response_model=CollectBody,
    responses=collect_responses(
        {
            403: HOST_403,
            400: (
                "Missing ``connection_uri`` (``error: missing_field``), or a ``connection_uri`` that does not name "
                "exactly one host or sets an option that a request cannot set, or an invalid ``active_write_test`` "
                "(``error: invalid_field``)."
            ),
            500: ("Unexpected collector failure (``error: collector_failed``)."),
            503: (
                "Collector not installed, password env var unset, or "
                "database unreachable (``error: feature_unavailable`` "
                "/ ``error: credentials_missing`` / "
                "``error: upstream_error``)."
            ),
        }
    ),
)
def mssql_collect(answer: CollectAnswer, payload: dict[str, Any]) -> CollectBody:
    """Run the MS SQL Server collector (v0.7.7 P0.4).

    Request body (required):

    - ``connection_uri``: ``mssql://user@host:1433/dbname`` WITHOUT
      embedded password.
    - ``password_env``: env-var name to read the password from.
      Default: ``EVIDENTIA_MSSQL_PASSWORD``.

    The operator lists the host in ``EVIDENTIA_COLLECTOR_ALLOWED_HOSTS``;
    there is no default.

    Read-only by design — sysadmin / db_owner / db_datawriter
    membership detection fires EVIDENTIA-WRITE-PRIV-DETECTED
    finding mapped to NIST AC-6.
    """
    try:
        from evidentia_collectors.sql.mssql import (
            MSSQLCollector,
            MSSQLCollectorError,
        )
    except ImportError as e:
        raise api_error(
            503,
            "feature_unavailable",
            (
                "MSSQL collector not installed. Run "
                "`pip install 'evidentia-collectors[sql-mssql]'`. "
                "Note: also requires Microsoft ODBC Driver 18 at OS level."
            ),
        ) from e

    _active_write_test(payload, offered=False)
    connection_uri = str(payload.get("connection_uri") or "").strip()
    if not connection_uri:
        raise api_error(
            400,
            "missing_field",
            "Request body must include 'connection_uri'.",
            field="connection_uri",
        )
    target = sql_target("mssql", connection_uri, "connection_uri")
    block_private_ips = _block_private_ips(payload, target, "connection_uri")
    password_env = resolve_credential_env_name(
        payload, "password_env", "EVIDENTIA_MSSQL_PASSWORD", allowed_prefixes=(prefix_of("EVIDENTIA_MSSQL_PASSWORD"),)
    )
    password = os.environ.get(password_env)
    if password is None:
        raise api_error(
            503,
            "credentials_missing",
            (f"Environment variable {password_env!r} not set on the server."),
            env_var=password_env,
        )

    try:
        with MSSQLCollector(
            connection_uri=target.url,
            password=password,
            block_private_ips=block_private_ips,
        ) as collector:
            findings, manifest = collector.collect_v2()
    except MSSQLCollectorError as e:
        raise api_error(503, "upstream_error", str(e)) from e
    except Exception as e:
        logger.exception("MSSQL collector failed")
        raise api_error(500, "collector_failed", f"MSSQL collector failed: {e}") from e

    return answer(findings, manifest)


@router.post(
    "/collectors/sql/oracle/collect",
    dependencies=[require_role("read")],
    response_model=CollectBody,
    responses=collect_responses(
        {
            403: HOST_403,
            400: (
                "Missing ``connection_uri`` (``error: missing_field``), or a ``connection_uri`` that does not name "
                "exactly one host or sets an option that a request cannot set, or an invalid ``active_write_test`` "
                "(``error: invalid_field``)."
            ),
            500: ("Unexpected collector failure (``error: collector_failed``)."),
            503: (
                "Collector not installed, password env var unset, or "
                "database unreachable (``error: feature_unavailable`` "
                "/ ``error: credentials_missing`` / "
                "``error: upstream_error``)."
            ),
        }
    ),
)
def oracle_collect(answer: CollectAnswer, payload: dict[str, Any]) -> CollectBody:
    """Run the Oracle Database collector (v0.7.7 P0.5).

    Request body (required):

    - ``connection_uri``: ``oracle://user@host:1521/service_name``
      WITHOUT embedded password.
    - ``password_env``: env-var name to read the password from.
      Default: ``EVIDENTIA_ORACLE_PASSWORD``.

    The operator lists the host in ``EVIDENTIA_COLLECTOR_ALLOWED_HOSTS``;
    there is no default.

    Read-only by design — DBA / SYSDBA / ANY-table grant detection
    fires EVIDENTIA-WRITE-PRIV-DETECTED finding mapped to NIST AC-6.
    """
    try:
        from evidentia_collectors.sql.oracle import (
            OracleCollector,
            OracleCollectorError,
        )
    except ImportError as e:
        raise api_error(
            503,
            "feature_unavailable",
            ("Oracle collector not installed. Run `pip install 'evidentia-collectors[sql-oracle]'`."),
        ) from e

    _active_write_test(payload, offered=False)
    connection_uri = str(payload.get("connection_uri") or "").strip()
    if not connection_uri:
        raise api_error(
            400,
            "missing_field",
            "Request body must include 'connection_uri'.",
            field="connection_uri",
        )
    target = sql_target("oracle", connection_uri, "connection_uri")
    block_private_ips = _block_private_ips(payload, target, "connection_uri")
    password_env = resolve_credential_env_name(
        payload, "password_env", "EVIDENTIA_ORACLE_PASSWORD", allowed_prefixes=(prefix_of("EVIDENTIA_ORACLE_PASSWORD"),)
    )
    password = os.environ.get(password_env)
    if password is None:
        raise api_error(
            503,
            "credentials_missing",
            (f"Environment variable {password_env!r} not set on the server."),
            env_var=password_env,
        )

    try:
        with OracleCollector(
            connection_uri=target.url,
            password=password,
            block_private_ips=block_private_ips,
        ) as collector:
            findings, manifest = collector.collect_v2()
    except OracleCollectorError as e:
        raise api_error(503, "upstream_error", str(e)) from e
    except Exception as e:
        logger.exception("Oracle collector failed")
        raise api_error(500, "collector_failed", f"Oracle collector failed: {e}") from e

    return answer(findings, manifest)


@router.post(
    "/collectors/sql/sqlite/collect",
    dependencies=[require_role("read")],
    response_model=CollectBody,
    responses=collect_responses(
        {
            403: "Read permission denied (``error: rbac_denied``).",
            400: (
                "Missing ``database_path`` body field (``error: missing_field``) or invalid "
                "``active_write_test`` body field (``error: invalid_field``)."
            ),
            500: ("Unexpected collector failure (``error: collector_failed``)."),
            503: (
                "Collector import failed or database not readable / "
                "outside safe_root (``error: feature_unavailable`` / "
                "``error: upstream_error``)."
            ),
        }
    ),
)
def sqlite_collect(answer: CollectAnswer, payload: dict[str, Any]) -> CollectBody:
    """Run the SQLite collector (v0.7.7 P0.3).

    Request body (required):

    - ``database_path``: Absolute path to the SQLite database file
      on the SERVER's filesystem. Must already exist + be readable
      by the API process. SQLite has no built-in user system, so
      no password is required or accepted.

    Read-only by design — the collector opens the file via
    ``file:?mode=ro`` URI. If the underlying filesystem still
    permits write, EVIDENTIA-WRITE-PRIV-DETECTED fires (AC-6).

    Path containment: the collector refuses any ``database_path``
    that resolves outside the folder of the
    ``EVIDENTIA_SQLITE_SAFE_ROOT`` env var (path-traversal mitigation;
    CWE-22). Without that variable the folder is the one the server
    was started in, so set it to the folder that holds your databases.
    """
    try:
        from evidentia_collectors.sql.sqlite import (
            SQLiteCollector,
            SQLiteCollectorError,
        )
    except ImportError as e:
        raise api_error(
            503,
            "feature_unavailable",
            f"SQLite collector failed to import: {e}",
        ) from e

    _active_write_test(payload, offered=False)
    database_path = str(payload.get("database_path") or "").strip()
    if not database_path:
        raise api_error(
            400,
            "missing_field",
            "Request body must include 'database_path'.",
            field="database_path",
        )

    safe_root = os.environ.get("EVIDENTIA_SQLITE_SAFE_ROOT") or None

    try:
        with SQLiteCollector(
            database_path=database_path,
            safe_root=safe_root,
        ) as collector:
            findings, manifest = collector.collect_v2()
    except SQLiteCollectorError as e:
        raise api_error(503, "upstream_error", str(e)) from e
    except Exception as e:
        logger.exception("SQLite collector failed")
        raise api_error(500, "collector_failed", f"SQLite collector failed: {e}") from e

    return answer(findings, manifest)


@router.post(
    "/collectors/databricks/collect",
    dependencies=[require_role("read")],
    response_model=CollectBody,
    responses=collect_responses(
        {
            403: HOST_403,
            400: (
                "Missing ``workspace_url`` (``error: missing_field``), or one that is not a plain URL "
                "(``error: invalid_field``)."
            ),
            500: ("Unexpected collector failure (``error: collector_failed``)."),
            503: (
                "Collector not installed or workspace unreachable "
                "(``error: feature_unavailable`` / "
                "``error: upstream_error``)."
            ),
        }
    ),
)
def databricks_collect(
    answer: CollectAnswer,
    payload: dict[str, Any],
) -> CollectBody:
    """Run the Databricks collector (v0.7.8 P0.1).

    Request body (required):

    - ``workspace_url``: Databricks workspace URL
      (e.g., ``https://my-workspace.cloud.databricks.com``). A host
      outside the domains of Databricks needs an entry of the operator
      in ``EVIDENTIA_COLLECTOR_ALLOWED_HOSTS``.

    Auth is delegated to the Databricks SDK's unified-auth
    resolver — credentials come from server-side environment
    variables (``DATABRICKS_TOKEN``, ``DATABRICKS_CLIENT_ID`` +
    ``DATABRICKS_CLIENT_SECRET``, Azure AD, AWS IAM, or
    ``.databrickscfg``). The request body NEVER carries a token.

    Response: list of SecurityFinding objects covering 4 evidence
    sources (PAT inventory, cluster compliance, service principal
    inventory, secret scope inventory).

    Deferred to subsequent v0.7.8 commits:

    - Workspace audit logs + table/column lineage (need SQL
      Warehouse plumbing)
    - Workspace network policies (need Account API auth path)
    """
    try:
        from evidentia_collectors.databricks import (
            DatabricksCollector,
            DatabricksCollectorError,
        )
    except ImportError as e:
        raise api_error(
            503,
            "feature_unavailable",
            ("Databricks collector not installed. Run `pip install 'evidentia-collectors[databricks]'`."),
        ) from e

    workspace_url = str(payload.get("workspace_url") or "").strip()
    if not workspace_url:
        raise api_error(
            400,
            "missing_field",
            "Request body must include 'workspace_url'.",
            field="workspace_url",
        )
    target = http_target("databricks", workspace_url, "workspace_url")
    block_private_ips = _block_private_ips(payload, target, "workspace_url")

    try:
        with DatabricksCollector(
            host=target.url,
            block_private_ips=block_private_ips,
        ) as collector:
            findings, manifest = collector.collect_v2()
    except DatabricksCollectorError as e:
        raise api_error(503, "upstream_error", str(e)) from e
    except Exception as e:
        logger.exception("Databricks collector failed")
        raise api_error(
            500,
            "collector_failed",
            f"Databricks collector failed: {e}",
        ) from e

    return answer(findings, manifest)


@router.post(
    "/collectors/snowflake/collect",
    dependencies=[require_role("read")],
    response_model=CollectBody,
    responses=collect_responses(
        {
            403: HOST_403,
            400: (
                "Missing ``account`` / ``user`` body field, invalid "
                "``login_history_window_days`` / ``login_history_max_rows``, "
                "or password env var unset "
                "(``error: missing_field`` / ``error: invalid_field`` / "
                "``error: credentials_missing``)."
            ),
            500: ("Unexpected collector failure (``error: collector_failed``)."),
            503: (
                "Collector not installed or Snowflake unreachable "
                "(``error: feature_unavailable`` / "
                "``error: upstream_error``)."
            ),
        }
    ),
)
def snowflake_collect(
    answer: CollectAnswer,
    payload: dict[str, Any],
) -> CollectBody:
    """Run the Snowflake collector (v0.7.8 P0.2).

    Request body (required):

    - ``account``: Snowflake account locator (e.g. ``acme-prod``).
    - ``user``: Snowflake username for the audit principal.

    Request body (optional):

    - ``password_env``: name of the env var holding the password
      (default ``SNOWFLAKE_PASSWORD``). The API server reads this
      env var server-side; the password NEVER flows through the
      request body.
    - ``private_key_path``: path to a PEM-encoded RSA private key
      for key-pair authentication. When set, password_env is
      ignored. The file must be in the folder that the operator names
      with ``EVIDENTIA_COLLECTOR_KEY_DIR``, and a relative path starts
      there. Without that setting the field is refused.
    - ``warehouse``: optional warehouse name.
    - ``role``: optional role name.
    - ``login_history_window_days``: how many days back to scan in
      LOGIN_HISTORY (default 90).
    - ``login_history_max_rows``: read at most this many LOGIN_HISTORY
      rows, newest first (default 10000). If there are more, the run
      is incomplete.

    Auth modes (per the snowflake-connector-python driver):

    - Password (env-sourced via ``password_env``)
    - Key-pair (preferred for production; Snowflake is deprecating
      password auth)

    The request body NEVER carries a plaintext password. Operators
    set the password env var server-side and reference it by name.

    Response: list of SecurityFinding objects covering 6 evidence
    sources (login history, user inventory, grant inventory,
    network policies, masking + row-access policy inventory,
    operator-attested key-rotation).
    """
    try:
        from evidentia_collectors.snowflake import (
            SnowflakeCollector,
            SnowflakeCollectorError,
        )
    except ImportError as e:
        raise api_error(
            503,
            "feature_unavailable",
            ("Snowflake collector not installed. Run `pip install 'evidentia-collectors[snowflake]'`."),
        ) from e

    account = str(payload.get("account") or "").strip()
    user = str(payload.get("user") or "").strip()
    if not account:
        raise api_error(
            400,
            "missing_field",
            "Request body must include 'account'.",
            field="account",
        )
    if not user:
        raise api_error(
            400,
            "missing_field",
            "Request body must include 'user'.",
            field="user",
        )

    target = account_target("snowflake", account, "account")
    block_private_ips = _block_private_ips(payload, target, "account")

    private_key_path = payload.get("private_key_path")
    private_key_path_str = key_file(str(private_key_path), "private_key_path") if private_key_path else None

    password: str | None = None
    if private_key_path_str is None:
        password_env = resolve_credential_env_name(
            payload, "password_env", "SNOWFLAKE_PASSWORD", allowed_prefixes=("SNOWFLAKE_",)
        )
        password = os.environ.get(password_env)
        if not password:
            raise api_error(
                400,
                "credentials_missing",
                (
                    f"Env var '{password_env}' is not set or is "
                    f"empty. Either set it server-side OR pass "
                    f"'private_key_path' for key-pair auth."
                ),
                env_var=password_env,
            )

    warehouse = payload.get("warehouse")
    role = payload.get("role")
    login_history_window_days = _limit(payload, "login_history_window_days") or 90
    login_history_max_rows = _limit(payload, "login_history_max_rows") or 10_000

    try:
        with SnowflakeCollector(
            account=target.url,
            user=user,
            password=password,
            private_key_path=private_key_path_str,
            warehouse=str(warehouse) if warehouse else None,
            role=str(role) if role else None,
            login_history_window_days=login_history_window_days,
            login_history_max_rows=login_history_max_rows,
            block_private_ips=block_private_ips,
        ) as collector:
            findings, manifest = collector.collect_v2()
    except SnowflakeCollectorError as e:
        raise api_error(503, "upstream_error", str(e)) from e
    except Exception as e:
        logger.exception("Snowflake collector failed")
        raise api_error(
            500,
            "collector_failed",
            f"Snowflake collector failed: {e}",
        ) from e

    return answer(findings, manifest)


@router.post(
    "/collectors/vanta/collect",
    dependencies=[require_role("read")],
    response_model=CollectBody,
    responses=collect_responses(
        {
            403: HOST_403,
            400: ("Invalid ``max_vendors`` body field (``error: invalid_field``)."),
            500: ("Unexpected collector failure (``error: collector_failed``)."),
            503: (
                "Collector not installed, token env var unset, or "
                "Vanta unreachable (``error: feature_unavailable`` / "
                "``error: credentials_missing`` / "
                "``error: upstream_error``)."
            ),
        }
    ),
)
def vanta_collect(
    answer: CollectAnswer,
    payload: dict[str, Any] | None = None,
) -> CollectBody:
    """Run the Vanta vendor-inventory collector (v0.7.9 P0.4 first slice).

    Request body (optional):

    - ``base_url``: override the Vanta API base URL (default
      ``https://api.vanta.com``); mostly useful for staging /
      enterprise-tenant URLs.
    - ``max_vendors``: pagination ceiling (default 2000).
    - ``token_env``: name of the env var holding the Vanta API
      token (default ``VANTA_API_TOKEN``). The API server reads
      this env var server-side; the token NEVER flows through
      the request body.

    Auth: a Vanta Personal Access Token (developer / scripting
    use) OR an OAuth 2.0 client-credentials access token, scoped
    to ``vendors:read``. The token MUST come from a server-side
    env var.

    Response: list of SecurityFinding objects covering the
    Vanta-managed vendor inventory + per-vendor high-risk flag
    (when the underlying vendor record carries a HIGH or
    CRITICAL risk classification).

    Mappings: NIST 800-53 SR-2 / SR-3 / SR-6 + RA-3 (high-risk
    flag); OCC Bulletin 2013-29 §III.A + §III.A.4; FRB SR 13-19
    §II + §II.D; FFIEC IT Examination Handbook Outsourcing
    booklet §II.

    First-slice scope: vendor inventory only. Subsequent slices
    will add control-test pulls + ongoing-monitoring posture.
    """
    try:
        from evidentia_collectors.vanta import (
            VantaCollector,
            VantaCollectorError,
        )
    except ImportError as e:
        raise api_error(
            503,
            "feature_unavailable",
            (
                "Vanta collector not installed. The collector is "
                "part of the base evidentia-collectors install — "
                "if this fires, check the package install "
                "completed cleanly."
            ),
        ) from e

    body = payload or {}
    base_url = str(body.get("base_url") or "").strip() or "https://api.vanta.com"
    target = http_target("vanta", base_url, "base_url")
    block_private_ips = _block_private_ips(body, target, "base_url")
    max_vendors = _limit(body, "max_vendors") or 2000
    token_env = resolve_credential_env_name(body, "token_env", "VANTA_API_TOKEN", allowed_prefixes=("VANTA_",))
    api_token = os.environ.get(token_env)
    if not api_token:
        raise api_error(
            503,
            "credentials_missing",
            (
                f"Env var '{token_env}' is not set or is empty. "
                "Set it server-side before invoking this endpoint. "
                "The Vanta token MUST NOT flow through the "
                "request body."
            ),
            env_var=token_env,
        )

    try:
        with VantaCollector(
            api_token=api_token,
            base_url=target.url,
            max_vendors=max_vendors,
            block_private_ips=block_private_ips,
        ) as collector:
            findings, manifest = collector.collect_v2()
    except VantaCollectorError as e:
        raise api_error(503, "upstream_error", str(e)) from e
    except Exception as e:
        logger.exception("Vanta collector failed")
        raise api_error(
            500,
            "collector_failed",
            f"Vanta collector failed: {e}",
        ) from e

    return answer(findings, manifest)


@router.post(
    "/collectors/drata/collect",
    dependencies=[require_role("read")],
    response_model=CollectBody,
    responses=collect_responses(
        {
            403: HOST_403,
            400: ("Invalid ``max_vendors`` body field (``error: invalid_field``)."),
            500: ("Unexpected collector failure (``error: collector_failed``)."),
            503: (
                "Collector not installed, token env var unset, or "
                "Drata unreachable (``error: feature_unavailable`` / "
                "``error: credentials_missing`` / "
                "``error: upstream_error``)."
            ),
        }
    ),
)
def drata_collect(
    answer: CollectAnswer,
    payload: dict[str, Any] | None = None,
) -> CollectBody:
    """Run the Drata vendor-inventory collector (v0.7.9 P0.4 second slice).

    Request body (optional):

    - ``base_url``: override the Drata API base URL (default
      ``https://public-api.drata.com``).
    - ``max_vendors``: pagination ceiling (default 2000).
    - ``token_env``: name of the env var holding the Drata API
      token (default ``DRATA_API_TOKEN``). The API server reads
      this env var server-side; the token NEVER flows through
      the request body.

    Auth: a Drata Personal API token with read-only access to
    the vendor inventory. The token MUST come from a server-side
    env var.

    Response: list of SecurityFinding objects covering the
    Drata-managed vendor inventory + per-vendor high-risk flag
    (when the underlying vendor record carries a HIGH or
    CRITICAL risk classification).

    Mappings: NIST 800-53 SR-2 / SR-3 / SR-6 + RA-3 (high-risk
    flag); OCC Bulletin 2013-29 §III.A + §III.A.4; FRB SR 13-19
    §II + §II.D; FFIEC IT Examination Handbook Outsourcing
    booklet §II.

    First-slice scope: vendor inventory only. Subsequent slices
    will add control-test pulls + ongoing-monitoring posture.
    """
    try:
        from evidentia_collectors.drata import (
            DrataCollector,
            DrataCollectorError,
        )
    except ImportError as e:
        raise api_error(
            503,
            "feature_unavailable",
            (
                "Drata collector not installed. The collector is "
                "part of the base evidentia-collectors install — "
                "if this fires, check the package install "
                "completed cleanly."
            ),
        ) from e

    body = payload or {}
    base_url = str(body.get("base_url") or "").strip() or "https://public-api.drata.com"
    target = http_target("drata", base_url, "base_url")
    block_private_ips = _block_private_ips(body, target, "base_url")
    max_vendors = _limit(body, "max_vendors") or 2000
    token_env = resolve_credential_env_name(body, "token_env", "DRATA_API_TOKEN", allowed_prefixes=("DRATA_",))
    api_token = os.environ.get(token_env)
    if not api_token:
        raise api_error(
            503,
            "credentials_missing",
            (
                f"Env var '{token_env}' is not set or is empty. "
                "Set it server-side before invoking this endpoint. "
                "The Drata token MUST NOT flow through the "
                "request body."
            ),
            env_var=token_env,
        )

    try:
        with DrataCollector(
            api_token=api_token,
            base_url=target.url,
            max_vendors=max_vendors,
            block_private_ips=block_private_ips,
        ) as collector:
            findings, manifest = collector.collect_v2()
    except DrataCollectorError as e:
        raise api_error(503, "upstream_error", str(e)) from e
    except Exception as e:
        logger.exception("Drata collector failed")
        raise api_error(
            500,
            "collector_failed",
            f"Drata collector failed: {e}",
        ) from e

    return answer(findings, manifest)


@router.post(
    "/collectors/bitsight/collect",
    dependencies=[require_role("read")],
    response_model=CollectBody,
    responses=collect_responses(
        {
            403: HOST_403,
            400: ("Invalid ``max_companies`` / ``rating_threshold`` body field (``error: invalid_field``)."),
            500: ("Unexpected collector failure (``error: collector_failed``)."),
            503: (
                "Collector not installed, token env var unset, or "
                "BitSight unreachable (``error: feature_unavailable`` "
                "/ ``error: credentials_missing`` / "
                "``error: upstream_error``)."
            ),
        }
    ),
)
def bitsight_collect(
    answer: CollectAnswer,
    payload: dict[str, Any] | None = None,
) -> CollectBody:
    """Run the BitSight portfolio collector (v0.7.9 P0.4 third slice).

    Request body (optional):

    - ``base_url``: override the BitSight API base URL.
    - ``max_companies``: pagination ceiling (default 2000).
    - ``rating_threshold``: integer 250-900; ratings below this
      emit a MEDIUM-severity finding (default 700).
    - ``token_env``: env var name (default ``BITSIGHT_API_TOKEN``).

    Auth: BitSight Personal API token. The collector wraps the
    token in HTTP Basic auth (token:empty-password) internally.
    The token MUST come from a server-side env var.

    Response: list of SecurityFinding objects covering BitSight
    portfolio inventory + per-company low-rating flag.

    Mappings: NIST 800-53 SR-2 / SR-3 / SR-6 + RA-3 / CA-7 (low
    rating); OCC Bulletin 2013-29 §III.A + §III.A.4; FRB SR 13-19
    §II + §II.D; FFIEC IT Examination Handbook Outsourcing §II.
    """
    try:
        from evidentia_collectors.bitsight import (
            BitSightCollector,
            BitSightCollectorError,
        )
    except ImportError as e:
        raise api_error(
            503,
            "feature_unavailable",
            ("BitSight collector not installed. The collector is part of the base evidentia-collectors install."),
        ) from e

    body = payload or {}
    base_url = str(body.get("base_url") or "").strip() or "https://api.bitsighttech.com"
    target = http_target("bitsight", base_url, "base_url")
    block_private_ips = _block_private_ips(body, target, "base_url")
    max_companies = _limit(body, "max_companies") or 2000
    rating_threshold = _limit(body, "rating_threshold", low=250, high=900) or 700
    token_env = resolve_credential_env_name(body, "token_env", "BITSIGHT_API_TOKEN", allowed_prefixes=("BITSIGHT_",))
    api_token = os.environ.get(token_env)
    if not api_token:
        raise api_error(
            503,
            "credentials_missing",
            (f"Env var '{token_env}' is not set or is empty. Set it server-side before invoking this endpoint."),
            env_var=token_env,
        )

    try:
        with BitSightCollector(
            api_token=api_token,
            base_url=target.url,
            max_companies=max_companies,
            low_rating_threshold=rating_threshold,
            block_private_ips=block_private_ips,
        ) as collector:
            findings, manifest = collector.collect_v2()
    except BitSightCollectorError as e:
        raise api_error(503, "upstream_error", str(e)) from e
    except Exception as e:
        logger.exception("BitSight collector failed")
        raise api_error(
            500,
            "collector_failed",
            f"BitSight collector failed: {e}",
        ) from e

    return answer(findings, manifest)


@router.post(
    "/collectors/securityscorecard/collect",
    dependencies=[require_role("read")],
    response_model=CollectBody,
    responses=collect_responses(
        {
            403: HOST_403,
            400: (
                "Invalid ``portfolio_id`` / ``max_companies`` / "
                "``score_threshold`` body field "
                "(``error: invalid_field``)."
            ),
            500: ("Unexpected collector failure (``error: collector_failed``)."),
            503: (
                "Collector not installed, token env var unset, or "
                "SecurityScorecard unreachable "
                "(``error: feature_unavailable`` / "
                "``error: credentials_missing`` / "
                "``error: upstream_error``)."
            ),
        }
    ),
)
def securityscorecard_collect(
    answer: CollectAnswer,
    payload: dict[str, Any] | None = None,
) -> CollectBody:
    """Run the SecurityScorecard portfolio collector
    (v0.7.9 P0.4 fourth slice).

    Request body (optional):

    - ``portfolio_id``: SSC portfolio identifier. If omitted,
      the collector lists portfolios + uses the first available.
    - ``base_url``: override the SSC API base URL.
    - ``max_companies``: pagination ceiling (default 2000).
    - ``score_threshold``: integer 0-100; scores below this
      emit a MEDIUM-severity finding (default 70).
    - ``token_env``: env var name (default
      ``SECURITYSCORECARD_API_TOKEN``).

    Auth: SSC API token passed as
    ``Authorization: Token <value>`` (NOT Bearer or Basic).
    The collector handles header construction internally. The
    token MUST come from a server-side env var.

    Response: list of SecurityFinding objects covering SSC
    portfolio inventory + per-company low-score flag.

    Mappings: NIST 800-53 SR-2 / SR-3 / SR-6 + RA-3 / CA-7
    (low score); OCC Bulletin 2013-29 §III.A + §III.A.4; FRB
    SR 13-19 §II + §II.D; FFIEC IT Examination Handbook
    Outsourcing §II.
    """
    try:
        from evidentia_collectors.securityscorecard import (
            SecurityScorecardCollector,
            SecurityScorecardCollectorError,
        )
    except ImportError as e:
        raise api_error(
            503,
            "feature_unavailable",
            (
                "SecurityScorecard collector not installed. The "
                "collector is part of the base evidentia-collectors "
                "install."
            ),
        ) from e

    body = payload or {}
    portfolio_id = body.get("portfolio_id")
    portfolio_id_str: str | None = str(portfolio_id).strip() if portfolio_id else None
    # v0.7.12 P0.6 / CodeQL #92 closure: early-fail at the REST
    # boundary with 400 if portfolio_id contains characters that
    # could path-traverse the SSC API URL. The collector itself
    # also validates (defense-in-depth) but a 400 here gives the
    # caller a more specific error than the collector's 503.
    if portfolio_id_str is not None:
        from evidentia_collectors.securityscorecard import (
            SecurityScorecardInvalidPortfolioIdError,
            _validate_portfolio_id_shape,
        )

        try:
            _validate_portfolio_id_shape(portfolio_id_str)
        except SecurityScorecardInvalidPortfolioIdError as e:
            raise api_error(400, "invalid_field", str(e), field="portfolio_id") from e
    base_url = str(body.get("base_url") or "").strip() or "https://api.securityscorecard.io"
    target = http_target("securityscorecard", base_url, "base_url")
    block_private_ips = _block_private_ips(body, target, "base_url")
    max_companies = _limit(body, "max_companies") or 2000
    score_threshold = _limit(body, "score_threshold", low=0, high=100)
    if score_threshold is None:
        score_threshold = 70
    token_env = resolve_credential_env_name(
        body, "token_env", "SECURITYSCORECARD_API_TOKEN", allowed_prefixes=("SECURITYSCORECARD_",)
    )
    api_token = os.environ.get(token_env)
    if not api_token:
        raise api_error(
            503,
            "credentials_missing",
            (f"Env var '{token_env}' is not set or is empty. Set it server-side before invoking this endpoint."),
            env_var=token_env,
        )

    try:
        with SecurityScorecardCollector(
            api_token=api_token,
            portfolio_id=portfolio_id_str,
            base_url=target.url,
            max_companies=max_companies,
            low_score_threshold=score_threshold,
            block_private_ips=block_private_ips,
        ) as collector:
            findings, manifest = collector.collect_v2()
    except SecurityScorecardCollectorError as e:
        raise api_error(503, "upstream_error", str(e)) from e
    except Exception as e:
        logger.exception("SecurityScorecard collector failed")
        raise api_error(
            500,
            "collector_failed",
            f"SecurityScorecard collector failed: {e}",
        ) from e

    return answer(findings, manifest)


# v0.10.12 ─────────────────────────────────────────────────────────────────


@router.post(
    "/collectors/ocsf/collect",
    dependencies=[require_role("read")],
    response_model=list[SecurityFinding],
    responses=error_responses(
        {
            403: HOST_403,
            400: (
                "Bad content / URL — missing or conflicting input "
                "mode, malformed OCSF, non-HTTPS URL, SSRF refusal, "
                "fetch failure (``error: invalid_body``)."
            ),
            503: ("Optional ``ocsf`` extra not installed (``error: feature_unavailable``)."),
        }
    ),
)
def ocsf_collect(payload: dict[str, Any]) -> list[SecurityFinding]:
    """Ingest OCSF Compliance / Detection Finding JSON (v0.10.12).

    Mirrors the ``evidentia collect ocsf`` CLI verb. Two mutually-
    exclusive input modes:

    - ``content``: inline OCSF JSON — either a single OCSF finding
      object or a JSON list of them. Local-only, no network.
    - ``url``: an ``https://`` URL the OCSF JSON is fetched from.

    Optional:

    - ``block_private_ips``: bool (default True). URL mode only.
      SECURE-BY-DEFAULT (threat-model T2) — the URL's host is
      pre-resolved through the shared SSRF chokepoint
      (:func:`evidentia_core.network_guard.enforce_public_host`, via
      :func:`evidentia_collectors.ocsf.collect_ocsf_url`) and refused
      if it resolves to a private / loopback / link-local / metadata /
      multicast / reserved address BEFORE any socket opens. Callers
      ingesting from a trusted internal endpoint must explicitly send
      ``{"block_private_ips": false}``, and the operator must have listed
      that host in ``EVIDENTIA_COLLECTOR_ALLOWED_HOSTS``.

    NO credentials: OCSF ingest is file/URL only — the request body
    NEVER carries a secret. Third-party OCSF input is trust-boundary
    aware (``trust_unmapped=False``) so a forged ``unmapped`` block
    cannot control Evidentia-native fields.

    Returns the ingested ``list[SecurityFinding]``. 400 on bad content
    / URL (malformed JSON, unsupported class_uid, non-HTTPS URL, SSRF
    refusal, fetch failure); 503 if the optional ``ocsf`` extra isn't
    installed (mirrors the aws/github import-guard pattern).
    """
    try:
        from evidentia_collectors.ocsf import (
            OCSFIngestError,
            collect_ocsf_url,
        )
        from evidentia_collectors.ocsf.collector import _convert_ocsf_payload
    except ImportError as e:
        raise api_error(
            503,
            "feature_unavailable",
            ("OCSF ingestion needs the optional ocsf extra. Run `pip install 'evidentia-core[ocsf]'`."),
        ) from e

    has_content = "content" in payload and payload.get("content") is not None
    url = payload.get("url") if isinstance(payload.get("url"), str) else None

    if not has_content and not url:
        raise api_error(
            400,
            "invalid_body",
            "Request body must include either 'content' or 'url'.",
        )
    if has_content and url:
        raise api_error(
            400,
            "invalid_body",
            "Provide exactly one of 'content' or 'url', not both.",
        )

    try:
        if has_content:
            # Inline mode is local-only — serialize the supplied OCSF JSON
            # and run it through the same dispatch path as file mode.
            raw = json.dumps(payload["content"])
            findings = _convert_ocsf_payload(raw, source="inline content")
        else:
            assert url is not None  # narrowed by the guards above
            # URL mode routes through the collector's SSRF-guarded fetch —
            # the host is resolved + refused via the shared network_guard
            # chokepoint BEFORE any socket opens. An explicit `false` opts
            # out of that for a host that the operator listed.
            block_private_ips = payload.get("block_private_ips", True) is not False
            if not block_private_ips:
                target = http_target("ocsf", url, "url")
                require_listed(target, "url")
                url = target.url
            findings = collect_ocsf_url(url, block_private_ips=block_private_ips)
    except OCSFIngestError as e:
        raise api_error(400, "invalid_body", str(e)) from e
    except RecursionError as e:
        # Python stops writing nested JSON at a lower depth than reading it.
        raise api_error(400, "invalid_body", "The OCSF JSON is nested too deeply.") from e

    return findings


class NessusEvidenceResult(BaseModel):
    """The ``evidence`` block of :class:`NessusCollectResponse`."""

    lineage_id: str
    saved: bool
    collected_at: datetime


class NessusCollectResponse(BaseModel):
    """Response body of ``POST /collectors/nessus/collect``."""

    findings: list[SecurityFinding]
    manifest: CollectionManifest
    evidence: NessusEvidenceResult


@router.post(
    "/collectors/nessus/collect",
    dependencies=[require_role("write")],
    response_model=NessusCollectResponse,
    responses=error_responses(
        {
            403: "Write permission denied (``error: rbac_denied``).",
            400: (
                "Missing/non-string ``content``, malformed XML, a refused "
                "entity construct, wrong root element, oversized content "
                "(over 50 MB), an unknown ``cadence_slug``, or an invalid "
                "``plugin_output_max_chars`` (``error: invalid_body``)."
            ),
            503: (
                f"Optional ``scan`` extra not installed (``error: feature_unavailable``), or: {EVIDENCE_STORE_MODE_503}"
            ),
        }
    ),
)
def nessus_collect(payload: dict[str, Any]) -> NessusCollectResponse:
    """Ingest a Nessus v2 XML scan export (v0.13 V13-05).

    Mirrors the ``evidentia collect nessus`` CLI verb. Request body:

    - ``content`` (required): the ``<NessusClientData_v2>`` XML text.
      No path and no URL: the server never reads a client-named file;
      this is a text-upload ingest only.
    - ``cadence_slug`` (optional): defaults to ``fedramp-conmon-scans``.
      Must name a registered cadence.
    - ``save_evidence`` (optional): bool, default True. Persists the
      scan-report ``EvidenceArtifact`` to the server's own configured
      evidence store
      (:func:`evidentia_core.evidence_store.get_evidence_store_dir`).
    - ``plugin_output_max_chars`` (optional): int, 0 or more, default 4000.

    NO credentials: file/text ingest only, mirroring the OCSF inline-
    ``content`` mode's trust posture. Third-party XML is parsed with
    ``defusedxml``: entity expansion and external references are
    refused before any element is read.
    """
    try:
        from evidentia_collectors.nessus import (
            NessusIngestError,
            collect_nessus_text,
        )
    except ImportError as e:
        raise api_error(
            503,
            "feature_unavailable",
            ("Nessus ingestion needs the optional scan extra. Run `pip install 'evidentia-collectors[scan]'`."),
        ) from e

    content = payload.get("content")
    if not isinstance(content, str) or not content.strip():
        raise api_error(
            400,
            "invalid_body",
            "Request body must include 'content' (the Nessus XML text).",
            field="content",
        )

    raw_cadence_slug = payload.get("cadence_slug")
    if raw_cadence_slug is not None and not isinstance(raw_cadence_slug, str):
        raise api_error(
            400,
            "invalid_body",
            f"cadence_slug must be a string; got {raw_cadence_slug!r}",
            field="cadence_slug",
        )
    cadence_slug = raw_cadence_slug or "fedramp-conmon-scans"
    if get_cadence(cadence_slug) is None:
        raise api_error(
            400,
            "invalid_body",
            f"Unknown cadence slug: {cadence_slug!r}. See GET /api/conmon/cadences.",
            field="cadence_slug",
        )

    plugin_output_max_chars = _limit(payload, "plugin_output_max_chars", low=0, high=None, error="invalid_body")
    if plugin_output_max_chars is None:
        plugin_output_max_chars = 4000

    save_evidence_flag = payload.get("save_evidence", True) is not False

    try:
        findings, manifest, artifact = collect_nessus_text(
            content,
            source_name="inline content",
            cadence_slug=cadence_slug,
            plugin_output_max_chars=plugin_output_max_chars,
        )
    except NessusIngestError as e:
        raise api_error(400, "invalid_body", str(e)) from e

    saved = False
    if save_evidence_flag:
        save_evidence(artifact, get_evidence_store_dir())
        saved = True
        note(lineage_id=artifact.effective_lineage_id, result=None if manifest.is_complete else Result.INCOMPLETE)
    else:
        nothing_to_record()

    return NessusCollectResponse(
        findings=findings,
        manifest=manifest,
        evidence=NessusEvidenceResult(
            lineage_id=artifact.effective_lineage_id,
            saved=saved,
            collected_at=artifact.collected_at,
        ),
    )


class GreenboneEvidenceResult(BaseModel):
    """The ``evidence`` block of :class:`GreenboneCollectResponse`."""

    lineage_id: str
    saved: bool
    collected_at: datetime


class GreenboneCollectResponse(BaseModel):
    """Response body of ``POST /collectors/greenbone/collect``."""

    findings: list[SecurityFinding]
    manifest: CollectionManifest
    evidence: GreenboneEvidenceResult


@router.post(
    "/collectors/greenbone/collect",
    dependencies=[require_role("write")],
    response_model=GreenboneCollectResponse,
    responses=error_responses(
        {
            403: "Write permission denied (``error: rbac_denied``).",
            400: (
                "Missing/non-string ``content``, malformed XML, a refused "
                "entity construct, wrong root element, oversized content "
                "(over 50 MB), an unknown ``cadence_slug``, or an invalid "
                "``description_max_chars`` (``error: invalid_body``)."
            ),
            503: (
                f"Optional ``scan`` extra not installed (``error: feature_unavailable``), or: {EVIDENCE_STORE_MODE_503}"
            ),
        }
    ),
)
def greenbone_collect(payload: dict[str, Any]) -> GreenboneCollectResponse:
    """Ingest a Greenbone GMP report XML export (v0.13 V13-05).

    Mirrors the ``evidentia collect greenbone`` CLI verb. Request body:

    - ``content`` (required): the GMP ``<report>`` XML text (either the
      wrapping document or a bare inner ``<report>``).
      No path and no URL: the server never reads a client-named file.
      This is a text-upload ingest only.
    - ``cadence_slug`` (optional): defaults to ``fedramp-conmon-scans``.
      Must name a registered cadence.
    - ``save_evidence`` (optional): bool, default True. Persists the
      scan-report ``EvidenceArtifact`` to the server's own configured
      evidence store
      (:func:`evidentia_core.evidence_store.get_evidence_store_dir`).
    - ``description_max_chars`` (optional): int, 0 or more, default 4000.

    NO credentials: file/text ingest only, mirroring the OCSF inline-
    ``content`` mode's trust posture. Third-party XML is parsed with
    ``defusedxml``; entity expansion and external references are
    refused before any element is read.
    """
    try:
        from evidentia_collectors.greenbone import (
            GreenboneIngestError,
            collect_greenbone_text,
        )
    except ImportError as e:
        raise api_error(
            503,
            "feature_unavailable",
            ("Greenbone ingestion needs the optional scan extra. Run `pip install 'evidentia-collectors[scan]'`."),
        ) from e

    content = payload.get("content")
    if not isinstance(content, str) or not content.strip():
        raise api_error(
            400,
            "invalid_body",
            "Request body must include 'content' (the Greenbone report XML text).",
            field="content",
        )

    raw_cadence_slug = payload.get("cadence_slug")
    if raw_cadence_slug is not None and not isinstance(raw_cadence_slug, str):
        raise api_error(
            400,
            "invalid_body",
            f"cadence_slug must be a string; got {raw_cadence_slug!r}",
            field="cadence_slug",
        )
    cadence_slug = raw_cadence_slug or "fedramp-conmon-scans"
    if get_cadence(cadence_slug) is None:
        raise api_error(
            400,
            "invalid_body",
            f"Unknown cadence slug: {cadence_slug!r}. See GET /api/conmon/cadences.",
            field="cadence_slug",
        )

    description_max_chars = _limit(payload, "description_max_chars", low=0, high=None, error="invalid_body")
    if description_max_chars is None:
        description_max_chars = 4000

    save_evidence_flag = payload.get("save_evidence", True) is not False

    try:
        findings, manifest, artifact = collect_greenbone_text(
            content,
            source_name="inline content",
            cadence_slug=cadence_slug,
            description_max_chars=description_max_chars,
        )
    except GreenboneIngestError as e:
        raise api_error(400, "invalid_body", str(e)) from e

    saved = False
    if save_evidence_flag:
        save_evidence(artifact, get_evidence_store_dir())
        saved = True
        note(lineage_id=artifact.effective_lineage_id, result=None if manifest.is_complete else Result.INCOMPLETE)
    else:
        nothing_to_record()

    return GreenboneCollectResponse(
        findings=findings,
        manifest=manifest,
        evidence=GreenboneEvidenceResult(
            lineage_id=artifact.effective_lineage_id,
            saved=saved,
            collected_at=artifact.collected_at,
        ),
    )


@router.post(
    "/collectors/convert",
    dependencies=[require_role("read")],
    response_model=list[dict[str, Any]],
    responses=error_responses(
        {
            403: "Read permission denied (``error: rbac_denied``).",
            400: (
                "Missing ``content``, unsupported ``to_format``, or "
                "invalid findings (``error: missing_field`` / "
                "``error: unsupported_format`` / "
                "``error: invalid_body``)."
            ),
            503: ("Optional ``ocsf`` extra not installed (``error: feature_unavailable``)."),
        }
    ),
)
def collect_convert(payload: dict[str, Any]) -> list[dict[str, Any]]:
    """Convert a findings document between formats (v0.10.12).

    Mirrors the ``evidentia collect convert`` CLI verb — LOCAL ONLY, no
    network, no credentials.

    Request body (required):

    - ``content``: the input findings — either a single SecurityFinding
      object or a JSON list of them (as produced by any
      ``evidentia collect ...`` command / collect endpoint).
    - ``to_format``: output format. Currently only ``ocsf`` (OCSF
      Compliance Finding bundle) is supported.

    Returns the converted output (a list of OCSF Compliance Finding
    dicts). 400 on bad input (missing/invalid content, unsupported
    format).
    """
    to_format = str(payload.get("to_format") or "ocsf").strip() or "ocsf"
    if to_format != "ocsf":
        raise api_error(
            400,
            "unsupported_format",
            (f"Unsupported to_format {to_format!r}. v0.10.12 supports only 'ocsf'."),
            format=to_format,
        )

    if "content" not in payload or payload.get("content") is None:
        raise api_error(
            400,
            "missing_field",
            "Request body must include 'content'.",
            field="content",
        )

    try:
        from evidentia_core.ocsf import OCSFMappingError, finding_to_ocsf
    except ImportError as e:
        raise api_error(
            503,
            "feature_unavailable",
            ("OCSF conversion needs the optional ocsf extra. Run `pip install 'evidentia-core[ocsf]'`."),
        ) from e

    raw_content = payload["content"]
    items = raw_content if isinstance(raw_content, list) else [raw_content]

    try:
        findings = [SecurityFinding.model_validate(item) for item in items]
    except ValidationError as e:
        raise api_error(
            400,
            "invalid_body",
            f"Invalid SecurityFinding in 'content': {e}",
        ) from e

    try:
        bundle = [finding_to_ocsf(f) for f in findings]
    except OCSFMappingError as e:
        raise api_error(400, "invalid_body", str(e)) from e

    return bundle


def _status_modules_importable(*module_names: str) -> bool:
    """Check legacy status importability without classifying import failures."""
    for module_name in module_names:
        try:
            __import__(module_name, globals(), None, (), 0)
        except ImportError:
            return False
    return True


def _snowflake_installed() -> bool:
    """Ask the collector, which also refuses a driver that its DNS-rebind pin does not cover."""
    if not _status_modules_importable("evidentia_collectors.snowflake"):
        return False
    from evidentia_collectors.snowflake.collector import SnowflakeCollectorError, _import_driver

    try:
        _import_driver()
    except SnowflakeCollectorError:
        return False
    return True


@router.get("/collectors/status")
def collectors_status() -> dict[str, Any]:
    """Report which collectors are installed + which credentials are set.

    Never returns token values — only ``configured: bool`` + the env var
    name the token was sourced from.
    """
    from evidentia_api.routers import release_cadence

    # These legacy status flags mean importable, not proven genuine feature absence.
    aws_installed = _status_modules_importable("evidentia_collectors.aws", "boto3")
    github_installed = _status_modules_importable("evidentia_collectors.github")
    okta_installed = _status_modules_importable("evidentia_collectors.okta")
    google_workspace_installed = _status_modules_importable("evidentia_collectors.google_workspace")
    mysql_installed = _status_modules_importable("evidentia_collectors.sql.mysql", "pymysql")
    postgres_installed = _status_modules_importable("evidentia_collectors.sql.postgres", "psycopg")
    sqlite_installed = _status_modules_importable("evidentia_collectors.sql.sqlite")
    mssql_installed = _status_modules_importable("evidentia_collectors.sql.mssql", "pyodbc")
    oracle_installed = _status_modules_importable("evidentia_collectors.sql.oracle", "oracledb")
    databricks_installed = _status_modules_importable("evidentia_collectors.databricks", "databricks.sdk")
    snowflake_installed = _snowflake_installed()
    vanta_installed = _status_modules_importable("evidentia_collectors.vanta")
    drata_installed = _status_modules_importable("evidentia_collectors.drata")
    bitsight_installed = _status_modules_importable("evidentia_collectors.bitsight")
    securityscorecard_installed = _status_modules_importable("evidentia_collectors.securityscorecard")
    nessus_installed = _status_modules_importable("evidentia_collectors.nessus")
    greenbone_installed = _status_modules_importable("evidentia_collectors.greenbone")

    return {
        "aws": {
            "installed": aws_installed,
            "credentials_hint": ("boto3 standard chain (env / ~/.aws / instance profile)"),
        },
        "github": {
            "installed": github_installed,
            "token_configured": bool(os.environ.get("GITHUB_TOKEN")),
            "token_source": "env:GITHUB_TOKEN" if os.environ.get("GITHUB_TOKEN") else None,
        },
        "okta": {
            "installed": okta_installed,
            "token_configured": bool(os.environ.get("OKTA_API_TOKEN")),
            "token_source": ("env:OKTA_API_TOKEN" if os.environ.get("OKTA_API_TOKEN") else None),
        },
        "entra-m365": {
            "installed": _ENTRA_M365_AVAILABLE,
            **(
                EntraM365Collector._configuration_status()
                if _ENTRA_M365_AVAILABLE
                else {
                    "configured": False,
                    "primary_token_configured": False,
                    "retention_token_configured": False,
                    "primary_auth_mode_valid": False,
                    "live_validated": False,
                    "credential_identity_verified": False,
                }
            ),
        },
        "retention": storage_retention.configuration_status(),
        "enterprise_retention": enterprise_retention.configuration_status(),
        "registry": registry.configuration_status(),
        "incident_clock": incident_clock.configuration_status(),
        "release_cadence": release_cadence.configuration_status(),
        "google-workspace": {
            "installed": google_workspace_installed,
            "credentials_hint": (
                "Pre-minted Google Workspace OAuth 2.0 access token "
                "carrying admin.directory.user.readonly, plus "
                "admin.reports.audit.readonly when login_window_days is "
                "greater than 0. Set the token via the "
                "GOOGLE_WORKSPACE_ACCESS_TOKEN env var (or override with "
                "token_env in the request body). The collector NEVER "
                "accepts a token via the request body."
            ),
            "default_token_env_configured": bool(os.environ.get("GOOGLE_WORKSPACE_ACCESS_TOKEN")),
        },
        "postgres": {
            "installed": postgres_installed,
            "credentials_hint": (
                "Connection URI WITHOUT embedded password; pass password via "
                "EVIDENTIA_POSTGRES_PASSWORD env var (or override with "
                "password_env in the request body)."
            ),
            "default_password_env_configured": bool(os.environ.get("EVIDENTIA_POSTGRES_PASSWORD")),
        },
        "mysql": {
            "installed": mysql_installed,
            "credentials_hint": (
                "Connection URI WITHOUT embedded password; pass password via "
                "EVIDENTIA_MYSQL_PASSWORD env var (or override with "
                "password_env in the request body)."
            ),
            "default_password_env_configured": bool(os.environ.get("EVIDENTIA_MYSQL_PASSWORD")),
        },
        "sqlite": {
            "installed": sqlite_installed,
            "credentials_hint": (
                "No password — SQLite has no built-in user system. "
                "Pass database_path in the request body; the API process "
                "must already be able to read the file."
            ),
        },
        "mssql": {
            "installed": mssql_installed,
            "credentials_hint": (
                "Connection URI WITHOUT embedded password; pass password via "
                "EVIDENTIA_MSSQL_PASSWORD env var (or override with "
                "password_env in the request body). Requires Microsoft "
                "ODBC Driver 18 at OS level."
            ),
            "default_password_env_configured": bool(os.environ.get("EVIDENTIA_MSSQL_PASSWORD")),
        },
        "oracle": {
            "installed": oracle_installed,
            "credentials_hint": (
                "Connection URI (oracle://user@host:1521/service_name) "
                "WITHOUT embedded password; pass password via "
                "EVIDENTIA_ORACLE_PASSWORD env var. Uses oracledb thin "
                "mode (no Oracle Client install required)."
            ),
            "default_password_env_configured": bool(os.environ.get("EVIDENTIA_ORACLE_PASSWORD")),
        },
        "databricks": {
            "installed": databricks_installed,
            "credentials_hint": (
                "Auth via Databricks SDK unified-auth resolver. "
                "Set DATABRICKS_TOKEN (PAT), or DATABRICKS_CLIENT_ID + "
                "DATABRICKS_CLIENT_SECRET (OAuth M2M), or rely on Azure "
                "AD / AWS IAM / .databrickscfg. The collector NEVER "
                "accepts a token via the request body."
            ),
            "default_token_env_configured": bool(os.environ.get("DATABRICKS_TOKEN")),
            "oauth_m2m_configured": bool(
                os.environ.get("DATABRICKS_CLIENT_ID") and os.environ.get("DATABRICKS_CLIENT_SECRET")
            ),
        },
        "snowflake": {
            "installed": snowflake_installed,
            "credentials_hint": (
                "Pass account + user in the request body; password "
                "is sourced server-side from the env var named via "
                "password_env (default SNOWFLAKE_PASSWORD). For "
                "production, prefer key-pair auth via "
                "private_key_path, a file in the folder that "
                "EVIDENTIA_COLLECTOR_KEY_DIR names. The collector NEVER accepts a "
                "plaintext password via the request body."
            ),
            "default_password_env_configured": bool(os.environ.get("SNOWFLAKE_PASSWORD")),
        },
        "vanta": {
            "installed": vanta_installed,
            "credentials_hint": (
                "Vanta Personal Access Token (developer / scripting) "
                "OR OAuth 2.0 client-credentials access token, "
                "scoped to vendors:read. Set the token via the "
                "VANTA_API_TOKEN env var (or override with token_env "
                "in the request body). The collector NEVER accepts "
                "a token via the request body."
            ),
            "default_token_env_configured": bool(os.environ.get("VANTA_API_TOKEN")),
        },
        "drata": {
            "installed": drata_installed,
            "credentials_hint": (
                "Drata Personal API token with read-only vendor-"
                "inventory scope. Set the token via the "
                "DRATA_API_TOKEN env var (or override with token_env "
                "in the request body). The collector NEVER accepts "
                "a token via the request body."
            ),
            "default_token_env_configured": bool(os.environ.get("DRATA_API_TOKEN")),
        },
        "bitsight": {
            "installed": bitsight_installed,
            "credentials_hint": (
                "BitSight API token (Enterprise subscription "
                "required). The collector wraps the token in HTTP "
                "Basic auth (token:empty-password) internally. "
                "Set the token via the BITSIGHT_API_TOKEN env var. "
                "The collector NEVER accepts a token via the "
                "request body."
            ),
            "default_token_env_configured": bool(os.environ.get("BITSIGHT_API_TOKEN")),
        },
        "securityscorecard": {
            "installed": securityscorecard_installed,
            "credentials_hint": (
                "SecurityScorecard API token (paid subscription "
                "required). Passed via Authorization: Token "
                "<value> headers. Set the token via the "
                "SECURITYSCORECARD_API_TOKEN env var. The "
                "collector NEVER accepts a token via the request "
                "body. Optional portfolio_id selects a specific "
                "portfolio; if omitted, the first available is used."
            ),
            "default_token_env_configured": bool(os.environ.get("SECURITYSCORECARD_API_TOKEN")),
        },
        "nessus": {
            "installed": nessus_installed,
            "credentials_hint": (
                "No credentials: file/text ingest only. POST the "
                "<NessusClientData_v2> XML export as 'content'; the "
                "server never reads a client-named file path."
            ),
        },
        "greenbone": {
            "installed": greenbone_installed,
            "credentials_hint": (
                "No credentials: file/text ingest only. POST the GMP "
                "<report> XML export (wrapped or bare inner form) as "
                "'content'; the server never reads a client-named file path."
            ),
        },
    }
