"""Structured HTTP error convention for the Evidentia REST API.

Every deliberate ``HTTPException`` raised by an Evidentia router
carries a machine-readable ``detail`` object (2026-07-06 error-shape
convergence; generalizes the v0.9.5 ``rbac_denied`` 403 and the
2026-07-06 DAST follow-up ``unknown_tier`` 400)::

    {"detail": {"error": "<snake_case_key>", ..., "message": "<human text>"}}

``error`` is a stable snake_case key clients can dispatch on;
``message`` is the human-readable explanation (the pre-convergence
bare-string text lives here verbatim). Site-specific context fields
sit between them (e.g. ``next_version`` on WORM 409s, ``valid`` on
enum-filter 400s).

Relationship to the v0.7.8 F-V08-DAST-3 invariant: the status-code
normalization is UNCHANGED — manual body-content validation normalizes
to 400 in most routers, invalid-id-shape normalizes per-router to
400/404. The documented exception is the F-V1012-S4-1 per-router
convention (model_risk/tprm/poam/governance), which raises a manual
422 for save-time domain/id failures instead of 400. Only the
``detail`` payload evolved from a bare string to the structured object
above; FastAPI/Pydantic request-validation 422s keep their array-shape
``detail``, so the manual-vs-automatic discrimination still holds
(object vs array) — and where both a manual and an automatic 422 can
occur on the same route, ``error_responses()`` documents the union of
both shapes (see its docstring).

Error-key registry (keep this the single source of truth — reuse an
existing key before minting a new one):

===========================  ==========================================
Key                          Meaning (typical status)
===========================  ==========================================
``invalid_id``               Malformed resource identifier (400)
``not_found``                Resource does not exist (404)
``unknown_<field>``          Enum/filter value outside the valid set
                             (400); context: ``<field>``, ``valid``
``missing_field``            Required body key absent (400); context:
                             ``field``
``invalid_field``            Body/query field present but invalid
                             (400); context: ``field``
``invalid_body``             Body-level semantic/domain validation
                             failure (400, or manual 422)
``invalid_window``           A window's ``until`` precedes its
                             ``since`` (400); context: ``since``,
                             ``until``
``unsupported_format``       Requested format not supported (400);
                             context: ``format``, ``supported``
``idempotency_key_conflict`` Idempotency-key reuse with a different
                             body (409)
``already_exists``           Duplicate creation without an explicit
                             force/overwrite flag (400), or with the
                             ID of a stored record (409)
``worm_violation``           Evidence WORM version collision (409);
                             context: ``lineage_id``,
                             ``attempted_version``, ``next_version``
``newer_schema_version``     A later version of Evidentia wrote the
                             stored data (409) or the data in the
                             request (400)
``catalog_manifest_invalid`` The manifest of imported catalogs is
                             damaged (503)
``store_locked``             Another program holds the lock of the store,
                             or the lock cannot be taken (503)
``verification_failed``      Signed-artifact verification failed (400)
``feature_unavailable``      Optional dependency/extra not installed,
                             subsystem not configured or its file
                             damaged (400/500/503)
``credentials_missing``      Server-side credential env var not set
                             (503); context: ``env_var``
``upstream_error``           Upstream service call failed (502/503)
``collector_failed``         Unexpected collector failure (500)
``internal_error``           Unexpected server-side failure (500)
``not_implemented``          Recognized but unimplemented mode (501)
``rate_limited``             Token-bucket throttle (429, middleware)
``authentication_required``  No accepted credential, and the caller is
                             not a local one (401, middleware)
``rbac_denied``              RBAC deny (403, middleware or dependency)
``cross_origin_refused``     A page of another site sent a request that
                             changes something with a credential that a
                             proxy or a login adds (403)
``not_allowed_by_operator``  The request names a host, a key file, an AWS
                             profile or a model that the operator of the
                             server has not allowed (403); context: ``field``,
                             ``setting`` (the environment variable that
                             allows it), ``example``
``actor_mismatch``           The request names somebody else than the
                             person who signed in (403); context:
                             ``field``, ``identity``
``payload_too_large``        Body or serialised document over the
                             route's documented size cap (413);
                             context: ``limit_bytes``
===========================  ==========================================

Usage::

    from evidentia_api.errors import api_error, error_responses

    @router.get(
        "/thing/{thing_id}",
        responses=error_responses(
            {404: "Unknown ``thing_id`` (``error: not_found``)."}
        ),
    )
    async def get_thing(thing_id: str) -> Thing:
        ...
        raise api_error(
            404,
            "not_found",
            f"Thing {thing_id!r} not found.",
            resource="thing",
        )

``error_responses`` attaches :class:`ErrorEnvelope` as the documented
response model, so the OpenAPI schema (and the generated UI types)
carry the shape — and schemathesis can hold every 4xx/5xx a route
deliberately raises to it (undocumented-status noise → contract).
"""

from __future__ import annotations

import logging
from collections.abc import Mapping
from typing import Any

from evidentia_core.catalogs.user_dir import UnreadableManifestError
from evidentia_core.evidence_store import EvidenceStoreModeError
from evidentia_core.record_files import StoreLockError
from evidentia_core.schema_version import newer_format_refusal
from fastapi import HTTPException, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, Field
from starlette.exceptions import HTTPException as StarletteHTTPException

logger = logging.getLogger(__name__)


class ErrorDetail(BaseModel):
    """Machine-readable ``detail`` payload of a deliberate 4xx/5xx.

    ``extra="allow"`` — sites attach context fields between ``error``
    and ``message`` (``next_version``, ``valid``, ``resource``, …).
    """

    model_config = ConfigDict(extra="allow")

    error: str = Field(
        description=(
            "Stable snake_case error key (see the registry in evidentia_api.errors). Clients dispatch on this."
        )
    )
    message: str = Field(description="Human-readable explanation of the failure.")


class ErrorEnvelope(BaseModel):
    """Wire shape of a deliberate error response: ``{"detail": {...}}``.

    FastAPI wraps ``HTTPException.detail`` under a top-level
    ``detail`` key; this model documents that envelope for OpenAPI
    ``responses`` declarations (via :func:`error_responses`).
    """

    model_config = ConfigDict(extra="forbid")

    detail: ErrorDetail


class AuthenticationRequired(BaseModel):
    """Wire shape of the 401 that ``AuthProviderMiddleware`` sends.

    ``reason`` and ``provider`` stand beside ``detail`` and not inside it, because clients read them
    there from before the envelope existed.
    """

    model_config = ConfigDict(extra="forbid")

    detail: ErrorDetail
    reason: str | None = Field(
        default=None,
        description="Why the AuthProvider refused the credential. Present only when one is configured.",
    )
    provider: str | None = Field(
        default=None,
        description="Name of the AuthProvider that refused. Present only when one is configured.",
    )


def authentication_required(*, provider: str | None = None, reason: str | None = None) -> dict[str, Any]:
    """Build the body of the 401, the same for every caller when no AuthProvider is configured."""
    body: dict[str, Any] = {
        "detail": {
            "error": "authentication_required",
            "message": (
                "This request needs a credential: send 'Authorization: Bearer <token>'. The operator sets "
                "the token with --auth-token-file or EVIDENTIA_API_AUTH_TOKEN_FILE."
            ),
        }
    }
    if provider is not None:
        body |= {"reason": reason, "provider": provider}
    return body


def cross_origin_refused() -> dict[str, Any]:
    """Build the body of the 403 for a page of another site that uses somebody's credential."""
    return {
        "detail": {
            "error": "cross_origin_refused",
            "message": (
                "This request comes from a page of another site and would change something, so the server refused "
                "it. A proxy in front of the server has to pass on the Host header of the browser, with its port. "
                "A program that is no browser should send neither an Origin nor a Sec-Fetch-Site header."
            ),
        }
    }


def api_error(
    status_code: int,
    error: str,
    message: str,
    *,
    headers: dict[str, str] | None = None,
    **context: Any,
) -> HTTPException:
    """Build an :class:`HTTPException` carrying the structured detail.

    Key order in the payload is ``error`` first, context fields in
    call order, ``message`` last — matching the ``rbac_denied`` /
    ``unknown_tier`` precedents. ``error`` / ``message`` cannot be
    shadowed by context (duplicate-keyword ``TypeError`` at the call
    site).

    Callers ``raise api_error(...)`` (optionally ``from exc``) — the
    helper does not raise.
    """
    detail: dict[str, Any] = {"error": error, **context, "message": message}
    return HTTPException(status_code=status_code, detail=detail, headers=headers)


def error_responses(
    by_status: Mapping[int, str],
) -> dict[int | str, dict[str, Any]]:
    """Build a route-decorator ``responses=`` dict for deliberate errors.

    Each entry documents the status with :class:`ErrorEnvelope` as the
    response model plus the supplied description. Descriptions should
    name the error key(s) the route raises for that status, e.g.
    ``"Unknown ``tier`` filter (``error: unknown_tier``)."``.

    422 is special-cased: on body-bearing routes, FastAPI's own
    request-validation 422 (``HTTPValidationError``, array-shape
    ``detail``) fires ahead of any route code whenever the body fails
    schema validation, while the F-V1012-S4-1 per-router convention
    (model_risk/tprm/poam/governance) also raises a *manual* 422
    (``ErrorEnvelope``, object-shape ``detail``) for save-time
    domain/id failures. FastAPI's explicit ``responses=`` entry
    replaces the auto-generated one rather than merging with it, so a
    plain ``{"model": ErrorEnvelope}`` entry would mis-advertise 422 as
    always object-shaped. Document the union of both shapes instead so
    the generated schema (and schemathesis / the UI's generated types)
    reflect what the route can actually return.
    """
    responses: dict[int | str, dict[str, Any]] = {}
    for status, description in by_status.items():
        if status == 422:
            responses[status] = {
                "description": description,
                "content": {
                    "application/json": {
                        "schema": {
                            "anyOf": [
                                {"$ref": "#/components/schemas/ErrorEnvelope"},
                                {"$ref": "#/components/schemas/HTTPValidationError"},
                            ]
                        }
                    }
                },
            }
        else:
            responses[status] = {
                "model": ErrorEnvelope,
                "description": description,
            }
    return responses


AUTHENTICATION_REQUIRED_401: dict[str, Any] = {
    "model": AuthenticationRequired,
    "description": (
        "The caller sent no accepted credential and is not a local caller "
        "(``error: authentication_required``). Carries a ``WWW-Authenticate`` header."
    ),
}
"""Shared ``responses`` entry for the 401 of ``AuthProviderMiddleware``."""

RBAC_DENIED_403 = (
    "The caller's role does not allow the action "
    "(``error: rbac_denied``). ``detail`` carries ``action`` + ``identity``."
)
"""Shared ``responses`` description for the 403 of ``require_role`` and ``AuthProviderMiddleware``."""

NEWER_FORMAT_409 = (
    "A later version of Evidentia wrote the stored data that the request needs "
    "(``error: newer_schema_version``). A list leaves such data out instead."
)
"""Shared ``responses`` description for the 409 of :func:`newer_format_handler`."""

DAMAGED_MANIFEST_503 = (
    "The manifest of imported catalogs is damaged (``error: catalog_manifest_invalid``), "
    "and the framework is not packaged or the manifest mentions it."
)
"""Shared ``responses`` description for the 503 of :func:`damaged_manifest_handler`."""

STORE_LOCKED_503 = (
    "Another program holds the lock of the store, or the lock cannot be taken "
    "(``error: store_locked``). Nothing in the store was changed."
)
"""Shared ``responses`` description for the 503 of :func:`store_lock_handler`."""

EVIDENCE_STORE_MODE_503 = (
    "The server cannot give new evidence the access that ``EVIDENTIA_EVIDENCE_STORE_MODE`` asks for "
    "(``error: feature_unavailable``). Nothing was saved."
)
"""Shared ``responses`` description for the 503 of :func:`evidence_store_mode_handler`."""

RATE_LIMITED_429 = "Per-client token-bucket throttle (``error: rate_limited``). Carries a ``Retry-After`` header."
"""Shared ``responses`` description for rate-limited paths."""

BODY_PARSE_ERROR_400 = (
    "Request body could not be decoded (e.g. invalid UTF-8) before "
    "route-level validation ran (``error: body_parse_error``)."
)
"""Shared ``responses`` description for the app-wide body-parse-error 400.

Route decorators on body-bearing operations should include this in
their ``error_responses()`` call alongside their own domain-specific
400s so the documented response set matches what FastAPI can actually
return (see :func:`body_parse_error_handler`).
"""


def _scrub_surrogates(value: Any) -> Any:
    """Replace lone surrogates so a validation detail can be rendered as UTF-8."""
    if isinstance(value, str):
        return value.encode("utf-8", "replace").decode("utf-8")
    if isinstance(value, dict):
        return {key: _scrub_surrogates(item) for key, item in value.items()}
    if isinstance(value, list | tuple):
        return [_scrub_surrogates(item) for item in value]
    return value


async def request_validation_error_handler(request: Request, exc: Exception) -> JSONResponse:
    """Render FastAPI's 422 even when the offending input holds a lone surrogate.

    The default handler echoes the rejected input inside ``detail``. A JSON
    body carrying the escape ``\\ud800`` decodes to a lone surrogate, pydantic
    rejects it, and the echo then failed to encode as UTF-8, so every
    pydantic-typed body route answered 500 (v0.13.0 review). The detail keeps
    FastAPI's array shape; only unencodable characters are replaced.
    """
    from fastapi.encoders import jsonable_encoder
    from fastapi.exceptions import RequestValidationError

    if not isinstance(exc, RequestValidationError):  # pragma: no cover - registration guarantees the type
        raise exc
    return JSONResponse(status_code=422, content={"detail": _scrub_surrogates(jsonable_encoder(exc.errors()))})


async def newer_format_handler(request: Request, exc: Exception) -> JSONResponse:
    """Answer 409 when a later version of Evidentia wrote the stored data.

    The app registers this for ``NewerFormatError`` and for the validation
    error of a model. A validation error with any other cause is raised again
    and stays a 500. The log names the file with its folder, the answer
    without it.
    """
    message = newer_format_refusal(exc, public=True)
    if message is None:
        raise exc
    logger.warning("%s %s: %s", request.method, request.url.path, newer_format_refusal(exc))
    return JSONResponse(status_code=409, content={"detail": {"error": "newer_schema_version", "message": message}})


async def damaged_manifest_handler(request: Request, exc: Exception) -> JSONResponse:
    """Answer 503 when the damaged manifest of imported catalogs leaves open which catalog is meant.

    The log names the file with its folder, the answer without it.
    """
    if not isinstance(exc, UnreadableManifestError):  # pragma: no cover - registration guarantees the type
        raise exc
    logger.warning("%s %s: %s", request.method, request.url.path, exc)
    detail = {"error": "catalog_manifest_invalid", "message": exc.public}
    return JSONResponse(status_code=503, content={"detail": detail})


async def store_lock_handler(request: Request, exc: Exception) -> JSONResponse:
    """Answer 503 when a change could not lock its store. The log names the folder, the answer does not."""
    if not isinstance(exc, StoreLockError):  # pragma: no cover - registration guarantees the type
        raise exc
    logger.warning("%s %s: %s", request.method, request.url.path, exc)
    return JSONResponse(status_code=503, content={"detail": {"error": "store_locked", "message": exc.public}})


async def evidence_store_mode_handler(request: Request, exc: Exception) -> JSONResponse:
    """Answer 503 when evidence cannot be saved with the access that the operator chose. The log has the reason."""
    if not isinstance(exc, EvidenceStoreModeError):  # pragma: no cover - registration guarantees the type
        raise exc
    logger.warning("%s %s: %s", request.method, request.url.path, exc)
    return JSONResponse(status_code=503, content={"detail": {"error": "feature_unavailable", "message": exc.public}})


def log_newer_format(error: BaseException) -> None:
    """Log the reason of a refusal when the answer has a closed list of codes."""
    if (refusal := newer_format_refusal(error)) is not None:
        logger.warning("%s", refusal)


def log_manifest_refusal(error: BaseException) -> None:
    """Log why the manifest of imported catalogs was refused, for the same kind of answer."""
    if isinstance(error, UnreadableManifestError):
        logger.warning("%s", error)
    else:
        log_newer_format(error)


def newer_request_data(what: str, **context: Any) -> HTTPException:
    """The 400 for data in the request that a later version of Evidentia wrote."""
    message = f"{what} has a schema_version that this version of Evidentia does not know. Upgrade Evidentia to read it."
    return api_error(400, "newer_schema_version", message, **context)


async def body_parse_error_handler(request: Request, exc: Exception) -> JSONResponse:
    """Normalize FastAPI's own body-decode 400 to the structured shape.

    2026-07-06 stateful-DAST finding (Step 4 of the H-2 deliverable):
    when a request body fails to decode (e.g. invalid UTF-8 bytes sent
    with a ``Content-Type: application/json`` header), FastAPI's routing
    layer raises a hardcoded ``HTTPException(400, "There was an error
    parsing the body")`` from its own ``except Exception`` catch-all in
    ``fastapi.routing`` — BEFORE any route code (or its documented
    ``responses=``) ever runs. That bare string violates the
    :class:`ErrorEnvelope` shape every OTHER deliberate 400 in this API
    carries, so schemathesis's ``response_schema_conformance`` check
    flagged it as a schema violation on ``PUT
    /api/ai-gov/systems/{system_id}`` (and it is reachable identically
    on every body-bearing route in the API — not specific to ai-gov).

    Registering a handler on ``starlette.exceptions.HTTPException``
    REPLACES FastAPI's own default handler app-wide (Starlette allows
    exactly one handler per exception class, keyed by exact class
    identity — NOT ``fastapi.HTTPException``, which is a subclass and
    would never match: the ``except Exception`` catch-all in
    ``fastapi/routing.py`` raises the STARLETTE base class directly,
    and FastAPI's own default handler is itself registered under that
    same base-class key per ``fastapi/applications.py``) — so every
    OTHER deliberate ``api_error(...)`` raise (a ``fastapi.HTTPException``,
    which IS an instance of the Starlette base class via inheritance)
    also flows through here. Non-matching exceptions are handled by
    delegating to ``fastapi.exception_handlers.http_exception_handler``
    (FastAPI's own default) rather than re-raising — re-raising here
    would escape Starlette's exception middleware entirely and crash
    the request instead of falling through to the default behavior.
    """
    if (
        isinstance(exc, StarletteHTTPException)
        and exc.status_code == 400
        and exc.detail == "There was an error parsing the body"
    ):
        return JSONResponse(
            status_code=400,
            content={
                "detail": {
                    "error": "body_parse_error",
                    "message": ("Request body could not be decoded (invalid encoding or malformed content)."),
                }
            },
        )
    # Not our target shape — delegate to FastAPI's own default
    # HTTPException handler so every other deliberate api_error(...)
    # raise (and any other HTTPException) behaves exactly as if this
    # handler were never registered.
    from fastapi.exception_handlers import (
        http_exception_handler as _default_http_exception_handler,
    )

    assert isinstance(exc, StarletteHTTPException)  # narrows for the call
    return await _default_http_exception_handler(request, exc)  # type: ignore[return-value]
