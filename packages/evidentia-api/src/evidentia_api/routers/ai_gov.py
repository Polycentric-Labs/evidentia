"""AI governance router — v0.9.3 P2.5; v0.10.12 mutation verbs.

REST surface for the v0.9.3 P2 AI governance work. Endpoints
under ``/api/ai-gov`` mirror the CLI verbs:

  - ``POST   /api/ai-gov/classify`` — one-shot classification
  - ``POST   /api/ai-gov/register`` — classify + persist
  - ``GET    /api/ai-gov/systems`` — list registered systems with
    optional ``?tier=`` filter
  - ``GET    /api/ai-gov/systems/{system_id}`` — get single entry
  - ``PUT    /api/ai-gov/systems/{system_id}`` — partial-update a
    registration (v0.10.12; mirrors ``ai-gov update``)
  - ``POST   /api/ai-gov/systems/{system_id}/retire`` — lifecycle
    retirement, entry preserved (v0.10.12; mirrors ``ai-gov retire``)
  - ``POST   /api/ai-gov/systems/{system_id}/categorize-fips`` — set
    FIPS 199 categorization (v0.10.12; mirrors ``ai-gov
    categorize-fips``)
  - ``POST   /api/ai-gov/systems/{system_id}/set-omb-impact`` — set
    legacy OMB M-24-10 impact category (v0.10.12; mirrors ``ai-gov
    set-omb-impact``; DEPRECATED — M-24-10 rescinded 2025-04-03)
  - ``POST   /api/ai-gov/systems/{system_id}/set-high-impact`` — set
    OMB M-25-21 high-impact determination (v0.10.12; mirrors ``ai-gov
    set-high-impact``)
  - ``POST   /api/ai-gov/systems/{system_id}/set-practice`` — record an
    OMB M-25-21 §4(b) minimum-practice status incl. CAIO waivers
    (v0.11; mirrors ``ai-gov set-practice``)
  - ``POST   /api/ai-gov/acquisitions`` + ``GET /api/ai-gov/acquisitions``
    + ``GET /api/ai-gov/acquisitions/{acquisition_id}`` +
    ``POST /api/ai-gov/acquisitions/{acquisition_id}/set-phase`` — OMB
    M-25-22 acquisition-lifecycle tracking (v0.11; mirrors ``ai-gov
    acquisition register|list|show|set-phase``)
  - ``DELETE /api/ai-gov/systems/{system_id}`` — remove entry

Auth posture: transport auth is applied at the app layer via
AuthProviderMiddleware. Since v0.13.0 (review decision D8) every
mutating verb carries an RBAC gate: ``write`` for register and the
v0.10.12 mutation verbs, ``admin`` for the hard delete, ``read`` for
classify. Without a policy file an authenticated caller passes all of
them, and a local caller, an editor by default, passes ``write`` but not
``admin`` (matches the governance router). The GET routes have no gate
of their own; the middleware asks for ``read`` in front of them.
"""

from __future__ import annotations

import hashlib
import json
from datetime import UTC, date, datetime, timedelta
from pathlib import Path
from typing import Annotated, Any

from evidentia_core.ai_governance import (
    AcquisitionPhase,
    AcquisitionPhaseRecord,
    AcquisitionPhaseStatus,
    AcquisitionProgressSummary,
    AIAcquisition,
    AIAcquisitionStore,
    AIRegistryStore,
    AISystemClassification,
    AISystemDescriptor,
    AISystemRegistryEntry,
    DeploymentStatus,
    EUAIActTier,
    FIPS199Categorization,
    FIPS199Impact,
    HighImpactBasis,
    HighImpactDetermination,
    MinimumPractice,
    MinimumPracticeRecord,
    OMBHighImpactAssessment,
    OMBImpactCategory,
    PracticeComplianceSummary,
    PracticeStatus,
    PracticeWaiver,
    acquisition_progress,
    classify,
    practice_compliance,
)
from evidentia_core.ai_governance.acquisition_store import (
    InvalidAcquisitionIdError,
)
from evidentia_core.ai_governance.registry_store import (
    InvalidAISystemIdError,
    get_ai_registry_dir,
)
from evidentia_core.audit import EventAction, EventOutcome, Result, get_logger, note
from evidentia_core.models.common import NON_BLANK_PATTERN
from evidentia_core.record_files import locked_store
from evidentia_core.schema_version import refuse_newer_format
from evidentia_core.security import atomic_write_text
from fastapi import APIRouter, Header, Query, Response
from fastapi import Path as FastAPIPath
from pydantic import BaseModel, ConfigDict, Field, ValidationError

from evidentia_api._listing import UNREADABLE_200, UNREADABLE_HEADER
from evidentia_api.deprecation import (
    DeprecationAwareRoute,
    successor_version,
)
from evidentia_api.errors import (
    BODY_PARSE_ERROR_400,
    RATE_LIMITED_429,
    RBAC_DENIED_403,
    STORE_LOCKED_503,
    api_error,
    error_responses,
)
from evidentia_api.rbac_dependency import require_role

# ``route_class`` makes the stock FastAPI ``deprecated=True`` flag
# drive wire behaviour as well as the OpenAPI document: routes marked
# deprecated gain the RFC 8594 ``Deprecation`` / ``Link`` response
# headers required by docs/deprecation-calendar.md. Non-deprecated
# routes are untouched.
router = APIRouter(route_class=DeprecationAwareRoute)
# v0.9.3 F-V93-Q2 review fix: REST surface emits audit events at
# parity with the CLI surface (cli/ai_gov.py). Auditors filtering on
# event.action:evidentia.ai_governance.* see both surfaces.
_log = get_logger("evidentia.api.ai_gov")


# ── request / response models ─────────────────────────────────────


_SYSTEM_ID_UUID_PATTERN = (
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}"
    r"-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
)

# Documentation-only non-blank pattern for the three request models whose
# whitespace-only rejection is the DOCUMENTED, tested 400 ``invalid_body``
# (the handlers catch the registry model's post-strip ValidationError).
# ``json_schema_extra`` publishes the constraint so a schema-driven client
# or fuzzer never sends a value the runtime rejects, without turning that
# 400 into an automatic 422 (the same reasoning as ``_SYSTEM_ID_PATH``
# below). Core models use ``NonBlankStr`` instead, where the 422 is the
# existing behaviour.
_NON_BLANK_SCHEMA: dict[str, Any] = {"pattern": NON_BLANK_PATTERN}
# For optional fields the pattern must sit INSIDE the string variant of the
# anyOf, where schema-driven clients read it; a Field-level json_schema_extra
# would land on the wrapper instead.
_OptionalNonBlank256 = Annotated[str, Field(min_length=1, max_length=256, json_schema_extra=_NON_BLANK_SCHEMA)]

_SYSTEM_ID_PATH = FastAPIPath(
    description="Registered AI system ID (UUID).",
    # 2026-07-06 stateful-DAST finding (H-2 Step 4): the path param was
    # undecorated ``str`` — any string is "positive data" per the
    # published schema, so schemathesis's positive_data_acceptance
    # check flagged the route's legitimate 400 (``invalid_id``, via
    # ``_validate_id_shape``'s ``UUID(system_id)`` parse) as rejecting
    # schema-valid data. ``json_schema_extra`` (NOT ``pattern=``,
    # which Pydantic would enforce as an ACTUAL request-validation
    # constraint, turning today's manual 400/404 into an automatic
    # 422 — a real behavior change this deliverable must not make)
    # documents the shape for schemathesis/the OpenAPI doc with zero
    # runtime effect, mirroring the docs-only json_schema_extra
    # pattern used elsewhere (EvidenceRef, UpdateSystemRequest). The
    # pattern mirrors the DOMINANT accepted shape (canonical hyphenated
    # UUID); it's narrower than ``uuid.UUID()`` itself (which also
    # accepts hyphen-less/URN/brace-wrapped forms) but that's fine —
    # the goal is to steer generation toward realistic positive
    # examples, not exhaustively enumerate every tolerated textual
    # form. Applied only to the three ops this DAST suite's OpenAPI
    # links target (GET/PUT/DELETE); the other system_id-bearing verbs
    # (retire/categorize-fips/set-omb-impact/set-high-impact) are out
    # of this deliverable's scope.
    json_schema_extra={"pattern": _SYSTEM_ID_UUID_PATTERN},
)


class RegisterRequest(BaseModel):
    # A documented valid example: seeds schemathesis's explicit phase so
    # the stateful DAST suite can reliably create a system (the complex
    # descriptor body is otherwise rarely generated valid) and then walk
    # the register -> get/put/delete lifecycle. Also improves the
    # generated OpenAPI docs / UI "try it out" defaults.
    model_config = ConfigDict(
        json_schema_extra={
            "examples": [
                {
                    "descriptor": {
                        "name": "resume-screener",
                        "purpose": "Score job applicants for interview shortlisting",
                    },
                    "provider": "acme-corp",
                    "owner": "risk-team",
                    "deployment_status": "production",
                }
            ]
        }
    )

    descriptor: AISystemDescriptor
    provider: str = Field(min_length=1, max_length=256, json_schema_extra=_NON_BLANK_SCHEMA)
    owner: str = Field(min_length=1, max_length=256, json_schema_extra=_NON_BLANK_SCHEMA)
    deployment_status: DeploymentStatus = Field(default=DeploymentStatus.PROPOSED)


# ── idempotency (v0.9.4 P1.3 + v0.9.4 Step 5.A F-V94-Q1 closure) ──


_IDEMPOTENCY_STORE_FILENAME = "_idempotency.json"

IDEMPOTENCY_TTL_HOURS = 24.0
"""TTL on idempotency entries (v0.9.4 Step 5.A F-V94-Q1 closure).
Entries older than this are dropped at next write. 24h matches the
operator workday + the AlertDeduper default suppression window."""

IDEMPOTENCY_MAX_ENTRIES = 10_000
"""Hard cap on idempotency-store entry count. When exceeded, the
oldest entries are FIFO-evicted at write time. Matches the
``TokenBucketRateLimiter`` LRU bound. With the default 60req/min
rate-limit, this caps the store at ~2.8 hours of sustained-burst
register traffic — well above any legitimate retry pattern but
below the file-size regression threshold."""


def _idempotency_store_path() -> Path:
    """Return the path to the per-process idempotency state file."""
    return get_ai_registry_dir() / _IDEMPOTENCY_STORE_FILENAME


def _hash_request_body(body: RegisterRequest) -> str:
    """Stable SHA-256 of the canonical JSON form of the request body.

    Uses Pydantic's ``model_dump(mode='json')`` for canonical form,
    then sorts keys + dumps with ``separators=(',', ':')`` for
    bit-stable output. Idempotency-key reuse with different body
    content surfaces as a 409 via this hash mismatch.
    """
    payload = body.model_dump(mode="json")
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _load_idempotency_store() -> dict[str, dict[str, str]]:
    path = _idempotency_store_path()
    if not path.is_file():
        return {}
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return {}
    if not isinstance(raw, dict):
        return {}
    # Without the keys a repeated request would register its system twice.
    refuse_newer_format(raw, str(path))
    # Each entry: {key: {"body_hash": str, "system_id": str,
    # "recorded_at": isoformat-str}}. Legacy entries without
    # recorded_at are treated as epoch (will be pruned first by TTL).
    out: dict[str, dict[str, str]] = {}
    for k, v in raw.items():
        if (
            isinstance(k, str)
            and isinstance(v, dict)
            and isinstance(v.get("body_hash"), str)
            and isinstance(v.get("system_id"), str)
        ):
            entry = {
                "body_hash": v["body_hash"],
                "system_id": v["system_id"],
                "recorded_at": v.get("recorded_at", "1970-01-01T00:00:00+00:00"),
            }
            out[k] = entry
    return out


def _prune_idempotency_store(
    store: dict[str, dict[str, str]],
    *,
    now: datetime | None = None,
) -> dict[str, dict[str, str]]:
    """Apply TTL + max-entries caps to the idempotency store.

    v0.9.4 Step 5.A F-V94-Q1 closure: previously the store grew
    unbounded, accumulating ~600k entries/week at the default
    60req/min rate limit. This helper:

    1. Drops entries whose ``recorded_at`` is older than
       :data:`IDEMPOTENCY_TTL_HOURS` (default 24h).
    2. If still over :data:`IDEMPOTENCY_MAX_ENTRIES`, FIFO-evicts
       the oldest entries (by ``recorded_at`` ascending) until at
       cap.

    Pure function; returns a new dict. Called from
    :func:`_save_idempotency_store` so the on-disk file is always
    bounded.
    """
    if not store:
        return store
    now = now if now is not None else datetime.now(tz=UTC)
    ttl_cutoff = now - timedelta(hours=IDEMPOTENCY_TTL_HOURS)
    cutoff_iso = ttl_cutoff.isoformat()

    # Drop entries older than the TTL.
    fresh = {k: v for k, v in store.items() if v.get("recorded_at", "") >= cutoff_iso}

    # If still over cap, FIFO-evict oldest by recorded_at ascending.
    if len(fresh) > IDEMPOTENCY_MAX_ENTRIES:
        sorted_keys = sorted(fresh.keys(), key=lambda k: fresh[k].get("recorded_at", ""))
        keep_keys = set(sorted_keys[-IDEMPOTENCY_MAX_ENTRIES:])
        fresh = {k: v for k, v in fresh.items() if k in keep_keys}

    return fresh


def _save_idempotency_store(store: dict[str, dict[str, str]]) -> None:
    """Atomically write the idempotency store, pruning TTL + cap first."""
    pruned = _prune_idempotency_store(store)
    path = _idempotency_store_path()
    # v0.9.5 P1.5: now uses the shared atomic_write_text helper
    # (previously inline at this call site per v0.9.4 Step 5.A
    # F-V94-Q3 closure). Helper centralizes .tmp cleanup behavior.
    atomic_write_text(
        path,
        json.dumps(pruned, indent=2, sort_keys=True),
    )


# ── classify ──────────────────────────────────────────────────────


@router.post(
    "/ai-gov/classify",
    dependencies=[require_role("read")],
    responses=error_responses({429: RATE_LIMITED_429}),
)
async def ai_gov_classify(
    descriptor: AISystemDescriptor,
) -> AISystemClassification:
    """One-shot AI system classification. No persistence."""
    classification = classify(descriptor)
    _log.info(
        action=EventAction.AI_SYSTEM_CLASSIFIED,
        outcome=EventOutcome.SUCCESS,
        message=(f"AI system {descriptor.name!r} classified (tier={classification.eu_ai_act_tier})"),
        evidentia={
            "descriptor_name": descriptor.name,
            "eu_ai_act_tier": str(classification.eu_ai_act_tier),
        },
    )
    return classification


# ── register ──────────────────────────────────────────────────────


@router.post(
    "/ai-gov/register",
    dependencies=[require_role("write")],
    responses=error_responses(
        {
            403: "Write permission denied (``error: rbac_denied``).",
            400: (
                "Body-content/id validation failure "
                "(``error: invalid_body``), or an undecodable request "
                f"body ({BODY_PARSE_ERROR_400})."
            ),
            409: ("``X-Idempotency-Key`` reuse with a different body (``error: idempotency_key_conflict``)."),
            429: RATE_LIMITED_429,
            503: STORE_LOCKED_503,
        }
    ),
    # 2026-07-06 stateful-DAST prep (Step 2): OpenAPI ``links`` giving
    # schemathesis's stateful state machine real create -> read/update/
    # delete transitions to walk over the ai-gov lifecycle, chaining off
    # this response's ``system_id``. FastAPI deep-merges ``openapi_extra``
    # onto the operation object, so this coexists with the ``responses=``
    # 4xx documentation above rather than clobbering it (verified via
    # ``scripts/dump_openapi.py`` post-merge).
    openapi_extra={
        "responses": {
            "200": {
                "links": {
                    "GetSystem": {
                        "operationId": ("ai_gov_get_system_api_ai_gov_systems__system_id__get"),
                        "parameters": {"system_id": "$response.body#/system_id"},
                    },
                    "UpdateSystem": {
                        "operationId": ("ai_gov_update_system_api_ai_gov_systems__system_id__put"),
                        "parameters": {"system_id": "$response.body#/system_id"},
                    },
                    "DeleteSystem": {
                        "operationId": ("ai_gov_delete_system_api_ai_gov_systems__system_id__delete"),
                        "parameters": {"system_id": "$response.body#/system_id"},
                    },
                }
            }
        }
    },
)
def ai_gov_register(
    body: RegisterRequest,
    x_idempotency_key: str | None = Header(
        default=None,
        alias="X-Idempotency-Key",
        max_length=128,
        description=(
            "Optional client-supplied idempotency key. Same key + "
            "same body returns the prior system_id without creating "
            "a duplicate. Same key + different body returns 409."
        ),
    ),
) -> dict[str, Any]:
    """Classify + persist an AI system. Returns the registry entry.

    Idempotency (v0.9.4 P1.3): set the ``X-Idempotency-Key`` header
    to make this call safely retryable. The server stores a
    ``key → (body_hash, system_id)`` mapping in a sidecar file
    inside ``EVIDENTIA_AI_REGISTRY_DIR``; replay with the same key
    + body returns the original ``system_id`` (no duplicate
    creation). Replay with the same key + different body returns
    ``409 Conflict``. Closes v0.9.3 F-V93-S10 LOW (no duplicate-
    name detection).

    **Replay-after-target-deleted semantics** (v0.9.5 F-V94-Q2
    documentation): if the original ``system_id`` has been deleted
    from the registry between the original request and a replay,
    the replay still returns the original ``system_id`` plus
    ``entry: null`` (the prior entry no longer exists). Operators
    treating the absence of ``entry`` as authoritative will detect
    the deletion; operators treating the response as "request
    accepted, ok to retire idempotency-key" will continue using
    the same key. We deliberately do NOT auto-create a new entry
    on this code path — that would mask the deletion + violate the
    "same key = same result" guarantee. Test coverage:
    ``test_register_replay_after_delete_returns_null_entry``.
    """
    body_hash = _hash_request_body(body)

    if x_idempotency_key is not None:
        # Lock the idempotency-store read-modify-write to prevent
        # racing concurrent retries from creating duplicates. The file is
        # in the folder of the registry, so one lock covers both.
        with locked_store(get_ai_registry_dir()):
            store = _load_idempotency_store()
            existing = store.get(x_idempotency_key)
            if existing is not None:
                if existing["body_hash"] == body_hash:
                    # Idempotent replay: return prior system_id.
                    prior_entry = AIRegistryStore().load(existing["system_id"])
                    return {
                        "system_id": existing["system_id"],
                        "entry": (prior_entry.model_dump(mode="json") if prior_entry is not None else None),
                        "idempotent_replay": True,
                    }
                raise api_error(
                    409,
                    "idempotency_key_conflict",
                    (
                        f"Idempotency-Key {x_idempotency_key!r} was "
                        f"previously used with a different request "
                        f"body. Use a fresh key or send the original "
                        f"body."
                    ),
                )

            # Fresh key path: create entry, then record.
            classification = classify(body.descriptor)
            try:
                entry = AISystemRegistryEntry(
                    descriptor=body.descriptor,
                    classification=classification,
                    provider=body.provider,
                    owner=body.owner,
                    deployment_status=body.deployment_status,
                )
            except (ValidationError, ValueError) as exc:
                # A field that passes RegisterRequest's raw min_length
                # but fails the registry model's post-strip validation
                # (e.g. whitespace-only provider/owner) must normalize
                # to 400, not crash to 500 — mirrors the PUT handler.
                raise api_error(400, "invalid_body", str(exc)) from exc
            AIRegistryStore().save(entry)
            store[x_idempotency_key] = {
                "body_hash": body_hash,
                "system_id": entry.system_id,
                "recorded_at": datetime.now(tz=UTC).isoformat(),
            }
            _save_idempotency_store(store)
    else:
        # No idempotency key: standard create path.
        classification = classify(body.descriptor)
        try:
            entry = AISystemRegistryEntry(
                descriptor=body.descriptor,
                classification=classification,
                provider=body.provider,
                owner=body.owner,
                deployment_status=body.deployment_status,
            )
        except (ValidationError, ValueError) as exc:
            # See the fresh-key path above: post-strip validation
            # failure normalizes to 400, not a 500.
            raise api_error(400, "invalid_body", str(exc)) from exc
        AIRegistryStore().save(entry)

    _log.info(
        action=EventAction.AI_SYSTEM_REGISTERED,
        outcome=EventOutcome.SUCCESS,
        message=(f"AI system {entry.descriptor.name!r} registered (system_id={entry.system_id})"),
        evidentia={
            "system_id": entry.system_id,
            "descriptor_name": entry.descriptor.name,
            "eu_ai_act_tier": str(entry.classification.eu_ai_act_tier),
            "provider": entry.provider,
            "owner": entry.owner,
            "deployment_status": str(entry.deployment_status),
            "idempotency_key": x_idempotency_key,
        },
    )
    return {
        "system_id": entry.system_id,
        "entry": entry.model_dump(mode="json"),
    }


# ── list ──────────────────────────────────────────────────────────


@router.get(
    "/ai-gov/systems",
    responses=UNREADABLE_200
    | error_responses(
        {
            400: ("Unknown ``tier`` filter value (``error: unknown_tier``); ``detail`` carries ``tier`` + ``valid``."),
        }
    ),
)
async def ai_gov_list_systems(
    response: Response,
    tier: str | None = Query(
        default=None,
        description=("Optional EU AI Act tier filter: unacceptable, high, limited, minimal."),
    ),
) -> list[dict[str, Any]]:
    """List registered AI systems with optional tier filter."""
    listing = AIRegistryStore().read_all()
    response.headers[UNREADABLE_HEADER] = str(len(listing.unreadable))
    entries = listing.records
    if tier is not None:
        try:
            tier_enum = EUAIActTier(tier)
        except ValueError as exc:
            # 2026-07-06 DAST (schemathesis) follow-up: structured,
            # machine-readable detail (cf. rbac_denied) — the 400 is
            # documented on the route decorator's ``responses``.
            raise api_error(
                400,
                "unknown_tier",
                (f"Unknown tier {tier!r}; valid: {', '.join(t.value for t in EUAIActTier)}"),
                tier=tier,
                valid=[t.value for t in EUAIActTier],
            ) from exc
        # v0.9.3 F-V93-Q7 review fix: drop redundant str() — Pydantic
        # round-trips eu_ai_act_tier as the raw string value (the model
        # sets use_enum_values=True), so direct equality is correct and
        # robust to future model-config changes.
        entries = [e for e in entries if e.classification.eu_ai_act_tier == tier_enum.value]
    return [e.model_dump(mode="json") for e in entries]


# ── show ──────────────────────────────────────────────────────────


@router.get(
    "/ai-gov/systems/{system_id}",
    responses=error_responses(
        {
            400: "Malformed ``system_id`` (``error: invalid_id``).",
            404: "No such registered system (``error: not_found``).",
        }
    ),
)
async def ai_gov_get_system(
    system_id: str = _SYSTEM_ID_PATH,
) -> dict[str, Any]:
    """Fetch a single registered AI system by ID."""
    try:
        entry = AIRegistryStore().load(system_id)
    except InvalidAISystemIdError as exc:
        raise api_error(400, "invalid_id", str(exc), resource="ai_system") from exc
    if entry is None:
        raise api_error(
            404,
            "not_found",
            f"No registered AI system with ID {system_id!r}",
            resource="ai_system",
            resource_id=system_id,
        )
    return entry.model_dump(mode="json")


# ── delete ────────────────────────────────────────────────────────


@router.delete(
    "/ai-gov/systems/{system_id}",
    dependencies=[require_role("admin")],
    responses=error_responses({400: "Malformed ``system_id`` (``error: invalid_id``).", 503: STORE_LOCKED_503}),
)
def ai_gov_delete_system(
    system_id: str = _SYSTEM_ID_PATH,
) -> dict[str, Any]:
    """Remove a registered AI system. Returns whether a record was
    actually removed (idempotent: no-op on unknown ID)."""
    try:
        removed = AIRegistryStore().delete(system_id)
    except InvalidAISystemIdError as exc:
        raise api_error(400, "invalid_id", str(exc), resource="ai_system") from exc
    if removed:
        # v0.9.4 Step 5.A F-V94-Q12 closure: emit the new
        # AI_SYSTEM_DELETED action (instead of overloading
        # AI_SYSTEM_RETIRED) so auditors can distinguish hard-delete
        # from lifecycle-retirement by event.action alone.
        _log.info(
            action=EventAction.AI_SYSTEM_DELETED,
            outcome=EventOutcome.SUCCESS,
            message=f"AI system registry entry {system_id!r} hard-deleted",
            evidentia={"system_id": system_id},
        )
    else:
        # The answer is 200, but the audit record must not say that something was deleted.
        note(result=Result.FAILED, removed=False)
    return {"system_id": system_id, "removed": removed}


# ── mutation verbs (v0.10.12) ──────────────────────────────────────
# REST parity with the ``ai-gov update / retire / categorize-fips /
# set-omb-impact`` CLI verbs. Error-normalization mirrors the poam
# router: invalid-ID-shape + unknown-ID → 404; domain / body-content
# errors → 400; malformed request bodies → 422 (FastAPI/Pydantic
# request-validation). All four carry require_role("write").


def _load_entry_or_404(system_id: str) -> AISystemRegistryEntry:
    """Load a registry entry; raise 404 on invalid-shape OR unknown ID.

    Mirrors the poam router's load-or-404 normalization: an
    ``InvalidAISystemIdError`` (UUID shape violation) and a
    well-formed-but-absent ID both surface as 404 from the client's
    perspective.
    """
    try:
        entry = AIRegistryStore().load(system_id)
    except InvalidAISystemIdError as exc:
        raise api_error(
            404,
            "not_found",
            f"No registered AI system with ID {system_id!r}",
            resource="ai_system",
            resource_id=system_id,
        ) from exc
    if entry is None:
        raise api_error(
            404,
            "not_found",
            f"No registered AI system with ID {system_id!r}",
            resource="ai_system",
            resource_id=system_id,
        )
    return entry


class UpdateSystemRequest(BaseModel):
    """Body for ``PUT /ai-gov/systems/{system_id}`` (partial update).

    All fields optional — only the supplied ones are changed
    (partial-update semantics matching the ``ai-gov update`` CLI verb).
    An empty body (no fields) is a 400 (nothing to update).
    """

    # 2026-07-06 stateful-DAST prep (Step 3): JSON-Schema mirror of the
    # handler's ``if not updates: raise api_error(400, "invalid_body",
    # ...)`` check (``ai_gov_update_system``, ~line 656-664 pre-Step-3) —
    # "at least one of these 4 fields must be present and non-null" isn't
    # otherwise expressible in vanilla JSON Schema (every field here is
    # optional/nullable), so schemathesis generated ``{}`` as schema-valid
    # positive data and flagged the handler's 400 as a
    # ``positive_data_acceptance`` violation on PUT
    # /api/ai-gov/systems/{system_id} (the analogous EvidenceRef fix in
    # ``evidentia_core.models.tprm`` cites the same finding shape on POST
    # /api/model-risk/models). Each branch uses ``{"not": {"type":
    # "null"}}`` rather than a type re-assertion (cf. EvidenceRef) because
    # ``deployment_status`` is an enum $ref, not a plain string — "present
    # AND non-null" is the uniform semantics that matches the handler's
    # ``is not None`` checks across all 4 fields. Keep both in sync.
    model_config = ConfigDict(
        json_schema_extra={
            "anyOf": [
                {
                    "required": ["owner"],
                    "properties": {"owner": {"not": {"type": "null"}}},
                },
                {
                    "required": ["provider"],
                    "properties": {"provider": {"not": {"type": "null"}}},
                },
                {
                    "required": ["deployment_status"],
                    "properties": {"deployment_status": {"not": {"type": "null"}}},
                },
                {
                    "required": ["ssp_reference"],
                    "properties": {"ssp_reference": {"not": {"type": "null"}}},
                },
            ]
        }
    )

    owner: _OptionalNonBlank256 | None = None
    provider: _OptionalNonBlank256 | None = None
    deployment_status: DeploymentStatus | None = Field(default=None)
    ssp_reference: str | None = Field(default=None, max_length=2048)


class FIPS199CategorizeRequest(BaseModel):
    """Body for ``POST /ai-gov/systems/{system_id}/categorize-fips``.

    The three per-objective ratings are required; ``overall`` is
    optional (auto-computed high-water-mark when omitted, validated
    when supplied — a mismatch is a 400 domain error).
    """

    confidentiality: FIPS199Impact = Field(description="FIPS 199 confidentiality impact: low / moderate / high.")
    integrity: FIPS199Impact = Field(description="FIPS 199 integrity impact: low / moderate / high.")
    availability: FIPS199Impact = Field(description="FIPS 199 availability impact: low / moderate / high.")
    overall: FIPS199Impact | None = Field(
        default=None,
        description=(
            "Optional explicit high-water-mark. Omit to auto-compute; "
            "if supplied it MUST equal max(C, I, A) or the request is "
            "rejected as a paperwork error (400)."
        ),
    )
    rationale: str | None = Field(default=None, max_length=4000)


class OMBImpactRequest(BaseModel):
    """Body for ``POST /ai-gov/systems/{system_id}/set-omb-impact``.

    DEPRECATED (v0.10.12): legacy OMB M-24-10 surface. M-24-10 was
    rescinded 2025-04-03 by M-25-21 — use the ``set-high-impact``
    endpoint + :class:`HighImpactRequest`. Retained for backward
    compatibility.
    """

    category: OMBImpactCategory = Field(
        description=(
            "OMB M-24-10 §5(b) category: rights_impacting / safety_impacting / rights_and_safety_impacting / neither."
        )
    )


class HighImpactRequest(BaseModel):
    """Body for ``POST /ai-gov/systems/{system_id}/set-high-impact``.

    OMB M-25-21 high-impact AI determination + consequence bases.
    Supersedes :class:`OMBImpactRequest` after M-24-10's rescission.
    """

    determination: HighImpactDetermination = Field(
        description=("OMB M-25-21 high-impact determination: high_impact / not_high_impact / not_assessed.")
    )
    bases: list[HighImpactBasis] = Field(
        default_factory=list,
        description=(
            "Consequence area(s) that make the system high-impact. Meaningful only when determination is high_impact."
        ),
    )
    rationale: str | None = Field(default=None, max_length=4000)


@router.put(
    "/ai-gov/systems/{system_id}",
    dependencies=[require_role("write")],
    responses=error_responses(
        {
            400: (
                "Empty update or domain-validation failure "
                "(``error: invalid_body``), or an undecodable request "
                f"body ({BODY_PARSE_ERROR_400})."
            ),
            403: RBAC_DENIED_403,
            404: "No such registered system (``error: not_found``).",
            503: STORE_LOCKED_503,
        }
    ),
)
def ai_gov_update_system(body: UpdateSystemRequest, system_id: str = _SYSTEM_ID_PATH) -> dict[str, Any]:
    """Partially update a registered AI system.

    Fields omitted from the body are left unchanged. The merged entry
    is re-validated through ``model_validate`` so field validators run
    on the partial-update path (mirrors the v0.9.5 F-V94-S12 closure
    on the CLI ``ai-gov update`` verb). Returns the updated entry.
    """
    with locked_store(get_ai_registry_dir()):
        entry = _load_entry_or_404(system_id)

        updates: dict[str, object] = {}
        if body.owner is not None:
            updates["owner"] = body.owner
        if body.provider is not None:
            updates["provider"] = body.provider
        if body.deployment_status is not None:
            updates["deployment_status"] = body.deployment_status
        if body.ssp_reference is not None:
            updates["ssp_reference"] = body.ssp_reference

        if not updates:
            raise api_error(
                400,
                "invalid_body",
                ("No fields to update — supply at least one of owner / provider / deployment_status / ssp_reference."),
            )

        # Re-validate the merged dict so field validators run (a raw
        # model_copy(update=...) would bypass them). A domain validation
        # failure normalizes to 400.
        merged = {**entry.model_dump(mode="python"), **updates}
        try:
            updated = type(entry).model_validate(merged)
        except (ValidationError, ValueError) as exc:
            raise api_error(400, "invalid_body", str(exc)) from exc
        AIRegistryStore().save(updated)

    _log.info(
        action=EventAction.AI_SYSTEM_UPDATED,
        outcome=EventOutcome.SUCCESS,
        message=(
            f"AI system {entry.descriptor.name!r} updated via API "
            f"(system_id={system_id}; fields={sorted(updates.keys())})"
        ),
        evidentia={
            "system_id": system_id,
            "descriptor_name": entry.descriptor.name,
            "changed_fields": sorted(updates.keys()),
        },
    )
    return {
        "system_id": system_id,
        "entry": updated.model_dump(mode="json"),
    }


@router.post(
    "/ai-gov/systems/{system_id}/retire",
    dependencies=[require_role("write")],
    responses=error_responses(
        {
            403: RBAC_DENIED_403,
            404: "No such registered system (``error: not_found``).",
            503: STORE_LOCKED_503,
        }
    ),
)
def ai_gov_retire_system(system_id: str) -> dict[str, Any]:
    """Retire a registered AI system (deployment_status=retired).

    Unlike DELETE, the entry is PRESERVED so historical audits can
    still see the system's classification + ownership history.
    Idempotent: retiring an already-retired system is a no-op success.
    """
    with locked_store(get_ai_registry_dir()):
        entry = _load_entry_or_404(system_id)

        if entry.deployment_status == DeploymentStatus.RETIRED:
            # Already retired — idempotent success, no audit re-emit.
            return {
                "system_id": system_id,
                "entry": entry.model_dump(mode="json"),
                "already_retired": True,
            }

        prior_status = entry.deployment_status
        retired = entry.model_copy(update={"deployment_status": DeploymentStatus.RETIRED})
        AIRegistryStore().save(retired)

    _log.info(
        action=EventAction.AI_SYSTEM_RETIRED,
        outcome=EventOutcome.SUCCESS,
        message=(f"AI system {entry.descriptor.name!r} retired via API (system_id={system_id})"),
        evidentia={
            "system_id": system_id,
            "descriptor_name": entry.descriptor.name,
            "previous_status": str(prior_status),
            "retirement_kind": "lifecycle",
        },
    )
    return {
        "system_id": system_id,
        "entry": retired.model_dump(mode="json"),
    }


@router.post(
    "/ai-gov/systems/{system_id}/categorize-fips",
    dependencies=[require_role("write")],
    responses=error_responses(
        {
            400: (
                "FIPS 199 domain-validation failure, e.g. an "
                "``overall`` high-water-mark mismatch "
                "(``error: invalid_body``)."
            ),
            403: RBAC_DENIED_403,
            404: "No such registered system (``error: not_found``).",
            503: STORE_LOCKED_503,
        }
    ),
)
def ai_gov_categorize_fips(system_id: str, body: FIPS199CategorizeRequest) -> dict[str, Any]:
    """Set FIPS 199 categorization on a registered AI system.

    The overall high-water-mark is auto-computed from the three
    per-objective ratings per FIPS 199 §3 (or validated against the
    supplied ``overall`` — a mismatch is a 400 paperwork error).
    """
    with locked_store(get_ai_registry_dir()):
        entry = _load_entry_or_404(system_id)

        try:
            cat = FIPS199Categorization(
                confidentiality_impact=body.confidentiality,
                integrity_impact=body.integrity,
                availability_impact=body.availability,
                overall=body.overall,
                rationale=body.rationale,
            )
        except (ValidationError, ValueError) as exc:
            raise api_error(400, "invalid_body", str(exc)) from exc

        updated = entry.model_copy(update={"fips_199_categorization": cat})
        AIRegistryStore().save(updated)

    _log.info(
        action=EventAction.AI_SYSTEM_FIPS_CATEGORIZED,
        outcome=EventOutcome.SUCCESS,
        message=(
            f"FIPS 199 categorized AI system {entry.descriptor.name!r} via API as {cat.overall} (system_id={system_id})"
        ),
        evidentia={
            "system_id": system_id,
            "confidentiality": str(cat.confidentiality_impact),
            "integrity": str(cat.integrity_impact),
            "availability": str(cat.availability_impact),
            "overall": str(cat.overall),
        },
    )
    return {
        "system_id": system_id,
        "entry": updated.model_dump(mode="json"),
    }


@router.post(
    "/ai-gov/systems/{system_id}/set-omb-impact",
    dependencies=[require_role("write")],
    # DEPRECATED since v0.10.12; removal targeted at v1.0.0 per
    # docs/deprecation-calendar.md. v0.12.0 makes the announcement
    # machine-readable: this flag drives both the OpenAPI
    # ``deprecated: true`` marker and — via the router's
    # DeprecationAwareRoute class — the RFC 8594 response headers.
    deprecated=True,
    openapi_extra=successor_version("/api/ai-gov/systems/{system_id}/set-high-impact"),
    responses=error_responses(
        {
            403: RBAC_DENIED_403,
            404: "No such registered system (``error: not_found``).",
            503: STORE_LOCKED_503,
        }
    ),
)
def ai_gov_set_omb_impact(system_id: str, body: OMBImpactRequest) -> dict[str, Any]:
    """Set the OMB M-24-10 impact category on a registered AI system.

    DEPRECATED (v0.10.12): OMB M-24-10 was rescinded 2025-04-03 and
    superseded by M-25-21. Use ``set-high-impact`` instead; this
    operation is scheduled for removal in v1.0.0 and responds with
    RFC 8594 ``Deprecation`` / ``Link`` headers.
    """
    with locked_store(get_ai_registry_dir()):
        entry = _load_entry_or_404(system_id)

        updated = entry.model_copy(update={"omb_impact": body.category})
        AIRegistryStore().save(updated)

    _log.info(
        action=EventAction.AI_SYSTEM_OMB_CLASSIFIED,
        outcome=EventOutcome.SUCCESS,
        message=(
            f"OMB M-24-10 classified AI system "
            f"{entry.descriptor.name!r} via API as {body.category} "
            f"(system_id={system_id})"
        ),
        evidentia={
            "system_id": system_id,
            "omb_impact": str(body.category),
        },
    )
    return {
        "system_id": system_id,
        "entry": updated.model_dump(mode="json"),
    }


@router.post(
    "/ai-gov/systems/{system_id}/set-high-impact",
    dependencies=[require_role("write")],
    responses=error_responses(
        {
            400: ("M-25-21 domain-validation failure (``error: invalid_body``)."),
            403: RBAC_DENIED_403,
            404: "No such registered system (``error: not_found``).",
            503: STORE_LOCKED_503,
        }
    ),
)
def ai_gov_set_high_impact(system_id: str, body: HighImpactRequest) -> dict[str, Any]:
    """Set the OMB M-25-21 high-impact AI determination on a system.

    Supersedes ``set-omb-impact`` after M-24-10's 2025-04-03 rescission
    by M-25-21. A ``high_impact`` determination triggers the M-25-21
    minimum risk-management practices.
    """
    with locked_store(get_ai_registry_dir()):
        entry = _load_entry_or_404(system_id)

        # Carry any recorded §4(b) practice status (incl. CAIO waiver
        # provenance) forward across a re-determination — the model contract
        # (OMBHighImpactAssessment.practices) promises retention, and
        # set-high-impact is the only verb that can amend bases/rationale on
        # an already-classified system. Rebuilding without them would
        # silently destroy the recorded practice + waiver evidence trail.
        prior = entry.omb_high_impact
        try:
            assessment = OMBHighImpactAssessment(
                determination=body.determination,
                bases=body.bases,
                rationale=body.rationale,
                practices=dict(prior.practices) if prior is not None else {},
            )
        except (ValidationError, ValueError) as exc:
            raise api_error(400, "invalid_body", str(exc)) from exc

        updated = entry.model_copy(update={"omb_high_impact": assessment})
        AIRegistryStore().save(updated)

    _log.info(
        action=EventAction.AI_SYSTEM_HIGH_IMPACT_CLASSIFIED,
        outcome=EventOutcome.SUCCESS,
        message=(
            f"OMB M-25-21 high-impact classified AI system "
            f"{entry.descriptor.name!r} via API as {body.determination} "
            f"(system_id={system_id})"
        ),
        evidentia={
            "system_id": system_id,
            "determination": str(body.determination),
            "bases": [str(b) for b in body.bases],
        },
    )
    return {
        "system_id": system_id,
        "entry": updated.model_dump(mode="json"),
    }


class SetPracticeRequest(BaseModel):
    """Body for ``POST /ai-gov/systems/{system_id}/set-practice``.

    One OMB M-25-21 §4(b) minimum-practice status (v0.11). ``waiver``
    is required iff ``status`` is ``waived`` (enforced by the domain
    model's validator; violations normalize to 400 ``invalid_body``).
    """

    practice: MinimumPractice = Field(
        description=(
            "The §4(b) minimum practice: pre_deployment_testing / "
            "impact_assessment / ongoing_monitoring / human_training / "
            "human_oversight / remedies_and_appeals / public_feedback."
        )
    )
    status: PracticeStatus = Field(description=("Practice status: implemented / in_progress / not_started / waived."))
    notes: str | None = Field(default=None, max_length=4000)
    last_reviewed: date | None = Field(
        default=None,
        description="ISO-8601 date the status was last reviewed.",
    )
    waiver: PracticeWaiver | None = Field(
        default=None,
        description=("The CAIO waiver record (M-25-21 §4(a)(ii)) — required iff status is waived."),
    )


class SetPracticeResponse(BaseModel):
    """200 body for ``POST /ai-gov/systems/{system_id}/set-practice``.

    Declared explicitly rather than left as ``dict[str, Any]``: the web
    console is generated from ``openapi.json``, and an unannotated dict
    renders as a bare index signature carrying no field information —
    which is how a field rename reaches the UI silently.
    """

    system_id: str = Field(description="The registered system's UUID.")
    entry: AISystemRegistryEntry = Field(description="The full registry entry after the update.")
    practice_compliance: PracticeComplianceSummary = Field(
        description=("M-25-21 minimum-practice roll-up recomputed from the updated assessment.")
    )


@router.post(
    "/ai-gov/systems/{system_id}/set-practice",
    dependencies=[require_role("write")],
    response_model=SetPracticeResponse,
    responses=error_responses(
        {
            400: (
                "M-25-21 domain-validation failure — e.g. status "
                "'waived' without a waiver record, or no M-25-21 "
                "assessment on the entry yet (``error: invalid_body``)."
            ),
            403: RBAC_DENIED_403,
            404: "No such registered system (``error: not_found``).",
            503: STORE_LOCKED_503,
        }
    ),
)
def ai_gov_set_practice(system_id: str, body: SetPracticeRequest) -> dict[str, Any]:
    """Record an OMB M-25-21 minimum-practice status on a system (v0.11).

    Fills the per-practice extension point reserved at v0.10.12.
    Requires an existing M-25-21 assessment (``set-high-impact`` first).
    Returns the updated entry plus a compliance roll-up over all seven
    practices.
    """
    with locked_store(get_ai_registry_dir()):
        entry = _load_entry_or_404(system_id)

        if entry.omb_high_impact is None:
            raise api_error(
                400,
                "invalid_body",
                (
                    "No M-25-21 assessment on this entry yet — record the high-impact "
                    "determination first (set-high-impact)."
                ),
            )

        try:
            record = MinimumPracticeRecord(
                status=body.status,
                notes=body.notes,
                last_reviewed=body.last_reviewed,
                waiver=body.waiver,
            )
        except (ValidationError, ValueError) as exc:
            raise api_error(400, "invalid_body", str(exc)) from exc

        assessment = entry.omb_high_impact
        practices = dict(assessment.practices)
        practices[body.practice] = record
        updated_assessment = assessment.model_copy(update={"practices": practices})
        updated = entry.model_copy(update={"omb_high_impact": updated_assessment})
        AIRegistryStore().save(updated)

    _log.info(
        action=EventAction.AI_SYSTEM_PRACTICE_RECORDED,
        outcome=EventOutcome.SUCCESS,
        message=(
            f"OMB M-25-21 minimum practice {body.practice} recorded as "
            f"{body.status} on AI system {entry.descriptor.name!r} via "
            f"API (system_id={system_id})"
        ),
        evidentia={
            "system_id": system_id,
            "practice": str(body.practice),
            "status": str(body.status),
            "waived_with_record": body.waiver is not None,
        },
    )

    summary = practice_compliance(updated_assessment)
    return {
        "system_id": system_id,
        "entry": updated.model_dump(mode="json"),
        "practice_compliance": summary.model_dump(mode="json"),
    }


# ── acquisitions (v0.11 Wave 2 — OMB M-25-22 lifecycle) ───────────


class RegisterAcquisitionRequest(BaseModel):
    """Body for ``POST /ai-gov/acquisitions``.

    Registers an AI procurement for OMB M-25-22 lifecycle tracking.
    ``likely_high_impact`` is the §4(a) initial determination in
    M-25-21 vocabulary (defaults to ``not_assessed``).
    """

    name: str = Field(min_length=1, max_length=256, json_schema_extra=_NON_BLANK_SCHEMA)
    solicitation_reference: str | None = Field(default=None, max_length=256)
    description: str | None = Field(default=None, max_length=4000)
    likely_high_impact: HighImpactDetermination = Field(
        default=HighImpactDetermination.NOT_ASSESSED,
        description=(
            "M-25-22 §4(a) initial determination (M-25-21 vocabulary): high_impact / not_high_impact / not_assessed."
        ),
    )
    covered_note: str | None = Field(default=None, max_length=2000)
    linked_system_id: str | None = Field(
        default=None,
        max_length=256,
        description="AI-registry system_id this acquisition delivers.",
    )


class SetAcquisitionPhaseRequest(BaseModel):
    """Body for ``POST /ai-gov/acquisitions/{acquisition_id}/set-phase``."""

    phase: AcquisitionPhase = Field(
        description=(
            "M-25-22 §4 phase: identification_of_requirements / "
            "market_research_and_planning / solicitation_development / "
            "selection_and_award / contract_administration / "
            "contract_closeout."
        )
    )
    status: AcquisitionPhaseStatus = Field(description="Phase status: not_started / in_progress / complete.")
    notes: str | None = Field(default=None, max_length=4000)
    last_reviewed: date | None = Field(
        default=None,
        description="ISO-8601 date the status was last reviewed.",
    )


def _load_acquisition_or_404(acquisition_id: str) -> AIAcquisition:
    """Load an acquisition; normalize bad-shape + unknown IDs to 404."""
    try:
        record = AIAcquisitionStore().load(acquisition_id)
    except InvalidAcquisitionIdError as exc:
        raise api_error(
            404,
            "not_found",
            f"No tracked acquisition with ID {acquisition_id!r}.",
        ) from exc
    if record is None:
        raise api_error(
            404,
            "not_found",
            f"No tracked acquisition with ID {acquisition_id!r}.",
        )
    return record


class RegisterAcquisitionResponse(BaseModel):
    """201-shaped 200 body for ``POST /ai-gov/acquisitions``."""

    acquisition_id: str = Field(description="UUID of the newly tracked acquisition.")
    acquisition: AIAcquisition = Field(description="The stored M-25-22 lifecycle record.")


class ListAcquisitionsResponse(BaseModel):
    """200 body for ``GET /ai-gov/acquisitions``."""

    count: int = Field(description="Number of tracked acquisitions.")
    acquisitions: list[AIAcquisition] = Field(description="Every tracked M-25-22 lifecycle record.")
    unreadable_records: int = Field(
        default=0, description="How many stored records could not be read and are left out of the answer."
    )


class AcquisitionDetailResponse(BaseModel):
    """200 body for the acquisition show + set-phase verbs.

    Both return the same record-plus-roll-up pair, so they share one
    model — the console renders a single detail view for either.
    """

    acquisition: AIAcquisition = Field(description="The M-25-22 lifecycle record.")
    progress: AcquisitionProgressSummary = Field(description="§4 phase-completion roll-up derived from the record.")


@router.post(
    "/ai-gov/acquisitions",
    dependencies=[require_role("write")],
    response_model=RegisterAcquisitionResponse,
    responses=error_responses(
        {
            400: ("M-25-22 domain-validation failure (``error: invalid_body``)."),
            403: RBAC_DENIED_403,
            503: STORE_LOCKED_503,
        }
    ),
)
def ai_gov_register_acquisition(
    body: RegisterAcquisitionRequest,
) -> dict[str, Any]:
    """Register an AI procurement for M-25-22 lifecycle tracking (v0.11)."""
    try:
        acquisition = AIAcquisition(
            name=body.name,
            solicitation_reference=body.solicitation_reference,
            description=body.description,
            likely_high_impact=body.likely_high_impact,
            covered_note=body.covered_note,
            linked_system_id=body.linked_system_id,
        )
    except (ValidationError, ValueError) as exc:
        raise api_error(400, "invalid_body", str(exc)) from exc

    AIAcquisitionStore().save(acquisition)

    _log.info(
        action=EventAction.AI_ACQUISITION_REGISTERED,
        outcome=EventOutcome.SUCCESS,
        message=(f"AI acquisition {body.name!r} registered for OMB M-25-22 lifecycle tracking via API"),
        evidentia={
            "acquisition_id": acquisition.acquisition_id,
            "likely_high_impact": str(body.likely_high_impact),
        },
    )
    return {
        "acquisition_id": acquisition.acquisition_id,
        "acquisition": acquisition.model_dump(mode="json"),
    }


@router.get(
    "/ai-gov/acquisitions",
    response_model=ListAcquisitionsResponse,
)
async def ai_gov_list_acquisitions() -> dict[str, Any]:
    """List tracked AI acquisitions (M-25-22 lifecycle records)."""
    listing = AIAcquisitionStore().read_all()
    return {
        "count": len(listing.records),
        "acquisitions": [r.model_dump(mode="json") for r in listing.records],
        "unreadable_records": len(listing.unreadable),
    }


@router.get(
    "/ai-gov/acquisitions/{acquisition_id}",
    response_model=AcquisitionDetailResponse,
    responses=error_responses({404: "No such tracked acquisition (``error: not_found``)."}),
)
async def ai_gov_get_acquisition(acquisition_id: str) -> dict[str, Any]:
    """Get one acquisition + its lifecycle progress roll-up."""
    record = _load_acquisition_or_404(acquisition_id)
    return {
        "acquisition": record.model_dump(mode="json"),
        "progress": acquisition_progress(record).model_dump(mode="json"),
    }


@router.post(
    "/ai-gov/acquisitions/{acquisition_id}/set-phase",
    dependencies=[require_role("write")],
    response_model=AcquisitionDetailResponse,
    responses=error_responses(
        {
            400: ("M-25-22 domain-validation failure (``error: invalid_body``)."),
            403: RBAC_DENIED_403,
            404: "No such tracked acquisition (``error: not_found``).",
            503: STORE_LOCKED_503,
        }
    ),
)
def ai_gov_set_acquisition_phase(acquisition_id: str, body: SetAcquisitionPhaseRequest) -> dict[str, Any]:
    """Record an M-25-22 §4 lifecycle-phase status on an acquisition."""
    with locked_store(AIAcquisitionStore().directory):
        record = _load_acquisition_or_404(acquisition_id)

        try:
            phase_record = AcquisitionPhaseRecord(
                status=body.status,
                notes=body.notes,
                last_reviewed=body.last_reviewed,
            )
        except (ValidationError, ValueError) as exc:
            raise api_error(400, "invalid_body", str(exc)) from exc

        phases = dict(record.phases)
        phases[body.phase] = phase_record
        updated = record.model_copy(update={"phases": phases})
        AIAcquisitionStore().save(updated)

    _log.info(
        action=EventAction.AI_ACQUISITION_PHASE_RECORDED,
        outcome=EventOutcome.SUCCESS,
        message=(
            f"M-25-22 lifecycle phase {body.phase} recorded as {body.status} on acquisition {record.name!r} via API"
        ),
        evidentia={
            "acquisition_id": acquisition_id,
            "phase": str(body.phase),
            "status": str(body.status),
        },
    )
    return {
        "acquisition_id": acquisition_id,
        "acquisition": updated.model_dump(mode="json"),
        "progress": acquisition_progress(updated).model_dump(mode="json"),
    }
