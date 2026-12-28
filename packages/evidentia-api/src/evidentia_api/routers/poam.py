"""POA&M router — Plan-of-Action-and-Milestones CRUD endpoints (v0.9.0 P2).

Surfaces the v0.9.0 P1 POA&M data layer over HTTP under the
``/api/poam`` prefix. Mirrors the v0.7.9 P0.1.4 TPRM router shape +
inherits the same error-normalization conventions (400 for runtime
body-content errors per the v0.7.8 F-V08-DAST-3 status
normalization, with the structured object ``detail`` per the
2026-07-06 error-shape convergence — see
:mod:`evidentia_api.errors`; 404 for shape-violation + not-found IDs
per v0.7.9 P0.1 H-3 widening).

Endpoints:

  - ``GET    /api/poam/items`` — list POA&M items with optional
    skip/limit pagination + severity/status filters
  - ``POST   /api/poam/items``: create a POA&M item; body shape is
    the full ControlGap model. An item that exists is not replaced
  - ``GET    /api/poam/items/{poam_id}`` — fetch single POA&M
  - ``PUT    /api/poam/items/{poam_id}`` — full-replace (preserves
    id + created_at; refreshes updated milestone timestamps). The
    rules of :mod:`evidentia_core.poam.rules` apply
  - ``DELETE /api/poam/items/{poam_id}`` — remove from store
  - ``POST   /api/poam/items/{poam_id}/milestones`` — append a new
    milestone (returns the updated POA&M)
  - ``PATCH  /api/poam/items/{poam_id}/milestones/{milestone_id}`` —
    update an existing milestone (state-machine enforced)
  - ``GET    /api/poam/calendar`` — read-only attention-state surface
    (overdue + due-soon milestones across all POA&Ms)

Auth posture: AuthProviderMiddleware lets in whoever sends the API
token or, while none is configured, a caller on the server's own
machine, and asks for ``read`` in front of every route. The changes are
gated on ``write`` and the delete on ``admin``.
"""

from __future__ import annotations

from datetime import UTC, date, datetime
from typing import Any

from evidentia_core.audit import EventAction, EventOutcome, get_logger, nothing_to_record
from evidentia_core.models.common import NonBlankStr
from evidentia_core.models.common import enum_value as _enum_value
from evidentia_core.models.gap import (
    ControlGap,
    GapSeverity,
    GapStatus,
    Milestone,
    POAMState,
)
from evidentia_core.poam.milestone import derive_attention_state
from evidentia_core.poam.rules import PoamRuleError, removed_milestones
from evidentia_core.poam_store import (
    InvalidPoamIdError,
    PoamExistsError,
    PoamUnreadableError,
    create_poam,
    delete_poam,
    get_poam_store_dir,
    load_poam_by_id,
    read_poams,
    update_poam,
)
from evidentia_core.record_files import locked_store
from fastapi import APIRouter, Query
from pydantic import BaseModel, Field

from evidentia_api.errors import STORE_LOCKED_503, api_error, error_responses
from evidentia_api.rbac_dependency import require_role

router = APIRouter()
_log = get_logger("evidentia.api.poam")


# ── helpers ────────────────────────────────────────────────────────


def _load_or_404(poam_id: str) -> ControlGap:
    """The stored item. A malformed id is as unknown as any other."""
    try:
        poam = load_poam_by_id(poam_id)
    except InvalidPoamIdError:
        poam = None
    if poam is None:
        raise api_error(
            404,
            "not_found",
            f"POA&M {poam_id!r} not found.",
            resource="poam_item",
            resource_id=poam_id,
        )
    return poam


def _update_or_400(poam: ControlGap) -> ControlGap:
    """Save a changed item and return it as it was before."""
    try:
        return update_poam(poam)
    except PoamRuleError as exc:
        raise api_error(400, "invalid_body", str(exc)) from exc


def _filter_poams(
    poams: list[ControlGap],
    severity: str | None,
    status: str | None,
    owner: str | None = None,
    reviewer: str | None = None,
) -> list[ControlGap]:
    if severity:
        poams = [p for p in poams if p.gap_severity == severity]
    if status:
        poams = [p for p in poams if p.status == status]
    # v0.9.5 P3.1: owner / reviewer filtering — match against any
    # milestone on the POA&M item. The "any-match" semantics mirror
    # the CLI poam list --owner X behavior.
    if owner is not None:
        poams = [p for p in poams if any(m.owner == owner for m in p.poam_milestones)]
    if reviewer is not None:
        poams = [p for p in poams if any(m.reviewer == reviewer for m in p.poam_milestones)]
    return poams


# ── POA&M item CRUD ────────────────────────────────────────────────


@router.get(
    "/poam/items",
    responses=error_responses(
        {
            400: (
                "Unknown ``severity`` / ``status`` filter value "
                "(``error: unknown_severity`` / ``unknown_status``); "
                "``detail`` carries the field + ``valid``."
            ),
        }
    ),
)
async def list_poam_items(
    skip: int = Query(0, ge=0, description="Pagination offset."),
    limit: int = Query(
        100,
        ge=1,
        le=1000,
        description="Max records (1-1000).",
    ),
    severity: str | None = Query(
        None,
        description=("Filter by gap severity: critical / high / medium / low / informational."),
    ),
    status: str | None = Query(
        None,
        description=("Filter by gap status: open / in_progress / remediated / accepted / not_applicable."),
    ),
    owner: str | None = Query(
        None,
        description=(
            "v0.9.5 P3.1: filter to POA&M items with at least one milestone where owner == this value (exact-equality)."
        ),
    ),
    reviewer: str | None = Query(
        None,
        description=(
            "v0.9.5 P3.1: filter to POA&M items with at least one "
            "milestone where reviewer == this value (exact-equality)."
        ),
    ),
) -> dict[str, object]:
    """List POA&M items in canonical sort order.

    Filter + paginate semantics match the TPRM router (pagination
    applies AFTER filtering so ``total`` reflects filter-matched
    count).
    """
    if severity and severity not in {e.value for e in GapSeverity}:
        raise api_error(
            400,
            "unknown_severity",
            (f"Unknown severity {severity!r}; valid: {sorted(e.value for e in GapSeverity)}"),
            severity=severity,
            valid=sorted(e.value for e in GapSeverity),
        )
    if status and status not in {e.value for e in GapStatus}:
        raise api_error(
            400,
            "unknown_status",
            (f"Unknown status {status!r}; valid: {sorted(e.value for e in GapStatus)}"),
            status=status,
            valid=sorted(e.value for e in GapStatus),
        )

    listing = read_poams()
    filtered = _filter_poams(listing.records, severity, status, owner=owner, reviewer=reviewer)
    total = len(filtered)
    page = filtered[skip : skip + limit]
    return {
        "total": total,
        "skip": skip,
        "limit": limit,
        "items": [p.model_dump(mode="json") for p in page],
        "unreadable_records": len(listing.unreadable),
    }


@router.post(
    "/poam/items",
    dependencies=[require_role("write")],
    response_model=ControlGap,
    status_code=201,
    responses=error_responses(
        {
            403: "Write permission denied (``error: rbac_denied``).",
            409: (
                "An item with this ``id`` exists and differs from the body, or its file "
                "cannot be read (``error: already_exists``)."
            ),
            422: (
                "Malformed ``id``, a milestone that is finished without an "
                "``evidence_ref``, or two milestones with one ID (``error: invalid_body``)."
            ),
            503: STORE_LOCKED_503,
        }
    ),
)
def create_poam_item(payload: ControlGap) -> ControlGap:
    """Create a POA&M item.

    Body shape is the full ControlGap model. Server fills id /
    created_at / evidentia_version via Pydantic default_factory
    when the client omits them.

    An item that exists is not replaced. Sending the same item again
    is a retry: the answer is 201 with the stored item and nothing is
    written. A body that differs from the stored item gets a 409; PUT
    changes an item. A milestone that is already ``completed`` or
    ``verified`` must name its evidence in ``evidence_ref``, and each
    milestone has an ID of its own.
    """
    try:
        poam, created = create_poam(payload.model_copy())
    except PoamExistsError as exc:
        raise api_error(
            409,
            "already_exists",
            # PUT cannot read a damaged file either.
            str(exc) if isinstance(exc, PoamUnreadableError) else f"{exc} Use PUT to change it.",
            resource="poam_item",
            resource_id=payload.id,
        ) from exc
    except (InvalidPoamIdError, PoamRuleError) as exc:
        # A client-supplied empty/malformed id must be a 422, not an unhandled
        # 500 (F-V1012-S4-1; mirrors the GET/PUT paths in this router).
        raise api_error(422, "invalid_body", str(exc)) from exc
    if not created:
        nothing_to_record()
        return poam
    _log.info(
        action=EventAction.POAM_CREATED,
        outcome=EventOutcome.SUCCESS,
        message=(f"POA&M item created via API: {poam.framework}:{poam.control_id}"),
        evidentia={
            "poam_id": poam.id,
            "control_id": f"{poam.framework}:{poam.control_id}",
        },
    )
    return poam


@router.get(
    "/poam/items/{poam_id}",
    response_model=ControlGap,
    responses=error_responses(
        {
            404: ("Unknown or malformed ``poam_id`` (``error: not_found``)."),
        }
    ),
)
async def get_poam_item(poam_id: str) -> ControlGap:
    """Fetch a single POA&M by ID."""
    try:
        poam = load_poam_by_id(poam_id)
    except InvalidPoamIdError as exc:
        # Match the TPRM widening pattern: shape violation
        # normalizes to 404 from the client's perspective.
        raise api_error(
            404,
            "not_found",
            f"POA&M {poam_id!r} not found.",
            resource="poam_item",
            resource_id=poam_id,
        ) from exc
    if poam is None:
        raise api_error(
            404,
            "not_found",
            f"POA&M {poam_id!r} not found.",
            resource="poam_item",
            resource_id=poam_id,
        )
    return poam


@router.put(
    "/poam/items/{poam_id}",
    dependencies=[require_role("write")],
    response_model=ControlGap,
    responses=error_responses(
        {
            400: "The change breaks a rule for POA&M items (``error: invalid_body``).",
            403: "Write permission denied (``error: rbac_denied``).",
            404: ("Unknown or malformed ``poam_id`` (``error: not_found``)."),
            503: STORE_LOCKED_503,
        }
    ),
)
def replace_poam_item(poam_id: str, payload: ControlGap) -> ControlGap:
    """Full-replace a POA&M item.

    Preserves the original ``id`` + ``created_at`` even if the
    client supplies different values (path param is authoritative
    for identity; created_at is immutable once the record exists).
    The same holds for the ``created_at`` of a milestone.

    The change follows the rules of the milestone PATCH: no status
    goes back, neither that of the item nor that of a milestone, and a
    milestone that is ``completed`` or ``verified`` cannot be left
    out or lose its ``evidence_ref``. A new milestone with one of these
    states names its evidence there, and no two milestones have the same
    ID.
    """
    with locked_store(get_poam_store_dir()):
        poam = payload.model_copy(update={"id": _load_or_404(poam_id).id})
        before = _update_or_400(poam)
    prior_status = before.status
    removed = removed_milestones(before, poam)
    _log.info(
        action=EventAction.POAM_UPDATED,
        outcome=EventOutcome.SUCCESS,
        message=f"POA&M {poam_id[:8]} replaced via API",
        evidentia={
            "poam_id": poam.id,
            "control_id": f"{poam.framework}:{poam.control_id}",
            "prior_state": _enum_value(prior_status),
            "new_state": _enum_value(poam.status),
            **({"removed_milestones": removed} if removed else {}),
        },
    )
    if (
        _enum_value(prior_status) != GapStatus.REMEDIATED.value
        and _enum_value(poam.status) == GapStatus.REMEDIATED.value
    ):
        _log.info(
            action=EventAction.POAM_CLOSED,
            outcome=EventOutcome.SUCCESS,
            message=(f"POA&M {poam_id[:8]} closed via API (status=remediated)"),
            evidentia={
                "poam_id": poam.id,
                "control_id": f"{poam.framework}:{poam.control_id}",
                "prior_state": _enum_value(prior_status),
                "new_state": GapStatus.REMEDIATED.value,
            },
        )
    return poam


@router.delete(
    "/poam/items/{poam_id}",
    dependencies=[require_role("admin")],
    status_code=204,
    responses=error_responses(
        {
            403: "Admin permission denied (``error: rbac_denied``).",
            404: ("Unknown or malformed ``poam_id`` (``error: not_found``)."),
            503: STORE_LOCKED_503,
        }
    ),
)
def delete_poam_item(poam_id: str) -> None:
    """Delete a POA&M item. 204 on success, 404 on shape-violation OR unknown."""
    try:
        removed = delete_poam(poam_id)
    except InvalidPoamIdError as exc:
        raise api_error(
            404,
            "not_found",
            f"POA&M {poam_id!r} not found.",
            resource="poam_item",
            resource_id=poam_id,
        ) from exc
    if not removed:
        raise api_error(
            404,
            "not_found",
            f"POA&M {poam_id!r} not found.",
            resource="poam_item",
            resource_id=poam_id,
        )
    _log.info(
        action=EventAction.POAM_DELETED,
        outcome=EventOutcome.SUCCESS,
        message=f"POA&M {poam_id} deleted via API",
        evidentia={"poam_id": poam_id},
    )


# ── milestone management ───────────────────────────────────────────


class MilestoneCreatePayload(BaseModel):
    """Body shape for POST /api/poam/items/{id}/milestones."""

    target_date: date = Field(description="ISO-8601 target completion date.")
    description: NonBlankStr = Field(
        max_length=2048,
        description="Milestone description.",
    )
    status: POAMState = Field(
        default=POAMState.PLANNED,
        description="Initial state.",
    )
    evidence_ref: str | None = Field(
        default=None,
        max_length=512,
        description="Optional evidence reference.",
    )


class MilestoneUpdatePayload(BaseModel):
    """Body shape for PATCH /api/poam/items/{id}/milestones/{ms_id}."""

    target_date: date | None = None
    description: NonBlankStr | None = Field(default=None, max_length=2048)
    status: POAMState | None = None
    evidence_ref: str | None = Field(default=None, max_length=512)


@router.post(
    "/poam/items/{poam_id}/milestones",
    dependencies=[require_role("write")],
    response_model=ControlGap,
    responses=error_responses(
        {
            400: ("A milestone that is finished from the start without an ``evidence_ref`` (``error: invalid_body``)."),
            403: "Write permission denied (``error: rbac_denied``).",
            404: ("Unknown or malformed ``poam_id`` (``error: not_found``)."),
            503: STORE_LOCKED_503,
        }
    ),
)
def add_milestone(
    poam_id: str,
    payload: MilestoneCreatePayload,
) -> ControlGap:
    """Append a new milestone to an existing POA&M.

    One that is already ``completed`` or ``verified`` names its evidence
    in ``evidence_ref``.
    """
    ms = Milestone(
        target_date=payload.target_date,
        description=payload.description,
        status=payload.status,
        evidence_ref=payload.evidence_ref,
    )
    with locked_store(get_poam_store_dir()):
        poam = _load_or_404(poam_id)
        poam.poam_milestones.append(ms)
        _update_or_400(poam)
    _log.info(
        action=EventAction.POAM_UPDATED,
        outcome=EventOutcome.SUCCESS,
        message=(f"Milestone {ms.id[:8]} added to POA&M {poam_id[:8]} via API"),
        evidentia={
            "poam_id": poam.id,
            "control_id": f"{poam.framework}:{poam.control_id}",
            "milestone_id": ms.id,
            "new_state": _enum_value(ms.status),
        },
    )
    return poam


@router.patch(
    "/poam/items/{poam_id}/milestones/{milestone_id}",
    dependencies=[require_role("write")],
    response_model=ControlGap,
    responses=error_responses(
        {
            403: "Write permission denied (``error: rbac_denied``).",
            400: "The change breaks a rule for POA&M items (``error: invalid_body``).",
            404: ("Unknown or malformed ``poam_id``, or unknown ``milestone_id`` (``error: not_found``)."),
            503: STORE_LOCKED_503,
        }
    ),
)
def update_milestone(
    poam_id: str,
    milestone_id: str,
    payload: MilestoneUpdatePayload,
) -> ControlGap:
    """Update an existing milestone.

    The status follows the state machine and never goes back. The
    ``evidence_ref`` of a milestone that is ``completed`` or ``verified``
    can be replaced but not cleared.
    """
    with locked_store(get_poam_store_dir()):
        poam = _load_or_404(poam_id)
        target_ms: Milestone | None = next(
            (m for m in poam.poam_milestones if m.id == milestone_id),
            None,
        )
        if target_ms is None:
            raise api_error(
                404,
                "not_found",
                (f"Milestone {milestone_id!r} not found on POA&M {poam_id!r}."),
                resource="milestone",
                resource_id=milestone_id,
            )
        prior_state = POAMState(target_ms.status)

        if payload.status is not None:
            target_ms.status = payload.status

        if payload.target_date is not None:
            target_ms.target_date = payload.target_date
        if payload.description is not None:
            target_ms.description = payload.description
        if payload.evidence_ref is not None:
            # Explicit empty string treated as "clear"; None passed in the
            # body means "no change" by the Pydantic-optional convention.
            target_ms.evidence_ref = payload.evidence_ref or None

        _update_or_400(poam)

    new_state = POAMState(target_ms.status)
    if payload.status is not None and new_state == POAMState.COMPLETED and prior_state != POAMState.COMPLETED:
        _log.info(
            action=EventAction.POAM_MILESTONE_REACHED,
            outcome=EventOutcome.SUCCESS,
            message=(f"Milestone {milestone_id[:8]} on POA&M {poam_id[:8]} completed via API"),
            evidentia={
                "poam_id": poam.id,
                "control_id": f"{poam.framework}:{poam.control_id}",
                "milestone_id": target_ms.id,
                "prior_state": prior_state.value,
                "new_state": new_state.value,
            },
        )
    elif payload.status is not None and new_state == POAMState.VERIFIED:
        _log.info(
            action=EventAction.POAM_VERIFIED,
            outcome=EventOutcome.SUCCESS,
            message=(f"Milestone {milestone_id[:8]} on POA&M {poam_id[:8]} verified via API"),
            evidentia={
                "poam_id": poam.id,
                "control_id": f"{poam.framework}:{poam.control_id}",
                "milestone_id": target_ms.id,
                "prior_state": prior_state.value,
                "new_state": new_state.value,
            },
        )
    elif payload.status is not None and new_state == POAMState.OVERDUE:
        _log.info(
            action=EventAction.POAM_OVERDUE,
            outcome=EventOutcome.SUCCESS,
            message=(f"Milestone {milestone_id[:8]} on POA&M {poam_id[:8]} marked overdue via API"),
            evidentia={
                "poam_id": poam.id,
                "control_id": f"{poam.framework}:{poam.control_id}",
                "milestone_id": target_ms.id,
                "prior_state": prior_state.value,
                "new_state": new_state.value,
            },
        )
    else:
        _log.info(
            action=EventAction.POAM_UPDATED,
            outcome=EventOutcome.SUCCESS,
            message=(f"Milestone {milestone_id[:8]} on POA&M {poam_id[:8]} edited via API"),
            evidentia={
                "poam_id": poam.id,
                "control_id": f"{poam.framework}:{poam.control_id}",
                "milestone_id": target_ms.id,
            },
        )

    return poam


# ── calendar (read-only attention surface) ─────────────────────────


@router.get(
    "/poam/calendar",
    responses=error_responses(
        {
            400: ("Non-ISO-8601 ``today`` override (``error: invalid_field``); ``detail`` carries ``field``."),
        }
    ),
)
async def get_calendar(
    today_override: str | None = Query(
        None,
        alias="today",
        description=("Override 'today' for deterministic snapshots (YYYY-MM-DD). Omit for the server's current date."),
    ),
) -> dict[str, Any]:
    """Read-only attention surface: overdue + due-soon milestones."""
    if today_override:
        try:
            today_val = date.fromisoformat(today_override)
        except ValueError as exc:
            raise api_error(
                400,
                "invalid_field",
                (f"--today must be ISO-8601 YYYY-MM-DD; got {today_override!r}: {exc}"),
                field="today",
            ) from exc
    else:
        today_val = datetime.now(tz=UTC).date()

    all_milestones: list[tuple[ControlGap, Milestone]] = []
    listing = read_poams()
    for poam in listing.records:
        for ms in poam.poam_milestones:
            all_milestones.append((poam, ms))
    buckets = derive_attention_state([ms for _, ms in all_milestones], today=today_val)
    poam_by_milestone_id = {ms.id: poam for poam, ms in all_milestones}

    return {
        "today": today_val.isoformat(),
        "overdue": [
            {
                "milestone_id": ms.id,
                "poam_id": poam_by_milestone_id[ms.id].id,
                "control_id": (f"{poam_by_milestone_id[ms.id].framework}:{poam_by_milestone_id[ms.id].control_id}"),
                "target_date": ms.target_date.isoformat(),
                "status": ms.status,
                "description": ms.description,
            }
            for ms in buckets["overdue"]
        ],
        "due_soon": [
            {
                "milestone_id": ms.id,
                "poam_id": poam_by_milestone_id[ms.id].id,
                "control_id": (f"{poam_by_milestone_id[ms.id].framework}:{poam_by_milestone_id[ms.id].control_id}"),
                "target_date": ms.target_date.isoformat(),
                "status": ms.status,
                "description": ms.description,
            }
            for ms in buckets["due_soon"]
        ],
        "unreadable_records": len(listing.unreadable),
    }
