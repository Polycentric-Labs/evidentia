"""CONMON router — Continuous Monitoring cycle-calendar endpoints (v0.9.1 P1).

REST parity with the ``evidentia conmon`` CLI (v0.9.0 P3).
Surfaces the :mod:`evidentia_core.conmon` read-only library over
HTTP under the ``/api/conmon`` prefix. Mirrors the v0.9.0
POA&M router shape + inherits the same error-normalization
conventions.

Endpoints:

  - ``GET    /api/conmon/cadences`` — list cadences with optional
    ``?framework=`` filter
  - ``GET    /api/conmon/cadences/{slug}`` — get single cadence
  - ``POST   /api/conmon/next`` — compute next-due date from
    slug + last_completed payload
  - ``POST   /api/conmon/check`` — batch attention-state check;
    returns overdue + due-soon arrays
  - ``POST   /api/conmon/health`` — aggregate framework health
    scoring from a slug→last-completed payload (v0.9.3 P1.3)
  - ``GET    /api/conmon/daemon-status`` — daemon health-check
    snapshot read from a sidecar JSON file (v0.9.4 P2.1)
  - ``GET    /api/conmon/daemon-history`` — last N status
    snapshots from a rolling JSONL history file. Lets operators
    detect flapping daemons that the point-in-time status
    sidecar can't reveal (v0.9.5 P2.3)
  - ``POST   /api/conmon/mark-completed`` — record a cycle
    completion into the server's YAML state file (mutating;
    require_role("write")). Mirrors the ``evidentia conmon
    mark-completed`` CLI verb. The state-file path is resolved
    server-side from the ``EVIDENTIA_CONMON_STATE_FILE`` env var
    (clients never pass a filesystem path). (v0.10.12)
  - ``GET    /api/conmon/dedup-list`` — list the daemon's
    alert-dedup entries (``read``). Mirrors the ``evidentia
    conmon dedup-list`` CLI verb. The dedup-file path is resolved
    server-side from the ``EVIDENTIA_CONMON_ALERT_DEDUP_FILE``
    env var. (v0.10.12)

Auth posture: AuthProviderMiddleware applies authentication at the
app layer and asks for ``read`` in front of every route (matches the
v0.9.0 POA&M router). The v0.10.12 mark-completed write is
gated on ``require_role("write")``; the long-running ``conmon
watch`` daemon stays CLI-only (the API exposes read-only
daemon-status / daemon-history instead).
"""

from __future__ import annotations

import logging
import os
from datetime import date, timedelta
from pathlib import Path
from typing import Any

from evidentia_core.audit import EventAction, EventOutcome, Result, get_logger, note
from evidentia_core.conmon import (
    DEFAULT_SUPPRESSION_HOURS,
    AlertDeduper,
    CadenceSeries,
    CycleAttentionState,
    assert_series,
    compute_health,
    derive_status,
    get_cadence,
    list_cadences,
    mark_completed,
    next_due,
    read_cadence_evidence,
    read_series_evidence,
    resolve_window,
    series_verdicts,
)
from evidentia_core.conmon.daemon import (
    StateFileError,
    read_daemon_history,
    read_daemon_status,
)
from evidentia_core.conmon.series import SeriesVerdict
from evidentia_core.evidence_store import get_evidence_store_dir
from evidentia_core.models.common import NonBlankStr
from evidentia_core.schema_version import NewerFormatError
from fastapi import APIRouter, Query
from pydantic import BaseModel, Field, field_validator, model_validator

from evidentia_api._turns import evidence_turn
from evidentia_api.errors import (
    RBAC_DENIED_403,
    api_error,
    error_responses,
)
from evidentia_api.rbac_dependency import require_role

router = APIRouter()
_log = get_logger("evidentia.api.conmon")
# For a damaged state file, which no audit event action describes.
_file_log = logging.getLogger(__name__)


# ── request / response models ─────────────────────────────────────


def _plausible(value: date) -> date:
    """Reject years outside 1970 to 9000: next_due arithmetic overflows near the date limits (v0.13.0 review)."""
    if value.year < 1970 or value.year > 9000:
        raise ValueError("date must fall between 1970-01-01 and 9000-12-31")
    return value


class NextDueRequest(BaseModel):
    slug: NonBlankStr = Field(
        description="Cadence slug (e.g., 'nist-800-53-rev5-ca7').",
    )
    last_completed: date = Field(
        description="ISO-8601 date of the last completed cycle.",
    )

    @field_validator("last_completed")
    @classmethod
    def _plausible_date(cls, value: date) -> date:
        return _plausible(value)


class NextDueResponse(BaseModel):
    slug: str
    framework: str
    activity: str
    frequency: str
    last_completed: date
    next_due: date


class CheckEntry(BaseModel):
    slug: NonBlankStr = Field(max_length=128)
    last_completed: date = Field(description="ISO-8601 date of the last completion.")

    @field_validator("last_completed")
    @classmethod
    def _plausible_date(cls, value: date) -> date:
        return _plausible(value)


class CheckRequest(BaseModel):
    entries: list[CheckEntry] = Field(
        min_length=0,
        max_length=100,
        description="Cadence slug → last-completed-date pairs to check.",
    )
    use_evidence_store: bool = Field(
        default=False,
        description=(
            "Read the server's configured evidence store: a cadence absent from "
            "entries takes the date of its latest artifact (metadata.cadence_slug) "
            "and every row gains a series verdict over the default window of its cadence."
        ),
    )
    today: date | None = Field(
        default=None,
        description=("Override 'today' for deterministic snapshots. Omit for real-time checks."),
    )
    window_days: int = Field(
        default=14,
        ge=0,
        le=3660,
        description="Due-soon window in days (default: 14).",
    )

    @model_validator(mode="after")
    def _entries_or_evidence_store(self) -> CheckRequest:
        if not self.entries and not self.use_evidence_store:
            raise ValueError("entries must not be empty unless use_evidence_store is true")
        return self


class CheckCycleRow(BaseModel):
    slug: str
    framework: str
    activity: str
    frequency: str
    last_completed: date
    next_due: date
    days_until_due: int
    state: str
    series: str | None = None


class CheckResponse(BaseModel):
    today: date
    window_days: int
    overdue: list[CheckCycleRow]
    due_soon: list[CheckCycleRow]
    current: list[CheckCycleRow]
    unknown_slugs: list[str]
    left_out_slugs: list[str] = Field(
        default_factory=list,
        description=(
            "Cadences that were not checked: they are not in entries, and none of "
            "their stored evidence counts (use_evidence_store only)."
        ),
    )
    unreadable_records: int = Field(
        default=0,
        description="How many stored evidence records could not be read (use_evidence_store only).",
    )
    unreadable_files: list[str] = Field(
        default_factory=list,
        description="The unreadable records, as '<lineage_id>/v<N>.json' inside the evidence store.",
    )


# ── cadence listing ───────────────────────────────────────────────


@router.get("/conmon/cadences")
async def list_conmon_cadences(
    framework: str | None = Query(
        default=None,
        description="Filter to a specific framework identifier.",
    ),
) -> list[dict[str, str | None]]:
    """List bundled + registered CONMON cadences."""
    cadences = list_cadences(framework=framework)
    return [
        {
            "slug": c.slug,
            "framework": c.framework,
            "activity": c.activity,
            "frequency": str(c.frequency),
            "description": c.description,
            "citation": c.citation,
        }
        for c in cadences
    ]


@router.get(
    "/conmon/cadences/{slug}",
    responses=error_responses({404: "Unknown cadence ``slug`` (``error: not_found``)."}),
)
async def get_conmon_cadence(slug: str) -> dict[str, str | None]:
    """Get a single cadence by slug."""
    cadence = get_cadence(slug)
    if cadence is None:
        raise api_error(
            404,
            "not_found",
            f"Unknown cadence slug: {slug!r}",
            resource="cadence",
            resource_id=slug,
        )
    return {
        "slug": cadence.slug,
        "framework": cadence.framework,
        "activity": cadence.activity,
        "frequency": str(cadence.frequency),
        "description": cadence.description,
        "citation": cadence.citation,
    }


# ── next-due computation ──────────────────────────────────────────


@router.post(
    "/conmon/next",
    dependencies=[require_role("read")],
    responses=error_responses({404: "Unknown cadence ``slug`` (``error: not_found``)."}),
)
async def compute_next_due(body: NextDueRequest) -> NextDueResponse:
    """Compute the next-due date for a registered cadence."""
    cadence = get_cadence(body.slug)
    if cadence is None:
        raise api_error(
            404,
            "not_found",
            f"Unknown cadence slug: {body.slug!r}",
            resource="cadence",
            resource_id=body.slug,
        )
    due = next_due(body.slug, body.last_completed)
    return NextDueResponse(
        slug=cadence.slug,
        framework=cadence.framework,
        activity=cadence.activity,
        frequency=str(cadence.frequency),
        last_completed=body.last_completed,
        next_due=due,
    )


# ── batch check ───────────────────────────────────────────────────


@router.post("/conmon/check", dependencies=[require_role("read")])
# Not async: FastAPI then runs it in a thread, and a large evidence store does not hold up other requests.
def check_conmon_cycles(body: CheckRequest) -> CheckResponse:
    """Batch attention-state check across multiple cadences.

    Returns cycles bucketed into overdue / due_soon / current.
    Unknown slugs are collected separately (not errored). So is evidence
    that could not be used: an empty ``overdue`` list covers everything
    only when ``unknown_slugs``, ``left_out_slugs`` and
    ``unreadable_files`` are empty as well.
    """
    today = body.today if body.today is not None else date.today()

    overdue: list[CheckCycleRow] = []
    due_soon: list[CheckCycleRow] = []
    current: list[CheckCycleRow] = []
    unknown_slugs: list[str] = []

    anchors = {entry.slug: entry.last_completed for entry in body.entries}
    verdicts: dict[str, str] = {}
    left_out_slugs: list[str] = []
    unreadable_files: list[str] = []
    if body.use_evidence_store:
        # The override only: evidence is dated in UTC, and the local date can be a day behind.
        evidence = evidence_turn(read_cadence_evidence)(get_evidence_store_dir(), anchors, as_of=body.today)
        anchors = evidence.anchors
        left_out_slugs, unreadable_files = evidence.left_out_slugs, evidence.unreadable_files
        registered = [slug for slug in anchors if get_cadence(slug) is not None]
        verdicts = {
            slug: verdict.value
            for slug, verdict in series_verdicts(evidence.artifacts, registered, today=body.today).items()
        }
    for slug, last_completed in anchors.items():
        cadence = get_cadence(slug)
        if cadence is None:
            unknown_slugs.append(slug)
            continue
        due = next_due(slug, last_completed)
        state = derive_status(due, today, window_days=body.window_days)
        days_until_due = (due - today).days
        row = CheckCycleRow(
            slug=slug,
            framework=cadence.framework,
            activity=cadence.activity,
            frequency=str(cadence.frequency),
            last_completed=last_completed,
            next_due=due,
            days_until_due=days_until_due,
            state=state.value,
            series=verdicts.get(slug) if body.use_evidence_store else None,
        )
        if state == CycleAttentionState.OVERDUE:
            overdue.append(row)
        elif state == CycleAttentionState.DUE_SOON:
            due_soon.append(row)
        else:
            current.append(row)

    return CheckResponse(
        today=today,
        window_days=body.window_days,
        overdue=overdue,
        due_soon=due_soon,
        current=current,
        unknown_slugs=unknown_slugs,
        left_out_slugs=left_out_slugs,
        unreadable_records=len(unreadable_files),
        unreadable_files=unreadable_files,
    )


# ── series (v0.13, V13-01: cadence evidence series) ──────────────


# What the audit record says. The status of the answer is 200 for every verdict.
_SERIES_RESULTS = {
    SeriesVerdict.CONTINUOUS: Result.DONE,
    SeriesVerdict.GAPPED: Result.GATE_FAILED,
    SeriesVerdict.INSUFFICIENT: Result.INCOMPLETE,
}


class SeriesRequest(BaseModel):
    slug: NonBlankStr = Field(
        max_length=128,
        description="Cadence slug (e.g., 'pci-dss-11-6-1-weekly').",
    )
    since: date | None = Field(
        default=None,
        description=(
            "Window start. Without it the window starts 'lookback_days' "
            "before today. Without that field too, the default length "
            "counts back from 'until', or from today if 'until' is "
            "omitted or later than today."
        ),
    )
    until: date | None = Field(
        default=None,
        description="Window end. Omit for today.",
    )
    lookback_days: int | None = Field(
        default=None,
        ge=1,
        le=3660,
        description=(
            "Start the window this many days before today, also when 'until' is given. Not used "
            "with 'since'. Omit for the default length of the cadence: 365 days, or longer if two "
            "intervals with tolerance need more."
        ),
    )
    tolerance_days: int | None = Field(
        default=None,
        ge=0,
        description=(
            "Grace period (days) added to the cadence's interval before "
            "a spacing counts as a gap. Omit for the cadence-appropriate "
            "default."
        ),
    )


class SeriesResponse(BaseModel):
    series: CadenceSeries
    description: str
    unreadable_records: int = Field(
        default=0,
        description="How many stored evidence records that may belong to the cadence could not be read.",
    )
    unreadable_files: list[str] = Field(
        default_factory=list,
        description="The unreadable records, as '<lineage_id>/v<N>.json' inside the evidence store.",
    )


@router.post(
    "/conmon/series",
    dependencies=[require_role("read")],
    responses=error_responses(
        {
            403: "Read permission denied (``error: rbac_denied``).",
            400: "`until` precedes `since` (``error: invalid_window``).",
            404: "Unknown cadence ``slug`` (``error: not_found``).",
        }
    ),
)
# Not async, for the same reason as `check_conmon_cycles`.
@evidence_turn
def assert_conmon_series(body: SeriesRequest) -> SeriesResponse:
    """Assert the cadence evidence series for a slug over a window.

    Reads the server's own configured evidence store
    (:func:`evidentia_core.evidence_store.get_evidence_store_dir`,
    honoring ``EVIDENTIA_EVIDENCE_STORE_DIR``; the request never carries
    a filesystem path, for the same reason no other router here accepts
    a client-supplied path) for artifacts whose ``metadata.cadence_slug``
    matches ``slug`` inside the resolved window, then asserts the dated
    series (:func:`evidentia_core.conmon.series.assert_series`). The
    default window depends on the cadence; ``series.window_basis`` and
    ``description`` say which window was used and why. A
    gap-free series is evidence of cadence and nothing more, and
    ``continuous`` is an all-clear only when ``unreadable_files`` is
    empty as well.
    """
    cadence = get_cadence(body.slug)
    if cadence is None:
        raise api_error(
            404,
            "not_found",
            f"Unknown cadence slug: {body.slug!r}",
            resource="cadence",
            resource_id=body.slug,
        )

    window = resolve_window(
        cadence,
        since=body.since,
        until=body.until,
        lookback_days=body.lookback_days,
        tolerance_days=body.tolerance_days,
    )
    if window.end < window.start:
        start_date, end_date = window.start.date().isoformat(), window.end.date().isoformat()
        raise api_error(
            400,
            "invalid_window",
            f"until ({end_date}) is before since ({start_date}).",
            since=start_date,
            until=end_date,
        )

    evidence = read_series_evidence(
        get_evidence_store_dir(), body.slug, window_start=window.start, window_end=window.end
    )
    series = assert_series(
        body.slug,
        evidence.artifacts,
        window_start=window.start,
        window_end=window.end,
        tolerance_days=body.tolerance_days,
        unreadable_files=evidence.unreadable_files,
        window_basis=window.basis,
    )
    result = _SERIES_RESULTS[SeriesVerdict(series.verdict)]
    if result is Result.DONE and series.unreadable_files:
        result = Result.INCOMPLETE
    note(
        result=result,
        slug=series.slug,
        verdict=series.verdict,
        unreadable_records=len(series.unreadable_files),
    )
    return SeriesResponse(
        series=series,
        description=series.describe(),
        unreadable_records=len(series.unreadable_files),
        unreadable_files=series.unreadable_files,
    )


# ── health (v0.9.3 P1.3) ──────────────────────────────────────────


class HealthRequest(BaseModel):
    state: dict[str, date] = Field(
        max_length=10000,
        description=("Slug→last-completed-date mapping. Capped at 10,000 entries per request."),
    )
    today: date | None = Field(
        default=None,
        description=("Override 'today' for deterministic snapshots. Omit for real-time reports."),
    )
    window_days: int = Field(
        default=14,
        ge=0,
        le=3660,
        description="Due-soon window in days (default 14).",
    )
    framework: str | None = Field(
        default=None,
        description=("Optional framework identifier to restrict the report."),
    )
    use_evidence_store: bool = Field(
        default=False,
        description=(
            "Read the server's configured evidence store: a cadence absent from "
            "state takes the date of its latest artifact (metadata.cadence_slug)."
        ),
    )

    @field_validator("state")
    @classmethod
    def _plausible_dates(cls, value: dict[str, date]) -> dict[str, date]:
        for last_completed in value.values():
            _plausible(last_completed)
        return value


@router.post("/conmon/health", dependencies=[require_role("read")])
# Not async, for the same reason as `check_conmon_cycles`.
def conmon_health_endpoint(body: HealthRequest) -> dict[str, Any]:
    """Aggregate CONMON framework health from a state payload.

    Mirrors the v0.9.3 P1.3 ``evidentia conmon health`` CLI output
    shape via :meth:`HealthReport.to_dict`.
    """
    today = body.today if body.today is not None else date.today()
    state = dict(body.state)
    left_out_slugs: list[str] = []
    unreadable_files: list[str] = []
    if body.use_evidence_store:
        # The override only: evidence is dated in UTC, and the local date can be a day behind.
        evidence = evidence_turn(read_cadence_evidence)(get_evidence_store_dir(), state, as_of=body.today)
        state = evidence.anchors
        left_out_slugs, unreadable_files = evidence.left_out_slugs, evidence.unreadable_files
    report = compute_health(
        state=state,
        today=today,
        window_days=body.window_days,
        framework_filter=body.framework,
        left_out_slugs=left_out_slugs,
        unreadable_files=unreadable_files,
    )
    return report.to_dict()


# ── daemon-status (v0.9.4 P2.1) ───────────────────────────────────


@router.get(
    "/conmon/daemon-status",
    responses=error_responses(
        {
            404: ("Status file not configured, missing, or unparseable (``error: not_found``)."),
        }
    ),
)
async def conmon_daemon_status_endpoint() -> dict[str, Any]:
    """Return the running daemon's last-poll status snapshot.

    Reads a JSON sidecar file the daemon writes after every poll
    cycle. Operator configures both processes to share the path via
    the ``EVIDENTIA_CONMON_DAEMON_STATUS_FILE`` env var (daemon
    writes; this endpoint reads).

    Returns:
        200 with the status payload when the file is present + parseable.
        404 when the env var is unset OR the file doesn't exist
        (daemon not yet started, status-file not configured).
        500 reserved for unexpected I/O errors only — corrupt-file
        reads return 404 + a graceful "no status available" message.

    Audit emit: :attr:`EventAction.CONMON_DAEMON_STATUS_QUERIED`.
    Pairs with the v0.9.3 P1.1 :attr:`EventAction.CONMON_DAEMON_STARTED`
    + :attr:`EventAction.CONMON_DAEMON_POLL_FAILED` events for
    end-to-end auditor visibility into daemon health.
    """
    status_file_env = os.environ.get("EVIDENTIA_CONMON_DAEMON_STATUS_FILE", "").strip()
    if not status_file_env:
        raise api_error(
            404,
            "not_found",
            (
                "No daemon-status file configured. Set "
                "EVIDENTIA_CONMON_DAEMON_STATUS_FILE on the server + "
                "pass --status-file=<same path> to evidentia conmon "
                "watch on the daemon side."
            ),
            resource="daemon_state",
        )

    status_file = Path(status_file_env)
    payload = read_daemon_status(status_file)
    if payload is None:
        raise api_error(
            404,
            "not_found",
            (
                f"Daemon status not available: {status_file} missing "
                "or unparseable. Daemon may not have started yet, or "
                "the file is mid-write — retry after one poll cycle."
            ),
            resource="daemon_state",
        )

    _log.info(
        action=EventAction.CONMON_DAEMON_STATUS_QUERIED,
        outcome=EventOutcome.SUCCESS,
        message=(
            f"Daemon status queried (last_poll_at="
            f"{payload.get('last_poll_at')}, outcome="
            f"{payload.get('last_poll_outcome')})"
        ),
        evidentia={
            "status_file": str(status_file),
            "last_poll_outcome": payload.get("last_poll_outcome"),
        },
    )
    return payload


# ── daemon-history (v0.9.5 P2.3) ──────────────────────────────────


@router.get(
    "/conmon/daemon-history",
    responses=error_responses(
        {
            404: ("History file not configured or missing (``error: not_found``)."),
        }
    ),
)
async def conmon_daemon_history_endpoint(
    limit: int = Query(
        default=50,
        ge=1,
        le=1000,
        description=(
            "Maximum number of recent snapshots to return. Default "
            "50 covers ~2 days at the 1-hour default poll interval. "
            "Capped at 1000."
        ),
    ),
) -> dict[str, Any]:
    """Return recent daemon-status snapshots from the rolling history.

    Returns up to ``limit`` most recent entries from the JSONL
    history file the daemon appends to after each poll. Lets
    operators detect flapping daemons that the point-in-time
    status sidecar can't reveal (rapid success → failure → success
    oscillation).

    Reads ``EVIDENTIA_CONMON_DAEMON_HISTORY_FILE`` env var for the
    file path. Pair with ``--history-file`` on the daemon side so
    both processes share the path.

    Returns:
        200 with ``{"snapshots": [...]}`` (chronological, oldest
        first within the limited window) when the history file
        exists. Empty list if the file exists but no poll cycles
        have completed yet.

        404 when the env var is unset OR the file doesn't exist
        (daemon not yet started, history-file not configured).

    Audit emit: :attr:`EventAction.CONMON_DAEMON_STATUS_QUERIED`
    with ``query_type=history`` to differentiate from point-in-
    time snapshot queries.
    """
    history_file_env = os.environ.get("EVIDENTIA_CONMON_DAEMON_HISTORY_FILE", "").strip()
    if not history_file_env:
        raise api_error(
            404,
            "not_found",
            (
                "No daemon-history file configured. Set "
                "EVIDENTIA_CONMON_DAEMON_HISTORY_FILE on the server + "
                "pass --history-file=<same path> to evidentia conmon "
                "watch on the daemon side."
            ),
            resource="daemon_history",
        )

    history_file = Path(history_file_env)
    if not history_file.is_file():
        raise api_error(
            404,
            "not_found",
            (
                f"Daemon history not available: {history_file} "
                "missing. Daemon may not have completed its first "
                "poll cycle yet."
            ),
            resource="daemon_history",
        )

    snapshots = read_daemon_history(history_file, limit=limit)

    _log.info(
        action=EventAction.CONMON_DAEMON_STATUS_QUERIED,
        outcome=EventOutcome.SUCCESS,
        message=(f"Daemon history queried (returned={len(snapshots)} snapshots, limit={limit})"),
        evidentia={
            "history_file": str(history_file),
            "query_type": "history",
            "returned_count": len(snapshots),
            "limit": limit,
        },
    )
    return {
        "snapshots": snapshots,
        "count": len(snapshots),
        "limit": limit,
    }


# ── mark-completed (v0.10.12) ─────────────────────────────────────


class MarkCompletedRequest(BaseModel):
    slug: NonBlankStr = Field(
        description="Cadence slug (e.g., 'nist-800-53-rev5-ca7').",
    )
    when: date = Field(
        description="ISO-8601 date of cycle completion (YYYY-MM-DD); not after tomorrow.",
    )

    @field_validator("when")
    @classmethod
    def _not_in_the_future(cls, value: date) -> date:
        # A future completion date silences overdue alerts until it passes
        # (v0.13.0 review); completions are recorded after the fact.
        if value > date.today() + timedelta(days=1):
            raise ValueError("when must not be in the future")
        return _plausible(value)


class MarkCompletedResponse(BaseModel):
    slug: str
    framework: str
    activity: str
    previous_last_completed: date | None
    new_last_completed: date


@router.post(
    "/conmon/mark-completed",
    dependencies=[require_role("write")],
    responses=error_responses(
        {
            400: (
                "State file not configured (``error: "
                "feature_unavailable``) or unknown cadence ``slug`` "
                "(``error: invalid_field``)."
            ),
            403: RBAC_DENIED_403,
            503: "The state file cannot be used (``error: feature_unavailable``). Nothing was recorded.",
        }
    ),
)
async def mark_conmon_completed(
    body: MarkCompletedRequest,
) -> MarkCompletedResponse:
    """Record a CONMON cycle completion in the server's state file.

    REST parity with the ``evidentia conmon mark-completed`` CLI
    verb. The verb mutates a YAML ``{slug: last_completed}`` state
    file; over HTTP the server resolves that path from the
    ``EVIDENTIA_CONMON_STATE_FILE`` env var so clients never pass an
    arbitrary filesystem path (the CLI's deprecated
    ``--last-completed-file`` alias is intentionally NOT surfaced —
    only the canonical state-file concept is exposed).

    Persistence + audit: delegates to
    :func:`evidentia_core.conmon.mark_completed`, which atomically
    writes the state file and emits
    :attr:`EventAction.CONMON_CYCLE_MARKED_COMPLETED` with the
    previous + new ``last_completed`` values — the auditor's primary
    evidence that the cycle was performed, not merely scheduled.

    Returns:
        200 with the previous (``None`` on first mark) + new
        completion dates.
        400 when ``EVIDENTIA_CONMON_STATE_FILE`` is unset (the server
        operator has not configured a state file) OR the slug is not a
        registered cadence.
        422 (FastAPI body validation) on a missing/malformed ``when``.
        503 when the state file cannot be read. The answer names it
        without its folder, the server log with it.

    RBAC: ``require_role("write")``.
    """
    state_file_env = os.environ.get("EVIDENTIA_CONMON_STATE_FILE", "").strip()
    if not state_file_env:
        raise api_error(
            400,
            "feature_unavailable",
            (
                "No CONMON state file configured. Set "
                "EVIDENTIA_CONMON_STATE_FILE on the server to the YAML "
                "state-file path the daemon polls."
            ),
            env_var="EVIDENTIA_CONMON_STATE_FILE",
        )

    state_file = Path(state_file_env)
    try:
        previous = mark_completed(state_file, body.slug, body.when, use_lock=True)
    except NewerFormatError:
        raise
    except StateFileError as exc:
        _file_log.warning("POST /api/conmon/mark-completed: %s", exc)
        raise api_error(503, "feature_unavailable", exc.public) from exc
    except ValueError as exc:
        # Unknown cadence slug — mirrors the CLI's exit-1 user error.
        raise api_error(400, "invalid_field", str(exc), field="slug") from exc

    cadence = get_cadence(body.slug)
    assert cadence is not None  # validated by mark_completed

    return MarkCompletedResponse(
        slug=cadence.slug,
        framework=cadence.framework,
        activity=cadence.activity,
        previous_last_completed=previous,
        new_last_completed=body.when,
    )


# ── dedup-list (v0.10.12) ─────────────────────────────────────────


@router.get(
    "/conmon/dedup-list",
    responses=error_responses(
        {
            400: ("Alert-dedup file not configured (``error: feature_unavailable``)."),
        }
    ),
)
async def list_conmon_dedup(
    slug: str | None = Query(
        default=None,
        description="Optional cadence-slug filter (exact match).",
    ),
    suppression_hours: float = Query(
        default=DEFAULT_SUPPRESSION_HOURS,
        ge=0.0,
        description=(
            "Suppression window used for the "
            "'suppression_remaining_minutes' column. Should match the "
            "daemon's --alert-suppression-hours."
        ),
    ),
) -> dict[str, Any]:
    """List the daemon's alert-dedup entries (read-only).

    REST parity with the ``evidentia conmon dedup-list`` CLI verb.
    Reads the alert-dedup JSON state file the ``conmon watch`` daemon
    writes; the server resolves its path from the
    ``EVIDENTIA_CONMON_ALERT_DEDUP_FILE`` env var. A missing file
    yields an empty result (CLI parity — the verb tolerates a
    not-yet-created file).

    Only reads: a damaged file stays as it is, and the daemon sets
    it aside when it next needs it.

    Returns:
        200 with ``{"entries": [...], "count": N,
        "unreadable_records": N, "file_unreadable": bool}``. Each entry
        is ``{cadence_slug, state, channel, last_dispatched_at,
        suppression_remaining_minutes}``, newest-dispatched first.
        ``channel`` is null in an entry of an earlier version, which
        stands for every channel. ``unreadable_records`` counts the
        entries that were left out. ``file_unreadable`` is true when the
        whole file is damaged or cannot be opened.
        400 when ``EVIDENTIA_CONMON_ALERT_DEDUP_FILE`` is unset.

    Auth posture: needs the ``read`` action.
    """
    from datetime import UTC, datetime, timedelta

    dedup_file_env = os.environ.get("EVIDENTIA_CONMON_ALERT_DEDUP_FILE", "").strip()
    if not dedup_file_env:
        raise api_error(
            400,
            "feature_unavailable",
            (
                "No alert-dedup file configured. Set "
                "EVIDENTIA_CONMON_ALERT_DEDUP_FILE on the server to the "
                "JSON dedup-state path the daemon writes (pair with "
                "--alert-dedup-file on the daemon side)."
            ),
            env_var="EVIDENTIA_CONMON_ALERT_DEDUP_FILE",
        )

    deduper = AlertDeduper.from_hours(Path(dedup_file_env), suppression_hours)
    listing = deduper.read_entries(slug_filter=slug)
    now = datetime.now(tz=UTC)
    window = timedelta(hours=suppression_hours)

    entries: list[dict[str, Any]] = []
    for entry in listing.entries:
        remaining_seconds = max(0.0, (entry.last_dispatched + window - now).total_seconds())
        entries.append(
            {
                "cadence_slug": entry.slug,
                "state": entry.state,
                "channel": entry.channel,
                "last_dispatched_at": entry.last_dispatched.isoformat(),
                "suppression_remaining_minutes": round(remaining_seconds / 60.0, 1),
            }
        )

    return {
        "entries": entries,
        "count": len(entries),
        "unreadable_records": listing.unreadable_records,
        "file_unreadable": listing.file_unreadable,
    }
