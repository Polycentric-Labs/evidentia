"""Cadence assertion over the append-only evidence store (v0.13, V13-01).

The conmon state file holds one date per cadence: the last completion an
operator recorded. This module reads the evidence store instead and asks a
different question: does the dated series of artifacts linked to a cadence
show an observation inside every interval of a look-back window?

Two rules from the v0.13 plan are enforced in code, not just prose:

- A gap-free series is evidence of cadence and nothing more. The rendered
  verdict never contains the words "compliant" or "compliance"
  (:meth:`CadenceSeries.describe`, pinned by test).
- Completeness of the record set is a scoping judgement. Counts are reported as
  observed; nothing here asserts that every scan, review or test that happened
  was collected.

Artifacts declare the cadence they satisfy through
``EvidenceArtifact.metadata["cadence_slug"]`` (:data:`CADENCE_SLUG_METADATA_KEY`),
the same convention ``KsiPersistenceCycle.cadence_slug`` uses for KSI evidence.
Pure functions apart from :func:`series_to_finding`'s run-id mint; no I/O. The
`evidentia conmon series` leaf, ``POST /api/conmon/series`` and the MCP tool
``conmon_series`` read the store with
:func:`evidentia_core.conmon.evidence.read_series_evidence` and hand the result
to :func:`assert_series`.
"""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass
from datetime import UTC, date, datetime, time, timedelta
from enum import Enum
from itertools import pairwise
from typing import Literal
from uuid import UUID

from pydantic import Field

from evidentia_core.audit.provenance import CollectionContext, new_run_id
from evidentia_core.conmon.calendar import (
    CONMON_FREQUENCIES,
    CadenceFrequency,
    ConmonCadence,
    get_cadence,
    interval_days_for,
    next_due,
)
from evidentia_core.models.common import (
    EvidentiaModel,
    NonBlankStr,
    Severity,
    current_version,
)
from evidentia_core.models.evidence import EvidenceArtifact
from evidentia_core.models.finding import ComplianceStatus, SecurityFinding

CADENCE_SLUG_METADATA_KEY = "cadence_slug"
"""``EvidenceArtifact.metadata`` key that links an artifact to a cadence slug."""

CADENCE_SOURCE_SYSTEM = "evidentia-cadence"
"""``source_system`` of the findings :func:`series_to_finding` emits."""

TIMESTAMP_SOURCE_METADATA_KEY = "timestamp_source"
"""``EvidenceArtifact.metadata`` key an importer sets to say where ``collected_at`` came from."""

TIMESTAMP_SOURCE_RECORD = "record"
"""``timestamp_source`` value when ``collected_at`` came from the collected record itself."""

TIMESTAMP_SOURCE_COLLECTION_TIME = "collection_time"
"""``timestamp_source`` value when the importer fell back to its own clock."""

COLLECTION_COMPLETE_METADATA_KEY = "collection_complete"
"""``EvidenceArtifact.metadata`` key an importer sets to ``False`` for an incomplete run."""

DEFAULT_LOOKBACK_DAYS = 365
"""Shortest default look-back window: the twelve months HITECH section 13412 asks for.

:func:`resolve_window` takes a longer one for a cadence that needs it."""

MAX_LOOKBACK_DAYS = 36_600
"""Longest look-back window, about a hundred years."""

WindowBasis = Literal["dates", "lookback_days", "cadence", "twelve_months"]
"""What decided where a window starts: a given date, a given number of days, the
interval of the cadence, or the default of twelve months."""

DAY_BASED_TOLERANCE_DAYS = 2
"""Grace added to a day-granular interval before a spacing counts as a gap."""

MONTH_BASED_TOLERANCE_DAYS = 5
"""Grace for month-based cadences, where month-end drift alone moves the
spacing by up to three days (31 January to 28 February to 31 March)."""

_FILES_NAMED = 20
"""A finding names this many unreadable records in its text; its raw data lists all."""

_EVIDENCE_NOT_COMPLIANCE = (
    "A gap-free dated series is evidence of cadence and nothing more; the counts "
    "are what the evidence store holds, not what was performed."
)


class SeriesVerdict(str, Enum):
    """What the dated series shows for the window."""

    CONTINUOUS = "continuous"
    """Every interval in the window holds an observation, within tolerance."""

    GAPPED = "gapped"
    """At least one spacing exceeds the cadence interval plus tolerance."""

    INSUFFICIENT = "insufficient"
    """Fewer than two observations in the window; no spacing to assess."""

    UNKNOWN = "unknown"
    """The slug is not a registered cadence."""


class SeriesObservation(EvidentiaModel):
    """One artifact version that counts towards the series."""

    collected_at: datetime
    lineage_id: str
    version: int = Field(ge=1)
    source_system: str
    newer_version_unreadable: bool = Field(
        default=False,
        description="True when a newer version of the record is stored but could not be read.",
    )


class SeriesGap(EvidentiaModel):
    """A spacing that exceeded the allowed interval."""

    after: datetime = Field(description="Start of the gap: an observation, or the window start.")
    before: datetime = Field(description="End of the gap: the next observation, or the window end.")
    days: int = Field(ge=0, description="Whole days between the two instants.")
    allowed_days: int = Field(ge=0, description="Interval plus tolerance.")
    boundary: bool = Field(
        default=False,
        description="True when one side of the gap is a window edge.",
    )


class CadenceSeries(EvidentiaModel):
    """The dated series for one cadence over a window, with its verdict."""

    slug: NonBlankStr = Field(max_length=128)
    frequency: str | None = Field(default=None)
    interval_days: int | None = Field(default=None)
    window_start: datetime
    window_end: datetime
    tolerance_days: int = Field(ge=0)
    observations: list[SeriesObservation] = Field(default_factory=list)
    gaps: list[SeriesGap] = Field(default_factory=list)
    verdict: SeriesVerdict
    excluded_observations: int = Field(
        default=0,
        ge=0,
        description=(
            "Stored artifacts inside the window that were not counted: an incomplete run "
            "(metadata.collection_complete is false) or a collected_at that the importer "
            "took from its own clock (metadata.timestamp_source is collection_time)."
        ),
    )
    unreadable_files: list[str] = Field(
        default_factory=list,
        description=(
            "Stored records that may belong to the cadence and could not be read, as "
            "'<lineage_id>/v<N>.json' inside the evidence store. The verdict does not count them."
        ),
    )
    window_basis: WindowBasis | None = Field(
        default=None,
        description=(
            "What decided where the window starts: 'dates' (a given date), 'lookback_days' (a given number "
            "of days), 'cadence' (its interval) or 'twelve_months' (the default). Null when not recorded."
        ),
    )
    two_intervals_days: int | None = Field(
        default=None,
        description=(
            "Days that two intervals of the cadence can take, tolerance included. In a shorter window a "
            "cadence that was kept can hold fewer than two observations."
        ),
    )

    def _window_days(self) -> int:
        return _whole_days(self.window_start, self.window_end)

    def _why_this_window(self) -> str:
        """Say what decided where the window starts. Empty when nobody recorded it."""
        if self.window_basis == "dates":
            return " The start of the window was given."
        if self.window_basis == "lookback_days":
            return " The start of the window was given as a number of days before today."
        if self.window_basis == "cadence":
            return (
                " The start of the window was derived from the cadence: two intervals with tolerance take "
                f"{self.two_intervals_days} days."
            )
        if self.window_basis == "twelve_months":
            if self._window_days() > DEFAULT_LOOKBACK_DAYS:
                # The start counts from today when the end lies ahead, so the window is longer.
                return (
                    f" By default, a window that ends in the future starts {DEFAULT_LOOKBACK_DAYS} days before "
                    "today, enough for two intervals of this cadence."
                )
            return (
                f" The window has the default length of {DEFAULT_LOOKBACK_DAYS} days, enough for two "
                "intervals of this cadence."
            )
        return ""

    def _unread_evidence(self) -> str:
        """Say what the verdict had to do without. Empty when everything could be read."""
        if not self.unreadable_files:
            return ""
        lost = len(self.unreadable_files)
        text = (
            f" {lost} stored {'record' if lost == 1 else 'records'} that may belong to this cadence "
            "could not be read, so the verdict rests on incomplete evidence."
        )
        older = sum(observation.newer_version_unreadable for observation in self.observations)
        if older == 1:
            text += " 1 observation comes from an older version of such a record, not from the current one."
        elif older:
            text += f" {older} observations come from older versions of such records, not from the current ones."
        return text

    def describe(self) -> str:
        """One paragraph for humans. The template never asserts compliance."""
        start = self.window_start.date().isoformat()
        end = self.window_end.date().isoformat()
        count = len(self.observations)
        noun = "observation" if count == 1 else "observations"
        head = f"Cadence evidence for {self.slug}: {count} {noun} between {start} and {end}."
        head += self._why_this_window()
        if self.excluded_observations:
            left = self.excluded_observations
            left_noun = "artifact" if left == 1 else "artifacts"
            head += f" {left} stored {left_noun} left out: incomplete runs or collection-time timestamps."
        verdict = SeriesVerdict(self.verdict)
        if verdict is SeriesVerdict.UNKNOWN:
            body = " The slug is not a registered cadence, so no interval could be assessed."
        elif verdict is SeriesVerdict.INSUFFICIENT:
            body = " Fewer than two observations, so no spacing could be assessed."
            if self.two_intervals_days is not None and self._window_days() < self.two_intervals_days:
                body += (
                    f" The window has {self._window_days()} days, and two intervals of this cadence take up "
                    f"to {self.two_intervals_days}, so this can happen to a cadence that was kept."
                )
        elif self.gaps:
            worst = max(self.gaps, key=lambda g: g.days)
            plural = "gap" if len(self.gaps) == 1 else "gaps"
            body = (
                f" {len(self.gaps)} {plural}; the widest is {worst.days} days after "
                f"{worst.after.date().isoformat()} against an allowed {worst.allowed_days}."
            )
        else:
            body = " Every interval holds an observation within tolerance."
        return f"{head}{body} Verdict: {verdict.value}.{self._unread_evidence()} {_EVIDENCE_NOT_COMPLIANCE}"


def _utc(value: datetime) -> datetime:
    return value.replace(tzinfo=UTC) if value.tzinfo is None else value.astimezone(UTC)


def default_window(
    today: date | None = None, *, lookback_days: int = DEFAULT_LOOKBACK_DAYS
) -> tuple[datetime, datetime]:
    """Return ``(start, end)``: ``lookback_days`` ending at the close of ``today`` (UTC)."""
    if lookback_days < 1:
        raise ValueError("lookback_days must be >= 1")
    anchor = today if today is not None else datetime.now(tz=UTC).date()
    end = datetime.combine(anchor, time.max, tzinfo=UTC)
    # The calendar has no day before date.min.
    first = anchor - timedelta(days=min(lookback_days, (anchor - date.min).days))
    return datetime.combine(first, time.min, tzinfo=UTC), end


@dataclass(frozen=True)
class SeriesWindow:
    """A window, and what decided where it starts."""

    start: datetime
    end: datetime
    basis: WindowBasis


def two_intervals_days(cadence: ConmonCadence, tolerance_days: int | None = None) -> int:
    """Days that surely hold two observations of a cadence that was kept.

    The last observation may lie one interval plus tolerance before the end of
    the window, and the one before it as far back again. A spacing counts whole
    days, which makes the one extra day.
    """
    tolerance = default_tolerance_days(cadence) if tolerance_days is None else tolerance_days
    interval = interval_days_for(cadence)
    if interval is None:
        months = CONMON_FREQUENCIES[CadenceFrequency(cadence.frequency)]
        # The longest stretch of so many months, looked up over one cycle of leap years.
        starts = [(year, month) for year in range(2021, 2025) for month in range(1, 13)]
        interval = max(
            (date(year + (month - 1 + months) // 12, (month - 1 + months) % 12 + 1, 1) - date(year, month, 1)).days
            for year, month in starts
        )
    return 2 * (interval + tolerance) + 1


def resolve_window(
    cadence: ConmonCadence,
    *,
    since: date | None = None,
    until: date | None = None,
    lookback_days: int | None = None,
    tolerance_days: int | None = None,
    today: date | None = None,
) -> SeriesWindow:
    """Return the window that a series is asserted over.

    A given date wins, then a given ``lookback_days``, which counts from ``today``.
    Without either the window starts far enough before its end for two intervals of
    the cadence, and never less than :data:`DEFAULT_LOOKBACK_DAYS` before it. If
    ``until`` lies in the future, that length counts from ``today``. The caller
    checks that the end does not precede the start.
    """
    anchor = today if today is not None else datetime.now(tz=UTC).date()
    basis: WindowBasis = "lookback_days"
    if lookback_days is None:
        needed = min(two_intervals_days(cadence, tolerance_days), MAX_LOOKBACK_DAYS)
        lookback_days = max(needed, DEFAULT_LOOKBACK_DAYS)
        basis = "cadence" if needed > DEFAULT_LOOKBACK_DAYS else "twelve_months"
        if until is not None:
            anchor = min(anchor, until)
    start, end = default_window(anchor, lookback_days=lookback_days)
    if since is not None:
        start, basis = datetime.combine(since, time.min, tzinfo=UTC), "dates"
    if until is not None:
        end = datetime.combine(until, time.max, tzinfo=UTC)
    return SeriesWindow(start=start, end=end, basis=basis)


def default_tolerance_days(cadence: ConmonCadence) -> int:
    """Two days for day-granular cadences, five for month-based ones."""
    if interval_days_for(cadence) is not None:
        return DAY_BASED_TOLERANCE_DAYS
    return MONTH_BASED_TOLERANCE_DAYS


def allowed_gap_days(cadence: ConmonCadence, anchor: date, tolerance_days: int) -> int:
    """Longest spacing after ``anchor`` that still counts as on cadence."""
    day_interval = interval_days_for(cadence)
    if day_interval is None:
        day_interval = (next_due(cadence.slug, anchor) - anchor).days
    return day_interval + tolerance_days


def _whole_days(earlier: datetime, later: datetime) -> int:
    return max(0, int((later - earlier).total_seconds() // 86_400))


def latest_versions(artifacts: Iterable[EvidenceArtifact]) -> list[EvidenceArtifact]:
    """One artifact per lineage: the highest version present.

    A corrected version of an observation is the same observation, not a
    second one, so the series counts lineages and reads each lineage's
    current version.
    """
    latest: dict[str, EvidenceArtifact] = {}
    for artifact in artifacts:
        key = artifact.effective_lineage_id
        current = latest.get(key)
        if current is None or artifact.version > current.version:
            latest[key] = artifact
    return list(latest.values())


def _lineage_folder(lineage_id: str) -> str:
    """Return the folder of a lineage in the evidence store, whichever way its UUID is written."""
    try:
        return str(UUID(lineage_id))
    except ValueError:
        return lineage_id


def is_countable_observation(artifact: EvidenceArtifact) -> bool:
    """False when the importer marked the run incomplete or dated it from its own clock.

    Importers that know better than the store record it in metadata:
    :data:`COLLECTION_COMPLETE_METADATA_KEY` is ``False`` for an aborted or
    partial run, and :data:`TIMESTAMP_SOURCE_METADATA_KEY` is
    :data:`TIMESTAMP_SOURCE_COLLECTION_TIME` when ``collected_at`` is the
    import time rather than the time the evidence was produced. Either way
    the artifact is kept in the store but does not satisfy an interval, so
    re-importing a stale or partial export cannot manufacture cadence
    evidence. Artifacts without the keys count as before.
    """
    metadata = artifact.metadata
    if metadata.get(COLLECTION_COMPLETE_METADATA_KEY) is False:
        return False
    return metadata.get(TIMESTAMP_SOURCE_METADATA_KEY) != TIMESTAMP_SOURCE_COLLECTION_TIME


def assert_series(
    slug: str,
    artifacts: Iterable[EvidenceArtifact],
    *,
    window_start: datetime,
    window_end: datetime,
    tolerance_days: int | None = None,
    unreadable_files: Iterable[str] = (),
    window_basis: WindowBasis | None = None,
) -> CadenceSeries:
    """Build the dated series for ``slug`` inside the window and judge it.

    Only artifacts whose ``metadata["cadence_slug"]`` equals ``slug`` are
    considered, so a caller may pass the whole store. Each lineage counts
    once, at its current version (:func:`latest_versions`); the version's
    ``collected_at`` must fall inside ``[window_start, window_end]``, and an
    artifact an importer marked incomplete or collection-time dated is
    reported in ``excluded_observations`` instead of counted
    (:func:`is_countable_observation`). ``tolerance_days`` defaults per
    cadence kind (:func:`default_tolerance_days`). Both window edges are
    assessed: a long silence before the first observation or after the last
    one is a gap flagged ``boundary``.

    ``unreadable_files`` names the current records that could not be read
    (:func:`evidentia_core.conmon.evidence.read_series_evidence`). They do not
    change the verdict. The series carries them, and an observation whose
    newer version is among them says so.

    ``window_basis`` is what :func:`resolve_window` says about the window. The
    series repeats it.
    """
    start = _utc(window_start)
    end = _utc(window_end)
    if end < start:
        raise ValueError("window_end must not precede window_start")
    cadence = get_cadence(slug)
    in_window = [
        artifact
        for artifact in latest_versions(a for a in artifacts if a.metadata.get(CADENCE_SLUG_METADATA_KEY) == slug)
        if start <= _utc(artifact.collected_at) <= end
    ]
    counted = [artifact for artifact in in_window if is_countable_observation(artifact)]
    excluded = len(in_window) - len(counted)
    unreadable = list(unreadable_files)
    superseded = {name.partition("/")[0] for name in unreadable}
    observations = sorted(
        (
            SeriesObservation(
                collected_at=_utc(artifact.collected_at),
                lineage_id=artifact.effective_lineage_id,
                version=artifact.version,
                source_system=artifact.source_system,
                newer_version_unreadable=_lineage_folder(artifact.effective_lineage_id) in superseded,
            )
            for artifact in counted
        ),
        key=lambda o: (o.collected_at, o.lineage_id, o.version),
    )
    if cadence is None:
        return CadenceSeries(
            slug=slug,
            window_start=start,
            window_end=end,
            tolerance_days=tolerance_days or 0,
            observations=observations,
            verdict=SeriesVerdict.UNKNOWN,
            excluded_observations=excluded,
            unreadable_files=unreadable,
            window_basis=window_basis,
        )
    tolerance = tolerance_days if tolerance_days is not None else default_tolerance_days(cadence)
    if tolerance < 0:
        raise ValueError("tolerance_days must be >= 0")
    base = {
        "slug": slug,
        "frequency": str(cadence.frequency),
        "interval_days": interval_days_for(cadence),
        "window_start": start,
        "window_end": end,
        "tolerance_days": tolerance,
        "observations": observations,
        "excluded_observations": excluded,
        "unreadable_files": unreadable,
        "window_basis": window_basis,
        "two_intervals_days": two_intervals_days(cadence, tolerance),
    }
    if len(observations) < 2:
        return CadenceSeries(**base, verdict=SeriesVerdict.INSUFFICIENT)

    gaps: list[SeriesGap] = []
    edges: list[tuple[datetime, datetime, bool]] = [
        (start, observations[0].collected_at, True),
        *((previous.collected_at, current.collected_at, False) for previous, current in pairwise(observations)),
        (observations[-1].collected_at, end, True),
    ]
    for after, before, boundary in edges:
        allowed = allowed_gap_days(cadence, after.date(), tolerance)
        days = _whole_days(after, before)
        if days > allowed:
            gaps.append(SeriesGap(after=after, before=before, days=days, allowed_days=allowed, boundary=boundary))
    verdict = SeriesVerdict.GAPPED if gaps else SeriesVerdict.CONTINUOUS
    return CadenceSeries(**base, gaps=gaps, verdict=verdict)


def series_to_finding(series: CadenceSeries, *, run_id: str | None = None) -> SecurityFinding | None:
    """Emit a finding for a series that is not an all-clear; None otherwise.

    The id is deterministic in ``(slug, window)`` so a re-run over the same
    window upserts rather than duplicates. A gapped series is a failed cadence
    check (``compliance_status=FAIL``, medium severity). An insufficient one is
    ``UNKNOWN`` at low severity, and so is a continuous one while a record that
    may belong to it could not be read. The description repeats the evidence-not-
    compliance rule so the finding cannot be read as a compliance verdict.
    """
    verdict = SeriesVerdict(series.verdict)
    if verdict is SeriesVerdict.UNKNOWN:
        return None
    if verdict is SeriesVerdict.CONTINUOUS and not series.unreadable_files:
        return None
    cadence = get_cadence(series.slug)
    window = f"{series.window_start.date().isoformat()}:{series.window_end.date().isoformat()}"
    if verdict is SeriesVerdict.GAPPED:
        widest = max(series.gaps, key=lambda g: g.days)
        title = (
            f"Cadence gap: {widest.days} days between observations against an allowed "
            f"{widest.allowed_days} ({series.slug})"
        )
        severity, status = Severity.MEDIUM, ComplianceStatus.FAIL
    elif verdict is SeriesVerdict.INSUFFICIENT:
        title = f"Cadence series too short to assess ({series.slug})"
        severity, status = Severity.LOW, ComplianceStatus.UNKNOWN
    else:
        title = f"Cadence evidence could not be read ({series.slug})"
        severity, status = Severity.LOW, ComplianceStatus.UNKNOWN
    description = series.describe()
    if series.unreadable_files:
        more = len(series.unreadable_files) - _FILES_NAMED
        named = ", ".join(series.unreadable_files[:_FILES_NAMED])
        description += f" Could not be read: {named}{f' and {more} more' if more > 0 else ''}."
    context = CollectionContext(
        collector_id=CADENCE_SOURCE_SYSTEM,
        collector_version=current_version(),
        run_id=run_id or new_run_id(),
        credential_identity="local-evidence-store",
        source_system_id=f"evidence-store:{series.slug}",
    )
    return SecurityFinding(
        title=title,
        description=description,
        severity=severity,
        compliance_status=status,
        source_system=CADENCE_SOURCE_SYSTEM,
        source_finding_id=f"{series.slug}:{window}",
        resource_type="conmon-cadence",
        resource_id=series.slug,
        collection_context=context,
        raw_data={
            "series": series.model_dump(mode="json"),
            "citation": cadence.citation if cadence is not None else None,
        },
    )


def latest_observations(artifacts: Iterable[EvidenceArtifact], *, as_of: date | None = None) -> dict[str, date]:
    """Map every cadence slug seen in ``artifacts`` to its latest observation date.

    Only artifacts carrying :data:`CADENCE_SLUG_METADATA_KEY` count, each
    lineage at its current version, and only artifacts
    :func:`is_countable_observation` accepts. ``as_of`` bounds the answer:
    an artifact dated after that day is ignored, so an as-of check does not
    anchor on evidence the store received later, and a future-dated
    artifact cannot keep a cadence current. This is the evidence-store
    stand-in for a state-file date: the last time the store saw evidence for
    the cadence, in UTC.
    """
    latest: dict[str, date] = {}
    for artifact in latest_versions(artifacts):
        slug = artifact.metadata.get(CADENCE_SLUG_METADATA_KEY)
        if not isinstance(slug, str) or not slug:
            continue
        if not is_countable_observation(artifact):
            continue
        observed = _utc(artifact.collected_at).date()
        if as_of is not None and observed > as_of:
            continue
        if slug not in latest or observed > latest[slug]:
            latest[slug] = observed
    return latest


def merge_evidence_anchors(state: dict[str, date], observed: dict[str, date]) -> dict[str, date]:
    """Fill state-file gaps from the evidence store; the state file always wins.

    A slug the operator recorded keeps the recorded date even when the store
    holds a later observation (the record is the operator's statement, the
    store is corroboration). A slug absent from the state file takes the
    store's latest observation. Returns a new mapping.
    """
    merged = dict(observed)
    merged.update(state)
    return merged


def series_verdicts(
    artifacts: Iterable[EvidenceArtifact],
    slugs: Iterable[str],
    *,
    today: date | None = None,
    lookback_days: int | None = None,
) -> dict[str, SeriesVerdict]:
    """Assert the series of each slug and return its verdict.

    Every cadence has a window of its own (:func:`resolve_window`) unless
    ``lookback_days`` sets one length for all of them.
    """
    pool = list(artifacts)
    verdicts: dict[str, SeriesVerdict] = {}
    for slug in slugs:
        cadence = get_cadence(slug)
        if cadence is None:
            verdicts[slug] = SeriesVerdict.UNKNOWN
            continue
        window = resolve_window(cadence, lookback_days=lookback_days, today=today)
        series = assert_series(slug, pool, window_start=window.start, window_end=window.end)
        verdicts[slug] = SeriesVerdict(series.verdict)
    return verdicts


__all__: list[str] = [
    "CADENCE_SLUG_METADATA_KEY",
    "CADENCE_SOURCE_SYSTEM",
    "DAY_BASED_TOLERANCE_DAYS",
    "DEFAULT_LOOKBACK_DAYS",
    "MAX_LOOKBACK_DAYS",
    "MONTH_BASED_TOLERANCE_DAYS",
    "CadenceSeries",
    "SeriesGap",
    "SeriesObservation",
    "SeriesVerdict",
    "SeriesWindow",
    "WindowBasis",
    "allowed_gap_days",
    "assert_series",
    "default_tolerance_days",
    "default_window",
    "latest_observations",
    "merge_evidence_anchors",
    "resolve_window",
    "series_to_finding",
    "series_verdicts",
    "two_intervals_days",
]
