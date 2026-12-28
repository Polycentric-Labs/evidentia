"""Cadence series assertion (v0.13, V13-01): verdicts, gaps, tolerance, wording."""

from __future__ import annotations

from collections.abc import Callable
from datetime import UTC, date, datetime, timedelta
from typing import Any

import pytest
from evidentia_core.conmon.calendar import BUNDLED_CADENCES, ConmonCadence, get_cadence
from evidentia_core.conmon.series import (
    CADENCE_SLUG_METADATA_KEY,
    CADENCE_SOURCE_SYSTEM,
    CadenceSeries,
    SeriesVerdict,
    allowed_gap_days,
    assert_series,
    default_tolerance_days,
    default_window,
    resolve_window,
    series_to_finding,
)
from evidentia_core.models.evidence import EvidenceArtifact, EvidenceType
from evidentia_core.models.finding import ComplianceStatus

WEEKLY = "pci-dss-11-6-1-weekly"
MONTHLY = "nist-800-53-rev5-ca7"


def _artifact(collected: datetime, slug: str | None = WEEKLY, source: str = "nessus") -> EvidenceArtifact:
    metadata = {CADENCE_SLUG_METADATA_KEY: slug} if slug else {}
    return EvidenceArtifact.model_validate(
        {
            "title": f"scan {collected.date().isoformat()}",
            "evidence_type": EvidenceType.TEST_RESULT,
            "source_system": source,
            "collected_by": "test-runner@example.com",
            "collected_at": collected,
            "content": {"ok": True},
            "metadata": metadata,
        }
    )


def _weekly_series(start: datetime, count: int, step_days: int = 7) -> list[EvidenceArtifact]:
    return [_artifact(start + timedelta(days=step_days * i)) for i in range(count)]


START = datetime(2026, 6, 1, 12, tzinfo=UTC)


class TestVerdicts:
    def test_continuous_weekly(self) -> None:
        artifacts = _weekly_series(START, 8)
        series = assert_series(WEEKLY, artifacts, window_start=START, window_end=START + timedelta(days=49))
        assert series.verdict == SeriesVerdict.CONTINUOUS
        assert series.gaps == []
        assert len(series.observations) == 8
        assert series.tolerance_days == 2
        assert series.interval_days == 7

    def test_missing_week_is_a_gap(self) -> None:
        artifacts = _weekly_series(START, 8)
        del artifacts[3]
        series = assert_series(WEEKLY, artifacts, window_start=START, window_end=START + timedelta(days=49))
        assert series.verdict == SeriesVerdict.GAPPED
        assert len(series.gaps) == 1
        gap = series.gaps[0]
        assert (gap.days, gap.allowed_days, gap.boundary) == (14, 9, False)

    def test_tolerance_edge(self) -> None:
        on_edge = _weekly_series(START, 4, step_days=9)
        over = _weekly_series(START, 4, step_days=10)
        window_end = START + timedelta(days=30)
        assert (
            assert_series(WEEKLY, on_edge, window_start=START, window_end=window_end).verdict
            == SeriesVerdict.CONTINUOUS
        )
        assert assert_series(WEEKLY, over, window_start=START, window_end=window_end).verdict == SeriesVerdict.GAPPED

    def test_explicit_tolerance_overrides_default(self) -> None:
        artifacts = _weekly_series(START, 4, step_days=10)
        series = assert_series(
            WEEKLY,
            artifacts,
            window_start=START,
            window_end=START + timedelta(days=30),
            tolerance_days=3,
        )
        assert series.verdict == SeriesVerdict.CONTINUOUS

    def test_silence_after_last_observation_is_a_boundary_gap(self) -> None:
        artifacts = _weekly_series(START, 4)
        series = assert_series(WEEKLY, artifacts, window_start=START, window_end=START + timedelta(days=60))
        assert series.verdict == SeriesVerdict.GAPPED
        assert [g.boundary for g in series.gaps] == [True]
        assert series.gaps[0].days == 39

    def test_single_observation_is_insufficient(self) -> None:
        series = assert_series(WEEKLY, [_artifact(START)], window_start=START, window_end=START + timedelta(days=30))
        assert series.verdict == SeriesVerdict.INSUFFICIENT
        assert series.gaps == []

    def test_unknown_slug(self) -> None:
        series = assert_series(
            "no-such-cadence",
            [_artifact(START, slug="no-such-cadence")],
            window_start=START,
            window_end=START + timedelta(days=30),
        )
        assert series.verdict == SeriesVerdict.UNKNOWN
        assert len(series.observations) == 1

    def test_only_matching_slug_and_window_count(self) -> None:
        inside = _weekly_series(START, 3)
        other = [_artifact(START + timedelta(days=1), slug=MONTHLY)]
        unlinked = [_artifact(START + timedelta(days=2), slug=None)]
        outside = [_artifact(START - timedelta(days=30))]
        series = assert_series(
            WEEKLY,
            inside + other + unlinked + outside,
            window_start=START,
            window_end=START + timedelta(days=14),
        )
        assert len(series.observations) == 3

    def test_window_order_is_validated(self) -> None:
        with pytest.raises(ValueError, match="window_end"):
            assert_series(WEEKLY, [], window_start=START, window_end=START - timedelta(days=1))


class TestMonthBased:
    def test_month_end_drift_is_not_a_gap(self) -> None:
        dates = [date(2026, 1, 31), date(2026, 2, 28), date(2026, 3, 31), date(2026, 4, 30)]
        artifacts = [_artifact(datetime(d.year, d.month, d.day, 9, tzinfo=UTC), slug=MONTHLY) for d in dates]
        series = assert_series(
            MONTHLY,
            artifacts,
            window_start=datetime(2026, 1, 31, tzinfo=UTC),
            window_end=datetime(2026, 4, 30, 23, 59, tzinfo=UTC),
        )
        assert series.verdict == SeriesVerdict.CONTINUOUS
        assert series.tolerance_days == 5
        assert series.interval_days is None
        assert series.frequency == "monthly"

    def test_skipped_month_is_a_gap(self) -> None:
        dates = [date(2026, 1, 31), date(2026, 3, 31), date(2026, 4, 30)]
        artifacts = [_artifact(datetime(d.year, d.month, d.day, 9, tzinfo=UTC), slug=MONTHLY) for d in dates]
        series = assert_series(
            MONTHLY,
            artifacts,
            window_start=datetime(2026, 1, 31, tzinfo=UTC),
            window_end=datetime(2026, 4, 30, 23, 59, tzinfo=UTC),
        )
        assert series.verdict == SeriesVerdict.GAPPED
        assert series.gaps[0].days == 59
        assert series.gaps[0].allowed_days == 33


class TestWording:
    def test_describe_never_claims_compliance(self) -> None:
        for artifacts, window_end in (
            (_weekly_series(START, 8), START + timedelta(days=49)),
            (_weekly_series(START, 3, step_days=20), START + timedelta(days=60)),
            ([_artifact(START)], START + timedelta(days=10)),
        ):
            text = assert_series(WEEKLY, artifacts, window_start=START, window_end=window_end).describe()
            assert "complian" not in text.lower()
            assert "evidence of cadence" in text

    def test_describe_names_the_widest_gap(self) -> None:
        artifacts = _weekly_series(START, 8)
        del artifacts[3]
        text = assert_series(WEEKLY, artifacts, window_start=START, window_end=START + timedelta(days=49)).describe()
        assert "14 days after 2026-06-15 against an allowed 9" in text
        assert "Verdict: gapped." in text


class TestFinding:
    def _gapped(self) -> CadenceSeries:
        artifacts = _weekly_series(START, 8)
        del artifacts[3]
        return assert_series(WEEKLY, artifacts, window_start=START, window_end=START + timedelta(days=49))

    def test_gapped_series_becomes_a_failed_cadence_check(self) -> None:
        finding = series_to_finding(self._gapped(), run_id="01TESTRUN")
        assert finding is not None
        assert finding.compliance_status == ComplianceStatus.FAIL
        assert finding.source_system == CADENCE_SOURCE_SYSTEM
        assert finding.source_finding_id == f"{WEEKLY}:2026-06-01:2026-07-20"
        assert finding.collection_context.run_id == "01TESTRUN"
        assert "complian" not in finding.description.lower()
        assert finding.raw_data["citation"] == "PCI DSS v4.0.1 Requirement 11.6.1"

    def test_finding_id_is_deterministic_in_slug_and_window(self) -> None:
        first = series_to_finding(self._gapped())
        second = series_to_finding(self._gapped())
        assert first is not None and second is not None
        assert first.id == second.id

    def test_continuous_series_emits_nothing(self) -> None:
        series = assert_series(
            WEEKLY,
            _weekly_series(START, 8),
            window_start=START,
            window_end=START + timedelta(days=49),
        )
        assert series_to_finding(series) is None

    def test_insufficient_series_is_unknown_status(self) -> None:
        series = assert_series(WEEKLY, [_artifact(START)], window_start=START, window_end=START + timedelta(days=10))
        finding = series_to_finding(series)
        assert finding is not None
        assert finding.compliance_status == ComplianceStatus.UNKNOWN


def _three_weeks(artifacts: list[EvidenceArtifact], *unreadable: str) -> CadenceSeries:
    """The series of ``artifacts`` over three weeks, next to records that could not be read."""
    return assert_series(
        WEEKLY,
        artifacts,
        window_start=START,
        window_end=START + timedelta(days=21),
        unreadable_files=unreadable,
    )


class TestUnreadableEvidence:
    """The series says what it had to do without, and keeps its verdict."""

    LOST = "00000000-0000-4000-8000-000000000001/v1.json"
    SHAPES = (
        pytest.param(4, 7, SeriesVerdict.CONTINUOUS, id="continuous"),
        pytest.param(2, 21, SeriesVerdict.GAPPED, id="gapped"),
        pytest.param(1, 7, SeriesVerdict.INSUFFICIENT, id="insufficient"),
    )

    @pytest.mark.parametrize(("count", "step_days", "verdict"), SHAPES)
    def test_the_verdict_stays_and_the_text_says_what_is_missing(
        self, count: int, step_days: int, verdict: SeriesVerdict
    ) -> None:
        artifacts = _weekly_series(START, count, step_days)
        complete, series = _three_weeks(artifacts), _three_weeks(artifacts, self.LOST)
        assert series.verdict == complete.verdict == verdict
        assert (series.observations, series.gaps) == (complete.observations, complete.gaps)
        assert (complete.unreadable_files, series.unreadable_files) == ([], [self.LOST])
        assert "could not be read" not in complete.describe()
        text = series.describe()
        assert f"Verdict: {verdict.value}." in text
        assert "1 stored record that may belong to this cadence could not be read" in text
        assert "older version" not in text
        assert "complian" not in text.lower()

    def test_the_text_counts_the_records(self) -> None:
        series = _three_weeks(_weekly_series(START, 4), self.LOST, "00000000-0000-4000-8000-000000000002/")
        assert "2 stored records that may belong to this cadence could not be read" in series.describe()

    @pytest.mark.parametrize("written", [str, str.upper, "{{{}}}".format], ids=["lower", "upper", "braces"])
    def test_an_observation_with_an_unreadable_successor_is_marked(self, written: Callable[[str], str]) -> None:
        """The store files every spelling of a UUID under one name."""
        artifacts = _weekly_series(START, 4)
        folders = [artifact.id for artifact in artifacts]
        for artifact in artifacts:
            artifact.id = written(artifact.id)
        series = _three_weeks(artifacts, f"{folders[1]}/v2.json", f"{folders[2]}/v2.json")
        assert [o.newer_version_unreadable for o in series.observations] == [False, True, True, False]
        assert (
            "2 observations come from older versions of such records, not from the current ones." in series.describe()
        )

    def test_an_identifier_that_is_no_uuid_is_an_ordinary_observation(self) -> None:
        artifacts = _weekly_series(START, 4)
        artifacts[0].id = "not-a-uuid"
        series = _three_weeks(artifacts, f"{artifacts[1].id}/v2.json")
        assert [o.newer_version_unreadable for o in series.observations] == [False, True, False, False]
        assert "1 observation comes from an older version of such a record, not from the current one." in (
            series.describe()
        )

    def test_a_continuous_series_without_all_its_evidence_becomes_a_finding(self) -> None:
        artifacts = _weekly_series(START, 4)
        assert series_to_finding(_three_weeks(artifacts)) is None
        finding = series_to_finding(_three_weeks(artifacts, self.LOST))
        short = series_to_finding(_three_weeks(artifacts[:1]))
        assert finding is not None and short is not None
        assert finding.title == f"Cadence evidence could not be read ({WEEKLY})"
        assert self.LOST in finding.description
        assert "complian" not in finding.description.lower()
        assert (finding.severity, finding.compliance_status) == (short.severity, ComplianceStatus.UNKNOWN)
        assert finding.raw_data["series"]["unreadable_files"] == [self.LOST]
        # One id for each cadence and window, so that a later run replaces the finding.
        assert finding.id == short.id

    @pytest.mark.parametrize(("count", "step_days", "verdict"), SHAPES[1:])
    def test_the_other_findings_name_the_files_too(self, count: int, step_days: int, verdict: SeriesVerdict) -> None:
        artifacts = _weekly_series(START, count, step_days)
        plain = series_to_finding(_three_weeks(artifacts))
        finding = series_to_finding(_three_weeks(artifacts, self.LOST))
        assert plain is not None and finding is not None
        assert (finding.id, finding.title, finding.severity, finding.compliance_status) == (
            plain.id,
            plain.title,
            plain.severity,
            plain.compliance_status,
        )
        assert finding.raw_data["series"]["verdict"] == verdict.value
        assert self.LOST in finding.description
        assert self.LOST not in plain.description

    def test_a_finding_names_twenty_files_and_carries_all(self) -> None:
        lost = [f"00000000-0000-4000-8000-0000000000{number}/v1.json" for number in range(10, 32)]
        finding = series_to_finding(_three_weeks(_weekly_series(START, 4), *lost))
        assert finding is not None
        assert [name in finding.description for name in lost] == [True] * 20 + [False] * 2
        assert "and 2 more" in finding.description
        assert finding.raw_data["series"]["unreadable_files"] == lost

    def test_an_unknown_cadence_carries_the_files_as_well(self) -> None:
        series = assert_series(
            "no-such-cadence", [], window_start=START, window_end=START, unreadable_files=[self.LOST]
        )
        assert (series.verdict, series.unreadable_files) == (SeriesVerdict.UNKNOWN.value, [self.LOST])
        assert series_to_finding(series) is None


class TestDefaultWindow:
    def test_default_window_is_a_year_ending_today(self) -> None:
        start, end = default_window(date(2026, 9, 6))
        assert (start.date(), end.date()) == (date(2025, 9, 6), date(2026, 9, 6))
        assert start.tzinfo is UTC and end.tzinfo is UTC

    def test_lookback_must_be_positive(self) -> None:
        with pytest.raises(ValueError):
            default_window(date(2026, 9, 6), lookback_days=0)


ANNUAL = "fedramp-conmon-annual"
TODAY = date(2026, 12, 27)


def _cadence(slug: str) -> ConmonCadence:
    cadence = get_cadence(slug)
    assert cadence is not None
    return cadence


def _kept_as_late_as_allowed(cadence: ConmonCadence, start: datetime, end: datetime) -> list[EvidenceArtifact]:
    """The fewest observations that never leave a gap, counted back from the end of the window."""
    tolerance = default_tolerance_days(cadence)
    found, later = [], end
    while later > start:
        # A spacing counts whole days, so almost a day more than allowed goes unnoticed.
        spacing = allowed_gap_days(cadence, later.date(), tolerance) + 6
        earlier = later - timedelta(days=spacing) + timedelta(microseconds=1)
        while (later - earlier).days > allowed_gap_days(cadence, earlier.date(), tolerance):
            earlier += timedelta(days=1)
        found.append(_artifact(earlier, slug=cadence.slug))
        later = earlier
    return found


class TestWindowFromTheCadence:
    @pytest.mark.parametrize("today", [date(2024, 2, 29), date(2026, 3, 31), date(2026, 8, 31), TODAY])
    @pytest.mark.parametrize("cadence", BUNDLED_CADENCES, ids=lambda cadence: cadence.slug)
    def test_a_cadence_that_was_kept_is_never_insufficient(self, cadence: ConmonCadence, today: date) -> None:
        window = resolve_window(cadence, today=today)
        kept = _kept_as_late_as_allowed(cadence, window.start, window.end)
        series = assert_series(cadence.slug, kept, window_start=window.start, window_end=window.end)
        assert len(series.observations) >= 2
        assert series.verdict != SeriesVerdict.INSUFFICIENT, series.describe()
        # The edge of the window is no observation, and the months after it can be shorter.
        assert all(gap.boundary for gap in series.gaps), series.describe()

    @pytest.mark.parametrize(
        ("slug", "days", "basis"),
        [
            (WEEKLY, 365, "twelve_months"),
            (MONTHLY, 365, "twelve_months"),
            ("nerc-cip-007-r2-patch-evaluation", 365, "twelve_months"),
            ("glba-314-4-d-semiannual-vulnerability-assessment", 379, "cadence"),
            (ANNUAL, 743, "cadence"),
            ("cmmc-l2-triennial", 2203, "cadence"),
        ],
    )
    def test_its_length_follows_the_cadence(self, slug: str, days: int, basis: str) -> None:
        window = resolve_window(_cadence(slug), today=TODAY)
        assert (window.start, window.end) == default_window(TODAY, lookback_days=days)
        assert window.basis == basis

    def test_a_given_length_wins(self) -> None:
        window = resolve_window(_cadence(ANNUAL), lookback_days=365, today=TODAY)
        assert (window.start, window.end) == default_window(TODAY, lookback_days=365)
        assert window.basis == "lookback_days"
        with pytest.raises(ValueError):
            resolve_window(_cadence(ANNUAL), lookback_days=0, today=TODAY)

    def test_given_dates_win(self) -> None:
        window = resolve_window(
            _cadence(ANNUAL), since=date(2026, 1, 1), until=date(2026, 6, 30), lookback_days=9, today=TODAY
        )
        assert (window.start.date(), window.end.date(), window.basis) == (
            date(2026, 1, 1),
            date(2026, 6, 30),
            "dates",
        )

    def test_one_given_date_leaves_the_other_to_the_default(self) -> None:
        since = resolve_window(_cadence(ANNUAL), since=date(2026, 1, 1), today=TODAY)
        assert (since.start.date(), since.end.date(), since.basis) == (date(2026, 1, 1), TODAY, "dates")
        for end in (date(2021, 6, 30), date(2026, 6, 30), TODAY):
            annual = resolve_window(_cadence(ANNUAL), until=end, today=TODAY)
            assert (annual.start, annual.end) == default_window(end, lookback_days=743)
            assert annual.basis == "cadence"
            weekly = resolve_window(_cadence(WEEKLY), until=end, today=TODAY)
            assert (weekly.start, weekly.end) == default_window(end, lookback_days=365)
            assert weekly.basis == "twelve_months"

    def test_an_end_in_the_future_does_not_move_the_start(self) -> None:
        """No evidence lies ahead, so a later start would only hide evidence that is there."""
        end = TODAY + timedelta(days=60)
        window = resolve_window(_cadence(ANNUAL), until=end, today=TODAY)
        assert window.start == resolve_window(_cadence(ANNUAL), today=TODAY).start
        assert (window.end.date(), window.basis) == (end, "cadence")

    def test_a_given_length_still_counts_from_today_when_an_end_is_given(self) -> None:
        window = resolve_window(_cadence(ANNUAL), until=date(2026, 6, 30), lookback_days=800, today=TODAY)
        assert window.start == default_window(TODAY, lookback_days=800)[0]
        assert (window.end.date(), window.basis) == (date(2026, 6, 30), "lookback_days")

    @pytest.mark.parametrize("cadence", BUNDLED_CADENCES, ids=lambda cadence: cadence.slug)
    def test_a_kept_cadence_can_be_judged_for_a_past_period(self, cadence: ConmonCadence) -> None:
        window = resolve_window(cadence, until=date(2025, 3, 31), today=TODAY)
        kept = _kept_as_late_as_allowed(cadence, window.start, window.end)
        series = assert_series(cadence.slug, kept, window_start=window.start, window_end=window.end)
        assert series.verdict != SeriesVerdict.INSUFFICIENT, series.describe()

    def test_an_end_at_the_first_day_of_the_calendar_is_no_crash(self) -> None:
        window = resolve_window(_cadence(ANNUAL), until=date.min, today=TODAY)
        assert (window.start.date(), window.end.date()) == (date.min, date.min)
        series = assert_series(ANNUAL, [], window_start=window.start, window_end=window.end)
        assert series.verdict == SeriesVerdict.INSUFFICIENT

    def test_a_longer_grace_period_needs_a_longer_window(self) -> None:
        window = resolve_window(_cadence(ANNUAL), tolerance_days=60, today=TODAY)
        assert (window.start, window.end) == default_window(TODAY, lookback_days=2 * (366 + 60) + 1)

    def test_an_absurd_grace_period_does_not_leave_the_calendar(self) -> None:
        window = resolve_window(_cadence(ANNUAL), tolerance_days=10**9, today=TODAY)
        assert (window.start, window.end) == default_window(TODAY, lookback_days=36_600)

    @pytest.mark.parametrize(
        ("options", "slug", "says"),
        [
            ({}, ANNUAL, "The start of the window was derived from the cadence: two intervals with tolerance take 743"),
            ({}, WEEKLY, "The window has the default length of 365 days, enough for two intervals"),
            ({"lookback_days": 800}, ANNUAL, "The start of the window was given as a number of days before today."),
            (
                {"lookback_days": 800, "until": date(2026, 6, 30)},
                ANNUAL,
                "The start of the window was given as a number of days before today.",
            ),
            ({"until": date(2026, 6, 30)}, WEEKLY, "The window has the default length of 365 days"),
            (
                {"until": TODAY + timedelta(days=60)},
                WEEKLY,
                "By default, a window that ends in the future starts 365 days before today, enough for two intervals",
            ),
            ({"since": date(2026, 1, 1)}, ANNUAL, "The start of the window was given."),
        ],
    )
    def test_the_result_says_which_window_and_why(self, options: dict[str, Any], slug: str, says: str) -> None:
        window = resolve_window(_cadence(slug), today=TODAY, **options)
        series = assert_series(slug, [], window_start=window.start, window_end=window.end, window_basis=window.basis)
        assert series.window_basis == window.basis
        assert says in series.describe()
        assert says in series_to_finding(series).description  # type: ignore[union-attr]

    @pytest.mark.parametrize("ahead", [0, 1, 155])
    def test_the_text_names_the_default_length_only_for_a_window_that_has_it(self, ahead: int) -> None:
        window = resolve_window(_cadence(WEEKLY), until=TODAY + timedelta(days=ahead), today=TODAY)
        series = assert_series(WEEKLY, [], window_start=window.start, window_end=window.end, window_basis=window.basis)
        assert series.window_basis == "twelve_months"
        assert (series.window_end.date() - series.window_start.date()).days == 365 + ahead
        assert ("length of 365 days" in series.describe()) is (ahead == 0)

    def test_a_window_too_short_for_the_question_is_named(self) -> None:
        def text(days: int) -> str:
            window = resolve_window(_cadence(ANNUAL), lookback_days=days, today=TODAY)
            series = assert_series(ANNUAL, [], window_start=window.start, window_end=window.end)
            assert (series.verdict, series.two_intervals_days) == (SeriesVerdict.INSUFFICIENT, 743)
            return series.describe()

        assert "The window has 365 days, and two intervals of this cadence take up to 743" in text(365)
        assert "two intervals of this cadence take" not in text(743)

    def test_a_caller_that_does_not_say_leaves_it_open(self) -> None:
        series = assert_series(WEEKLY, [], window_start=START, window_end=START + timedelta(days=400))
        assert series.window_basis is None
        assert "window" not in series.describe()
