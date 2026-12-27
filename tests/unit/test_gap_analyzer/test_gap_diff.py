"""Tests for the v0.3.0 gap-diff compute + renderers."""

from __future__ import annotations

import pytest
from evidentia_core.gap_diff import (
    compute_gap_diff,
    render_github_annotations,
    render_markdown,
)
from evidentia_core.models.gap import (
    ControlGap,
    GapAnalysisReport,
    GapSeverity,
    GapStatus,
    ImplementationEffort,
)
from evidentia_core.models.gap_diff import GapDiff


def _gap(
    framework: str,
    control_id: str,
    severity: GapSeverity = GapSeverity.HIGH,
    status: GapStatus = GapStatus.OPEN,
    priority: float = 1.5,
) -> ControlGap:
    return ControlGap(
        framework=framework,
        control_id=control_id,
        control_title=f"{control_id} title",
        control_description="desc",
        gap_severity=severity,
        implementation_status="missing",
        gap_description="gap",
        remediation_guidance="fix",
        implementation_effort=ImplementationEffort.MEDIUM,
        priority_score=priority,
        status=status,
    )


def _report(org: str, gaps: list[ControlGap], frameworks: list[str] | None = None) -> GapAnalysisReport:
    return GapAnalysisReport(
        organization=org,
        frameworks_analyzed=frameworks or sorted({g.framework for g in gaps}) or ["fw"],
        total_controls_required=10,
        total_controls_in_inventory=9,
        total_gaps=len(gaps),
        critical_gaps=sum(1 for g in gaps if g.gap_severity == GapSeverity.CRITICAL.value),
        high_gaps=sum(1 for g in gaps if g.gap_severity == GapSeverity.HIGH.value),
        medium_gaps=sum(1 for g in gaps if g.gap_severity == GapSeverity.MEDIUM.value),
        low_gaps=sum(1 for g in gaps if g.gap_severity == GapSeverity.LOW.value),
        informational_gaps=0,
        coverage_percentage=90.0,
        gaps=gaps,
        efficiency_opportunities=[],
        prioritized_roadmap=[g.id for g in gaps],
    )


# -----------------------------------------------------------------------------
# compute_gap_diff — classification
# -----------------------------------------------------------------------------


def test_identical_reports_yield_unchanged_entries() -> None:
    gaps = [_gap("nist", "AC-2"), _gap("nist", "AU-2", GapSeverity.MEDIUM)]
    base = _report("Org", gaps)
    head = _report("Org", list(gaps))  # same identities
    diff = compute_gap_diff(base, head)
    assert diff.summary.unchanged == 2
    assert diff.summary.opened == 0
    assert diff.summary.closed == 0
    assert diff.summary.severity_increased == 0
    assert diff.summary.severity_decreased == 0


def test_opened_gap_detected() -> None:
    base = _report("Org", [_gap("nist", "AC-2")])
    head = _report("Org", [_gap("nist", "AC-2"), _gap("nist", "AC-3")])
    diff = compute_gap_diff(base, head)
    assert diff.summary.opened == 1
    assert diff.summary.is_regression is True
    assert diff.opened_entries[0].control_id == "AC-3"


def test_closed_gap_detected() -> None:
    base = _report("Org", [_gap("nist", "AC-2"), _gap("nist", "AU-2")])
    head = _report("Org", [_gap("nist", "AC-2")])
    diff = compute_gap_diff(base, head)
    assert diff.summary.closed == 1
    assert diff.closed_entries[0].control_id == "AU-2"
    assert diff.summary.is_regression is False


@pytest.mark.parametrize(
    ("base_id", "head_id"),
    [("occ-sr-26-02", "occ-sr-26-2"), ("occ-sr-26-2", "occ-sr-26-02"), ("occ-sr-26-02", "occ-sr-26-02")],
)
def test_a_renamed_framework_is_still_the_same_framework(base_id: str, head_id: str) -> None:
    """A report from before v0.12.1 has the former id of the model-risk framework."""
    base = _report("Org", [_gap(base_id, "I.1"), _gap(base_id, "I.2")])
    head = _report("Org", [_gap(head_id, "I.1"), _gap(head_id, "I.3")])

    with pytest.warns(DeprecationWarning, match="occ-sr-26-02"):
        diff = compute_gap_diff(base, head)

    assert diff.frameworks_analyzed == ["occ-sr-26-2"]
    assert diff.frameworks_missing_from_head == []
    assert {(entry.status, entry.framework, entry.control_id) for entry in diff.entries} == {
        ("unchanged", "occ-sr-26-2", "I.1"),
        ("closed", "occ-sr-26-2", "I.2"),
        ("opened", "occ-sr-26-2", "I.3"),
    }


def test_severity_increased() -> None:
    base = _report("Org", [_gap("nist", "AC-2", GapSeverity.LOW)])
    head = _report("Org", [_gap("nist", "AC-2", GapSeverity.CRITICAL)])
    diff = compute_gap_diff(base, head)
    assert diff.summary.severity_increased == 1
    assert diff.severity_increased_entries[0].base_severity == GapSeverity.LOW.value
    assert diff.severity_increased_entries[0].head_severity == GapSeverity.CRITICAL.value
    assert diff.summary.is_regression is True


def test_severity_decreased() -> None:
    base = _report("Org", [_gap("nist", "AC-2", GapSeverity.HIGH)])
    head = _report("Org", [_gap("nist", "AC-2", GapSeverity.LOW)])
    diff = compute_gap_diff(base, head)
    assert diff.summary.severity_decreased == 1
    assert diff.summary.is_regression is False


def test_accepted_status_treated_as_closed() -> None:
    """A gap that's been formally accepted (risk acceptance memo) in base
    should NOT count as 'opened' if it shows up OPEN again in head."""
    base = _report("Org", [_gap("nist", "AC-2", status=GapStatus.ACCEPTED)])
    head = _report("Org", [_gap("nist", "AC-2", status=GapStatus.OPEN)])
    diff = compute_gap_diff(base, head)
    # base: 0 open gaps (the ACCEPTED one doesn't count)
    # head: 1 open gap → appears as 'opened' (a real regression —
    # someone revoked the acceptance)
    assert diff.summary.opened == 1


def test_remediated_gaps_excluded_from_diff() -> None:
    """REMEDIATED gaps aren't counted as 'open' on either side."""
    base = _report("Org", [_gap("nist", "AC-2", status=GapStatus.REMEDIATED)])
    head = _report("Org", [_gap("nist", "AC-2", status=GapStatus.REMEDIATED)])
    diff = compute_gap_diff(base, head)
    assert diff.summary.unchanged == 0
    assert diff.summary.closed == 0
    assert len(diff.entries) == 0


def test_mixed_diff_full_classification() -> None:
    base = _report(
        "Org",
        [
            _gap("nist", "AC-2", GapSeverity.HIGH),
            _gap("nist", "AC-3", GapSeverity.MEDIUM),
            _gap("nist", "AU-2"),
        ],
    )
    head = _report(
        "Org",
        [
            _gap("nist", "AC-2", GapSeverity.MEDIUM),  # sev decreased
            _gap("nist", "AC-3", GapSeverity.CRITICAL),  # sev increased
            # AU-2 closed
            _gap("nist", "AC-4"),  # opened
        ],
    )
    diff = compute_gap_diff(base, head)
    assert diff.summary.opened == 1
    assert diff.summary.closed == 1
    assert diff.summary.severity_increased == 1
    assert diff.summary.severity_decreased == 1


def test_entries_sorted_opened_first() -> None:
    """Opened gaps must appear before other classifications for visibility."""
    base = _report(
        "Org",
        [_gap("nist", "AC-2"), _gap("nist", "AU-2", GapSeverity.LOW)],
    )
    head = _report(
        "Org",
        [_gap("nist", "AC-2"), _gap("nist", "AU-2", GapSeverity.HIGH), _gap("nist", "NEW-1")],
    )
    diff = compute_gap_diff(base, head)
    # First entry must be the opened one
    assert diff.entries[0].status == "opened"


def test_control_id_normalization_matches_across_conventions() -> None:
    """Base uses 'AC-2(1)', head uses 'ac-2.1' — diff should see them as same gap."""
    base = _report("Org", [_gap("nist", "AC-2(1)")])
    head = _report("Org", [_gap("nist", "ac-2.1")])
    diff = compute_gap_diff(base, head)
    # Should be 'unchanged', not (1 closed + 1 opened)
    assert diff.summary.unchanged == 1
    assert diff.summary.opened == 0
    assert diff.summary.closed == 0


def test_framework_union_in_output() -> None:
    base = _report("Org", [_gap("fw-a", "C-1")])
    # need to coerce frameworks_analyzed manually
    head = _report("Org", [_gap("fw-b", "C-2")])
    diff = compute_gap_diff(base, head)
    assert "fw-a" in diff.frameworks_analyzed
    assert "fw-b" in diff.frameworks_analyzed


# -----------------------------------------------------------------------------
# A framework that only the base report covers
# -----------------------------------------------------------------------------


def _dropped_framework(*head: ControlGap) -> GapDiff:
    """Compare a report on two frameworks with a later one on the first of them."""
    base = [_gap("kept", "AC-2"), _gap("dropped", "C-1"), _gap("dropped", "C-2")]
    return compute_gap_diff(_report("Org", base), _report("Org", list(head), ["kept"]))


def test_gaps_of_a_framework_that_head_leaves_out_are_not_closed() -> None:
    diff = _dropped_framework()
    assert diff.frameworks_missing_from_head == ["dropped"]
    assert [(e.framework, e.control_id, e.status) for e in diff.entries] == [("kept", "AC-2", "closed")]
    assert diff.summary.closed == 1
    assert diff.frameworks_analyzed == ["dropped", "kept"], "the field is documented as the union"


def test_a_framework_without_gaps_can_be_missing_too() -> None:
    diff = compute_gap_diff(_report("Org", [], ["clean", "kept"]), _report("Org", [], ["kept"]))
    assert diff.frameworks_missing_from_head == ["clean"]


def test_a_missing_framework_has_its_present_id() -> None:
    base = _report("Org", [_gap("occ-sr-26-02", "I.1"), _gap("kept", "AC-2")])
    with pytest.warns(DeprecationWarning, match="occ-sr-26-02"):
        diff = compute_gap_diff(base, _report("Org", [], ["kept"]))
    assert diff.frameworks_missing_from_head == ["occ-sr-26-2"]
    assert [(e.framework, e.control_id, e.status) for e in diff.entries] == [("kept", "AC-2", "closed")]


def test_a_framework_that_only_head_covers_is_not_missing() -> None:
    base = _report("Org", [_gap("nist", "AC-2")])
    head = _report("Org", [_gap("nist", "AC-2"), _gap("soc2", "CC6.1")])
    diff = compute_gap_diff(base, head)
    assert diff.frameworks_missing_from_head == []
    assert [e.framework for e in diff.opened_entries] == ["soc2"]


def test_a_gap_that_head_still_reports_is_compared_whatever_head_lists() -> None:
    """A head report that contradicts itself must not hide a gap that got worse."""
    base = _report("Org", [_gap("nist", "AC-2", GapSeverity.LOW)])
    head = _report("Org", [_gap("nist", "AC-2", GapSeverity.HIGH)], ["other"])
    diff = compute_gap_diff(base, head)
    assert diff.frameworks_missing_from_head == ["nist"]
    assert diff.summary.severity_increased == 1


# -----------------------------------------------------------------------------
# render_markdown
# -----------------------------------------------------------------------------


def test_markdown_renders_summary_table() -> None:
    base = _report("Org", [_gap("nist", "AC-2")])
    head = _report("Org", [_gap("nist", "AC-2"), _gap("nist", "AC-3")])
    diff = compute_gap_diff(base, head)
    md = render_markdown(diff)
    assert "Compliance regression" in md
    assert "Opened" in md
    assert "| 🆕 Opened (regressions) | **1** |" in md
    assert "AC-3" in md


def test_markdown_no_regression_verdict() -> None:
    base = _report("Org", [_gap("nist", "AC-2")])
    head = _report("Org", [], ["nist"])  # all closed
    diff = compute_gap_diff(base, head)
    md = render_markdown(diff)
    assert "No compliance regression" in md or "No regression" in md
    assert "Not compared" not in md


@pytest.mark.parametrize(
    ("head", "verdict"),
    [
        pytest.param([_gap("kept", "AC-2")], "Comparison incomplete", id="nothing-changed"),
        pytest.param([], "Comparison incomplete", id="a-gap-closed"),
        pytest.param([_gap("kept", "AC-3")], "Compliance regression", id="a-gap-opened"),
    ],
)
def test_markdown_names_the_framework_that_was_not_compared(head: list[ControlGap], verdict: str) -> None:
    md = render_markdown(_dropped_framework(*head))
    lines = md.splitlines()
    assert verdict in lines[2]
    assert "No compliance regression" not in md
    assert "No changes" not in md
    assert "**Frameworks analyzed:** kept" in lines
    assert "**Not compared:** dropped." in md
    assert "C-1" not in md


# -----------------------------------------------------------------------------
# render_github_annotations
# -----------------------------------------------------------------------------


def test_github_annotations_has_error_per_opened_gap() -> None:
    base = _report("Org", [])
    head = _report("Org", [_gap("nist", "AC-2"), _gap("nist", "AC-3")])
    diff = compute_gap_diff(base, head)
    ann = render_github_annotations(diff)
    lines = ann.strip().split("\n")
    error_lines = [ln for ln in lines if ln.startswith("::error")]
    assert len(error_lines) == 2


def test_github_annotations_has_warning_per_severity_increase() -> None:
    base = _report("Org", [_gap("nist", "AC-2", GapSeverity.LOW)])
    head = _report("Org", [_gap("nist", "AC-2", GapSeverity.CRITICAL)])
    diff = compute_gap_diff(base, head)
    ann = render_github_annotations(diff)
    assert ann.startswith("::warning") or "::warning" in ann


def test_github_annotations_empty_diff_has_notice() -> None:
    """Clean diff → single ::notice:: line (GitHub won't show 'empty' check)."""
    base = _report("Org", [_gap("nist", "AC-2")])
    head = _report("Org", [_gap("nist", "AC-2")])
    diff = compute_gap_diff(base, head)
    ann = render_github_annotations(diff)
    assert "::notice" in ann


def test_github_annotations_warn_about_a_framework_that_was_not_compared() -> None:
    """GitHub shows ten warnings per step, so this one has to come before the others."""
    ann = render_github_annotations(_dropped_framework(_gap("kept", "AC-2", GapSeverity.CRITICAL)))
    first, second = ann.splitlines()
    assert first.startswith("::warning title=Framework not compared: dropped::")
    assert second.startswith("::warning title=Severity increased: AC-2::")


def test_github_annotations_do_not_report_no_changes_for_a_partial_comparison() -> None:
    ann = render_github_annotations(_dropped_framework(_gap("kept", "AC-2")))
    assert "Framework not compared: dropped" in ann
    assert "No changes" not in ann
