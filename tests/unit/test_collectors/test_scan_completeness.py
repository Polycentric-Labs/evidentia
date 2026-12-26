"""A scan export says more about its own gaps than its results do.

A stopped Greenbone scan has an end time, a page of ten results looks like a
scan that found ten things, and a report exported without details looks like a
clean one. Each case below is a report that used to come in as complete.
"""

from __future__ import annotations

from typing import Any

import pytest
from evidentia_core.audit import CollectionManifest
from evidentia_core.conmon.series import COLLECTION_COMPLETE_METADATA_KEY
from evidentia_core.models.common import Severity
from evidentia_core.models.evidence import EvidenceArtifact
from evidentia_core.models.finding import SecurityFinding
from evidentia_core.oscal.collection_runs import match_collection_runs

from tests.unit.test_collectors.test_collection_limits import assert_complete, assert_truncated

pytest.importorskip("defusedxml", reason="the scan extra is not installed")

Ingested = tuple[list[SecurityFinding], CollectionManifest, EvidenceArtifact]


def _counts(manifest: CollectionManifest) -> dict[str, tuple[int, int, int]]:
    return {c.resource_type: (c.scanned, c.matched_filter, c.collected) for c in manifest.coverage_counts}


# ── Greenbone ──────────────────────────────────────────────────────


def _result(host: str = "10.0.0.21", oid: str = "1.2.3", **parts: str) -> str:
    fields = {"severity": "7.5", "threat": "High", "description": "Seen.", **parts}
    inner = "".join(f"<{name}>{text}</{name}>" for name, text in fields.items() if text)
    return f'<result id="r"><host>{host}</host><port>22/tcp</port><nvt oid="{oid}"><name>N</name></nvt>{inner}</result>'


def _greenbone(
    results: list[str] | None,
    *,
    status: str | None = "Done",
    page: tuple[int, int] = (1, -1),
    counts: tuple[int, int] | None = None,
    counts_tag: str = "result_count",
    hosts: int | None = None,
    errors: int | None = 0,
    scan_end: str = "2026-06-01T09:45:12Z",
    term: str = "",
    extra: str = "",
    **options: Any,
) -> Ingested:
    """Ingest a report with the elements gvmd writes, in its own order."""
    from evidentia_collectors.greenbone import collect_greenbone_text

    parts = ['<report id="gb-1" type="scan">', extra]
    if term:
        parts.append(f'<filters id="0"><term>{term}</term></filters>')
    if status is not None:
        parts.append(f"<scan_run_status>{status}</scan_run_status>")
    if hosts is not None:
        parts.append(f"<hosts><count>{hosts}</count></hosts>")
    parts.append("<task><name>Weekly</name></task><scan_start>2026-06-01T09:00:00Z</scan_start>")
    if results is not None:
        parts.append(f'<results start="{page[0]}" max="{page[1]}">{"".join(results)}</results>')
    if counts is not None:
        full, filtered = counts
        parts.append(f"<{counts_tag}>{full}<full>{full}</full><filtered>{filtered}</filtered></{counts_tag}>")
    parts.append(f"<scan_end>{scan_end}</scan_end>")
    if errors is not None:
        parts.append(f"<errors><count>{errors}</count></errors>")
    parts.append("</report>")
    return collect_greenbone_text("".join(parts), source_name="inline", **options)


def _shows_a_finished_scan(artifact: EvidenceArtifact) -> bool:
    """What the cadence series asks: did a scan run to its end?"""
    value = artifact.metadata[COLLECTION_COMPLETE_METADATA_KEY]
    assert isinstance(value, bool)
    return value


def test_a_finished_greenbone_report_is_complete() -> None:
    findings, manifest, artifact = _greenbone(
        [_result(oid="1"), _result("10.0.0.22", oid="2")], counts=(2, 2), hosts=2, term="levels=chmlg rows=-1"
    )
    assert len(findings) == 2
    assert_complete(manifest)
    assert manifest.warnings == []
    assert manifest.filters_applied == {"report_filter": "levels=chmlg rows=-1"}
    assert _counts(manifest) == {"host": (2, 2, 2), "result": (2, 2, 2)}
    assert manifest.validation is not None
    assert manifest.validation.basis == "fixture"
    assert _shows_a_finished_scan(artifact)


@pytest.mark.parametrize("status", ["Stopped", "Interrupted", "Running", "Stop Requested", "Queued", "Paused"])
def test_a_greenbone_scan_that_was_not_done_is_incomplete(status: str) -> None:
    """gvmd stamps an end time on a stopped or interrupted scan as well."""
    _, manifest, artifact = _greenbone([_result()], status=status, counts=(1, 1))
    assert manifest.is_complete is False
    assert manifest.truncated is False
    assert manifest.errors == [f"the scan did not finish: the report gives its status as {status!r}"]
    assert manifest.incomplete_reason == manifest.errors[0]
    assert not _shows_a_finished_scan(artifact)


def test_a_greenbone_report_without_a_status_is_judged_by_its_end_time() -> None:
    _, manifest, artifact = _greenbone([_result()], status=None)
    assert_complete(manifest)
    assert _shows_a_finished_scan(artifact)


@pytest.mark.parametrize("counts_tag", ["result_count", "compliance_count"])
def test_one_page_of_greenbone_results_is_a_truncated_run(counts_tag: str) -> None:
    findings, manifest, artifact = _greenbone(
        [_result(oid="1"), _result(oid="2")], page=(1, 2), counts=(9, 5), counts_tag=counts_tag, hosts=4
    )
    assert len(findings) == 2
    assert_truncated(manifest, "rows", 2)
    assert "2 of 5" in (manifest.incomplete_reason or "")
    assert _counts(manifest) == {"host": (4, 1, 1), "result": (9, 5, 2)}
    # The scan itself ran to its end, so the month still has its scan.
    assert _shows_a_finished_scan(artifact)


@pytest.mark.parametrize("counts", [(3, 3), None])
def test_a_later_page_of_greenbone_results_is_truncated_too(counts: tuple[int, int] | None) -> None:
    """The results before the page are missing, whether or not the report counts them."""
    _, manifest, _ = _greenbone([_result()], page=(3, 2), counts=counts)
    assert_truncated(manifest, "rows", 2)


def test_a_greenbone_page_that_holds_everything_is_complete() -> None:
    _, manifest, _ = _greenbone([_result(oid="1"), _result(oid="2")], page=(1, 2), counts=(2, 2))
    assert_complete(manifest)


def test_a_full_greenbone_page_without_a_count_may_have_more_behind_it() -> None:
    """Nothing says the list went on, and nothing says it did not."""
    _, manifest, _ = _greenbone([_result(oid="1"), _result(oid="2")], page=(1, 2), counts=None)
    assert manifest.is_complete is False
    assert manifest.truncated is False
    assert manifest.errors == ["results: read 2 at the page limit rows=2, and the report does not say how many exist"]


def test_greenbone_results_that_start_late_without_a_page_size_are_truncated() -> None:
    _, manifest, _ = _greenbone([_result()], page=(3, -1), counts=(3, 3))
    assert_truncated(manifest, "first", 3)


def test_fewer_greenbone_results_than_the_report_counts_is_an_error() -> None:
    _, manifest, _ = _greenbone([_result(oid="1"), _result(oid="2")], counts=(5, 5))
    assert manifest.is_complete is False
    assert manifest.truncated is False
    assert manifest.errors == ["results: read 2 of 5 that the source reports"]


@pytest.mark.parametrize("counts", [(5, 5), None])
def test_a_greenbone_report_without_details_is_not_a_clean_scan(counts: tuple[int, int] | None) -> None:
    findings, manifest, artifact = _greenbone(None, counts=counts, hosts=3)
    assert findings == []
    assert manifest.is_complete is False
    assert manifest.errors == ["the report has no <results> section: export it with details"]
    assert manifest.empty_categories == []
    assert _counts(manifest).get("result") == ((5, 5, 0) if counts else None)
    assert _shows_a_finished_scan(artifact)


def test_results_left_out_by_the_greenbone_filter_are_counted() -> None:
    term = "levels=hml min_qod=70 rows=-1"
    _, manifest, _ = _greenbone([_result(oid="1"), _result(oid="2")], counts=(9, 2), term=term)
    assert_complete(manifest)
    assert manifest.warnings == ["the report's own filter left out 7 of 9 results"]
    assert manifest.filters_applied == {"report_filter": term}
    assert _counts(manifest)["result"] == (9, 2, 2)


def test_errors_of_the_greenbone_scanner_make_the_run_incomplete() -> None:
    _, manifest, artifact = _greenbone([_result()], counts=(1, 1), hosts=1, errors=2)
    assert manifest.is_complete is False
    assert manifest.errors == ["the scanner reported 2 error(s): some checks did not run"]
    # A few checks that timed out do not void the scan of the month.
    assert _shows_a_finished_scan(artifact)


def test_a_greenbone_scan_that_could_not_start_is_no_scan() -> None:
    """gvmd stores it as done, with an end time and one error."""
    _, manifest, artifact = _greenbone([], counts=(0, 0), errors=1)
    assert manifest.is_complete is False
    assert manifest.errors == ["the scanner reported 1 error(s): some checks did not run"]
    assert not _shows_a_finished_scan(artifact)


def test_a_greenbone_scan_that_reached_no_host_is_no_scan() -> None:
    """The Nessus importer treats an export without hosts the same way."""
    _, manifest, artifact = _greenbone([], counts=(0, 0), hosts=0)
    assert manifest.is_complete is False
    assert manifest.errors == ["the report names no scanned host"]
    assert not _shows_a_finished_scan(artifact)


def test_the_greenbone_artifact_says_what_the_manifest_says() -> None:
    _, manifest, artifact = _greenbone([_result()], page=(1, 1), counts=(4, 4))
    assert isinstance(artifact.content, dict)
    assert artifact.content["is_complete"] is False
    assert artifact.content["incomplete_reason"] == manifest.incomplete_reason


def test_a_greenbone_delta_report_is_not_the_record_of_a_scan() -> None:
    delta = '<delta><report id="gb-0"><scan_run_status>Done</scan_run_status></report></delta>'
    _, manifest, _ = _greenbone([_result()], extra=delta)
    assert manifest.is_complete is False
    assert manifest.errors == ["the report compares two scans (a delta report), so it does not list one scan in full"]


@pytest.mark.parametrize(
    ("severity", "threat", "expected", "readable"),
    [
        ("", "Log", Severity.INFORMATIONAL, True),
        ("n/a", "High", Severity.HIGH, True),
        ("n/a", "Alarm", Severity.INFORMATIONAL, False),
        ("nan", "", Severity.INFORMATIONAL, False),
        ("", "", Severity.INFORMATIONAL, False),
    ],
)
def test_a_greenbone_result_without_a_severity_is_counted(
    severity: str, threat: str, expected: Severity, readable: bool
) -> None:
    findings, manifest, _ = _greenbone([_result(severity=severity, threat=threat)])
    assert findings[0].severity == expected
    assert manifest.is_complete is readable
    assert manifest.errors == (
        [] if readable else ["results: 1 without a readable severity, recorded as informational"]
    )


def test_a_shortened_greenbone_description_says_so() -> None:
    findings, manifest, _ = _greenbone(
        [_result(oid="1", description="x" * 30), _result(oid="2", description="y" * 10)], description_max_chars=10
    )
    cut, whole = findings
    assert cut.description == "x" * 10
    assert cut.raw_data["description_full_length"] == 30
    assert whole.description == "y" * 10
    assert "description_full_length" not in whole.raw_data
    assert_complete(manifest)
    assert manifest.warnings == ["results: 1 description(s) shortened to description_max_chars=10"]


# ── Nessus ─────────────────────────────────────────────────────────

ENDED = '<tag name="HOST_END">Tue Sep  1 10:22:31 2026</tag>'


def _item(attributes: str = 'port="443" severity="2"', inner: str = "") -> str:
    return f'<ReportItem {attributes} protocol="tcp" pluginID="1" pluginName="P">{inner}</ReportItem>'


def _nessus(*hosts: tuple[str, list[str]], **options: Any) -> Ingested:
    """Ingest an export with these hosts, each given as its properties and items."""
    from evidentia_collectors.nessus import collect_nessus_text

    body = "".join(
        f'<ReportHost name="h{n}"><HostProperties>{properties}</HostProperties>{"".join(items)}</ReportHost>'
        for n, (properties, items) in enumerate(hosts, 1)
    )
    xml = f'<NessusClientData_v2><Report name="r">{body}</Report></NessusClientData_v2>'
    return collect_nessus_text(xml, source_name="inline", **options)


def test_a_finished_nessus_export_is_complete() -> None:
    _, manifest, artifact = _nessus((ENDED, [_item()]), (ENDED, []))
    assert_complete(manifest)
    assert manifest.warnings == []
    assert _counts(manifest) == {"host": (2, 2, 2), "report_item": (1, 1, 1)}
    assert manifest.validation is not None
    assert manifest.validation.basis == "fixture"
    assert _shows_a_finished_scan(artifact)
    assert isinstance(artifact.content, dict)
    assert artifact.content["is_complete"] is True
    assert artifact.content["incomplete_reason"] is None


def test_a_nessus_plugin_that_reports_twice_on_a_port_still_gives_a_complete_run() -> None:
    """The two findings share an id, which names the host, the plugin and the port."""
    items = [_item(inner=f"<plugin_output>{version} is enabled</plugin_output>") for version in ("TLS 1.0", "TLS 1.1")]
    findings, manifest, _ = _nessus((ENDED, items))
    assert_complete(manifest)
    assert len(findings) == 2
    assert findings[0].id == findings[1].id

    [run] = match_collection_runs(findings, [manifest]).values()
    assert run.shortfall is None
    assert run.completeness == "complete"


def test_a_nessus_host_that_never_ended_is_an_error_and_not_only_a_flag() -> None:
    _, manifest, artifact = _nessus((ENDED, [_item()]), ("", [_item()]))
    assert manifest.is_complete is False
    assert manifest.truncated is False
    assert manifest.errors == ["1 of 2 host(s) had no parseable HOST_END timestamp"]
    assert manifest.incomplete_reason == manifest.errors[0]
    assert _shows_a_finished_scan(artifact)
    assert isinstance(artifact.content, dict)
    assert artifact.content["is_complete"] is False
    assert artifact.content["incomplete_reason"] == manifest.incomplete_reason


@pytest.mark.parametrize(
    ("attributes", "severity", "problem"),
    [
        ('port="443"', Severity.INFORMATIONAL, "without a readable severity, recorded as informational"),
        ('port="443" severity=""', Severity.INFORMATIONAL, "without a readable severity, recorded as informational"),
        (
            'port="443" severity="high"',
            Severity.INFORMATIONAL,
            "without a readable severity, recorded as informational",
        ),
        ('port="443" severity="7"', Severity.CRITICAL, "with a severity outside 0 to 4, recorded as the nearest level"),
        (
            'port="443" severity="-1"',
            Severity.INFORMATIONAL,
            "with a severity outside 0 to 4, recorded as the nearest level",
        ),
        ('severity="3"', Severity.HIGH, "without a readable port, recorded as port 0"),
        ('port="https" severity="3"', Severity.HIGH, "without a readable port, recorded as port 0"),
    ],
)
def test_a_nessus_item_with_an_unreadable_value_is_counted(attributes: str, severity: Severity, problem: str) -> None:
    findings, manifest, _ = _nessus((ENDED, [_item(), _item(attributes)]))
    assert findings[1].severity == severity
    assert manifest.is_complete is False
    assert manifest.errors == [f"report items: 1 {problem}"]


def test_port_zero_and_severity_zero_are_values_in_a_nessus_export() -> None:
    """Nessus writes both for facts about the host itself."""
    findings, manifest, _ = _nessus((ENDED, [_item('port="0" severity="0"')]))
    assert findings[0].severity == Severity.INFORMATIONAL
    assert_complete(manifest)


def test_shortened_nessus_plugin_output_says_so() -> None:
    long_output, short_output = "<plugin_output>" + "x" * 30 + "</plugin_output>", "<plugin_output>y</plugin_output>"
    findings, manifest, _ = _nessus(
        (ENDED, [_item(inner=long_output), _item('port="80" severity="1"', short_output)]), plugin_output_max_chars=10
    )
    cut, whole = findings
    assert cut.raw_data["plugin_output"] == "x" * 10
    assert cut.raw_data["plugin_output_full_length"] == 30
    assert whole.raw_data["plugin_output"] == "y"
    assert "plugin_output_full_length" not in whole.raw_data
    assert_complete(manifest)
    assert manifest.warnings == ["report items: 1 plugin output(s) shortened to plugin_output_max_chars=10"]
