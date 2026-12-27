"""A scan export says more about its own gaps than its results do.

A stopped Greenbone scan has an end time, a page of ten results looks like a
scan that found ten things, and a report exported without details looks like a
clean one. Each case below is a report that used to come in as complete.
"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

import pytest
from evidentia_core.audit import CollectionManifest
from evidentia_core.conmon.series import COLLECTION_COMPLETE_METADATA_KEY
from evidentia_core.models.common import Severity
from evidentia_core.models.evidence import EvidenceArtifact
from evidentia_core.models.finding import SecurityFinding
from evidentia_core.oscal.collection_runs import match_collection_runs

from tests.unit.test_collectors.test_collection_limits import assert_complete, assert_truncated
from tests.unit.test_oscal import test_exporter as oscal

pytest.importorskip("defusedxml", reason="the scan extra is not installed")

Ingested = tuple[list[SecurityFinding], CollectionManifest, EvidenceArtifact]


def _counts(manifest: CollectionManifest) -> dict[str, tuple[int, int, int]]:
    return {c.resource_type: (c.scanned, c.matched_filter, c.collected) for c in manifest.coverage_counts}


# ── Greenbone ──────────────────────────────────────────────────────


def _result(host: str = "10.0.0.21", oid: str = "1.2.3", *, name: str = "r", summary: str = "", **parts: str) -> str:
    fields = {"severity": "7.5", "threat": "High", "description": "Seen.", **parts}
    inner = "".join(f"<{field}>{text}</{field}>" for field, text in fields.items() if text)
    nvt = f'<nvt oid="{oid}"><name>N</name><tags>summary={summary}</tags></nvt>'
    return f'<result id="{name}"><host>{host}</host><port>22/tcp</port>{nvt}{inner}</result>'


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


@pytest.mark.parametrize("summary", ["", "OpenSSH is outdated."], ids=["no summary", "summary"])
@pytest.mark.parametrize("second_id", ["r", "s"])
def test_a_greenbone_result_listed_twice_gives_one_finding(second_id: str, summary: str) -> None:
    """The finding does not carry the id of the result, so two ids can give the same one."""
    first, again = _result(summary=summary), _result(name=second_id, summary=summary)
    findings, manifest, artifact = _greenbone([first, _result("10.0.0.22", severity="5.0"), again], counts=(3, 3))

    assert_complete(manifest)
    assert [finding.resource_id for finding in findings] == ["10.0.0.21", "10.0.0.22"]
    assert manifest.warnings == ["results: 1 of 3 gave an exact copy of another finding, which was left out"]
    assert manifest.total_findings == 2
    assert _counts(manifest)["result"] == (3, 3, 2)
    assert isinstance(artifact.content, dict)
    assert artifact.content["results_by_severity"] == {"high": 1, "medium": 1}
    assert artifact.description == "Greenbone vulnerability scan of 2 host(s), 2 finding(s)."

    [run] = match_collection_runs(findings, [manifest]).values()
    assert run.completeness == "complete"


def test_greenbone_results_that_share_a_summary_stay_apart() -> None:
    """The summary describes the check. What it found, and where, is in the result's own description."""
    found = ["Installation path: /usr/bin/ssh", "Installation path: /usr/sbin/sshd"]
    results = [_result(summary="OpenSSH is outdated.", severity="6.8", description=text) for text in found]
    findings, manifest, artifact = _greenbone(results, counts=(2, 2))

    assert_complete(manifest)
    assert manifest.warnings == []
    assert [finding.description for finding in findings] == ["OpenSSH is outdated."] * 2
    assert [finding.raw_data["result_description"] for finding in findings] == found
    assert _counts(manifest)["result"] == (2, 2, 2)
    assert isinstance(artifact.content, dict)
    assert artifact.content["results_by_severity"] == {"medium": 2}

    [run] = match_collection_runs(findings, [manifest]).values()
    assert run.completeness == "complete"


def _detected_at(place: str) -> str:
    detail = f"<detail><name>location</name><value>{place}</value></detail>"
    return f'<result id="d"><details>{detail}</details></result>'


@pytest.mark.parametrize(
    ("one", "other"),
    [
        ({"description": "x" * 10 + "a"}, {"description": "x" * 10 + "b"}),
        ({"summary": "Old.", "description": "x" * 10 + "a"}, {"summary": "Old.", "description": "x" * 10 + "b"}),
        ({"summary": "x" * 10 + "a"}, {"summary": "x" * 10 + "b"}),
        ({"severity": "7.5"}, {"severity": "7.6"}),
        ({"threat": "High"}, {"threat": "Medium"}),
        ({"detection": _detected_at("/usr/bin/ssh")}, {"detection": _detected_at("/usr/sbin/sshd")}),
        ({"compliance": "yes"}, {"compliance": "no"}),
        ({"creation_time": "2026-06-01T09:10:00Z"}, {"creation_time": "2026-06-01T09:20:00Z"}),
    ],
    ids=[
        "description",
        "description behind a summary",
        "summary",
        "score",
        "threat",
        "place of the detection",
        "compliance",
        "time",
    ],
)
def test_greenbone_results_that_differ_anywhere_give_two_findings(one: dict[str, str], other: dict[str, str]) -> None:
    """Also where the difference was cut off, lies in a number behind the same level, or is not read at all."""
    findings, manifest, _ = _greenbone([_result(**one), _result(**other)], counts=(2, 2), description_max_chars=10)

    assert_complete(manifest)
    assert len(findings) == 2
    assert not any("copy" in warning for warning in manifest.warnings)

    [run] = match_collection_runs(findings, [manifest]).values()
    assert run.shortfall is None
    assert run.completeness == "complete"


def test_a_copy_does_not_stand_in_for_a_missing_greenbone_result() -> None:
    """Five results are missing one, whether or not two of the four are the same."""
    results = [_result(oid="1"), _result(oid="1"), _result(oid="2"), _result(oid="3")]
    findings, manifest, _ = _greenbone(results, counts=(5, 5))

    assert len(findings) == 3
    assert manifest.is_complete is False
    assert manifest.errors == ["results: read 4 of 5 that the source reports"]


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


def test_a_shortened_greenbone_description_behind_a_summary_says_so() -> None:
    findings, manifest, _ = _greenbone(
        [
            _result(oid="1", summary="Old.", description="x" * 30),
            _result(oid="2", summary="Old.", description="y" * 10),
        ],
        description_max_chars=10,
    )
    cut, whole = findings
    assert [finding.description for finding in findings] == ["Old.", "Old."]
    assert cut.raw_data["result_description"] == "x" * 10
    assert cut.raw_data["result_description_full_length"] == 30
    assert "description_full_length" not in cut.raw_data
    assert whole.raw_data["result_description"] == "y" * 10
    assert "result_description_full_length" not in whole.raw_data
    assert_complete(manifest)
    assert manifest.warnings == ["results: 1 description(s) shortened to description_max_chars=10"]


# ── Nessus ─────────────────────────────────────────────────────────

ENDED = '<tag name="HOST_END">Tue Sep  1 10:22:31 2026</tag>'
A_WEEK_LATER = '<tag name="HOST_END">Tue Sep  8 10:22:31 2026</tag>'
ADDRESS = '<tag name="host-ip">192.0.2.1</tag>'


def _item(attributes: str = 'port="443" severity="2"', inner: str = "") -> str:
    return f'<ReportItem {attributes} protocol="tcp" pluginID="1" pluginName="P">{inner}</ReportItem>'


def _compliance_item(check: str) -> str:
    """An item of a compliance scan that names its check only in Tenable's own elements."""
    name = f'<cm:compliance-check-name xmlns:cm="http://www.nessus.org/cm">{check}</cm:compliance-check-name>'
    return _item(inner=f"<compliance>true</compliance>{name}")


def _nessus(*hosts: tuple[str, list[str]], name: str = "", **options: Any) -> Ingested:
    """Ingest an export with these hosts, each given as its properties and items.

    Their names are h1, h2 and so on, unless ``name`` gives one for all of them.
    """
    from evidentia_collectors.nessus import collect_nessus_text

    names = [name or f"h{n}" for n in range(1, len(hosts) + 1)]
    body = "".join(
        f'<ReportHost name="{host}"><HostProperties>{properties}</HostProperties>{"".join(items)}</ReportHost>'
        for host, (properties, items) in zip(names, hosts, strict=True)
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


def test_a_nessus_item_listed_twice_gives_one_finding() -> None:
    items = [_item(), _item('port="80" severity="3"'), _item(), _item()]
    findings, manifest, artifact = _nessus((ENDED, items), (ENDED, [_item()]))

    assert_complete(manifest)
    assert [finding.title for finding in findings] == ["P on h1:443/tcp", "P on h1:80/tcp", "P on h2:443/tcp"]
    assert manifest.warnings == ["report items: 2 of 5 gave an exact copy of another finding, which was left out"]
    assert manifest.total_findings == 3
    assert _counts(manifest) == {"host": (2, 2, 2), "report_item": (5, 5, 3)}
    assert isinstance(artifact.content, dict)
    assert artifact.content["items_by_severity"] == {"medium": 2, "high": 1}
    assert artifact.description == "Nessus vulnerability scan of 2 host(s), 3 finding(s)."

    [run] = match_collection_runs(findings, [manifest]).values()
    assert run.shortfall is None
    assert run.completeness == "complete"


@pytest.mark.parametrize(
    ("one", "other"),
    [
        (
            _item(inner=f"<plugin_output>{'x' * 10}a</plugin_output>"),
            _item(inner=f"<plugin_output>{'x' * 10}b</plugin_output>"),
        ),
        (
            _item('port="443" severity="2" svc_name="www"'),
            _item('port="443" severity="2" svc_name="https"'),
        ),
        (_item('port="443" severity="2" agent="unix"'), _item('port="443" severity="2" agent="windows"')),
        (_item(inner="<see_also>https://a.test</see_also>"), _item(inner="<see_also>https://b.test</see_also>")),
        (_compliance_item("1.1 Set a password"), _compliance_item("1.2 Lock the screen")),
        (_item(inner="<xref>A</xref><bid/>"), _item(inner="<xref/><bid>A</bid>")),
        (_item(inner="<refs><bid/><cwe/></refs>"), _item(inner="<refs><bid><cwe/></bid></refs>")),
        (_item(inner='<refs kind="a"/>'), _item(inner='<refs kind="b"/>')),
        (_item(inner="<refs/>a"), _item(inner="<refs/>b")),
        (_item(inner="a"), _item(inner="b")),
        (_item(inner="<bid>1</bid>"), _item(inner="<cwe>1</cwe>")),
    ],
    ids=[
        "plugin output",
        "service",
        "agent",
        "see also",
        "compliance check",
        "place of a text",
        "nesting",
        "nested attribute",
        "text behind an element",
        "text of the item",
        "name of an element",
    ],
)
def test_nessus_items_that_differ_anywhere_give_two_findings(one: str, other: str) -> None:
    """Also where the difference was cut off, or lies in something that the finding does not show or nobody reads."""
    findings, manifest, artifact = _nessus((ENDED, [one, other]), plugin_output_max_chars=10)

    assert_complete(manifest)
    assert len(findings) == 2
    assert not any("copy" in warning for warning in manifest.warnings)
    assert _counts(manifest)["report_item"] == (2, 2, 2)
    assert isinstance(artifact.content, dict)
    assert artifact.content["items_by_severity"] == {"medium": 2}

    [run] = match_collection_runs(findings, [manifest]).values()
    assert run.shortfall is None
    assert run.completeness == "complete"


@pytest.mark.parametrize(
    ("one", "other"),
    [
        (ENDED, A_WEEK_LATER),
        (ADDRESS + ENDED, ADDRESS + A_WEEK_LATER),
        (
            f'{ADDRESS}{ENDED}<tag name="mac-address">00:00:5E:00:53:01</tag>',
            f'{ADDRESS}{ENDED}<tag name="mac-address">00:00:5E:00:53:02</tag>',
        ),
    ],
    ids=["two scans", "two scans of one address", "two machines with one address"],
)
def test_nessus_hosts_with_one_name_keep_their_findings(one: str, other: str) -> None:
    """One file can hold two scans of a host, or two machines that still have their default name."""
    findings, manifest, artifact = _nessus((one, [_item()]), (other, [_item()]), name="web")

    assert_complete(manifest)
    assert len(findings) == 2
    assert manifest.warnings == []
    assert _counts(manifest) == {"host": (2, 2, 2), "report_item": (2, 2, 2)}
    assert isinstance(artifact.content, dict)
    assert artifact.content["items_by_severity"] == {"medium": 2}

    [run] = match_collection_runs(findings, [manifest]).values()
    assert run.shortfall is None
    assert run.completeness == "complete"


def test_a_nessus_finding_has_the_time_of_its_own_scan() -> None:
    """Also when another host in the file has the same name."""
    started = datetime.now(UTC)
    findings, manifest, _ = _nessus((ENDED, [_item()]), ("", [_item()]), (A_WEEK_LATER, [_item()]), name="web")

    first, unfinished, last = (
        {finding.collection_context.collected_at, finding.first_observed, finding.last_observed} for finding in findings
    )
    assert first == {datetime(2026, 9, 1, 10, 22, 31, tzinfo=UTC)}
    assert last == {datetime(2026, 9, 8, 10, 22, 31, tzinfo=UTC)}
    assert manifest.warnings == ["host(s) missing or unparseable HOST_END; used the collection time as a fallback: web"]
    assert len(unfinished) == 1
    assert started <= unfinished.pop() <= datetime.now(UTC)


def test_two_nessus_hosts_differ_also_in_what_the_ingest_does_not_read() -> None:
    from evidentia_collectors.nessus import collect_nessus_text

    hosts = [
        f'<ReportHost name="web" {attribute}><HostProperties>{ENDED}</HostProperties>{element}{_item()}</ReportHost>'
        for attribute, element in (("", ""), ('zone="a"', ""), ("", "<Zone>a</Zone>"))
    ]
    xml = f'<NessusClientData_v2><Report name="r">{"".join(hosts)}</Report></NessusClientData_v2>'
    findings, manifest, _ = collect_nessus_text(xml, source_name="inline")
    assert len(findings) == 3
    assert manifest.warnings == []


def test_a_nessus_host_listed_twice_gives_each_finding_once() -> None:
    """For example in a file that joins two exports of one scan with different filters."""
    web, mail, ftp = (_item(f'port="{port}" severity="2"') for port in (443, 25, 21))
    findings, manifest, _ = _nessus((ADDRESS + ENDED, [web, mail]), (ADDRESS + ENDED, [mail, ftp]), name="web")

    assert_complete(manifest)
    assert [finding.title for finding in findings] == ["P on web:443/tcp", "P on web:25/tcp", "P on web:21/tcp"]
    assert manifest.warnings == ["report items: 1 of 4 gave an exact copy of another finding, which was left out"]


def test_the_next_nessus_scan_gives_the_same_uuids_in_an_assessment_result() -> None:
    """All checks of a compliance plugin share one id on a host, and Tenable updates such a plugin often."""

    def uuids(ended: str, plugin_version: str) -> dict[str, str]:
        items = [
            _item(inner=f"<description>{check}</description><script_version>{plugin_version}</script_version>")
            for check in ("1.1 Set a password", "1.2 Lock the screen")
        ]
        findings, _, _ = _nessus((ended, items))
        assert findings[0].id == findings[1].id
        return {content["description"]: uuid for uuid, content in oscal._embedded(findings)}

    first = uuids(ENDED, "1.1150")
    assert len(set(first.values())) == 2
    assert uuids(A_WEEK_LATER, "1.1151") == first


def test_the_space_after_a_scan_entry_is_no_difference() -> None:
    """In an indented export the last entry of a list is followed by other white space than the rest."""
    nessus, _, _ = _nessus((ENDED, ["\n    ", _item(), "\n    ", _item(), "\n  "]))
    greenbone, _, _ = _greenbone(["\n    ", _result(name="r"), "\n    ", _result(name="s"), "\n  "])

    assert (len(nessus), len(greenbone)) == (1, 1)


def test_a_deeply_nested_scan_entry_is_read() -> None:
    """An export is foreign input, and the depth of what nobody reads must not stop the run."""
    deep = "<a>" * 20_000 + "</a>" * 20_000
    nessus, nessus_run, _ = _nessus((ENDED, [_item(inner=deep), _item()]))
    greenbone, greenbone_run, _ = _greenbone([_result(notes=deep), _result()])

    assert (len(nessus), len(greenbone)) == (2, 2)
    assert_complete(nessus_run)
    assert_complete(greenbone_run)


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
