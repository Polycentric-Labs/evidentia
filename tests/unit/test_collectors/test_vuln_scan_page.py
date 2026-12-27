"""docs/vuln-scan-collectors.md: the identity of a finding, and the file that ``gvm-cli`` writes."""

from __future__ import annotations

import re
from pathlib import Path

import pytest

pytest.importorskip("defusedxml")

from defusedxml.ElementTree import fromstring, tostring
from evidentia_collectors.greenbone import GreenboneIngestError, collect_greenbone_file, parse_greenbone
from evidentia_collectors.nessus import collect_nessus_file, parse_nessus

ROOT = Path(__file__).resolve().parents[3]
PAGE = ROOT / "docs" / "vuln-scan-collectors.md"
NESSUS = ROOT / "tests" / "fixtures" / "scans" / "nessus-sample.nessus"
GREENBONE = ROOT / "tests" / "fixtures" / "scans" / "greenbone-sample.xml"


def _documented_format(chapter: str) -> str:
    """The f-string in the ``source_finding_id`` row of one chapter."""
    text = PAGE.read_text(encoding="utf-8").split(f"\n## {chapter} (", 1)[1]
    row = re.search(r'^\| `source_finding_id` \| `f"([^"]+)"`', text, re.MULTILINE)
    assert row, f"the chapter on {chapter} has no row for source_finding_id"
    return row[1]


def test_the_page_gives_the_format_of_a_nessus_id() -> None:
    parsed = parse_nessus(NESSUS.read_bytes())
    documented = _documented_format("Nessus")

    findings, _, _ = collect_nessus_file(NESSUS)

    assert [finding.source_finding_id for finding in findings] == [
        documented.format(
            report_name=parsed.report_name,
            host_name=item.host_name,
            pluginID=item.plugin_id,
            port=item.port,
            protocol=item.protocol,
        )
        for item in parsed.items
    ]


def test_the_page_gives_the_format_of_a_greenbone_id() -> None:
    parsed = parse_greenbone(GREENBONE.read_bytes())
    documented = _documented_format("Greenbone")

    findings, _, _ = collect_greenbone_file(GREENBONE)

    assert [finding.source_finding_id for finding in findings] == [
        documented.format(
            report_id=parsed.report_id,
            host_ip=result.host_ip,
            hostname=result.hostname or "",
            nvt_oid=result.nvt_oid,
            port=result.port,
        )
        for result in parsed.results
    ]


def test_the_report_has_to_be_taken_out_of_the_answer_that_gvm_cli_prints() -> None:
    report = tostring(fromstring(GREENBONE.read_bytes()))
    answer = b'<get_reports_response status="200" status_text="OK">' + report + b"</get_reports_response>"

    with pytest.raises(GreenboneIngestError, match="get_reports_response"):
        parse_greenbone(answer)

    taken_out = tostring(fromstring(answer).find("report"))
    assert parse_greenbone(taken_out) == parse_greenbone(GREENBONE.read_bytes())
