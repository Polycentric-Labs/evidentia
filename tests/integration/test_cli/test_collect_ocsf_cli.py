"""Integration test for `evidentia collect ocsf` (v0.10.1)."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

pytest.importorskip("py_ocsf_models")

from evidentia.cli.main import app
from terminal import words
from typer.testing import CliRunner

FIXTURES = Path(__file__).resolve().parents[2] / "fixtures" / "ocsf"


@pytest.fixture()
def runner() -> CliRunner:
    return CliRunner()


def test_collect_ocsf_file_mode_writes_findings_json(runner: CliRunner, tmp_path: Path) -> None:
    """`collect ocsf -i <file>` reads the fixture and writes SecurityFinding JSON."""
    out = tmp_path / "findings.json"
    result = runner.invoke(
        app,
        [
            "collect",
            "ocsf",
            "--input",
            str(FIXTURES / "mixed-batch.json"),
            "--output",
            str(out),
        ],
    )
    assert result.exit_code == 0, result.output
    assert out.exists()
    findings = json.loads(out.read_text(encoding="utf-8"))
    assert isinstance(findings, list)
    assert len(findings) == 2
    # First is the Compliance Finding (FAIL); second is the Detection Finding (WARNING).
    assert findings[0]["compliance_status"] == "fail"
    assert findings[1]["compliance_status"] == "warning"


@pytest.mark.parametrize("to_file", [True, False])
def test_collect_ocsf_prints_one_summary(runner: CliRunner, tmp_path: Path, to_file: bool) -> None:
    output = ["--output", str(tmp_path / "findings.json")] if to_file else []
    result = runner.invoke(app, ["collect", "ocsf", "--input", str(FIXTURES / "mixed-batch.json"), *output])
    assert result.exit_code == 0, result.output
    assert result.output.count("OCSF ingest") == 1


def test_collect_ocsf_does_not_leave_the_run_record_of_an_earlier_run(runner: CliRunner, tmp_path: Path) -> None:
    """OCSF findings have no run record, so one from another collector must not vouch for them."""
    out = tmp_path / "findings.json"
    out.write_text("[]", encoding="utf-8")
    record = tmp_path / "findings.json.manifest.json"
    record.write_text('{"run_id": "earlier-run", "is_complete": true}', encoding="utf-8")
    arguments = ["collect", "ocsf", "--input", str(FIXTURES / "mixed-batch.json"), "--output", str(out)]
    result = runner.invoke(app, arguments)
    assert result.exit_code == 0, result.output
    assert len(json.loads(out.read_text(encoding="utf-8"))) == 2
    assert not record.exists()


def test_collect_ocsf_url_mode_rejects_http(runner: CliRunner, tmp_path: Path) -> None:
    """The CLI surfaces the HTTPS-only policy as a wrong argument + clear error."""
    result = runner.invoke(
        app,
        [
            "collect",
            "ocsf",
            "--input",
            "http://example.com/ocsf.json",
            "--output",
            str(tmp_path / "out.json"),
        ],
    )
    assert result.exit_code == 2
    assert "HTTPS-only" in words(result.stderr)
    assert not (tmp_path / "out.json").exists()


def test_collect_ocsf_rejects_unsupported_class_uid(runner: CliRunner, tmp_path: Path) -> None:
    bad = tmp_path / "bad.json"
    bad.write_text(json.dumps({"class_uid": 9999, "category_uid": 2}), encoding="utf-8")
    result = runner.invoke(
        app,
        ["collect", "ocsf", "--input", str(bad), "--output", str(tmp_path / "out.json")],
    )
    assert result.exit_code == 1
    assert "unsupported OCSF class_uid" in result.output
