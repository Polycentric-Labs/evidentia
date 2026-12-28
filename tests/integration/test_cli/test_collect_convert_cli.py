"""Integration tests for `evidentia collect convert` (v0.10.1)."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest

pytest.importorskip("py_ocsf_models")

from evidentia.cli.main import app
from evidentia_core.audit.events import EventAction
from evidentia_core.audit.provenance import CollectionContext, CollectionManifest
from evidentia_core.models.common import Severity
from evidentia_core.models.finding import (
    ComplianceStatus,
    Finding,
    SecurityFinding,
)
from typer.testing import CliRunner, Result

RECORD = json.dumps({"run_id": "earlier-run", "is_complete": True})
RUN = "01KCW2J0000000000000000AAA"
OTHER_RUN = "01KCW2J0000000000000000BBB"


@pytest.fixture()
def runner() -> CliRunner:
    return CliRunner()


def _findings_json_fixture(tmp_path: Path) -> Path:
    """Write a small SecurityFinding JSON list to disk."""
    f1 = SecurityFinding(
        title="Root account MFA missing",
        description="The AWS root account has no MFA device.",
        severity=Severity.HIGH,
        compliance_status=ComplianceStatus.FAIL,
        remediation="Enable a hardware MFA device on the root user.",
        source_system="aws-config",
    )
    f2 = Finding(  # exercise the v0.10.1 canonical name too
        title="CloudTrail not multi-region",
        description="CloudTrail is single-region only.",
        severity=Severity.MEDIUM,
        compliance_status=ComplianceStatus.FAIL,
        source_system="aws-config",
    )
    path = tmp_path / "findings.json"
    path.write_text(
        json.dumps([f1.model_dump(mode="json"), f2.model_dump(mode="json")]),
        encoding="utf-8",
    )
    return path


def test_convert_writes_ocsf_bundle(runner: CliRunner, tmp_path: Path) -> None:
    """`collect convert --format ocsf` reads SecurityFinding JSON and
    writes an OCSF Compliance Finding bundle."""
    findings_in = _findings_json_fixture(tmp_path)
    out = tmp_path / "ocsf-bundle.json"
    result = runner.invoke(
        app,
        [
            "collect",
            "convert",
            "--input",
            str(findings_in),
            "--format",
            "ocsf",
            "--output",
            str(out),
        ],
    )
    assert result.exit_code == 0, result.output
    assert out.exists()
    bundle = json.loads(out.read_text(encoding="utf-8"))
    assert isinstance(bundle, list)
    assert len(bundle) == 2
    # Each entry is an OCSF Compliance Finding (class_uid 2003).
    for entry in bundle:
        assert entry["class_uid"] == 2003
        assert entry["category_uid"] == 2
    # The first finding survives the round-trip with its FAIL status.
    assert bundle[0]["compliance"]["status_id"] == 3
    # finding_to_ocsf preserves the original SecurityFinding under
    # unmapped["evidentia"] for lossless ingestion -- the metadata.product
    # name is fixed to "Evidentia", but source_system rides in the block.
    assert bundle[0]["unmapped"]["evidentia"]["source_system"] == "aws-config"


def _convert(runner: CliRunner, source: Path, output: Path) -> Result:
    return runner.invoke(app, ["collect", "convert", "--input", str(source), "--output", str(output)])


def test_printed_findings_reach_the_next_program_whole(tmp_path: Path) -> None:
    """A pipe on Windows is rarely UTF-8, and a broken line would leave invalid JSON and exit code 0."""
    title = "Gdańsk [gui] 東京, " + "wider than the terminal " * 3 + "end"
    findings = tmp_path / "findings.json"
    finding = SecurityFinding(title=title, description=title, severity=Severity.HIGH, source_system="example")
    findings.write_text(json.dumps([finding.model_dump(mode="json")]), encoding="utf-8")
    evidentia = [sys.executable, "-c", "from evidentia.cli.main import app; app()"]
    done = subprocess.run(
        [*evidentia, "collect", "convert", "--input", str(findings)],
        capture_output=True,
        env={**os.environ, "COLUMNS": "40", "FORCE_COLOR": "1", "PYTHONIOENCODING": "cp1252"},
        timeout=120,
    )
    assert done.returncode == 0, done.stderr
    (converted,) = json.loads(done.stdout.decode("ascii"))
    assert converted["finding_info"]["title"] == title


def test_convert_removes_the_record_of_the_findings_it_replaces(runner: CliRunner, tmp_path: Path) -> None:
    """The bundle does not say whether its run was complete, so an old record would answer for it."""
    findings_in = _findings_json_fixture(tmp_path)
    out = tmp_path / "ocsf-bundle.json"
    out.write_text("[]", encoding="utf-8")
    (tmp_path / "ocsf-bundle.json.manifest.json").write_text(RECORD, encoding="utf-8")
    result = _convert(runner, findings_in, out)
    assert result.exit_code == 0, result.output
    assert len(json.loads(out.read_text(encoding="utf-8"))) == 2
    assert sorted(path.name for path in tmp_path.iterdir()) == ["findings.json", "ocsf-bundle.json"]


@pytest.mark.parametrize("linked", [False, True])
def test_convert_in_place_keeps_the_record_of_the_run(runner: CliRunner, tmp_path: Path, linked: bool) -> None:
    findings = _findings_json_fixture(tmp_path)
    record = tmp_path / "findings.json.manifest.json"
    record.write_text(RECORD, encoding="utf-8")
    out = findings
    if linked:
        out = tmp_path / "latest.json"
        out.symlink_to(findings)
    result = _convert(runner, findings, out)
    assert result.exit_code == 0, result.output
    assert [entry["class_uid"] for entry in json.loads(findings.read_text(encoding="utf-8"))] == [2003, 2003]
    assert record.read_text(encoding="utf-8") == RECORD


def test_convert_never_removes_its_own_input(runner: CliRunner, tmp_path: Path) -> None:
    source = _findings_json_fixture(tmp_path).rename(tmp_path / "out.json.manifest.json")
    before = source.read_bytes()
    result = _convert(runner, source, tmp_path / "out.json")
    assert result.exit_code == 0, result.output
    assert source.read_bytes() == before


def test_an_output_that_cannot_be_written_is_one_line_and_exit_one(runner: CliRunner, tmp_path: Path) -> None:
    result = _convert(runner, _findings_json_fixture(tmp_path), tmp_path / "missing" / "out.json")
    assert result.exit_code == 1
    assert isinstance(result.exception, SystemExit)
    assert "could not write findings to" in " ".join(result.output.split())
    assert not (tmp_path / "missing").exists()


def _collected(folder: Path, **record: Any) -> Path:
    """Write a finding and the record of its run, as `evidentia collect ... --output` does."""
    finding = SecurityFinding(
        title="User has no MFA",
        description="No factor is active.",
        severity=Severity.HIGH,
        source_system="okta",
        collection_context=CollectionContext(
            collector_id="okta",
            collector_version="0.14.0",
            run_id=RUN,
            credential_identity="okta:reader",
            source_system_id="okta:acme",
        ),
    )
    fields: dict[str, Any] = {
        "run_id": RUN,
        "collector_id": "okta",
        "collector_version": "0.14.0",
        "collection_started_at": datetime(2026, 12, 25, 10, 0, tzinfo=UTC),
        "collection_finished_at": datetime(2026, 12, 25, 10, 5, tzinfo=UTC),
        "total_findings": 1,
        "is_complete": True,
        "truncated": False,
        **record,
    }
    path = folder / "findings.json"
    path.write_text(json.dumps([finding.model_dump(mode="json")]), encoding="utf-8")
    Path(f"{path}.manifest.json").write_text(CollectionManifest(**fields).model_dump_json(), encoding="utf-8")
    return path


@pytest.mark.parametrize(
    ("record", "reason"),
    [
        (
            {"is_complete": False, "incomplete_reason": "users: stopped at max_users=10, the source has more"},
            "users: stopped at max_users=10, the source has more",
        ),
        ({"errors": ["groups: HTTP 403", "roles: HTTP 403"]}, "groups: HTTP 403; roles: HTTP 403"),
        ({"total_findings": 2}, "the run reported 2 finding(s), this document embeds 1"),
    ],
    ids=["a limit", "errors", "a lost finding"],
)
def test_convert_says_what_the_run_behind_the_findings_missed(
    runner: CliRunner, tmp_path: Path, record: dict[str, Any], reason: str
) -> None:
    findings = _collected(tmp_path, **record)
    message = f"The collection behind {findings} is incomplete: {reason}"

    printed = runner.invoke(app, ["collect", "convert", "--input", str(findings)])
    written = _convert(runner, findings, tmp_path / "out.json")

    # The conversion itself is complete, so neither the result nor the exit code changes.
    assert (printed.exit_code, written.exit_code) == (0, 0)
    assert printed.stderr.splitlines() == written.stderr.splitlines() == [message]
    assert [entry["class_uid"] for entry in json.loads(printed.stdout)] == [2003]
    assert json.loads((tmp_path / "out.json").read_text(encoding="utf-8")) == json.loads(printed.stdout)


def test_convert_does_not_mention_a_complete_run(runner: CliRunner, tmp_path: Path) -> None:
    result = runner.invoke(app, ["collect", "convert", "--input", str(_collected(tmp_path))])
    assert (result.exit_code, result.stderr) == (0, "")


def test_convert_says_when_it_cannot_read_the_record(runner: CliRunner, tmp_path: Path) -> None:
    findings = _collected(tmp_path)
    Path(f"{findings}.manifest.json").write_text("{}", encoding="utf-8")
    result = runner.invoke(app, ["collect", "convert", "--input", str(findings)])
    assert result.exit_code == 0
    assert result.stderr.splitlines() == [
        f"Warning: it is not known whether the findings in {findings} are complete: "
        f"{findings}.manifest.json is not a run record: run_id: Field required"
    ]
    assert json.loads(result.stdout)


@pytest.mark.parametrize(
    "record",
    [
        {},
        # No finding contradicts this one, and its reason still says nothing about the file.
        {"total_findings": 0, "is_complete": False, "incomplete_reason": "the token was refused"},
    ],
    ids=["that found something", "that found nothing"],
)
def test_convert_does_not_answer_with_the_record_of_another_run(
    runner: CliRunner, tmp_path: Path, record: dict[str, Any]
) -> None:
    findings = _collected(tmp_path, run_id=OTHER_RUN, **record)
    result = runner.invoke(app, ["collect", "convert", "--input", str(findings)])
    assert result.exit_code == 0
    assert result.stderr.splitlines() == [
        f"Warning: it is not known whether the findings in {findings} are complete: "
        f"{findings}.manifest.json is the record of run {OTHER_RUN}, but no finding in {findings} comes from that run. "
        "Collect again, or remove the record if it is left over from an earlier collection."
    ]
    assert json.loads(result.stdout)


def test_convert_rejects_unsupported_format(runner: CliRunner, tmp_path: Path) -> None:
    """Only `ocsf` is supported in v0.10.1."""
    findings_in = _findings_json_fixture(tmp_path)
    result = runner.invoke(
        app,
        [
            "collect",
            "convert",
            "--input",
            str(findings_in),
            "--format",
            "sarif",
        ],
    )
    assert result.exit_code == 2
    assert "Unsupported --format" in result.output


def test_convert_rejects_non_list_input(runner: CliRunner, tmp_path: Path) -> None:
    """Input must be a JSON array of SecurityFinding objects."""
    bad = tmp_path / "scalar.json"
    bad.write_text(json.dumps({"not": "a list"}), encoding="utf-8")
    result = runner.invoke(
        app,
        [
            "collect",
            "convert",
            "--input",
            str(bad),
            "--format",
            "ocsf",
        ],
    )
    assert result.exit_code == 1
    # Rich's console renderer wraps the error message across lines on
    # narrow CI terminals (caught by the v0.10.1 Linux pytest run —
    # the literal substring split across "must \nbe a JSON array").
    # Collapse whitespace before the substring check so the assertion
    # is wrap-resistant.
    normalized = " ".join(result.output.split())
    assert "must be a JSON array" in normalized


@pytest.mark.parametrize(
    ("content", "reason"),
    [("[{", "is not valid JSON: "), ('[{"title": "One"}]', "entry 1: description: Field required")],
)
def test_convert_names_the_first_problem_of_its_input(
    runner: CliRunner, tmp_path: Path, content: str, reason: str
) -> None:
    source = tmp_path / "f.json"
    source.write_text(content, encoding="utf-8")
    result = _convert(runner, source, tmp_path / "out.json")
    assert result.exit_code == 1
    assert isinstance(result.exception, SystemExit)
    text = " ".join(result.output.split())
    assert "f.json" in text and reason in text
    assert not (tmp_path / "out.json").exists()


def test_collect_ocsf_emitted_event_action_exists() -> None:
    """The v0.10.1 EventAction.COLLECT_OCSF_EMITTED is defined."""
    assert EventAction.COLLECT_OCSF_EMITTED.value == "evidentia.collect.ocsf_emitted"
