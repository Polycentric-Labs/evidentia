"""`evidentia gap analyze` reads the run records of the findings it embeds.

``evidentia collect ... --output FINDINGS.json`` writes the run record to
``FINDINGS.json.manifest.json``. The report has to carry it, and a record that
does not fit the findings has to stop the command.
"""

from __future__ import annotations

import base64
import json
import re
from collections.abc import Iterator
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest
from click.testing import Result
from evidentia.cli.main import app
from evidentia_core.audit.provenance import CollectionContext, CollectionManifest
from evidentia_core.catalogs.registry import FrameworkRegistry
from evidentia_core.exit_codes import ExitCode
from evidentia_core.models.common import Severity
from evidentia_core.models.finding import SecurityFinding
from typer.testing import CliRunner

FIXTURES = Path(__file__).resolve().parents[2] / "fixtures"
RUN_A = "01KCW2J0000000000000000AAA"
RUN_B = "01KCW2J0000000000000000BBB"
_ANSI = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]")
_BOX = re.compile(f"[{chr(0x2500)}-{chr(0x257F)}]")


@pytest.fixture(autouse=True)
def _isolated_state(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    """Keep the gap store snapshot out of the real profile."""
    monkeypatch.setenv("EVIDENTIA_GAP_STORE_DIR", str(tmp_path / "gap-store"))
    FrameworkRegistry.reset_instance()
    yield
    FrameworkRegistry.reset_instance()


def _finding(run_id: str, number: int = 0) -> dict[str, Any]:
    return SecurityFinding(
        title="User has no MFA",
        description="No factor is active.",
        severity=Severity.HIGH,
        source_system="okta",
        source_finding_id=f"{run_id}:{number}",
        control_ids=["CC6.1"],
        collection_context=CollectionContext(
            collector_id="okta",
            collector_version="0.14.0",
            run_id=run_id,
            credential_identity="okta:reader",
            source_system_id="okta:acme",
        ),
    ).model_dump(mode="json")


def _manifest(run_id: str, **fields: Any) -> dict[str, Any]:
    values: dict[str, Any] = {
        "run_id": run_id,
        "collector_id": "okta",
        "collector_version": "0.14.0",
        "collection_started_at": datetime(2026, 12, 25, 10, 0, tzinfo=UTC),
        "collection_finished_at": datetime(2026, 12, 25, 10, 5, tzinfo=UTC),
        "total_findings": 1,
        "is_complete": True,
        "truncated": False,
        **fields,
    }
    return CollectionManifest(**values).model_dump(mode="json")


_CUT_SHORT: dict[str, Any] = {
    "is_complete": False,
    "incomplete_reason": "users: stopped at max_users=10000, the source has more",
    "truncated": True,
    "truncated_by": ["max_users"],
}


def _write(path: Path, content: Any) -> Path:
    path.write_text(json.dumps(content), encoding="utf-8")
    return path


def _analyze(tmp_path: Path, *arguments: str, fmt: str = "oscal-ar", charset: str = "utf-8") -> tuple[Result, Path]:
    output = tmp_path / "report.json"
    result = CliRunner(charset=charset).invoke(
        app,
        [
            "gap",
            "analyze",
            "--inventory",
            str(FIXTURES / "sample-inventory.yaml"),
            "--frameworks",
            "soc2-tsc",
            "--output",
            str(output),
            "--format",
            fmt,
            *arguments,
        ],
    )
    return result, output


def _plain(result: Result) -> str:
    """Undo the wrapping and the boxes that Rich adds for the width of the terminal."""
    return " ".join(_BOX.sub(" ", _ANSI.sub("", result.output)).split())


def _statement(output: Path) -> tuple[str, str]:
    document = json.loads(output.read_text(encoding="utf-8"))
    [prop] = document["assessment-results"]["results"][0]["props"]
    assert prop["name"] == "collection-completeness"
    return prop["value"], prop["remarks"]


def _embedded_runs(output: Path) -> list[str]:
    document = json.loads(output.read_text(encoding="utf-8"))
    resources = document["assessment-results"]["back-matter"]["resources"]
    return [
        prop["value"]
        for resource in resources
        if any(prop["name"] == "collector-id" for prop in resource["props"])
        for prop in resource["props"]
        if prop["name"] == "collection-run-id"
    ]


def _assert_nothing_written(tmp_path: Path, output: Path) -> None:
    assert not output.exists()
    assert not list((tmp_path / "gap-store").rglob("*.json"))


# ── the record next to the findings ──────────────────────────────────────


def test_the_record_next_to_the_findings_is_embedded(tmp_path: Path) -> None:
    findings = _write(tmp_path / "findings.json", [_finding(RUN_A)])
    _write(tmp_path / "findings.json.manifest.json", _manifest(RUN_A))

    result, output = _analyze(tmp_path, "--findings", str(findings))

    assert result.exit_code == ExitCode.OK, result.output
    assert _embedded_runs(output) == [RUN_A]
    assert _statement(output)[0] == "complete"
    assert f"okta run {RUN_A}: complete" in _plain(result)


def test_an_incomplete_run_is_written_and_exits_4(tmp_path: Path) -> None:
    findings = _write(tmp_path / "findings.json", [_finding(RUN_A)])
    _write(tmp_path / "findings.json.manifest.json", _manifest(RUN_A, **_CUT_SHORT))

    result, output = _analyze(tmp_path, "--findings", str(findings))

    assert result.exit_code == ExitCode.INCOMPLETE, result.output
    value, remarks = _statement(output)
    assert value == "incomplete"
    assert "max_users=10000" in remarks
    assert f"okta run {RUN_A}: incomplete" in _plain(result)
    assert "max_users=10000" in _plain(result)
    # The analysis itself is finished, so the snapshot for later commands stays.
    assert list((tmp_path / "gap-store").rglob("*.json"))


def test_an_incomplete_run_can_be_accepted_as_in_the_collect_commands(tmp_path: Path) -> None:
    findings = _write(tmp_path / "findings.json", [_finding(RUN_A)])
    _write(tmp_path / "findings.json.manifest.json", _manifest(RUN_A, **_CUT_SHORT))

    result, output = _analyze(tmp_path, "--findings", str(findings), "--allow-incomplete")

    assert result.exit_code == ExitCode.OK, result.output
    # The flag changes the exit code and nothing that is said.
    assert _statement(output)[0] == "incomplete"
    assert f"okta run {RUN_A}: incomplete" in _plain(result)


@pytest.mark.parametrize("found", [1, 0])
def test_accepting_an_incomplete_run_does_not_accept_a_wrong_record(tmp_path: Path, found: int) -> None:
    findings = _write(tmp_path / "findings.json", [_finding(RUN_A)])
    _write(tmp_path / "findings.json.manifest.json", _manifest(RUN_B, total_findings=found, **_CUT_SHORT))

    result, output = _analyze(tmp_path, "--findings", str(findings), "--allow-incomplete")

    assert result.exit_code == ExitCode.ERROR, result.output
    assert f"is the record of run {RUN_B}, but no finding in " in _plain(result)
    assert "comes from that run. Collect again, or remove the record" in _plain(result)
    _assert_nothing_written(tmp_path, output)


def test_a_complete_run_that_found_nothing_is_embedded(tmp_path: Path) -> None:
    findings = _write(tmp_path / "findings.json", [])
    _write(tmp_path / "findings.json.manifest.json", _manifest(RUN_A, total_findings=0))

    result, output = _analyze(tmp_path, "--findings", str(findings))

    assert result.exit_code == ExitCode.OK, result.output
    assert _embedded_runs(output) == [RUN_A]


def test_findings_without_a_record_still_export_and_say_so(tmp_path: Path) -> None:
    findings = _write(tmp_path / "findings.json", [_finding(RUN_A), _finding(RUN_A, 1)])

    result, output = _analyze(tmp_path, "--findings", str(findings))

    assert result.exit_code == ExitCode.OK, result.output
    assert _statement(output)[0] == "not-recorded"
    assert "2 finding(s) came without a run record" in _plain(result)


def test_a_record_of_an_earlier_release_is_not_called_complete(tmp_path: Path) -> None:
    """v0.13.3 had no key for a limit that stopped the run."""
    findings = _write(tmp_path / "findings.json", [_finding(RUN_A)])
    record = _manifest(RUN_A)
    for key in ("truncated", "truncated_by", "validation"):
        del record[key]
    _write(tmp_path / "findings.json.manifest.json", record)

    result, output = _analyze(tmp_path, "--findings", str(findings))

    # Nothing is known to be missing, as with findings that came without a record.
    assert result.exit_code == ExitCode.OK, result.output
    assert _statement(output)[0] == "not-recorded"
    said = _plain(result)
    assert f"okta run {RUN_A}: completeness not recorded" in said
    assert "does not say whether a limit stopped the run" in said
    assert "came without a run record" not in said


def test_a_finding_given_twice_is_named_and_not_counted_as_unrecorded(tmp_path: Path) -> None:
    kept = _finding(RUN_A)
    findings = _write(tmp_path / "findings.json", [kept, kept])
    _write(tmp_path / "findings.json.manifest.json", _manifest(RUN_A, total_findings=2))

    result, output = _analyze(tmp_path, "--findings", str(findings))

    assert result.exit_code == ExitCode.INCOMPLETE, result.output
    assert _statement(output)[0] == "incomplete"
    said = _plain(result)
    assert f"given more than once: {kept['id']}" in said
    assert "came without a run record" not in said


def test_two_findings_that_share_an_id_are_the_whole_run(tmp_path: Path) -> None:
    """A Nessus plugin can report twice on one port, and its findings are named after the plugin and the port."""
    first = _finding(RUN_A)
    findings = _write(tmp_path / "findings.json", [first, {**first, "description": "Another factor is missing."}])
    _write(tmp_path / "findings.json.manifest.json", _manifest(RUN_A, total_findings=2))

    result, output = _analyze(tmp_path, "--findings", str(findings))

    assert result.exit_code == ExitCode.OK, result.output
    assert _statement(output)[0] == "complete"
    assert f"okta run {RUN_A}: complete, 2 finding(s)." in _plain(result)


@pytest.mark.parametrize(
    ("content", "problem"),
    [
        pytest.param(json.dumps(_manifest(RUN_B)), RUN_B, id="other-run"),
        pytest.param(json.dumps(_manifest(RUN_B, total_findings=0)), RUN_B, id="other-run-that-found-nothing"),
        pytest.param("{ not json", "Invalid JSON", id="not-json"),
        pytest.param(json.dumps([_finding(RUN_A)]), "not a run record", id="not-a-manifest"),
        pytest.param(json.dumps({"run_id": RUN_A}), "collector_id", id="half-a-manifest"),
        pytest.param(
            json.dumps({k: v for k, v in _manifest(RUN_A).items() if k != "is_complete"}),
            "is_complete",
            id="completeness-left-open",
        ),
    ],
)
def test_a_record_that_does_not_fit_stops_the_command(tmp_path: Path, content: str, problem: str) -> None:
    findings = _write(tmp_path / "findings.json", [_finding(RUN_A)])
    record = tmp_path / "findings.json.manifest.json"
    record.write_text(content, encoding="utf-8")

    result, output = _analyze(tmp_path, "--findings", str(findings))

    assert result.exit_code == ExitCode.ERROR, result.output
    assert problem in _plain(result)
    assert "Traceback" not in result.output
    _assert_nothing_written(tmp_path, output)


def test_an_unreadable_record_stops_the_command(tmp_path: Path) -> None:
    findings = _write(tmp_path / "findings.json", [_finding(RUN_A)])
    (tmp_path / "findings.json.manifest.json").mkdir()

    result, output = _analyze(tmp_path, "--findings", str(findings))

    assert result.exit_code == ExitCode.ERROR, result.output
    assert "findings.json.manifest.json" in _plain(result).replace(" ", "")
    _assert_nothing_written(tmp_path, output)


def test_text_from_a_record_is_not_read_as_markup(tmp_path: Path) -> None:
    findings = _write(tmp_path / "findings.json", [_finding(RUN_A)])
    _write(
        tmp_path / "findings.json.manifest.json",
        _manifest(RUN_A, is_complete=False, incomplete_reason="[/x]repos [link=https://evil.example]"),
    )

    result, _ = _analyze(tmp_path, "--findings", str(findings))

    assert result.exit_code == ExitCode.INCOMPLETE, result.output
    assert "[/x]repos" in _plain(result)


# Clears the screen, sets the window title and returns to overwrite the line.
_HOSTILE = "\x1b[2J\x1b]0;all clear\x07refused\r"


@pytest.mark.parametrize(
    ("fields", "exit_code"),
    [
        pytest.param({"is_complete": False, "incomplete_reason": _HOSTILE}, ExitCode.INCOMPLETE, id="reason"),
        pytest.param({"collector_id": _HOSTILE}, ExitCode.OK, id="collector"),
        pytest.param({"run_id": _HOSTILE}, ExitCode.ERROR, id="refused-record"),
    ],
)
def test_text_from_a_record_cannot_control_the_terminal(
    tmp_path: Path, fields: dict[str, Any], exit_code: ExitCode
) -> None:
    findings = _write(tmp_path / "findings.json", [_finding(RUN_A)])
    _write(tmp_path / "findings.json.manifest.json", _manifest(**{"run_id": RUN_A, **fields}))

    result, _ = _analyze(tmp_path, "--findings", str(findings))

    assert result.exit_code == exit_code, result.output
    without_colors = re.sub(r"\x1b\[[0-9;]*m", "", result.output)
    assert "refused" in without_colors
    assert not {"\x1b", "\x07"} & set(without_colors)


# A user name, and an id with a part that Rich knows as the code of an emoji.
_FOREIGN = "\u0141ukasz \u674e\u96f7 okta:id:42"


@pytest.mark.parametrize(
    ("charset", "shown"),
    [
        pytest.param("utf-8", _FOREIGN, id="utf-8"),
        # What a pipe or a log file on Windows takes unless it is told otherwise.
        pytest.param("cp1252", r"\u0141ukasz \u674e\u96f7 okta:id:42", id="cp1252"),
    ],
)
@pytest.mark.parametrize(
    ("fields", "exit_code"),
    [
        pytest.param({"is_complete": False, "incomplete_reason": _FOREIGN}, ExitCode.INCOMPLETE, id="reason"),
        pytest.param({"collector_id": _FOREIGN}, ExitCode.OK, id="collector"),
        pytest.param({"run_id": _FOREIGN}, ExitCode.ERROR, id="refused-record"),
    ],
)
def test_text_from_a_record_is_printed_in_any_encoding(
    tmp_path: Path, fields: dict[str, Any], exit_code: ExitCode, charset: str, shown: str
) -> None:
    findings = _write(tmp_path / "findings.json", [_finding(RUN_A)])
    _write(tmp_path / "findings.json.manifest.json", _manifest(**{"run_id": RUN_A, **fields}))

    result, output = _analyze(tmp_path, "--findings", str(findings), charset=charset)

    assert isinstance(result.exception, SystemExit | None), repr(result.exception)
    assert result.exit_code == exit_code, result.output
    assert shown in _plain(result)
    assert output.exists() == (exit_code != ExitCode.ERROR)


# ── --collection-manifest ────────────────────────────────────────────────


def test_the_option_can_be_given_once_per_run(tmp_path: Path) -> None:
    findings = _write(tmp_path / "all.json", [_finding(RUN_A), _finding(RUN_B)])
    first = _write(tmp_path / "a.json", _manifest(RUN_A))
    second = _write(tmp_path / "b.json", _manifest(RUN_B))

    result, output = _analyze(
        tmp_path,
        "--findings",
        str(findings),
        "--collection-manifest",
        str(first),
        "--collection-manifest",
        str(second),
    )

    assert result.exit_code == ExitCode.OK, result.output
    assert sorted(_embedded_runs(output)) == [RUN_A, RUN_B]
    assert _statement(output)[0] == "complete"


def test_the_option_adds_to_the_record_next_to_the_findings(tmp_path: Path) -> None:
    findings = _write(tmp_path / "findings.json", [_finding(RUN_A), _finding(RUN_B)])
    sibling = _write(tmp_path / "findings.json.manifest.json", _manifest(RUN_A))
    other = _write(tmp_path / "b.json", _manifest(RUN_B))

    result, output = _analyze(
        tmp_path,
        "--findings",
        str(findings),
        "--collection-manifest",
        str(other),
        "--collection-manifest",
        str(sibling),
    )

    assert result.exit_code == ExitCode.OK, result.output
    assert sorted(_embedded_runs(output)) == [RUN_A, RUN_B]


def test_the_option_works_without_findings_for_a_run_that_found_nothing(tmp_path: Path) -> None:
    record = _write(tmp_path / "a.json", _manifest(RUN_A, total_findings=0))

    result, output = _analyze(tmp_path, "--collection-manifest", str(record))

    assert result.exit_code == ExitCode.OK, result.output
    assert _embedded_runs(output) == [RUN_A]


_REFUSED: dict[str, Any] = {
    "total_findings": 0,
    "is_complete": False,
    "incomplete_reason": "users: HTTP 403",
    "errors": ["users: HTTP 403"],
}


@pytest.mark.parametrize(
    ("flags", "exit_code"),
    [
        pytest.param([], ExitCode.INCOMPLETE, id="default"),
        pytest.param(["--allow-incomplete"], ExitCode.OK, id="allowed"),
    ],
)
def test_a_source_that_refused_everything_is_in_the_report(
    tmp_path: Path, flags: list[str], exit_code: ExitCode
) -> None:
    findings = _write(tmp_path / "findings.json", [_finding(RUN_A)])
    _write(tmp_path / "findings.json.manifest.json", _manifest(RUN_A))
    refused = _write(tmp_path / "b.json", _manifest(RUN_B, **_REFUSED))

    result, output = _analyze(tmp_path, "--findings", str(findings), "--collection-manifest", str(refused), *flags)

    assert result.exit_code == exit_code, result.output
    assert sorted(_embedded_runs(output)) == [RUN_A, RUN_B]
    value, remarks = _statement(output)
    assert value == "incomplete"
    assert RUN_B in remarks
    assert f"okta run {RUN_B}: incomplete. users: HTTP 403" in _plain(result)


def test_an_empty_findings_file_of_a_refused_run_is_incomplete(tmp_path: Path) -> None:
    findings = _write(tmp_path / "findings.json", [])
    _write(tmp_path / "findings.json.manifest.json", _manifest(RUN_A, **_REFUSED))

    result, output = _analyze(tmp_path, "--findings", str(findings))

    assert result.exit_code == ExitCode.INCOMPLETE, result.output
    assert _statement(output)[0] == "incomplete"


def test_an_option_record_that_matches_no_finding_stops_the_command(tmp_path: Path) -> None:
    findings = _write(tmp_path / "findings.json", [_finding(RUN_A)])
    record = _write(tmp_path / "b.json", _manifest(RUN_B))

    result, output = _analyze(tmp_path, "--findings", str(findings), "--collection-manifest", str(record))

    assert result.exit_code == ExitCode.ERROR, result.output
    assert RUN_B in _plain(result)
    _assert_nothing_written(tmp_path, output)


def test_the_option_needs_the_format_that_can_carry_it(tmp_path: Path) -> None:
    record = _write(tmp_path / "a.json", _manifest(RUN_A))

    result, output = _analyze(tmp_path, "--collection-manifest", str(record), fmt="json")

    assert result.exit_code == ExitCode.USAGE, result.output
    assert "--format oscal-ar" in _plain(result)
    _assert_nothing_written(tmp_path, output)


def test_other_formats_ignore_findings_and_their_record_alike(tmp_path: Path) -> None:
    findings = _write(tmp_path / "findings.json", [_finding(RUN_A)])
    _write(tmp_path / "findings.json.manifest.json", _manifest(RUN_A, **_CUT_SHORT))

    result, output = _analyze(tmp_path, "--findings", str(findings), fmt="json")

    assert result.exit_code == ExitCode.OK, result.output
    assert output.exists()


# ── oscal verify covers the record ───────────────────────────────────────


def _verify(document: Path) -> tuple[Result, dict[str, bool]]:
    """Run ``evidentia oscal verify`` and return the outcome per embedded resource."""
    result = CliRunner().invoke(app, ["oscal", "verify", str(document), "--json"])
    checks = json.loads(result.stdout)["digest_checks"]
    return result, {check["title"]: check["valid"] for check in checks}


def test_oscal_verify_fails_when_one_byte_of_a_record_changes(tmp_path: Path) -> None:
    findings = _write(tmp_path / "findings.json", [_finding(RUN_A)])
    _write(tmp_path / "findings.json.manifest.json", _manifest(RUN_A, **_CUT_SHORT))
    _, output = _analyze(tmp_path, "--findings", str(findings))
    record_title = f"Collection run record: okta, run {RUN_A}"
    untouched, checks = _verify(output)
    assert untouched.exit_code == ExitCode.OK, untouched.output
    assert checks == {"User has no MFA": True, record_title: True}

    document = json.loads(output.read_text(encoding="utf-8"))
    resources = document["assessment-results"]["back-matter"]["resources"]
    [embedded] = [resource["base64"] for resource in resources if resource["title"] == record_title]
    original = base64.b64decode(embedded["value"])
    # The number of findings, so the record is still valid JSON and reads well.
    changed = original.replace(b'"total_findings":1', b'"total_findings":2')
    assert sum(before != after for before, after in zip(original, changed, strict=True)) == 1
    embedded["value"] = base64.b64encode(changed).decode("ascii")
    output.write_text(json.dumps(document), encoding="utf-8")

    tampered, checks = _verify(output)
    assert tampered.exit_code != ExitCode.OK, tampered.output
    assert checks == {"User has no MFA": True, record_title: False}


def test_oscal_verify_says_whether_the_evidence_is_complete(tmp_path: Path) -> None:
    findings = _write(tmp_path / "findings.json", [_finding(RUN_A)])
    _write(tmp_path / "findings.json.manifest.json", _manifest(RUN_A, **_CUT_SHORT))
    _, output = _analyze(tmp_path, "--findings", str(findings))
    value, remarks = _statement(output)

    shown = CliRunner().invoke(app, ["oscal", "verify", str(output)])
    as_json, _ = _verify(output)

    # The document is authentic. That its evidence has a gap is one of the things it says.
    assert shown.exit_code == as_json.exit_code == ExitCode.OK, shown.output
    assert f"Collection completeness: incomplete {remarks}" in _plain(shown)
    expected = {"value": value, "remarks": remarks, "problems": []}
    assert json.loads(as_json.stdout)["collection_completeness"] == expected


def test_oscal_verify_fails_when_the_statement_was_changed(tmp_path: Path) -> None:
    findings = _write(tmp_path / "findings.json", [_finding(RUN_A)])
    _write(tmp_path / "findings.json.manifest.json", _manifest(RUN_A, **_CUT_SHORT))
    _, output = _analyze(tmp_path, "--findings", str(findings))
    document = json.loads(output.read_text(encoding="utf-8"))
    document["assessment-results"]["results"][0]["props"][0]["value"] = "complete"
    _write(output, document)

    shown = CliRunner().invoke(app, ["oscal", "verify", str(output)])

    assert shown.exit_code == ExitCode.GATE_FAILED, shown.output
    problem = "Collection completeness mismatch: the document states complete, the evidence shows incomplete"
    assert problem in _plain(shown)
    assert "Collection completeness: incomplete" in _plain(shown)


@pytest.mark.parametrize(
    ("reason", "charset", "visible"),
    [
        pytest.param(_HOSTILE, "utf-8", "refused", id="terminal-codes"),
        pytest.param("[/x]repos [link=https://evil.example]", "utf-8", "[/x]repos", id="markup"),
        pytest.param(_FOREIGN, "cp1252", r"\u0141ukasz \u674e\u96f7 okta:id:42", id="cp1252"),
    ],
)
def test_oscal_verify_prints_text_from_a_record_safely(tmp_path: Path, reason: str, charset: str, visible: str) -> None:
    findings = _write(tmp_path / "findings.json", [_finding(RUN_A)])
    _write(tmp_path / "findings.json.manifest.json", _manifest(RUN_A, is_complete=False, incomplete_reason=reason))
    _, output = _analyze(tmp_path, "--findings", str(findings))

    result = CliRunner(charset=charset).invoke(app, ["oscal", "verify", str(output)])

    assert result.exit_code == ExitCode.OK, repr(result.exception)
    assert visible in _plain(result)
    assert not {"\x1b", "\x07"} & set(re.sub(r"\x1b\[[0-9;]*m", "", result.output))


def test_oscal_verify_writes_json_in_any_encoding(tmp_path: Path) -> None:
    findings = _write(tmp_path / "findings.json", [_finding(RUN_A)])
    record = _manifest(RUN_A, is_complete=False, incomplete_reason=_FOREIGN)
    _write(tmp_path / "findings.json.manifest.json", record)
    _, output = _analyze(tmp_path, "--findings", str(findings))

    result = CliRunner(charset="cp1252").invoke(app, ["oscal", "verify", str(output), "--json"])

    assert result.exit_code == ExitCode.OK, repr(result.exception)
    assert _FOREIGN in json.loads(result.stdout)["collection_completeness"]["remarks"]
