"""Verify the actual SCAP command, role gate, claims and output selection."""

from __future__ import annotations

import json
import os
import re
from pathlib import Path
from unittest.mock import Mock

import pytest
from evidentia.cli import _rbac, _scap_io
from evidentia.cli.main import app
from evidentia_core.rbac import RBACPolicy, Role
from typer.testing import CliRunner, Result

from .test_scap_io import PROFILES, assertion_bytes, source_bytes

NO_OUTCOME = "The selected assessment contains no top-level outcome evidence."
NOT_EVALUATED = "The selected assessment contains only unevaluated top-level outcomes."
# The only definition in the native fixture of this profile was not evaluated.
UNEVALUATED_PROFILE = "oval-5.12.3-core-results"


def incomplete(reason: str) -> str:
    return (
        f"This collection is incomplete: {reason}\n"
        "Exiting 4 because evidence is missing. Use --allow-incomplete to exit 0 instead.\n"
    )


@pytest.fixture
def cli_settings(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> tuple[Path, Path]:
    monkeypatch.chdir(tmp_path)
    for key in ("EVIDENTIA_RBAC_POLICY_FILE", "EVIDENTIA_RBAC_IDENTITY", "EVIDENTIA_RBAC_TENANT"):
        monkeypatch.delenv(key, raising=False)
    monkeypatch.setattr(_rbac, "get_rbac_policy", lambda: RBACPolicy(default_role=Role.READER))
    monkeypatch.setattr(_rbac, "get_rbac_identity", lambda: "Synthetic reader")
    config, source = tmp_path / "settings.yaml", tmp_path / "source.xml"
    config.write_bytes(b"{}\n")
    source.write_bytes(source_bytes("xccdf-1.2-native.xml"))
    return config, source


def invoke(settings: tuple[Path, Path], *options: str, profile: str = "xccdf-1.2-results") -> Result:
    config, source = settings
    return CliRunner().invoke(
        app,
        [
            "--config",
            str(config),
            "collect",
            "scap",
            "--file",
            str(source),
            "--source-profile",
            profile,
            "--assessment-index",
            "0",
            *options,
        ],
    )


def test_read_rbac_refuses_before_adapter_or_file_work(
    cli_settings: tuple[Path, Path],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(_rbac, "get_rbac_policy", lambda: RBACPolicy(default_role=Role.DENY))
    run = Mock(side_effect=AssertionError("Unauthorized CLI reached file work"))
    monkeypatch.setattr(_scap_io, "run_scap", run)
    result = invoke(cli_settings)
    assert result.exit_code == 77 and result.stdout == ""
    run.assert_not_called()


@pytest.mark.parametrize("profile,filename", PROFILES)
def test_actual_command_preserves_full_null_or_qualified_result(
    cli_settings: tuple[Path, Path],
    profile: str,
    filename: str,
) -> None:
    cli_settings[1].write_bytes(source_bytes(filename))
    result = invoke(cli_settings, profile=profile)
    evaluated = profile != UNEVALUATED_PROFILE
    assert result.exit_code == (0 if evaluated else 4), result.stderr
    assert result.stderr == ("" if evaluated else incomplete(NOT_EVALUATED))
    body = json.loads(result.stdout)
    assert body["source"]["profile"] == profile
    assert body["assessment"]["selection"]["assessment_index"] == 0
    assert (body["evidence_artifact"] is None) == profile.startswith("oval-")
    assert len(body["findings"]) == 1


@pytest.mark.parametrize("profile,filename", PROFILES[1:])
def test_cli_assertion_records_caller_actor_and_exact_source(
    cli_settings: tuple[Path, Path],
    tmp_path: Path,
    profile: str,
    filename: str,
) -> None:
    raw = source_bytes(filename)
    cli_settings[1].write_bytes(raw)
    sidecar = tmp_path / "claim.json"
    sidecar.write_bytes(assertion_bytes(raw, profile))
    result = invoke(
        cli_settings,
        "--completion-assertion",
        str(sidecar),
        "--asserted-by",
        "Synthetic operator",
        "--output-view",
        "artifact",
        profile=profile,
    )
    evaluated = profile != UNEVALUATED_PROFILE
    assert result.exit_code == (0 if evaluated else 4), result.stderr
    assert result.stderr == ("" if evaluated else incomplete(NOT_EVALUATED))
    artifact = json.loads(result.stdout)
    assert artifact["version"] == 1 and artifact["lineage_id"] is None
    actor = artifact["content"]["completion"]["assertion"]["actor"]
    assert actor == {"basis": "caller_declared", "subject": "Synthetic operator", "provider": None}
    assert artifact["collected_at"] == "2024-03-01T00:00:00Z"


@pytest.mark.parametrize("reason", [NO_OUTCOME, NOT_EVALUATED])
@pytest.mark.parametrize("view", ["result", "artifact"])
@pytest.mark.parametrize("saved", [True, False])
@pytest.mark.parametrize("allowed", [True, False])
def test_an_assessment_without_an_evaluated_outcome_is_published_and_exits_4(
    cli_settings: tuple[Path, Path], tmp_path: Path, reason: str, view: str, saved: bool, allowed: bool
) -> None:
    raw = source_bytes("xccdf-1.2-native.xml")
    if reason == NO_OUTCOME:
        raw = re.sub(rb"<rule-result.*?</rule-result>", b"", raw, flags=re.DOTALL)
    else:
        raw = re.sub(rb"<result>.*?</result>", b"<result>notchecked</result>", raw)
    cli_settings[1].write_bytes(raw)
    output = tmp_path / "result.json"
    options = ["--output-view", view, *(["--output", str(output)] if saved else [])]
    result = invoke(cli_settings, *options, *(["--allow-incomplete"] if allowed else []))
    assert result.exit_code == (0 if allowed else 4), result.output
    first, _, rest = incomplete(reason).partition("\n")
    assert result.stderr == f"{first}\n" + ("" if allowed else rest)
    published = json.loads(output.read_bytes() if saved else result.stdout)
    if view == "result":
        # The published contract does not change: the importer did read the whole file.
        assert published["manifest"]["is_complete"] is True
        assert reason in published["manifest"]["warnings"]
    else:
        assert published["content"]["assessment"]["coverage"]["countable_top_level_outcome_count"] == 0


def test_an_evaluated_import_says_nothing_with_the_flag_either(cli_settings: tuple[Path, Path]) -> None:
    result = invoke(cli_settings, "--allow-incomplete")
    assert (result.exit_code, result.stderr) == (0, "")


@pytest.mark.parametrize("options", [("--asserted-by", "Synthetic operator"), ("--output-view", "unknown")])
def test_invalid_options_emit_no_result(cli_settings: tuple[Path, Path], options: tuple[str, str]) -> None:
    result = invoke(cli_settings, *options)
    assert result.exit_code == 2 and result.stdout == ""


@pytest.mark.parametrize("body", [b"<broken", b"", b"<!DOCTYPE a [<!ENTITY x 'value'>]><a>&x;</a>"])
def test_source_refusal_preserves_existing_output(
    cli_settings: tuple[Path, Path],
    tmp_path: Path,
    body: bytes,
) -> None:
    cli_settings[1].write_bytes(body)
    output = tmp_path / "result.json"
    output.write_bytes(b"existing output")
    result = invoke(cli_settings, "--output", str(output))
    assert result.exit_code == 2 and result.stdout == ""
    assert output.read_bytes() == b"existing output"
    assert str(cli_settings[1]) not in result.stderr and "<broken" not in result.stderr


@pytest.mark.parametrize("view", ["result", "artifact"])
@pytest.mark.parametrize("published", [True, False])
def test_the_record_of_an_earlier_run_goes_only_together_with_its_result(
    cli_settings: tuple[Path, Path], tmp_path: Path, monkeypatch: pytest.MonkeyPatch, view: str, published: bool
) -> None:
    output, record = tmp_path / "result.json", tmp_path / "result.json.manifest.json"
    output.write_bytes(b"earlier result")
    record.write_bytes(b'{"run_id": "earlier-run", "is_complete": true}')
    before = {path: path.read_bytes() for path in tmp_path.iterdir()}
    if not published:
        monkeypatch.setattr(os, "replace", Mock(side_effect=OSError("synthetic-private-path")))
    result = invoke(cli_settings, "--output", str(output), "--output-view", view)
    assert result.exit_code == (0 if published else 1), result.output
    if published:
        assert {"result": "manifest", "artifact": "content"}[view] in json.loads(output.read_bytes())
        assert set(tmp_path.iterdir()) == before.keys() - {record}
    else:
        assert {path: path.read_bytes() for path in tmp_path.iterdir()} == before


def test_a_record_that_cannot_be_removed_keeps_the_new_result_out(
    cli_settings: tuple[Path, Path], tmp_path: Path
) -> None:
    output, record = tmp_path / "result.json", tmp_path / "result.json.manifest.json"
    output.write_bytes(b"earlier result")
    record.write_bytes(b'{"run_id": "earlier-run", "is_complete": true}')
    record.chmod(0o444)
    try:
        result = invoke(cli_settings, "--output", str(output))
        assert result.exit_code == 1 and result.stdout == ""
        assert result.stderr == "The complete SCAP result could not be published.\n"
        assert output.read_bytes() == b"earlier result" and record.exists()
    finally:
        record.chmod(0o666)


def test_unknown_profile_and_missing_selection_are_explicit(cli_settings: tuple[Path, Path]) -> None:
    wrong = invoke(cli_settings, profile="oval-5")
    assert wrong.exit_code == 2 and wrong.stdout == "" and "Unsupported SCAP source profile." in wrong.stderr
    missing = invoke(cli_settings, "--assessment-index", "255")
    assert missing.exit_code == 2 and missing.stdout == "" and "selected assessment" in missing.stderr


def test_claim_binding_refusal_is_fixed(cli_settings: tuple[Path, Path], tmp_path: Path) -> None:
    raw = source_bytes("oval-5.8-native.xml")
    cli_settings[1].write_bytes(raw)
    claim = tmp_path / "claim.json"
    claim.write_bytes(assertion_bytes(raw, source_sha256="0" * 64))
    result = invoke(
        cli_settings,
        "--completion-assertion",
        str(claim),
        "--asserted-by",
        "Synthetic operator",
        profile="oval-5.8-core-results",
    )
    assert result.exit_code == 2 and result.stdout == ""
    assert result.stderr.strip() == "The completion assertion does not match the selected source."
