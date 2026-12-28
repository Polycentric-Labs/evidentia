"""Whom the governance commands record, with and without a configured identity."""

from __future__ import annotations

import json
import logging
from pathlib import Path
from typing import Any

import pytest
from click.testing import Result
from evidentia.cli import _rbac_lifecycle
from evidentia.cli.main import app
from evidentia_core.effective_challenge_store import list_challenges
from evidentia_core.workflow_store import list_workflows
from typer.testing import CliRunner

ALICE = "alice@example.com"
BOB = "bob@example.com"
CONFIGURED = {"caller": "command_line", "identity": ALICE, "claimed": False}
CLAIMED = {"caller": "command_line", "identity": None, "claimed": True}


@pytest.fixture(autouse=True)
def _own_stores(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("EVIDENTIA_WORKFLOW_STORE_DIR", str(tmp_path / "workflows"))
    monkeypatch.setenv("EVIDENTIA_CHALLENGE_STORE_DIR", str(tmp_path / "challenges"))
    # The global option leaves its value in the process.
    monkeypatch.setattr(_rbac_lifecycle, "_OVERRIDE_IDENTITY", None)
    monkeypatch.setattr(_rbac_lifecycle, "_OVERRIDE_TENANT", None)


def _run(*arguments: str, identity: str | None = None) -> Result:
    start = ["--rbac-identity", identity] if identity else []
    return CliRunner().invoke(app, [*start, "governance", *arguments])


def _template(tmp_path: Path, **fields: Any) -> str:
    steps = [{"name": "One", "required_role": "1LOD"}, {"name": "Two", "required_role": "2LOD"}]
    path = tmp_path / "template.yaml"
    path.write_text(json.dumps({"name": "Review", "description": "Quarterly.", "steps": steps, **fields}), "utf-8")
    return str(path)


def _challenge(*arguments: str) -> list[str]:
    return [
        *("challenge", "add", "--subject-model-id", "11111111-1111-1111-1111-111111111111"),
        *("--challenger-role", "MRM", "--challenge-date", "2026-05-01"),
        *("--challenge-topic", "Features", "--challenge-substance", "No rationale.", *arguments),
    ]


def _audit(caplog: pytest.LogCaptureFixture, action: str) -> dict[str, Any]:
    records = [record.ecs_record for record in caplog.records if hasattr(record, "ecs_record")]
    [found] = [record for record in records if record["event"]["action"] == action]
    return found


@pytest.mark.parametrize("named", [True, False])
def test_the_configured_identity_is_the_actor(tmp_path: Path, caplog: pytest.LogCaptureFixture, named: bool) -> None:
    caplog.set_level(logging.INFO)
    template = _template(tmp_path, **({"initiator": ALICE} if named else {}))
    result = _run("workflow", "run", "--template", template, identity=ALICE)
    assert result.exit_code == 0, result.output
    [workflow] = list_workflows()
    actor = ["--actor", ALICE] if named else []
    result = _run("workflow", "advance", workflow.id, "--step", "0", "--new-status", "approved", *actor, identity=ALICE)
    assert result.exit_code == 0, result.output
    challenger = ["--challenger-email", ALICE] if named else []
    result = _run(*_challenge(*challenger), identity=ALICE)
    assert result.exit_code == 0, result.output

    [workflow] = list_workflows()
    [event] = workflow.steps[0].history
    [challenge] = list_challenges()
    assert (workflow.initiator, event.actor, challenge.challenger_email) == (ALICE, ALICE, ALICE)
    for record in (workflow, event, challenge):
        assert record.attribution is not None
        assert record.attribution.model_dump(mode="json") == CONFIGURED
    for action in ("workflow_run", "workflow_advanced", "challenge_created"):
        audit = _audit(caplog, f"evidentia.governance.{action}")
        assert (audit["evidentia"]["actor"], audit["evidentia"]["actor_claimed"]) == (ALICE, False)
        assert audit["evidentia"]["caller"] == {"kind": "command_line", "identity": ALICE}
        assert audit["user"] == {"id": ALICE}


def test_without_an_identity_the_name_is_a_claim(tmp_path: Path, caplog: pytest.LogCaptureFixture) -> None:
    caplog.set_level(logging.INFO)
    assert _run("workflow", "run", "--template", _template(tmp_path, initiator=BOB)).exit_code == 0
    [workflow] = list_workflows()
    advance = ["workflow", "advance", workflow.id, "--step", "0", "--new-status", "approved"]
    assert _run(*advance, "--actor", BOB).exit_code == 0
    assert _run(*_challenge("--challenger-email", BOB)).exit_code == 0
    [workflow] = list_workflows()
    [event] = workflow.steps[0].history
    [challenge] = list_challenges()
    assert (workflow.initiator, event.actor, challenge.challenger_email) == (BOB, BOB, BOB)
    for record in (workflow, event, challenge):
        assert record.attribution is not None
        assert record.attribution.model_dump(mode="json") == CLAIMED
    for action in ("workflow_run", "workflow_advanced", "challenge_created"):
        audit = _audit(caplog, f"evidentia.governance.{action}")
        assert (audit["evidentia"]["actor"], audit["evidentia"]["actor_claimed"]) == (BOB, True)
        assert "user" not in audit


@pytest.mark.parametrize("nobody", ["", "   ", "@@acme"])
def test_an_option_that_names_nobody_is_no_proof(tmp_path: Path, nobody: str) -> None:
    template = _template(tmp_path, initiator=BOB)
    arguments = ["--rbac-identity", nobody, "governance", "workflow", "run", "--template", template]
    result = CliRunner().invoke(app, arguments)
    assert result.exit_code == 2, result.output
    assert list_workflows() == []


@pytest.mark.parametrize(("nobody", "code"), [("", 0), ("  ", 0), ("@@acme", 2)])
def test_a_variable_that_names_nobody_is_no_proof(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, nobody: str, code: int
) -> None:
    monkeypatch.setenv("EVIDENTIA_RBAC_IDENTITY", nobody)
    result = _run("workflow", "run", "--template", _template(tmp_path, initiator=BOB))
    assert result.exit_code == code, result.output
    records = [workflow.attribution.model_dump(mode="json") for workflow in list_workflows() if workflow.attribution]
    assert records == ([] if code else [CLAIMED])


@pytest.mark.parametrize("option", [True, False])
def test_the_record_has_the_tenant(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture, option: bool
) -> None:
    caplog.set_level(logging.INFO)
    if not option:
        monkeypatch.setenv("EVIDENTIA_RBAC_TENANT", "acme")
    start = ["--rbac-identity", ALICE, *(["--rbac-tenant", "acme"] if option else [])]
    result = CliRunner().invoke(app, [*start, "governance", "workflow", "run", "--template", _template(tmp_path)])
    assert result.exit_code == 0, result.output
    [workflow] = list_workflows()
    assert workflow.initiator == ALICE
    assert workflow.attribution is not None
    assert workflow.attribution.identity == f"{ALICE}@@acme"
    audit = _audit(caplog, "evidentia.governance.workflow_run")
    assert audit["evidentia"]["caller"] == {"kind": "command_line", "identity": f"{ALICE}@@acme"}
    assert audit["user"] == {"id": f"{ALICE}@@acme"}


@pytest.mark.parametrize("identity", [ALICE, None])
def test_a_wrong_or_missing_name_is_a_usage_error(tmp_path: Path, identity: str | None) -> None:
    """With an identity the commands refuse another name, and without one they need a name."""
    assert _run("workflow", "run", "--template", _template(tmp_path, initiator=ALICE)).exit_code == 0
    [workflow] = list_workflows()
    named = {"initiator": BOB} if identity else {}
    advance = ["workflow", "advance", workflow.id, "--step", "0", "--new-status", "approved"]
    refused = [
        _run("workflow", "run", "--template", _template(tmp_path, **named), identity=identity),
        _run(*advance, *(["--actor", BOB] if identity else []), identity=identity),
        _run(*_challenge(*(["--challenger-email", BOB] if identity else [])), identity=identity),
    ]
    for result, name in zip(refused, ("initiator", "--actor", "--challenger-email"), strict=True):
        assert result.exit_code == 2, result.output
        assert name in result.stderr
        assert (ALICE in result.stderr) is (identity is not None)
    assert [stored.steps[0].history for stored in list_workflows()] == [[]]
    assert list_challenges() == []


@pytest.mark.parametrize("name", ["bob\n**Status**: approved", "bob\x1b[31m", "x" * 321])
def test_a_name_is_one_short_line(tmp_path: Path, name: str) -> None:
    assert _run("workflow", "run", "--template", _template(tmp_path, initiator=ALICE)).exit_code == 0
    [workflow] = list_workflows()
    advance = ["workflow", "advance", workflow.id, "--step", "0", "--new-status", "approved"]
    refused = [
        _run("workflow", "run", "--template", _template(tmp_path, initiator=name)),
        _run(*advance, "--actor", name),
        _run(*_challenge("--challenger-email", name)),
    ]
    for result, source in zip(refused, ("initiator", "--actor", "--challenger-email"), strict=True):
        assert result.exit_code == 2, result.output
        assert source in result.stderr
        assert name not in result.stderr
    assert [stored.steps[0].history for stored in list_workflows()] == [[]]
    assert list_challenges() == []


@pytest.mark.parametrize("name", ["bob\n**Status**: approved", "x" * 321])
@pytest.mark.parametrize("source", ["--rbac-identity", "EVIDENTIA_RBAC_IDENTITY"])
def test_an_identity_that_does_not_fit_is_named_by_its_source(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, source: str, name: str
) -> None:
    """Nobody passed the option that would have named the person."""
    identity: str | None = name
    if source.startswith("EVIDENTIA"):
        monkeypatch.setenv(source, name)
        identity = None
    refused = [
        _run("workflow", "run", "--template", _template(tmp_path), identity=identity),
        _run(*_challenge(), identity=identity),
    ]
    for result in refused:
        assert result.exit_code == 2, result.output
        assert f"Error: {source} cannot go into a record: the name has " in result.stderr
        assert "initiator" not in result.stderr
        assert "--challenger-email" not in result.stderr
        assert name not in result.stderr
    assert list_workflows() == []
    assert list_challenges() == []


def test_the_audit_log_cuts_a_long_name(tmp_path: Path, caplog: pytest.LogCaptureFixture) -> None:
    caplog.set_level(logging.INFO)
    name = "x" * 300
    assert _run("workflow", "run", "--template", _template(tmp_path, initiator=name)).exit_code == 0
    [workflow] = list_workflows()
    advance = ["workflow", "advance", workflow.id, "--step", "0", "--new-status", "approved"]
    assert _run(*advance, "--actor", name).exit_code == 0
    assert _run(*_challenge("--challenger-email", name)).exit_code == 0
    assert list_workflows()[0].initiator == name
    for action in ("workflow_run", "workflow_advanced", "challenge_created"):
        assert _audit(caplog, f"evidentia.governance.{action}")["evidentia"]["actor"] == "x" * 200


def test_a_template_cannot_start_with_finished_steps_or_replace_a_workflow(tmp_path: Path) -> None:
    done = {"actor": BOB, "from_status": "in_progress", "to_status": "approved"}
    steps = [{"name": "One", "required_role": "1LOD", "status": "approved", "history": [done]}]
    template = _template(tmp_path, initiator=ALICE, status="approved", steps=steps)
    assert _run("workflow", "run", "--template", template).exit_code == 0
    [workflow] = list_workflows()
    assert (workflow.status, workflow.steps[0].status, workflow.steps[0].history) == ("in_progress", "in_progress", [])
    again = _run("workflow", "run", "--template", _template(tmp_path, initiator=ALICE, id=workflow.id))
    assert again.exit_code == 1, again.output
    assert "already" in again.output
    assert [stored.name for stored in list_workflows()] == ["Review"]
    assert len(list_workflows()[0].steps) == 1
