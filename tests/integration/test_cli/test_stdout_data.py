"""JSON, CSV, Markdown and HTML on standard output arrive as the command made them.

Standard output is the hard case here: a pipe whose encoding is cp1252, as on
Windows, and consoles that are 40 columns wide and use colors. The records hold
letters that cp1252 lacks, brackets that Rich reads as markup, and names longer
than a line. The same records show that the views for people keep the names too.
"""

from __future__ import annotations

import json
import os
import re
import sys
from collections.abc import Callable
from dataclasses import dataclass, fields, replace
from datetime import date
from pathlib import Path
from typing import Any

import evidentia_ai.explain
import pytest
import typer
import yaml
from evidentia.cli._retention_io import ReservedOutput, read_request_file
from evidentia.cli.collect import _EntraOutput
from evidentia.cli.main import app
from evidentia_ai.explain.models import PlainEnglishExplanation
from evidentia_core.ai_governance import (
    AIAcquisition,
    AIAcquisitionStore,
    AIRegistryStore,
    AISystemDescriptor,
    AISystemRegistryEntry,
    classify,
)
from evidentia_core.catalogs.registry import FrameworkRegistry
from evidentia_core.effective_challenge_store import load_challenge_by_id, save_challenge
from evidentia_core.evidence_store import save_evidence
from evidentia_core.governance._markdown import plain_text
from evidentia_core.governance.effective_challenge import EffectiveChallenge
from evidentia_core.governance.metrics import Metric
from evidentia_core.governance.workflows import Workflow, WorkflowStep
from evidentia_core.metric_store import load_metric_by_id, save_metric
from evidentia_core.model_risk_store import load_model_by_id, save_model
from evidentia_core.models.evidence import EvidenceArtifact
from evidentia_core.models.gap import ControlGap, GapAnalysisReport, Milestone
from evidentia_core.models.model_risk import ModelInventory
from evidentia_core.models.tprm import Vendor
from evidentia_core.poam_store import load_poam_by_id, save_poam
from evidentia_core.retention.metadata import RetentionMetadata
from evidentia_core.retention_metadata_store import load_retention_by_id, save_retention
from evidentia_core.vendor_store import load_vendor_by_id, save_vendor
from evidentia_core.workflow_store import load_workflow_by_id, save_workflow
from pydantic import ValidationError
from rich.console import Console
from terminal import words
from typer.testing import CliRunner, Result

NAME = "Gdańsk [gui] 東京, " + "wider than the terminal " * 3 + "end"


def _replace_consoles(monkeypatch: pytest.MonkeyPatch, **options: Any) -> None:
    for name, module in list(sys.modules.items()):
        if name.startswith("evidentia.cli.") and isinstance(getattr(module, "console", None), Console):
            monkeypatch.setattr(module, "console", Console(**options))


@pytest.fixture(autouse=True)
def narrow_consoles(monkeypatch: pytest.MonkeyPatch) -> None:
    """Give every command a console that would break, color and rewrite what goes through it."""
    _replace_consoles(monkeypatch, width=40, force_terminal=True, color_system="standard", legacy_windows=False)


def _invoke(*arguments: object, exit_code: int = 0, charset: str = "cp1252", input: str | None = None) -> Result:
    result = CliRunner(charset=charset).invoke(app, [str(argument) for argument in arguments], input=input)
    assert result.exit_code == exit_code, (result.exception, result.output)
    return result


@dataclass(frozen=True)
class Records:
    """One record in every store."""

    folder: Path
    acquisition: AIAcquisition
    challenge: EffectiveChallenge
    evidence: EvidenceArtifact
    metric: Metric
    model: ModelInventory
    poam: ControlGap
    retention: RetentionMetadata
    system: AISystemRegistryEntry
    vendor: Vendor
    workflow: Workflow


@pytest.fixture()
def records(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Records:
    for store in (
        "AI_ACQUISITION_DIR",
        "AI_REGISTRY_DIR",
        "CHALLENGE_STORE_DIR",
        "EVIDENCE_STORE_DIR",
        "GAP_STORE_DIR",
        "METRIC_STORE_DIR",
        "MODEL_STORE_DIR",
        "POAM_STORE_DIR",
        "RETENTION_STORE_DIR",
        "VENDOR_STORE_DIR",
        "WORKFLOW_STORE_DIR",
    ):
        monkeypatch.setenv(f"EVIDENTIA_{store}", str(tmp_path / store.lower()))
    descriptor = AISystemDescriptor(name=NAME, purpose=NAME)
    made = Records(
        folder=tmp_path,
        acquisition=AIAcquisition(name=NAME),
        challenge=EffectiveChallenge(
            subject_model_id="m-1",
            challenger_email="ann@example.com",
            challenger_role="reviewer",
            challenge_date=date(2026, 1, 2),
            challenge_topic=NAME,
            challenge_substance=NAME,
        ),
        evidence=EvidenceArtifact(
            title=NAME,
            evidence_type="configuration",
            source_system="example",
            collected_by="ann",
            content={"name": NAME},
        ),
        metric=Metric(
            name=NAME, description=NAME, kind="kri", direction="higher_is_worse", unit="per 1k", warning_threshold=1.0
        ),
        model=ModelInventory(
            name=NAME, purpose=NAME, methodology="ml", vendor_or_internal="internal", tier="tier_1", owner="ann"
        ),
        poam=ControlGap(
            framework="nist-800-53-mod",
            control_id="AC-2",
            control_title=NAME,
            control_description=NAME,
            gap_severity="high",
            implementation_status="missing",
            gap_description=NAME,
            remediation_guidance=NAME,
            implementation_effort="low",
            assigned_to=NAME,
            poam_milestones=[Milestone(target_date=date(2026, 1, 2), description=NAME, evidence_ref=NAME)],
        ),
        retention=RetentionMetadata(
            classification="generic", retention_period_days=30, legal_hold=True, record_pointer=NAME, notes=NAME
        ),
        system=AISystemRegistryEntry(
            descriptor=descriptor, classification=classify(descriptor), provider="example", owner="ann"
        ),
        vendor=Vendor(
            name=NAME,
            type="saas",
            criticality_tier="high",
            relationship_owner="ann@example.com",
            contract_start_date=date(2026, 1, 2),
            region=NAME,
        ),
        workflow=Workflow(
            name=NAME, description=NAME, initiator="ann", steps=[WorkflowStep(name=NAME, required_role="owner")]
        ),
    )
    return _saved(made)


@pytest.fixture()
def bare_records(records: Records) -> Records:
    """Records with nothing but the fields that their models require."""
    made = {}
    for name in (field.name for field in fields(Records) if field.name != "folder"):
        record = getattr(records, name)
        required = {field for field, info in type(record).model_fields.items() if info.is_required()}
        made[name] = type(record).model_validate(record.model_dump(include=required))
    return _saved(Records(folder=records.folder, **made))


def _saved(made: Records) -> Records:
    AIAcquisitionStore().save(made.acquisition)
    AIRegistryStore().save(made.system)
    save_challenge(made.challenge)
    save_evidence(made.evidence)
    save_metric(made.metric)
    save_model(made.model)
    save_poam(made.poam)
    save_retention(made.retention)
    save_vendor(made.vendor)
    save_workflow(made.workflow)
    # Some stores set updated_at in the file only.
    return replace(
        made,
        challenge=load_challenge_by_id(made.challenge.id),
        metric=load_metric_by_id(made.metric.id),
        model=load_model_by_id(made.model.id),
        poam=load_poam_by_id(made.poam.id),
        retention=load_retention_by_id(made.retention.id),
        vendor=load_vendor_by_id(made.vendor.id),
        workflow=load_workflow_by_id(made.workflow.id),
    )


def _dump(record: Any) -> Any:
    return json.loads(record.model_dump_json())


JSON_COMMANDS: dict[str, tuple[Callable[[Records], list[object]], Callable[[Records], Any]]] = {
    "ai-gov list": (lambda _: ["ai-gov", "list"], lambda r: [_dump(r.system)]),
    "ai-gov show": (lambda r: ["ai-gov", "show", r.system.system_id], lambda r: _dump(r.system)),
    "ai-gov acquisition list": (lambda _: ["ai-gov", "acquisition", "list"], lambda r: [_dump(r.acquisition)]),
    "evidence show": (lambda r: ["evidence", "show", r.evidence.id, "--version", 1], lambda r: _dump(r.evidence)),
    "governance challenge list": (lambda _: ["governance", "challenge", "list"], lambda r: [_dump(r.challenge)]),
    "governance challenge show": (
        lambda r: ["governance", "challenge", "show", r.challenge.id],
        lambda r: _dump(r.challenge),
    ),
    "governance metrics list": (lambda _: ["governance", "metrics", "list"], lambda r: [_dump(r.metric)]),
    "governance metrics show": (lambda r: ["governance", "metrics", "show", r.metric.id], lambda r: _dump(r.metric)),
    "governance workflow list": (lambda _: ["governance", "workflow", "list"], lambda r: [_dump(r.workflow)]),
    "governance workflow status": (
        lambda r: ["governance", "workflow", "status", r.workflow.id],
        lambda r: _dump(r.workflow),
    ),
    "model-risk model list": (lambda _: ["model-risk", "model", "list"], lambda r: [_dump(r.model)]),
    "model-risk model show": (lambda r: ["model-risk", "model", "show", r.model.id], lambda r: _dump(r.model)),
    "poam list": (lambda _: ["poam", "list"], lambda r: [_dump(r.poam)]),
    "poam show": (lambda r: ["poam", "show", r.poam.id], lambda r: _dump(r.poam)),
    "retention list": (lambda _: ["retention", "list"], lambda r: [_dump(r.retention)]),
    "retention show": (lambda r: ["retention", "show", r.retention.id], lambda r: _dump(r.retention)),
    "tprm vendor list": (lambda _: ["tprm", "vendor", "list"], lambda r: [_dump(r.vendor)]),
    "tprm vendor show": (lambda r: ["tprm", "vendor", "show", r.vendor.id], lambda r: _dump(r.vendor)),
}


@pytest.mark.parametrize("command", JSON_COMMANDS)
def test_json_is_whole_and_ascii(records: Records, command: str) -> None:
    """ASCII, because a reader such as PowerShell does not take the output of a program for UTF-8."""
    arguments, expected = JSON_COMMANDS[command]
    result = _invoke(*arguments(records), "--json")
    assert json.loads(result.stdout_bytes.decode("ascii")) == expected(records)


@pytest.mark.parametrize("command", JSON_COMMANDS)
def test_a_view_shows_the_name_of_a_record_as_it_is(
    records: Records, command: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    _replace_consoles(monkeypatch, width=1000, emoji=False)
    arguments, _ = JSON_COMMANDS[command]
    assert "Gda\\u0144sk [gui] \\u6771\\u4eac, wider than" in _invoke(*arguments(records)).stdout


@pytest.mark.parametrize("command", JSON_COMMANDS)
def test_a_view_never_shows_the_word_none_for_a_missing_value(
    bare_records: Records, command: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    _replace_consoles(monkeypatch, width=1000, emoji=False)
    arguments, _ = JSON_COMMANDS[command]
    assert "None" not in words(_invoke(*arguments(bare_records)).stdout).split()


# The tag is short enough for an identifier that a command cuts to eight characters.
HOSTILE = "[b]evil\x1b]0;title\x07\nError: forged\u202e"


def _hostile(record: Any) -> Any:
    """Return a new record with terminal codes, markup and a line break in every text that the model accepts."""
    data = record.model_dump(mode="json", exclude={"id"})

    def fill(place: Any, key: Any) -> None:
        value = place[key]
        for inner in value if isinstance(value, dict) else range(len(value)) if isinstance(value, list) else ():
            fill(value, inner)
        # The store makes a file name of these three.
        if key not in {"lineage_id", "system_id", "acquisition_id"} and (value in (None, []) or isinstance(value, str)):
            place[key] = [HOSTILE] if value == [] else HOSTILE
            try:
                type(record).model_validate(data)
            except ValidationError:
                place[key] = value

    for key in data:
        fill(data, key)
    return type(record).model_validate(data)


@pytest.fixture()
def hostile_records(records: Records, monkeypatch: pytest.MonkeyPatch) -> Records:
    _replace_consoles(monkeypatch, width=1000, emoji=False)
    made = {field.name: _hostile(getattr(records, field.name)) for field in fields(Records) if field.name != "folder"}
    return _saved(Records(folder=records.folder, **made))


def _assert_harmless(output: str) -> None:
    """The text is there, its markup and its codes have no effect, and it does not begin a line."""
    assert output.count("[b]evil") == output.count("evil") > 0
    assert {char for char in output if not char.isprintable()} == {"\n"}
    assert [line for line in output.splitlines() if line.startswith("Error: forged")] == []


VIEWS: dict[str, Callable[[Records], list[object]]] = {
    **{command: arguments for command, (arguments, _) in JSON_COMMANDS.items()},
    "ai-gov acquisition show": lambda r: ["ai-gov", "acquisition", "show", r.acquisition.acquisition_id],
    "evidence history": lambda r: ["evidence", "history", r.evidence.id],
    "poam calendar": lambda _: ["poam", "calendar", "--today", "2026-01-02"],
}


@pytest.mark.parametrize("command", VIEWS)
def test_a_view_takes_every_text_of_a_record_as_text(hostile_records: Records, command: str) -> None:
    _assert_harmless(_invoke(*VIEWS[command](hostile_records)).stdout)


@pytest.fixture()
def hostile_catalog(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Import a catalog with such a text in every field that a command shows."""
    monkeypatch.setenv("EVIDENTIA_CATALOG_DIR", str(tmp_path / "catalogs"))
    _replace_consoles(monkeypatch, width=1000, emoji=False)
    control = {
        **dict.fromkeys(("title", "description", "family", "priority", "objective", "guidance"), HOSTILE),
        "properties": {HOSTILE: HOSTILE},
        "enhancements": [dict.fromkeys(("id", "title", "description"), HOSTILE)],
    }
    context = {**dict.fromkeys(("authority", "version", "source_url", "notes"), HOSTILE), "verified_on": "2026-01-02"}
    notice = {**dict.fromkeys(("id", "title", "source_url", "superseded_by", "notes"), HOSTILE), "status": "pending"}
    texts = ("framework_name", "version", "source", "license_terms", "license_url", "notes", "superseded_by")
    catalog = {
        **dict.fromkeys(texts, HOSTILE),
        "framework_id": HOSTILE,
        "audit_contexts": {HOSTILE: context},
        "publication_notices": [notice],
        "controls": [
            {**control, "id": "A-1"},
            {**control, "id": "A-2", "placeholder": True, "license_url": HOSTILE},
            {**control, "id": HOSTILE},
        ],
    }
    source = tmp_path / "mine.json"
    source.write_text(json.dumps(catalog), encoding="utf-8")
    _invoke("catalog", "import", source)


@pytest.mark.usefixtures("hostile_catalog")
@pytest.mark.parametrize(
    "command",
    [
        "list --user-only",
        "show ID",
        "show ID --control A-1",
        "show ID --control A-2",
        "license-info ID",
        "where ID",
        "remove ID",
    ],
)
def test_a_view_takes_every_text_of_a_catalog_as_text(command: str) -> None:
    arguments = [HOSTILE if part == "ID" else part for part in command.split()]
    _assert_harmless(_invoke("catalog", *arguments, input="n\n").stdout)


def test_a_control_keeps_the_lines_of_its_description(monkeypatch: pytest.MonkeyPatch) -> None:
    _replace_consoles(monkeypatch, width=1000, emoji=False)
    control = FrameworkRegistry.get_instance().get_catalog("cms-ars-5.2").get_control("AC-01")
    assert control is not None
    lines = [line.replace("\xa0", " ").strip() for line in control.description.splitlines()]
    assert len(lines) > 5
    shown = _invoke("catalog", "show", "cms-ars-5.2", "--control", "AC-01").stdout.splitlines()
    assert set(lines) <= {line.strip("| ") for line in shown}


QUESTIONS: dict[str, Callable[[Records], str]] = {
    "governance metrics delete": lambda r: r.metric.id,
    "governance workflow delete": lambda r: r.workflow.id,
    "model-risk model delete": lambda r: r.model.id,
    "poam delete": lambda r: r.poam.id,
    "tprm vendor delete": lambda r: r.vendor.id,
}


@pytest.mark.parametrize("command", QUESTIONS)
def test_the_question_before_a_deletion_takes_a_name_as_text(hostile_records: Records, command: str) -> None:
    _assert_harmless(_invoke(*command.split(), QUESTIONS[command](hostile_records), input="n\n").stdout)


def _cells(output: str, title: str) -> list[str]:
    """Return the cells under ``title`` in the only table of ``output``."""
    rows = [[cell.strip() for cell in line.split("|")] for line in output.splitlines() if line.startswith("| ")]
    column = rows[0].index(title)
    return [cells[column] for cells in rows[1:]]


def _report(folder: Path, gap: ControlGap) -> Path:
    path = folder / "report.json"
    report = GapAnalysisReport(
        organization=NAME,
        frameworks_analyzed=["nist-800-53-mod"],
        total_controls_required=1,
        total_controls_in_inventory=0,
        total_gaps=1,
        critical_gaps=0,
        high_gaps=1,
        medium_gaps=0,
        low_gaps=0,
        coverage_percentage=0.0,
        gaps=[gap],
    )
    path.write_text(report.model_dump_json(), encoding="utf-8")
    return path


# Tables with a mark of their own for a missing value. The two pushes skip the gap, so nothing is sent.
TABLES: dict[str, tuple[Callable[[Records], list[object]], str, str]] = {
    "governance workflow list": (lambda _: ["governance", "workflow", "list"], "Subject", "\u2014"),
    "retention list": (lambda _: ["retention", "list"], "Pointer", "\u2014"),
    "integrations jira push": (
        lambda r: ["integrations", "jira", "push", "--max", 0, "--gaps", _report(r.folder, r.poam)],
        "Issue",
        "-",
    ),
    "integrations servicenow push": (
        lambda r: [
            *("integrations", "servicenow", "push", "--gaps"),
            _report(r.folder, r.poam.model_copy(update={"status": "accepted"})),
        ],
        "Record",
        "-",
    ),
}


@pytest.mark.parametrize("command", TABLES)
def test_a_table_marks_a_missing_value(bare_records: Records, command: str, monkeypatch: pytest.MonkeyPatch) -> None:
    for name, value in {
        "JIRA_BASE_URL": "https://jira.example.com",
        "JIRA_EMAIL": "ann@example.com",
        "JIRA_API_TOKEN": "x",
        "JIRA_PROJECT_KEY": "GRC",
        "EVIDENTIA_SERVICENOW_INSTANCE_URL": "https://servicenow.example.com",
        "EVIDENTIA_SERVICENOW_USER": "ann",
        "EVIDENTIA_SERVICENOW_PASSWORD": "x",
    }.items():
        monkeypatch.setenv(name, value)
    _replace_consoles(monkeypatch, width=1000, emoji=False)
    arguments, column, mark = TABLES[command]
    assert mark in _cells(_invoke(*arguments(bare_records)).stdout, column)


def test_a_symbol_in_the_text_of_a_command_does_not_stop_it() -> None:
    assert "Control\\u2194Threat" in _invoke("--help").stdout


def test_the_history_of_a_piece_of_evidence_is_whole_and_ascii(records: Records) -> None:
    result = _invoke("evidence", "history", records.evidence.id, "--json")
    assert [entry["title"] for entry in json.loads(result.stdout_bytes.decode("ascii"))] == [NAME]


def test_saved_evidence_answers_with_whole_json(records: Records) -> None:
    source = records.folder / "evidence.yaml"
    source.write_text(
        yaml.safe_dump({"title": NAME, "evidence_type": "configuration", "source_system": "x", "collected_by": "ann"}),
        encoding="utf-8",
    )
    store = records.folder / "Gdańsk 東京"
    result = _invoke("evidence", "save", source, "--store-dir", store, "--json")
    assert Path(json.loads(result.stdout_bytes.decode("ascii"))["path"]).is_relative_to(store.resolve())


def test_the_jira_status_map_is_whole_json() -> None:
    result = _invoke("integrations", "jira", "status-map", "--format", "json")
    assert json.loads(result.stdout_bytes.decode("ascii"))["gap_status_to_jira"]["open"]


def test_the_result_of_oscal_verify_is_whole_json(records: Records) -> None:
    resource = {"uuid": "9", "title": NAME, "base64": {"value": "e30="}}
    document = records.folder / "ar.json"
    document.write_text(
        json.dumps({"assessment-results": {"back-matter": {"resources": [resource]}}}), encoding="utf-8"
    )
    result = _invoke("oscal", "verify", document, "--json", exit_code=3)
    assert [check["title"] for check in json.loads(result.stdout_bytes.decode("ascii"))["digest_checks"]] == [NAME]


@pytest.mark.parametrize("control", [[], ["--control", "ism-1997"]])
def test_the_source_of_a_catalog_is_whole_json(control: list[str]) -> None:
    result = _invoke("catalog", "show", "au-ism", *control, "--native-source")
    source = json.loads(result.stdout_bytes.decode("ascii"))
    assert source.get("control_id") == (control[1] if control else None)


def test_an_ingested_questionnaire_is_whole_json(records: Records) -> None:
    questionnaire = records.folder / "questionnaire.json"
    _invoke(*_questionnaire(records, "json"), "--output", questionnaire, charset="utf-8")
    ingest = ["tprm", "dd-questionnaire", "ingest", "--questionnaire", questionnaire, "--output-format", "json"]
    printed = json.loads(_invoke(*ingest).stdout_bytes.decode("ascii"))
    assert printed["vendor"] == {"id": records.vendor.id, "name": NAME}


def _diff(records: Records, format: str) -> list[object]:
    paths = []
    for name, gaps in (("base.json", []), ("head.json", [records.poam])):
        report = GapAnalysisReport(
            organization=NAME,
            frameworks_analyzed=["nist-800-53-mod"],
            total_controls_required=1,
            total_controls_in_inventory=0,
            total_gaps=len(gaps),
            critical_gaps=0,
            high_gaps=len(gaps),
            medium_gaps=0,
            low_gaps=0,
            coverage_percentage=0.0,
            gaps=gaps,
        )
        paths.append(records.folder / name)
        paths[-1].write_text(report.model_dump_json(), encoding="utf-8")
    return ["gap", "diff", "--base", paths[0], "--head", paths[1], "--format", format]


def _lines_report(records: Records) -> list[object]:
    owners = records.folder / "owners.yaml"
    owner = {"email": "ann@example.com", "line_of_defense": "first", "team": NAME}
    owners.write_text(yaml.safe_dump([owner]), encoding="utf-8")
    return ["governance", "lines-report", "--classifications", owners]


def _quantify(records: Records) -> list[object]:
    scenarios = records.folder / "scenarios.yaml"
    scenario = {"name": NAME, "description": NAME, "tef": 12, "vulnerability": 0.05}
    scenarios.write_text(yaml.safe_dump([{**scenario, "primary_loss": 10, "secondary_loss": 0}]), encoding="utf-8")
    return ["risk", "quantify", "--scenarios", scenarios]


def _concentration(format: str) -> list[object]:
    return ["tprm", "concentration-report", "--by", "region", "--format", format]


def _questionnaire(records: Records, format: str) -> list[object]:
    return ["tprm", "dd-questionnaire", "generate", "--vendor-id", records.vendor.id, "--output-format", format]


# Commands that print the text which they write to a file with --output.
TEXT_COMMANDS: dict[str, Callable[[Records], list[object]]] = {
    "gap diff, json": lambda r: _diff(r, "json"),
    "gap diff, markdown": lambda r: _diff(r, "markdown"),
    "gap diff, github": lambda r: _diff(r, "github"),
    "governance lines-report": _lines_report,
    "governance metrics report": lambda _: ["governance", "metrics", "report"],
    "governance workflow log": lambda r: ["governance", "workflow", "log", r.workflow.id],
    "model-risk doc generate": lambda r: ["model-risk", "doc", "generate", r.model.id],
    "model-risk validation-report generate": lambda r: ["model-risk", "validation-report", "generate", r.model.id],
    "retention report": lambda _: ["retention", "report"],
    "risk quantify": _quantify,
    "tprm concentration-report, csv": lambda _: _concentration("csv"),
    "tprm concentration-report, html": lambda _: _concentration("html"),
    "tprm concentration-report, json": lambda _: _concentration("json"),
    "tprm dd-questionnaire generate, csv": lambda r: _questionnaire(r, "csv"),
    "tprm dd-questionnaire generate, json": lambda r: _questionnaire(r, "json"),
}


@pytest.mark.parametrize("command", TEXT_COMMANDS)
def test_standard_output_has_the_text_of_the_file(records: Records, command: str) -> None:
    arguments = TEXT_COMMANDS[command](records)
    printed = _invoke(*arguments).stdout_bytes
    file = records.folder / "output"
    _invoke(*arguments, "--output", file, charset="utf-8")
    written = _settled(file.read_text(encoding="utf-8"))
    if command.endswith("csv"):
        # Its line end is \r\n on every system. A second \r is an empty line for a spreadsheet.
        assert NAME in written
        assert _settled(printed.decode("utf-8")) == _settled(file.read_bytes().decode("utf-8"))
    elif command.endswith("json"):
        assert json.loads(_settled(printed.decode("ascii"))) == json.loads(written)
    else:
        assert (plain_text(NAME) if command == "governance workflow log" else NAME) in written
        assert _settled(printed.decode("utf-8")).removesuffix("\n") == written.removesuffix("\n")


def _settled(text: str) -> str:
    """Leave out the times and the random identifiers, which differ from run to run."""
    return re.sub(r"\d{4}-\d\d-\d\dT[\d:.+]+Z?|[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}", "", text)


def test_two_stored_reports_are_compared_without_a_note_in_the_data(records: Records) -> None:
    compared = _invoke(*_diff(records, "json")).stdout
    store = records.folder / "gap_store_dir"
    store.mkdir()
    for name, age in (("base.json", 1), ("head.json", 0)):
        (records.folder / name).replace(store / name)
        os.utime(store / name, (1_000_000 - age, 1_000_000 - age))

    result = _invoke("gap", "diff", "--format", "json")

    assert _settled(result.stdout) == _settled(compared)
    assert "base: base.json, head: head.json" in result.stderr


def test_the_note_about_the_samples_is_not_part_of_the_report(records: Records) -> None:
    command = [*_quantify(records), "--method", "fair-mc", "--iterations", 10, "--seed", 1]
    report = _invoke(*command)
    samples = records.folder / "samples.csv"

    result = _invoke(*command, "--csv", samples)

    assert _settled(result.stdout) == _settled(report.stdout)
    assert result.stdout.startswith("#")
    assert f"10 iterations to {samples}" in result.stderr


def test_the_folder_of_the_explanations_is_one_line(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    folder = tmp_path / "wider than a narrow terminal" / "[red]"
    monkeypatch.setenv("EVIDENTIA_EXPLAIN_CACHE_DIR", str(folder))

    result = _invoke("explain", "cache", "where")

    assert result.stdout.splitlines() == [str(folder)]
    assert "EVIDENTIA_EXPLAIN_CACHE_DIR" in result.stderr


def _explain(monkeypatch: pytest.MonkeyPatch, text: str, format: str) -> tuple[Result, PlainEnglishExplanation]:
    """Explain a control with a model that answers with this text everywhere."""
    explanation = PlainEnglishExplanation(
        framework_id="nist-800-53-mod",
        control_id="AC-2",
        control_title=text,
        plain_english=text,
        why_it_matters=text,
        what_to_do=[text] * 3,
        effort_estimate=text,
    )

    class Generator:
        def __init__(self, **_: object) -> None: ...

        def generate(self, *_: object, **__: object) -> PlainEnglishExplanation:
            return explanation

    monkeypatch.setattr(evidentia_ai.explain, "ExplanationGenerator", Generator)
    monkeypatch.delenv("OPENAI_API_KEY", raising=False)
    command = ["explain", "control", "AC-2", "--framework", "nist-800-53-mod", "--model", "gpt-[red]"]
    return _invoke(*command, "--format", format), explanation


def test_an_explanation_in_a_panel_is_text(monkeypatch: pytest.MonkeyPatch) -> None:
    _replace_consoles(monkeypatch, width=1000, emoji=False)
    result, _ = _explain(monkeypatch, f"{HOSTILE}{' and more' * 9}\n\t- a point below", "panel")
    _assert_harmless(result.stdout)
    # Markdown knows by the depth of a line what it belongs to.
    depths = {line.index("•") for line in result.stdout.splitlines() if "•" in line}
    assert len(depths) == 2


@pytest.mark.parametrize("format", ["json", "markdown"])
def test_an_explanation_reaches_standard_output(monkeypatch: pytest.MonkeyPatch, format: str) -> None:
    result, explanation = _explain(monkeypatch, NAME, format)
    if format == "json":
        assert json.loads(result.stdout_bytes.decode("ascii")) == _dump(explanation)
    else:
        printed = result.stdout_bytes.decode("utf-8")
        assert printed.startswith("# AC-2")
        assert printed.endswith(f"## Effort estimate\n{NAME}\n")
    assert "Generating explanation for nist-800-53-mod:AC-2 using gpt-[red]" in result.stderr
    assert "$OPENAI_API_KEY is not set" in result.stderr


def _publish_entra(content: bytes, _: Path) -> None:
    with _EntraOutput(None, None) as output:
        output.publish(content)


def _publish_retention(content: bytes, folder: Path) -> None:
    request = folder / "request.json"
    request.write_text("{}", encoding="utf-8")
    with ReservedOutput(read_request_file(request), None) as output:
        output.publish(content)


@pytest.mark.parametrize("publish", [_publish_entra, _publish_retention])
def test_the_result_of_a_collector_is_printed_byte_for_byte(
    publish: Callable[[bytes, Path], None], tmp_path: Path
) -> None:
    command = typer.Typer()
    content = f'{{"name": "{NAME}"}}\n'.encode()
    command.command()(lambda: publish(content, tmp_path))
    result = CliRunner(charset="cp1252").invoke(command, [])
    assert result.exit_code == 0, result.exception
    assert result.stdout_bytes == content
