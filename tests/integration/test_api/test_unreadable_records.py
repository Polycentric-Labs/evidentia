"""A listing that has to leave out a damaged record says so, and stays a success."""

from __future__ import annotations

import json
from collections.abc import Iterator
from pathlib import Path

import pytest
from evidentia.cli.main import app
from fastapi.testclient import TestClient
from typer.testing import CliRunner

HEADER = "X-Evidentia-Unreadable-Records"
DAMAGED = "00000000-0000-4000-8000-000000000001.json"

# Every route that reads a whole store, with the variable of the store.
OBJECTS = {
    "/api/poam/items": "EVIDENTIA_POAM_STORE_DIR",
    "/api/poam/calendar": "EVIDENTIA_POAM_STORE_DIR",
    "/api/tprm/vendors": "EVIDENTIA_VENDOR_STORE_DIR",
    "/api/tprm/concentration": "EVIDENTIA_VENDOR_STORE_DIR",
    "/api/model-risk/models": "EVIDENTIA_MODEL_STORE_DIR",
    "/api/governance/challenges": "EVIDENTIA_CHALLENGE_STORE_DIR",
    "/api/governance/metrics": "EVIDENTIA_METRIC_STORE_DIR",
    "/api/governance/workflows": "EVIDENTIA_WORKFLOW_STORE_DIR",
    "/api/retention": "EVIDENTIA_RETENTION_STORE_DIR",
    "/api/ai-gov/acquisitions": "EVIDENTIA_AI_ACQUISITION_DIR",
    "/api/gap/reports": "EVIDENTIA_GAP_STORE_DIR",
}
# These promise a plain list or a text, which has no room for a field.
OTHERS = {
    "/api/ai-gov/systems": "EVIDENTIA_AI_REGISTRY_DIR",
    "/api/governance/metrics/report": "EVIDENTIA_METRIC_STORE_DIR",
    "/api/retention/report": "EVIDENTIA_RETENTION_STORE_DIR",
}
LISTS = {
    "poam list": "EVIDENTIA_POAM_STORE_DIR",
    "tprm vendor list": "EVIDENTIA_VENDOR_STORE_DIR",
    "model-risk model list": "EVIDENTIA_MODEL_STORE_DIR",
    "governance challenge list": "EVIDENTIA_CHALLENGE_STORE_DIR",
    "governance metrics list": "EVIDENTIA_METRIC_STORE_DIR",
    "governance workflow list": "EVIDENTIA_WORKFLOW_STORE_DIR",
    "retention list": "EVIDENTIA_RETENTION_STORE_DIR",
    "ai-gov list": "EVIDENTIA_AI_REGISTRY_DIR",
    "ai-gov acquisition list": "EVIDENTIA_AI_ACQUISITION_DIR",
}
REPORTS = {
    "governance metrics report": "EVIDENTIA_METRIC_STORE_DIR",
    "retention report": "EVIDENTIA_RETENTION_STORE_DIR",
    "tprm concentration-report --format csv": "EVIDENTIA_VENDOR_STORE_DIR",
    "tprm concentration-report --format html": "EVIDENTIA_VENDOR_STORE_DIR",
}


def _empty_store(variable: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    folder = tmp_path / "store"
    folder.mkdir()
    monkeypatch.setenv(variable, str(folder))
    return folder


@pytest.mark.parametrize("path", OBJECTS)
def test_an_api_answer_has_the_number_of_records_it_left_out(
    path: str, api_client: TestClient, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    folder = _empty_store(OBJECTS[path], tmp_path, monkeypatch)
    complete = api_client.get(path)
    (folder / DAMAGED).write_text("{", encoding="utf-8")

    answer = api_client.get(path)

    assert (complete.status_code, complete.json()["unreadable_records"]) == (200, 0), complete.text
    assert (answer.status_code, answer.json()["unreadable_records"]) == (200, 1), answer.text


@pytest.mark.parametrize("path", OTHERS)
def test_an_answer_without_fields_says_it_in_a_header(
    path: str, api_client: TestClient, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    folder = _empty_store(OTHERS[path], tmp_path, monkeypatch)
    complete = api_client.get(path)
    (folder / DAMAGED).write_text("{", encoding="utf-8")

    answer = api_client.get(path)

    assert (complete.status_code, complete.headers[HEADER]) == (200, "0")
    assert (answer.status_code, answer.headers[HEADER]) == (200, "1")
    documented = api_client.get("/api/openapi.json").json()["paths"][path]["get"]["responses"]["200"]
    assert documented["headers"][HEADER]["schema"] == {"type": "integer"}


def test_a_page_from_another_origin_can_read_the_header(api_client: TestClient) -> None:
    origin = "http://127.0.0.1:5173"

    answer = api_client.get("/api/ai-gov/systems", headers={"Origin": origin})

    assert HEADER in answer.headers["Access-Control-Expose-Headers"].split(", ")


@pytest.mark.parametrize("command", LISTS)
def test_a_list_on_the_command_line_warns(command: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """The warning goes to stderr, so a script still reads the same JSON."""
    folder = _empty_store(LISTS[command], tmp_path, monkeypatch)
    complete = CliRunner().invoke(app, ["--quiet", *command.split(), "--json"])
    (folder / DAMAGED).write_text("{", encoding="utf-8")

    as_json = CliRunner().invoke(app, ["--quiet", *command.split(), "--json"])
    as_text = CliRunner().invoke(app, ["--quiet", *command.split()])

    assert (complete.exit_code, json.loads(complete.stdout), complete.stderr) == (0, [], "")
    assert (as_json.exit_code, json.loads(as_json.stdout)) == (0, [])
    for result in (as_json, as_text):
        assert result.exit_code == 0
        assert "Warning: 1 " in result.stderr and "could not be read" in result.stderr
        assert DAMAGED in result.stderr
        assert "Warning" not in result.stdout


@pytest.mark.parametrize("command", REPORTS)
def test_a_report_on_the_command_line_warns(command: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    folder = _empty_store(REPORTS[command], tmp_path, monkeypatch)
    complete = CliRunner().invoke(app, ["--quiet", *command.split()])
    (folder / DAMAGED).write_text("{", encoding="utf-8")

    result = CliRunner().invoke(app, ["--quiet", *command.split()])

    assert (complete.exit_code, complete.stderr) == (0, "")
    assert result.exit_code == 0
    assert DAMAGED in result.stderr
    assert "Warning" not in result.stdout


def _lineage(versions: int, damaged: list[int], folder: Path) -> str:
    from evidentia_core.evidence_store import save_evidence
    from evidentia_core.models.evidence import EvidenceArtifact, EvidenceType

    artifact = EvidenceArtifact(
        title="Users", evidence_type=EvidenceType.API_RESPONSE, source_system="s", collected_by="c", content={}
    )
    for _ in range(versions):
        path = save_evidence(artifact, evidence_store_dir=folder)
        if artifact.version in damaged:
            path.chmod(0o600)  # The store writes its files read-only.
            path.write_text("{", encoding="utf-8")
        artifact = artifact.new_version()
    return artifact.effective_lineage_id


@pytest.mark.parametrize(("damaged", "readable"), [([], [1, 2, 3]), ([2], [1, 3]), ([3], [1, 2]), ([1, 2, 3], [])])
def test_the_history_of_evidence_says_what_it_left_out(
    damaged: list[int], readable: list[int], api_client: TestClient, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Without that, an older version looks like the current one."""
    lineage = _lineage(3, damaged, _empty_store("EVIDENTIA_EVIDENCE_STORE_DIR", tmp_path, monkeypatch))
    command = ["--quiet", "evidence", "history", lineage]

    answer = api_client.get(f"/api/evidence/{lineage}/history")
    as_json = CliRunner().invoke(app, [*command, "--json"])
    as_text = CliRunner().invoke(app, command)

    assert answer.status_code == 200, answer.text
    assert [item["version"] for item in answer.json()["items"]] == readable
    assert (answer.json()["total"], answer.json()["unreadable_records"]) == (len(readable), len(damaged))
    assert (as_json.exit_code, [item["version"] for item in json.loads(as_json.stdout)]) == (0, readable)
    assert as_text.exit_code == 0
    assert ("No version of" in as_text.stdout) is (not readable)
    assert "No versions found" not in as_text.stdout
    for result in (as_json, as_text):
        assert "Warning" not in result.stdout
        assert bool(result.stderr) is bool(damaged)
        assert all(f"{lineage}/v{version}.json" in result.stderr for version in damaged)


def test_a_lineage_folder_that_cannot_be_listed_is_not_empty(
    api_client: TestClient, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    lineage = _lineage(1, [], _empty_store("EVIDENTIA_EVIDENCE_STORE_DIR", tmp_path, monkeypatch))
    original = Path.iterdir

    def refuse(self: Path) -> Iterator[Path]:
        if self.name == lineage:
            raise PermissionError(13, "Permission denied", str(self))
        return original(self)

    monkeypatch.setattr(Path, "iterdir", refuse)
    # Python answers so for a folder whose parent the account cannot open.
    monkeypatch.setattr(Path, "exists", lambda self, **_: False)

    answer = api_client.get(f"/api/evidence/{lineage}/history")
    result = CliRunner().invoke(app, ["--quiet", "evidence", "history", lineage])

    assert (answer.status_code, answer.json()["total"], answer.json()["unreadable_records"]) == (200, 0, 1)
    assert "No version of" in result.stdout and f"{lineage}/" in result.stderr


def test_a_concentration_report_in_json_has_the_number(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    folder = _empty_store("EVIDENTIA_VENDOR_STORE_DIR", tmp_path, monkeypatch)
    (folder / DAMAGED).write_text("{", encoding="utf-8")

    result = CliRunner().invoke(app, ["--quiet", "tprm", "concentration-report", "--format", "json"])

    assert (result.exit_code, json.loads(result.stdout)["unreadable_records"]) == (0, 1)


def test_a_long_list_of_files_is_cut(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    folder = _empty_store("EVIDENTIA_METRIC_STORE_DIR", tmp_path, monkeypatch)
    for number in range(12):
        (folder / f"damaged-{number:02}.json").write_text("{", encoding="utf-8")

    result = CliRunner().invoke(app, ["--quiet", "governance", "metrics", "list"])

    assert "Warning: 12 " in result.stderr
    assert "damaged-04.json and 7 more" in result.stderr
    assert "damaged-05.json" not in result.stderr


def test_the_calendar_counts_a_record_once(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Two files of one record are one record, and not a record that nobody can read."""
    from evidentia_core.models.gap import ControlGap

    folder = _empty_store("EVIDENTIA_POAM_STORE_DIR", tmp_path, monkeypatch)
    gap = ControlGap(
        id="00000000-0000-4000-8000-00000000000a",
        framework="nist-800-53-rev5",
        control_id="AC-2",
        control_title="Account Management",
        control_description="Manage system accounts.",
        gap_severity="high",
        implementation_status="missing",
        gap_description="No lifecycle.",
        remediation_guidance="Automate it.",
        implementation_effort="medium",
        poam_milestones=[{"target_date": "2100-01-01", "description": "Later"}],
    )
    for name in (gap.id, "{" + gap.id + "}"):
        (folder / f"{name}.json").write_text(gap.model_dump_json(), encoding="utf-8")

    result = CliRunner().invoke(app, ["--quiet", "poam", "calendar", "--json"])

    assert (result.exit_code, json.loads(result.stdout)["unreadable_records"]) == (0, 0), result.output
