"""A store written before an id was renamed keeps its meaning.

Version 0.11.2 wrote the framework id ``occ-sr-26-02`` and the cadence slug
``occ-2026-13a-model-risk``. Both work until the release that the deprecation
calendar in docs/ gives for their removal. Version 0.12.1 also knew a FedRAMP
rule that FedRAMP has removed since.
"""

from __future__ import annotations

import asyncio
import json
import re
from collections.abc import Iterator
from datetime import date, datetime, timedelta
from pathlib import Path

import pytest
from evidentia.cli.main import app
from evidentia_api.routers import catalog
from evidentia_core.catalogs.loader import load_catalog
from evidentia_core.catalogs.registry import FrameworkRegistry
from evidentia_core.conmon import AlertDeduper, CycleAttentionState, CycleObservation, get_cadence
from evidentia_mcp.server import build_server
from fastapi import FastAPI
from fastapi.testclient import TestClient
from typer.testing import CliRunner

from ._pack import PACK, copy_store, expected, local_client

OLD_FRAMEWORK = "occ-sr-26-02"
NEW_FRAMEWORK = "occ-sr-26-2"
OLD_CADENCE = "occ-2026-13a-model-risk"
NEW_CADENCE = "occ-2026-13-model-risk"

pytestmark = pytest.mark.filterwarnings("ignore:.*is deprecated:DeprecationWarning")


@pytest.fixture
def imported(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[dict]:
    """A user directory with an own copy of the framework, imported by 0.11.2."""
    data = copy_store("0.11.2", "user_catalogs", tmp_path)
    monkeypatch.setenv("EVIDENTIA_CATALOG_DIR", str(data))
    monkeypatch.setenv("COLUMNS", "200")
    FrameworkRegistry.reset_instance()
    yield json.loads((data / f"{OLD_FRAMEWORK}.json").read_text(encoding="utf-8"))
    FrameworkRegistry.reset_instance()


@pytest.mark.parametrize("framework_id", [OLD_FRAMEWORK, NEW_FRAMEWORK])
def test_an_imported_catalog_stays_in_use(framework_id: str, imported: dict) -> None:
    """The bundled catalog must not take the place of the copy that the user imported."""
    loaded = load_catalog(framework_id)

    assert loaded.framework_name == imported["framework_name"]
    assert [control.id for control in loaded.controls] == [control["id"] for control in imported["controls"]]


def test_the_api_names_the_imported_catalog(imported: dict) -> None:
    api = FastAPI()
    api.include_router(catalog.router, prefix="/api")
    client = TestClient(api)

    where = client.get("/api/catalog/where", params={"framework_id": NEW_FRAMEWORK}).json()
    license_info = client.get(f"/api/catalog/license-info/{NEW_FRAMEWORK}").json()

    assert (where["source"], where["name"]) == ("user", imported["framework_name"])
    assert license_info["name"] == imported["framework_name"]


@pytest.mark.parametrize("command", ["where", "license-info"])
def test_the_command_line_names_the_imported_catalog(command: str, imported: dict) -> None:
    result = CliRunner().invoke(app, ["catalog", command, NEW_FRAMEWORK])

    assert result.exit_code == 0
    assert imported["framework_name"] in result.output


def test_the_list_shows_the_framework_once(imported: dict, monkeypatch: pytest.MonkeyPatch) -> None:
    def not_loaded(framework_id: str) -> object:
        raise LookupError("loading every bundled catalog takes long and does not matter here")

    monkeypatch.setattr("evidentia_core.catalogs.loader.load_any_catalog", not_loaded)

    listed = CliRunner().invoke(app, ["catalog", "list"]).output

    assert re.findall(r"occ-sr-26\S*", listed) == [OLD_FRAMEWORK]


def test_an_import_under_the_new_id_wins(imported: dict, tmp_path: Path) -> None:
    source = tmp_path / "newer.json"
    source.write_text(json.dumps(imported | {"framework_name": "Newer copy"}), encoding="utf-8")

    result = CliRunner().invoke(app, ["catalog", "import", str(source), "--framework-id", NEW_FRAMEWORK])

    assert result.exit_code == 0, result.output
    assert load_catalog(NEW_FRAMEWORK).framework_name == "Newer copy"
    assert load_catalog(OLD_FRAMEWORK).framework_name == "Newer copy"


def test_the_mcp_tool_reports_the_renamed_cadence(tmp_path: Path) -> None:
    data = copy_store("0.11.2", "conmon_state", tmp_path)
    recorded = {NEW_CADENCE if slug == OLD_CADENCE else slug for slug in expected("0.11.2", "conmon_state")}

    result = asyncio.run(
        build_server().call_tool("conmon_check_state", {"state_file_path": str(data / "conmon-state.yaml")})
    )

    report = result.structured_content
    assert {row["slug"] for bucket in ("overdue", "due_soon", "current") for row in report[bucket]} == recorded


def test_a_sent_alert_counts_for_the_renamed_cadence(tmp_path: Path) -> None:
    file = copy_store("0.11.2", "conmon_alert_dedup", tmp_path) / "alert-dedup.json"
    before = json.loads(file.read_text(encoding="utf-8"))
    state, sent = next(
        (state, datetime.fromisoformat(sent))
        for slug, state, sent in expected("0.11.2", "conmon_alert_dedup")
        if slug == OLD_CADENCE
    )
    cadence = get_cadence(NEW_CADENCE)
    assert cadence is not None
    observation = CycleObservation(cadence, date(2026, 1, 7), date(2027, 1, 7), CycleAttentionState(state), 1)
    deduper = AlertDeduper.from_hours(file, 24)

    assert deduper.should_suppress(observation, now=sent + timedelta(hours=23))
    assert not deduper.should_suppress(observation, now=sent + timedelta(hours=25))

    again = sent + timedelta(hours=25)
    deduper.mark_dispatched(observation, now=again)

    before.pop(f"{OLD_CADENCE}|{state}")
    assert json.loads(file.read_text(encoding="utf-8")) == before | {f"{NEW_CADENCE}|{state}": again.isoformat()}


@pytest.mark.parametrize("slug", [OLD_CADENCE, NEW_CADENCE])
def test_the_dedup_list_finds_a_sent_alert_under_either_slug(
    slug: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    file = copy_store("0.11.2", "conmon_alert_dedup", tmp_path) / "alert-dedup.json"
    monkeypatch.setenv("EVIDENTIA_CONMON_ALERT_DEDUP_FILE", str(file))
    recorded = [entry for entry in expected("0.11.2", "conmon_alert_dedup") if entry[0] == OLD_CADENCE]
    assert recorded

    command = CliRunner().invoke(
        app, ["conmon", "dedup-list", "--alert-dedup-file", str(file), "--slug", slug, "--json"]
    )
    answer = local_client().get("/api/conmon/dedup-list", params={"slug": slug})

    for entries in (json.loads(command.stdout), answer.json()["entries"]):
        found = [[entry["cadence_slug"], entry["state"], entry["last_dispatched_at"]] for entry in entries]
        assert found == [[NEW_CADENCE, state, sent] for _, state, sent in recorded]


def _sdr(version: str, name: str, folder: Path) -> tuple[str, str]:
    """What ``conmon ksi`` prints for a recorded status file, and the document it writes."""
    status = copy_store(version, "ksi_status_file", folder) / name
    arguments = ["conmon", "ksi", "--status-file", str(status), "--out", str(folder / "sdr.json")]

    result = CliRunner().invoke(app, arguments)

    assert result.exit_code == 0, result.output
    return result.output, (folder / "sdr.json").read_text(encoding="utf-8")


def test_a_status_file_may_name_the_former_cadence(tmp_path: Path) -> None:
    _, document = _sdr("0.11.2", "ksi-status.yaml", tmp_path)

    assert f"(CONMON cadence `{NEW_CADENCE}`)" in document
    assert OLD_CADENCE not in document


def test_a_status_file_may_name_a_rule_that_fedramp_has_removed(tmp_path: Path) -> None:
    printed, document = _sdr("0.12.1", "whole-catalog.yaml", tmp_path)

    assert re.search(r"FedRAMP has removed \d+ rule.*FRC-CSX-MOT", printed, re.DOTALL)
    assert "FRC-CSX-MOT" in document


@pytest.mark.parametrize("later", ["0.12.1", "0.13.3"])
def test_gap_diff_finds_the_same_gaps_under_the_new_framework_id(later: str) -> None:
    base, head = (
        PACK / version / "gap_report_file" / "data" / "model-risk-report.json" for version in ("0.11.2", later)
    )
    gaps = json.loads(base.read_text(encoding="utf-8"))["gaps"]
    assert {gap["framework"] for gap in gaps} == {OLD_FRAMEWORK}
    arguments = ["gap", "diff", "--base", str(base), "--head", str(head), "--format", "json", "--fail-on-regression"]

    result = CliRunner().invoke(app, arguments)

    assert result.exit_code == 0, result.output
    summary = json.loads(result.stdout)["summary"]
    assert {name: number for name, number in summary.items() if number} == {"unchanged": len(gaps)}
