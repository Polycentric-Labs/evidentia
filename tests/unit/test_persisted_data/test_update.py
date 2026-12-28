"""An update with the current code changes one value in a recorded store and keeps the rest."""

from __future__ import annotations

import json
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, date, datetime
from pathlib import Path
from typing import Any
from unittest import mock

import pytest
from evidentia.cli.main import app
from typer.testing import CliRunner

from ._pack import EMPTY, INVENTORY, RECORDINGS, STORES, copy_store, files, local_client, readers

# Stands for the time that saving a record writes into it.
NOW = object()
TEXT = "Geändert nach der Prüfung, 変更済み."

pytestmark = pytest.mark.filterwarnings("ignore:.*is deprecated:DeprecationWarning")


@dataclass
class Changed:
    """What an update may change: the values by their place in the reader's answer, and the files."""

    values: dict[tuple[str | int, ...], Any]
    files: set[str]


Update = Callable[[Path, pytest.MonkeyPatch], Changed]

UPDATES: dict[str, Update] = {}

NEVER_UPDATED = {
    "conmon_series": "It is an evidence store; evidence_store covers it.",
    "release_cadence": "It is an evidence store; evidence_store covers it.",
    "conmon_daemon_status": "The daemon replaces the file at every poll.",
    "risk_statements_file": "A command writes the whole file.",
    "findings_file": "A command writes the whole file.",
    "vendor_inventory_file": "A command writes the whole file.",
    "vendor_questionnaire": "A command writes the whole file and the vendor fills it in.",
    "init_wizard": "The wizard writes the files once and the operator edits them.",
    "rbac_policy": "The operator writes the file.",
    "rbac_multi_tenant_policy": "The operator writes the file.",
    "incident_clock_profiles": "The operator writes the file.",
    "enterprise_retention_profiles": "The operator writes the file.",
    "dlp_export_file": "The operator exports the file.",
    "ksi_status_file": "The operator writes the file.",
    "fair_scenarios_file": "The operator writes the file.",
    "traceability_matrix_file": "The operator writes the file.",
    "ocsf_bundle_file": "A command writes the whole file.",
    "oscal_profile_file": "A command writes the whole file.",
    "control_inventory_file": "The operator or another program writes the file.",
    "system_context_file": "The operator writes the file.",
    "workflow_template_file": "The operator writes the file.",
    "ai_system_descriptor_file": "The operator writes the file.",
    "evidence_file": "The operator or a collector writes the whole file.",
    "vendor_file": "The operator writes the file.",
    "model_file": "The operator writes the file.",
    "owner_classifications_file": "The operator writes the file.",
    "source_clauses_file": "The operator writes the file.",
}


def update(store: str) -> Callable[[Update], Update]:
    """Register the update of one store under its name in ``inventory.json``."""

    def register(function: Update) -> Update:
        UPDATES[store] = function
        return function

    return register


def _full_record(folder: Path) -> str:
    """The id of the record that has the most fields filled in."""
    return max(folder.glob("*.json"), key=lambda path: path.stat().st_size).stem


# ── one JSON file per record ──────────────────────────────────────


@update("poam_store")
def _poam_store(data: Path, _: pytest.MonkeyPatch) -> Changed:
    from evidentia_core.models.gap import POAMState
    from evidentia_core.poam_store import load_poam_by_id, save_poam

    record = _full_record(data)
    poam = load_poam_by_id(record, data)
    assert poam is not None
    poam.poam_milestones[0].status = POAMState.IN_PROGRESS
    save_poam(poam, data)
    # Only the milestone that moved on gets a new time.
    place = ("single_tenant", record, "poam_milestones", 0)
    return Changed({(*place, "status"): "in_progress", (*place, "updated_at"): NOW}, {f"{record}.json"})


@update("vendor_store")
def _vendor_store(data: Path, _: pytest.MonkeyPatch) -> Changed:
    from evidentia_core.vendor_store import load_vendor_by_id, save_vendor

    record = _full_record(data)
    vendor = load_vendor_by_id(record, data)
    assert vendor is not None
    vendor.notes = TEXT
    save_vendor(vendor, data)
    return Changed({(record, "notes"): TEXT, (record, "updated_at"): NOW}, {f"{record}.json"})


@update("model_store")
def _model_store(data: Path, _: pytest.MonkeyPatch) -> Changed:
    from evidentia_core.model_risk_store import load_model_by_id, save_model

    record = _full_record(data)
    model = load_model_by_id(record, data)
    assert model is not None
    model.notes = TEXT
    save_model(model, data)
    return Changed({(record, "notes"): TEXT, (record, "updated_at"): NOW}, {f"{record}.json"})


@update("challenge_store")
def _challenge_store(data: Path, _: pytest.MonkeyPatch) -> Changed:
    from evidentia_core.effective_challenge_store import load_challenge_by_id, save_challenge

    record = _full_record(data)
    challenge = load_challenge_by_id(record, override=data)
    assert challenge is not None
    challenge.response = TEXT
    save_challenge(challenge, override=data)
    return Changed({(record, "response"): TEXT, (record, "updated_at"): NOW}, {f"{record}.json"})


@update("workflow_store")
def _workflow_store(data: Path, _: pytest.MonkeyPatch) -> Changed:
    from evidentia_core.workflow_store import load_workflow_by_id, save_workflow

    record = _full_record(data)
    workflow = load_workflow_by_id(record, override=data)
    assert workflow is not None
    workflow.description = TEXT
    save_workflow(workflow, override=data)
    return Changed({(record, "description"): TEXT, (record, "updated_at"): NOW}, {f"{record}.json"})


@update("metric_store")
def _metric_store(data: Path, _: pytest.MonkeyPatch) -> Changed:
    from evidentia_core.governance.metrics import MetricObservation
    from evidentia_core.metric_store import load_metric_by_id, save_metric

    record = _full_record(data)
    metric = load_metric_by_id(record, override=data)
    assert metric is not None
    observation = MetricObservation(observed_at=date(2026, 7, 1), value=5.0, note=TEXT)
    metric.observations.append(observation)
    save_metric(metric, override=data)
    added = observation.model_dump(mode="json")
    return Changed(
        {(record, "observations", 2): added, (record, "updated_at"): NOW},
        {f"{record}.json"},
    )


@update("retention_store")
def _retention_store(data: Path, _: pytest.MonkeyPatch) -> Changed:
    from evidentia_core.retention_metadata_store import load_retention_by_id, save_retention

    record = _full_record(data)
    retention = load_retention_by_id(record, override=data)
    assert retention is not None
    retention.notes = TEXT
    save_retention(retention, override=data)
    return Changed({(record, "notes"): TEXT, (record, "updated_at"): NOW}, {f"{record}.json"})


@update("ai_registry")
def _ai_registry(data: Path, _: pytest.MonkeyPatch) -> Changed:
    from evidentia_core.ai_governance.registry_store import AIRegistryStore

    record = _full_record(data)
    store = AIRegistryStore(data)
    system = store.load(record)
    assert system is not None
    system.owner = "new-owner@example.com"
    store.save(system)
    return Changed(
        {(record, "owner"): "new-owner@example.com", (record, "updated_at"): NOW},
        {f"{record}.json"},
    )


@update("ai_registry_idempotency")
def _ai_registry_idempotency(data: Path, monkeypatch: pytest.MonkeyPatch) -> Changed:
    from evidentia_api.routers import ai_gov
    from evidentia_core.ai_governance.registry_store import AIRegistryStore

    # An entry expires after a day, and the recorded ones are older.
    monkeypatch.setattr(ai_gov, "IDEMPOTENCY_TTL_HOURS", 1_000_000.0)
    monkeypatch.setenv("EVIDENTIA_AI_REGISTRY_DIR", str(data))
    with local_client() as client:
        system = client.post(
            "/api/ai-gov/register",
            headers={"X-Idempotency-Key": "new-key"},
            json={
                "descriptor": {"name": "Another system", "purpose": TEXT},
                "provider": "Example Corp",
                "owner": "owner@example.com",
            },
        ).json()["system_id"]
    entry = json.loads((data / "_idempotency.json").read_text(encoding="utf-8"))["new-key"]
    added = AIRegistryStore(data).load(system)
    assert added is not None and entry["system_id"] == system
    return Changed(
        {("entries", "new-key"): entry, ("systems", system): readers.dump(added)},
        {"_idempotency.json", f"{system}.json"},
    )


@update("ai_acquisition")
def _ai_acquisition(data: Path, _: pytest.MonkeyPatch) -> Changed:
    from evidentia_core.ai_governance.acquisition_store import AIAcquisitionStore

    record = _full_record(data)
    store = AIAcquisitionStore(data)
    acquisition = store.load(record)
    assert acquisition is not None
    acquisition.description = TEXT
    store.save(acquisition)
    return Changed({(record, "description"): TEXT, (record, "updated_at"): NOW}, {f"{record}.json"})


@update("storage_plugin")
def _storage_plugin(data: Path, _: pytest.MonkeyPatch) -> Changed:
    from evidentia_core.models.tprm import Vendor
    from evidentia_core.plugins.storage.file_backend import FilesystemStorageBackend

    backend = FilesystemStorageBackend(base_dir=data, record_type=Vendor)
    vendor = backend.load("full-record")
    vendor.notes = TEXT
    backend.save(record_id="full-record", record=vendor)
    return Changed({("full-record", "notes"): TEXT}, {"full-record.json"})


@update("gap_store")
def _gap_store(data: Path, _: pytest.MonkeyPatch) -> Changed:
    from evidentia_core.gap_store import load_report_by_key, save_report

    record = _full_record(data)
    report = load_report_by_key(record, data)
    assert report is not None
    report.notes = TEXT
    save_report(report, data)
    return Changed({(record, "notes"): TEXT}, {f"{record}.json"})


@update("explain_cache")
def _explain_cache(data: Path, _: pytest.MonkeyPatch) -> Changed:
    from evidentia_ai.explain.cache import load_cached, store

    explanation = load_cached("example-baseline", "EX-1", "example-model", 0.25, data)
    assert explanation is not None
    explanation.effort_estimate = TEXT
    path = store(explanation, "example-model", 0.25, data)
    return Changed({(path.stem, "effort_estimate"): TEXT}, {path.name})


# ── evidence, which only grows ────────────────────────────────────


@update("evidence_store")
def _evidence_store(data: Path, _: pytest.MonkeyPatch) -> Changed:
    from evidentia_core.evidence_store import list_lineage, list_lineages, save_evidence

    last = max((list_lineage(lineage, data) for lineage in list_lineages(data)), key=len)[-1]
    lineage = last.effective_lineage_id
    artifact = last.new_version(content={"text": TEXT})
    artifact.compute_hash()
    save_evidence(artifact, data)
    added = json.loads(artifact.model_dump_json())
    assert (added["version"], added["predecessor_id"], added["title"]) == (4, last.id, last.title)
    return Changed({("single_tenant", lineage, 3): added}, {f"{lineage}/v4.json"})


@update("evidence_worm_mirror")
def _evidence_worm_mirror(data: Path, _: pytest.MonkeyPatch) -> Changed:
    from evidentia_core.retention.worm import LocalFilesystemWORM

    record = min(path.stem for path in data.glob("*.bin"))
    LocalFilesystemWORM(data).extend_retention(record, date(2034, 1, 1))
    return Changed(
        {(record, "retention", "lock_until"): "2034-01-01", (record, "retention", "updated_at"): NOW},
        {f"{record}.meta.json"},
    )


# ── continuous monitoring files ───────────────────────────────────


@update("conmon_state")
def _conmon_state(data: Path, _: pytest.MonkeyPatch) -> Changed:
    from evidentia_core.conmon.daemon import mark_completed

    mark_completed(data / "conmon-state.yaml", "cmmc-l2-triennial", date(2026, 9, 1))
    return Changed({("cmmc-l2-triennial",): "2026-09-01"}, {"conmon-state.yaml"})


@update("conmon_daemon_history")
def _conmon_daemon_history(data: Path, _: pytest.MonkeyPatch) -> Changed:
    from evidentia_core.conmon.daemon import append_daemon_history

    snapshot = {"last_poll_at": "2026-08-17T15:00:00+00:00", "last_poll_error": TEXT}
    append_daemon_history(data / "daemon-history.jsonl", snapshot)
    return Changed({(3,): snapshot}, {"daemon-history.jsonl"})


@update("conmon_alert_dedup")
def _conmon_alert_dedup(data: Path, _: pytest.MonkeyPatch) -> Changed:
    from evidentia_core.conmon import AlertDeduper, CycleAttentionState, CycleObservation, get_cadence

    cadence = get_cadence("cmmc-l2-triennial")
    assert cadence is not None
    deduper = AlertDeduper.from_hours(data / "alert-dedup.json", 24)
    states = {state for slug, state, _ in deduper.list_entries() if slug == cadence.slug}
    state = next(state for state in CycleAttentionState if state.value not in states)
    # The list starts with the newest alert, so an older one comes last.
    sent = datetime(2026, 8, 1, tzinfo=UTC)
    place = len(deduper.list_entries())
    deduper.mark_dispatched(CycleObservation(cadence, date(2026, 1, 1), date(2026, 2, 1), state, -1), now=sent)
    return Changed({(place,): [cadence.slug, state.value, sent.isoformat()]}, {"alert-dedup.json"})


# ── configuration and catalogs ────────────────────────────────────


@update("user_catalogs")
def _user_catalogs(data: Path, monkeypatch: pytest.MonkeyPatch) -> Changed:
    from evidentia_core.catalogs.loader import load_catalog
    from evidentia_core.catalogs.user_dir import load_user_manifest

    monkeypatch.setenv("EVIDENTIA_CATALOG_DIR", str(data))
    source = data.parent / "another.json"
    source.write_text(json.dumps({"framework_id": "another", "framework_name": TEXT, "version": "2", "controls": []}))
    before = files(data)
    result = CliRunner().invoke(app, ["catalog", "import", str(source)])
    assert result.exit_code == 0, result.output
    *others, new = load_user_manifest(data).frameworks
    entry = readers.dump(new)
    path = entry.pop("path")
    lock = set() if "frameworks.yaml.lock" in before else {"frameworks.yaml.lock"}
    return Changed(
        {("frameworks", len(others)): entry, ("catalogs", "another"): readers.dump(load_catalog("another"))},
        {"frameworks.yaml", path, *lock},
    )


@update("config_file")
def _config_file(data: Path, monkeypatch: pytest.MonkeyPatch) -> Changed:
    # The settings page loads the file, changes a value and sends all of them back.
    monkeypatch.chdir(data / "saved")
    with local_client() as client:
        settings = client.get("/api/config").json()
        response = client.put("/api/config", json=settings | {"organization": TEXT})
    assert response.status_code == 200, response.text
    return Changed({("saved/evidentia.yaml", "organization"): TEXT}, {"saved/evidentia.yaml"})


@update("mcp_client_registry")
def _mcp_client_registry(data: Path, _: pytest.MonkeyPatch) -> Changed:
    from evidentia_mcp.cimd import CIMDRegistry

    path = data / "cimd-registry.json"
    result = CliRunner().invoke(
        app, ["mcp", "cimd-migrate", str(path), "--client-id", "example-client", "--tools", "explain_control"]
    )
    assert result.exit_code == 0, result.output
    scope = CIMDRegistry.from_file(path).clients["example-client"].scope
    assert set(scope.split()) == {"list_frameworks", "get_control", "explain_control"}
    return Changed({(path.name, "clients", "example-client", "scope"): scope}, {path.name})


# ── files that commands exchange ──────────────────────────────────


@update("gap_report_file")
def _gap_report_file(data: Path, monkeypatch: pytest.MonkeyPatch) -> Changed:
    from evidentia.cli import integrations
    from evidentia_integrations.jira import JiraIssue

    # Without --output both commands write the report back to where they read it.
    issue = JiraIssue(
        key="EX-7",
        id="7",
        summary="Example issue",
        status_name="Done",
        status_category="done",
        url="https://example.com/browse/EX-7",
    )
    client = mock.MagicMock()
    client.__enter__.return_value = client
    client.create_issue.return_value = client.get_issue.return_value = issue
    monkeypatch.setattr(integrations, "_build_client", lambda: client)
    path = data / "gap-report.json"
    for arguments in (["push", "--max", "1"], ["sync"]):
        result = CliRunner().invoke(app, ["integrations", "jira", *arguments, "--gaps", str(path)])
        assert result.exit_code == 0, result.output
    client.create_issue.assert_called_once()
    client.get_issue.assert_called_once_with("EX-7")
    gap = (path.name, "gaps", 0)
    return Changed(
        {(*gap, "jira_issue_key"): "EX-7", (*gap, "status"): "remediated", (*gap, "remediated_at"): NOW},
        {path.name},
    )


# ── the comparison ────────────────────────────────────────────────


def _differences(before: Any, after: Any, place: tuple[str | int, ...] = ()) -> dict[tuple[str | int, ...], Any]:
    """Every value that is new or different, by its place; a value that is gone is ``None``.

    Saving a record also writes the fields that a later version added; an empty one is no difference.
    """
    if isinstance(before, list) and isinstance(after, list):
        before, after = dict(enumerate(before)), dict(enumerate(after))
    if not (isinstance(before, dict) and isinstance(after, dict)):
        return {} if before == after else {place: after}
    result: dict[tuple[str | int, ...], Any] = {}
    for key in before | after:
        if key in before and key in after:
            result |= _differences(before[key], after[key], (*place, key))
        elif key in before or after[key] not in EMPTY:
            result[*place, key] = after.get(key)
    return result


def test_every_store_has_an_update_or_a_reason() -> None:
    assert set(UPDATES) | set(NEVER_UPDATED) == set(STORES)
    assert not set(UPDATES) & set(NEVER_UPDATED)


@pytest.mark.parametrize(("version", "store"), [row for row in RECORDINGS if row[1] in UPDATES])
def test_an_update_keeps_everything_else(
    version: str, store: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    data = copy_store(version, store, tmp_path)
    before, old_files = readers.read(store, data), files(data)
    started = datetime.now(UTC)

    changed = UPDATES[store](data, monkeypatch)

    after, new_files = readers.read(store, data), files(data)
    differences = _differences(before, after)
    for place in [place for place, value in changed.values.items() if value is NOW]:
        written = differences.pop(place)
        assert datetime.fromisoformat(written) >= started
        del changed.values[place]
    assert differences == changed.values
    assert {name for name, content in new_files.items() if old_files.get(name) != content} == changed.files
    assert set(old_files) <= set(new_files)


@pytest.mark.parametrize("version", INVENTORY["releases"])
def test_the_api_drops_the_unused_keys_of_an_old_config_file(
    version: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The API writes only the keys it documents; it refuses the ones that v0.2 had."""
    data = copy_store(version, "config_file", tmp_path)
    before = files(data)
    monkeypatch.chdir(data)

    with local_client() as client:
        settings = client.get("/api/config").json()
        refused = client.put("/api/config", json=settings)
        unchanged = files(data) == before
        accepted = client.put(
            "/api/config", json={key: settings[key] for key in ("organization", "system_name", "frameworks", "llm")}
        )

    assert (refused.status_code, refused.json()["detail"]["unknown_keys"]) == (400, ["logging", "storage", "version"])
    assert unchanged
    assert accepted.status_code == 200
    recorded = readers.read("config_file", copy_store(version, "config_file", tmp_path / "recorded"))
    current = readers.read("config_file", data)["evidentia.yaml"]
    assert {key: value for key, value in recorded["evidentia.yaml"].items() if key in current} == current
    assert set(recorded["evidentia.yaml"]) - set(current) == {"logging", "storage", "version"}
