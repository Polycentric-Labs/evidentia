"""A write never replaces a file of a later version, which has to be there after the upgrade."""

from __future__ import annotations

import json
from collections.abc import Callable
from contextlib import suppress
from datetime import date
from functools import partial
from pathlib import Path
from typing import Any

import pytest
from evidentia.cli.main import app
from evidentia_core.ai_governance.acquisition_store import AIAcquisitionStore
from evidentia_core.ai_governance.registry_store import AIRegistryStore
from evidentia_core.conmon import AlertDeduper, CycleAttentionState, CycleObservation, get_cadence
from evidentia_core.conmon.alerting import make_alert_handler
from evidentia_core.effective_challenge_store import load_challenge_by_id, save_challenge
from evidentia_core.gap_store import load_report_by_key, save_report
from evidentia_core.metric_store import load_metric_by_id, save_metric
from evidentia_core.model_risk_store import load_model_by_id, save_model
from evidentia_core.models.tprm import Vendor
from evidentia_core.plugins.storage.file_backend import FilesystemStorageBackend
from evidentia_core.poam_store import load_poam_by_id, save_poam
from evidentia_core.retention_metadata_store import load_retention_by_id, save_retention
from evidentia_core.schema_version import NewerFormatError
from evidentia_core.vendor_store import load_vendor_by_id, save_vendor
from evidentia_core.workflow_store import load_workflow_by_id, save_workflow
from fastapi.testclient import TestClient
from typer.testing import CliRunner

from ._pack import STORES, add_field, copy_store, files, local_client
from .test_schema_version import LATEST, _newer
from .test_update import UPDATES


def _plugin(data: Path) -> FilesystemStorageBackend[Vendor]:
    return FilesystemStorageBackend(base_dir=data, record_type=Vendor)


# For each store of records: read one, and return the call that saves it again.
SAVES: dict[str, Callable[[Path, str], Callable[[], Any]]] = {
    "poam_store": lambda data, name: partial(save_poam, load_poam_by_id(name, data), data),
    "vendor_store": lambda data, name: partial(save_vendor, load_vendor_by_id(name, data), data),
    "model_store": lambda data, name: partial(save_model, load_model_by_id(name, data), data),
    "challenge_store": lambda data, name: partial(
        save_challenge, load_challenge_by_id(name, override=data), override=data
    ),
    "workflow_store": lambda data, name: partial(
        save_workflow, load_workflow_by_id(name, override=data), override=data
    ),
    "metric_store": lambda data, name: partial(save_metric, load_metric_by_id(name, override=data), override=data),
    "retention_store": lambda data, name: partial(
        save_retention, load_retention_by_id(name, override=data), override=data
    ),
    "ai_registry": lambda data, name: partial(AIRegistryStore(data).save, AIRegistryStore(data).load(name)),
    "ai_acquisition": lambda data, name: partial(AIAcquisitionStore(data).save, AIAcquisitionStore(data).load(name)),
    "gap_store": lambda data, name: partial(save_report, load_report_by_key(name, data), data),
    "storage_plugin": lambda data, name: partial(_plugin(data).save, record_id=name, record=_plugin(data).load(name)),
}

# The route that creates a record. It takes the id from the caller, so it can meet a file that exists.
CREATE = {
    "poam_store": "/api/poam/items",
    "vendor_store": "/api/tprm/vendors",
    "model_store": "/api/model-risk/models",
    "challenge_store": "/api/governance/challenges",
    "metric_store": "/api/governance/metrics",
    "workflow_store": "/api/governance/workflows",
}


def _use(store: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    data = copy_store(LATEST, store, tmp_path)
    monkeypatch.setenv(STORES[store]["environment"][0], str(data))
    return data


def _client() -> TestClient:
    return local_client(raise_server_exceptions=False)


@pytest.mark.parametrize("store", SAVES)
def test_saving_a_record_does_not_replace_a_newer_file(store: str, tmp_path: Path) -> None:
    data = copy_store(LATEST, store, tmp_path)
    path = min(data.glob("*.json"))
    save = SAVES[store](data, path.stem)
    save()
    add_field(path, "schema_version", 2)
    before = files(data)

    with pytest.raises(NewerFormatError, match=r"schema_version 2.*Upgrade Evidentia.*left as it is"):
        save()

    assert files(data) == before


def test_a_damaged_file_does_not_stop_a_save(tmp_path: Path) -> None:
    data = copy_store(LATEST, "vendor_store", tmp_path)
    path = min(data.glob("*.json"))
    save = SAVES["vendor_store"](data, path.stem)
    path.write_text("{", encoding="utf-8")

    save()

    assert load_vendor_by_id(path.stem, data) is not None


@pytest.mark.parametrize("store", CREATE)
def test_the_api_does_not_create_a_record_over_a_newer_file(
    store: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    data = _use(store, tmp_path, monkeypatch)
    path = min(data.glob("*.json"))
    record = json.loads(path.read_text(encoding="utf-8"))
    client = _client()
    # Some stores refuse a second record with the same ID, whatever its version.
    path.unlink()
    assert client.post(CREATE[store], json=record).status_code == 201
    add_field(path, "schema_version", 2)
    before = files(data)

    answer = client.post(CREATE[store], json=record)

    assert answer.status_code == 409 and answer.json()["detail"]["error"] == "newer_schema_version"
    assert "left as it is" in answer.json()["detail"]["message"] and tmp_path.name not in answer.text
    assert files(data) == before


# The answers of the explain command are kept only to save another question to the model.
MADE_AGAIN = {"explain_cache"}


@pytest.mark.parametrize("store", sorted(set(UPDATES) - MADE_AGAIN))
def test_no_update_replaces_a_newer_file(store: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """The same updates as in ``test_update.py``, which work as long as the files have the known version."""
    data = copy_store(LATEST, store, tmp_path)
    for name, entry in STORES[store]["files"].items():
        for path in data.glob(name):
            _newer(path, entry["version_field"])
    before = files(data)

    with suppress(Exception):
        UPDATES[store](data, monkeypatch)

    after = files(data)
    # The daemon adds a line to its history and keeps the ones that it does not know.
    kept = {name: after.get(name, b"")[: len(content)] for name, content in before.items()}
    assert kept == before if store == "conmon_daemon_history" else after == before


def test_the_settings_page_does_not_replace_a_newer_configuration(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    data = copy_store(LATEST, "config_file", tmp_path) / "saved"
    monkeypatch.chdir(data)
    client = _client()
    settings = client.get("/api/config").json()
    assert client.put("/api/config", json=settings).status_code == 200
    add_field(data / "evidentia.yaml", "schema_version", 2)
    before = files(data)

    answer = client.put("/api/config", json=settings)

    assert answer.status_code == 409 and answer.json()["detail"]["error"] == "newer_schema_version"
    assert files(data) == before


@pytest.fixture
def register(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Callable[[str | None], Any]:
    """Register the same AI system over REST, with or without an idempotency key."""
    monkeypatch.setenv("EVIDENTIA_AI_REGISTRY_DIR", str(tmp_path / "registry"))
    client = _client()
    system = {"descriptor": {"name": "Example", "purpose": "Example"}, "provider": "Example Corp"}
    body = {**system, "owner": "owner@example.com"}
    return lambda key: client.post("/api/ai-gov/register", json=body, headers={"X-Idempotency-Key": key} if key else {})


def test_a_keyed_registration_waits_for_the_upgrade(tmp_path: Path, register: Callable[[str | None], Any]) -> None:
    """Without the keys a repeated request would register its system twice."""
    data = tmp_path / "registry"
    first = register("key-a").json()
    add_field(data / "_idempotency.json", "schema_version", 2)
    before = files(data)

    for key in ("key-b", "key-a"):
        answer = register(key)
        assert answer.status_code == 409 and answer.json()["detail"]["error"] == "newer_schema_version"
    assert files(data) == before
    assert register(None).status_code == 200
    (data / "_idempotency.json").write_bytes(
        json.dumps({k: v for k, v in json.loads(before["_idempotency.json"]).items() if k != "schema_version"}).encode()
    )
    assert register("key-a").json()["system_id"] == first["system_id"]


def test_a_client_may_choose_the_name_of_the_number_as_its_key(register: Callable[[str | None], Any]) -> None:
    first = register("schema_version")

    assert first.status_code == 200
    assert register("schema_version").json()["system_id"] == first.json()["system_id"]
    assert register("key-a").status_code == 200


class _Channel:
    name = "example"

    def __init__(self) -> None:
        self.sent: list[CycleObservation] = []

    def dispatch(self, obs: CycleObservation) -> None:
        self.sent.append(obs)


def test_alerts_go_out_while_the_deduplication_file_is_newer(tmp_path: Path, caplog: pytest.LogCaptureFixture) -> None:
    """The daemon remembers them itself, so a poll does not repeat an alert, and leaves the file where it is."""
    data = copy_store(LATEST, "conmon_alert_dedup", tmp_path)
    path = data / "alert-dedup.json"
    add_field(path, "schema_version", 2)
    before = files(data)
    cadence = get_cadence("cmmc-l2-triennial")
    assert cadence is not None
    late, due = (
        CycleObservation(cadence, date(2026, 1, 1), date(2026, 2, 1), state, -1)
        for state in (CycleAttentionState.OVERDUE, CycleAttentionState.DUE_SOON)
    )
    channel = _Channel()
    handle = make_alert_handler([channel], AlertDeduper.from_hours(path, 24))

    for observation in (late, late, due, late, due):
        handle(observation)

    assert channel.sent == [late, due]
    assert files(data) == before
    assert len([message for message in caplog.messages if "Upgrade Evidentia" in message]) == 1

    # After the operator has put a readable file back, it counts again.
    path.write_text(json.dumps({"cmmc-l2-triennial|overdue": "2026-01-01T00:00:00+00:00"}), encoding="utf-8")
    handle(late)

    assert channel.sent == [late, due, late]
    assert "2026-01-01" not in path.read_text(encoding="utf-8")


def test_a_gap_analysis_writes_its_report_beside_a_newer_snapshot(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The user asked for the report. The snapshot in the store is a service for later commands."""
    store = tmp_path / "gaps"
    monkeypatch.setenv("EVIDENTIA_GAP_STORE_DIR", str(store))
    inventory = copy_store(LATEST, "init_wizard", tmp_path) / "my-controls.yaml"
    output = tmp_path / "report.json"
    command = ["gap", "analyze", "--inventory", str(inventory), "--frameworks", "nist-csf-2.0"]
    command += ["--output", str(output)]
    assert CliRunner().invoke(app, command).exit_code == 0
    add_field(min(store.glob("*.json")), "schema_version", 2)
    before = files(store)
    output.unlink()

    result = CliRunner().invoke(app, command)

    assert result.exit_code == 0 and output.exists()
    note = " ".join(result.output.split())
    assert "could not write gap store snapshot" in note and "Upgrade Evidentia" in note and "left as it is" in note
    assert files(store) == before


@pytest.mark.parametrize("source", ["inventory_path", "inventory_content"])
def test_a_gap_analysis_over_rest_does_not_replace_a_newer_snapshot(
    source: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Its clients fetch the report from the store later, so it does not answer as if the report was there."""
    store = tmp_path / "gaps"
    monkeypatch.setenv("EVIDENTIA_GAP_STORE_DIR", str(store))
    inventory = copy_store(LATEST, "init_wizard", tmp_path) / "my-controls.yaml"
    monkeypatch.chdir(inventory.parent)
    content = inventory.read_text(encoding="utf-8")
    body = {"frameworks": ["nist-csf-2.0"], source: inventory.name if source == "inventory_path" else content}
    client = _client()
    assert client.post("/api/gap/analyze", json=body).status_code == 200
    add_field(min(store.glob("*.json")), "schema_version", 2)
    before = files(store)

    answer = client.post("/api/gap/analyze", json=body)

    assert answer.status_code == 409 and answer.json()["detail"]["error"] == "newer_schema_version"
    assert files(store) == before
