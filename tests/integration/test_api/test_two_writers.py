"""Two callers change the same record at the same time, and neither change gets lost.

Each case starts one change through the API or the command line. The moment it has
read the record, another writer comes and changes a field that the first one does
not touch. Whoever saves last must have seen the change of the other.
"""

from __future__ import annotations

import json
import tempfile
import threading
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from datetime import date
from pathlib import Path
from typing import Any

import evidentia.cli.governance
import evidentia.cli.model_risk
import evidentia.cli.poam
import evidentia.cli.retention
import evidentia.cli.tprm
import evidentia_api.routers.governance
import evidentia_api.routers.model_risk
import evidentia_api.routers.poam
import evidentia_api.routers.retention
import evidentia_api.routers.tprm
import evidentia_core.poam_store
import pytest
from evidentia.cli.main import app
from evidentia_core.ai_governance import (
    AIAcquisition,
    AISystemDescriptor,
    AISystemRegistryEntry,
    HighImpactDetermination,
    OMBHighImpactAssessment,
    classify,
)
from evidentia_core.ai_governance.acquisition_store import AIAcquisitionStore
from evidentia_core.ai_governance.registry_store import AIRegistryStore
from evidentia_core.governance import EffectiveChallenge, Metric, Workflow
from evidentia_core.metric_store import get_metric_store_dir, load_metric_by_id, save_metric
from evidentia_core.model_risk_store import get_model_store_dir, load_model_by_id, save_model
from evidentia_core.models.gap import ControlGap, Milestone
from evidentia_core.models.model_risk import ModelInventory
from evidentia_core.models.tprm import Vendor
from evidentia_core.poam_store import get_poam_store_dir, load_poam_by_id, save_poam
from evidentia_core.record_files import LOCK_FILE_NAME, locked_store
from evidentia_core.retention.metadata import RetentionMetadata
from evidentia_core.retention_metadata_store import get_retention_store_dir, load_retention_by_id, save_retention
from evidentia_core.security.file_lock import FileLock
from evidentia_core.vendor_store import get_vendor_store_dir, load_vendor_by_id, save_vendor
from evidentia_core.workflow_store import get_workflow_store_dir, load_workflow_by_id, save_workflow
from fastapi.testclient import TestClient
from typer.testing import CliRunner

OTHER = "changed by the other writer"

pytestmark = pytest.mark.filterwarnings("ignore:.*is deprecated:DeprecationWarning")


@dataclass(frozen=True)
class Store:
    """How the test reaches the records of one store."""

    variable: str
    folder: Callable[[], Path]
    load: Callable[[str], Any]
    save: Callable[[Any], Any]
    field: str  # The other writer changes it, and no case does.


STORES = {
    "poam": Store("EVIDENTIA_POAM_STORE_DIR", get_poam_store_dir, load_poam_by_id, save_poam, "control_title"),
    "vendor": Store("EVIDENTIA_VENDOR_STORE_DIR", get_vendor_store_dir, load_vendor_by_id, save_vendor, "notes"),
    "model": Store("EVIDENTIA_MODEL_STORE_DIR", get_model_store_dir, load_model_by_id, save_model, "notes"),
    "metric": Store("EVIDENTIA_METRIC_STORE_DIR", get_metric_store_dir, load_metric_by_id, save_metric, "notes"),
    "workflow": Store(
        "EVIDENTIA_WORKFLOW_STORE_DIR", get_workflow_store_dir, load_workflow_by_id, save_workflow, "subject"
    ),
    "retention": Store(
        "EVIDENTIA_RETENTION_STORE_DIR", get_retention_store_dir, load_retention_by_id, save_retention, "notes"
    ),
    "system": Store(
        "EVIDENTIA_AI_REGISTRY_DIR",
        lambda: AIRegistryStore().directory,
        lambda name: AIRegistryStore().load(name),
        lambda entry: AIRegistryStore().save(entry),
        "provider",
    ),
    "acquisition": Store(
        "EVIDENTIA_AI_ACQUISITION_DIR",
        lambda: AIAcquisitionStore().directory,
        lambda name: AIAcquisitionStore().load(name),
        lambda record: AIAcquisitionStore().save(record),
        "covered_note",
    ),
}


def _gap(**fields: Any) -> ControlGap:
    return ControlGap(
        **{
            "framework": "nist-800-53-rev5",
            "control_id": "AC-2",
            "control_title": "Account Management",
            "control_description": "Manage system accounts.",
            "gap_severity": "high",
            "implementation_status": "missing",
            "gap_description": "No lifecycle.",
            "remediation_guidance": "Automate it.",
            "implementation_effort": "medium",
        }
        | fields
    )


def _new_vendor() -> Vendor:
    return Vendor(
        name="Example Cloud",
        type="saas",
        criticality_tier="high",
        relationship_owner="owner@example.com",
        contract_start_date=date(2026, 1, 1),
        residual_risk_score=4,
    )


def _poam() -> tuple[str, str]:
    step = Milestone(target_date=date(2027, 3, 1), description="Automate the accounts")
    gap = _gap(poam_milestones=[step])
    save_poam(gap)
    return gap.id, step.id


def _vendor() -> tuple[str, str]:
    vendor = _new_vendor()
    save_vendor(vendor)
    return vendor.id, ""


def _model() -> tuple[str, str]:
    model = ModelInventory(
        name="Example model",
        purpose="Score applications",
        methodology="ml",
        tier="tier_1",
        owner="owner@example.com",
        vendor_or_internal="internal",
    )
    save_model(model)
    return model.id, ""


def _metric() -> tuple[str, str]:
    metric = Metric(name="Late reviews", description="Late", kind="kri", direction="higher_is_worse", unit="count")
    save_metric(metric)
    return metric.id, ""


def _workflow() -> tuple[str, str]:
    workflow = Workflow.model_validate(
        {
            "name": "Quarterly review",
            "description": "Review the model",
            "initiator": "owner@example.com",
            "status": "in_progress",
            "steps": [{"name": "Review", "required_role": "reviewer", "status": "in_progress"}],
        }
    )
    save_workflow(workflow)
    return workflow.id, ""


def _retention() -> tuple[str, str]:
    metadata = RetentionMetadata(classification="generic", retention_period_days=30)
    save_retention(metadata)
    return metadata.id, ""


def _system() -> tuple[str, str]:
    descriptor = AISystemDescriptor(name="Example screener", purpose="Sort applications")
    entry = AISystemRegistryEntry(
        descriptor=descriptor,
        classification=classify(descriptor),
        provider="Example",
        owner="owner@example.com",
        omb_high_impact=OMBHighImpactAssessment(determination=HighImpactDetermination.NOT_HIGH_IMPACT),
    )
    AIRegistryStore().save(entry)
    return str(entry.system_id), ""


def _acquisition() -> tuple[str, str]:
    record = AIAcquisition(name="Example purchase")
    AIAcquisitionStore().save(record)
    return str(record.acquisition_id), ""


CREATE = {
    "poam": _poam,
    "vendor": _vendor,
    "model": _model,
    "metric": _metric,
    "workflow": _workflow,
    "retention": _retention,
    "system": _system,
    "acquisition": _acquisition,
}


@dataclass(frozen=True)
class Change:
    """One way to change a stored record, and how to see that it happened."""

    store: str
    call: tuple[Any, ...]  # A request (method, path, body), or the words of a command.
    done: Callable[[Any], bool]
    module: Any = None  # Where the change looks up the function that loads the record.


def _put(record: Any, **fields: Any) -> dict[str, Any]:
    return {**record.model_dump(mode="json"), **fields}


API = {
    "PUT poam item": Change(
        "poam",
        ("PUT", "/api/poam/items/{id}", lambda record: _put(record, assigned_to="me")),
        lambda record: record.assigned_to == "me",
        evidentia_api.routers.poam,
    ),
    "POST milestone": Change(
        "poam",
        ("POST", "/api/poam/items/{id}/milestones", {"target_date": "2027-04-01", "description": "Second step"}),
        lambda record: len(record.poam_milestones) == 2,
        evidentia_api.routers.poam,
    ),
    "PATCH milestone": Change(
        "poam",
        ("PATCH", "/api/poam/items/{id}/milestones/{part}", {"status": "completed"}),
        lambda record: record.poam_milestones[0].status == "completed",
        evidentia_api.routers.poam,
    ),
    "PUT vendor": Change(
        "vendor",
        ("PUT", "/api/tprm/vendors/{id}", lambda record: _put(record, name="Renamed")),
        lambda record: record.name == "Renamed",
        evidentia_api.routers.tprm,
    ),
    "PUT model": Change(
        "model",
        ("PUT", "/api/model-risk/models/{id}", lambda record: _put(record, name="Renamed")),
        lambda record: record.name == "Renamed",
        evidentia_api.routers.model_risk,
    ),
    "observe metric": Change(
        "metric",
        ("POST", "/api/governance/metrics/{id}/observations", {"value": 3, "observed_at": "2026-12-01"}),
        lambda record: len(record.observations) == 1,
        evidentia_api.routers.governance,
    ),
    "advance workflow": Change(
        "workflow",
        ("POST", "/api/governance/workflows/{id}/advance", {"step_index": 0, "new_status": "approved", "actor": "me"}),
        lambda record: record.steps[0].status == "approved",
        evidentia_api.routers.governance,
    ),
    "extend retention": Change(
        "retention",
        ("POST", "/api/retention/{id}/extend", {"new_lock_until": "2099-01-01"}),
        lambda record: record.lock_until == date(2099, 1, 1),
        evidentia_api.routers.retention,
    ),
    "transition retention": Change(
        "retention",
        ("POST", "/api/retention/{id}/transition", {"new_stage": "preserved"}),
        lambda record: record.lifecycle_stage == "preserved",
        evidentia_api.routers.retention,
    ),
    "PUT system": Change(
        "system",
        ("PUT", "/api/ai-gov/systems/{id}", {"owner": "me"}),
        lambda record: record.owner == "me",
    ),
    "retire system": Change(
        "system",
        ("POST", "/api/ai-gov/systems/{id}/retire", None),
        lambda record: record.deployment_status == "retired",
    ),
    "categorize system": Change(
        "system",
        (
            "POST",
            "/api/ai-gov/systems/{id}/categorize-fips",
            {"confidentiality": "low", "integrity": "low", "availability": "low"},
        ),
        lambda record: record.fips_199_categorization is not None,
    ),
    "set-omb-impact": Change(
        "system",
        ("POST", "/api/ai-gov/systems/{id}/set-omb-impact", {"category": "neither"}),
        lambda record: record.omb_impact == "neither",
    ),
    "set-high-impact": Change(
        "system",
        ("POST", "/api/ai-gov/systems/{id}/set-high-impact", {"determination": "not_assessed"}),
        lambda record: record.omb_high_impact.determination == "not_assessed",
    ),
    "set-practice": Change(
        "system",
        ("POST", "/api/ai-gov/systems/{id}/set-practice", {"practice": "human_training", "status": "implemented"}),
        lambda record: len(record.omb_high_impact.practices) == 1,
    ),
    "set-phase": Change(
        "acquisition",
        (
            "POST",
            "/api/ai-gov/acquisitions/{id}/set-phase",
            {"phase": "solicitation_development", "status": "complete"},
        ),
        lambda record: len(record.phases) == 1,
    ),
}

CLI = {
    "poam update": Change(
        "poam",
        ("poam", "update", "{id}", "--assigned-to", "me"),
        lambda record: record.assigned_to == "me",
        evidentia.cli.poam,
    ),
    "poam milestone add": Change(
        "poam",
        ("poam", "milestone", "add", "{id}", "--target-date", "2027-04-01", "--description", "Second step"),
        lambda record: len(record.poam_milestones) == 2,
        evidentia.cli.poam,
    ),
    "poam milestone update": Change(
        "poam",
        ("poam", "milestone", "update", "{id}", "{part}", "--status", "completed"),
        lambda record: record.poam_milestones[0].status == "completed",
        evidentia.cli.poam,
    ),
    "tprm vendor edit": Change(
        "vendor",
        ("tprm", "vendor", "edit", "{id}", "--name", "Renamed"),
        lambda record: record.name == "Renamed",
        evidentia.cli.tprm,
    ),
    "model-risk model edit": Change(
        "model",
        ("model-risk", "model", "edit", "{id}", "--name", "Renamed"),
        lambda record: record.name == "Renamed",
        evidentia.cli.model_risk,
    ),
    "governance metrics observe": Change(
        "metric",
        ("governance", "metrics", "observe", "{id}", "--value", "3", "--observed-at", "2026-12-01"),
        lambda record: len(record.observations) == 1,
        evidentia.cli.governance,
    ),
    "governance workflow advance": Change(
        "workflow",
        ("governance", "workflow", "advance", "{id}", "--step", "0", "--new-status", "approved", "--actor", "me"),
        lambda record: record.steps[0].status == "approved",
        evidentia.cli.governance,
    ),
    "retention extend": Change(
        "retention",
        ("retention", "extend", "{id}", "--new-lock-until", "2099-01-01"),
        lambda record: record.lock_until == date(2099, 1, 1),
        evidentia.cli.retention,
    ),
    "retention transition": Change(
        "retention",
        ("retention", "transition", "{id}", "--new-stage", "preserved"),
        lambda record: record.lifecycle_stage == "preserved",
        evidentia.cli.retention,
    ),
    "ai-gov update": Change(
        "system",
        ("ai-gov", "update", "{id}", "--owner", "me"),
        lambda record: record.owner == "me",
    ),
    "ai-gov retire": Change(
        "system",
        ("ai-gov", "retire", "{id}"),
        lambda record: record.deployment_status == "retired",
    ),
    "ai-gov categorize-fips": Change(
        "system",
        ("ai-gov", "categorize-fips", "{id}", "-c", "low", "-i", "low", "-a", "low"),
        lambda record: record.fips_199_categorization is not None,
    ),
    "ai-gov set-omb-impact": Change(
        "system",
        ("ai-gov", "set-omb-impact", "{id}", "--category", "neither"),
        lambda record: record.omb_impact == "neither",
    ),
    "ai-gov set-high-impact": Change(
        "system",
        ("ai-gov", "set-high-impact", "{id}", "--determination", "not_assessed"),
        lambda record: record.omb_high_impact.determination == "not_assessed",
    ),
    "ai-gov set-practice": Change(
        "system",
        ("ai-gov", "set-practice", "{id}", "--practice", "human_training", "--status", "implemented"),
        lambda record: len(record.omb_high_impact.practices) == 1,
    ),
    "ai-gov acquisition set-phase": Change(
        "acquisition",
        ("ai-gov", "acquisition", "set-phase", "{id}", "--phase", "solicitation_development", "--status", "complete"),
        lambda record: len(record.phases) == 1,
    ),
}


@pytest.fixture(autouse=True)
def _separate_stores(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    for name, store in STORES.items():
        monkeypatch.setenv(store.variable, str(tmp_path / "stores" / name))
    monkeypatch.setenv("EVIDENTIA_CHALLENGE_STORE_DIR", str(tmp_path / "stores" / "challenge"))


class _OtherWriter:
    """Changes a record in a thread of its own once the first writer has read it."""

    def __init__(self, store: Store, record: str) -> None:
        self._store, self._record = store, record
        self._thread: threading.Thread | None = None

    def comes(self) -> None:
        if self._thread is not None or threading.current_thread().name == OTHER:
            return
        self._thread = threading.Thread(target=self._change, name=OTHER)
        self._thread.start()
        # Without the lock it is done long before the first writer goes on.
        self._thread.join(0.3)

    def _change(self) -> None:
        with locked_store(self._store.folder(), timeout_seconds=30):
            record = self._store.load(self._record)
            setattr(record, self._store.field, OTHER)
            self._store.save(record)

    def is_done(self) -> None:
        assert self._thread is not None, "the change never read the record"
        self._thread.join(60)
        assert not self._thread.is_alive()


def _watch(change: Change, record: str, monkeypatch: pytest.MonkeyPatch) -> _OtherWriter:
    other = _OtherWriter(STORES[change.store], record)
    place, name = {
        "system": (AIRegistryStore, "load"),
        "acquisition": (AIAcquisitionStore, "load"),
    }.get(change.store, (change.module, f"load_{change.store}_by_id"))
    original = getattr(place, name)

    def load(*args: Any, **kwargs: Any) -> Any:
        found = original(*args, **kwargs)
        other.comes()
        return found

    monkeypatch.setattr(place, name, load)
    return other


def _send(client: TestClient, change: Change, record: str, part: str) -> Any:
    method, path, body = change.call
    if callable(body):
        body = body(STORES[change.store].load(record))
    return client.request(method, path.format(id=record, part=part), json=body)


@pytest.mark.parametrize("name", API)
def test_a_change_through_the_api_keeps_the_other_one(
    name: str, api_client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    change = API[name]
    record, part = CREATE[change.store]()
    # The body of a PUT is made before the other writer comes.
    request = change.call[2]
    if callable(request):
        change = Change(
            change.store, (*change.call[:2], request(STORES[change.store].load(record))), change.done, change.module
        )
    other = _watch(change, record, monkeypatch)

    answer = _send(api_client, change, record, part)
    assert answer.status_code == 200, answer.text
    other.is_done()

    stored = STORES[change.store].load(record)
    assert change.done(stored)
    assert getattr(stored, STORES[change.store].field) == OTHER


@pytest.mark.parametrize("name", CLI)
def test_a_change_on_the_command_line_keeps_the_other_one(name: str, monkeypatch: pytest.MonkeyPatch) -> None:
    change = CLI[name]
    record, part = CREATE[change.store]()
    other = _watch(change, record, monkeypatch)

    result = CliRunner().invoke(app, [word.format(id=record, part=part) for word in change.call])
    assert result.exit_code == 0, result.output
    other.is_done()

    stored = STORES[change.store].load(record)
    assert change.done(stored)
    assert getattr(stored, STORES[change.store].field) == OTHER


def test_requests_at_the_same_time_keep_every_milestone(api_client: TestClient) -> None:
    record, _ = _poam()

    def add(number: int) -> int:
        body = {"target_date": "2027-04-01", "description": f"Step {number}"}
        return api_client.post(f"/api/poam/items/{record}/milestones", json=body).status_code

    with ThreadPoolExecutor(8) as pool:
        assert set(pool.map(add, range(16))) == {200}

    poam = load_poam_by_id(record)
    assert poam is not None
    assert {m.description for m in poam.poam_milestones} == {
        "Automate the accounts",
        *(f"Step {number}" for number in range(16)),
    }


# ── a lock that somebody else holds ───────────────────────────────


@pytest.fixture
def busy(monkeypatch: pytest.MonkeyPatch) -> Any:
    """Hold the lock of a store in another thread, and shorten the wait for it."""
    monkeypatch.setattr("evidentia_core.record_files.LOCK_TIMEOUT_SECONDS", 0.1)
    threads = []
    release = threading.Event()

    def hold(folder: Path) -> None:
        held = threading.Event()

        def lock() -> None:
            with FileLock(folder / LOCK_FILE_NAME):
                held.set()
                release.wait(60)

        threads.append(threading.Thread(target=lock))
        threads[-1].start()
        assert held.wait(30)

    yield hold
    release.set()
    for thread in threads:
        thread.join()


def _content(folder: Path) -> dict[str, bytes]:
    return {path.name: path.read_bytes() for path in folder.glob("*.json")}


@pytest.mark.parametrize("name", API)
def test_the_api_answers_503_while_the_store_is_locked(name: str, api_client: TestClient, busy: Any) -> None:
    change = API[name]
    record, part = CREATE[change.store]()
    folder = STORES[change.store].folder()
    before = _content(folder)
    busy(folder)

    answer = _send(api_client, change, record, part)

    assert answer.status_code == 503, answer.text
    detail = answer.json()["detail"]
    assert detail["error"] == "store_locked"
    assert "Nothing in it was changed" in detail["message"]
    assert str(folder.parent) not in answer.text
    assert _content(folder) == before


CREATED = {
    "/api/poam/items": ("poam", lambda: _gap()),
    "/api/tprm/vendors": (
        "vendor",
        _new_vendor,
    ),
    "/api/model-risk/models": (
        "model",
        lambda: ModelInventory(
            name="New", purpose="p", methodology="ml", tier="tier_1", owner="o", vendor_or_internal="internal"
        ),
    ),
    "/api/governance/metrics": (
        "metric",
        lambda: Metric(name="New", description="d", kind="kri", direction="higher_is_worse", unit="count"),
    ),
    "/api/governance/workflows": (
        "workflow",
        lambda: Workflow(name="New", description="d", initiator="owner@example.com"),
    ),
    "/api/governance/challenges": (
        "challenge",
        lambda: EffectiveChallenge(
            subject_model_id="a" * 32,
            challenge_topic="Assumptions",
            challenge_substance="Why this one?",
            challenger_email="challenger@example.com",
            challenger_role="Validator",
            challenge_date=date(2026, 12, 1),
        ),
    ),
    "/api/retention": ("retention", lambda: {"classification": "generic"}),
    "/api/ai-gov/register": (
        "system",
        lambda: {"descriptor": {"name": "New", "purpose": "p"}, "provider": "p", "owner": "o"},
    ),
    "/api/ai-gov/acquisitions": ("acquisition", lambda: {"name": "New"}),
}


@pytest.mark.parametrize("path", CREATED)
def test_a_new_record_waits_for_the_lock_as_well(path: str, api_client: TestClient, tmp_path: Path, busy: Any) -> None:
    store, make = CREATED[path]
    folder = tmp_path / "stores" / store
    busy(folder)
    body = make()
    if not isinstance(body, dict):
        body = body.model_dump(mode="json")

    answer = api_client.post(path, json=body)

    assert (answer.status_code, answer.json()["detail"]["error"]) == (503, "store_locked"), answer.text
    assert _content(folder) == {}
    documented = api_client.get("/api/openapi.json").json()["paths"][path]["post"]["responses"]
    assert "``error: store_locked``" in documented["503"]["description"]


@pytest.mark.parametrize("name", CLI)
def test_a_command_ends_with_an_error_while_the_store_is_locked(name: str, busy: Any) -> None:
    change = CLI[name]
    record, part = CREATE[change.store]()
    folder = STORES[change.store].folder()
    before = _content(folder)
    busy(folder)

    result = CliRunner().invoke(app, [word.format(id=record, part=part) for word in change.call])

    assert result.exit_code == 1, result.output
    assert "Nothing in it was changed" in result.stderr
    assert "Traceback" not in result.output
    assert _content(folder) == before


# ── an edit that a person makes ───────────────────────────────────


@pytest.mark.parametrize("kind", ["vendor", "model"])
def test_an_editor_does_not_hold_the_lock_and_does_not_win_silently(
    kind: str, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """The editor is open for minutes, so the check comes when it closes."""
    record, _ = CREATE[kind]()
    module = evidentia.cli.tprm if kind == "vendor" else evidentia.cli.model_risk
    group = ("tprm", "vendor") if kind == "vendor" else ("model-risk", "model")
    monkeypatch.setattr(tempfile, "tempdir", str(tmp_path))

    def edit(command: list[str], check: bool) -> None:
        path = Path(command[-1])
        path.write_text(path.read_text(encoding="utf-8").replace("Example", "Edited"), encoding="utf-8")
        other = _OtherWriter(STORES[kind], record)
        other.comes()
        other.is_done()

    monkeypatch.setattr(module, "resolve_editor_or_exit", lambda: ["editor"])
    monkeypatch.setattr(module.subprocess, "run", edit)

    result = CliRunner().invoke(app, [*group, "edit", record, "--editor"])

    stored = STORES[kind].load(record)
    assert getattr(stored, STORES[kind].field) == OTHER and stored.name.startswith("Example")
    assert result.exit_code == 1, result.output
    assert "changed while the editor was open" in " ".join(result.output.split())
    # The work of the person is still there, and the message says where.
    (kept,) = tmp_path.glob("*.yaml")
    assert "Edited" in kept.read_text(encoding="utf-8")
    assert str(kept) in result.output


# ── what the lock leaves behind ───────────────────────────────────


def test_the_lock_file_is_in_no_listing(api_client: TestClient) -> None:
    _poam()
    folder = STORES["poam"].folder()

    assert (folder / LOCK_FILE_NAME).is_file()
    assert sorted(path.suffix for path in folder.iterdir()) == [".json", ".lock"]
    assert api_client.get("/api/poam/items").json()["total"] == 1
    listing = CliRunner().invoke(app, ["poam", "calendar", "--json"])
    assert json.loads(listing.stdout)["unreadable_records"] == 0
    assert evidentia_core.poam_store.list_poams()[0].control_id == "AC-2"
