"""What reading does with a field that this version does not know, as ``inventory.json`` says."""

from __future__ import annotations

import json
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
import yaml

from ._pack import INVENTORY, STORES, add_field, copy_store, files, readers

LATEST = INVENTORY["releases"][-1]
FIELD = "field_of_a_later_version"

# The messages of these stores are fixed codes, so that they do not repeat what a file contains.
CODES = {
    "release_cadence": "record_invalid",
    "user_catalogs": "catalog_manifest_invalid",
    "incident_clock_profiles": "profile_configuration_invalid",
    "enterprise_retention_profiles": "profile_configuration_invalid",
    "dlp_export_file": "invalid_field",
}


def _read(store: str, data: Path) -> tuple[Any, str]:
    """The reader's answer and the message of its error."""
    try:
        return readers.read(store, data), ""
    except Exception as error:
        return None, str(error)


FILES = [(store, name, entry) for store in STORES for name, entry in STORES[store]["files"].items()]


@pytest.mark.parametrize(
    ("store", "name", "field", "value"),
    [
        *((store, name, FIELD, 1) for store, name, _ in FILES),
        # No version of Evidentia numbers a file like this. Somebody else did, so an upgrade would not help.
        *((store, name, "schema_version", "v1") for store, name, entry in FILES if entry["version_field"] is None),
    ],
)
def test_reading_a_file_with_an_unknown_field(
    store: str, name: str, field: str, value: int | str, tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    data = copy_store(LATEST, store, tmp_path)
    recorded = readers.read(store, data)
    path = min(data.glob(name))
    add_field(path, field, value)
    changed = files(data)

    answer, error = _read(store, data)

    reaction = STORES[store]["files"][name]["unknown_field"]
    if reaction == "refused":
        assert field in error or CODES.get(store, field) in error
    elif reaction == "skipped":
        assert answer != recorded and field not in json.dumps(answer)
        assert any(path.name in message and field in message for message in caplog.messages)
    elif reaction == "ignored":
        assert (answer, error) == (recorded, "")
    else:
        assert reaction == "kept"
        assert field in json.dumps(answer)
    assert "Upgrade Evidentia" not in error + caplog.text
    assert files(data) == changed, "reading changed the store"


@pytest.mark.parametrize(("field", "value", "reason"), [(FIELD, 1, FIELD), ("schema_version", 2, "Upgrade Evidentia")])
@pytest.mark.parametrize("framework", ["example-techniques", "example-vulnerabilities", "example-obligations"])
def test_a_catalog_of_another_kind_refuses_what_it_does_not_know(
    framework: str, field: str, value: int, reason: str, tmp_path: Path
) -> None:
    data = copy_store(LATEST, "user_catalogs", tmp_path)
    manifest = yaml.safe_load((data / "frameworks.yaml").read_text(encoding="utf-8"))
    (path,) = (data / entry["path"] for entry in manifest["frameworks"] if entry["id"] == framework)
    add_field(path, field, value)

    _, error = _read("user_catalogs", data)

    assert field in error and reason in error


def _lists() -> dict[str, Callable[[Path], list[Any]]]:
    from evidentia_core.ai_governance.acquisition_store import AIAcquisitionStore
    from evidentia_core.ai_governance.registry_store import AIRegistryStore
    from evidentia_core.effective_challenge_store import list_challenges
    from evidentia_core.evidence_store import iter_artifacts
    from evidentia_core.metric_store import list_metrics
    from evidentia_core.model_risk_store import list_models
    from evidentia_core.poam_store import list_poams
    from evidentia_core.retention_metadata_store import list_retention
    from evidentia_core.vendor_store import list_vendors
    from evidentia_core.workflow_store import list_workflows

    return {
        "poam_store": list_poams,
        "vendor_store": list_vendors,
        "model_store": list_models,
        "challenge_store": lambda data: list_challenges(override=data),
        "workflow_store": lambda data: list_workflows(override=data),
        "metric_store": lambda data: list_metrics(override=data),
        "retention_store": lambda data: list_retention(override=data),
        "ai_registry": lambda data: AIRegistryStore(data).list_all(),
        "ai_acquisition": lambda data: AIAcquisitionStore(data).list_all(),
        "evidence_store": lambda data: list(iter_artifacts(data)),
    }


@pytest.mark.parametrize("store", _lists())
def test_a_list_leaves_out_a_refused_record_with_a_warning(
    store: str, tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    records = _lists()[store]
    data = copy_store(LATEST, store, tmp_path)
    recorded = records(data)
    path = min(data.glob("**/*.json"))
    add_field(path, FIELD, 1)

    remaining = records(data)

    assert len(remaining) == len(recorded) - 1
    assert all(record in recorded for record in remaining)
    assert [path.name in message and FIELD in message for message in caplog.messages] == [True]
