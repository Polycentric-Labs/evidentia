"""Access to the stores that released versions wrote, tests/fixtures/persisted_data."""

from __future__ import annotations

import importlib.util
import json
import shutil
from pathlib import Path
from types import ModuleType
from typing import Any

import pytest
import yaml
from evidentia_core._python_support import missing_release
from evidentia_core.record_files import LOCK_FILE_NAME
from fastapi.testclient import TestClient

ROOT = Path(__file__).resolve().parents[3]
PACK = ROOT / "tests" / "fixtures" / "persisted_data"
INVENTORY: dict[str, Any] = json.loads((PACK / "inventory.json").read_text(encoding="utf-8"))
STORES: dict[str, dict[str, Any]] = {entry["store"]: entry for entry in INVENTORY["stores"]}

# Every store that has to have a fixture, as (version, store).
RECORDINGS = [
    (version, store)
    for version in INVENTORY["releases"]
    for store, entry in STORES.items()
    if version not in entry.get("without_fixture", {})
]


def _load_readers() -> ModuleType:
    spec = importlib.util.spec_from_file_location("persisted_data_readers", PACK / "generate" / "readers.py")
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


# The functions that recorded expected.json, so both sides answer the same question.
readers = _load_readers()


# The commands that read these files convert OCSF, and its library has no release for every Python yet.
NEED_OCSF = ("findings_file", "ocsf_bundle_file")


def copy_store(version: str, store: str, target: Path) -> Path:
    """Copy one recorded store and return its data directory."""
    if store in NEED_OCSF and (reason := missing_release("py-ocsf-models")):
        pytest.skip(reason)
    shutil.copytree(PACK / version / store, target / store)
    return target / store / "data"


def expected(version: str, store: str) -> Any:
    """What the release itself read back from the store."""
    return json.loads((PACK / version / store / "expected.json").read_text(encoding="utf-8"))


def files(folder: Path) -> dict[str, bytes]:
    """Every file below a folder with its bytes, apart from the empty lock file of a store."""
    found = {path.relative_to(folder).as_posix(): path.read_bytes() for path in folder.rglob("*") if path.is_file()}
    assert found.pop(LOCK_FILE_NAME, b"") == b""
    return found


EMPTY = (None, False, "", [], {})


def without_new_empty_fields(current: Any, recorded: Any) -> Any:
    """Leave out a field that the release did not know, as long as it is empty.

    A loader may fill in the default of a field that a later version added.
    """
    if isinstance(current, dict) and isinstance(recorded, dict):
        return {
            key: without_new_empty_fields(value, recorded.get(key))
            for key, value in current.items()
            if key in recorded or value not in EMPTY
        }
    if isinstance(current, list) and isinstance(recorded, list) and len(current) == len(recorded):
        return [without_new_empty_fields(*pair) for pair in zip(current, recorded, strict=True)]
    return current


def add_field(path: Path, name: str, value: Any) -> None:
    """Add a field to a JSON or YAML file; ``a.b`` puts ``b`` into the mapping ``a``.

    A file with a list of records gets it in the first record, a JSONL file in the last line.
    """
    *lines, text = (
        path.read_text(encoding="utf-8").splitlines() if path.suffix == ".jsonl" else [path.read_text("utf-8")]
    )
    document = yaml.safe_load(text)
    target = document[0] if isinstance(document, list) else document
    *parents, field = name.split(".")
    for parent in parents:
        target = target[parent]
    target[field] = value
    text = yaml.safe_dump(document, allow_unicode=True) if path.suffix == ".yaml" else json.dumps(document)
    path.write_text("\n".join([*lines, text]), encoding="utf-8")


def local_client(**options: Any) -> TestClient:
    """A client on the same machine, as the console is. These tests are not about who may call."""
    from evidentia_api.app import create_app

    return TestClient(
        create_app(loopback_role="admin"), base_url="http://127.0.0.1:8000", client=("127.0.0.1", 50000), **options
    )
