"""One file per record, whatever spelling of the ID a caller or an earlier version used."""

from __future__ import annotations

import json
import os
import sys
from collections.abc import Callable
from dataclasses import dataclass
from datetime import date
from pathlib import Path
from typing import Any

import pytest
from evidentia_core import (
    effective_challenge_store,
    metric_store,
    model_risk_store,
    poam_store,
    record_files,
    retention_metadata_store,
    vendor_store,
    workflow_store,
)
from evidentia_core.ai_governance import AIAcquisition, AISystemDescriptor, AISystemRegistryEntry, classify
from evidentia_core.ai_governance.acquisition_store import AIAcquisitionStore
from evidentia_core.ai_governance.registry_store import AIRegistryStore
from evidentia_core.governance import EffectiveChallenge, Metric, Workflow
from evidentia_core.models.gap import ControlGap
from evidentia_core.models.model_risk import ModelInventory
from evidentia_core.models.tprm import Vendor
from evidentia_core.record_files import LOCK_FILE_NAME, StoreListing
from evidentia_core.retention.metadata import RetentionMetadata
from evidentia_core.schema_version import NewerFormatError, newer_format_refusal

ID = "0a1b2c3d-1111-4222-8333-444455556666"
SPELLINGS = {
    "braces": "{" + ID + "}",
    "upper case": ID.upper(),
    "no hyphens": ID.replace("-", ""),
    "urn": f"urn:uuid:{ID}",
}
# A file name on Windows has no colon, so no earlier version could write such a file there.
OLD_NAMES = [
    pytest.param(name, marks=pytest.mark.skipif(sys.platform == "win32", reason="no file name on Windows"))
    if ":" in text
    else name
    for name, text in SPELLINGS.items()
]


@dataclass(frozen=True)
class Store:
    """The functions of one store, bound to a folder, and a field to tell two records apart."""

    make: Callable[..., Any]
    field: str
    save: Callable[[Any, Path], Path]
    load: Callable[[str, Path], Any]
    read: Callable[[Path], StoreListing[Any]]
    everything: Callable[[Path], list[Any]]
    delete: Callable[[str, Path], bool]


def _gap(**fields: Any) -> ControlGap:
    return ControlGap(
        **{
            "framework": "example",
            "control_id": "EX-1",
            "control_title": "Title",
            "control_description": "Text",
            "gap_severity": "high",
            "implementation_status": "missing",
            "gap_description": "Text",
            "remediation_guidance": "Text",
            "implementation_effort": "medium",
        }
        | fields
    )


def _vendor(**fields: Any) -> Vendor:
    return Vendor(
        **{
            "name": "Vendor",
            "type": "saas",
            "criticality_tier": "high",
            "relationship_owner": "owner@example.com",
            "contract_start_date": date(2026, 1, 1),
            "residual_risk_score": 4,
        }
        | fields
    )


def _model(**fields: Any) -> ModelInventory:
    return ModelInventory(
        **{
            "name": "Model",
            "purpose": "Text",
            "methodology": "ml",
            "tier": "tier_1",
            "owner": "owner@example.com",
            "vendor_or_internal": "internal",
        }
        | fields
    )


def _challenge(**fields: Any) -> EffectiveChallenge:
    return EffectiveChallenge(
        **{
            "subject_model_id": ID,
            "challenge_topic": "Topic",
            "challenge_substance": "Text",
            "challenger_email": "owner@example.com",
            "challenger_role": "Validator",
            "challenge_date": date(2026, 1, 1),
        }
        | fields
    )


def _metric(**fields: Any) -> Metric:
    return Metric(
        **{"name": "Metric", "description": "Text", "kind": "kri", "direction": "higher_is_worse", "unit": "count"}
        | fields
    )


def _workflow(**fields: Any) -> Workflow:
    return Workflow(**{"name": "Workflow", "description": "Text", "initiator": "owner@example.com"} | fields)


def _retention(**fields: Any) -> RetentionMetadata:
    return RetentionMetadata(**{"classification": "generic", "retention_period_days": 30} | fields)


def _by_keyword(module: Any, name: str, listing: str, read: str) -> dict[str, Any]:
    return {
        "save": lambda record, folder: getattr(module, f"save_{name}")(record, override=folder),
        "load": lambda key, folder: getattr(module, f"load_{name}_by_id")(key, override=folder),
        "read": lambda folder: getattr(module, read)(override=folder),
        "everything": lambda folder: getattr(module, listing)(override=folder),
        "delete": lambda key, folder: getattr(module, f"delete_{name}")(key, override=folder),
    }


# The stores whose ID check once gave back the text as it came. The vendor store lost that in 0.9.
STORES = {
    "vendor": Store(
        _vendor,
        "notes",
        vendor_store.save_vendor,
        vendor_store.load_vendor_by_id,
        vendor_store.read_vendors,
        vendor_store.list_vendors,
        vendor_store.delete_vendor,
    ),
    "model": Store(
        _model,
        "notes",
        model_risk_store.save_model,
        model_risk_store.load_model_by_id,
        model_risk_store.read_models,
        model_risk_store.list_models,
        model_risk_store.delete_model,
    ),
    "challenge": Store(
        _challenge,
        "response",
        **_by_keyword(effective_challenge_store, "challenge", "list_challenges", "read_challenges"),
    ),
    "metric": Store(_metric, "notes", **_by_keyword(metric_store, "metric", "list_metrics", "read_metrics")),
    "workflow": Store(
        _workflow, "subject", **_by_keyword(workflow_store, "workflow", "list_workflows", "read_workflows")
    ),
    "retention": Store(
        _retention,
        "notes",
        **_by_keyword(retention_metadata_store, "retention", "list_retention", "read_retention"),
    ),
}


@pytest.fixture(params=STORES)
def store(request: pytest.FixtureRequest) -> Store:
    return STORES[request.param]


def _records(folder: Path) -> list[str]:
    return sorted(path.name for path in folder.glob("*.json"))


def _old_file(store: Store, folder: Path, name: str, **fields: Any) -> Path:
    """A record as a version wrote it that took the text of the ID as the file name."""
    record = store.make(id=name, **fields)
    path = folder / f"{name}.json"
    folder.mkdir(parents=True, exist_ok=True)
    path.write_text(record.model_dump_json(indent=2), encoding="utf-8")
    return path


# ── new files ─────────────────────────────────────────────────────


@pytest.mark.parametrize("spelling", SPELLINGS)
def test_a_new_file_has_the_canonical_name(spelling: str, store: Store, tmp_path: Path) -> None:
    record = store.make(id=SPELLINGS[spelling])

    path = store.save(record, tmp_path)

    assert path.name == f"{ID}.json"
    assert record.id == ID
    assert json.loads(path.read_text(encoding="utf-8"))["id"] == ID
    for text in (ID, *SPELLINGS.values()):
        assert store.load(text, tmp_path).id == ID


def test_every_spelling_is_the_same_record(store: Store, tmp_path: Path) -> None:
    for text in (ID, *SPELLINGS.values()):
        store.save(store.make(id=text, **{store.field: text}), tmp_path)

    assert _records(tmp_path) == [f"{ID}.json"]
    (record,) = store.everything(tmp_path)
    assert getattr(record, store.field) == SPELLINGS["urn"]


# ── files with an old name ────────────────────────────────────────


@pytest.mark.parametrize("spelling", OLD_NAMES)
def test_a_file_with_an_old_name_is_found_and_updated_in_place(spelling: str, store: Store, tmp_path: Path) -> None:
    old = SPELLINGS[spelling]
    path = _old_file(store, tmp_path, old)

    for text in (ID, *SPELLINGS.values()):
        assert store.load(text, tmp_path).id == old
    assert [record.id for record in store.everything(tmp_path)] == [old]

    record = store.load(ID, tmp_path)
    setattr(record, store.field, "changed")
    assert store.save(record, tmp_path) == path

    assert _records(tmp_path) == [path.name]
    # Another record may refer to this one by the text of its ID.
    assert store.load(ID, tmp_path).id == old
    assert getattr(store.load(ID, tmp_path), store.field) == "changed"


@pytest.mark.parametrize("spelling", OLD_NAMES)
def test_a_file_with_an_old_name_can_be_deleted(spelling: str, store: Store, tmp_path: Path) -> None:
    _old_file(store, tmp_path, SPELLINGS[spelling])
    assert store.delete(ID, tmp_path)
    assert _records(tmp_path) == []
    assert not store.delete(ID, tmp_path)


@pytest.mark.parametrize("newest", ["old name", "canonical name"])
def test_a_record_that_exists_twice_counts_once(newest: str, store: Store, tmp_path: Path) -> None:
    """The one that was saved last is the record. The other file stays until the record is deleted."""
    times = {
        "old name": "2026-01-01T00:00:00Z",
        "canonical name": "2026-01-01T00:00:00Z",
        newest: "2026-02-01T00:00:00Z",
    }
    paths = {
        "old name": _old_file(
            store, tmp_path, SPELLINGS["braces"], updated_at=times["old name"], **{store.field: "old name"}
        ),
        "canonical name": _old_file(
            store, tmp_path, ID, updated_at=times["canonical name"], **{store.field: "canonical name"}
        ),
    }
    other = next(path for name, path in paths.items() if name != newest)
    before = other.read_bytes()

    assert [getattr(record, store.field) for record in store.everything(tmp_path)] == [newest]
    record = store.load(ID, tmp_path)
    assert getattr(record, store.field) == newest

    setattr(record, store.field, "changed")
    assert store.save(record, tmp_path) == paths[newest]
    assert other.read_bytes() == before
    assert [getattr(record, store.field) for record in store.everything(tmp_path)] == ["changed"]

    assert store.delete(SPELLINGS["urn"], tmp_path)
    assert _records(tmp_path) == []


@pytest.mark.parametrize("damaged", [ID, SPELLINGS["braces"]], ids=["canonical name", "old name"])
@pytest.mark.parametrize("content", [b"{", b"\xff", b""], ids=["damaged", "no text", "empty"])
def test_two_copies_and_one_is_damaged(
    content: bytes, damaged: str, store: Store, tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    """The good one is the record for a load and a save, as it is for a listing. The other one stays as it is."""
    good, bad = (_old_file(store, tmp_path, name) for name in sorted((ID, SPELLINGS["braces"]), key=damaged.__eq__))
    bad.write_bytes(content)

    record = store.load(ID, tmp_path)

    assert record.id == good.stem
    assert "Skipping malformed" in caplog.text and bad.name in caplog.text
    listing = store.read(tmp_path)
    assert ([entry.id for entry in listing.records], listing.unreadable) == ([good.stem], [bad.name])
    setattr(record, store.field, "changed")
    assert store.save(record, tmp_path) == good
    assert getattr(store.load(ID, tmp_path), store.field) == "changed"
    assert bad.read_bytes() == content

    assert store.delete(ID, tmp_path)
    assert _records(tmp_path) == []


def test_a_record_without_a_good_copy_cannot_be_loaded(store: Store, tmp_path: Path) -> None:
    for name in (ID, SPELLINGS["braces"]):
        _old_file(store, tmp_path, name).write_text("{", encoding="utf-8")
        with pytest.raises(ValueError):
            store.load(ID, tmp_path)


def test_a_newer_copy_stops_a_load(store: Store, tmp_path: Path) -> None:
    """A later version wrote it, so it is the later record, and the older copy would pass for the current one."""
    _old_file(store, tmp_path, ID)
    newer = _old_file(store, tmp_path, SPELLINGS["braces"])
    newer.write_text(json.dumps({"schema_version": 99}), encoding="utf-8")
    with pytest.raises(ValueError) as caught:
        store.load(ID, tmp_path)
    assert newer_format_refusal(caught.value) is not None


def test_a_newer_copy_stops_a_save(store: Store, tmp_path: Path) -> None:
    newer = _old_file(store, tmp_path, SPELLINGS["braces"])
    newer.write_text(json.dumps({"schema_version": 99}), encoding="utf-8")
    with pytest.raises(NewerFormatError):
        store.save(store.make(id=ID), tmp_path)
    assert _records(tmp_path) == [newer.name]


# ── how often the folder is searched ──────────────────────────────


@pytest.fixture
def searches(monkeypatch: pytest.MonkeyPatch) -> list[Path]:
    """The folders whose names were read. That takes longer the more records there are."""
    seen: list[Path] = []
    original = os.listdir

    def listdir(path: Any = ".") -> list[str]:
        seen.append(Path(path))
        return original(path)

    monkeypatch.setattr(record_files.os, "listdir", listdir)
    return seen


def test_each_step_searches_the_folder_once(store: Store, tmp_path: Path, searches: list[Path]) -> None:
    """A store that may have files with old names has to look for them, but not again and again."""
    record = store.make(id=ID)
    for step in (
        lambda: store.save(record, tmp_path),
        lambda: store.load(ID, tmp_path),
        lambda: store.save(record, tmp_path),
        lambda: store.delete(ID, tmp_path),
        lambda: store.delete(ID, tmp_path),
    ):
        searches.clear()
        step()
        assert searches == [tmp_path]


def test_a_store_without_old_names_is_not_searched(tmp_path: Path, searches: list[Path]) -> None:
    """These three used the canonical name from the start, so the ID gives the file."""
    poam = _gap()
    poam_store.create_poam(poam, tmp_path)
    poam_store.create_poam(poam, tmp_path)
    poam_store.update_poam(poam, tmp_path)
    poam_store.save_poam(poam, tmp_path)
    assert poam_store.load_poam_by_id(poam.id, tmp_path) == poam
    assert poam_store.delete_poam(poam.id, tmp_path)
    assert not poam_store.delete_poam(poam.id, tmp_path)
    assert poam_store.load_poam_by_id(poam.id, tmp_path) is None

    for name in ("system", "acquisition"):
        store = _ai_store(name, tmp_path)
        key = _save_ai(name, tmp_path).stem
        assert store.load(key) is not None
        assert store.delete(key)
        assert store.load(key) is None

    assert searches == []


# ── a listing that is not complete ────────────────────────────────


def _ai_store(name: str, folder: Path) -> AIRegistryStore | AIAcquisitionStore:
    return AIRegistryStore(folder) if name == "system" else AIAcquisitionStore(folder)


def _save_ai(name: str, folder: Path) -> Path:
    if name == "acquisition":
        return AIAcquisitionStore(folder).save(AIAcquisition(name="Purchase"))
    descriptor = AISystemDescriptor(name="System", purpose="Text")
    return AIRegistryStore(folder).save(
        AISystemRegistryEntry(
            descriptor=descriptor, classification=classify(descriptor), provider="p", owner="owner@example.com"
        )
    )


LISTINGS: dict[str, tuple[Callable[[Path], Path], Callable[[Path], StoreListing[Any]], Callable[[Path], list[Any]]]] = {
    **{name: (lambda folder, s=s: s.save(s.make(), folder), s.read, s.everything) for name, s in STORES.items()},  # type: ignore[misc]
    "poam": (lambda folder: poam_store.save_poam(_gap(), folder), poam_store.read_poams, poam_store.list_poams),
    **{
        name: (  # type: ignore[misc]
            lambda folder, n=name: _save_ai(n, folder),
            lambda folder, n=name: _ai_store(n, folder).read_all(),
            lambda folder, n=name: _ai_store(n, folder).list_all(),
        )
        for name in ("system", "acquisition")
    },
}


@pytest.mark.parametrize("name", LISTINGS)
def test_a_listing_names_the_files_that_it_left_out(
    name: str, tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    save, read, everything = LISTINGS[name]
    save(tmp_path)
    save(tmp_path)
    (tmp_path / "damaged.json").write_text("{", encoding="utf-8")
    (tmp_path / "a-list.json").write_text("[]", encoding="utf-8")
    (tmp_path / "notes.txt").write_text("no record", encoding="utf-8")
    assert (tmp_path / LOCK_FILE_NAME).is_file()

    listing = read(tmp_path)

    assert len(listing.records) == 2
    assert listing.unreadable == ["a-list.json", "damaged.json"]
    assert everything(tmp_path) == listing.records
    assert "Skipping malformed" in caplog.text and "damaged.json" in caplog.text


@pytest.mark.parametrize("name", LISTINGS)
def test_a_listing_of_nothing_is_complete(name: str, tmp_path: Path) -> None:
    folder = tmp_path / "missing"
    assert LISTINGS[name][1](folder) == StoreListing([], [])
    assert not folder.exists()


def test_the_registry_does_not_list_the_keys_of_the_api(tmp_path: Path) -> None:
    (tmp_path / "_idempotency.json").write_text("{}", encoding="utf-8")
    assert AIRegistryStore(tmp_path).read_all() == StoreListing([], [])


def test_a_file_that_is_deleted_during_the_listing_is_not_damaged(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    first, second = sorted(vendor_store.save_vendor(_vendor(), tmp_path) for _ in range(2))
    original = Path.read_text

    def read_text(path: Path, *args: Any, **kwargs: Any) -> str:
        if path == second:
            path.unlink(missing_ok=True)
        return original(path, *args, **kwargs)

    monkeypatch.setattr(Path, "read_text", read_text)
    listing = vendor_store.read_vendors(tmp_path)
    assert ([record.id for record in listing.records], listing.unreadable) == ([first.stem], [])
