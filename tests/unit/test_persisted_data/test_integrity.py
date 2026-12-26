"""Hashes, version chains, locks and keys from a release hold with the current code."""

from __future__ import annotations

import hashlib
from datetime import date
from pathlib import Path

import pytest
import yaml
from evidentia_core.evidence_store import (
    EvidenceWORMViolation,
    get_evidence_store_dir,
    list_lineage,
    list_lineages,
    load_evidence_version,
    save_evidence,
)
from evidentia_core.evidence_store_worm import fetch_from_worm
from evidentia_core.gap_store import list_reports, load_report_by_key, save_report
from evidentia_core.models.evidence import EvidenceArtifact
from evidentia_core.release_cadence._identity import verify_parent
from evidentia_core.retention.worm import LocalFilesystemWORM, WORMBackendError

from ._pack import INVENTORY, copy_store, expected, files, local_client, readers

every_release = pytest.mark.parametrize("version", INVENTORY["releases"])


def _chains(data: Path) -> list[list[EvidenceArtifact]]:
    """The versions of every lineage, those of the tenant included."""
    stores = [get_evidence_store_dir(data, tenant=tenant) for tenant in (None, readers.TENANT)]
    return [list_lineage(lineage, store) for store in stores for lineage in list_lineages(store)]


@every_release
def test_evidence_hashes_match_the_content(version: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    data = copy_store(version, "evidence_store", tmp_path)
    # One artifact is a file; the release stored its path relative to this folder.
    monkeypatch.chdir(data.parent / "files")
    hashed = [artifact for chain in _chains(data) for artifact in chain if artifact.content_hash]
    stored = [artifact.content_hash for artifact in hashed]

    assert [artifact.compute_hash() for artifact in hashed] == stored
    assert len(stored) == 5
    assert sum(artifact.content is None for artifact in hashed) == 1


@every_release
def test_evidence_versions_form_a_chain(version: str, tmp_path: Path) -> None:
    chains = _chains(copy_store(version, "evidence_store", tmp_path))

    assert max(len(chain) for chain in chains) == 3
    for chain in chains:
        assert [artifact.version for artifact in chain] == list(range(1, len(chain) + 1))
        assert [artifact.predecessor_id for artifact in chain] == [None, *(artifact.id for artifact in chain[:-1])]
        assert {artifact.effective_lineage_id for artifact in chain} == {chain[0].id}


@every_release
def test_a_stored_version_cannot_be_overwritten(version: str, tmp_path: Path) -> None:
    data = copy_store(version, "evidence_store", tmp_path)
    before = files(data)
    lineage, versions = max(expected(version, "evidence_store")["single_tenant"].items(), key=lambda item: len(item[1]))
    artifact = load_evidence_version(lineage, 1, data)
    assert artifact is not None

    with pytest.raises(EvidenceWORMViolation) as refused:
        save_evidence(artifact.model_copy(update={"title": "Changed"}), data)

    assert refused.value.next_version == len(versions) + 1
    assert files(data) == before


@every_release
def test_worm_copies_match_the_store(version: str, tmp_path: Path) -> None:
    mirror = copy_store(version, "evidence_worm_mirror", tmp_path)
    store = copy_store(version, "evidence_store", tmp_path)
    backend = LocalFilesystemWORM(mirror)
    copies = sorted(path.stem for path in mirror.glob("*.bin"))
    assert len(copies) == 2

    for copy in copies:
        lineage, number = copy.split("_v")
        assert backend.get(copy) == (store / lineage / f"v{number}.json").read_bytes()
        assert fetch_from_worm(lineage, int(number), backend) == load_evidence_version(lineage, int(number), store)


@every_release
def test_a_locked_worm_copy_stays_locked(version: str, tmp_path: Path) -> None:
    mirror = copy_store(version, "evidence_worm_mirror", tmp_path)
    before = files(mirror)
    backend = LocalFilesystemWORM(mirror)
    held, unheld = sorted(path.stem for path in mirror.glob("*.bin"))
    assert backend.get_metadata(held).lock_until == date(2033, 8, 17)

    with pytest.raises(WORMBackendError, match="legal hold"):
        backend.delete(held, today=date(2040, 1, 1))
    with pytest.raises(WORMBackendError, match="shortening"):
        backend.extend_retention(held, date(2033, 8, 16))
    with pytest.raises(WORMBackendError, match="only EXPIRED records"):
        backend.delete(unheld, today=date(2040, 1, 1))

    assert files(mirror) == before


def test_a_release_observation_belongs_to_its_publication() -> None:
    records = expected("0.13.3", "release_cadence")["records"].values()
    (publication,) = [row for row in records if row["content"]["record_kind"] == "release_publication"]
    (observation,) = [row for row in records if row["content"]["record_kind"] == "release_source_observation"]

    verify_parent(observation, publication)


def test_a_catalog_folder_has_the_hash_of_its_file(tmp_path: Path) -> None:
    data = copy_store("0.13.3", "user_catalogs", tmp_path)
    manifest = yaml.safe_load((data / "frameworks.yaml").read_text(encoding="utf-8"))
    catalogs = [data / entry["path"] for entry in manifest["frameworks"]]

    assert len(catalogs) > 1
    assert [hashlib.sha256(path.read_bytes()).hexdigest() for path in catalogs] == [
        path.parent.name for path in catalogs
    ]


@every_release
def test_a_gap_report_keeps_its_key(version: str, tmp_path: Path) -> None:
    """The next analysis of the same inventory has to replace the stored report."""
    data = copy_store(version, "gap_store", tmp_path)
    paths = sorted(list_reports(data))
    assert len(paths) == 2

    for path in paths:
        report = load_report_by_key(path.stem, data)
        assert report is not None
        assert save_report(report, data).name == path.name


@every_release
def test_a_repeated_registration_finds_the_first_one(
    version: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The stored hash of a request has to match when a client sends it again."""
    data = copy_store(version, "ai_registry_idempotency", tmp_path)
    monkeypatch.setenv("EVIDENTIA_AI_REGISTRY_DIR", str(data))
    before = files(data)
    body = {
        "descriptor": {"name": "Example short request", "purpose": "An invented system."},
        "provider": "Example Corp",
        "owner": "owner@example.com",
    }
    headers = {"X-Idempotency-Key": "example-key-1"}

    with local_client() as client:
        again = client.post("/api/ai-gov/register", headers=headers, json=body)
        other = client.post("/api/ai-gov/register", headers=headers, json=body | {"owner": "other@example.com"})

    first = expected(version, "ai_registry_idempotency")["entries"]["example-key-1"]
    assert (again.status_code, again.json()["idempotent_replay"]) == (200, True)
    assert again.json()["system_id"] == first["system_id"]
    assert other.status_code == 409
    assert files(data) == before
