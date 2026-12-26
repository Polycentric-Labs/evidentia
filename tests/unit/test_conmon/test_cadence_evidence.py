"""``read_cadence_evidence``: dates from the evidence store, and what it had to leave out."""

from __future__ import annotations

import json
from datetime import UTC, date, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from evidentia_core.conmon import CADENCE_SLUG_METADATA_KEY, read_cadence_evidence
from evidentia_core.evidence_store import load_evidence_version, save_evidence
from evidentia_core.models.evidence import EvidenceArtifact, EvidenceType

WEEKLY = "pci-dss-11-6-1-weekly"
MONTHLY = "nist-800-53-rev5-ca7"
START = datetime(2026, 6, 1, 12, tzinfo=UTC)
AS_OF = date(2026, 6, 30)


@pytest.fixture()
def store(tmp_path: Path) -> Path:
    return tmp_path / "store"


def _save(store: Path, collected: datetime = START, **metadata: Any) -> Path:
    artifact = EvidenceArtifact.model_validate(
        {
            "title": f"scan {collected.isoformat()}",
            "evidence_type": EvidenceType.TEST_RESULT,
            "source_system": "nessus",
            "collected_by": "test-runner@example.com",
            "collected_at": collected,
            "content": {"ok": True},
            "metadata": metadata,
        }
    )
    return save_evidence(artifact, evidence_store_dir=store)


def _rewrite(record: Path, **changes: Any) -> str:
    """Change a stored file behind the back of the store and return its name in it."""
    content = json.loads(record.read_text(encoding="utf-8"))
    record.write_text(json.dumps({**content, **changes}), encoding="utf-8")
    return f"{record.parent.name}/{record.name}"


def test_the_store_dates_what_the_state_file_does_not(store: Path) -> None:
    _save(store, cadence_slug=WEEKLY)
    _save(store, START + timedelta(days=7), cadence_slug=WEEKLY)
    _save(store, cadence_slug=MONTHLY)
    recorded = {MONTHLY: date(2026, 5, 1)}
    evidence = read_cadence_evidence(store, recorded, as_of=AS_OF)
    assert evidence.anchors == {WEEKLY: date(2026, 6, 8), MONTHLY: date(2026, 5, 1)}
    assert [a.metadata[CADENCE_SLUG_METADATA_KEY] for a in evidence.artifacts].count(WEEKLY) == 2
    assert evidence.left_out_slugs == []
    assert evidence.unreadable_files == []
    assert recorded == {MONTHLY: date(2026, 5, 1)}


def test_an_empty_or_missing_store_leaves_nothing_out(store: Path) -> None:
    evidence = read_cadence_evidence(store, {WEEKLY: AS_OF}, as_of=AS_OF)
    assert (evidence.anchors, evidence.left_out_slugs, evidence.unreadable_files) == ({WEEKLY: AS_OF}, [], [])


@pytest.mark.parametrize(
    ("collected", "metadata"),
    [
        pytest.param(START, {"collection_complete": False}, id="incomplete-run"),
        pytest.param(START, {"timestamp_source": "collection_time"}, id="import-clock"),
        pytest.param(START + timedelta(days=30), {}, id="dated-after-as-of"),
    ],
)
def test_a_cadence_whose_evidence_does_not_count_is_named(
    store: Path, collected: datetime, metadata: dict[str, Any]
) -> None:
    _save(store, collected, cadence_slug=WEEKLY, **metadata)
    evidence = read_cadence_evidence(store, {}, as_of=AS_OF)
    assert evidence.anchors == {}
    assert evidence.left_out_slugs == [WEEKLY]
    # A date from the state file or from another record settles it.
    assert read_cadence_evidence(store, {WEEKLY: AS_OF}, as_of=AS_OF).left_out_slugs == []
    _save(store, cadence_slug=WEEKLY)
    assert read_cadence_evidence(store, {}, as_of=AS_OF).left_out_slugs == []


def test_evidence_that_belongs_to_no_cadence_is_not_left_out(store: Path) -> None:
    _save(store)
    _save(store, cadence_slug=None)
    _save(store, cadence_slug="")
    assert read_cadence_evidence(store, {}, as_of=AS_OF).left_out_slugs == []


@pytest.mark.parametrize("link", [7, [WEEKLY, MONTHLY], {"slug": WEEKLY}])
def test_a_link_that_is_not_text_is_named(store: Path, link: object) -> None:
    _save(store, cadence_slug=link)
    assert read_cadence_evidence(store, {}, as_of=AS_OF).left_out_slugs == [str(link)]


def test_an_intact_record_of_a_later_release_names_its_cadence(store: Path) -> None:
    name = _rewrite(_save(store, cadence_slug=WEEKLY), field_of_a_later_release=1)
    evidence = read_cadence_evidence(store, {}, as_of=AS_OF)
    assert evidence.unreadable_files == [name]
    assert evidence.left_out_slugs == [WEEKLY]
    # It names the cadence, but its date is not taken on trust.
    assert evidence.anchors == {}


@pytest.mark.parametrize("content", ["", "{", "[]", "{}", '{"metadata": 1}', '{"metadata": {"cadence_slug": 7}}'])
def test_a_damaged_record_names_only_its_file(store: Path, content: str) -> None:
    record = _save(store, cadence_slug=WEEKLY)
    record.write_text(content, encoding="utf-8")
    evidence = read_cadence_evidence(store, {}, as_of=AS_OF)
    assert evidence.unreadable_files == [f"{record.parent.name}/v1.json"]
    assert evidence.left_out_slugs == []


def test_an_older_version_does_not_pass_for_an_unreadable_correction(store: Path) -> None:
    lineage = _save(store, cadence_slug=WEEKLY).parent
    first = load_evidence_version(lineage.name, 1, store)
    assert first is not None
    correction = save_evidence(first.new_version(collected_at=START - timedelta(days=9)), evidence_store_dir=store)
    correction.write_text("{", encoding="utf-8")
    evidence = read_cadence_evidence(store, {}, as_of=AS_OF)
    assert evidence.anchors == {WEEKLY: START.date()}
    assert evidence.unreadable_files == [f"{lineage.name}/v2.json"]


def test_the_default_day_is_today_in_utc(store: Path) -> None:
    now = datetime.now(UTC)
    _save(store, now, cadence_slug=WEEKLY)
    _save(store, now + timedelta(days=2), cadence_slug=MONTHLY)
    evidence = read_cadence_evidence(store, {})
    assert evidence.anchors == {WEEKLY: now.date()}
    assert evidence.left_out_slugs == [MONTHLY]
