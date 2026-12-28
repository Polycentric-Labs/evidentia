"""What the evidence store says about a cadence, and what could not be read or used."""

from __future__ import annotations

import json
from dataclasses import dataclass
from datetime import UTC, date, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from evidentia_core.conmon import (
    CADENCE_SLUG_METADATA_KEY,
    SeriesEvidence,
    read_cadence_evidence,
    read_series_evidence,
)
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


def _versions(store: Path, *metadata: dict[str, Any], collected: tuple[datetime, ...] = ()) -> str:
    """Save one record with a version per entry of ``metadata``, dated by ``collected``, and return its lineage."""
    dates = collected or (START,) * len(metadata)
    lineage = _save(store, dates[0], **metadata[0]).parent.name
    current = load_evidence_version(lineage, 1, store)
    assert current is not None
    for changed, when in zip(metadata[1:], dates[1:], strict=True):
        current = current.new_version(metadata=changed, collected_at=when)
        save_evidence(current, evidence_store_dir=store)
    return lineage


@pytest.mark.parametrize("newest", [{}, {"cadence_slug": None}, {"cadence_slug": ""}])
def test_a_record_that_lost_its_link_no_longer_dates_the_cadence(store: Path, newest: dict[str, Any]) -> None:
    _versions(store, {"cadence_slug": WEEKLY}, newest)
    evidence = read_cadence_evidence(store, {}, as_of=AS_OF)
    assert evidence.anchors == {}
    assert evidence.artifacts == []
    # Without its name here, the cadence would be missing from the check without a word.
    assert evidence.left_out_slugs == [WEEKLY]
    assert evidence.unreadable_files == []
    assert read_cadence_evidence(store, {WEEKLY: AS_OF}, as_of=AS_OF).left_out_slugs == []


def test_a_lost_link_shows_in_an_older_version_that_does_not_load(store: Path) -> None:
    lineage = _versions(store, {"cadence_slug": WEEKLY}, {})
    _rewrite(store / lineage / "v1.json", field_of_a_later_release=1)
    assert read_cadence_evidence(store, {}, as_of=AS_OF).left_out_slugs == [WEEKLY]


def test_a_record_that_moved_dates_only_its_new_cadence(store: Path) -> None:
    """Whoever corrects a wrong link must not see the former cadence in every later check."""
    _versions(store, {"cadence_slug": WEEKLY}, {"cadence_slug": MONTHLY})
    evidence = read_cadence_evidence(store, {}, as_of=AS_OF)
    assert evidence.anchors == {MONTHLY: START.date()}
    assert evidence.left_out_slugs == []


def test_the_default_day_is_today_in_utc(store: Path) -> None:
    now = datetime.now(UTC)
    _save(store, now, cadence_slug=WEEKLY)
    _save(store, now + timedelta(days=2), cadence_slug=MONTHLY)
    evidence = read_cadence_evidence(store, {})
    assert evidence.anchors == {WEEKLY: now.date()}
    assert evidence.left_out_slugs == [MONTHLY]


# read_series_evidence

DAMAGED = "{"
WITHOUT_A_LINK: dict[str, Any] = {}


@dataclass(frozen=True)
class Unreadable:
    """A version that does not load.

    ``shows`` is the metadata that its JSON still shows, or the text of a file
    without intact JSON.
    """

    shows: object


def _lineage(store: Path, *older: dict[str, Any] | Unreadable, head: object) -> str:
    """Save a lineage whose current version cannot be read, and return the name of that file.

    ``older`` holds the metadata of each version that loads, and an
    ``Unreadable`` for each one that does not. ``head`` is what the current
    version shows.
    """
    versions = [*older, Unreadable(head)]
    metadata = [{} if isinstance(version, Unreadable) else version for version in versions]
    records = [_save(store, **metadata[0])]
    current = load_evidence_version(records[0].parent.name, 1, store)
    assert current is not None
    for changed in metadata[1:]:
        current = current.new_version(metadata=changed)
        records.append(save_evidence(current, evidence_store_dir=store))
    for record, version in zip(records, versions, strict=True):
        if not isinstance(version, Unreadable):
            continue
        if isinstance(version.shows, dict):
            _rewrite(record, metadata=version.shows, field_of_a_later_release=1)
        else:
            record.write_text(str(version.shows), encoding="utf-8")
    return f"{records[-1].parent.name}/{records[-1].name}"


def _read_june(store: Path, slug: str = WEEKLY) -> SeriesEvidence:
    return read_series_evidence(store, slug, window_start=START, window_end=START + timedelta(days=29))


def test_a_series_reads_its_own_cadence_inside_the_window(store: Path) -> None:
    for days in (-1, 0, 7, 29, 30):
        _save(store, START + timedelta(days=days), cadence_slug=WEEKLY)
    _save(store, cadence_slug=MONTHLY)
    _save(store)
    evidence = _read_june(store)
    dates = sorted(artifact.collected_at for artifact in evidence.artifacts)
    assert dates == [START + timedelta(days=days) for days in (0, 7, 29)]
    assert evidence.unreadable_files == []


def test_a_series_reads_a_window_without_a_time_zone_as_utc(store: Path) -> None:
    _save(store, cadence_slug=WEEKLY)
    day = START.replace(tzinfo=None)
    assert len(read_series_evidence(store, WEEKLY, window_start=day, window_end=day).artifacts) == 1


def test_a_series_from_a_missing_store_has_no_evidence(store: Path) -> None:
    assert _read_june(store) == SeriesEvidence(artifacts=[], unreadable_files=[])


@pytest.mark.parametrize(
    ("older", "head"),
    [
        pytest.param([{"cadence_slug": WEEKLY}], DAMAGED, id="older-version-is-linked"),
        pytest.param([{"cadence_slug": WEEKLY}], {"cadence_slug": MONTHLY}, id="older-version-is-linked-head-is-not"),
        pytest.param([{"cadence_slug": WEEKLY}, {"cadence_slug": MONTHLY}], DAMAGED, id="one-older-version-is-linked"),
        pytest.param([], {"cadence_slug": WEEKLY}, id="intact-json-names-it"),
        pytest.param([{"cadence_slug": MONTHLY}], {"cadence_slug": WEEKLY}, id="only-the-intact-json-names-it"),
        pytest.param([], DAMAGED, id="damaged-file"),
        pytest.param([], "{}", id="json-without-metadata"),
        pytest.param([], {"cadence_slug": [WEEKLY, MONTHLY]}, id="link-of-another-kind"),
        pytest.param([WITHOUT_A_LINK], DAMAGED, id="older-version-names-no-cadence"),
        pytest.param(
            [Unreadable({"cadence_slug": WEEKLY})], {"cadence_slug": MONTHLY}, id="moved-away-both-unreadable"
        ),
        pytest.param([Unreadable({"cadence_slug": WEEKLY})], WITHOUT_A_LINK, id="link-removed-both-unreadable"),
        pytest.param(
            [{"cadence_slug": MONTHLY}, Unreadable({"cadence_slug": WEEKLY})], DAMAGED, id="only-the-second-names-it"
        ),
        pytest.param(
            [WITHOUT_A_LINK, Unreadable({"cadence_slug": WEEKLY})],
            {"cadence_slug": MONTHLY},
            id="only-the-second-names-it-head-names-another",
        ),
        pytest.param(
            [WITHOUT_A_LINK, Unreadable({"cadence_slug": WEEKLY})],
            WITHOUT_A_LINK,
            id="only-the-second-names-it-head-names-none",
        ),
        pytest.param([Unreadable(DAMAGED)], DAMAGED, id="every-version-is-damaged"),
        pytest.param([Unreadable(WITHOUT_A_LINK)], DAMAGED, id="unreadable-older-version-names-no-cadence"),
    ],
)
def test_an_unreadable_record_that_may_belong_to_the_cadence_is_named(
    store: Path, older: list[dict[str, Any] | Unreadable], head: object
) -> None:
    name = _lineage(store, *older, head=head)
    assert _read_june(store).unreadable_files == [name]


@pytest.mark.parametrize(
    ("older", "head"),
    [
        pytest.param([], {"cadence_slug": MONTHLY}, id="intact-json-names-another"),
        pytest.param([{"cadence_slug": MONTHLY}], {"cadence_slug": MONTHLY}, id="everything-names-another"),
        pytest.param([{"cadence_slug": MONTHLY}], DAMAGED, id="older-version-names-another"),
        pytest.param([], WITHOUT_A_LINK, id="intact-json-names-none"),
        pytest.param([], {"cadence_slug": None}, id="intact-json-has-an-empty-link"),
        pytest.param([{"cadence_slug": MONTHLY}], WITHOUT_A_LINK, id="intact-json-names-none-any-more"),
        pytest.param([Unreadable({"cadence_slug": MONTHLY})], DAMAGED, id="unreadable-older-version-names-another"),
        pytest.param(
            [WITHOUT_A_LINK, Unreadable({"cadence_slug": MONTHLY})], DAMAGED, id="only-the-second-names-another"
        ),
        pytest.param([Unreadable(DAMAGED)], {"cadence_slug": MONTHLY}, id="damaged-older-version-head-names-another"),
        pytest.param([Unreadable(DAMAGED)], WITHOUT_A_LINK, id="damaged-older-version-head-names-none"),
        pytest.param([{"cadence_slug": MONTHLY}, Unreadable(DAMAGED)], DAMAGED, id="the-last-two-are-damaged"),
    ],
)
def test_an_unreadable_record_that_belongs_elsewhere_is_not_named(
    store: Path, older: list[dict[str, Any] | Unreadable], head: object
) -> None:
    _lineage(store, *older, head=head)
    assert _read_june(store).unreadable_files == []


def test_a_lineage_that_cannot_be_listed_may_belong_to_every_cadence(
    store: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    lineage = _save(store, cadence_slug=MONTHLY).parent
    iterdir = Path.iterdir

    def refuse(self: Path) -> Any:
        if self.name == lineage.name:
            raise PermissionError(13, "Permission denied")
        return iterdir(self)

    monkeypatch.setattr(Path, "iterdir", refuse)
    assert _read_june(store).unreadable_files == [f"{lineage.name}/"]


def test_the_older_version_stays_an_observation_of_the_series(store: Path) -> None:
    name = _lineage(store, {"cadence_slug": WEEKLY}, head=DAMAGED)
    evidence = _read_june(store)
    assert [artifact.version for artifact in evidence.artifacts] == [1]
    assert evidence.unreadable_files == [name]


def test_an_unreadable_record_counts_whatever_its_date_is(store: Path) -> None:
    """The date in a file that does not load is not taken on trust."""
    record = _save(store, START - timedelta(days=300), cadence_slug=WEEKLY)
    name = _rewrite(record, field_of_a_later_release=1)
    assert _read_june(store).unreadable_files == [name]


def test_a_damaged_version_that_was_replaced_does_not_matter(store: Path) -> None:
    lineage = _save(store, cadence_slug=WEEKLY).parent
    first = load_evidence_version(lineage.name, 1, store)
    assert first is not None
    save_evidence(first.new_version(), evidence_store_dir=store)
    (lineage / "v1.json").write_text(DAMAGED, encoding="utf-8")
    evidence = _read_june(store)
    assert [artifact.version for artifact in evidence.artifacts] == [2]
    assert evidence.unreadable_files == []


@pytest.mark.parametrize("newest", [{}, {"cadence_slug": MONTHLY}], ids=["lost", "moved"])
def test_a_series_does_not_count_a_record_by_a_link_that_is_gone(store: Path, newest: dict[str, Any]) -> None:
    _versions(store, {"cadence_slug": WEEKLY}, newest)
    assert _read_june(store).artifacts == []


def test_a_series_does_not_count_a_record_by_a_date_that_was_corrected(store: Path) -> None:
    link = {"cadence_slug": WEEKLY}
    _versions(store, link, link, collected=(START, START - timedelta(days=9)))
    assert _read_june(store).artifacts == []
