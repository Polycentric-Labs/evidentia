"""An alert counts as sent for each channel by itself."""

from __future__ import annotations

import json
from datetime import UTC, date, datetime, timedelta
from pathlib import Path

import pytest
from evidentia_core.audit import EventAction
from evidentia_core.conmon import AlertDeduper, CycleAttentionState, CycleObservation, get_cadence, make_alert_handler
from evidentia_core.conmon.alerting import AlertDedupEntry

SLUG = "nist-800-53-rev5-ca7"
NOW = datetime(2026, 12, 1, 12, tzinfo=UTC)


class Channel:
    def __init__(self, name: str, *, works: bool = True) -> None:
        self.name = name
        self.works = works
        self.tried = 0

    def dispatch(self, obs: CycleObservation) -> None:
        self.tried += 1
        if not self.works:
            raise RuntimeError("no answer")


@pytest.fixture
def overdue() -> CycleObservation:
    cadence = get_cadence(SLUG)
    assert cadence is not None
    return CycleObservation(cadence, date(2025, 1, 1), date(2025, 2, 1), CycleAttentionState.OVERDUE, -300)


@pytest.fixture
def file(tmp_path: Path) -> Path:
    return tmp_path / "dedup.json"


@pytest.fixture
def deduper(file: Path) -> AlertDeduper:
    return AlertDeduper.from_hours(file, 24)


@pytest.mark.parametrize("order", [("mail", "webhook"), ("webhook", "mail")])
def test_a_channel_that_failed_is_tried_again(
    deduper: AlertDeduper, overdue: CycleObservation, order: tuple[str, str]
) -> None:
    channels = {"mail": Channel("mail"), "webhook": Channel("webhook", works=False)}
    handler = make_alert_handler([channels[name] for name in order], deduper)

    handler(overdue)
    handler(overdue)
    assert (channels["mail"].tried, channels["webhook"].tried) == (1, 2)

    channels["webhook"].works = True
    handler(overdue)
    handler(overdue)
    assert (channels["mail"].tried, channels["webhook"].tried) == (1, 3)


def test_the_file_names_only_the_channels_that_delivered(
    deduper: AlertDeduper, overdue: CycleObservation, file: Path
) -> None:
    make_alert_handler([Channel("mail"), Channel("webhook", works=False)], deduper)(overdue)

    assert list(json.loads(file.read_text(encoding="utf-8"))) == [f"{SLUG}|overdue|mail"]


def test_a_new_channel_hears_about_a_cycle_that_another_one_reported(
    deduper: AlertDeduper, overdue: CycleObservation
) -> None:
    make_alert_handler([Channel("mail")], deduper)(overdue)
    added = Channel("webhook")

    make_alert_handler([Channel("mail"), added], deduper)(overdue)

    assert added.tried == 1


def test_two_channels_with_one_name_count_as_sent_when_both_delivered(
    deduper: AlertDeduper, overdue: CycleObservation
) -> None:
    broken, working = Channel("webhook", works=False), Channel("webhook")
    handler = make_alert_handler([working, broken], deduper)

    handler(overdue)
    broken.works = True
    handler(overdue)
    handler(overdue)

    assert broken.tried == 2


def test_the_log_names_the_channel_that_was_left_out(
    deduper: AlertDeduper, overdue: CycleObservation, caplog: pytest.LogCaptureFixture
) -> None:
    handler = make_alert_handler([Channel("mail"), Channel("webhook", works=False)], deduper)
    handler(overdue)
    caplog.clear()

    with caplog.at_level("INFO", logger="evidentia_core.conmon.alerting"):
        handler(overdue)

    records = [getattr(record, "ecs_record", {}) for record in caplog.records]
    left_out = [r for r in records if r.get("event", {}).get("action") == EventAction.CONMON_ALERT_SUPPRESSED.value]
    assert [record["evidentia"]["channel"] for record in left_out] == ["mail"]


class TestFilesOfEarlierVersions:
    """They have one entry for a cadence and a state, whatever the channel."""

    @pytest.fixture(autouse=True)
    def earlier(self, file: Path) -> None:
        file.write_text(json.dumps({f"{SLUG}|overdue": NOW.isoformat()}), encoding="utf-8")

    @pytest.mark.parametrize(("hours", "suppressed"), [(23, True), (25, False)])
    def test_an_entry_stands_for_every_channel(
        self, deduper: AlertDeduper, overdue: CycleObservation, hours: int, suppressed: bool
    ) -> None:
        later = NOW + timedelta(hours=hours)

        assert deduper.should_suppress(overdue, now=later, channel="mail") is suppressed
        assert deduper.should_suppress(overdue, now=later, channel="webhook") is suppressed
        assert deduper.should_suppress(overdue, now=later) is suppressed

    def test_an_entry_stays_while_it_counts(self, deduper: AlertDeduper, overdue: CycleObservation, file: Path) -> None:
        later = NOW + timedelta(hours=1)

        deduper.mark_dispatched(overdue, now=later, channel="mail")

        assert json.loads(file.read_text(encoding="utf-8")) == {
            f"{SLUG}|overdue": NOW.isoformat(),
            f"{SLUG}|overdue|mail": later.isoformat(),
        }
        assert deduper.should_suppress(overdue, now=later, channel="webhook")

    def test_an_entry_gives_way_to_the_ones_of_the_channels_afterwards(
        self, deduper: AlertDeduper, overdue: CycleObservation, file: Path
    ) -> None:
        later = NOW + timedelta(hours=30)

        deduper.mark_dispatched(overdue, now=later, channel="mail")

        assert json.loads(file.read_text(encoding="utf-8")) == {f"{SLUG}|overdue|mail": later.isoformat()}
        assert deduper.should_suppress(overdue, now=later, channel="mail")
        assert not deduper.should_suppress(overdue, now=later, channel="webhook")

    def test_the_listing_says_that_the_channel_is_not_known(self, deduper: AlertDeduper) -> None:
        assert deduper.read_entries().entries == [AlertDedupEntry(SLUG, "overdue", None, NOW)]


def test_an_alert_that_is_marked_without_a_channel_stands_for_every_channel(
    deduper: AlertDeduper, overdue: CycleObservation
) -> None:
    deduper.mark_dispatched(overdue, now=NOW)

    assert deduper.should_suppress(overdue, now=NOW)
    assert deduper.should_suppress(overdue, now=NOW, channel="mail")


@pytest.mark.parametrize("name", [None, "mail"])
def test_without_a_window_every_poll_alerts(overdue: CycleObservation, file: Path, name: str | None) -> None:
    deduper = AlertDeduper.from_hours(file, 0)

    deduper.mark_dispatched(overdue, now=NOW, channel=name)

    assert [entry.channel for entry in deduper.read_entries().entries] == [name]
    assert not deduper.should_suppress(overdue, now=NOW, channel="mail")


def test_asking_without_a_channel_finds_the_alert_of_any_channel(
    deduper: AlertDeduper, overdue: CycleObservation
) -> None:
    deduper.mark_dispatched(overdue, now=NOW, channel="mail")

    assert deduper.should_suppress(overdue, now=NOW)
    assert not deduper.should_suppress(overdue, now=NOW + timedelta(hours=25))


def test_the_listing_has_a_line_for_each_channel(deduper: AlertDeduper, overdue: CycleObservation) -> None:
    later = NOW + timedelta(minutes=5)
    deduper.mark_dispatched(overdue, now=NOW, channel="mail")
    deduper.mark_dispatched(overdue, now=later, channel="team|webhook")

    assert deduper.read_entries().entries == [
        AlertDedupEntry(SLUG, "overdue", "team|webhook", later),
        AlertDedupEntry(SLUG, "overdue", "mail", NOW),
    ]
    assert deduper.list_entries() == [(SLUG, "overdue", later), (SLUG, "overdue", NOW)]


DAMAGED = {
    "cut off": b'{"nist-800-53-rev5-ca7|overdue": "2026-12-0',
    "a list": b'["nist-800-53-rev5-ca7|overdue"]',
    "not text": b"\xff\xfe\x00{",
}


@pytest.mark.parametrize("content", DAMAGED.values(), ids=DAMAGED)
def test_reading_the_list_leaves_a_damaged_file_as_it_is(deduper: AlertDeduper, file: Path, content: bytes) -> None:
    file.write_bytes(content)

    listing = deduper.read_entries()

    assert (listing.entries, listing.file_unreadable) == ([], True)
    assert deduper.list_entries() == []
    assert [(path.name, path.read_bytes()) for path in file.parent.iterdir()] == [(file.name, content)]


@pytest.mark.parametrize("content", DAMAGED.values(), ids=DAMAGED)
def test_an_alert_still_goes_out_and_the_damaged_file_is_kept_aside(
    deduper: AlertDeduper, overdue: CycleObservation, file: Path, content: bytes
) -> None:
    file.write_bytes(content)
    channel = Channel("mail")

    make_alert_handler([channel], deduper)(overdue)

    assert channel.tried == 1
    [aside] = file.parent.glob(f"{file.name}.corrupt-*")
    assert aside.read_bytes() == content
    assert list(json.loads(file.read_text(encoding="utf-8"))) == [f"{SLUG}|overdue|mail"]


def test_the_listing_counts_the_entries_that_it_cannot_read(deduper: AlertDeduper, file: Path) -> None:
    entries = {f"{SLUG}|overdue|mail": NOW.isoformat(), f"{SLUG}|due_soon": "yesterday", "no-state": NOW.isoformat()}
    file.write_text(json.dumps({**entries, f"{SLUG}|other": 5}), encoding="utf-8")

    listing = deduper.read_entries()

    assert [entry.channel for entry in listing.entries] == ["mail"]
    assert (listing.unreadable_records, listing.file_unreadable) == (3, False)


def test_a_missing_file_is_an_empty_list(deduper: AlertDeduper) -> None:
    listing = deduper.read_entries()

    assert (listing.entries, listing.unreadable_records, listing.file_unreadable) == ([], 0, False)
