"""How a collector states whether its run read everything."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import get_args

import pytest
from evidentia_collectors._run_record import RunRecord
from evidentia_collectors.incident_clock._contracts import IncidentClockManifest
from evidentia_collectors.registries._contracts import RegistryManifest
from evidentia_collectors.retention._contracts import COLLECTOR_ID as RETENTION_COLLECTOR_ID
from evidentia_collectors.retention._contracts import _StrictManifest
from evidentia_collectors.scap._contracts import ScapCollectionManifest
from evidentia_collectors.validation import validation_for
from evidentia_core.audit.provenance import CollectionManifest
from evidentia_core.oscal import collection_runs
from pydantic import ValidationError

_PUBLISHED_KEYS = {
    "run_id",
    "collector_id",
    "collector_version",
    "collection_started_at",
    "collection_finished_at",
    "source_system_ids",
    "filters_applied",
    "coverage_counts",
    "total_findings",
    "is_complete",
    "incomplete_reason",
    "empty_categories",
    "warnings",
    "errors",
    "evidentia_version",
}


def _manifest(record: RunRecord, collector_id: str = "okta-scan") -> CollectionManifest:
    return CollectionManifest(
        run_id="01ARZ3NDEKTSV4RRFFQ69G5FAV",
        collector_id=collector_id,
        collector_version="0.13.0",
        collection_started_at=datetime(2026, 9, 30, tzinfo=UTC),
        **record.manifest_fields(collector_id),
    )


def test_a_run_with_nothing_missed_is_complete_and_says_no_limit_was_reached() -> None:
    manifest = _manifest(RunRecord())

    assert manifest.is_complete is True
    assert manifest.incomplete_reason is None
    assert manifest.truncated is False
    assert manifest.truncated_by == []
    assert manifest.validation == validation_for("okta-scan")


def test_an_error_makes_the_run_incomplete_without_calling_it_truncated() -> None:
    record = RunRecord()
    record.error("users: HTTP 500")

    manifest = _manifest(record)

    assert manifest.is_complete is False
    assert manifest.incomplete_reason == "users: HTTP 500"
    assert manifest.errors == ["users: HTTP 500"]
    assert manifest.truncated is False


def test_a_limit_makes_the_run_incomplete_and_names_the_limit() -> None:
    record = RunRecord()
    record.truncated("max_users", "users: stopped at max_users=2, the source has more")

    manifest = _manifest(record)

    assert manifest.is_complete is False
    assert manifest.incomplete_reason == "users: stopped at max_users=2, the source has more"
    assert manifest.truncated is True
    assert manifest.truncated_by == ["max_users"]
    assert manifest.errors == []


def test_reasons_keep_their_order_and_repeats_are_recorded_once() -> None:
    record = RunRecord()
    record.error("policies: HTTP 403")
    record.truncated("max_users", "inventory stopped early")
    record.truncated("max_users", "inventory stopped early")
    record.error("policies: HTTP 403")
    record.truncated("max_pages", "events stopped early")

    manifest = _manifest(record)

    assert manifest.incomplete_reason == "policies: HTTP 403; inventory stopped early; events stopped early"
    assert manifest.truncated_by == ["max_users", "max_pages"]
    assert manifest.errors == ["policies: HTTP 403"]


@pytest.mark.parametrize(
    ("read", "more", "cut_short"),
    [(1, True, False), (2, False, False), (2, True, True), (3, False, True), (3, True, True)],
)
def test_reading_exactly_the_limit_only_counts_when_the_source_has_more(read: int, more: bool, cut_short: bool) -> None:
    record = RunRecord()

    assert record.reached("max_users", 2, read, more=more, what="users") is cut_short

    manifest = _manifest(record)
    assert manifest.is_complete is not cut_short
    assert manifest.truncated_by == (["max_users"] if cut_short else [])
    reason = "users: stopped at max_users=2, the source has more"
    assert manifest.incomplete_reason == (reason if cut_short else None)


@pytest.mark.parametrize("reported", [None, "9", True, 3, 2])
def test_a_reported_total_the_run_covered_changes_nothing(reported: object) -> None:
    record = RunRecord()
    record.expect(reported, 3, "vendors")

    assert _manifest(record).is_complete is True


def test_a_reported_total_above_what_was_read_is_an_error() -> None:
    record = RunRecord()
    record.expect(9, 3, "vendors")

    manifest = _manifest(record)
    assert manifest.is_complete is False
    assert manifest.errors == ["vendors: read 3 of 9 that the source reports"]


def test_a_warning_does_not_make_the_run_incomplete() -> None:
    record = RunRecord()
    record.warn("the account id is unknown")

    manifest = _manifest(record)

    assert manifest.is_complete is True
    assert manifest.warnings == ["the account id is unknown"]


def test_a_collector_without_a_validation_entry_cannot_write_a_manifest() -> None:
    with pytest.raises(LookupError, match="unlisted"):
        RunRecord().manifest_fields("unlisted")


@pytest.mark.parametrize("model", [IncidentClockManifest, RegistryManifest, _StrictManifest])
def test_closed_results_keep_the_manifest_keys_they_published(model: type[CollectionManifest]) -> None:
    """The console's parsers for these results refuse a key they do not know."""
    assert issubclass(model, CollectionManifest)
    assert set(model.model_fields) == _PUBLISHED_KEYS
    for mode in ("validation", "serialization"):
        assert set(model.model_json_schema(mode=mode)["properties"]) == _PUBLISHED_KEYS


def test_the_export_knows_every_record_that_has_no_place_for_a_limit() -> None:
    """It calls any other record without ``truncated`` one whose completeness is not recorded."""
    assert set(ScapCollectionManifest.model_fields) == _PUBLISHED_KEYS
    closed = {
        RETENTION_COLLECTOR_ID,
        *(
            collector_id
            for model in (IncidentClockManifest, RegistryManifest, ScapCollectionManifest)
            for collector_id in get_args(model.model_fields["collector_id"].annotation)
        ),
    }
    assert closed == collection_runs._SILENT_ABOUT_LIMITS


@pytest.mark.parametrize("key", ["truncated", "truncated_by", "validation"])
def test_a_closed_manifest_refuses_the_run_record_keys(key: str) -> None:
    fields = {
        "run_id": "01ARZ3NDEKTSV4RRFFQ69G5FAV",
        "collector_id": "storage-retention-scan",
        "collector_version": "0.13.0",
        "collection_started_at": datetime(2026, 9, 30, 8, 0, 0, tzinfo=UTC),
        "collection_finished_at": datetime(2026, 9, 30, 8, 0, 4, tzinfo=UTC),
        "source_system_ids": [],
        "filters_applied": {"provider": "s3"},
        "coverage_counts": [],
        "total_findings": 0,
        "is_complete": True,
        "incomplete_reason": None,
        "empty_categories": [],
        "warnings": [],
        "errors": [],
        "evidentia_version": "0.13.0",
    }
    closed = _StrictManifest.model_validate(fields)

    assert (closed.truncated, list(closed.truncated_by), closed.validation) == (None, [], None)
    with pytest.raises(ValidationError, match="extra_forbidden"):
        _StrictManifest.model_validate({**fields, key: None})
