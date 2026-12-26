"""An Assessment Results document says whether its evidence is all of it.

The exporter takes the run records (``CollectionManifest``) of the findings it
embeds. A partial collection must never read like a whole one, and findings
that came without a run record must never read like complete ones.
"""

from __future__ import annotations

import base64
import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest
from evidentia_core.audit.provenance import CollectionContext, CollectionManifest
from evidentia_core.gap_analyzer import export_report
from evidentia_core.models.common import Severity
from evidentia_core.models.finding import SecurityFinding
from evidentia_core.models.gap import (
    ControlGap,
    GapAnalysisReport,
    GapSeverity,
    GapStatus,
    ImplementationEffort,
)
from evidentia_core.oscal import CollectionManifestError
from evidentia_core.oscal.digest import digest_bytes, format_digest
from evidentia_core.oscal.exporter import gap_report_to_oscal_ar

RUN_A = "01KCW2J0000000000000000AAA"
RUN_B = "01KCW2J0000000000000000BBB"
RUN_C = "01KCW2J0000000000000000CCC"


def _report() -> GapAnalysisReport:
    gap = ControlGap(
        framework="soc2-tsc",
        control_id="CC6.1",
        control_title="Logical access security",
        control_description="Logical access controls.",
        gap_severity=GapSeverity.HIGH,
        implementation_status="missing",
        gap_description="MFA not enforced.",
        remediation_guidance="Enforce MFA.",
        implementation_effort=ImplementationEffort.MEDIUM,
        priority_score=1.5,
        status=GapStatus.OPEN,
    )
    return GapAnalysisReport(
        organization="Acme Corp",
        frameworks_analyzed=["soc2-tsc"],
        total_controls_required=1,
        total_controls_in_inventory=0,
        total_gaps=1,
        critical_gaps=0,
        high_gaps=1,
        medium_gaps=0,
        low_gaps=0,
        informational_gaps=0,
        coverage_percentage=0.0,
        gaps=[gap],
        efficiency_opportunities=[],
        prioritized_roadmap=[gap.id],
        inventory_source="test.yaml",
    )


def _findings(run_id: str, count: int = 1) -> list[SecurityFinding]:
    return [
        SecurityFinding(
            title=f"User {n} has no MFA",
            description="No factor is active.",
            severity=Severity.HIGH,
            source_system="okta",
            source_finding_id=f"{run_id}:{n}",
            control_ids=["CC6.1"],
            collection_context=CollectionContext(
                collector_id="okta",
                collector_version="0.14.0",
                run_id=run_id,
                credential_identity="okta:token",
                source_system_id="okta:acme",
            ),
        )
        for n in range(count)
    ]


def _manifest(run_id: str, **fields: Any) -> CollectionManifest:
    values: dict[str, Any] = {
        "run_id": run_id,
        "collector_id": "okta",
        "collector_version": "0.14.0",
        "collection_started_at": datetime(2026, 12, 25, 10, 0, tzinfo=UTC),
        "collection_finished_at": datetime(2026, 12, 25, 10, 5, tzinfo=UTC),
        "total_findings": 1,
        "is_complete": True,
        "truncated": False,
        **fields,
    }
    return CollectionManifest(**values)


def _silent_about_limits(run_id: str, **fields: Any) -> CollectionManifest:
    """A record as v0.13.3 wrote it: a run could stop at a limit, and the record had no key for that."""
    stored = _manifest(run_id, **fields).model_dump(mode="json")
    for key in ("truncated", "truncated_by", "validation"):
        del stored[key]
    return CollectionManifest.model_validate(stored)


def _truncated(run_id: str, **fields: Any) -> CollectionManifest:
    values: dict[str, Any] = {
        "is_complete": False,
        "incomplete_reason": "users: stopped at max_users=10000, the source has more",
        "truncated": True,
        "truncated_by": ["max_users"],
        **fields,
    }
    return _manifest(run_id, **values)


def _resources(document: dict[str, Any]) -> dict[str, dict[str, Any]]:
    resources = document["assessment-results"].get("back-matter", {}).get("resources", [])
    return {resource["uuid"]: resource for resource in resources}


def _records(document: dict[str, Any]) -> list[dict[str, Any]]:
    return [r for r in _resources(document).values() if _prop(r, "collector-id") is not None]


def _prop(holder: dict[str, Any], name: str) -> dict[str, Any] | None:
    found = [prop for prop in holder.get("props", []) if prop["name"] == name]
    assert len(found) <= 1, f"{name} is stated more than once"
    return found[0] if found else None


def _state(holder: dict[str, Any]) -> str | None:
    prop = _prop(holder, "collection-completeness")
    return prop["value"] if prop else None


def _result(document: dict[str, Any]) -> dict[str, Any]:
    result: dict[str, Any] = document["assessment-results"]["results"][0]
    return result


# ── what the document states ─────────────────────────────────────────────


def test_a_run_record_is_embedded_like_a_finding() -> None:
    manifest = _manifest(RUN_A)
    document = gap_report_to_oscal_ar(_report(), findings=_findings(RUN_A), collection_manifests=[manifest])

    [record] = _records(document)
    payload = base64.b64decode(record["base64"]["value"])
    assert json.loads(payload) == manifest.model_dump(mode="json")
    assert record["rlinks"] == [
        {
            "href": f"#{record['uuid']}",
            "media-type": "application/json",
            "hashes": [{"algorithm": "SHA-256", "value": digest_bytes(payload)}],
        }
    ]
    digest = _prop(record, "evidence-digest")
    assert digest is not None
    assert digest["value"] == format_digest(digest_bytes(payload))
    assert digest["class"] == "integrity"


def test_a_complete_run_is_stated_at_every_level() -> None:
    [finding] = _findings(RUN_A)
    document = gap_report_to_oscal_ar(_report(), findings=[finding], collection_manifests=[_manifest(RUN_A)])

    [record] = _records(document)
    embedded = _resources(document)[finding.id]
    assert [_state(_result(document)), _state(record), _state(embedded)] == ["complete"] * 3
    # The run id is how a reader gets from a finding to the record of its run.
    record_run, finding_run = _prop(record, "collection-run-id"), _prop(embedded, "collection-run-id")
    assert record_run is not None
    assert finding_run is not None
    assert record_run["value"] == finding_run["value"] == RUN_A


def test_an_incomplete_run_is_stated_with_its_reason() -> None:
    [finding] = _findings(RUN_A)
    document = gap_report_to_oscal_ar(_report(), findings=[finding], collection_manifests=[_truncated(RUN_A)])

    [record] = _records(document)
    assert [_state(_result(document)), _state(record), _state(_resources(document)[finding.id])] == ["incomplete"] * 3
    for holder in (_result(document), record):
        prop = _prop(holder, "collection-completeness")
        assert prop is not None
        assert "stopped at max_users=10000" in prop["remarks"]
    whole = _prop(_result(document), "collection-completeness")
    assert whole is not None
    assert RUN_A in whole["remarks"]
    assert "okta" in whole["remarks"]


def test_findings_without_any_record_are_not_called_complete() -> None:
    findings = _findings(RUN_A, 2)
    document = gap_report_to_oscal_ar(_report(), findings=findings)

    whole = _prop(_result(document), "collection-completeness")
    assert whole is not None
    assert whole["value"] == "not-recorded"
    assert "2 embedded finding(s)" in whole["remarks"]
    for finding in findings:
        embedded = _resources(document)[finding.id]
        assert _state(embedded) == "not-recorded"
        # Nothing in the document resolves this id, so it is not offered.
        assert _prop(embedded, "collection-run-id") is None


def test_only_the_findings_of_a_recorded_run_take_its_state() -> None:
    [recorded], [unrecorded] = _findings(RUN_A), _findings(RUN_B)
    document = gap_report_to_oscal_ar(
        _report(), findings=[recorded, unrecorded], collection_manifests=[_manifest(RUN_A)]
    )

    assert _state(_resources(document)[recorded.id]) == "complete"
    assert _state(_resources(document)[unrecorded.id]) == "not-recorded"
    assert _state(_result(document)) == "not-recorded"


def test_an_incomplete_run_outranks_an_unrecorded_one() -> None:
    document = gap_report_to_oscal_ar(
        _report(), findings=[*_findings(RUN_A), *_findings(RUN_B)], collection_manifests=[_truncated(RUN_A)]
    )

    whole = _prop(_result(document), "collection-completeness")
    assert whole is not None
    assert whole["value"] == "incomplete"
    assert "1 embedded finding(s)" in whole["remarks"]


def test_one_incomplete_run_makes_the_whole_result_incomplete() -> None:
    document = gap_report_to_oscal_ar(
        _report(),
        findings=[*_findings(RUN_A), *_findings(RUN_B)],
        collection_manifests=[_manifest(RUN_A), _truncated(RUN_B)],
    )

    states = {_prop(r, "collection-run-id")["value"]: _state(r) for r in _records(document)}  # type: ignore[index]
    assert states == {RUN_A: "complete", RUN_B: "incomplete"}
    assert _state(_result(document)) == "incomplete"


def test_a_report_without_evidence_states_nothing() -> None:
    document = gap_report_to_oscal_ar(_report())

    assert "props" not in _result(document)
    assert "back-matter" not in document["assessment-results"]


def test_a_complete_run_that_found_nothing_is_evidence() -> None:
    """There is no finding to match, but "looked and found nothing" is a result."""
    manifest = _manifest(RUN_A, total_findings=0)
    document = gap_report_to_oscal_ar(_report(), findings=[], collection_manifests=[manifest])

    [record] = _records(document)
    prop = _prop(record, "collection-completeness")
    assert prop is not None
    assert prop["value"] == "complete"
    assert "reported no findings" in prop["remarks"]
    assert _state(_result(document)) == "complete"


def test_a_source_that_refused_everything_makes_the_result_incomplete() -> None:
    """It leaves no finding behind, so its run record is the only trace of it."""
    refused = _manifest(
        RUN_C, total_findings=0, is_complete=False, incomplete_reason="users: HTTP 403", errors=["users: HTTP 403"]
    )
    document = gap_report_to_oscal_ar(
        _report(),
        findings=[*_findings(RUN_A), *_findings(RUN_B)],
        collection_manifests=[_manifest(RUN_A), _manifest(RUN_B), refused],
    )

    states = {_prop(r, "collection-run-id")["value"]: _state(r) for r in _records(document)}  # type: ignore[index]
    assert states == {RUN_A: "complete", RUN_B: "complete", RUN_C: "incomplete"}
    whole = _prop(_result(document), "collection-completeness")
    assert whole is not None
    assert whole["value"] == "incomplete"
    assert RUN_C in whole["remarks"]
    assert "users: HTTP 403" in whole["remarks"]


@pytest.mark.parametrize(
    ("manifest", "state"),
    [
        pytest.param("truncated", "incomplete", id="cut-short"),
        pytest.param("unfinished", "incomplete", id="unfinished"),
        pytest.param("silent", "not-recorded", id="silent-about-limits"),
    ],
)
def test_a_run_without_findings_is_stated_as_what_it_was(manifest: str, state: str) -> None:
    record_given = {
        "truncated": _truncated(RUN_A, total_findings=0),
        "unfinished": _manifest(RUN_A, total_findings=0, collection_finished_at=None),
        "silent": _silent_about_limits(RUN_A, total_findings=0),
    }[manifest]
    document = gap_report_to_oscal_ar(_report(), findings=[], collection_manifests=[record_given])

    [record] = _records(document)
    assert _state(record) == state
    assert _state(_result(document)) == state


# ── a run is only complete when nothing speaks against it ────────────────


@pytest.mark.parametrize(
    ("fields", "reason"),
    [
        pytest.param({"errors": ["users: HTTP 403"]}, "users: HTTP 403", id="skipped-resources"),
        pytest.param({"incomplete_reason": "users: HTTP 403"}, "users: HTTP 403", id="reason-beside-complete"),
        pytest.param({"collection_finished_at": None}, "had not finished", id="unfinished"),
        pytest.param({"total_findings": 3}, "reported 3 finding(s), this document embeds 1", id="findings-left-out"),
        pytest.param({"total_findings": 0}, "reported 0 finding(s), this document embeds 1", id="findings-added"),
        pytest.param({"is_complete": False}, "gives no reason", id="no-reason"),
        pytest.param({"is_complete": False, "errors": ["groups: HTTP 500"]}, "groups: HTTP 500", id="errors-only"),
    ],
)
def test_a_run_with_a_gap_is_not_called_complete(fields: dict[str, Any], reason: str) -> None:
    document = gap_report_to_oscal_ar(
        _report(), findings=_findings(RUN_A), collection_manifests=[_manifest(RUN_A, **fields)]
    )

    [record] = _records(document)
    prop = _prop(record, "collection-completeness")
    assert prop is not None
    assert prop["value"] == "incomplete"
    assert reason in prop["remarks"]
    assert _state(_result(document)) == "incomplete"


def test_a_finding_given_twice_does_not_hide_a_lost_one() -> None:
    """Two findings were reported and two are given, but one of them is a copy."""
    kept, _lost = _findings(RUN_A, 2)
    document = gap_report_to_oscal_ar(
        _report(), findings=[kept, kept], collection_manifests=[_manifest(RUN_A, total_findings=2)]
    )

    [record] = _records(document)
    prop = _prop(record, "collection-completeness")
    assert prop is not None
    assert prop["value"] == "incomplete"
    assert "reported 2 finding(s), this document embeds 1" in prop["remarks"]
    assert kept.id in prop["remarks"]
    assert _state(_result(document)) == "incomplete"


def test_a_long_list_of_repeated_findings_is_cut_short_in_the_remarks() -> None:
    findings = _findings(RUN_A, 5)
    document = gap_report_to_oscal_ar(
        _report(), findings=findings * 2, collection_manifests=[_manifest(RUN_A, total_findings=10)]
    )

    [record] = _records(document)
    prop = _prop(record, "collection-completeness")
    assert prop is not None
    assert "this document embeds 5" in prop["remarks"]
    assert [finding.id in prop["remarks"] for finding in findings] == [True, True, True, False, False]
    assert "and 2 more" in prop["remarks"]


def _with_one_id(run_id: str, count: int = 2) -> list[SecurityFinding]:
    """Different findings with one id, as a collector gives them when its id leaves out what tells them apart."""
    first, *others = _findings(run_id, count)
    return [first, *(other.model_copy(update={"id": first.id}) for other in others)]


def test_different_findings_that_share_an_id_are_all_counted() -> None:
    findings = _with_one_id(RUN_A)
    document = gap_report_to_oscal_ar(
        _report(), findings=findings, collection_manifests=[_manifest(RUN_A, total_findings=2)]
    )

    [record] = _records(document)
    prop = _prop(record, "collection-completeness")
    assert prop is not None
    assert prop["value"] == "complete"
    assert "embeds all 2 finding(s)" in prop["remarks"]
    assert _state(_result(document)) == "complete"


def test_only_a_copy_is_said_to_be_given_more_than_once() -> None:
    """Two findings share an id here. One of them is missing in the first document, and copied in the second."""
    kept, other = _with_one_id(RUN_A)

    remarks = []
    for findings, reported in (([kept], 2), ([kept, other, other], 3)):
        document = gap_report_to_oscal_ar(
            _report(), findings=findings, collection_manifests=[_manifest(RUN_A, total_findings=reported)]
        )
        [record] = _records(document)
        prop = _prop(record, "collection-completeness")
        assert prop is not None
        assert prop["value"] == "incomplete"
        remarks.append(prop["remarks"])

    assert remarks == [
        "the run reported 2 finding(s), this document embeds 1",
        f"the run reported 3 finding(s), this document embeds 2 (given more than once: {other.id})",
    ]


# ── a record that leaves a limit open is not called complete ─────────────


def test_a_record_that_is_silent_about_limits_is_not_called_complete() -> None:
    [finding] = _findings(RUN_A)
    document = gap_report_to_oscal_ar(_report(), findings=[finding], collection_manifests=[_silent_about_limits(RUN_A)])

    [record] = _records(document)
    prop = _prop(record, "collection-completeness")
    assert prop is not None
    assert prop["value"] == "not-recorded"
    assert "does not say whether a limit stopped the run" in prop["remarks"]
    embedded = _resources(document)[finding.id]
    assert _state(embedded) == "not-recorded"
    # The record is there, so a reader still gets from the finding to it.
    run_id = _prop(embedded, "collection-run-id")
    assert run_id is not None
    assert run_id["value"] == RUN_A
    whole = _prop(_result(document), "collection-completeness")
    assert whole is not None
    assert whole["value"] == "not-recorded"
    assert f"okta run {RUN_A}" in whole["remarks"]
    assert "Complete:" not in whole["remarks"]


def test_a_silent_record_beside_a_complete_one_keeps_the_result_open() -> None:
    document = gap_report_to_oscal_ar(
        _report(),
        findings=[*_findings(RUN_A), *_findings(RUN_B)],
        collection_manifests=[_manifest(RUN_A), _silent_about_limits(RUN_B)],
    )

    whole = _prop(_result(document), "collection-completeness")
    assert whole is not None
    assert whole["value"] == "not-recorded"
    assert "Complete: 1 collection run(s)" in whole["remarks"]


def test_a_known_gap_outranks_silence_about_limits() -> None:
    manifest = _silent_about_limits(RUN_A, is_complete=False, incomplete_reason="users: HTTP 403")
    document = gap_report_to_oscal_ar(_report(), findings=_findings(RUN_A), collection_manifests=[manifest])

    [record] = _records(document)
    assert _state(record) == "incomplete"
    assert _state(_result(document)) == "incomplete"


@pytest.mark.parametrize("collector_id", ["incident-clock", "public-registry", "scap", "storage-retention-scan"])
def test_the_closed_results_have_no_place_for_a_limit_and_need_none(collector_id: str) -> None:
    """A limit makes these runs incomplete, or refuses them, so their silence hides nothing."""
    manifest = _silent_about_limits(RUN_A, collector_id=collector_id)
    document = gap_report_to_oscal_ar(_report(), findings=_findings(RUN_A), collection_manifests=[manifest])

    [record] = _records(document)
    assert _state(record) == "complete"
    assert _state(_result(document)) == "complete"


# ── records that do not fit the findings are refused ─────────────────────


def test_a_record_of_another_run_is_refused() -> None:
    with pytest.raises(CollectionManifestError, match=RUN_B):
        gap_report_to_oscal_ar(_report(), findings=_findings(RUN_A), collection_manifests=[_manifest(RUN_B)])


def test_a_run_whose_findings_are_all_missing_is_refused() -> None:
    with pytest.raises(CollectionManifestError, match=RUN_A):
        gap_report_to_oscal_ar(_report(), findings=[], collection_manifests=[_manifest(RUN_A, total_findings=3)])


def test_an_incomplete_run_whose_findings_are_all_missing_is_refused() -> None:
    """Being incomplete explains what the run did not read, and not where its findings went."""
    with pytest.raises(CollectionManifestError, match="although the run reported 3"):
        gap_report_to_oscal_ar(_report(), findings=[], collection_manifests=[_truncated(RUN_A, total_findings=3)])


def test_two_different_records_of_one_run_are_refused() -> None:
    with pytest.raises(CollectionManifestError, match=RUN_A):
        gap_report_to_oscal_ar(
            _report(), findings=_findings(RUN_A), collection_manifests=[_manifest(RUN_A), _truncated(RUN_A)]
        )


def test_the_same_record_given_twice_is_embedded_once() -> None:
    document = gap_report_to_oscal_ar(
        _report(), findings=_findings(RUN_A), collection_manifests=[_manifest(RUN_A), _manifest(RUN_A)]
    )

    assert len(_records(document)) == 1


def test_a_record_that_leaves_completeness_open_is_refused() -> None:
    """``is_complete`` defaults to true, and silence must not become that claim."""
    stored = _manifest(RUN_A).model_dump(mode="json")
    del stored["is_complete"]

    with pytest.raises(CollectionManifestError, match="is_complete"):
        gap_report_to_oscal_ar(
            _report(), findings=_findings(RUN_A), collection_manifests=[CollectionManifest.model_validate(stored)]
        )


def test_a_record_without_a_run_id_is_refused() -> None:
    with pytest.raises(CollectionManifestError, match="run_id"):
        gap_report_to_oscal_ar(_report(), collection_manifests=[_manifest(" ", total_findings=0)])


# ── stable and well-formed output ────────────────────────────────────────


def test_a_run_keeps_its_resource_id_between_exports() -> None:
    """An export that is repeated must give a diff a person can review."""
    first, second = (
        _records(gap_report_to_oscal_ar(_report(), findings=_findings(RUN_A), collection_manifests=[_manifest(RUN_A)]))[
            0
        ]
        for _ in range(2)
    )
    [other] = _records(
        gap_report_to_oscal_ar(_report(), findings=_findings(RUN_B), collection_manifests=[_manifest(RUN_B)])
    )

    assert first == second
    assert first["uuid"] != other["uuid"]


def test_text_from_a_record_stays_on_one_line_where_oscal_asks_for_it() -> None:
    manifest = _truncated(RUN_A, collector_id="custom\ncollector", incomplete_reason="first line\nsecond line")
    document = gap_report_to_oscal_ar(_report(), findings=_findings(RUN_A), collection_manifests=[manifest])

    [record] = _records(document)
    assert "\n" not in record["title"]
    assert [prop["value"] for prop in record["props"] if "\n" in prop["value"]] == []
    prop = _prop(record, "collection-completeness")
    assert prop is not None
    assert "second line" in prop["remarks"]


# ── the file exporter passes the records on ──────────────────────────────


def test_export_report_embeds_the_records(tmp_path: Path) -> None:
    path = export_report(
        _report(),
        tmp_path / "ar.json",
        format="oscal-ar",
        findings=_findings(RUN_A),
        collection_manifests=[_truncated(RUN_A)],
    )

    document = json.loads(path.read_text(encoding="utf-8"))
    assert len(_records(document)) == 1
    assert _state(_result(document)) == "incomplete"


def test_export_report_writes_nothing_when_a_record_does_not_fit(tmp_path: Path) -> None:
    path = tmp_path / "ar.json"
    with pytest.raises(CollectionManifestError):
        export_report(
            _report(), path, format="oscal-ar", findings=_findings(RUN_A), collection_manifests=[_manifest(RUN_B)]
        )

    assert not path.exists()


def test_export_report_refuses_records_for_a_format_that_cannot_carry_them(tmp_path: Path) -> None:
    """Dropping them would drop the statement that evidence is missing."""
    path = tmp_path / "gaps.json"
    with pytest.raises(ValueError, match="oscal-ar"):
        export_report(_report(), path, format="json", collection_manifests=[_truncated(RUN_A)])

    assert not path.exists()
