"""POST /api/gap/export embeds findings and their run records in an Assessment Result.

A client gets both from a collect route. The document has to say whether the
evidence is complete, and a record that does not fit the findings is refused.
"""

from __future__ import annotations

import tempfile
from datetime import UTC, datetime
from typing import Any
from unittest.mock import Mock

import pytest
from evidentia_core.audit.provenance import CollectionContext, CollectionManifest
from evidentia_core.gap_store import save_report
from evidentia_core.models.common import Severity
from evidentia_core.models.finding import SecurityFinding
from evidentia_core.models.gap import GapAnalysisReport
from evidentia_core.oscal.verify import verify_digests
from fastapi.testclient import TestClient

RUN_A = "01KCW2J0000000000000000AAA"
RUN_B = "01KCW2J0000000000000000BBB"


@pytest.fixture
def report() -> GapAnalysisReport:
    return GapAnalysisReport(
        id="synthetic-evidence-export",
        organization="Synthetic Evidence Export",
        frameworks_analyzed=["soc2-tsc"],
        total_controls_required=0,
        total_controls_in_inventory=0,
        total_gaps=0,
        critical_gaps=0,
        high_gaps=0,
        medium_gaps=0,
        low_gaps=0,
        coverage_percentage=100,
        gaps=[],
    )


def _finding(run_id: str) -> dict[str, Any]:
    return SecurityFinding(
        title="User has no MFA",
        description="No factor is active.",
        severity=Severity.HIGH,
        source_system="okta",
        source_finding_id=run_id,
        control_ids=["CC6.1"],
        collection_context=CollectionContext(
            collector_id="okta",
            collector_version="0.14.0",
            run_id=run_id,
            credential_identity="okta:reader",
            source_system_id="okta:acme",
        ),
    ).model_dump(mode="json")


def _manifest(run_id: str, **fields: Any) -> dict[str, Any]:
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
    return CollectionManifest(**values).model_dump(mode="json")


def _export(client: TestClient, report: GapAnalysisReport, **body: Any) -> Any:
    return client.post(
        "/api/gap/export",
        json={"format": "oscal-ar", "report": report.model_dump(mode="json"), **body},
    )


def _statement(document: dict[str, Any]) -> tuple[str, str]:
    [prop] = document["assessment-results"]["results"][0]["props"]
    assert prop["name"] == "collection-completeness"
    return prop["value"], prop["remarks"]


def test_findings_and_their_record_are_embedded(api_client: TestClient, report: GapAnalysisReport) -> None:
    finding = _finding(RUN_A)

    response = _export(api_client, report, findings=[finding], collection_manifests=[_manifest(RUN_A)])

    assert response.status_code == 200, response.text
    document = response.json()
    assert _statement(document)[0] == "complete"
    checks = verify_digests(document)
    assert len(checks) == 2
    assert all(check.valid for check in checks)
    titles = [resource["title"] for resource in document["assessment-results"]["back-matter"]["resources"]]
    assert titles == [finding["title"], f"Collection run record: okta, run {RUN_A}"]


def test_the_document_names_what_an_incomplete_run_missed(api_client: TestClient, report: GapAnalysisReport) -> None:
    manifest = _manifest(
        RUN_A,
        is_complete=False,
        incomplete_reason="users: stopped at max_users=10000, the source has more",
        truncated=True,
        truncated_by=["max_users"],
    )

    response = _export(api_client, report, findings=[_finding(RUN_A)], collection_manifests=[manifest])

    assert response.status_code == 200, response.text
    value, remarks = _statement(response.json())
    assert value == "incomplete"
    assert RUN_A in remarks
    assert "max_users=10000" in remarks


def test_findings_without_a_record_are_not_called_complete(api_client: TestClient, report: GapAnalysisReport) -> None:
    response = _export(api_client, report, findings=[_finding(RUN_A)])

    assert response.status_code == 200, response.text
    assert _statement(response.json())[0] == "not-recorded"


def test_a_complete_run_that_found_nothing_needs_no_findings(api_client: TestClient, report: GapAnalysisReport) -> None:
    response = _export(api_client, report, collection_manifests=[_manifest(RUN_A, total_findings=0)])

    assert response.status_code == 200, response.text
    assert _statement(response.json())[0] == "complete"


def test_a_source_that_refused_everything_is_in_the_document(api_client: TestClient, report: GapAnalysisReport) -> None:
    refused = _manifest(
        RUN_B, total_findings=0, is_complete=False, incomplete_reason="users: HTTP 403", errors=["users: HTTP 403"]
    )

    response = _export(api_client, report, findings=[_finding(RUN_A)], collection_manifests=[_manifest(RUN_A), refused])

    assert response.status_code == 200, response.text
    value, remarks = _statement(response.json())
    assert value == "incomplete"
    assert f"{RUN_B} (users: HTTP 403)" in remarks


def test_a_stored_report_takes_the_same_evidence(api_client: TestClient, report: GapAnalysisReport) -> None:
    key = save_report(report).stem

    response = api_client.post(
        "/api/gap/export",
        json={
            "format": "oscal-ar",
            "report_key": key,
            "findings": [_finding(RUN_A)],
            "collection_manifests": [_manifest(RUN_A)],
        },
    )

    assert response.status_code == 200, response.text
    assert _statement(response.json())[0] == "complete"


@pytest.mark.parametrize(
    "manifests",
    [
        pytest.param([_manifest(RUN_B)], id="other-run"),
        pytest.param([_manifest(RUN_A), _manifest(RUN_A, total_findings=7)], id="two-records-for-one-run"),
        pytest.param([{k: v for k, v in _manifest(RUN_A).items() if k != "is_complete"}], id="completeness-left-open"),
    ],
)
def test_a_record_that_does_not_fit_is_refused(
    api_client: TestClient, report: GapAnalysisReport, manifests: list[dict[str, Any]]
) -> None:
    response = _export(api_client, report, findings=[_finding(RUN_A)], collection_manifests=manifests)

    assert response.status_code == 400, response.text
    detail = response.json()["detail"]
    assert detail["error"] == "invalid_body"
    assert manifests[0]["run_id"] in detail["message"]


@pytest.mark.parametrize("field", ["findings", "collection_manifests"])
def test_a_format_that_cannot_carry_evidence_refuses_it(
    api_client: TestClient, monkeypatch: pytest.MonkeyPatch, field: str
) -> None:
    from evidentia_api.routers import gaps as routes

    effects = Mock(side_effect=AssertionError("the store or a file was touched before the refusal"))
    monkeypatch.setattr(routes, "load_report_by_key", effects)
    monkeypatch.setattr(tempfile, "NamedTemporaryFile", effects)
    entry = {"findings": _finding(RUN_A), "collection_manifests": _manifest(RUN_A)}[field]

    response = api_client.post(
        "/api/gap/export",
        json={"format": "json", "report_key": "a" * 16, field: [entry]},
    )

    assert response.status_code == 400, response.text
    detail = response.json()["detail"]
    assert detail["error"] == "invalid_body"
    assert field in detail["message"]
    assert "oscal-ar" in detail["message"]
    effects.assert_not_called()


@pytest.mark.parametrize("empty", [None, []])
def test_no_evidence_is_fine_with_every_format(
    api_client: TestClient, report: GapAnalysisReport, empty: list[Any] | None
) -> None:
    response = _export(api_client, report, format="json", findings=empty, collection_manifests=empty)

    assert response.status_code == 200, response.text


def test_the_lists_are_bounded(api_client: TestClient, report: GapAnalysisReport) -> None:
    from evidentia_api.schemas import GapExportRequest

    properties = GapExportRequest.model_json_schema()["properties"]
    limits = {
        field: next(option["maxItems"] for option in properties[field]["anyOf"] if option["type"] == "array")
        for field in ("findings", "collection_manifests")
    }
    # A collect route reads at most 100000 records, so a whole run always fits.
    assert limits == {"findings": 100_000, "collection_manifests": 1_000}

    response = _export(api_client, report, collection_manifests=[_manifest(RUN_A, total_findings=0)] * 1_001)
    assert response.status_code == 422, response.text


def test_a_malformed_record_is_422(api_client: TestClient, report: GapAnalysisReport) -> None:
    response = _export(api_client, report, collection_manifests=[{"run_id": RUN_A}])

    assert response.status_code == 422, response.text
    places = [error["loc"] for error in response.json()["detail"]]
    assert ["body", "collection_manifests", 0, "collector_id"] in places
