"""What a Databricks run record says about the lists it read, and those it did not."""

from __future__ import annotations

from collections.abc import Iterator
from typing import Any

import pytest
from evidentia_collectors.databricks import DatabricksCollector
from evidentia_core.audit import CollectionManifest
from evidentia_core.models.finding import ComplianceStatus, SecurityFinding

from tests.unit.test_collectors import test_databricks_collector as databricks
from tests.unit.test_collectors.test_collection_limits import assert_complete

ALL_KINDS = ["databricks-pat", "databricks-cluster", "databricks-service-principal", "databricks-secret-scope"]


def _collect(**answers: Any) -> tuple[list[SecurityFinding], CollectionManifest]:
    return DatabricksCollector(client=databricks._make_mock_client(**answers)).collect_v2()


def _one_of_each() -> dict[str, Any]:
    return {
        "pats": [databricks._make_mock_pat(token_id="t-1")],
        "clusters": [databricks._make_mock_cluster(cluster_id="c-1")],
        "service_principals": [databricks._make_mock_sp(sp_id="sp-1")],
        "secret_scopes": [databricks._make_mock_secret_scope(name="s-1")],
    }


def test_a_run_that_read_every_list_is_complete() -> None:
    _, manifest = _collect(**_one_of_each())

    assert_complete(manifest)
    assert [count.resource_type for count in manifest.coverage_counts] == ALL_KINDS
    assert manifest.empty_categories == []
    assert manifest.validation is not None
    assert manifest.validation.basis == "fixture"


def test_coverage_counts_resources_and_not_findings() -> None:
    cluster = databricks._make_mock_cluster(cluster_id="c-1", spark_version="7.3.x", init_scripts=["dbfs:/a.sh"])
    findings, manifest = _collect(clusters=[cluster])

    count = next(entry for entry in manifest.coverage_counts if entry.resource_type == "databricks-cluster")
    assert len(findings) == 3
    assert (count.scanned, count.matched_filter, count.collected) == (1, 1, 3)


def test_an_empty_workspace_is_read_and_found_empty() -> None:
    findings, manifest = _collect()

    assert findings == []
    assert_complete(manifest)
    assert manifest.empty_categories == ALL_KINDS


def test_sources_this_collector_never_reads_are_a_warning() -> None:
    _, manifest = _collect(**_one_of_each())

    assert manifest.warnings == [
        "not read by this collector: workspace audit logs, table lineage, network policies",
    ]


@pytest.mark.parametrize(
    ("answer", "kind"),
    [
        ("pat_list_raises", "databricks-pat"),
        ("cluster_list_raises", "databricks-cluster"),
        ("sp_list_raises", "databricks-service-principal"),
        ("scope_list_raises", "databricks-secret-scope"),
    ],
)
def test_a_refused_list_is_not_an_empty_one(answer: str, kind: str) -> None:
    others = [other for other in ALL_KINDS if other != kind]
    _, manifest = _collect(**{answer: RuntimeError("PERMISSION_DENIED: not authorized")})

    assert manifest.is_complete is False
    assert len(manifest.errors) == 1
    assert manifest.incomplete_reason == manifest.errors[0]
    assert [count.resource_type for count in manifest.coverage_counts] == others
    assert manifest.empty_categories == others


def test_a_list_that_breaks_off_makes_the_run_incomplete() -> None:
    def pages() -> Iterator[Any]:
        yield databricks._make_mock_cluster(cluster_id="c-1")
        raise ConnectionError("reset by peer")

    findings, manifest = _collect(clusters=pages())

    assert findings == []
    assert manifest.is_complete is False
    assert "Cluster inventory call failed" in (manifest.incomplete_reason or "")
    assert "databricks-cluster" not in {count.resource_type for count in manifest.coverage_counts}


# ── Values Databricks left out ─────────────────────────────────────


def test_a_cluster_without_a_runtime_is_not_called_outdated() -> None:
    clusters = [
        databricks._make_mock_cluster(cluster_id="c-1", spark_version=None),  # type: ignore[arg-type]
        databricks._make_mock_cluster(cluster_id="c-2"),
    ]
    findings, manifest = _collect(clusters=clusters)

    assert {finding.compliance_status for finding in findings} == {ComplianceStatus.UNKNOWN}
    assert manifest.is_complete is False
    assert manifest.errors == ["clusters: 1 of 2 report no runtime version, so it was not checked"]


def test_a_service_principal_without_a_state_is_not_called_inactive() -> None:
    principals = [
        databricks._make_mock_sp(sp_id="sp-1", active=None),  # type: ignore[arg-type]
        databricks._make_mock_sp(sp_id="sp-2", active=False),
    ]
    findings, manifest = _collect(service_principals=principals)
    by_id = {finding.source_finding_id: finding for finding in findings}

    assert "databricks-sp-inactive:sp-1" not in by_id
    assert by_id["databricks-sp-inactive:sp-2"].compliance_status == ComplianceStatus.FAIL
    assert "active=unknown" in by_id["databricks-sp:sp-1"].description
    assert by_id["databricks-sp:sp-1"].raw_data["active"] is None
    assert by_id["databricks-sp:sp-2"].raw_data["active"] is False
    assert manifest.is_complete is False
    assert manifest.errors == ["service principals: 1 of 2 do not say whether they are active"]


def test_a_token_without_a_creation_time_has_no_known_lifetime() -> None:
    tokens = [
        databricks._make_mock_pat(token_id="t-1", creation_time=None),
        databricks._make_mock_pat(token_id="t-2"),
        databricks._make_mock_pat(token_id="t-3", creation_time=None, expiry_time=-1),
    ]
    findings, manifest = _collect(pats=tokens)

    # A token that never expires fails whatever its age, so t-3 is judged.
    failed = [finding.source_finding_id for finding in findings if finding.compliance_status == ComplianceStatus.FAIL]
    assert failed == ["databricks-pat-never-expires:t-3"]
    assert manifest.is_complete is False
    assert manifest.errors == ["access tokens: 1 of 3 have no creation time, so their lifetime was not checked"]


def test_a_scope_with_an_unknown_backend_is_not_passed_over() -> None:
    scopes = [
        databricks._make_mock_secret_scope(name="s-1", backend_type=None),  # type: ignore[arg-type]
        databricks._make_mock_secret_scope(name="s-2", backend_type="ScopeBackendType.DATABRICKS"),
        databricks._make_mock_secret_scope(name="s-3", backend_type="ScopeBackendType.AZURE_KEYVAULT"),
    ]
    findings, manifest = _collect(secret_scopes=scopes)

    assert [finding.source_finding_id for finding in findings] == [
        "databricks-secret-scope:s-1",
        "databricks-secret-scope:s-2",
        "databricks-secret-scope-databricks-backed:s-2",
        "databricks-secret-scope:s-3",
        "databricks-secret-scope-keyvault:s-3",
    ]
    assert manifest.is_complete is False
    assert manifest.errors == [
        "secret scopes: 1 of 3 report no known backend type, so their storage was not checked",
    ]


def test_a_second_run_starts_with_a_clean_record() -> None:
    client = databricks._make_mock_client(cluster_list_raises=RuntimeError("boom"))
    collector = DatabricksCollector(client=client)
    _, first = collector.collect_v2()
    client.clusters.list.side_effect = None
    client.clusters.list.return_value = []
    _, second = collector.collect_v2()

    assert first.is_complete is False
    assert_complete(second)
