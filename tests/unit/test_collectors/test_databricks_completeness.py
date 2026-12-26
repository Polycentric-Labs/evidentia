"""What a Databricks run record says about the lists it read, and those it did not."""

from __future__ import annotations

from collections.abc import Iterator
from datetime import UTC, datetime
from typing import Any

import pytest
from evidentia_collectors.databricks import DatabricksCollector
from evidentia_core.audit import CollectionManifest
from evidentia_core.models.common import Severity
from evidentia_core.models.finding import ComplianceStatus, FindingStatus, SecurityFinding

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


# ── Runtime versions ───────────────────────────────────────────────


def _on_runtimes(
    monkeypatch: pytest.MonkeyPatch, *runtimes: str, on: datetime = datetime(2026, 12, 25, tzinfo=UTC)
) -> tuple[dict[str, SecurityFinding], CollectionManifest]:
    """Collect one cluster for each runtime, and return what was said about the runtimes."""
    monkeypatch.setattr("evidentia_collectors.databricks.collector.utc_now", lambda: on)
    clusters = [databricks._make_mock_cluster(cluster_id=runtime, spark_version=runtime) for runtime in runtimes]
    findings, manifest = _collect(clusters=clusters)
    return {str(finding.resource_id): finding for finding in findings if "runtime" in finding.title}, manifest


def test_a_supported_runtime_is_known_by_the_name_that_databricks_gives_it(monkeypatch: pytest.MonkeyPatch) -> None:
    """The clusters API writes "15.4.x-scala2.12". Only the display name says LTS."""
    findings, manifest = _on_runtimes(
        monkeypatch,
        "14.3.x-scala2.12",
        "15.4.x-cpu-ml-photon-scala2.12",
        "16.4.x-photon-scala2.13",
        "17.3.x-gpu-ml-scala2.13",
        "18.x-aarch64-photon-scala2.13",
        # The clusters API takes 18 LTS under this name too.
        "18.3.x-scala2.13",
        "18.3.x-photon-scala2.13",
        "18.3.x-cpu-ml-scala2.13",
        "19.x-scala2.13",
    )

    assert findings == {}
    assert_complete(manifest)
    assert len(manifest.warnings) == 1


# The releases on Databricks' list of ended ones that are newer than 14.3, the oldest supported release.
_ENDED = ["15.0", "15.1", "15.2", "15.3", "16.0", "16.1", "16.2", "16.3"]
_ENDED += ["17.0", "17.1", "17.2", "18.0", "18.1", "18.2"]


@pytest.mark.parametrize(
    "runtime",
    ["7.3.x-scala2.12", "13.3.x-photon-scala2.12", "13.x-scala2.12", "14.2.x-scala2.12"]
    + [f"{release}.x-photon-scala2.13" for release in _ENDED],
)
def test_a_runtime_without_support_is_outdated(monkeypatch: pytest.MonkeyPatch, runtime: str) -> None:
    findings, manifest = _on_runtimes(monkeypatch, runtime)

    finding = findings[runtime]
    assert "is outdated" in finding.title
    assert (finding.compliance_status, finding.status) == (ComplianceStatus.FAIL, FindingStatus.ACTIVE)
    assert finding.severity == Severity.MEDIUM
    assert finding.raw_data is not None
    assert finding.raw_data["spark_version"] == runtime
    assert finding.raw_data["current_lts_allowlist"] == ["14.3", "15.4", "16.4", "17.3", "18", "19"]
    assert_complete(manifest)


def test_a_runtime_is_supported_until_its_last_day(monkeypatch: pytest.MonkeyPatch) -> None:
    runtime = "14.3.x-scala2.12"
    last_day, _ = _on_runtimes(monkeypatch, runtime, on=datetime(2027, 2, 1, tzinfo=UTC))
    day_after, _ = _on_runtimes(monkeypatch, runtime, on=datetime(2027, 2, 2, tzinfo=UTC))

    assert last_day == {}
    assert day_after[runtime].compliance_status == ComplianceStatus.FAIL
    assert "Supported releases: 15.4 (until 2027-08-19), 16.4" in day_after[runtime].description
    assert day_after[runtime].raw_data is not None
    assert "14.3" not in day_after[runtime].raw_data["current_lts_allowlist"]


def test_18_lts_has_the_same_last_day_under_both_names(monkeypatch: pytest.MonkeyPatch) -> None:
    names = ["18.x-scala2.13", "18.3.x-scala2.13"]
    last_day, _ = _on_runtimes(monkeypatch, *names, on=datetime(2029, 6, 10, tzinfo=UTC))
    day_after, _ = _on_runtimes(monkeypatch, *names, on=datetime(2029, 6, 11, tzinfo=UTC))

    assert last_day == {}
    assert [day_after[name].compliance_status for name in names] == [ComplianceStatus.FAIL] * 2


_NEWER = "it is newer than release 19, the newest one that this collector knows"
_ON_NO_LIST = "is neither on Databricks' list of supported releases nor on its list of ended ones"
_NO_RELEASE = "its name does not give a release"


@pytest.mark.parametrize(
    ("runtime", "reason"),
    [
        pytest.param("19.1.x-scala2.13", _NEWER, id="19.1"),
        pytest.param("20.x-scala2.13", _NEWER, id="20"),
        # The vendor's lists do not name these, so they prove nothing about them.
        pytest.param("17.4.x-scala2.13", f"release 17.4 {_ON_NO_LIST}", id="17.4"),
        pytest.param("18.4.x-scala2.13", f"release 18.4 {_ON_NO_LIST}", id="18.4"),
        pytest.param("14.x-scala2.12", f"release 14 {_ON_NO_LIST}", id="14-without-a-minor-version"),
        pytest.param("dlt:17.3.1-delta-pipelines", _NO_RELEASE, id="managed-pipeline"),
        pytest.param("custom:own", _NO_RELEASE, id="custom"),
    ],
)
def test_a_runtime_this_collector_does_not_know_is_not_called_outdated(
    monkeypatch: pytest.MonkeyPatch, runtime: str, reason: str
) -> None:
    findings, manifest = _on_runtimes(monkeypatch, runtime, "19.x-scala2.13")

    assert list(findings) == [runtime]
    finding = findings[runtime]
    assert "runtime not determined" in finding.title
    assert f"was not determined, because {reason}." in finding.description
    assert (finding.compliance_status, finding.status) == (ComplianceStatus.UNKNOWN, FindingStatus.ACTIVE)
    assert finding.severity == Severity.LOW
    assert finding.source_finding_id == f"databricks-cluster-runtime-not-determined:{runtime}"
    assert_complete(manifest)
    assert manifest.warnings[-1].startswith("clusters: 1 of 2 run a runtime that this collector cannot judge")
    assert runtime in manifest.warnings[-1]


@pytest.mark.parametrize("entry", ["20.x-lts", "20.x", "20.X-scala2.13"])
def test_an_operator_can_add_a_supported_runtime(monkeypatch: pytest.MonkeyPatch, entry: str) -> None:
    monkeypatch.setenv("DATABRICKS_EXTRA_LTS_RUNTIMES", entry)
    findings, manifest = _on_runtimes(monkeypatch, "20.x-scala2.13", "21.x-scala2.13")

    assert list(findings) == ["21.x-scala2.13"]
    assert_complete(manifest)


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
