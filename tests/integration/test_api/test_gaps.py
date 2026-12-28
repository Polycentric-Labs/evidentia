"""TestClient coverage for /api/gap/* endpoints.

Uses the Meridian v2 sample inventory from the examples/ directory as
a realistic fixture. No LLM calls; pure gap-arithmetic pipeline.
"""

from __future__ import annotations

import hashlib
import json
import os
import sys
import tempfile
from datetime import datetime
from pathlib import Path
from typing import Any, cast
from unittest.mock import Mock

import pytest
from evidentia_core.gap_analyzer.reporter import export_report
from evidentia_core.gap_store import list_reports, save_report
from evidentia_core.models.gap import GapAnalysisReport
from fastapi import FastAPI
from fastapi.testclient import TestClient
from jsonschema import Draft7Validator
from referencing import Registry

REPO_ROOT = Path(__file__).resolve().parents[3]
MERIDIAN_V2 = REPO_ROOT / "examples" / "meridian-fintech-v2"


@pytest.fixture
def meridian_inventory() -> str:
    """Return the Meridian v2 baseline inventory YAML as a string."""
    return (MERIDIAN_V2 / "my-controls.yaml").read_text(encoding="utf-8")


class TestGapAnalyze:
    def test_rejects_empty_body(self, api_client: TestClient) -> None:
        r = api_client.post("/api/gap/analyze", json={})
        assert r.status_code == 422

    def test_requires_inventory(self, api_client: TestClient) -> None:
        r = api_client.post(
            "/api/gap/analyze",
            json={"frameworks": ["soc2-tsc"]},
        )
        # 400 (not 422) — runtime body-content validation; structured
        # detail shape (F-V08-DAST-3 status normalization; 2026-07-06
        # error-shape convergence).
        assert r.status_code == 400
        detail = r.json()["detail"]
        assert detail["error"] == "invalid_body"
        assert "inventory_path or inventory_content" in detail["message"]

    @pytest.mark.parametrize(
        "value",
        [
            "!!timestamp soon",
            "!!bool maybe",
            '!!int ""',
            "!!float many",
            "2026-02-30",
            "!!bool {=: maybe}",
            "!!timestamp {=: 2026-01-01}",
        ],
    )
    def test_a_value_that_does_not_fit_its_yaml_type_is_a_wrong_request(
        self, api_client: TestClient, value: str
    ) -> None:
        inventory = f"organization: Example\ncontrols:\n  - id: {value}\n"
        r = api_client.post("/api/gap/analyze", json={"frameworks": ["soc2-tsc"], "inventory_content": inventory})
        assert r.status_code == 400
        assert r.json()["detail"]["error"] == "invalid_body" and r.json()["detail"]["field"] == "inventory_content"

    @pytest.mark.parametrize("bug", [KeyError, TypeError, AttributeError])
    def test_a_bug_in_the_loader_is_no_wrong_request(
        self, api_client: TestClient, monkeypatch: pytest.MonkeyPatch, bug: type[Exception]
    ) -> None:
        # The loader raises a ValueError for everything that is wrong with a file.
        monkeypatch.setattr("evidentia_api.routers.gaps.load_inventory", Mock(side_effect=bug("a bug")))
        with pytest.raises(bug, match="a bug"):
            api_client.post("/api/gap/analyze", json={"frameworks": ["soc2-tsc"], "inventory_content": "controls: []"})

    def test_runs_with_inline_content(self, api_client: TestClient, meridian_inventory: str) -> None:
        r = api_client.post(
            "/api/gap/analyze",
            json={
                "frameworks": ["soc2-tsc"],
                "inventory_content": meridian_inventory,
                "inventory_format": "yaml",
            },
        )
        assert r.status_code == 200, r.text
        report = r.json()
        assert report["total_gaps"] >= 0
        assert "soc2-tsc" in report["frameworks_analyzed"]
        # Organization from the inventory propagates.
        assert report["organization"]

    def test_organization_override_propagates(self, api_client: TestClient, meridian_inventory: str) -> None:
        r = api_client.post(
            "/api/gap/analyze",
            json={
                "frameworks": ["soc2-tsc"],
                "inventory_content": meridian_inventory,
                "organization": "Overridden Org, Inc.",
            },
        )
        assert r.status_code == 200
        assert r.json()["organization"] == "Overridden Org, Inc."

    def test_an_inline_inventory_has_no_path(self, api_client: TestClient, meridian_inventory: str) -> None:
        """The server writes it to a temporary file, which is nothing that the caller has to know."""
        r = api_client.post(
            "/api/gap/analyze", json={"frameworks": ["soc2-tsc"], "inventory_content": meridian_inventory}
        )
        assert r.status_code == 200, r.text
        assert r.json()["inventory_source"] is None
        assert r.json()["inventory_sha256"] == hashlib.sha256(meridian_inventory.encode("utf-8")).hexdigest()
        # With its separators, because on macOS the folder is called "T", and every timestamp has one.
        folder = f"{os.sep}{Path(tempfile.gettempdir()).name}{os.sep}"
        assert json.dumps(folder)[1:-1] not in r.text

    def test_an_inventory_on_the_server_keeps_its_path(
        self, api_client: TestClient, meridian_inventory: str, tmp_path: Path
    ) -> None:
        inventory = tmp_path / "my-controls.yaml"
        inventory.write_text(meridian_inventory, encoding="utf-8")
        r = api_client.post("/api/gap/analyze", json={"frameworks": ["soc2-tsc"], "inventory_path": inventory.name})
        assert r.status_code == 200, r.text
        assert Path(r.json()["inventory_source"]) == inventory.resolve()
        assert r.json()["inventory_sha256"] is None

    def test_half_of_a_surrogate_pair_in_the_path_is_a_400(self, api_client: TestClient) -> None:
        """JSON can carry one, and Linux and macOS have no file name for it."""
        body = rb'{"frameworks": ["soc2-tsc"], "inventory_path": "\ud800.yaml"}'
        r = api_client.post("/api/gap/analyze", content=body, headers={"content-type": "application/json"})
        assert r.status_code == 400, r.text
        assert r.json()["detail"]["error"] == "invalid_body"

    def test_a_changed_inventory_can_be_compared_with_the_earlier_one(self, api_client: TestClient) -> None:
        """The console uploads a file, and its Gap Diff page needs both reports."""
        for status in ("not_implemented", "implemented"):
            inventory = {"organization": "Acme", "controls": [{"id": "CC6.1", "status": status}]}
            request = {
                "frameworks": ["soc2-tsc"],
                "inventory_format": "json",
                "inventory_content": json.dumps(inventory),
            }
            assert api_client.post("/api/gap/analyze", json=request).status_code == 200

        head, base = (row["key"] for row in api_client.get("/api/gap/reports").json()["reports"])
        diff = api_client.post("/api/gap/diff", json={"base_key": base, "head_key": head})
        assert diff.status_code == 200, diff.text
        assert [entry["control_id"] for entry in diff.json()["entries"] if entry["status"] == "closed"] == ["CC6.1"]

    def test_the_next_run_takes_the_place_of_the_last(self, api_client: TestClient, meridian_inventory: str) -> None:
        request = {"frameworks": ["soc2-tsc"], "inventory_content": meridian_inventory}
        runs = [api_client.post("/api/gap/analyze", json=request).json()["id"] for _ in range(2)]

        stored = api_client.get("/api/gap/reports").json()["reports"]
        assert len(stored) == 1
        assert api_client.get(f"/api/gap/reports/{stored[0]['key']}").json()["id"] == runs[1]

    @pytest.mark.parametrize("named_in", ["request", "inventory"])
    def test_two_systems_of_one_organization_keep_their_reports(self, api_client: TestClient, named_in: str) -> None:
        for system in ("Payroll", "Web Shop"):
            inventory = {"organization": "Acme", "controls": [{"id": "CC6.1", "status": "implemented"}]}
            request: dict[str, Any] = {"frameworks": ["soc2-tsc"], "inventory_format": "json"}
            (request if named_in == "request" else inventory)["system_name"] = system
            r = api_client.post("/api/gap/analyze", json={**request, "inventory_content": json.dumps(inventory)})
            assert r.status_code == 200, r.text
            assert r.json()["system_name"] == system

        stored = api_client.get("/api/gap/reports").json()["reports"]
        names = [api_client.get(f"/api/gap/reports/{entry['key']}").json()["system_name"] for entry in stored]
        assert sorted(names) == ["Payroll", "Web Shop"]


class TestGapReports:
    def test_empty_store_returns_empty_list(self, api_client: TestClient) -> None:
        r = api_client.get("/api/gap/reports")
        assert r.status_code == 200
        assert r.json()["total"] == 0
        assert r.json()["reports"] == []

    def test_analyze_then_list_shows_report(self, api_client: TestClient, meridian_inventory: str) -> None:
        # Analyze once so the gap store has something.
        api_client.post(
            "/api/gap/analyze",
            json={
                "frameworks": ["soc2-tsc"],
                "inventory_content": meridian_inventory,
            },
        )
        r = api_client.get("/api/gap/reports")
        assert r.status_code == 200
        payload = r.json()
        assert payload["total"] >= 1
        report_meta = payload["reports"][0]
        assert set(report_meta.keys()) >= {
            "key",
            "mtime_iso",
            "size_bytes",
            "organization",
            "frameworks_analyzed",
        }
        assert report_meta["organization"]

    def test_the_rows_of_two_runs_can_be_told_apart(self, api_client: TestClient) -> None:
        """Two runs of one inventory may differ in this name only, and a push starts from a row."""
        inventory = json.dumps({"organization": "Acme", "controls": [{"id": "CC6.1", "status": "implemented"}]})
        names = {"Payroll 2026-11", "Payroll 2026-12", None}
        for name in names:
            request = {"frameworks": ["soc2-tsc"], "inventory_content": inventory, "inventory_format": "json"}
            r = api_client.post("/api/gap/analyze", json={**request, "system_name": name})
            assert r.status_code == 200, r.text

        rows = api_client.get("/api/gap/reports").json()["reports"]
        assert len(rows) == 3
        for row in rows:
            report = api_client.get(f"/api/gap/reports/{row['key']}").json()
            assert row["system_name"] == report["system_name"]
        assert {row["system_name"] for row in rows} == names

    def test_a_report_from_before_the_system_name_has_a_row(
        self, api_client: TestClient, meridian_inventory: str
    ) -> None:
        api_client.post("/api/gap/analyze", json={"frameworks": ["soc2-tsc"], "inventory_content": meridian_inventory})
        (path,) = list_reports()
        report = json.loads(path.read_text(encoding="utf-8"))
        del report["system_name"]
        path.write_text(json.dumps(report), encoding="utf-8")
        (row,) = api_client.get("/api/gap/reports").json()["reports"]
        assert (row["organization"], row["system_name"]) == (report["organization"], None)

    @pytest.mark.skipif(sys.platform != "win32", reason="only Windows refuses to open a file that is being replaced")
    def test_a_report_that_is_being_replaced_has_a_row(
        self, api_client: TestClient, synthetic_vex_report: GapAnalysisReport, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        path = save_report(synthetic_vex_report)
        original = Path.read_text
        refused: list[Path] = []

        def refuse_once(self: Path, *args: Any, **kwargs: Any) -> str:
            if self == path and not refused:
                refused.append(self)
                raise PermissionError(13, "Permission denied", str(self))
            return original(self, *args, **kwargs)

        monkeypatch.setattr(Path, "read_text", refuse_once)

        body = api_client.get("/api/gap/reports").json()

        assert ([row["key"] for row in body["reports"]], refused) == ([path.stem], [path])

    def test_a_report_that_is_deleted_meanwhile_is_not_missing(
        self, api_client: TestClient, synthetic_vex_report: GapAnalysisReport, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from evidentia_api.routers import gaps as routes

        path = save_report(synthetic_vex_report)
        monkeypatch.setattr(routes, "list_reports", lambda: [path.with_name("a" * 16 + ".json"), path])

        body = api_client.get("/api/gap/reports").json()

        assert (body["total"], body["unreadable_records"]) == (1, 0)


class TestGapExport:
    """Coverage for POST /api/gap/export — reuses the CLI emitters."""

    def _analyze(self, api_client: TestClient, meridian_inventory: str) -> dict[str, Any]:
        r = api_client.post(
            "/api/gap/analyze",
            json={
                "frameworks": ["soc2-tsc"],
                "inventory_content": meridian_inventory,
            },
        )
        assert r.status_code == 200, r.text
        return cast(dict[str, Any], r.json())

    def test_rejects_unknown_format(self, api_client: TestClient, meridian_inventory: str) -> None:
        report = self._analyze(api_client, meridian_inventory)
        # 'console' is a gap-*diff* format, not a gap-*report* format.
        r = api_client.post(
            "/api/gap/export",
            json={"format": "console", "report": report},
        )
        assert r.status_code == 400
        detail = r.json()["detail"]
        assert detail["error"] == "unsupported_format"
        assert detail["format"] == "console"
        assert "Unsupported format" in detail["message"]

    def test_requires_exactly_one_source(self, api_client: TestClient, meridian_inventory: str) -> None:
        # Neither report nor report_key.
        r = api_client.post("/api/gap/export", json={"format": "json"})
        assert r.status_code == 400
        report = self._analyze(api_client, meridian_inventory)
        # Both report and report_key.
        r2 = api_client.post(
            "/api/gap/export",
            json={
                "format": "json",
                "report": report,
                "report_key": "0123456789abcdef",
            },
        )
        assert r2.status_code == 400

    def test_inline_json_export_roundtrips(self, api_client: TestClient, meridian_inventory: str) -> None:
        report = self._analyze(api_client, meridian_inventory)
        r = api_client.post(
            "/api/gap/export",
            json={"format": "json", "report": report},
        )
        assert r.status_code == 200, r.text
        assert r.headers["content-type"].startswith("application/json")
        cd = r.headers["content-disposition"]
        assert cd.startswith("attachment;")
        assert cd.endswith('.json"')
        # The exported JSON parses back to a report with the same id.
        exported = json.loads(r.content)
        assert exported["id"] == report["id"]
        assert exported["organization"] == report["organization"]

    def test_sarif_export_has_sarif_media_type(self, api_client: TestClient, meridian_inventory: str) -> None:
        report = self._analyze(api_client, meridian_inventory)
        r = api_client.post(
            "/api/gap/export",
            json={"format": "sarif", "report": report},
        )
        assert r.status_code == 200, r.text
        assert r.headers["content-type"].startswith("application/sarif+json")
        assert r.headers["content-disposition"].endswith('.sarif"')

        sarif = json.loads(r.content)
        assert sarif.get("version") == "2.1.0"

    def test_export_by_report_key(self, api_client: TestClient, meridian_inventory: str) -> None:
        # Analyze persists to the gap store; export by the stored key.
        self._analyze(api_client, meridian_inventory)
        reports = api_client.get("/api/gap/reports").json()["reports"]
        key = reports[0]["key"]
        r = api_client.post(
            "/api/gap/export",
            json={"format": "csv", "report_key": key},
        )
        assert r.status_code == 200, r.text
        assert r.headers["content-type"].startswith("text/csv")
        # CSV header row is present.
        assert r.content.split(b"\n", 1)[0].startswith(b"gap_id,")

    def test_export_missing_key_is_404(self, api_client: TestClient) -> None:
        r = api_client.post(
            "/api/gap/export",
            json={"format": "json", "report_key": "0123456789abcdef"},
        )
        assert r.status_code == 404
        detail = r.json()["detail"]
        assert detail["error"] == "not_found"
        assert detail["resource"] == "gap_report"

    def test_filename_is_sanitized(self, api_client: TestClient, meridian_inventory: str) -> None:
        report = self._analyze(api_client, meridian_inventory)
        # Inject a hostile organization name with path + header chars.
        report["organization"] = '../../etc/passwd "evil'
        r = api_client.post(
            "/api/gap/export",
            json={"format": "json", "report": report},
        )
        assert r.status_code == 200, r.text
        cd = r.headers["content-disposition"]
        # No path separators or quotes leaked into the filename.
        assert "/" not in cd.split("filename=", 1)[1]
        assert ".." not in cd


class TestGapDiff:
    def test_rejects_invalid_key(self, api_client: TestClient) -> None:
        r = api_client.post(
            "/api/gap/diff",
            json={"base_key": "not-a-hex-key", "head_key": "also-bad"},
        )
        # 400 (not 422) — runtime body-content validation; structured
        # detail shape (F-V08-DAST-3 status normalization; 2026-07-06
        # error-shape convergence).
        assert r.status_code == 400
        detail = r.json()["detail"]
        assert detail["error"] == "invalid_id"
        assert detail["resource"] == "gap_report"

    def test_missing_report_returns_404(self, api_client: TestClient) -> None:
        r = api_client.post(
            "/api/gap/diff",
            json={
                "base_key": "0123456789abcdef",
                "head_key": "fedcba9876543210",
            },
        )
        assert r.status_code == 404

    def test_diff_between_same_report_has_all_unchanged(self, api_client: TestClient, meridian_inventory: str) -> None:
        # Analyze once -> one report in store. Diff it against itself.
        r1 = api_client.post(
            "/api/gap/analyze",
            json={
                "frameworks": ["soc2-tsc"],
                "inventory_content": meridian_inventory,
            },
        )
        assert r1.status_code == 200
        reports = api_client.get("/api/gap/reports").json()["reports"]
        key = reports[0]["key"]
        r2 = api_client.post(
            "/api/gap/diff",
            json={"base_key": key, "head_key": key},
        )
        assert r2.status_code == 200
        diff = r2.json()
        # Self-diff: no opened/closed/changed; all unchanged (or zero gaps).
        summary = diff["summary"]
        assert summary["opened"] == 0
        assert summary["closed"] == 0
        assert summary["severity_increased"] == 0
        assert summary["severity_decreased"] == 0

    def test_a_framework_that_the_head_report_leaves_out_is_named(
        self, api_client: TestClient, meridian_inventory: str
    ) -> None:
        keys = []
        for frameworks in (["soc2-tsc", "nist-800-53-rev5-moderate"], ["soc2-tsc"]):
            body = {"frameworks": frameworks, "inventory_content": meridian_inventory}
            assert api_client.post("/api/gap/analyze", json=body).status_code == 200
            stored = api_client.get("/api/gap/reports").json()["reports"]
            keys.append(next(r["key"] for r in stored if r["frameworks_analyzed"] == frameworks))
        diff = api_client.post("/api/gap/diff", json={"base_key": keys[0], "head_key": keys[1]}).json()
        assert diff["frameworks_missing_from_head"] == ["nist-800-53-rev5-moderate"]
        assert diff["summary"]["closed"] == 0
        assert {entry["framework"] for entry in diff["entries"]} == {"soc2-tsc"}


class TestGapsOpenApiErrorDocs:
    """2026-07-06 error-shape convergence: every deliberate 4xx the
    gaps router raises is documented on its OpenAPI operation."""

    def test_gaps_error_statuses_documented_in_openapi(self, api_client: TestClient) -> None:
        schema = api_client.get("/api/openapi.json").json()
        expected: list[tuple[str, str, list[str]]] = [
            ("/api/gap/analyze", "post", ["400"]),
            ("/api/gap/export", "post", ["400", "404"]),
            ("/api/gap/reports/{key}", "get", ["400", "404"]),
            ("/api/gap/diff", "post", ["400", "404"]),
        ]
        for path, method, statuses in expected:
            responses = schema["paths"][path][method]["responses"]
            for status in statuses:
                assert status in responses, f"{method.upper()} {path} missing {status}"


@pytest.fixture
def synthetic_vex_report() -> GapAnalysisReport:
    """An empty control-gap report with a fixed, offset-bearing source clock."""
    return GapAnalysisReport(
        id="synthetic-vex-surface",
        organization="Synthetic VEX Review",
        frameworks_analyzed=["soc2-tsc"],
        analyzed_at=datetime.fromisoformat("2026-01-01T00:00:00+05:30"),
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


class TestVexVersionExport:
    @pytest.mark.parametrize("version", [None, "1.6", "1.7"])
    @pytest.mark.parametrize("stored", [False, True])
    def test_real_export_bytes_version_and_cleanup(
        self,
        api_client: TestClient,
        synthetic_vex_report: GapAnalysisReport,
        monkeypatch: pytest.MonkeyPatch,
        version: str | None,
        stored: bool,
    ) -> None:
        from evidentia_api.routers import gaps as routes
        from evidentia_core.gap_store import save_report

        original = synthetic_vex_report.model_dump(mode="json")
        body: dict[str, Any] = {"format": "cyclonedx-vex"}
        if stored:
            path = save_report(synthetic_vex_report)
            body["report_key"] = path.stem
        else:
            body["report"] = original
        if version is not None:
            body["vex_spec_version"] = version
        captured: list[tuple[Path, bytes]] = []
        real_export = export_report

        def record_export(*args: Any, **kwargs: Any) -> Path:
            result = real_export(*args, **kwargs)
            captured.append((result, result.read_bytes()))
            return result

        monkeypatch.setattr(routes, "export_report", record_export)
        response = api_client.post("/api/gap/export", json=body)
        assert response.status_code == 200, response.text
        assert len(captured) == 1
        assert response.content == captured[0][1]
        assert not captured[0][0].exists()
        assert response.headers["content-type"] == "application/vnd.cyclonedx+json"
        assert response.headers["content-disposition"] == 'attachment; filename="Synthetic-VEX-Review.vex.cdx.json"'
        document = response.json()
        assert document["bomFormat"] == "CycloneDX"
        assert document["specVersion"] == (version or "1.6")
        assert document["metadata"]["timestamp"] == "2025-12-31T18:30:00.000000Z"
        assert document["vulnerabilities"] == []
        assert synthetic_vex_report.model_dump(mode="json") == original
        schema = json.loads(
            (REPO_ROOT / "tests/fixtures/cyclonedx" / f"bom-{version or '1.6'}.schema.json").read_bytes()
        )
        Draft7Validator(schema, registry=Registry()).validate(document)

    @pytest.mark.parametrize("value", ["1.5", "1.8", " 1.7", "1.7 ", "", None, True, 1.7, [], {}])
    def test_invalid_typed_selector_precedes_endpoint_effects(
        self,
        api_client: TestClient,
        monkeypatch: pytest.MonkeyPatch,
        value: Any,
    ) -> None:
        from evidentia_api.routers import gaps as routes

        effects = Mock(side_effect=AssertionError("endpoint effect before validation"))
        monkeypatch.setattr(routes, "load_report_by_key", effects)
        monkeypatch.setattr(tempfile, "NamedTemporaryFile", effects)
        response = api_client.post(
            "/api/gap/export",
            json={
                "format": "cyclonedx-vex",
                "report_key": "0123456789abcdef",
                "vex_spec_version": value,
            },
        )
        assert response.status_code == 422
        effects.assert_not_called()

    @pytest.mark.parametrize("version", ["1.6", "1.7"])
    def test_cross_format_presence_refuses_before_store_or_temp(
        self,
        api_client: TestClient,
        monkeypatch: pytest.MonkeyPatch,
        version: str,
    ) -> None:
        from evidentia_api.routers import gaps as routes

        effects = Mock(side_effect=AssertionError("cross-format effect"))
        monkeypatch.setattr(routes, "load_report_by_key", effects)
        monkeypatch.setattr(tempfile, "NamedTemporaryFile", effects)
        response = api_client.post(
            "/api/gap/export",
            json={
                "format": "json",
                "report_key": "0123456789abcdef",
                "vex_spec_version": version,
            },
        )
        assert response.status_code == 400
        assert response.json()["detail"]["error"] == "invalid_body"
        assert "vex_spec_version" in response.json()["detail"]["message"]
        effects.assert_not_called()

    @pytest.mark.parametrize(
        "format,error,fragment",
        [
            ("bad", "unsupported_format", "Unsupported format"),
            ("json", "invalid_body", "exactly one"),
        ],
    )
    def test_format_and_xor_precedence(
        self,
        api_client: TestClient,
        format: str,
        error: str,
        fragment: str,
    ) -> None:
        body: dict[str, Any] = {"format": format, "vex_spec_version": "1.7"}
        response = api_client.post("/api/gap/export", json=body)
        assert response.status_code == 400
        assert response.json()["detail"]["error"] == error
        assert fragment in response.json()["detail"]["message"]

    def test_both_sources_keep_xor_precedence(
        self,
        api_client: TestClient,
        synthetic_vex_report: GapAnalysisReport,
    ) -> None:
        response = api_client.post(
            "/api/gap/export",
            json={
                "format": "json",
                "vex_spec_version": "1.7",
                "report_key": "0123456789abcdef",
                "report": synthetic_vex_report.model_dump(mode="json"),
            },
        )
        assert response.status_code == 400
        assert "exactly one" in response.json()["detail"]["message"]

    @pytest.mark.parametrize(
        "timestamp", ["2026-01-01T00:00:00", "0001-01-01T00:00:00+01:00", "9999-12-31T23:59:59-01:00"]
    )
    def test_invalid_source_clock_is_fixed_body_error_and_temp_is_removed(
        self,
        api_client: TestClient,
        synthetic_vex_report: GapAnalysisReport,
        monkeypatch: pytest.MonkeyPatch,
        timestamp: str,
    ) -> None:
        real_temp = tempfile.NamedTemporaryFile
        paths: list[Path] = []

        def capture_temp(*args: Any, **kwargs: Any) -> Any:
            result = real_temp(*args, **kwargs)
            paths.append(Path(result.name))
            return result

        monkeypatch.setattr(tempfile, "NamedTemporaryFile", capture_temp)
        source = synthetic_vex_report.model_dump(mode="json")
        source["analyzed_at"] = timestamp
        response = api_client.post("/api/gap/export", json={"format": "cyclonedx-vex", "report": source})
        assert response.status_code == 400
        assert response.json()["detail"]["error"] == "invalid_body"
        assert response.json()["detail"]["message"] == "VEX requires an aware timestamp representable in UTC"
        assert len(paths) == 1 and not paths[0].exists()

    def test_unknown_field_and_auth_remain_before_export(
        self,
        api_client: TestClient,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        from evidentia_api.routers import gaps as routes
        from evidentia_core.plugins.auth._base import AuthResult

        effects = Mock(side_effect=AssertionError("unexpected export effect"))
        monkeypatch.setattr(routes, "load_report_by_key", effects)
        response = api_client.post("/api/gap/export", json={"unknown_vex_option": "1.7"})
        assert response.status_code == 422
        provider = Mock()
        provider.authenticate.return_value = AuthResult(authenticated=False, reason="synthetic denial")
        provider.name.return_value = "synthetic"
        cast(FastAPI, api_client.app).state.auth_provider = provider
        response = api_client.post("/api/gap/export", json={"vex_spec_version": None})
        assert response.status_code == 401
        provider.authenticate.assert_called_once()
        effects.assert_not_called()

    def test_schema_is_nonnullable_closed_default_with_presence_metadata(self) -> None:
        from evidentia_api.schemas import GapExportRequest

        schema = GapExportRequest.model_json_schema()
        value = schema["properties"]["vex_spec_version"]
        assert value["type"] == "string"
        assert value["enum"] == ["1.6", "1.7"]
        assert value["default"] == "1.6"
        assert "vex_spec_version" not in schema.get("required", [])
        assert schema["additionalProperties"] is False
        assert "vex_spec_version" not in GapExportRequest().model_fields_set
        assert "vex_spec_version" in GapExportRequest(vex_spec_version="1.6").model_fields_set

    @pytest.mark.parametrize(
        "key,status,error",
        [("../outside", 400, "invalid_id"), ("0123456789abcdef", 404, "not_found")],
    )
    def test_vex_stored_key_errors_precede_export_file(
        self,
        api_client: TestClient,
        monkeypatch: pytest.MonkeyPatch,
        key: str,
        status: int,
        error: str,
    ) -> None:
        effects = Mock(side_effect=AssertionError("temporary file before stored-report validation"))
        monkeypatch.setattr(tempfile, "NamedTemporaryFile", effects)
        response = api_client.post(
            "/api/gap/export",
            json={"format": "cyclonedx-vex", "vex_spec_version": "1.7", "report_key": key},
        )
        assert response.status_code == status
        assert response.json()["detail"]["error"] == error
        effects.assert_not_called()

    @pytest.mark.parametrize("format", ["ocsf", "ocsf-detection"])
    def test_non_vex_optional_feature_refusal_retains_cleanup(
        self,
        api_client: TestClient,
        synthetic_vex_report: GapAnalysisReport,
        monkeypatch: pytest.MonkeyPatch,
        format: str,
    ) -> None:
        from evidentia_api.routers import gaps as routes
        from evidentia_core.ocsf.finding_mapping import OCSFMappingError

        paths: list[Path] = []

        def unavailable(_report: GapAnalysisReport, path: Path, **kwargs: Any) -> Path:
            assert kwargs == {"format": format}
            assert path.exists()
            paths.append(path)
            raise OCSFMappingError("synthetic optional dependency absence")

        monkeypatch.setattr(routes, "export_report", unavailable)
        response = api_client.post(
            "/api/gap/export",
            json={"format": format, "report": synthetic_vex_report.model_dump(mode="json")},
        )
        assert response.status_code == 400
        assert response.json()["detail"]["error"] == "feature_unavailable"
        assert response.json()["detail"]["format"] == format
        assert len(paths) == 1 and not paths[0].exists()

    @pytest.mark.parametrize(
        ("running", "advice"),
        [
            (
                (3, 14),
                "synthetic absence. Install the server's [ocsf] extra (pip install 'evidentia-core[ocsf]') "
                "to enable OCSF export formats.",
            ),
            (
                (3, 15),
                "py-ocsf-models has no release for Python 3.15 yet. Use Python 3.14 or earlier for this feature.",
            ),
        ],
    )
    def test_ocsf_refusal_gives_advice_that_works_on_the_running_python(
        self,
        api_client: TestClient,
        synthetic_vex_report: GapAnalysisReport,
        monkeypatch: pytest.MonkeyPatch,
        running: tuple[int, int],
        advice: str,
    ) -> None:
        from evidentia_api.routers import gaps as routes
        from evidentia_core import _python_support
        from evidentia_core.ocsf.finding_mapping import OCSFMappingError

        monkeypatch.setattr(_python_support, "_RUNNING", running)
        monkeypatch.setattr(routes, "export_report", Mock(side_effect=OCSFMappingError("synthetic absence")))
        response = api_client.post(
            "/api/gap/export",
            json={"format": "ocsf", "report": synthetic_vex_report.model_dump(mode="json")},
        )
        assert response.status_code == 400
        assert response.json()["detail"]["message"] == f"Format 'ocsf' is unavailable: {advice}"
