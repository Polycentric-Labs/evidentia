"""Smoke coverage for the SSE endpoints (/api/risk/generate, /api/explain/...).

These endpoints call the LLM, so full happy-path tests require a live API
key. Here we cover the validation + 404 paths + structural response shape
so regressions in the router wiring are caught in CI without making
actual LLM calls. For a failed generation only LiteLLM is replaced.
"""

from __future__ import annotations

import json
import logging
from pathlib import Path
from typing import Any

import litellm
import pytest
from evidentia_core.gap_store import save_report
from evidentia_core.models.gap import ControlGap, GapAnalysisReport, GapSeverity, ImplementationEffort
from fastapi.testclient import TestClient


class TestRiskGenerateValidation:
    def test_missing_report_returns_404(self, api_client: TestClient) -> None:
        r = api_client.post(
            "/api/risk/generate",
            json={"report_key": "0123456789abcdef", "top_n": 1},
        )
        # SSE endpoints are queried via POST; FastAPI still returns 404 JSON
        # for missing upstream resources (the handler raises HTTPException
        # before starting the stream).
        assert r.status_code == 404
        assert r.json()["detail"]["error"] == "not_found"

    def test_invalid_key_returns_400(self, api_client: TestClient) -> None:
        r = api_client.post(
            "/api/risk/generate",
            json={"report_key": "not-hex", "top_n": 1},
        )
        # 400 (not 422) — runtime body-content validation (the Pydantic
        # parser accepts the string, then the report-key validator
        # rejects it). The F-V08-DAST-3 status normalization is
        # unchanged; the detail is the structured object from
        # evidentia_api.errors.
        assert r.status_code == 400
        assert r.json()["detail"]["error"] == "invalid_id"

    def test_top_n_out_of_range(self, api_client: TestClient) -> None:
        r = api_client.post(
            "/api/risk/generate",
            json={"report_key": "0123456789abcdef", "top_n": 99},
        )
        # Pydantic Field(le=50) should reject top_n>50.
        assert r.status_code == 422

    def test_context_path_outside_working_directory_returns_400(self, api_client: TestClient, tmp_path: Path) -> None:
        # v0.13.0 review H2: context_path is a server path from the body.
        # It is confined to the working directory before anything touches
        # the filesystem, so it cannot act as an existence oracle. The
        # check runs before the report lookup, so no stored report is
        # needed and the missing report does not mask the 400.
        outside = tmp_path.parent / "outside-the-working-directory.yaml"
        r = api_client.post(
            "/api/risk/generate",
            json={"report_key": "0123456789abcdef", "top_n": 1, "context_path": str(outside)},
        )
        assert r.status_code == 400, r.text
        detail = r.json()["detail"]
        assert detail["error"] == "invalid_body"
        assert detail["field"] == "context_path"
        assert str(outside) not in detail["message"]

    def test_context_path_inside_working_directory_reaches_report_lookup(
        self, api_client: TestClient, tmp_path: Path
    ) -> None:
        inside = tmp_path / "system-context.yaml"
        r = api_client.post(
            "/api/risk/generate",
            json={"report_key": "0123456789abcdef", "top_n": 1, "context_path": str(inside)},
        )
        assert r.status_code == 404, r.text
        assert r.json()["detail"]["error"] == "not_found"


class TestExplainValidation:
    def test_unknown_framework_returns_404(self, api_client: TestClient) -> None:
        r = api_client.post("/api/explain/does-not-exist/AC-2")
        assert r.status_code == 404
        detail = r.json()["detail"]
        assert detail["error"] == "not_found"
        assert detail["resource"] == "framework"

    def test_unknown_control_returns_404(self, api_client: TestClient) -> None:
        r = api_client.post("/api/explain/nist-800-53-mod/NOPE-999")
        assert r.status_code == 404
        detail = r.json()["detail"]
        assert detail["error"] == "not_found"
        assert detail["resource"] == "control"

    def test_a_former_framework_id_counts_as_the_current_one(
        self, api_client: TestClient, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        asked: list[str] = []

        class Generator:
            def __init__(self, **_: object) -> None: ...

            def generate(self, *, framework_id: str, **_: object) -> None:
                asked.append(framework_id)
                raise RuntimeError("The test ends here.")

        monkeypatch.setattr("evidentia_ai.explain.ExplanationGenerator", Generator)
        with pytest.warns(DeprecationWarning, match="occ-sr-26-02"):
            r = api_client.post("/api/explain/occ-sr-26-02/I.1")

        # The cache and the answer go by the ID that the generator gets.
        assert asked == ["occ-sr-26-2"]
        assert '"framework": "occ-sr-26-2"' in r.text and "occ-sr-26-02" not in r.text

    def test_explain_error_statuses_documented_in_openapi(self, api_client: TestClient) -> None:
        """2026-07-06 error-shape convergence: the deliberate 404s +
        the deliberate 500 (evidentia-ai import failure) are documented
        on the explain operation."""
        schema = api_client.get("/api/openapi.json").json()
        expected: list[tuple[str, str, list[str]]] = [
            (
                "/api/explain/{framework}/{control_id}",
                "post",
                ["404", "500"],
            ),
        ]
        for path, method, statuses in expected:
            responses = schema["paths"][path][method]["responses"]
            for status in statuses:
                assert status in responses, f"{method.upper()} {path} missing {status}"


WRITTEN = "The model wrote this about the payroll system."
GAP = ControlGap(
    framework="nist-800-53-rev5-moderate",
    control_id="AC-2",
    control_title="Account Management",
    control_description="Manage system accounts.",
    gap_severity=GapSeverity.HIGH,
    implementation_status="missing",
    gap_description="No automated lifecycle.",
    remediation_guidance="Automate it.",
    implementation_effort=ImplementationEffort.MEDIUM,
)
CONTEXT = {
    "organization": "Acme",
    "system_name": "Payroll",
    "system_description": "Pays people.",
    "hosting": "On premises.",
}


@pytest.mark.parametrize("what", ["risk", "explain"])
class TestFailedGeneration:
    """The caller gets an ID, and the server log has the error under that ID."""

    @staticmethod
    def _generate(what: str, client: TestClient, folder: Path) -> tuple[str, str]:
        """Return the answer and the ID in it."""
        if what == "explain":
            answer = client.post("/api/explain/nist-csf-2.0/GV.OC-01?refresh=true&model=gpt-4o").text
            [last] = [line for line in answer.splitlines() if "request_id" in line]
            return answer, json.loads(last.removeprefix("data: "))["request_id"]
        report = GapAnalysisReport(
            organization="Acme",
            frameworks_analyzed=[GAP.framework],
            total_controls_required=1,
            total_controls_in_inventory=0,
            total_gaps=1,
            critical_gaps=0,
            high_gaps=1,
            medium_gaps=0,
            low_gaps=0,
            informational_gaps=0,
            coverage_percentage=0.0,
            gaps=[GAP],
        )
        context = folder / "system-context.yaml"
        context.write_text(json.dumps(CONTEXT), encoding="utf-8")
        body = {"report_key": save_report(report).stem, "context_path": str(context), "model": "gpt-4o"}
        return client.post("/api/risk/generate", json=body).text, GAP.id

    @staticmethod
    def _provider(monkeypatch: pytest.MonkeyPatch, answer: Any) -> None:
        def completion(**request: Any) -> Any:
            if isinstance(answer, Exception):
                raise answer
            function = {"name": request["tools"][0]["function"]["name"], "arguments": json.dumps(answer)}
            call = {"id": "1", "type": "function", "function": function}
            message = {"role": "assistant", "content": None, "tool_calls": [call]}
            return litellm.ModelResponse(choices=[{"finish_reason": "tool_calls", "message": message}])

        async def acompletion(**request: Any) -> Any:
            return completion(**request)

        monkeypatch.setattr(litellm, "completion", completion)
        monkeypatch.setattr(litellm, "acompletion", acompletion)

    def test_the_answers_of_the_model_stay_out_of_the_log(
        self,
        what: str,
        api_client: TestClient,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        caplog: pytest.LogCaptureFixture,
    ) -> None:
        caplog.set_level(logging.INFO)
        self._provider(monkeypatch, {"asset": WRITTEN})
        answer, identifier = self._generate(what, api_client, tmp_path)
        assert "LLMValidationError" in answer
        [line] = [record for record in caplog.records if record.name.startswith("evidentia_api.routers")]
        assert line.levelno == logging.ERROR
        assert identifier in line.getMessage()
        assert "LLMValidationError" in line.getMessage()
        assert WRITTEN not in answer + caplog.text

    def test_the_log_has_the_whole_error_of_the_provider(
        self,
        what: str,
        api_client: TestClient,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        caplog: pytest.LogCaptureFixture,
    ) -> None:
        refused = litellm.AuthenticationError(message="No such key.", llm_provider="openai", model="gpt-4o")
        self._provider(monkeypatch, refused)
        answer, identifier = self._generate(what, api_client, tmp_path)
        assert "No such key." not in answer
        [line] = [record for record in caplog.records if record.name.startswith("evidentia_api.routers")]
        assert identifier in line.getMessage()
        assert line.exc_info is not None
        assert "AuthenticationError: No such key." in caplog.text


class TestOpenApi:
    def test_openapi_schema_includes_all_routers(self, api_client: TestClient) -> None:
        r = api_client.get("/api/openapi.json")
        assert r.status_code == 200
        paths = r.json()["paths"]
        # Spot-check that every router we register is reachable.
        assert "/api/health" in paths
        assert "/api/version" in paths
        assert "/api/config" in paths
        assert "/api/doctor" in paths
        assert "/api/doctor/check-air-gap" in paths
        assert "/api/llm-status" in paths
        assert "/api/frameworks" in paths
        assert "/api/gap/analyze" in paths
        assert "/api/gap/reports" in paths
        assert "/api/gap/diff" in paths
        assert "/api/risk/generate" in paths
        assert "/api/init/wizard" in paths
