"""The server asks the model that its pages show and judge.

An evidentia.yaml with another model lies beside the file that the operator named, so a route that skips the
named one asks a model that nobody chose for this server.
"""

from __future__ import annotations

from collections.abc import Callable
from pathlib import Path

import pytest
from evidentia_api.routers import doctor
from evidentia_core.gap_store import save_report
from evidentia_core.models.gap import ControlGap, GapAnalysisReport
from evidentia_core.network_guard import inspect_llm_endpoint
from fastapi.testclient import TestClient
from httpx import Response

PAGE = "/api/doctor/check-air-gap"
STATUS = "/api/llm-status"


def _configuration(path: Path, model: str, temperature: float) -> None:
    path.write_text(f"llm:\n  model: {model}\n  temperature: {temperature}\n", encoding="utf-8")


@pytest.fixture
def named(api_environment: None, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """The file that the operator named, beside the one of the folder, and nothing in the environment."""
    for name in ("EVIDENTIA_LLM_MODEL", "EVIDENTIA_LLM_TEMPERATURE"):
        monkeypatch.delenv(name, raising=False)
    for name in ("OLLAMA_API_BASE", "OPENAI_API_BASE", "OPENAI_BASE_URL"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("EVIDENTIA_EXPLAIN_CACHE_DIR", str(tmp_path / "cache"))
    path = tmp_path / "named.yaml"
    _configuration(path, "ollama/named", 0.3)
    _configuration(tmp_path / "evidentia.yaml", "ollama/folder", 0.2)
    monkeypatch.setenv("EVIDENTIA_API_CONFIG_FILE", str(path))
    return path


@pytest.fixture
def asked(monkeypatch: pytest.MonkeyPatch) -> list[tuple[str, float]]:
    """The model and the temperature of every request that leaves for a provider. None gets an answer."""
    requests: list[tuple[str, float]] = []

    def completion(*, model: str, temperature: float, **_: object) -> None:
        requests.append((model, temperature))
        raise RuntimeError("synthetic provider")

    async def acompletion(*, model: str, temperature: float, **_: object) -> None:
        completion(model=model, temperature=temperature)

    monkeypatch.setattr("litellm.completion", completion)
    monkeypatch.setattr("litellm.acompletion", acompletion)
    return requests


def _explain(client: TestClient, model: str | None = None) -> Response:
    return client.post("/api/explain/nist-800-53-mod/AC-2", params={"model": model} if model else {})


def _generate(client: TestClient, model: str | None = None) -> Response:
    Path("context.yaml").write_text(
        "organization: Synthetic Co\nsystem_name: Synthetic System\nsystem_description: minimal\nhosting: cloud\n",
        encoding="utf-8",
    )
    gap = ControlGap(
        framework="nist-800-53-mod",
        control_id="AC-2",
        control_title="Account Management",
        control_description="Manage system accounts.",
        gap_severity="high",
        implementation_status="missing",
        gap_description="Synthetic gap.",
        remediation_guidance="Synthetic guidance.",
        implementation_effort="medium",
    )
    report = GapAnalysisReport(
        organization="Synthetic Co",
        frameworks_analyzed=["nist-800-53-mod"],
        total_controls_required=1,
        total_controls_in_inventory=0,
        total_gaps=1,
        critical_gaps=0,
        high_gaps=1,
        medium_gaps=0,
        low_gaps=0,
        coverage_percentage=0.0,
        gaps=[gap],
    )
    body = {"report_key": save_report(report).stem, "context_path": "context.yaml"}
    return client.post("/api/risk/generate", json={**body, "model": model} if model else body)


Call = Callable[..., Response]
every_call = pytest.mark.parametrize(
    "call", [pytest.param(_explain, id="explain"), pytest.param(_generate, id="risk-generate")]
)


@every_call
@pytest.mark.parametrize(
    ("model", "in_the_folder", "air_gapped"),
    [
        pytest.param("ollama/named", "openai/folder", True, id="named-local"),
        pytest.param("openai/named", "ollama/folder", False, id="named-hosted"),
    ],
)
def test_a_call_asks_the_model_that_the_air_gap_page_judges(
    api_client: TestClient,
    named: Path,
    asked: list[tuple[str, float]],
    monkeypatch: pytest.MonkeyPatch,
    call: Call,
    model: str,
    in_the_folder: str,
    air_gapped: bool,
) -> None:
    judged: list[str] = []

    def inspect(model: str) -> tuple[bool, str]:
        judged.append(model)
        return inspect_llm_endpoint(model)

    monkeypatch.setattr(doctor, "inspect_llm_endpoint", inspect)
    _configuration(named, model, 0.7)
    _configuration(named.with_name("evidentia.yaml"), in_the_folder, 0.2)

    page = api_client.post(PAGE)
    status = api_client.get(STATUS)
    answer = call(api_client)

    assert answer.status_code == 200, answer.text
    assert set(asked) == {(model, 0.7)}
    assert judged == [model]
    assert page.json()["air_gapped"] is air_gapped
    assert status.json()["configured_model"] == model


@every_call
@pytest.mark.parametrize(
    ("sources", "expected"),
    [
        pytest.param({"folder"}, ("ollama/folder", 0.2), id="folder"),
        pytest.param({"named"}, ("ollama/named", 0.3), id="named"),
        pytest.param({"named", "variable"}, ("ollama/variable", 0.4), id="variable"),
        pytest.param({"named", "variable", "request"}, ("ollama/request", 0.4), id="request"),
    ],
)
def test_the_nearest_source_decides_as_on_the_command_line(
    api_client: TestClient,
    named: Path,
    asked: list[tuple[str, float]],
    monkeypatch: pytest.MonkeyPatch,
    call: Call,
    sources: set[str],
    expected: tuple[str, float],
) -> None:
    if "named" not in sources:
        monkeypatch.delenv("EVIDENTIA_API_CONFIG_FILE")
    if "variable" in sources:
        monkeypatch.setenv("EVIDENTIA_LLM_MODEL", "ollama/variable")
        monkeypatch.setenv("EVIDENTIA_LLM_TEMPERATURE", "0.4")

    status = api_client.get(STATUS)
    answer = call(api_client, model="ollama/request" if "request" in sources else None)

    assert answer.status_code == 200, answer.text
    assert set(asked) == {expected}
    if "request" not in sources:
        assert status.json()["configured_model"] == expected[0]


@every_call
def test_the_model_is_taken_as_written(
    api_client: TestClient,
    named: Path,
    asked: list[tuple[str, float]],
    monkeypatch: pytest.MonkeyPatch,
    call: Call,
) -> None:
    """Whoever may save the file could otherwise read any variable of the server, or have it sent to another host."""
    monkeypatch.setenv("EVIDENTIA_TEST_CONFIG_SENTINEL", "ollama/live-value-must-not-leak")
    reference = "${EVIDENTIA_TEST_CONFIG_SENTINEL}"
    _configuration(named, reference, 0.7)

    answers = [api_client.post(PAGE), api_client.get(STATUS), call(api_client)]

    assert set(asked) == {(reference, 0.7)}
    assert [answer.status_code for answer in answers] == [200, 200, 200]
    assert answers[0].json()["air_gapped"] is False
    assert answers[1].json()["configured_model"] == reference
    assert not any("live-value-must-not-leak" in answer.text for answer in answers)


@pytest.mark.parametrize(
    "content",
    [
        pytest.param("- a list\n", id="no-mapping"),
        pytest.param("llm: [\n", id="no-yaml"),
        pytest.param("llm: {temperature: 99}\n", id="no-valid-value"),
        pytest.param(None, id="missing"),
    ],
)
def test_a_file_that_cannot_be_read_does_not_lead_to_another_model(
    api_client: TestClient, named: Path, asked: list[tuple[str, float]], content: str | None
) -> None:
    if content is None:
        named.unlink()
    else:
        named.write_text(content, encoding="utf-8")

    answers = {
        ("get", "/api/config"): api_client.get("/api/config"),
        ("post", PAGE): api_client.post(PAGE),
        ("get", STATUS): api_client.get(STATUS),
        ("post", "/api/explain/{framework}/{control_id}"): _explain(api_client),
        ("post", "/api/risk/generate"): _generate(api_client),
    }

    paths = api_client.get("/api/openapi.json").json()["paths"]
    for (method, path), answer in answers.items():
        assert answer.status_code == 500, path
        assert answer.json()["detail"]["error"] == "internal_error", path
        assert named.name not in answer.text, path
        assert "``error: internal_error``" in paths[path][method]["responses"]["500"]["description"], path
    assert asked == []
