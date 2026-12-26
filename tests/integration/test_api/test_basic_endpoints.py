"""TestClient coverage for health, version, doctor, air-gap, llm-status.

These endpoints are dependency-light and form the "boot probe" surface —
the React UI calls them on load to confirm the backend is reachable.
"""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient


class TestHealth:
    def test_health_ok(self, api_client: TestClient) -> None:
        r = api_client.get("/api/health")
        assert r.status_code == 200
        payload = r.json()
        assert payload["status"] == "ok"
        assert "version" in payload

    def test_health_strict_shape(self, api_client: TestClient) -> None:
        # Pydantic ConfigDict(extra="forbid") on HealthResponse enforces
        # this server-side; we still assert it client-side so the contract
        # is visible to anyone reading the test file.
        r = api_client.get("/api/health")
        assert r.status_code == 200
        assert r.headers["content-type"].startswith("application/json")
        payload = r.json()
        assert set(payload.keys()) == {"status", "version", "auth_configured", "loopback_role"}
        assert payload["status"] == "ok"
        assert isinstance(payload["version"], str)
        assert payload["version"], "version was empty string"
        # The web console reads both: auth_configured decides whether it offers
        # credentialed actions (threat-model §4(c)), and loopback_role says what
        # this caller may do without a credential.
        assert payload["auth_configured"] is False
        assert payload["loopback_role"] == "editor"

    def test_health_path_matches_dockerfile_healthcheck(self, api_client: TestClient) -> None:
        # The Dockerfile HEALTHCHECK at the repo root calls
        # http://localhost:8000/api/health — guard against a future
        # router-prefix refactor silently breaking the container's
        # liveness probe. /health (no prefix) would fall through to
        # the SPA fallback handler and return index.html with 200,
        # masking an actually-broken API.
        r_with_prefix = api_client.get("/api/health")
        assert r_with_prefix.status_code == 200
        assert r_with_prefix.json()["status"] == "ok"

    def test_version_shape(self, api_client: TestClient) -> None:
        r = api_client.get("/api/version")
        assert r.status_code == 200
        payload = r.json()
        assert set(payload.keys()) == {
            "api_version",
            "core_version",
            "ai_version",
            "python_version",
        }
        # All versions are non-empty strings.
        for k, v in payload.items():
            assert isinstance(v, str) and v, f"{k} was empty"


class TestDoctor:
    def test_doctor_lists_subsystems(self, api_client: TestClient) -> None:
        r = api_client.get("/api/doctor")
        assert r.status_code == 200
        payload = r.json()
        subsystems = payload["subsystems"]
        assert isinstance(subsystems, list)
        names = {s["name"] for s in subsystems}
        # Core packages must all appear.
        assert {"Python", "evidentia_core", "evidentia_api"} <= names

    def test_check_air_gap_default(self, api_client: TestClient) -> None:
        r = api_client.post("/api/doctor/check-air-gap")
        assert r.status_code == 200
        payload = r.json()
        assert "air_gapped" in payload
        assert isinstance(payload["checks"], list)
        # Known-stable subsystems should be present.
        subsystems = {c["subsystem"] for c in payload["checks"]}
        assert {"llm_client", "catalog_loader", "gap_store", "web_ui"} <= subsystems

    def test_check_air_gap_with_ollama_model_reports_ok(
        self, api_client: TestClient, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setenv("EVIDENTIA_LLM_MODEL", "ollama/llama3")
        monkeypatch.delenv("OLLAMA_API_BASE", raising=False)
        r = api_client.post("/api/doctor/check-air-gap")
        assert r.status_code == 200
        llm_check = next(c for c in r.json()["checks"] if c["subsystem"] == "llm_client")
        assert llm_check["status"] == "ok"

    def test_check_air_gap_with_cloud_model_reports_would_leak(
        self, api_client: TestClient, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.delenv("EVIDENTIA_LLM_MODEL", raising=False)
        monkeypatch.delenv("OPENAI_API_BASE", raising=False)
        monkeypatch.delenv("OPENAI_BASE_URL", raising=False)
        r = api_client.post("/api/doctor/check-air-gap")
        payload = r.json()
        llm_check = next(c for c in payload["checks"] if c["subsystem"] == "llm_client")
        assert llm_check["status"] == "would_leak"
        assert payload["air_gapped"] is False


class TestLlmStatus:
    def test_returns_provider_map_without_key_values(
        self, api_client: TestClient, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        # Set one key so we can verify we get the "configured" bool but not
        # the key value itself.
        monkeypatch.setenv("OPENAI_API_KEY", "sk-should-never-appear-in-response")
        r = api_client.get("/api/llm-status")
        assert r.status_code == 200
        payload = r.json()
        assert set(payload["providers"].keys()) >= {
            "openai",
            "anthropic",
            "google",
            "azure_openai",
            "ollama",
        }
        openai_state = payload["providers"]["openai"]
        assert openai_state["configured"] is True
        assert openai_state["source"] == "env:OPENAI_API_KEY"
        # Critical: the key value must NOT appear anywhere in the response.
        body = r.text
        assert "sk-should-never-appear" not in body

    def test_reports_unconfigured_providers_as_false(
        self, api_client: TestClient, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        for var in (
            "OPENAI_API_KEY",
            "ANTHROPIC_API_KEY",
            "GOOGLE_API_KEY",
            "AZURE_OPENAI_API_KEY",
        ):
            monkeypatch.delenv(var, raising=False)
        r = api_client.get("/api/llm-status")
        providers = r.json()["providers"]
        assert providers["openai"]["configured"] is False
        assert providers["openai"]["source"] is None

    @pytest.mark.parametrize(
        ("environment", "source"),
        [
            pytest.param({}, None, id="nothing-set"),
            pytest.param({"EVIDENTIA_LLM_API_BASE": "http://127.0.0.1:8000/v1"}, None, id="variable-no-call-reads"),
            pytest.param({"OLLAMA_API_BASE": "http://127.0.0.1:11434"}, "env:OLLAMA_API_BASE", id="ollama"),
            pytest.param({"OLLAMA_API_BASE": "http://ollama:11434"}, "env:OLLAMA_API_BASE", id="ollama-container"),
            pytest.param({"HOSTED_VLLM_API_BASE": "http://vllm:8000/v1"}, "env:HOSTED_VLLM_API_BASE", id="vllm"),
            pytest.param({"OPENAI_API_BASE": "http://10.50.1.20:8000/v1"}, "env:OPENAI_API_BASE", id="compatible"),
            pytest.param({"OPENAI_BASE_URL": "http://localhost:8000/v1"}, "env:OPENAI_BASE_URL", id="second-name"),
            pytest.param({"OPENAI_API_BASE": "https://gateway.example.org/v1"}, None, id="hosted-gateway"),
            pytest.param(
                {"OPENAI_API_BASE": "https://gateway.example.org/v1", "OPENAI_BASE_URL": "http://localhost:8000/v1"},
                None,
                id="first-name-wins",
            ),
            pytest.param(
                {"EVIDENTIA_LLM_MODEL": "ollama/synthetic", "OLLAMA_API_BASE": "http://127.0.0.1:11434"},
                "model:ollama/synthetic",
                id="local-model",
            ),
        ],
    )
    def test_a_local_provider_is_judged_by_what_completions_read(
        self, api_client: TestClient, monkeypatch: pytest.MonkeyPatch, environment: dict[str, str], source: str | None
    ) -> None:
        for name in (
            "EVIDENTIA_LLM_MODEL",
            "EVIDENTIA_LLM_API_BASE",
            "OLLAMA_API_BASE",
            "HOSTED_VLLM_API_BASE",
            "OPENAI_API_BASE",
            "OPENAI_BASE_URL",
        ):
            monkeypatch.delenv(name, raising=False)
        for name, value in environment.items():
            monkeypatch.setenv(name, value)

        response = api_client.get("/api/llm-status")
        assert response.json()["providers"]["ollama"] == {"configured": source is not None, "source": source}
        # An address can hold a credential.
        assert not any(value in response.text for name, value in environment.items() if name.endswith(("BASE", "URL")))
