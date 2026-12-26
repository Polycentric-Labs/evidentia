"""Configuration diagnostics must not disclose routing values or imply live verification."""

from __future__ import annotations

from types import SimpleNamespace

import pytest

ENDPOINT_VARIABLES = (
    "EVIDENTIA_LLM_API_BASE",
    "OLLAMA_API_BASE",
    "OPENAI_API_BASE",
    "OPENAI_BASE_URL",
    "HOSTED_VLLM_API_BASE",
)
LOCAL = "http://127.0.0.1:8000/v1"
PUBLIC = "https://example.com/v1"


def _set_endpoints(monkeypatch: pytest.MonkeyPatch, endpoints: dict[str, str]) -> None:
    for name in ENDPOINT_VARIABLES:
        monkeypatch.delenv(name, raising=False)
    for name, value in endpoints.items():
        monkeypatch.setenv(name, value)


class _Table:
    def __init__(self, **kwargs: object) -> None:
        self.rows: list[tuple[str, ...]] = []

    def add_column(self, *args: object, **kwargs: object) -> None:
        pass

    def add_row(self, *cells: str) -> None:
        self.rows.append(cells)


@pytest.mark.parametrize(
    ("model", "base"),
    [
        ("openai/SYNTHETIC_MODEL_MARKER", "http://local-user:SYNTHETIC_ENDPOINT_MARKER@127.0.0.1:8000/v1"),
        ("openai/SYNTHETIC_MODEL_MARKER", "https://example.com/v1?credential=SYNTHETIC_ENDPOINT_MARKER"),
        ("openai/SYNTHETIC_MODEL_MARKER", "http://[SYNTHETIC_ENDPOINT_MARKER"),
        ("ollama/SYNTHETIC_MODEL_MARKER", "http://127.0.0.1/SYNTHETIC_ENDPOINT_MARKER"),
        ("openai/SYNTHETIC_MODEL_MARKER", None),
    ],
    ids=["userinfo", "query", "malformed", "local-prefix", "missing-base"],
)
@pytest.mark.asyncio
async def test_cli_and_api_reports_suppress_configured_values(
    model: str, base: str | None, monkeypatch: pytest.MonkeyPatch
) -> None:
    from evidentia.cli import main as cli
    from evidentia_api.routers import doctor as api_doctor
    from evidentia_core import config

    monkeypatch.setenv("EVIDENTIA_LLM_MODEL", model)
    _set_endpoints(monkeypatch, {} if base is None else dict.fromkeys(ENDPOINT_VARIABLES, base))
    monkeypatch.setattr(config, "load_config", lambda: SimpleNamespace(llm=None))
    monkeypatch.setattr(api_doctor, "load_config", lambda: SimpleNamespace(llm=None))
    emitted: list[object] = []
    monkeypatch.setattr(cli, "Table", _Table)
    monkeypatch.setattr(cli, "console", SimpleNamespace(print=emitted.append))
    cli._render_air_gap_report()
    table = emitted[0]
    assert isinstance(table, _Table)
    cli_text = repr(table.rows) + repr(emitted[1:])
    response = await api_doctor.check_air_gap()
    api_text = response.model_dump_json()
    for marker in ("SYNTHETIC_MODEL_MARKER", "SYNTHETIC_ENDPOINT_MARKER", "local-user"):
        assert marker not in cli_text
        assert marker not in api_text
    assert "selected configuration only" in cli_text
    assert "AIR-GAP READY" not in cli_text
    telemetry = next(row for row in table.rows if row[0] == "AI telemetry")
    assert telemetry[1] == "NOT CHECKED"
    assert "not checked" in telemetry[2]
    api_telemetry = next(row for row in response.checks if row.subsystem == "ai_telemetry")
    assert api_telemetry.status == "skipped"
    assert "not checked" in api_telemetry.detail
    assert set(response.model_dump()) == {"air_gapped", "checks"}
    assert all(row.status in {"ok", "would_leak", "skipped"} for row in response.checks)
    llm_row = next(row for row in table.rows if row[0] == "LLM client")
    api_llm = next(row for row in response.checks if row.subsystem == "llm_client")
    assert (llm_row[1], llm_row[2]) == ("CONFIG ONLY" if api_llm.status == "ok" else "REVIEW CONFIG", api_llm.detail)


@pytest.mark.parametrize(
    "model",
    [
        "ollama/synthetic",
        "ollama_chat/synthetic",
        "openai/synthetic",
        "text-completion-openai/synthetic",
        "vllm/synthetic",
        "hosted_vllm/synthetic",
        "organization/synthetic",
        "gpt-4o",
        "OLLAMA/synthetic",
    ],
)
@pytest.mark.asyncio
async def test_the_reports_predict_what_an_offline_call_does(model: str, monkeypatch: pytest.MonkeyPatch) -> None:
    """A report that reads another variable than the call passes a public server."""
    from evidentia.cli import main as cli
    from evidentia_ai import _offline_completion as boundary
    from evidentia_api.routers import doctor as api_doctor
    from evidentia_core import config
    from evidentia_core.network_guard import OfflineViolationError

    monkeypatch.setenv("EVIDENTIA_LLM_MODEL", model)
    monkeypatch.setattr(config, "load_config", lambda: SimpleNamespace(llm=None))
    monkeypatch.setattr(api_doctor, "load_config", lambda: SimpleNamespace(llm=None))
    monkeypatch.setattr(cli, "console", SimpleNamespace(print=lambda *cells: None))
    monkeypatch.setattr(boundary.litellm, "api_base", None)
    monkeypatch.setattr(boundary.litellm, "model_alias_map", {})
    addresses = (LOCAL, PUBLIC, "127.0.0.1:8000", "http://user:synthetic@127.0.0.1:8000", LOCAL + "?key=synthetic")
    for endpoints in (
        {},
        *({name: address} for name in ENDPOINT_VARIABLES for address in addresses),
        {"OPENAI_API_BASE": LOCAL, "OPENAI_BASE_URL": PUBLIC},
        {"OPENAI_API_BASE": PUBLIC, "OPENAI_BASE_URL": LOCAL},
    ):
        _set_endpoints(monkeypatch, endpoints)
        try:
            boundary._prepare((), {"model": model, "messages": [{"role": "user", "content": "synthetic"}]})
            accepted = True
        except OfflineViolationError:
            accepted = False
        assert ("LLM client" not in cli._render_air_gap_report()) is accepted, f"CLI report with {endpoints}"
        assert (await api_doctor.check_air_gap()).air_gapped is accepted, f"API report with {endpoints}"
