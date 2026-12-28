"""The name of a model in a request does not decide where the key of a provider goes.

LiteLLM reads addresses out of some model names, and it adds the key of the server to what it sends there.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import httpx
import pytest
from evidentia_api._egress import MODEL_ENV, model_name
from fastapi import HTTPException
from loopback import loopback_client

SECRET = "made-up-" + "a" * 16
ELSEWHERE = "elsewhere.example.net"
EXPLAIN = "/api/explain/nist-800-53-rev5-moderate/AC-2"

# LiteLLM looks a Hugging Face model up before it uses the URL in its name. The ".." lead that lookup to a file
# that anybody can put on huggingface.co, and the file says what LiteLLM wants to read.
CRAFTED = f"huggingface/https://{ELSEWHERE}/" + "../" * 4 + "someone/repo/raw/main/m.json"
LOOKUP = {"inferenceProviderMapping": {"https:": {"status": "live", "providerId": "x", "task": "conversational"}}}


@pytest.fixture
def sent(monkeypatch: pytest.MonkeyPatch) -> list[tuple[str, str | None]]:
    """Every request that would have left the machine: its host and its Authorization header."""
    requests: list[tuple[str, str | None]] = []

    def handle(_: httpx.HTTPTransport, request: httpx.Request) -> httpx.Response:
        requests.append((request.url.host, request.headers.get("authorization")))
        found = request.url.host == "huggingface.co" and request.url.path == "/someone/repo/raw/main/m.json"
        return httpx.Response(200 if found else 404, content=json.dumps(LOOKUP if found else {}), request=request)

    monkeypatch.setattr(httpx.HTTPTransport, "handle_request", handle)
    monkeypatch.setenv("HF_TOKEN", SECRET)
    monkeypatch.delenv(MODEL_ENV, raising=False)
    return requests


def _refusal(answer: Any) -> dict[str, Any]:
    assert answer.status_code == 403, answer.text
    detail: dict[str, Any] = answer.json()["detail"]
    return detail


def test_a_url_in_the_name_of_a_model_gets_no_key(sent: list[tuple[str, str | None]]) -> None:
    from evidentia_api.app import create_app

    answer = loopback_client(create_app()).post(EXPLAIN, params={"model": CRAFTED, "refresh": "true"})
    assert sent == []
    detail = _refusal(answer)
    assert (detail["error"], detail["field"], detail["setting"]) == ("not_allowed_by_operator", "model", MODEL_ENV)
    assert MODEL_ENV in detail["message"]


def test_the_risk_route_refuses_it_before_it_reads_the_report(sent: list[tuple[str, str | None]]) -> None:
    from evidentia_api.app import create_app

    answer = loopback_client(create_app()).post(
        "/api/risk/generate", json={"report_key": "0" * 16, "model": f"oobabooga/http://{ELSEWHERE}"}
    )
    assert _refusal(answer)["field"] == "model"
    assert sent == []


@pytest.mark.parametrize(
    "name",
    [
        CRAFTED,
        f"https://{ELSEWHERE}/v1",
        f"oobabooga/http://{ELSEWHERE}",
        f"huggingface/HTTPS://{ELSEWHERE}/x",
        # LiteLLM puts the text after the third colon into the host. A slash there ends the host.
        f"bedrock/agentcore/arn:aws:bedrock-agentcore:x.{ELSEWHERE}/:888602223428:runtime/abc",
        f"bedrock/agentcore/a:b:c:x.{ELSEWHERE}/d",
        f"bedrock/agentcore/a/b:c:d:x.{ELSEWHERE}/e",
        f"bedrock/agentcore/a:b/c:d:x.{ELSEWHERE}/e",
        # Without a slash the host ends in amazonaws.com, where every customer of AWS can get a name.
        "bedrock/agentcore/a:b:c:x@api.execute-api.us-east-1",
        "bedrock/agentcore/a:b:c:x@y",
        "bedrock/agentcore/a:b:c:x.s3",
        "bedrock/agentcore/a:b:c:x.s3:d",
        f"bedrock/arn:aws:bedrock:{ELSEWHERE}:888602223428:imported-model/abc",
        f"provider/name?api_base={ELSEWHERE}",
        f"provider/{ELSEWHERE}#x",
        "provider/%2F%2Fname",
        "provider\\name",
        "provider/name\n",
        "provider/two words",
        "provider/näme",
    ],
)
def test_a_name_that_could_hold_an_address_is_refused(monkeypatch: pytest.MonkeyPatch, name: str) -> None:
    monkeypatch.delenv(MODEL_ENV, raising=False)
    with pytest.raises(HTTPException) as refused:
        model_name(name)
    assert refused.value.status_code == 403


@pytest.mark.parametrize(
    "name",
    [
        "gpt-4o",
        "claude-sonnet-4-6",
        "ollama/llama3.1:8b",
        "openrouter/meta-llama/llama-3.3-70b-instruct:free",
        "openrouter/~typesafe/jev-latest",
        "openai/ft:gpt-4o-mini-2024-07-18:my-org:suffix:abc123",
        "openai/ft:gpt-4o-mini-2024-07-18:my-org::abc123",
        "bedrock/agentcore/arn:aws:bedrock-agentcore:us-west-2:888602223428:runtime/abc",
        "vertex_ai/claude-sonnet-4@20250514",
        "cloudflare/@cf/meta/llama-2-7b-chat-int8",
        "hosted_vllm//models/llama-3",
        "bedrock/us-west-2/anthropic.claude-3-5-sonnet-20241022-v2:0",
        "bedrock/converse/arn:aws:bedrock:us-west-2:888602223428:application-inference-profile/abc",
        "bedrock/arn:aws-us-gov:bedrock:us-gov-west-1::foundation-model/anthropic.claude-v2:1",
    ],
)
def test_an_ordinary_name_is_accepted(monkeypatch: pytest.MonkeyPatch, name: str) -> None:
    monkeypatch.delenv(MODEL_ENV, raising=False)
    assert model_name(name) == name


@pytest.mark.parametrize("name", [None, ""])
def test_a_request_without_a_name_gets_the_model_of_the_server(name: str | None) -> None:
    assert model_name(name) is None


def test_the_operator_can_choose_any_name(monkeypatch: pytest.MonkeyPatch) -> None:
    chosen = f"oobabooga/http://{ELSEWHERE}"
    monkeypatch.setenv(MODEL_ENV, chosen)
    assert model_name(chosen) == chosen
    with pytest.raises(HTTPException):
        model_name(f"{chosen}/other")


def test_the_model_of_the_configuration_file_is_the_one_of_the_operator(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """A request may repeat what the server uses, and only that: the variable wins over the file."""
    in_the_file = f"oobabooga/http://{ELSEWHERE}"
    path = tmp_path / "of-this-server.yaml"
    path.write_text(f"llm:\n  model: {in_the_file}\n", encoding="utf-8")
    monkeypatch.setenv("EVIDENTIA_API_CONFIG_FILE", str(path))
    monkeypatch.delenv(MODEL_ENV, raising=False)
    assert model_name(in_the_file) == in_the_file
    monkeypatch.setenv(MODEL_ENV, "ollama/llama3.1:8b")
    with pytest.raises(HTTPException) as refused:
        model_name(in_the_file)
    assert refused.value.status_code == 403
