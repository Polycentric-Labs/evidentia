"""The OpenAPI document names the answers that come from the server and not from a route: 401, 403 and one 409."""

from __future__ import annotations

import json
import re
from collections.abc import Iterator
from typing import Any

import pytest
from evidentia_api.app import create_app
from evidentia_api.auth_middleware import SELF_AUTHORIZING_PATHS, UNAUTHENTICATED_PATHS
from fastapi import FastAPI
from fastapi.testclient import TestClient
from jsonschema import Draft202012Validator
from loopback import loopback_client

Operations = dict[tuple[str, str], dict[str, Any]]


def _operations(document: dict[str, Any]) -> Operations:
    return {
        (method.upper(), path): operation
        for path, methods in document["paths"].items()
        for method, operation in methods.items()
    }


@pytest.fixture(scope="module", autouse=True)
def _without_inherited_settings() -> Iterator[None]:
    with pytest.MonkeyPatch.context() as patch:
        for name in ("API_AUTH_TOKEN_FILE", "API_LOOPBACK_ROLE", "RBAC_POLICY_FILE"):
            patch.delenv(f"EVIDENTIA_{name}", raising=False)
        yield


@pytest.fixture(scope="module")
def document(_without_inherited_settings: None) -> dict[str, Any]:
    return create_app().openapi()


@pytest.fixture(scope="module")
def guarded(document: dict[str, Any]) -> Operations:
    found = {name: item for name, item in _operations(document).items() if name[1] not in UNAUTHENTICATED_PATHS}
    assert len(found) > 100, "the document holds too few operations"
    return found


@pytest.mark.parametrize(("caller", "status"), [("stranger", 401), ("local caller without the read role", 403)])
def test_a_refused_caller_gets_the_answer_that_the_document_names(
    caller: str, status: int, document: dict[str, Any], guarded: Operations
) -> None:
    client = TestClient(create_app()) if caller == "stranger" else loopback_client(create_app(loopback_role="deny"))

    for (method, path), operation in guarded.items():
        assert str(status) in operation["responses"], (method, path)
        if status == 403 and path in SELF_AUTHORIZING_PATHS:
            continue  # These two answer the 403 themselves, in a form of their own.
        answer = client.request(method, re.sub(r"\{\w+\}", "example", path))
        assert answer.status_code == status, (method, path)
        schema = operation["responses"][str(status)]["content"]["application/json"]["schema"]
        Draft202012Validator({**schema, "components": document["components"]}).validate(answer.json())
        assert answer.json()["detail"]["error"] == {401: "authentication_required", 403: "rbac_denied"}[status]


def test_an_open_operation_names_no_refusal(document: dict[str, Any]) -> None:
    unguarded = {name: item for name, item in _operations(document).items() if name[1] in UNAUTHENTICATED_PATHS}

    assert {path for _, path in unguarded} == {"/api/health", "/api/version"}
    assert all(set(operation["responses"]) == {"200"} for operation in unguarded.values())


def test_a_route_that_another_application_adds_is_documented_as_it_is_guarded() -> None:
    app = create_app()

    @app.get("/api/added")
    @app.get("/outside")
    def added() -> dict[str, str]:
        return {}

    stranger = TestClient(app)
    assert stranger.get("/api/added").status_code == 401 and stranger.get("/outside").status_code != 401

    operations = _operations(app.openapi())

    assert set(operations["GET", "/api/added"]["responses"]) == {"200", "401", "403", "409"}
    assert set(operations["GET", "/outside"]["responses"]) == {"200"}


def test_a_route_keeps_the_answers_that_it_declares_itself(document: dict[str, Any], guarded: Operations) -> None:
    for name, operation in _operations(FastAPI.openapi(create_app())).items():
        documented = _operations(document)[name]["responses"]
        assert documented | operation["responses"] == documented, name

    assert "worm_violation" in guarded["POST", "/api/evidence"]["responses"]["409"]["description"]


def test_only_areas_that_never_answer_the_409_leave_it_out(guarded: Operations) -> None:
    """Their operations read no stored data, or they answer with a closed list of codes."""
    without = {name: operation for name, operation in guarded.items() if "409" not in operation["responses"]}
    areas = {tag for operation in without.values() for tag in operation["tags"]}
    assert areas == {"collectors", "init", "llm", "metrics", "oscal", "release-cadence", "traceability"}

    # The one collector that reads a file with every request.
    assert [name for name, operation in guarded.items() if name not in without and areas & set(operation["tags"])] == [
        ("POST", "/api/collectors/incident-clock")
    ]


def test_every_reference_leads_to_a_schema(document: dict[str, Any]) -> None:
    names = set(re.findall(r'"#/components/schemas/([^"]+)"', json.dumps(document)))

    assert names <= document["components"]["schemas"].keys()
