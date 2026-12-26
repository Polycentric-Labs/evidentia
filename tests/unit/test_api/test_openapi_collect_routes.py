"""The OpenAPI document tells a client how to learn whether a collection is complete."""

from __future__ import annotations

from typing import Any

import pytest
from evidentia_api.app import create_app
from evidentia_core.network_guard import offline_mode

FINDING_LIST = {"type": "array", "items": {"$ref": "#/components/schemas/SecurityFinding"}}
WITH_MANIFEST = {"$ref": "#/components/schemas/CollectResponse"}

# An OCSF file is read in full or refused, and its findings have no run record.
WITHOUT_A_RUN_RECORD = {"/api/collectors/ocsf/collect"}


def _operations(schema: dict[str, Any]) -> dict[str, dict[str, Any]]:
    """Return every operation that can answer with a list of findings."""
    found = {}
    for path, methods in schema["paths"].items():
        for operation in methods.values():
            content = operation["responses"].get("200", {}).get("content", {})
            body = content.get("application/json", {}).get("schema", {})
            if any(variant.get("items") == FINDING_LIST["items"] for variant in body.get("anyOf", [body])):
                found[path] = operation
    return found


@pytest.fixture(scope="module")
def schema() -> dict[str, Any]:
    with offline_mode():
        return create_app(offline=True).openapi()


@pytest.fixture(scope="module")
def operations(schema: dict[str, Any]) -> dict[str, dict[str, Any]]:
    return _operations(schema)


def _with_a_run_record(operations: dict[str, dict[str, Any]]) -> dict[str, dict[str, Any]]:
    return {path: operation for path, operation in operations.items() if path not in WITHOUT_A_RUN_RECORD}


def test_the_list_routes_are_the_ones_this_module_covers(operations: dict[str, dict[str, Any]]) -> None:
    assert set(operations) > WITHOUT_A_RUN_RECORD
    assert len(_with_a_run_record(operations)) == 15


def test_every_list_route_documents_both_shapes(operations: dict[str, dict[str, Any]]) -> None:
    for path, operation in _with_a_run_record(operations).items():
        success = operation["responses"]["200"]
        assert success["content"]["application/json"]["schema"]["anyOf"] == [FINDING_LIST, WITH_MANIFEST], path
        assert "include_manifest" in success["description"], path


def test_every_list_route_documents_the_parameter(operations: dict[str, dict[str, Any]]) -> None:
    for path, operation in _with_a_run_record(operations).items():
        (parameter,) = operation["parameters"]
        assert (parameter["name"], parameter["in"], parameter["required"]) == ("include_manifest", "query", False), path
        assert (parameter["schema"]["type"], parameter["schema"]["default"]) == ("boolean", False), path
        assert "manifest" in parameter["description"], path


def test_every_list_route_documents_the_headers(operations: dict[str, dict[str, Any]]) -> None:
    for path, operation in _with_a_run_record(operations).items():
        headers = operation["responses"]["200"]["headers"]
        assert set(headers) == {"X-Evidentia-Collection-Complete", "X-Evidentia-Collection-Reason"}, path
        complete, reason = headers.values()
        assert complete["required"] is True and complete["schema"]["enum"] == ["true", "false"], path
        assert reason["required"] is False and reason["schema"]["maxLength"] == 512, path
        assert complete["description"] and reason["description"], path


def test_the_wrapped_shape_requires_findings_and_manifest(schema: dict[str, Any]) -> None:
    component = schema["components"]["schemas"]["CollectResponse"]
    assert set(component["required"]) == set(component["properties"]) == {"findings", "manifest"}
    assert component["properties"]["findings"]["items"] == FINDING_LIST["items"]
    assert component["properties"]["manifest"]["$ref"] == "#/components/schemas/CollectionManifest"


def test_errors_keep_their_own_documentation(operations: dict[str, dict[str, Any]]) -> None:
    for path, operation in _with_a_run_record(operations).items():
        forbidden = operation["responses"]["403"]
        assert forbidden["content"]["application/json"]["schema"] == {"$ref": "#/components/schemas/ErrorEnvelope"}, (
            path
        )
        assert "headers" not in forbidden, path


@pytest.mark.parametrize(
    ("route", "field"),
    [("aws", "max_findings"), ("okta", "max_mfa_users"), ("snowflake", "login_history_max_rows")],
)
def test_a_limit_is_documented_with_its_refusal(schema: dict[str, Any], route: str, field: str) -> None:
    operation = schema["paths"][f"/api/collectors/{route}/collect"]["post"]
    assert f"``{field}``" in operation["description"]
    assert f"``{field}``" in operation["responses"]["400"]["description"]
