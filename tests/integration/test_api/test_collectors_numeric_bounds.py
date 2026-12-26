"""A JSON value that is no usable whole number is a 400 that names the field, never a 500 (v0.13.0 review D5)."""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient
from nested_json import nested_json


@pytest.mark.parametrize(
    ("path", "body", "field"),
    [
        (
            "/api/collectors/nessus/collect",
            '{"content": "<x/>", "plugin_output_max_chars": 1e999}',
            "plugin_output_max_chars",
        ),
        (
            "/api/collectors/greenbone/collect",
            '{"content": "<x/>", "description_max_chars": 1e999}',
            "description_max_chars",
        ),
        ("/api/collectors/google-workspace/collect", '{"inactive_threshold_days": 1e999}', "inactive_threshold_days"),
        ("/api/collectors/google-workspace/collect", '{"max_users": -1e999}', "max_users"),
        pytest.param(
            "/api/collectors/google-workspace/collect",
            '{"inactive_threshold_days": ' + "9" * 400 + "}",
            "inactive_threshold_days",
            id="400-digits",
        ),
        pytest.param(
            "/api/collectors/google-workspace/collect",
            '{"inactive_threshold_days": ' + nested_json() + "}",
            "inactive_threshold_days",
            id="deeply-nested",
        ),
        (
            "/api/collectors/nessus/collect",
            '{"content": "<x/>", "plugin_output_max_chars": true}',
            "plugin_output_max_chars",
        ),
        (
            "/api/collectors/nessus/collect",
            '{"content": "<x/>", "plugin_output_max_chars": 1.5}',
            "plugin_output_max_chars",
        ),
        (
            "/api/collectors/nessus/collect",
            '{"content": "<x/>", "plugin_output_max_chars": -1}',
            "plugin_output_max_chars",
        ),
        (
            "/api/collectors/greenbone/collect",
            '{"content": "<x/>", "description_max_chars": true}',
            "description_max_chars",
        ),
        (
            "/api/collectors/greenbone/collect",
            '{"content": "<x/>", "description_max_chars": 1.5}',
            "description_max_chars",
        ),
        (
            "/api/collectors/greenbone/collect",
            '{"content": "<x/>", "description_max_chars": -1}',
            "description_max_chars",
        ),
    ],
)
def test_a_value_that_is_no_usable_whole_number_is_refused(
    api_client: TestClient, path: str, body: str, field: str
) -> None:
    response = api_client.post(path, content=body.encode(), headers={"content-type": "application/json"})
    if response.status_code == 503 and response.json()["detail"].get("error") == "feature_unavailable":
        pytest.skip("optional collector extra not installed in this environment")
    assert response.status_code == 400, response.text
    detail = response.json()["detail"]
    # The two scanner routes have one key for everything that is wrong with the body.
    scanner = path.startswith(("/api/collectors/nessus", "/api/collectors/greenbone"))
    assert (detail["error"], detail["field"]) == ("invalid_body" if scanner else "invalid_field", field)
    assert len(detail["message"]) < 150, "a long value is quoted only in part"
