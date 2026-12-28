"""The OpenAPI document names the refusal of data that a later version wrote, in every area that can answer it."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

import pytest

from ._pack import STORES, add_field, copy_store, local_client
from .test_schema_version import LATEST

POWER_BI = {"workspace_id": "example", "tenant_id": "example", "client_id": "example"}

# One operation for each area: the store and the file that it reads, its method, its path and a body.
REQUESTS: list[tuple[str, str, str, str, Any]] = [
    ("ai_registry", "*.json", "GET", "/api/ai-gov/systems/{system_id}", None),
    ("user_catalogs", "frameworks.yaml", "GET", "/api/catalog/license-info/{framework_id}", None),
    ("config_file", "evidentia.yaml", "GET", "/api/config", None),
    ("conmon_alert_dedup", "alert-dedup.json", "GET", "/api/conmon/dedup-list", None),
    ("config_file", "evidentia.yaml", "POST", "/api/doctor/check-air-gap", None),
    ("evidence_store", "*/v1.json", "GET", "/api/evidence/{lineage_id}/versions/{version}", None),
    ("user_catalogs", "frameworks.yaml", "POST", "/api/explain/{framework}/{control_id}", None),
    ("user_catalogs", "frameworks.yaml", "GET", "/api/frameworks/{framework_id}", None),
    ("gap_store", "*.json", "GET", "/api/gap/reports/{key}", None),
    ("metric_store", "*.json", "GET", "/api/governance/metrics/{metric_id}", None),
    ("gap_store", "*.json", "POST", "/api/integrations/powerbi/publish/{report_key}", POWER_BI),
    ("config_file", "evidentia.yaml", "GET", "/api/llm-status", None),
    ("model_store", "*.json", "GET", "/api/model-risk/models/{model_id}", None),
    ("poam_store", "*.json", "GET", "/api/poam/items/{poam_id}", None),
    ("retention_store", "*.json", "GET", "/api/retention/{retention_id}", None),
    ("gap_store", "*.json", "POST", "/api/risk/generate", {"report_key": "{key}", "context_path": "context.yaml"}),
    ("vendor_store", "*.json", "GET", "/api/tprm/vendors/{vendor_id}", None),
]
KNOWN = {"framework_id": "nist-csf-2.0", "framework": "nist-csf-2.0", "control_id": "GV.OC-01", "version": "1"}


@pytest.mark.parametrize(("store", "file", "method", "path", "body"), REQUESTS, ids=[row[3] for row in REQUESTS])
def test_a_refused_file_gives_the_answer_that_the_document_names(
    store: str, file: str, method: str, path: str, body: Any, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    data = copy_store(LATEST, store, tmp_path)
    stored = min(data.glob(file))
    record = stored.parent.name if stored.stem == "v1" else stored.stem
    monkeypatch.chdir(data)
    for variable in STORES[store]["environment"]:
        monkeypatch.setenv(variable, str(data if variable.endswith("_DIR") else stored))
    add_field(stored, "version" if store == "user_catalogs" else "schema_version", 2)
    client = local_client(raise_server_exceptions=False)
    address = re.sub(r"\{(\w+)\}", lambda name: KNOWN.get(name[1], record), path)
    body = {name: value.replace("{key}", record) for name, value in body.items()} if body else body

    answer = client.request(method, address, json=body)

    assert answer.status_code == 409 and answer.json()["detail"]["error"] == "newer_schema_version"
    documented = client.get("/api/openapi.json").json()["paths"][path][method.lower()]["responses"]["409"]
    assert "``error: newer_schema_version``" in documented["description"]
    assert documented["content"]["application/json"]["schema"] == {"$ref": "#/components/schemas/ErrorEnvelope"}


def test_no_other_area_names_the_refusal() -> None:
    """A new area names it by default. If it can answer it, it needs a request above."""
    paths = local_client().get("/api/openapi.json").json()["paths"]
    named = {
        tag
        for methods in paths.values()
        for operation in methods.values()
        for tag in operation["tags"]
        if "newer_schema_version" in operation["responses"].get("409", {}).get("description", "")
    }
    asked = {tag for _, _, method, path, _ in REQUESTS for tag in paths[path][method.lower()]["tags"]}

    # test_collectors_incident_clock_profiles.py asks the one collector that reads a file with every request.
    assert named == {*asked, "collectors"}
