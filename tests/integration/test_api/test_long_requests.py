"""A request that takes long must not hold up the others.

The server answers all requests from one event loop. A route that computes on
the loop keeps every other client waiting, and that includes the health probe.
"""

from __future__ import annotations

import importlib
import threading
from concurrent.futures import ThreadPoolExecutor
from typing import Any

import pytest
from evidentia_core.models.gap import GapAnalysisReport
from fastapi.testclient import TestClient

REPORT = GapAnalysisReport(
    organization="Synthetic Long Request",
    frameworks_analyzed=["soc2-tsc"],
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


@pytest.mark.parametrize(
    ("router", "work", "path", "body"),
    [
        pytest.param("oscal", "verify_ar_file", "/api/oscal/verify", {"content": "{}"}, id="oscal-verify"),
        pytest.param(
            "gaps",
            "export_report",
            "/api/gap/export",
            {"format": "oscal-ar", "report": REPORT.model_dump(mode="json")},
            id="gap-export",
        ),
    ],
)
def test_the_server_answers_while_a_document_is_worked_on(
    api_client: TestClient, monkeypatch: pytest.MonkeyPatch, router: str, work: str, path: str, body: dict[str, Any]
) -> None:
    module = importlib.import_module(f"evidentia_api.routers.{router}")
    do_work = getattr(module, work)
    at_work, answered = threading.Event(), threading.Event()
    others_were_served: list[bool] = []

    def work_for_long(*args: Any, **kwargs: Any) -> Any:
        at_work.set()
        others_were_served.append(answered.wait(timeout=5))
        return do_work(*args, **kwargs)

    monkeypatch.setattr(module, work, work_for_long)
    with api_client as client, ThreadPoolExecutor(max_workers=1) as pool:
        long_request = pool.submit(client.post, path, json=body)
        assert at_work.wait(timeout=30)
        assert client.get("/api/health").status_code == 200
        answered.set()
        assert long_request.result(timeout=30).status_code == 200

    assert others_were_served == [True]
