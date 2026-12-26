"""A request that takes long must not hold up the others.

The server answers all requests from one event loop. A route that computes on
the loop keeps every other client waiting, and that includes the health probe.
"""

from __future__ import annotations

import contextlib
import importlib
import inspect
import pkgutil
import sys
import threading
from concurrent.futures import ThreadPoolExecutor
from importlib.abc import MetaPathFinder
from typing import Any

import httpx
import pytest
from evidentia_core.catalogs.registry import FrameworkRegistry
from evidentia_core.gap_store import save_report
from evidentia_core.models import open_corpora
from evidentia_core.models.catalog import ControlCatalog
from evidentia_core.models.gap import GapAnalysisReport
from fastapi.routing import APIRoute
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


class _LongWork:
    """Work that ends when another request was answered, or after five seconds."""

    def __init__(self) -> None:
        self._begun, self._answered = threading.Event(), threading.Event()
        self._others_were_served: list[bool] = []

    def go_on(self) -> None:
        self._begun.set()
        self._others_were_served.append(self._answered.wait(timeout=5))

    def slow_down(self, monkeypatch: pytest.MonkeyPatch, where: str) -> None:
        """Do this work before the function at ``where`` begins."""
        function = pkgutil.resolve_name(where)

        def work_for_long(*args: Any, **kwargs: Any) -> Any:
            self.go_on()
            return function(*args, **kwargs)

        monkeypatch.setattr(where, work_for_long)

    def of(self, api_client: TestClient, method: str, path: str, body: Any) -> httpx.Response:
        """Send the request that causes the work, and ask for the health of the server meanwhile."""
        with api_client as client, ThreadPoolExecutor(max_workers=1) as pool:
            long_request = pool.submit(client.request, method, path, json=body)
            assert self._begun.wait(timeout=30)
            assert client.get("/api/health").status_code == 200
            self._answered.set()
            answer = long_request.result(timeout=30)
        assert set(self._others_were_served) == {True}
        return answer


INVENTORY = '{"organization": "Synthetic Long Request", "controls": []}'
ROUTERS = "evidentia_api.routers"
GET_CATALOG = "evidentia_core.catalogs.registry.FrameworkRegistry.get_catalog"


def _request(name: str, key: str) -> tuple[str, str, str, dict[str, Any] | None]:
    """Where the work of a route is done, and a request that causes it."""
    return {
        "oscal-verify": (f"{ROUTERS}.oscal.verify_ar_file", "POST", "/api/oscal/verify", {"content": "{}"}),
        "gap-export": (
            f"{ROUTERS}.gaps.export_report",
            "POST",
            "/api/gap/export",
            {"format": "oscal-ar", "report": REPORT.model_dump(mode="json")},
        ),
        "gap-analyze": (
            f"{ROUTERS}.gaps.load_inventory",
            "POST",
            "/api/gap/analyze",
            {"frameworks": ["soc2-tsc"], "inventory_content": INVENTORY, "inventory_format": "json"},
        ),
        "gap-reports": (f"{ROUTERS}.gaps.list_reports", "GET", "/api/gap/reports", None),
        "gap-report": (f"{ROUTERS}.gaps.load_report_by_key", "GET", f"/api/gap/reports/{key}", None),
        "gap-diff": (f"{ROUTERS}.gaps.compute_gap_diff", "POST", "/api/gap/diff", {"base_key": key, "head_key": key}),
        "risk-generate": (f"{ROUTERS}.risks._load_report", "POST", "/api/risk/generate", {"report_key": key}),
        "collect": (
            "evidentia_collectors.ocsf.collector._convert_ocsf_payload",
            "POST",
            "/api/collectors/ocsf/collect",
            {"content": []},
        ),
        "integration-status": (
            "evidentia_integrations.servicenow.ServiceNowConfig.from_env",
            "GET",
            "/api/integrations/servicenow/status",
            None,
        ),
        "collectors-status": (
            f"{ROUTERS}.collectors._status_modules_importable",
            "GET",
            "/api/collectors/status",
            None,
        ),
        "framework": (GET_CATALOG, "GET", "/api/frameworks/soc2-tsc", None),
        "framework-control": (GET_CATALOG, "GET", "/api/frameworks/soc2-tsc/controls/CC6.1", None),
    }[name]


@pytest.mark.parametrize(
    "name",
    [
        "oscal-verify",
        "gap-export",
        "gap-analyze",
        "gap-reports",
        "gap-report",
        "gap-diff",
        "risk-generate",
        "collect",
        "collectors-status",
        "integration-status",
        "framework",
        "framework-control",
    ],
)
def test_the_server_answers_while_a_request_is_worked_on(
    api_client: TestClient, monkeypatch: pytest.MonkeyPatch, name: str
) -> None:
    where, method, path, body = _request(name, save_report(REPORT).stem)
    work = _LongWork()
    work.slow_down(monkeypatch, where)
    assert work.of(api_client, method, path, body).status_code == 200


@pytest.fixture(scope="module")
def native_catalog() -> ControlCatalog:
    return FrameworkRegistry().get_catalog("cisa-scuba")


def _native_request(name: str, catalog: ControlCatalog) -> tuple[str, str]:
    """A request that writes a native catalog out, and what verifies the catalog again before."""
    assert catalog.native_source is not None
    page = "/api/frameworks/cisa-scuba"
    return {
        "page": (page, "evidentia_core.catalogs.open_corpora.validate_catalog_mapping"),
        "source": (
            f"{page}/native-source?bundle_sha256={catalog.native_source.bundle_sha256}",
            "evidentia_core.models.open_corpora.native_value",
        ),
    }[name]


@pytest.mark.parametrize("name", ["page", "source"])
def test_the_server_answers_while_a_native_catalog_is_written_out(
    api_client: TestClient, monkeypatch: pytest.MonkeyPatch, native_catalog: ControlCatalog, name: str
) -> None:
    """FastAPI writes a model that a route returns on the event loop, and here that takes seconds."""
    path, where = _native_request(name, native_catalog)
    monkeypatch.setattr(FrameworkRegistry, "get_catalog", lambda *_: native_catalog)
    work = _LongWork()
    work.slow_down(monkeypatch, where)
    assert work.of(api_client, "GET", path, None).status_code == 200


@pytest.mark.parametrize("names", [("page", "page"), ("source", "source"), ("page", "source")])
def test_native_catalogs_are_written_out_one_after_the_other(
    api_client: TestClient, monkeypatch: pytest.MonkeyPatch, native_catalog: ControlCatalog, names: tuple[str, str]
) -> None:
    """A clock runs meanwhile, and threads that share the processor all miss it. Waiting for a turn is not on it."""
    requests = [_native_request(name, native_catalog) for name in names]
    monkeypatch.setattr(FrameworkRegistry, "get_catalog", lambda *_: native_catalog)
    side_by_side = threading.Barrier(2)
    deadlines: list[float] = []

    def after_the_other_has_begun(verify: Any) -> Any:
        def work(value: object) -> Any:
            budget = open_corpora._ACTIVE_BUDGET.get()
            assert budget is not None
            deadlines.append(budget._deadline)
            with contextlib.suppress(threading.BrokenBarrierError):
                side_by_side.wait(timeout=1)
            return verify(value)

        return work

    for where in {where for _, where in requests}:
        monkeypatch.setattr(where, after_the_other_has_begun(pkgutil.resolve_name(where)))
    with api_client as client, ThreadPoolExecutor(max_workers=2) as pool:
        answers = list(pool.map(client.get, [path for path, _ in requests]))
    assert [answer.status_code for answer in answers] == [200, 200]
    assert side_by_side.broken
    assert max(deadlines) - min(deadlines) >= 1


@pytest.mark.parametrize("other", ["page", "analysis"])
def test_an_analysis_waits_for_its_turn(
    api_client: TestClient, monkeypatch: pytest.MonkeyPatch, native_catalog: ControlCatalog, other: str
) -> None:
    """It takes the processor from a native catalog, and the clock of the catalog runs meanwhile."""
    page, verification = _native_request("page", native_catalog)
    analysis = _request("gap-analyze", "")[1:]
    monkeypatch.setattr(FrameworkRegistry, "get_catalog", lambda *_: native_catalog)
    side_by_side = threading.Barrier(2)

    def after_the_other_has_begun(function: Any) -> Any:
        def work(*args: Any, **kwargs: Any) -> Any:
            with contextlib.suppress(threading.BrokenBarrierError):
                side_by_side.wait(timeout=1)
            return function(*args, **kwargs)

        return work

    for where in (verification, f"{ROUTERS}.gaps.GapAnalyzer.analyze"):
        monkeypatch.setattr(where, after_the_other_has_begun(pkgutil.resolve_name(where)))
    requests = [analysis, {"page": ("GET", page, None), "analysis": analysis}[other]]
    with api_client as client, ThreadPoolExecutor(max_workers=2) as pool:
        answers = list(pool.map(lambda request: client.request(*request[:2], json=request[2]), requests))
    assert [answer.status_code for answer in answers] == [200, 200]
    assert side_by_side.broken


@pytest.mark.parametrize(
    ("module", "path", "status"),
    [
        ("evidentia_ai.explain", "/api/explain/soc2-tsc/no-such-control", 404),
        ("evidentia_ai.risk_statements.generator", "/api/risk/generate", 200),
    ],
)
def test_the_server_answers_while_litellm_is_loaded(
    api_client: TestClient, monkeypatch: pytest.MonkeyPatch, module: str, path: str, status: int
) -> None:
    """The first request that needs a model imports LiteLLM, and that takes seconds."""
    work = _LongWork()

    class SlowImport(MetaPathFinder):
        def find_spec(self, fullname: str, path: object, target: object = None) -> None:
            if fullname == module:
                work.go_on()

    # Set to what it is already, so that the package has the same module again after the test.
    monkeypatch.setattr(module, importlib.import_module(module))
    monkeypatch.delitem(sys.modules, module)
    monkeypatch.setattr(sys, "meta_path", [SlowImport(), *sys.meta_path])

    body = {"report_key": save_report(REPORT).stem}
    assert work.of(api_client, "POST", path, body).status_code == status


# Reads the body in parts, which only an async route can do, and hands the collection to a thread itself.
STREAMED = {"entra_m365_collect"}


@pytest.mark.parametrize("module", ["collectors", "explain", "gaps", "integrations", "risks"])
def test_a_route_that_calls_a_service_or_reads_a_store_is_no_async_function(module: str) -> None:
    """FastAPI runs a plain function in a thread and an async one on the event loop."""
    routes = [
        route for route in importlib.import_module(f"{ROUTERS}.{module}").router.routes if isinstance(route, APIRoute)
    ]
    on_the_loop = {route.name for route in routes if inspect.iscoroutinefunction(route.endpoint)}
    assert routes
    assert on_the_loop <= STREAMED
