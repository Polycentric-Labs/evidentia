"""A request that takes long must not hold up the others.

The server answers all requests from one event loop. A route that computes on
the loop keeps every other client waiting, and that includes the health probe.
"""

from __future__ import annotations

import contextlib
import importlib
import inspect
import json
import pkgutil
import sys
import threading
from concurrent.futures import ThreadPoolExecutor
from contextvars import ContextVar, copy_context
from importlib.abc import MetaPathFinder
from pathlib import Path
from typing import Any

import httpx
import pytest
from evidentia_api._turns import Turns, catalog_turn, evidence_turn
from evidentia_api.routers.gaps import create_stored_report_read_router
from evidentia_core.catalogs.manifest import FrameworkManifest, FrameworkManifestEntry
from evidentia_core.catalogs.registry import FrameworkRegistry
from evidentia_core.catalogs.user_dir import save_user_manifest
from evidentia_core.evidence_store import save_evidence
from evidentia_core.gap_store import GapReportRepository, save_report
from evidentia_core.models import open_corpora
from evidentia_core.models.catalog import ControlCatalog
from evidentia_core.models.evidence import EvidenceArtifact
from evidentia_core.models.gap import GapAnalysisReport
from fastapi.routing import APIRoute
from fastapi.testclient import TestClient
from loopback import loopback_client, router_app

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


class _Watched:
    """Work that two requests need. It has to be done one after the other, and in the same thread.

    In memory, records, reports and native catalogs take several times the space of their files. Side by side,
    that would add up. In threads of their own it adds up even one after the other: on Linux, a thread keeps much
    of what it has freed.
    """

    def __init__(self) -> None:
        self._side_by_side = threading.Barrier(2)
        self._threads: list[threading.Thread] = []

    def go_on(self) -> None:
        """Wait a second for another request that gets as far. If none does, the barrier breaks."""
        self._threads.append(threading.current_thread())
        with contextlib.suppress(threading.BrokenBarrierError):
            self._side_by_side.wait(timeout=1)

    def watch(self, monkeypatch: pytest.MonkeyPatch, where: str) -> None:
        function = pkgutil.resolve_name(where)

        def work(*args: Any, **kwargs: Any) -> Any:
            self.go_on()
            return function(*args, **kwargs)

        monkeypatch.setattr(where, work)

    def of(self, api_client: TestClient, *requests: tuple[str, str, Any]) -> None:
        """Send two requests at once, and check how their work is done."""
        with api_client as client, ThreadPoolExecutor(max_workers=2) as pool:
            answers = list(pool.map(lambda request: client.request(*request[:2], json=request[2]), requests))
        assert [answer.status_code for answer in answers] == [200, 200]
        assert self._side_by_side.broken
        assert len(self._threads) >= 2
        assert len(set(self._threads)) == 1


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


@pytest.mark.parametrize(("method", "status"), [("POST", 201), ("DELETE", 204)])
def test_the_server_answers_while_a_catalog_is_imported_or_removed(
    admin_client: TestClient, monkeypatch: pytest.MonkeyPatch, tmp_path: Path, method: str, status: int
) -> None:
    monkeypatch.setenv("EVIDENTIA_CATALOG_DIR", str(tmp_path / "catalogs"))
    entry = FrameworkManifestEntry(id="acme", name="Acme", version="1", tier="C", path="acme.json")
    save_user_manifest(FrameworkManifest(version=1, frameworks=[entry]))
    content = {"framework_id": "acme", "framework_name": "Acme", "version": "2", "source": "test", "controls": []}
    path, body = {
        "POST": ("/api/catalog/import", {"framework_id": "acme", "content": json.dumps(content), "force": True}),
        "DELETE": ("/api/catalog/acme", None),
    }[method]
    work = _LongWork()
    work.slow_down(monkeypatch, f"{ROUTERS}.catalog._commit_catalog")
    assert work.of(admin_client, method, path, body).status_code == status


EVIDENCE = {"title": "Snapshot", "evidence_type": "configuration", "source_system": "test", "collected_by": "test"}
CADENCE = "pci-dss-11-6-1-weekly"


@pytest.fixture
def lineage(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> str:
    """The lineage of the only record in an evidence store of its own."""
    monkeypatch.setenv("EVIDENTIA_EVIDENCE_STORE_DIR", str(tmp_path / "evidence"))
    monkeypatch.delenv("EVIDENTIA_EVIDENCE_AUTO_MIRROR_WORM", raising=False)
    record = EvidenceArtifact.model_validate(EVIDENCE)
    save_evidence(record)
    return record.id


def _evidence_request(name: str, lineage: str) -> tuple[str, str, str, dict[str, Any] | None]:
    """Like :func:`_request`, for the routes that use the evidence store."""
    read_all = f"{ROUTERS}.conmon.read_cadence_evidence"
    return {
        "save": (f"{ROUTERS}.evidence.save_evidence", "POST", "/api/evidence", EVIDENCE),
        "history": (f"{ROUTERS}.evidence.list_lineage", "GET", f"/api/evidence/{lineage}/history", None),
        "version": (f"{ROUTERS}.evidence.load_evidence_version", "GET", f"/api/evidence/{lineage}/versions/1", None),
        "check": (read_all, "POST", "/api/conmon/check", {"entries": [], "use_evidence_store": True}),
        "health": (read_all, "POST", "/api/conmon/health", {"state": {}, "use_evidence_store": True}),
        "series": (f"{ROUTERS}.conmon.assert_series", "POST", "/api/conmon/series", {"slug": CADENCE}),
    }[name]


@pytest.mark.parametrize(
    ("name", "status"),
    [("save", 201), ("history", 200), ("version", 200), ("check", 200), ("health", 200), ("series", 200)],
)
def test_the_server_answers_while_evidence_is_saved_or_read(
    api_client: TestClient, monkeypatch: pytest.MonkeyPatch, lineage: str, name: str, status: int
) -> None:
    """A save can wait for the WORM mirror. A long chain, or all of the store, takes seconds to read."""
    where, method, path, body = _evidence_request(name, lineage)
    work = _LongWork()
    work.slow_down(monkeypatch, where)
    assert work.of(api_client, method, path, body).status_code == status


@pytest.mark.parametrize("names", [("history", "history"), ("check", "health"), ("history", "series")])
def test_requests_that_read_much_evidence_take_turns_in_one_thread(
    api_client: TestClient, monkeypatch: pytest.MonkeyPatch, lineage: str, names: tuple[str, str]
) -> None:
    requests = [_evidence_request(name, lineage) for name in names]
    work = _Watched()
    for where in {where for where, *_ in requests}:
        work.watch(monkeypatch, where)
    work.of(api_client, *((method, path, body) for _, method, path, body in requests))


@pytest.mark.parametrize(
    "names", [("gap-reports", "gap-reports"), ("gap-report", "gap-report"), ("gap-diff", "gap-reports")]
)
def test_requests_that_read_gap_reports_take_turns_in_one_thread(
    api_client: TestClient, monkeypatch: pytest.MonkeyPatch, names: tuple[str, str]
) -> None:
    key = save_report(REPORT).stem
    requests = [_request(name, key) for name in names]
    work = _Watched()
    for where in {where for where, *_ in requests}:
        work.watch(monkeypatch, where)
    work.of(api_client, *((method, path, body) for _, method, path, body in requests))


def test_reports_of_another_store_are_read_in_that_thread_too(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    key = save_report(REPORT, gap_store_dir=tmp_path).stem
    client = loopback_client(router_app(create_stored_report_read_router(GapReportRepository(tmp_path))))
    work = _Watched()
    work.watch(monkeypatch, "evidentia_core.gap_store.GapReportRepository.load_by_key")
    request = ("GET", f"/api/gap/reports/{key}", None)
    work.of(client, request, request)


@pytest.mark.parametrize(
    ("turn", "method", "path", "body"),
    [
        pytest.param(
            evidence_turn,
            "POST",
            "/api/conmon/check",
            {"entries": [{"slug": CADENCE, "last_completed": "2026-01-01"}]},
            id="check-with-all-dates",
        ),
        pytest.param(
            evidence_turn, "POST", "/api/conmon/health", {"state": {CADENCE: "2026-01-01"}}, id="health-with-all-dates"
        ),
        pytest.param(catalog_turn, "GET", "/api/frameworks/soc2-tsc", None, id="ordinary-catalog"),
        pytest.param(catalog_turn, "GET", "/api/frameworks/soc2-tsc/controls/CC6.1", None, id="ordinary-control"),
    ],
)
def test_a_request_that_needs_little_waits_for_no_turn(
    api_client: TestClient, turn: Turns, method: str, path: str, body: dict[str, Any] | None
) -> None:
    begun, answered = threading.Event(), threading.Event()

    @turn
    def work_for_long() -> bool:
        begun.set()
        return answered.wait(timeout=30)

    with api_client as client, ThreadPoolExecutor(max_workers=2) as pool:
        working = pool.submit(work_for_long)
        assert begun.wait(timeout=30)
        assert pool.submit(client.request, method, path, json=body).result(timeout=10).status_code == 200
        answered.set()
        assert working.result(timeout=30)


def test_the_thread_that_does_the_work_knows_the_request() -> None:
    """The audit log takes the identity of a run from its context, and a thread starts without one."""
    request: ContextVar[str] = ContextVar("request", default="unknown")

    def ask(name: str) -> str:
        request.set(name)
        return evidence_turn(request.get)()

    assert [copy_context().run(ask, name) for name in ("first", "second")] == ["first", "second"]
    assert evidence_turn(request.get)() == "unknown"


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
    work = _Watched()
    deadlines: list[float] = []

    def with_a_noted_deadline(verify: Any) -> Any:
        def verify_by_then(value: object) -> Any:
            budget = open_corpora._ACTIVE_BUDGET.get()
            assert budget is not None
            deadlines.append(budget._deadline)
            return verify(value)

        return verify_by_then

    for where in {where for _, where in requests}:
        work.watch(monkeypatch, where)
        monkeypatch.setattr(where, with_a_noted_deadline(pkgutil.resolve_name(where)))
    work.of(api_client, *(("GET", path, None) for path, _ in requests))
    assert max(deadlines) - min(deadlines) >= 1


@pytest.mark.parametrize("other", ["page", "control"])
def test_native_catalogs_are_loaded_in_the_thread_that_writes_them_out(
    api_client: TestClient, monkeypatch: pytest.MonkeyPatch, native_catalog: ControlCatalog, other: str
) -> None:
    """A registered catalog is read anew for every request."""
    page = "/api/frameworks/cisa-scuba"
    paths = [page, {"page": page, "control": f"{page}/controls/{native_catalog.controls[0].id}"}[other]]
    monkeypatch.setattr(FrameworkRegistry, "get_catalog", lambda *_: native_catalog)
    work = _Watched()
    work.watch(monkeypatch, GET_CATALOG)
    work.of(api_client, *(("GET", path, None) for path in paths))


@pytest.mark.parametrize("other", ["page", "analysis"])
def test_an_analysis_waits_for_its_turn(
    api_client: TestClient, monkeypatch: pytest.MonkeyPatch, native_catalog: ControlCatalog, other: str
) -> None:
    """It takes the processor from a native catalog, and the clock of the catalog runs meanwhile."""
    page, verification = _native_request("page", native_catalog)
    analysis = _request("gap-analyze", "")[1:]
    monkeypatch.setattr(FrameworkRegistry, "get_catalog", lambda *_: native_catalog)
    work = _Watched()
    for where in (verification, f"{ROUTERS}.gaps.GapAnalyzer.analyze"):
        work.watch(monkeypatch, where)
    work.of(api_client, analysis, {"page": ("GET", page, None), "analysis": analysis}[other])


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


@pytest.mark.parametrize("module", ["collectors", "evidence", "explain", "gaps", "integrations", "risks"])
def test_a_route_that_calls_a_service_or_reads_a_store_is_no_async_function(module: str) -> None:
    """FastAPI runs a plain function in a thread and an async one on the event loop."""
    routes = [
        route for route in importlib.import_module(f"{ROUTERS}.{module}").router.routes if isinstance(route, APIRoute)
    ]
    on_the_loop = {route.name for route in routes if inspect.iscoroutinefunction(route.endpoint)}
    assert routes
    assert on_the_loop <= STREAMED
