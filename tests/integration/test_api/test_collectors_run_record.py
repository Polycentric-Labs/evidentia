"""Every collect route that returns a list says whether its run read everything.

The list keeps its shape, so two headers carry the answer. With
``include_manifest=true`` the run record comes along with the findings.
"""

from __future__ import annotations

import inspect
import sqlite3
from collections.abc import Callable, Iterator
from contextlib import closing
from datetime import UTC, datetime
from importlib import import_module
from pathlib import Path
from typing import Any, ClassVar, Self

import pytest
from evidentia_core.audit.provenance import CollectionManifest
from evidentia_core.models.finding import SecurityFinding
from evidentia_core.security.egress import ALLOWED_HOSTS_ENV
from fastapi.testclient import TestClient
from httpx import Response
from snowflake_driver import ACCOUNT, USER, FakeSnowflake, install

COMPLETE = "X-Evidentia-Collection-Complete"
REASON = "X-Evidentia-Collection-Reason"
DENIED = "users: HTTP 403"
STARTED = datetime(2026, 1, 2, 3, 4, 5, tzinfo=UTC)

# Where each route finds its collector, and the least its body needs.
ROUTES: dict[str, tuple[str, dict[str, Any]]] = {
    "aws": ("evidentia_collectors.aws.AwsCollector", {}),
    "github": ("evidentia_collectors.github.GitHubCollector", {"repo": "example/app"}),
    "okta": ("evidentia_collectors.okta.OktaCollector", {"org_url": "https://example.okta.com"}),
    "google-workspace": ("evidentia_collectors.google_workspace.GoogleWorkspaceCollector", {}),
    **{
        f"sql/{adapter}": (
            f"evidentia_collectors.sql.{adapter}.{name}",
            {"connection_uri": f"{adapter}://reader@db.example.com/app"},
        )
        for adapter, name in {
            "postgres": "PostgresCollector",
            "mysql": "MySQLCollector",
            "mssql": "MSSQLCollector",
            "oracle": "OracleCollector",
        }.items()
    },
    "sql/sqlite": ("evidentia_collectors.sql.sqlite.SQLiteCollector", {"database_path": "/srv/app.db"}),
    "databricks": (
        "evidentia_collectors.databricks.DatabricksCollector",
        {"workspace_url": "https://example.cloud.databricks.com"},
    ),
    "snowflake": (
        "evidentia_collectors.snowflake.SnowflakeCollector",
        {"account": "example", "user": "auditor"},
    ),
    "vanta": ("evidentia_collectors.vanta.VantaCollector", {}),
    "drata": ("evidentia_collectors.drata.DrataCollector", {}),
    "bitsight": ("evidentia_collectors.bitsight.BitSightCollector", {}),
    "securityscorecard": ("evidentia_collectors.securityscorecard.SecurityScorecardCollector", {}),
}


@pytest.fixture(autouse=True)
def _hosts_of_the_operator(monkeypatch: pytest.MonkeyPatch) -> None:
    """A database has no default host, so the operator of this server lists the one above."""
    databases = ("postgres", "mysql", "mssql", "oracle")
    monkeypatch.setenv(ALLOWED_HOSTS_ENV, ",".join(f"{name}=db.example.com" for name in databases))


# The body fields that set a limit, as ``(route, field, where the collector takes it)``.
LIMITS = [
    ("aws", "max_findings", "collect_all_v2"),
    ("okta", "max_users", "__init__"),
    ("okta", "max_mfa_users", "__init__"),
    ("okta", "inactive_threshold_days", "__init__"),
    ("google-workspace", "inactive_threshold_days", "__init__"),
    ("google-workspace", "max_users", "__init__"),
    ("google-workspace", "login_window_days", "__init__"),
    ("google-workspace", "max_login_events", "__init__"),
    ("snowflake", "login_history_max_rows", "__init__"),
    ("snowflake", "login_history_window_days", "__init__"),
    ("vanta", "max_vendors", "__init__"),
    ("drata", "max_vendors", "__init__"),
    ("bitsight", "max_companies", "__init__"),
    ("securityscorecard", "max_companies", "__init__"),
]
# The ranges other than 1 to 100,000. None stands for no upper end.
OTHER_RANGES: dict[tuple[str, str], tuple[int, int | None]] = {
    ("okta", "max_users"): (1, None),
    ("google-workspace", "login_window_days"): (0, 180),
    ("bitsight", "rating_threshold"): (250, 900),
    ("securityscorecard", "score_threshold"): (0, 100),
}
RANGES = {**{(route, field): (1, 100_000) for route, field, _ in LIMITS}, **OTHER_RANGES}

FINDINGS = [
    SecurityFinding(
        title=f"Synthetic finding {number}",
        description="Stands in for what a collector returns.",
        severity="informational",
        source_system="synthetic",
        source_finding_id=f"synthetic:{number}",
    )
    for number in (1, 2)
]
AS_LIST = [finding.model_dump(mode="json") for finding in FINDINGS]


def _manifest(**changes: Any) -> CollectionManifest:
    return CollectionManifest.model_validate(
        {
            "run_id": "synthetic-run",
            "collector_id": "synthetic",
            "collector_version": "0.0.0",
            "collection_started_at": STARTED,
            "collection_finished_at": STARTED,
            "source_system_ids": ["synthetic:1"],
            "total_findings": 2,
            "is_complete": True,
            **changes,
        }
    )


def _incomplete(**changes: Any) -> CollectionManifest:
    return _manifest(**{"is_complete": False, "incomplete_reason": DENIED, "errors": [DENIED], **changes})


class _Collector:
    """Stands in for every collector. It offers no ``collect()``, which would drop the run record."""

    outcome: ClassVar[CollectionManifest | Exception]
    arguments: ClassVar[dict[str, Any]]

    def __init__(self, **kwargs: Any) -> None:
        type(self).arguments = kwargs

    def __enter__(self) -> Self:
        return self

    def __exit__(self, *exc: object) -> None:
        return None

    def test_connection(self) -> dict[str, str]:
        return {"account": "111122223333", "arn": "arn:aws:iam::111122223333:role/reader"}

    def collect_v2(self) -> tuple[list[SecurityFinding], CollectionManifest]:
        outcome = type(self).outcome
        if isinstance(outcome, Exception):
            raise outcome
        return list(FINDINGS), outcome

    def collect_all_v2(self, **kwargs: Any) -> tuple[list[SecurityFinding], CollectionManifest]:
        type(self).arguments.update(kwargs)
        return self.collect_v2()


Collect = Callable[..., Response]


@pytest.fixture()
def collect(api_client: TestClient, monkeypatch: pytest.MonkeyPatch) -> Collect:
    """Call one of ``ROUTES`` against a collector that ends with ``outcome``."""
    for name in (
        "OKTA_API_TOKEN",
        "GOOGLE_WORKSPACE_ACCESS_TOKEN",
        "EVIDENTIA_POSTGRES_PASSWORD",
        "EVIDENTIA_MYSQL_PASSWORD",
        "EVIDENTIA_MSSQL_PASSWORD",
        "EVIDENTIA_ORACLE_PASSWORD",
        "SNOWFLAKE_PASSWORD",
        "VANTA_API_TOKEN",
        "DRATA_API_TOKEN",
        "BITSIGHT_API_TOKEN",
        "SECURITYSCORECARD_API_TOKEN",
    ):
        monkeypatch.setenv(name, "not-a-secret")

    def call(route: str, outcome: CollectionManifest | Exception, *, query: str = "", **fields: Any) -> Response:
        target, body = ROUTES[route]
        monkeypatch.setattr(_Collector, "outcome", outcome, raising=False)
        monkeypatch.setattr(target, _Collector)
        return api_client.post(f"/api/collectors/{route}/collect{query}", json={**body, **fields})

    return call


@pytest.mark.parametrize("route", ROUTES)
def test_the_answer_stays_a_list_and_says_that_the_run_was_complete(collect: Collect, route: str) -> None:
    response = collect(route, _manifest())
    assert response.status_code == 200, response.text
    assert response.json() == AS_LIST
    assert response.headers[COMPLETE] == "true"
    assert REASON not in response.headers


@pytest.mark.parametrize("route", ROUTES)
def test_an_incomplete_run_returns_the_same_list_and_says_why(collect: Collect, route: str) -> None:
    response = collect(route, _incomplete())
    assert response.status_code == 200, response.text
    assert response.json() == AS_LIST
    assert (response.headers[COMPLETE], response.headers[REASON]) == ("false", DENIED)


@pytest.mark.parametrize("route", ROUTES)
def test_include_manifest_adds_the_run_record(collect: Collect, route: str) -> None:
    manifest = _incomplete(truncated=True, truncated_by=["max_users"])
    response = collect(route, manifest, query="?include_manifest=true")
    assert response.status_code == 200, response.text
    assert response.json() == {"findings": AS_LIST, "manifest": manifest.model_dump(mode="json")}
    assert (response.headers[COMPLETE], response.headers[REASON]) == ("false", DENIED)


def test_a_real_collector_answers_with_its_own_run_record(
    api_client: TestClient, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("EVIDENTIA_SQLITE_SAFE_ROOT", str(tmp_path))
    with closing(sqlite3.connect(tmp_path / "app.db")) as database:
        database.execute("CREATE TABLE accounts (name TEXT)")
    body = {"database_path": str(tmp_path / "app.db")}

    findings = api_client.post("/api/collectors/sql/sqlite/collect", json=body)
    both = api_client.post("/api/collectors/sql/sqlite/collect?include_manifest=true", json=body)
    assert findings.headers[COMPLETE] == both.headers[COMPLETE] == "true"
    manifest = CollectionManifest.model_validate(both.json()["manifest"])
    assert (manifest.collector_id, manifest.is_complete) == ("sql-sqlite-scan", True)
    assert manifest.total_findings == len(both.json()["findings"]) == len(findings.json()) > 0


@pytest.mark.parametrize(
    ("logins", "complete"), [(10, "false"), (3, "true")], ids=["more-than-the-limit", "exactly-the-limit"]
)
def test_a_limit_decides_the_header_of_a_real_collector(
    api_client: TestClient, monkeypatch: pytest.MonkeyPatch, logins: int, complete: str
) -> None:
    """From the route to the answer, through the Snowflake collector and a driver without an account."""
    install(monkeypatch, FakeSnowflake(logins=logins))
    monkeypatch.setenv("SNOWFLAKE_PASSWORD", "not-a-secret")
    body = {"account": ACCOUNT, "user": USER, "login_history_max_rows": 3}

    findings = api_client.post("/api/collectors/snowflake/collect", json=body)
    both = api_client.post("/api/collectors/snowflake/collect?include_manifest=true", json=body)
    assert (findings.status_code, both.status_code) == (200, 200), findings.text
    assert findings.headers[COMPLETE] == both.headers[COMPLETE] == complete
    reason = "login_history: stopped at login_history_max_rows=3, the source has more"
    assert findings.headers.get(REASON) == (reason if complete == "false" else None)
    manifest = CollectionManifest.model_validate(both.json()["manifest"])
    assert manifest.is_complete is (complete == "true")
    assert manifest.truncated_by == (["login_history_max_rows"] if complete == "false" else [])
    assert manifest.total_findings == len(both.json()["findings"]) == len(findings.json()) > 0


def test_include_manifest_false_is_the_default(collect: Collect) -> None:
    default = collect("okta", _manifest())
    explicit = collect("okta", _manifest(), query="?include_manifest=false")
    assert explicit.content == default.content


def test_include_manifest_takes_a_boolean(collect: Collect) -> None:
    response = collect("okta", _manifest(), query="?include_manifest=maybe")
    assert response.status_code == 422
    assert response.json()["detail"][0]["loc"] == ["query", "include_manifest"]


def test_a_reason_is_one_line_of_printable_ascii(collect: Collect) -> None:
    reason = "users:\r\nX-Injected: 1\x00\x1b[31m denied\u202e for M\u00fcller\x7f"
    response = collect("okta", _incomplete(incomplete_reason=reason), query="?include_manifest=true")
    assert response.headers[REASON] == "users: X-Injected: 1 [31m denied? for M?ller"
    assert "X-Injected" not in response.headers
    assert response.json()["manifest"]["incomplete_reason"] == reason


@pytest.mark.parametrize(("length", "shortened"), [(512, False), (513, True), (20_000, True)])
def test_a_long_reason_is_bounded_and_marked(collect: Collect, length: int, shortened: bool) -> None:
    reason = "x" * length
    header = collect("okta", _incomplete(incomplete_reason=reason)).headers[REASON]
    assert len(header) == 512
    assert header.endswith("... (shortened)") is shortened
    assert reason.startswith(header.removesuffix("... (shortened)"))


@pytest.mark.parametrize("reason", [None, "", " \r\n\t "])
def test_an_incomplete_run_without_a_reason_says_that_none_was_given(collect: Collect, reason: str | None) -> None:
    response = collect("okta", _incomplete(incomplete_reason=reason))
    assert (response.headers[COMPLETE], response.headers[REASON]) == ("false", "no reason given")


@pytest.mark.parametrize("query", ["", "?include_manifest=true"])
def test_a_failed_collection_is_an_error_and_claims_nothing(collect: Collect, query: str) -> None:
    response = collect("okta", RuntimeError("the connection broke"), query=query)
    assert response.status_code == 500
    assert response.json()["detail"]["error"] == "collector_failed"
    assert COMPLETE not in response.headers and REASON not in response.headers


@pytest.mark.parametrize(("route", "field", "method"), LIMITS)
def test_a_limit_reaches_the_collector_and_has_its_default(
    collect: Collect, route: str, field: str, method: str
) -> None:
    module, _, name = ROUTES[route][0].rpartition(".")
    default = inspect.signature(getattr(getattr(import_module(module), name), method)).parameters[field].default

    assert collect(route, _manifest()).status_code == 200
    assert _Collector.arguments[field] == default
    assert collect(route, _manifest(), **{field: 7}).status_code == 200
    assert _Collector.arguments[field] == 7


def _outside(low: int, high: int | None) -> Iterator[Any]:
    """Values that a limit with this range does not take. In Python true is 1, and int() makes 1 of 1.9."""
    yield from sorted({0, -1, low - 1} - ({0} if low == 0 else set()))
    yield from ("many", [5], True, low + 0.9)
    if high is not None:
        yield high + 1


@pytest.mark.parametrize(
    ("route", "field", "value"), [(*limit, value) for limit, ends in RANGES.items() for value in _outside(*ends)]
)
def test_a_limit_that_makes_no_sense_is_refused(collect: Collect, route: str, field: str, value: Any) -> None:
    response = collect(route, _manifest(), **{field: value})
    assert response.status_code == 400, response.text
    detail = response.json()["detail"]
    assert (detail["error"], detail["field"]) == ("invalid_field", field)


@pytest.mark.parametrize("value", ["7", 7.0])
def test_a_limit_may_be_written_as_text_or_as_a_whole_float(collect: Collect, value: Any) -> None:
    assert collect("okta", _manifest(), max_users=value).status_code == 200
    assert _Collector.arguments["max_users"] == 7


def test_an_okta_org_may_have_more_users_than_the_common_limit(collect: Collect) -> None:
    assert collect("okta", _manifest(), max_users=250_000).status_code == 200
    assert _Collector.arguments["max_users"] == 250_000


@pytest.mark.parametrize(
    ("route", "field", "argument", "default", "allowed"),
    [
        ("bitsight", "rating_threshold", "low_rating_threshold", 700, (250, 900)),
        ("securityscorecard", "score_threshold", "low_score_threshold", 70, (0, 100)),
        ("google-workspace", "login_window_days", "login_window_days", 30, (0, 180)),
    ],
)
def test_a_threshold_reaches_the_collector_and_has_its_default(
    collect: Collect, route: str, field: str, argument: str, default: int, allowed: tuple[int, int]
) -> None:
    assert collect(route, _manifest()).status_code == 200
    assert _Collector.arguments[argument] == default
    for value in allowed:
        assert collect(route, _manifest(), **{field: value}).status_code == 200
        assert _Collector.arguments[argument] == value


def test_a_page_on_another_origin_may_read_the_headers(api_client: TestClient) -> None:
    response = api_client.get("/api/health", headers={"Origin": "http://localhost:8000"})
    exposed = response.headers["access-control-expose-headers"].split(", ")
    assert sorted(exposed) == sorted([COMPLETE, REASON, "X-Evidentia-Unreadable-Records"])


@pytest.mark.parametrize("route", ["sql/postgres", "sql/mysql"])
def test_the_test_that_writes_needs_an_explicit_true(collect: Collect, route: str) -> None:
    def asked(**fields: Any) -> Any:
        response = collect(route, _manifest(), **fields)
        assert response.status_code == 200, response.text
        return _Collector.arguments["active_write_test"]

    assert asked() is False
    assert asked(active_write_test=None) is False
    assert asked(active_write_test=False) is False
    assert asked(active_write_test=True) is True


@pytest.mark.parametrize("route", ["sql/postgres", "sql/mysql"])
@pytest.mark.parametrize("value", ["true", "false", 1, 0, [True]])
def test_a_value_that_is_no_boolean_does_not_decide_about_writing(collect: Collect, route: str, value: Any) -> None:
    _Collector.arguments = {}
    response = collect(route, _manifest(), active_write_test=value)
    assert response.status_code == 400, response.text
    assert (response.json()["detail"]["error"], response.json()["detail"]["field"]) == (
        "invalid_field",
        "active_write_test",
    )
    assert _Collector.arguments == {}


@pytest.mark.parametrize("route", ["sql/sqlite", "sql/mssql", "sql/oracle"])
def test_an_adapter_without_the_test_refuses_the_field(collect: Collect, route: str) -> None:
    """Otherwise the caller would believe that the test ran."""
    response = collect(route, _manifest(), active_write_test=True)
    assert response.status_code == 400, response.text
    assert response.json()["detail"]["field"] == "active_write_test"
    assert collect(route, _manifest(), active_write_test=False).status_code == 200
