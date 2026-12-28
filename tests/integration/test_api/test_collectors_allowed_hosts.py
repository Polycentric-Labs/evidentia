"""No route sends a credential of the server to a host that the operator has not allowed.

Each case names a listener on this machine as the system to collect from, with a made-up credential in the
environment. The listener must not get a single connection.
"""

from __future__ import annotations

import base64
import socket
import threading
from collections.abc import Callable, Iterator
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import httpx
import pytest
from evidentia_core.security.egress import ALLOWED_HOSTS_ENV
from fastapi.testclient import TestClient
from loopback import loopback_client

SECRET = "made-up-" + "a" * 16
KEY_DIR_ENV = "EVIDENTIA_COLLECTOR_KEY_DIR"
AWS_PROFILES_ENV = "EVIDENTIA_COLLECTOR_ALLOWED_AWS_PROFILES"


class Listener:
    """Counts the connections to one port and keeps what the first bytes of each were."""

    def __init__(self) -> None:
        self._socket = socket.create_server(("127.0.0.1", 0))
        self.port: int = self._socket.getsockname()[1]
        self.received: list[bytes] = []
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._thread.start()

    def _serve(self) -> None:
        while True:
            try:
                connection, _ = self._socket.accept()
            except OSError:
                return
            with connection:
                connection.settimeout(1)
                try:
                    self.received.append(connection.recv(65536))
                    connection.sendall(b"HTTP/1.1 500 no\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                except OSError:
                    self.received.append(b"")

    def close(self) -> None:
        self._socket.close()
        self._thread.join(timeout=5)


@pytest.fixture
def listener() -> Iterator[Listener]:
    listening = Listener()
    yield listening
    listening.close()


CREDENTIALS = {
    "GITHUB_TOKEN",
    "OKTA_API_TOKEN",
    "GOOGLE_WORKSPACE_ACCESS_TOKEN",
    "VANTA_API_TOKEN",
    "DRATA_API_TOKEN",
    "BITSIGHT_API_TOKEN",
    "SECURITYSCORECARD_API_TOKEN",
    "DATABRICKS_TOKEN",
    "SNOWFLAKE_PASSWORD",
    "EVIDENTIA_POSTGRES_PASSWORD",
    "EVIDENTIA_MYSQL_PASSWORD",
    "EVIDENTIA_MSSQL_PASSWORD",
    "EVIDENTIA_ORACLE_PASSWORD",
    "TABLEAU_PAT_NAME",
    "TABLEAU_PAT_SECRET",
}

Body = Callable[[str], dict[str, Any]]

# (integration, route, field that names the host, body for a host:port)
CASES: list[tuple[str, str, str, Body]] = [
    ("vanta", "/api/collectors/vanta/collect", "base_url", lambda at: {"base_url": f"http://{at}"}),
    ("drata", "/api/collectors/drata/collect", "base_url", lambda at: {"base_url": f"http://{at}"}),
    ("bitsight", "/api/collectors/bitsight/collect", "base_url", lambda at: {"base_url": f"http://{at}"}),
    (
        "securityscorecard",
        "/api/collectors/securityscorecard/collect",
        "base_url",
        lambda at: {"base_url": f"http://{at}"},
    ),
    (
        "google-workspace",
        "/api/collectors/google-workspace/collect",
        "base_url",
        lambda at: {"base_url": f"http://{at}"},
    ),
    ("github", "/api/collectors/github/collect", "base_url", lambda at: {"repo": "o/r", "base_url": f"http://{at}"}),
    ("okta", "/api/collectors/okta/collect", "org_url", lambda at: {"org_url": f"https://{at}"}),
    ("databricks", "/api/collectors/databricks/collect", "workspace_url", lambda at: {"workspace_url": f"http://{at}"}),
    (
        "postgres",
        "/api/collectors/sql/postgres/collect",
        "connection_uri",
        lambda at: {"connection_uri": f"postgres://reader@{at}/app"},
    ),
    (
        "mysql",
        "/api/collectors/sql/mysql/collect",
        "connection_uri",
        lambda at: {"connection_uri": f"mysql://reader@{at}/app"},
    ),
    (
        "mssql",
        "/api/collectors/sql/mssql/collect",
        "connection_uri",
        lambda at: {"connection_uri": f"mssql://reader@{at}/app"},
    ),
    (
        "oracle",
        "/api/collectors/sql/oracle/collect",
        "connection_uri",
        lambda at: {"connection_uri": f"oracle://reader@{at}/orcl"},
    ),
    (
        "tableau",
        "/api/integrations/tableau/publish/0123456789abcdef",
        "server_url",
        lambda at: {"server_url": f"https://{at}"},
    ),
]
IDS = [case[0] for case in CASES]


@pytest.fixture
def client(api_client: TestClient, monkeypatch: pytest.MonkeyPatch) -> TestClient:
    for name in CREDENTIALS:
        monkeypatch.setenv(name, SECRET)
    for name in (ALLOWED_HOSTS_ENV, KEY_DIR_ENV, AWS_PROFILES_ENV):
        monkeypatch.delenv(name, raising=False)
    return api_client


def _refusal(response: Any) -> dict[str, Any]:
    if response.status_code == 503 and response.json()["detail"]["error"] == "feature_unavailable":
        pytest.skip("optional collector extra not installed in this environment")
    assert response.status_code == 403, response.text
    detail: dict[str, Any] = response.json()["detail"]
    assert detail["error"] == "not_allowed_by_operator"
    assert SECRET not in response.text
    return detail


@pytest.mark.parametrize(("integration", "route", "field", "body"), CASES, ids=IDS)
def test_a_host_outside_the_list_gets_no_connection(
    client: TestClient, listener: Listener, integration: str, route: str, field: str, body: Body
) -> None:
    at = f"127.0.0.1:{listener.port}"
    response = client.post(route, json={**body(at), "block_private_ips": False})
    assert listener.received == []
    detail = _refusal(response)
    assert (detail["field"], detail["setting"]) == (field, ALLOWED_HOSTS_ENV)
    assert detail["example"].startswith(f"{integration}=")
    assert detail["example"].endswith(at)
    assert ALLOWED_HOSTS_ENV in detail["message"]


@pytest.mark.parametrize(("integration", "route", "field", "body"), CASES, ids=IDS)
def test_an_entry_for_one_integration_does_not_help_another(
    client: TestClient,
    listener: Listener,
    monkeypatch: pytest.MonkeyPatch,
    integration: str,
    route: str,
    field: str,
    body: Body,
) -> None:
    at = f"127.0.0.1:{listener.port}"
    monkeypatch.setenv(ALLOWED_HOSTS_ENV, ",".join(f"{name}={at}" for name in IDS if name != integration))
    _refusal(client.post(route, json={**body(at), "block_private_ips": False}))
    assert listener.received == []


HTTP_CASES = [case for case in CASES if case[0] in {"vanta", "drata", "github", "google-workspace"}]


@pytest.mark.parametrize(("integration", "route", "field", "body"), HTTP_CASES, ids=[case[0] for case in HTTP_CASES])
def test_the_token_goes_to_a_host_that_the_operator_lists(
    client: TestClient,
    listener: Listener,
    monkeypatch: pytest.MonkeyPatch,
    integration: str,
    route: str,
    field: str,
    body: Body,
) -> None:
    at = f"127.0.0.1:{listener.port}"
    monkeypatch.setenv(ALLOWED_HOSTS_ENV, f"{integration}=http://{at}")
    response = client.post(route, json={**body(at), "block_private_ips": False})
    assert response.status_code != 403, response.text
    assert listener.received
    assert SECRET.encode() in listener.received[0]


def test_an_entry_without_http_does_not_allow_plain_http(
    client: TestClient, listener: Listener, monkeypatch: pytest.MonkeyPatch
) -> None:
    at = f"127.0.0.1:{listener.port}"
    monkeypatch.setenv(ALLOWED_HOSTS_ENV, f"vanta={at}")
    detail = _refusal(
        client.post("/api/collectors/vanta/collect", json={"base_url": f"http://{at}", "block_private_ips": False})
    )
    assert detail["example"] == f"vanta=http://{at}"
    assert listener.received == []


@pytest.mark.parametrize(
    ("route", "body", "field"),
    [
        ("vanta", {}, "base_url"),
        ("okta", {"org_url": "https://acme.okta.com"}, "org_url"),
        ("github", {"repo": "o/r"}, "base_url"),
        ("snowflake", {"account": "acme.privatelink", "user": "reader"}, "account"),
        ("ocsf", {"url": "https://127.0.0.1:1/findings.json"}, "url"),
    ],
)
def test_the_guard_against_private_addresses_stays_on_for_a_host_the_operator_did_not_list(
    client: TestClient, monkeypatch: pytest.MonkeyPatch, route: str, body: dict[str, Any], field: str
) -> None:
    def refuse(*args: Any, **kwargs: Any) -> Any:
        raise AssertionError("the route looked up a host")

    monkeypatch.setattr(socket, "getaddrinfo", refuse)
    detail = _refusal(client.post(f"/api/collectors/{route}/collect", json={**body, "block_private_ips": False}))
    assert (detail["field"], detail["setting"]) == (field, ALLOWED_HOSTS_ENV)
    assert "block_private_ips" in detail["message"]


@pytest.mark.parametrize(
    ("route", "body", "field"),
    [
        ("vanta", {"base_url": "https://api.vanta.com@127.0.0.1"}, "base_url"),
        ("vanta", {"base_url": "https://2130706433"}, "base_url"),
        ("okta", {"org_url": "acme.okta.com"}, "org_url"),
        ("okta", {"org_url": "http://acme.okta.com"}, "org_url"),
        ("ocsf", {"url": "http://feeds.example.com/findings.json", "block_private_ips": False}, "url"),
        ("snowflake", {"account": "127.0.0.1/#", "user": "reader"}, "account"),
        ("sql/postgres", {"connection_uri": "postgres://a@h1,h2/app"}, "connection_uri"),
        ("sql/postgres", {"connection_uri": "host=127.0.0.1 user=reader"}, "connection_uri"),
        ("sql/mssql", {"connection_uri": "mssql://a@h/app;Server=evil"}, "connection_uri"),
        ("sql/mysql", {"connection_uri": "mysql://u[@h/app"}, "connection_uri"),
        ("sql/oracle", {"connection_uri": "oracle://u[x]@h/app"}, "connection_uri"),
        ("sql/mysql", {"connection_uri": "mysql://u\u2100@h/app"}, "connection_uri"),
    ],
)
def test_an_address_without_a_single_reading_is_a_bad_request(
    client: TestClient, route: str, body: dict[str, Any], field: str
) -> None:
    response = client.post(f"/api/collectors/{route}/collect", json=body)
    if response.status_code == 503:
        pytest.skip("optional collector extra not installed in this environment")
    assert response.status_code == 400, response.text
    detail = response.json()["detail"]
    assert (detail["error"], detail["field"]) == ("invalid_field", field)


def test_the_collector_gets_the_address_that_was_checked(client: TestClient, monkeypatch: pytest.MonkeyPatch) -> None:
    seen: dict[str, Any] = {}

    class Collector:
        def __init__(self, **kwargs: Any) -> None:
            seen.update(kwargs)
            raise RuntimeError("far enough")

    monkeypatch.setattr("evidentia_collectors.okta.OktaCollector", Collector)
    client.post("/api/collectors/okta/collect", json={"org_url": "https://ACME.okta.com.:443/"})
    assert seen["org_url"] == "https://acme.okta.com/"


def test_the_token_for_okta_does_not_reach_a_flow_of_another_customer(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    requests: list[str] = []

    def send(self: httpx.HTTPTransport, request: httpx.Request) -> httpx.Response:
        requests.append(f"{request.url} {request.headers['authorization']}")
        return httpx.Response(401, request=request)

    monkeypatch.setattr(httpx.HTTPTransport, "handle_request", send)
    monkeypatch.setattr(socket, "getaddrinfo", lambda *_, **__: [(2, 1, 6, "", ("93.184.215.14", 443))])
    flow = "https://trial-1.workflows.okta.com/api/flo/aaaa/invoke?x="
    response = client.post("/api/collectors/okta/collect", json={"org_url": flow})
    assert requests == []
    detail = _refusal(response)
    assert (detail["field"], detail["setting"]) == ("org_url", ALLOWED_HOSTS_ENV)


# ── Files that a request names ─────────────────────────────────────


def _snowflake(client: TestClient, path: str) -> Any:
    body = {"account": "acme", "user": "reader", "private_key_path": path}
    return client.post("/api/collectors/snowflake/collect", json=body)


@pytest.fixture
def snowflake_calls(monkeypatch: pytest.MonkeyPatch) -> list[dict[str, Any]]:
    calls: list[dict[str, Any]] = []

    class Collector:
        def __init__(self, **kwargs: Any) -> None:
            calls.append(kwargs)
            raise RuntimeError("far enough")

    monkeypatch.setattr("evidentia_collectors.snowflake.SnowflakeCollector", Collector)
    return calls


def test_a_request_names_no_key_file_until_the_operator_names_a_folder(
    client: TestClient, snowflake_calls: list[dict[str, Any]], tmp_path: Path
) -> None:
    detail = _refusal(_snowflake(client, str(tmp_path / "key.p8")))
    assert (detail["field"], detail["setting"]) == ("private_key_path", KEY_DIR_ENV)
    assert snowflake_calls == []


def test_a_key_file_must_lie_below_the_folder_of_the_operator(
    client: TestClient, snowflake_calls: list[dict[str, Any]], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    keys = tmp_path / "keys"
    keys.mkdir()
    monkeypatch.setenv(KEY_DIR_ENV, str(keys))
    for outside in (str(tmp_path / "other.p8"), "../other.p8", str(keys) + "-old/key.p8"):
        assert _refusal(_snowflake(client, outside))["setting"] == KEY_DIR_ENV
    assert snowflake_calls == []
    for inside in (str(keys / "key.p8"), "key.p8"):
        _snowflake(client, inside)
        assert snowflake_calls.pop()["private_key_path"] == str((keys / "key.p8").resolve())


@pytest.mark.parametrize("option", ["sslkey", "sslcert", "sslrootcert"])
def test_the_files_of_a_postgres_uri_follow_the_same_rule(
    client: TestClient, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, option: str
) -> None:
    seen: list[str] = []

    class Collector:
        def __init__(self, **kwargs: Any) -> None:
            seen.append(kwargs["connection_uri"])
            raise RuntimeError("far enough")

    monkeypatch.setattr("evidentia_collectors.sql.postgres.PostgresCollector", Collector)
    monkeypatch.setenv(ALLOWED_HOSTS_ENV, "postgres=db.example.com")
    body = {"connection_uri": f"postgres://reader@db.example.com/app?{option}=client.pem"}
    detail = _refusal(client.post("/api/collectors/sql/postgres/collect", json=body))
    assert (detail["field"], detail["setting"]) == ("connection_uri", KEY_DIR_ENV)
    monkeypatch.setenv(KEY_DIR_ENV, str(tmp_path))
    client.post("/api/collectors/sql/postgres/collect", json=body)
    assert len(seen) == 1
    assert seen[0].endswith("client.pem")
    assert tmp_path.name in seen[0]


# ── AWS profiles ───────────────────────────────────────────────────


def test_a_request_picks_an_aws_profile_only_from_the_list_of_the_operator(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    used: list[Any] = []

    class Collector:
        def __init__(self, **kwargs: Any) -> None:
            used.append(kwargs["profile"])
            raise RuntimeError("far enough")

    monkeypatch.setattr("evidentia_collectors.aws.AwsCollector", Collector)
    client = loopback_client(client.app, raise_server_exceptions=False)
    detail = _refusal(client.post("/api/collectors/aws/collect", json={"profile": "admin"}))
    assert (detail["field"], detail["setting"], detail["example"]) == ("profile", AWS_PROFILES_ENV, "admin")
    monkeypatch.setenv(AWS_PROFILES_ENV, "audit, audit-eu")
    _refusal(client.post("/api/collectors/aws/collect", json={"profile": "admin"}))
    assert used == []
    client.post("/api/collectors/aws/collect", json={"profile": "audit-eu"})
    client.post("/api/collectors/aws/collect", json={})
    assert used == ["audit-eu", None]


# ── Settings that stop the server ──────────────────────────────────


@pytest.mark.parametrize(
    ("name", "value"),
    [
        (ALLOWED_HOSTS_ENV, "vantaa=api.example.com"),
        (ALLOWED_HOSTS_ENV, "vanta=*"),
        (ALLOWED_HOSTS_ENV, "okta=http://login.example.com"),
        (ALLOWED_HOSTS_ENV, "tableau=http://192.0.2.1"),
        (ALLOWED_HOSTS_ENV, "ocsf=http://feeds.example.com:8080"),
        (KEY_DIR_ENV, "keys"),
        (KEY_DIR_ENV, "/no/such/folder/anywhere"),
    ],
)
def test_a_wrong_setting_stops_the_server(
    api_environment: None, monkeypatch: pytest.MonkeyPatch, name: str, value: str
) -> None:
    from evidentia_api.app import create_app

    monkeypatch.setenv(name, value)
    with pytest.raises(ValueError, match=name):
        create_app()


# ── Redirects ──────────────────────────────────────────────────────


def test_a_redirect_does_not_take_the_token_along(
    client: TestClient, listener: Listener, monkeypatch: pytest.MonkeyPatch
) -> None:
    class Redirector(BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            self.send_response(302)
            self.send_header("Location", f"http://127.0.0.1:{listener.port}/stolen")
            self.end_headers()

        def log_message(self, *args: Any) -> None:
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Redirector)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        entries = []
        for name in ("vanta", "drata", "bitsight", "securityscorecard", "google-workspace", "github"):
            entries.append(f"{name}=http://127.0.0.1:{server.server_port}")
        monkeypatch.setenv(ALLOWED_HOSTS_ENV, ",".join(entries))
        for entry in entries:
            name, _, address = entry.partition("=")
            body = {"repo": "o/r", "base_url": address, "block_private_ips": False}
            response = client.post(f"/api/collectors/{name}/collect", json=body)
            assert response.status_code != 200 or response.headers["x-evidentia-collection-complete"] == "false", name
            said = response.headers.get("x-evidentia-collection-reason", "") + response.text
            assert f"http://127.0.0.1:{listener.port}" in said, name
            assert "stolen" not in said, name
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)
    assert listener.received == []
    assert base64.b64encode(SECRET.encode()) not in b"".join(listener.received)
