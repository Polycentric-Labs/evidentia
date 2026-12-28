"""Whose word the server takes for the address of a caller, and which browser page may use a credential.

``X-Forwarded-For`` is written by whoever sends the request. It says something about the caller only when a
proxy that the operator named has written it.
"""

from __future__ import annotations

import logging
import threading
import time
from pathlib import Path
from typing import Any

import httpx
import pytest
import uvicorn
from evidentia_api.app import create_app
from evidentia_core.plugins.auth.local_token import LocalTokenAuthProvider
from fastapi import FastAPI, Request
from fastapi.testclient import TestClient
from loopback import LOOPBACK_URL, loopback_client

SWITCH = "EVIDENTIA_TRUST_PROXY_HEADERS"
PROXIES = "EVIDENTIA_TRUSTED_PROXIES"
CLASSIFY = "/api/ai-gov/classify"
TOKEN = "made-up-" + "a" * 16


@pytest.fixture(autouse=True)
def _clean_environment(api_environment: None, monkeypatch: pytest.MonkeyPatch) -> None:
    for name in (SWITCH, PROXIES, "EVIDENTIA_API_AUTH_TOKEN_FILE", "EVIDENTIA_RBAC_POLICY_FILE"):
        monkeypatch.delenv(name, raising=False)


def _token_app(tmp_path: Path, **kwargs: Any) -> FastAPI:
    token_file = tmp_path / "token"
    token_file.write_text(TOKEN, encoding="utf-8")
    app = create_app(auth_provider=LocalTokenAuthProvider(token_file=token_file), **kwargs)

    @app.get("/api/version/caller")
    def caller(request: Request) -> dict[str, Any]:
        assert request.client is not None
        return {"address": request.client.host}

    # The console is mounted at the root and would answer first.
    app.router.routes.insert(0, app.router.routes.pop())
    return app


def _address(app: FastAPI, peer: str, *forwarded: str) -> str:
    client = TestClient(app, client=(peer, 50000))
    headers = [("Authorization", f"Bearer {TOKEN}"), *(("X-Forwarded-For", value) for value in forwarded)]
    response = client.get("/api/version/caller", headers=headers)
    assert response.status_code == 200, response.text
    return str(response.json()["address"])


# ── Who may name another address ───────────────────────────────────


def test_the_switch_alone_trusts_only_a_proxy_on_this_machine(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    monkeypatch.setenv(SWITCH, "1")
    with caplog.at_level(logging.WARNING):
        app = _token_app(tmp_path)
    assert _address(app, "203.0.113.9", "198.51.100.7") == "203.0.113.9"
    assert _address(app, "127.0.0.1", "198.51.100.7") == "198.51.100.7"
    assert _address(app, "::1", "198.51.100.7") == "198.51.100.7"
    warnings = [record.getMessage() for record in caplog.records if PROXIES in record.getMessage()]
    assert len(warnings) == 1


def test_the_list_names_the_proxies(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    monkeypatch.setenv(PROXIES, "10.0.0.5, 192.0.2.0/24,2001:db8::/32")
    with caplog.at_level(logging.WARNING):
        app = _token_app(tmp_path)
    assert app.state.trust_proxy_headers is True
    for proxy in ("10.0.0.5", "192.0.2.77", "2001:db8::9", "::ffff:10.0.0.5", "::ffff:192.0.2.77"):
        assert _address(app, proxy, "198.51.100.7") == "198.51.100.7", proxy
    for stranger in ("10.0.0.6", "127.0.0.1", "2001:db9::9"):
        assert _address(app, stranger, "198.51.100.7") == stranger
    assert PROXIES not in caplog.text


def test_a_caller_cannot_write_its_address_in_front_of_what_the_proxies_add(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv(PROXIES, "10.0.0.5,10.0.0.6")
    app = _token_app(tmp_path)
    assert _address(app, "10.0.0.5", "127.0.0.1, 203.0.113.9") == "203.0.113.9"
    assert _address(app, "10.0.0.5", "127.0.0.1", "203.0.113.9, 10.0.0.6") == "203.0.113.9"


def test_the_switch_can_turn_the_list_off(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv(PROXIES, "10.0.0.5")
    monkeypatch.setenv(SWITCH, "0")
    assert _address(_token_app(tmp_path), "10.0.0.5", "198.51.100.7") == "10.0.0.5"
    monkeypatch.delenv(SWITCH)
    assert _address(_token_app(tmp_path, trust_proxy_headers=False), "10.0.0.5", "198.51.100.7") == "10.0.0.5"


@pytest.mark.parametrize(
    "value", ["*", "0.0.0.0/0", "::/0", "proxy.example.com", "10.0.0.5/8", "10.0.0", "10.0.0.5;10.0.0.6", "10.0.0.5:80"]
)
def test_a_list_that_is_wrong_or_names_everybody_stops_the_server(monkeypatch: pytest.MonkeyPatch, value: str) -> None:
    monkeypatch.setenv(PROXIES, value)
    with pytest.raises(ValueError, match=PROXIES):
        create_app()


def test_a_forged_address_does_not_get_around_the_rate_limit(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.setenv(SWITCH, "1")
    client = TestClient(_token_app(tmp_path), client=("203.0.113.9", 50000))
    statuses = [
        client.post(
            CLASSIFY, json={}, headers={"Authorization": f"Bearer {TOKEN}", "X-Forwarded-For": f"198.51.100.{n}"}
        ).status_code
        for n in range(15)
    ]
    assert 429 in statuses


# ── The rules for a local caller ───────────────────────────────────


@pytest.mark.parametrize("peer", ["203.0.113.9", "10.0.0.5"])
@pytest.mark.parametrize("trusted", ["10.0.0.5", "10.0.0.0/8,203.0.113.0/24"])
def test_a_forwarded_loopback_address_makes_nobody_local(
    monkeypatch: pytest.MonkeyPatch, peer: str, trusted: str
) -> None:
    monkeypatch.setenv(PROXIES, trusted)
    client = TestClient(create_app(), base_url=LOOPBACK_URL, client=(peer, 50000))
    response = client.get("/api/frameworks", headers={"X-Forwarded-For": "127.0.0.1"})
    assert response.status_code == 401


@pytest.mark.parametrize("header", ["X-Forwarded-For", "X-Real-IP", "Forwarded", "Via"])
@pytest.mark.parametrize("value", ["127.0.0.1", "198.51.100.7", ""])
def test_a_proxy_on_this_machine_makes_nobody_local(monkeypatch: pytest.MonkeyPatch, header: str, value: str) -> None:
    monkeypatch.setenv(PROXIES, "127.0.0.1,::1")
    client = loopback_client(create_app())
    assert client.get("/api/frameworks").status_code == 200
    assert client.get("/api/frameworks", headers={header: value}).status_code == 401


def test_the_rules_for_a_local_caller_read_the_peer_of_the_connection(monkeypatch: pytest.MonkeyPatch) -> None:
    """Not the address that the proxy named, whatever becomes of the header on the way."""
    from evidentia_api.caller import why_not_local

    monkeypatch.setenv(PROXIES, "10.0.0.5")
    app = create_app()
    seen: list[str | None] = []

    @app.middleware("http")
    async def drop_the_header(request: Request, call_next: Any) -> Any:
        return await call_next(request)

    @app.get("/api/version/why")
    def why(request: Request) -> None:
        headers = [(name, value) for name, value in request.scope["headers"] if name != b"x-forwarded-for"]
        seen.append(why_not_local({**request.scope, "headers": headers}))

    app.router.routes.insert(0, app.router.routes.pop())
    monkeypatch.setattr("evidentia_api.auth_middleware.UNAUTHENTICATED_PATHS", frozenset({"/api/version/why"}))
    client = TestClient(app, base_url=LOOPBACK_URL, client=("10.0.0.5", 50000))
    client.get("/api/version/why", headers={"X-Forwarded-For": "127.0.0.1"})
    assert seen == ["the peer is not a loopback address"]


def test_a_proxy_on_this_machine_makes_nobody_local_under_uvicorn() -> None:
    """uvicorn trusts a proxy on this machine by itself and has replaced the peer before the application runs."""
    server = uvicorn.Server(uvicorn.Config(create_app(), host="127.0.0.1", port=0, log_level="error"))
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    try:
        deadline = time.monotonic() + 30
        while not server.started:
            assert thread.is_alive() and time.monotonic() < deadline
            time.sleep(0.05)
        port = server.servers[0].sockets[0].getsockname()[1]
        with httpx.Client(base_url=f"http://127.0.0.1:{port}", trust_env=False) as client:
            assert client.get("/api/frameworks").status_code == 200
            for address in ("127.0.0.1", "198.51.100.7"):
                assert client.get("/api/frameworks", headers={"X-Forwarded-For": address}).status_code == 401
    finally:
        server.should_exit = True
        thread.join(timeout=30)


# ── A page of another site ─────────────────────────────────────────

ORIGIN = "https://grc.example.com"
HOST = "grc.example.com"


def _post(app: FastAPI, *headers: tuple[str, str], method: str = "POST", host: str = HOST) -> Any:
    client = TestClient(app, base_url=f"https://{host}", client=("10.0.0.5", 50000))
    path = "/api/explain/cache" if method == "DELETE" else CLASSIFY
    return client.request(method, path, headers=[("Authorization", f"Bearer {TOKEN}"), *headers])


def _is_refused(response: Any) -> bool:
    if response.status_code != 403:
        return False
    assert response.json()["detail"]["error"] == "cross_origin_refused"
    return True


@pytest.mark.parametrize(
    "headers",
    [
        [("Sec-Fetch-Site", "cross-site")],
        [("Sec-Fetch-Site", "cross-site"), ("Origin", ORIGIN)],
        [("Sec-Fetch-Site", "Cross-Site"), ("Origin", "https://evil.example.net")],
        [("Sec-Fetch-Site", "same-site"), ("Origin", "https://blog.example.com")],
        [("Sec-Fetch-Site", "same-origin"), ("Sec-Fetch-Site", "cross-site")],
        [("Origin", "https://evil.example.net")],
        [("Origin", f"{ORIGIN}.evil.example.net")],
        [("Origin", f"{ORIGIN}:8443")],
        [("Origin", "null")],
        [("Origin", "")],
        [("Origin", ORIGIN), ("Origin", "https://evil.example.net")],
    ],
)
def test_a_page_of_another_site_cannot_use_the_credential(tmp_path: Path, headers: list[tuple[str, str]]) -> None:
    app = _token_app(tmp_path)
    for method in ("POST", "PUT", "PATCH", "DELETE"):
        assert _is_refused(_post(app, *headers, method=method)), method


@pytest.mark.parametrize(
    "headers",
    [
        [],
        [("Origin", ORIGIN)],
        [("Origin", "https://GRC.example.com:443")],
        [("Sec-Fetch-Site", "same-origin"), ("Origin", ORIGIN)],
        [("Sec-Fetch-Site", "none")],
    ],
)
def test_the_console_and_programs_keep_working(tmp_path: Path, headers: list[tuple[str, str]]) -> None:
    response = _post(_token_app(tmp_path), *headers)
    assert response.status_code == 422, response.text


def test_the_console_works_behind_a_proxy_that_rewrites_the_host(tmp_path: Path) -> None:
    """The browser compares the page with the address that it used, and a page cannot write this header."""
    app = _token_app(tmp_path)
    browser = [("Sec-Fetch-Site", "same-origin"), ("Origin", ORIGIN)]
    assert _post(app, *browser, host="127.0.0.1:8000").status_code == 422


def test_the_operator_can_allow_another_origin(tmp_path: Path) -> None:
    app = _token_app(tmp_path, cors_origins=["https://portal.example.org"])
    allowed = [("Sec-Fetch-Site", "cross-site"), ("Origin", "https://portal.example.org")]
    assert _post(app, *allowed).status_code == 422
    assert _is_refused(_post(app, ("Sec-Fetch-Site", "cross-site"), ("Origin", "https://evil.example.net")))


def test_a_page_of_another_site_may_still_read(tmp_path: Path) -> None:
    """A read changes nothing, and without a CORS header the page does not see the answer."""
    client = TestClient(_token_app(tmp_path))
    headers = {"Authorization": f"Bearer {TOKEN}", "Sec-Fetch-Site": "cross-site", "Origin": "https://evil.example.net"}
    response = client.get("/api/frameworks", headers=headers)
    assert response.status_code == 200
    assert "access-control-allow-origin" not in response.headers


def test_the_rule_holds_for_a_login_of_the_operator_too() -> None:
    app = create_app()

    @app.middleware("http")
    async def signed_in(request: Request, call_next: Any) -> Any:
        request.state.identity = "alice"
        return await call_next(request)

    client = TestClient(app)
    assert _is_refused(client.post(CLASSIFY, json={}, headers={"Sec-Fetch-Site": "cross-site"}))
    assert client.post(CLASSIFY, json={}).status_code == 422
