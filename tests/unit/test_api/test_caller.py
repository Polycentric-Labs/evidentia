"""Who may call the API, decided per request and never from the bind address.

Every case goes through the real application, because the answer depends on the whole middleware stack:
``EVIDENTIA_TRUST_PROXY_HEADERS`` rewrites the peer address before the caller is classified. The requests
are raw ASGI scopes, so a case can leave out the Host header or the peer, or send a header twice.
"""

from __future__ import annotations

import dataclasses
import json
import logging
from collections.abc import Iterator
from pathlib import Path
from typing import Any, NamedTuple

import pytest
from evidentia_api.app import create_app
from evidentia_api.auth_middleware import UNAUTHENTICATED_PATHS, AuthProviderMiddleware
from evidentia_api.caller import Caller, CallerKind, get_caller
from evidentia_core.plugins.auth import AuthProvider, AuthResult
from evidentia_core.plugins.auth.local_token import LocalTokenAuthProvider
from fastapi import FastAPI, Request
from fastapi.testclient import TestClient
from loopback import LOOPBACK_PEER, LOOPBACK_URL, loopback_client

DATA_ROUTE = "/api/metrics"
HOST = ("host", "127.0.0.1:8000")
TOKEN = "a-test-token"


class Answer(NamedTuple):
    status: int
    headers: dict[str, str]
    body: bytes


async def call(
    app: Any,
    *headers: tuple[str, str],
    path: str = DATA_ROUTE,
    method: str = "GET",
    peer: tuple[str, int] | None = LOOPBACK_PEER,
    root_path: str = "",
    http_version: str = "1.1",
) -> Answer:
    scope = {
        "type": "http",
        "asgi": {"version": "3.0"},
        "http_version": http_version,
        "method": method,
        "scheme": "http",
        "path": path,
        "raw_path": path.encode(),
        "root_path": root_path,
        "query_string": b"",
        "headers": [(name.encode("latin-1"), value.encode("latin-1")) for name, value in headers],
        "client": peer,
        "server": ("127.0.0.1", 8000),
        "state": {},
    }
    sent: list[dict[str, Any]] = []

    async def receive() -> dict[str, Any]:
        return {"type": "http.request", "body": b"", "more_body": False}

    async def send(message: dict[str, Any]) -> None:
        sent.append(message)

    await app(scope, receive, send)
    start = next(message for message in sent if message["type"] == "http.response.start")
    body = b"".join(message.get("body", b"") for message in sent if message["type"] == "http.response.body")
    return Answer(start["status"], {k.decode(): v.decode() for k, v in start["headers"]}, body)


def _without_inherited_settings(patch: pytest.MonkeyPatch) -> None:
    for name in (
        "EVIDENTIA_API_AUTH_TOKEN_FILE",
        "EVIDENTIA_API_LOOPBACK_ROLE",
        "EVIDENTIA_RBAC_POLICY_FILE",
        "EVIDENTIA_TRUST_PROXY_HEADERS",
    ):
        patch.delenv(name, raising=False)


@pytest.fixture(autouse=True)
def _clean_environment(monkeypatch: pytest.MonkeyPatch) -> None:
    _without_inherited_settings(monkeypatch)


@pytest.fixture(scope="module")
def app() -> Iterator[FastAPI]:
    """One application without an AuthProvider; no test here changes it."""
    with pytest.MonkeyPatch.context() as patch:
        _without_inherited_settings(patch)
        yield create_app()


@pytest.fixture
def token_app(tmp_path: Path) -> FastAPI:
    token_file = tmp_path / "token"
    token_file.write_text(TOKEN, encoding="utf-8")
    return create_app(auth_provider=LocalTokenAuthProvider(token_file=token_file))


# --- a forged address -------------------------------------------------------------------------------


@pytest.mark.parametrize("trust_proxy_headers", [True, False])
@pytest.mark.parametrize("peer", ["203.0.113.9", "127.0.0.1"])
def test_a_forged_forwarded_for_never_makes_a_caller_local(trust_proxy_headers: bool, peer: str) -> None:
    """With proxy trust on, the peer address is whatever the caller wrote in the leftmost entry."""
    app = create_app(trust_proxy_headers=trust_proxy_headers)
    client = TestClient(app, base_url=LOOPBACK_URL, client=(peer, 50000))

    response = client.get(DATA_ROUTE, headers={"X-Forwarded-For": "127.0.0.1"})

    assert response.status_code == 401, response.text


# --- callers on this machine ------------------------------------------------------------------------


@pytest.mark.parametrize("peer", ["127.0.0.1", "127.8.9.10", "::1", "::ffff:127.0.0.1"])
async def test_a_loopback_peer_is_local(app: FastAPI, peer: str) -> None:
    assert (await call(app, HOST, peer=(peer, 50000))).status == 200


@pytest.mark.parametrize(
    "host",
    ["localhost", "LocalHost:8000", "127.0.0.1", "127.1.2.3:9999", "[::1]", "[::1]:8000", "[::ffff:127.0.0.1]:8000"],
)
async def test_a_loopback_host_header_is_local(app: FastAPI, host: str) -> None:
    assert (await call(app, ("host", host))).status == 200


@pytest.mark.parametrize(
    "header",
    [
        ("origin", "http://127.0.0.1:8000"),
        ("origin", "http://localhost:5173"),
        ("origin", "https://LOCALHOST"),
        ("origin", "http://[::1]:8000"),
        ("sec-fetch-site", "same-origin"),
        ("sec-fetch-site", "same-site"),
        ("sec-fetch-site", "none"),
        ("referer", "https://news.example/article"),
        ("x-request-id", "0b5f"),
        ("user-agent", "curl/8.10.1"),
    ],
)
async def test_what_a_local_browser_or_tool_sends_is_accepted(app: FastAPI, header: tuple[str, str]) -> None:
    assert (await call(app, HOST, header)).status == 200


@pytest.mark.parametrize("version", ["1.1", "2", "3"])
async def test_every_current_http_version_is_accepted(app: FastAPI, version: str) -> None:
    assert (await call(app, HOST, http_version=version)).status == 200


# --- everybody else ---------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "peer",
    [
        ("203.0.113.9", 50000),
        ("10.0.0.5", 50000),
        ("172.17.0.1", 50000),
        ("0.0.0.0", 50000),
        ("::", 50000),
        ("fe80::1", 50000),
        ("::ffff:10.0.0.5", 50000),
        ("localhost", 50000),
        ("testclient", 50000),
        ("", 0),
        None,
    ],
)
async def test_any_other_peer_is_refused(app: FastAPI, peer: tuple[str, int] | None) -> None:
    assert (await call(app, HOST, peer=peer)).status == 401


@pytest.mark.parametrize(
    "hosts",
    [
        ["evidentia.example"],
        ["localhost.evil.example"],
        ["127.0.0.1.evil.example"],
        ["localhost."],
        ["app.localhost"],
        ["0.0.0.0:8000"],
        ["[::]:8000"],
        ["10.0.0.5:8000"],
        ["127.1"],
        ["2130706433"],
        ["0177.0.0.1"],
        ["::1"],
        ["[::1"],
        ["[127.0.0.1]"],
        ["localhost:http"],
        ["localhost:"],
        ["localhost, evil.example"],
        ["user@localhost"],
        ["localhost/x"],
        [" localhost"],
        ["localh\u00f6st"],
        [""],
        [],
        ["localhost", "localhost"],
        ["localhost", "evil.example"],
    ],
)
async def test_a_host_header_that_does_not_name_loopback_is_refused(app: FastAPI, hosts: list[str]) -> None:
    """A page that rebinds its own name to 127.0.0.1 still sends that name as the Host."""
    assert (await call(app, *(("host", host) for host in hosts))).status == 401


@pytest.mark.parametrize(
    "name",
    [
        "Forwarded",
        "Via",
        "X-Forwarded-For",
        "X-Forwarded-Host",
        "X-Forwarded-Proto",
        "X-Forwarded-Client-Cert",
        "X-Forwarded",
        "X-Original-Forwarded-For",
        "X-Real-IP",
        "X-Client-IP",
        "X-Cluster-Client-IP",
        "Client-IP",
        "True-Client-IP",
        "CF-Connecting-IP",
        "CF-Ray",
        "CDN-Loop",
        "Fastly-Client-IP",
        "Fly-Client-IP",
        "X-Azure-ClientIP",
        "X-Envoy-External-Address",
    ],
)
@pytest.mark.parametrize("value", ["127.0.0.1", ""])
async def test_a_request_that_came_through_a_proxy_is_refused(app: FastAPI, name: str, value: str) -> None:
    assert (await call(app, HOST, (name.lower(), value))).status == 401


@pytest.mark.parametrize("version", ["1.0", "0.9"])
async def test_a_request_in_an_old_http_version_is_refused(app: FastAPI, version: str) -> None:
    """The version is all that gives a bare ``proxy_pass http://127.0.0.1:8000;`` in an older nginx away."""
    assert (await call(app, HOST, http_version=version)).status == 401


async def test_an_old_http_version_does_not_matter_with_the_token(token_app: FastAPI) -> None:
    """The same nginx may well pass on the token."""
    bearer = ("authorization", f"Bearer {TOKEN}")
    assert (await call(token_app, HOST, bearer, http_version="1.0")).status == 200


@pytest.mark.parametrize(
    "origins",
    [
        ["https://evil.example"],
        ["http://localhost.evil.example"],
        ["http://127.0.0.1.evil.example:8000"],
        ["null"],
        ["chrome-extension://abcdefghijklmnop"],
        ["file://localhost"],
        ["localhost"],
        [""],
        ["http://localhost:5173", "https://evil.example"],
    ],
)
async def test_a_request_from_another_site_is_refused(app: FastAPI, origins: list[str]) -> None:
    assert (await call(app, HOST, *(("origin", origin) for origin in origins))).status == 401


@pytest.mark.parametrize("value", ["cross-site", "Cross-Site", " cross-site"])
async def test_a_request_the_browser_marked_cross_site_is_refused(app: FastAPI, value: str) -> None:
    """A cross-site GET carries no Origin, so this header is the only sign of it."""
    assert (await call(app, HOST, ("sec-fetch-site", value))).status == 401


# --- which paths ------------------------------------------------------------------------------------


def _operations(app: FastAPI) -> list[tuple[str, str]]:
    return [
        (method.upper(), path)
        for path, item in app.openapi()["paths"].items()
        for method in item
        if method in {"get", "post", "put", "patch", "delete"}
    ]


async def test_every_operation_outside_the_allowlist_refuses_a_stranger(app: FastAPI) -> None:
    operations = _operations(app)
    assert len(operations) > 100, "the schema lists too few operations; the walk would prove nothing"
    open_operations = {
        path
        for method, path in operations
        if (await call(app, HOST, path=path, method=method, peer=("203.0.113.9", 50000))).status != 401
    }
    assert open_operations == {"/api/health", "/api/version"}


async def test_every_operation_outside_the_allowlist_needs_the_token(token_app: FastAPI) -> None:
    open_operations = {
        path
        for method, path in _operations(token_app)
        if (await call(token_app, HOST, path=path, method=method)).status != 401
    }
    assert open_operations == {"/api/health", "/api/version"}


@pytest.mark.parametrize("path", sorted(UNAUTHENTICATED_PATHS))
async def test_the_liveness_and_schema_paths_answer_anybody(app: FastAPI, path: str) -> None:
    assert (await call(app, ("host", "evidentia.example"), path=path, peer=("203.0.113.9", 50000))).status == 200


async def test_the_console_files_answer_anybody(app: FastAPI) -> None:
    """They hold no data. Without a built console the fallback answers 200 or 503, never 401."""
    for path in ("/", "/gaps/123", "/assets/index.js", "/favicon.svg"):
        answer = await call(app, ("host", "evidentia.example"), path=path, peer=("203.0.113.9", 50000))
        assert answer.status != 401, path


def test_only_console_files_are_served_outside_the_api_prefix(app: FastAPI) -> None:
    """The check looks at ``/api/`` only, so a data route anywhere else would be open to everybody."""
    outside = set()
    for route in app.routes:
        context = getattr(route, "include_context", None)
        if context is not None:
            assert context.prefix.startswith("/api"), context.prefix
        elif not route.path.startswith("/api/"):
            outside.add(route.path)
    assert outside <= {"/assets", "/{full_path:path}", "/docs/oauth2-redirect"}


def test_there_is_no_websocket_route(app: FastAPI) -> None:
    """The middleware sees HTTP requests only, so a WebSocket route would need its own check."""
    from fastapi.routing import APIWebSocketRoute
    from starlette.routing import WebSocketRoute

    routes = list(app.routes)
    routes += [
        inner for route in app.routes for inner in getattr(getattr(route, "original_router", None), "routes", [])
    ]
    assert not [route for route in routes if isinstance(route, APIWebSocketRoute | WebSocketRoute)]


async def test_a_root_path_does_not_hide_a_data_route(token_app: FastAPI) -> None:
    """The router drops ``root_path`` before it matches, so the check has to do the same."""
    prefixed = {"path": "/evidentia" + DATA_ROUTE, "root_path": "/evidentia"}

    assert (await call(token_app, HOST, **prefixed)).status == 401
    assert (await call(token_app, HOST, ("authorization", f"Bearer {TOKEN}"), **prefixed)).status == 200
    assert (await call(token_app, HOST, path="/evidentia/api/health", root_path="/evidentia")).status == 200


# --- the refusal ------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("headers", "connection", "condition"),
    [
        ([HOST], {"peer": None}, "no peer address"),
        ([HOST], {"peer": ("203.0.113.9", 50000)}, "peer is not a loopback address"),
        ([HOST], {"http_version": "1.0"}, "HTTP/1.0"),
        ([("host", "evil.example")], {}, "Host header does not name a loopback host"),
        ([HOST, ("x-forwarded-for", "127.0.0.1")], {}, "forwarding header"),
        ([HOST, ("origin", "https://evil.example")], {}, "Origin header does not name a loopback host"),
        ([HOST, ("sec-fetch-site", "cross-site")], {}, "cross-site"),
    ],
)
async def test_the_failed_condition_is_logged_and_kept_from_the_caller(
    app: FastAPI,
    caplog: pytest.LogCaptureFixture,
    headers: list[tuple[str, str]],
    connection: dict[str, Any],
    condition: str,
) -> None:
    with caplog.at_level(logging.WARNING, logger="evidentia_api"):
        answer = await call(app, *headers, **connection)

    assert answer.status == 401
    assert answer.headers["www-authenticate"].startswith("Bearer")
    body = json.loads(answer.body)
    assert set(body) == {"detail"}
    assert set(body["detail"]) == {"error", "message"}
    assert body["detail"]["error"] == "authentication_required"
    assert "--auth-token-file" in body["detail"]["message"]
    assert "EVIDENTIA_API_AUTH_TOKEN_FILE" in body["detail"]["message"]
    messages = [record.getMessage() for record in caplog.records]
    assert len(messages) == 1, messages
    assert condition in messages[0]
    assert condition not in answer.body.decode()


async def test_every_refusal_gives_the_same_answer(app: FastAPI) -> None:
    """A caller must not be able to find out which condition to forge next."""
    answers = {
        (await call(app, *headers, **connection)).body
        for headers, connection in [
            ([HOST], {"peer": None}),
            ([HOST], {"peer": ("203.0.113.9", 50000)}),
            ([HOST], {"http_version": "1.0"}),
            ([("host", "evil.example")], {}),
            ([HOST, ("via", "1.1 proxy")], {}),
            ([HOST, ("origin", "null")], {}),
            ([HOST, ("sec-fetch-site", "cross-site")], {}),
        ]
    }
    assert len(answers) == 1


async def test_a_header_from_the_caller_never_reaches_the_log(app: FastAPI, caplog: pytest.LogCaptureFixture) -> None:
    with caplog.at_level(logging.WARNING, logger="evidentia_api"):
        await call(app, ("host", "forged-host-marker"), ("x-forwarded-forged-marker", "forged-value-marker"))
    assert caplog.records
    assert "marker" not in caplog.text


@pytest.mark.parametrize("credential", ["wrong", "a-test-tok\xe9n", "\xff"])
async def test_a_refused_credential_keeps_the_reason_and_the_provider(token_app: FastAPI, credential: str) -> None:
    """Both keys were part of this answer before the structured envelope was."""
    answer = await call(token_app, HOST, ("authorization", f"Bearer {credential}"))

    assert answer.status == 401
    assert answer.headers["www-authenticate"].startswith("Bearer")
    body = json.loads(answer.body)
    assert set(body) == {"detail", "reason", "provider"}
    assert body["detail"]["error"] == "authentication_required"
    assert body["reason"] == "invalid bearer token"
    assert body["provider"] == "local-token"


@pytest.mark.parametrize(
    ("header", "reason"),
    [
        (None, "missing Authorization header"),
        ("Bearer a-wrong-credential", "invalid bearer token"),
        ("Bearer \xe9-credential", "invalid bearer token"),
        ("credential-without-a-scheme", "malformed Authorization header"),
        ("Basic dXNlcjpwYXNz", "unsupported auth scheme; expected Bearer"),
        ("two-words without-a-scheme", "unsupported auth scheme; expected Bearer"),
    ],
)
async def test_the_reason_of_a_refused_credential_is_logged(
    token_app: FastAPI, caplog: pytest.LogCaptureFixture, header: str | None, reason: str
) -> None:
    """The caller reads it in the answer, and the operator in the log. Neither may repeat a word of the header."""
    with caplog.at_level(logging.WARNING, logger="evidentia_api"):
        answer = await call(token_app, HOST, *([] if header is None else [("authorization", header)]))

    assert answer.status == 401
    [message] = [record.getMessage() for record in caplog.records]
    assert "local-token" in message
    assert reason in message
    assert json.loads(answer.body)["reason"].startswith(reason)
    for word in (header or "").removeprefix("Bearer").split():
        assert word not in message
        assert word not in answer.body.decode()


class _Refusing(AuthProvider):
    """A provider of somebody else's making, which may put anything into its reason."""

    def __init__(self, reason: str | None) -> None:
        self.reason = reason

    def authenticate(self, *, authorization_header: str | None) -> AuthResult:
        return AuthResult(authenticated=False, reason=self.reason)

    def name(self) -> str:
        return "acme-sso"


@pytest.mark.parametrize(
    "reason",
    ["expired\nINFO: a forged line", "\x1b[2J\x9b31mred", "abgelaufen f\xfcr \u202euser", "x" * 5000, None],
    ids=["line-break", "terminal-codes", "bidi", "long", "none"],
)
async def test_a_reason_stays_on_one_short_printable_line_of_the_log(
    caplog: pytest.LogCaptureFixture, reason: str | None
) -> None:
    """A reason can quote what the caller sent, and that text must not forge or hide a line."""
    with caplog.at_level(logging.WARNING, logger="evidentia_api"):
        answer = await call(create_app(auth_provider=_Refusing(reason)), HOST)

    assert answer.status == 401
    assert json.loads(answer.body)["reason"] == reason
    [message] = [record.getMessage() for record in caplog.records]
    assert "acme-sso" in message
    assert message.isascii() and message.isprintable()
    assert len(message) < 300


# --- the object the rest of the API reads ------------------------------------------------------------


@pytest.fixture
def whoami() -> FastAPI:
    """The middleware alone, in front of one route that reports what it stored."""
    app = FastAPI()
    app.state.auth_provider = None
    app.add_middleware(AuthProviderMiddleware)

    @app.get("/api/whoami")
    @app.get("/api/health")
    @app.get("/outside")
    async def report(request: Request) -> dict[str, str | None]:
        caller = get_caller(request)
        return {"kind": caller.kind.value, "principal": caller.principal}

    return app


async def _who(app: Any, *headers: tuple[str, str], **kwargs: Any) -> dict[str, Any]:
    answer = await call(app, *headers, **{"path": "/api/whoami", **kwargs})
    assert answer.status == 200, answer.body
    return json.loads(answer.body)


async def test_a_local_caller_has_no_principal(whoami: FastAPI) -> None:
    assert await _who(whoami, HOST) == {"kind": "local", "principal": None}


async def test_an_authenticated_caller_carries_the_principal(whoami: FastAPI, tmp_path: Path) -> None:
    token_file = tmp_path / "token"
    token_file.write_text(TOKEN, encoding="utf-8")
    whoami.state.auth_provider = LocalTokenAuthProvider(token_file=token_file)

    from_the_network = {"peer": ("203.0.113.9", 50000)}
    answer = await _who(whoami, ("host", "grc.example"), ("authorization", f"Bearer {TOKEN}"), **from_the_network)
    assert answer == {"kind": "authenticated", "principal": "local-operator"}


@pytest.mark.parametrize("peer", [LOOPBACK_PEER, ("203.0.113.9", 50000)])
@pytest.mark.parametrize("path", ["/api/whoami", "/api/health"])
async def test_a_login_in_front_of_the_api_names_the_principal(
    whoami: FastAPI, path: str, peer: tuple[str, int]
) -> None:
    """An operator who embeds the API can sign people in with middleware of their own."""

    async def signed_in(scope: Any, receive: Any, send: Any) -> None:
        await whoami({**scope, "state": {"identity": "alice@example.com"}}, receive, send)

    expected = {"kind": "authenticated", "principal": "alice@example.com"}
    assert await _who(signed_in, HOST, path=path, peer=peer) == expected


@pytest.mark.parametrize("path", ["/api/health", "/outside"])
async def test_an_open_path_still_knows_who_is_calling(whoami: FastAPI, path: str) -> None:
    assert (await _who(whoami, HOST, path=path))["kind"] == "local"
    assert (await _who(whoami, HOST, path=path, peer=("203.0.113.9", 50000)))["kind"] == "unauthenticated"


async def test_no_caller_is_local_once_a_provider_is_configured(whoami: FastAPI, tmp_path: Path) -> None:
    """On an open path the provider is not asked, so the caller stays unauthenticated."""
    token_file = tmp_path / "token"
    token_file.write_text(TOKEN, encoding="utf-8")
    whoami.state.auth_provider = LocalTokenAuthProvider(token_file=token_file)

    assert await _who(whoami, HOST, path="/api/health") == {"kind": "unauthenticated", "principal": None}


def test_a_request_that_no_middleware_saw_is_unauthenticated() -> None:
    app = FastAPI()

    @app.get("/api/whoami")
    async def report(request: Request) -> dict[str, str]:
        return {"kind": get_caller(request).kind.value}

    assert loopback_client(app).get("/api/whoami").json() == {"kind": "unauthenticated"}


def test_a_caller_cannot_be_changed_after_the_fact() -> None:
    caller = Caller(CallerKind.LOCAL)
    with pytest.raises(dataclasses.FrozenInstanceError):
        caller.kind = CallerKind.AUTHENTICATED  # type: ignore[misc]
