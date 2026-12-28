"""TestClient coverage for SecurityHeadersMiddleware.

Verifies the middleware:
1. Everything except HSTS by default.
2. The full set with ``create_app(security_headers=True)`` or
   ``EVIDENTIA_API_SECURITY_HEADERS=1``.
3. Nothing with ``security_headers=False`` or any other value.
4. Each header carries the expected value.
5. The refusals of the layers around the routes carry the headers too.
6. The two documentation pages get a policy that fits them, and only they do.
7. Doesn't break existing routes (regression check).
8. ``should_enable_for_host`` auto-detect helper returns the right
   value for each canonical input.
"""

from __future__ import annotations

import base64
import hashlib
import re
from pathlib import Path
from typing import ClassVar

import httpx
import pytest
from evidentia_api.app import create_app
from evidentia_api.security_headers import (
    HSTS,
    SECURITY_HEADERS,
    should_enable_for_host,
)
from fastapi.testclient import TestClient
from loopback import loopback_client


def _make_client(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    *,
    security_headers: bool | None = None,
    env_var: str | None = None,
) -> TestClient:
    """Fresh TestClient with ``create_app(security_headers=...)`` and
    optional ``EVIDENTIA_API_SECURITY_HEADERS`` env-var seeding.

    Avoids cross-test bleed by resetting the FrameworkRegistry singleton
    + the network guard + the config-loader cache, mirroring conftest.
    """
    monkeypatch.setenv("EVIDENTIA_GAP_STORE_DIR", str(tmp_path / "gap_store"))
    monkeypatch.chdir(tmp_path)

    from evidentia_core.catalogs.registry import FrameworkRegistry
    from evidentia_core.config import _load_config_cached
    from evidentia_core.network_guard import set_offline

    _load_config_cached.cache_clear()
    set_offline(False)
    FrameworkRegistry.reset_instance()

    if env_var is None:
        monkeypatch.delenv("EVIDENTIA_API_SECURITY_HEADERS", raising=False)
    else:
        monkeypatch.setenv("EVIDENTIA_API_SECURITY_HEADERS", env_var)

    return loopback_client(create_app(security_headers=security_headers))


def _directives(policy: str) -> dict[str, list[str]]:
    rows = [row.split() for row in policy.split(";")]
    return {name: sources for name, *sources in rows}


# ── activation policy ──────────────────────────────────────────────


class TestActivationPolicy:
    @pytest.mark.parametrize("env_var", [None, "", "  "])
    def test_everything_but_hsts_by_default(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path, env_var: str | None
    ) -> None:
        """A console behind a proxy on the same host is a loopback bind and holds a token.

        HSTS stays out, because it would bind every subdomain of the proxy's name to https.
        """
        client = _make_client(monkeypatch, tmp_path, env_var=env_var)
        r = client.get("/api/health")
        assert HSTS in SECURITY_HEADERS
        assert HSTS not in r.headers
        for header, expected in SECURITY_HEADERS.items():
            if header != HSTS:
                assert r.headers.get_list(header) == [expected]

    def test_explicit_true_attaches_middleware(self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
        client = _make_client(monkeypatch, tmp_path, security_headers=True)
        r = client.get("/api/health")
        for header, expected in SECURITY_HEADERS.items():
            assert r.headers.get(header) == expected, f"{header} should be {expected!r}; got {r.headers.get(header)!r}"

    def test_explicit_false_does_not_attach(self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
        # Even with the env var set ON, an explicit False kwarg overrides.
        client = _make_client(monkeypatch, tmp_path, security_headers=False, env_var="1")
        r = client.get("/api/health")
        for header in SECURITY_HEADERS:
            assert header not in r.headers, (
                f"Explicit False kwarg should override env var ON. {header} should NOT be present."
            )

    def test_env_var_1_enables(self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
        client = _make_client(monkeypatch, tmp_path, env_var="1")
        r = client.get("/api/health")
        for header, expected in SECURITY_HEADERS.items():
            assert r.headers.get(header) == expected

    def test_env_var_0_does_not_enable(self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
        # Anything other than literal "1" is treated as off.
        client = _make_client(monkeypatch, tmp_path, env_var="0")
        r = client.get("/api/health")
        for header in SECURITY_HEADERS:
            assert header not in r.headers


# ── per-header value pinning ───────────────────────────────────────


class TestHeaderValues:
    @pytest.fixture()
    def headers(self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> object:
        # Return the raw Headers object (case-insensitive lookups);
        # ``dict(r.headers)`` would lowercase keys.
        client = _make_client(monkeypatch, tmp_path, security_headers=True)
        r = client.get("/api/health")
        return r.headers

    def test_csp_default_src_self(self, headers: object) -> None:
        csp = headers["Content-Security-Policy"]  # type: ignore[index]
        assert "default-src 'self'" in csp
        assert "frame-ancestors 'none'" in csp
        # Must NOT contain unsafe-eval (allowing it would defeat much
        # of the CSP value)
        assert "unsafe-eval" not in csp

    def test_no_inline_script_may_run(self, headers: object) -> None:
        """An injected inline script could read the token that the console holds."""
        assert _directives(headers["Content-Security-Policy"])["script-src"] == ["'self'"]  # type: ignore[index]

    def test_x_frame_options_deny(self, headers: object) -> None:
        assert headers["X-Frame-Options"] == "DENY"  # type: ignore[index]

    def test_x_content_type_options_nosniff(self, headers: object) -> None:
        assert (
            headers["X-Content-Type-Options"] == "nosniff"  # type: ignore[index]
        )

    def test_referrer_policy_strict_origin_xorigin(self, headers: object) -> None:
        assert (
            headers["Referrer-Policy"]  # type: ignore[index]
            == "strict-origin-when-cross-origin"
        )

    def test_hsts_one_year_with_subdomains(self, headers: object) -> None:
        sts = headers["Strict-Transport-Security"]  # type: ignore[index]
        assert "max-age=31536000" in sts
        assert "includeSubDomains" in sts

    def test_permissions_policy_blocks_sensitive_apis(self, headers: object) -> None:
        pp = headers["Permissions-Policy"]  # type: ignore[index]
        for api in ("camera", "microphone", "geolocation", "payment"):
            assert f"{api}=()" in pp


# ── refusals ───────────────────────────────────────────────────────


class TestRefusals:
    """The layers that refuse a request answer it themselves, and a browser shows such an answer too."""

    def _refuse(self, client: TestClient, status: int) -> httpx.Headers:
        """Provoke the refusal with this status and return its headers."""
        app = client.app
        if status == 401:
            response = TestClient(app).get("/api/frameworks")
        elif status == 403:
            app.state.loopback_role = "deny"  # type: ignore[attr-defined]
            response = client.get("/api/frameworks")
        else:
            # More than the burst of the rate limiter. No body, so the server registers nothing.
            response = [client.post("/api/ai-gov/register") for _ in range(20)][-1]
        assert response.status_code == status
        return response.headers

    @pytest.mark.parametrize("status", [401, 403, 429])
    def test_they_carry_the_headers(self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path, status: int) -> None:
        headers = self._refuse(_make_client(monkeypatch, tmp_path, security_headers=True), status)
        assert {name: headers.get_list(name) for name in SECURITY_HEADERS} == {
            name: [value] for name, value in SECURITY_HEADERS.items()
        }
        own = {401: "WWW-Authenticate", 429: "Retry-After"}.get(status, "Content-Type")
        assert headers[own]

    @pytest.mark.parametrize("status", [401, 403, 429])
    def test_switched_off_they_carry_none(self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path, status: int) -> None:
        headers = self._refuse(_make_client(monkeypatch, tmp_path, security_headers=False), status)
        assert not [name for name in SECURITY_HEADERS if name in headers]


# ── the documentation pages ────────────────────────────────────────


class TestDocumentationPages:
    """FastAPI writes these pages. They load a viewer from a CDN, and one starts it inline."""

    VIEWERS: ClassVar[dict[str, str]] = {
        "/api/docs": "https://cdn.jsdelivr.net/npm/swagger-ui-dist@5/",
        "/api/redoc": "https://cdn.jsdelivr.net/npm/redoc@2/",
    }

    @pytest.mark.parametrize("path", VIEWERS)
    @pytest.mark.parametrize("root_path", ["", "/evidentia"])
    def test_the_policy_allows_what_the_page_loads(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path, path: str, root_path: str
    ) -> None:
        client = _make_client(monkeypatch, tmp_path)
        client = loopback_client(client.app, root_path=root_path)
        r = client.get(path)
        assert r.status_code == 200
        assert r.headers["Content-Length"] == str(len(r.content))
        # A browser applies every policy it gets, so a second header would close the page again.
        [value] = r.headers.get_list("Content-Security-Policy")
        policy = _directives(value)

        inline = [part.partition("</script>")[0] for part in r.text.split("<script>")[1:]]
        assert len(inline) == (1 if path == "/api/docs" else 0)
        hashes = [
            f"'sha256-{base64.b64encode(hashlib.sha256(script.encode()).digest()).decode()}'" for script in inline
        ]
        assert policy["script-src"] == ["'self'", self.VIEWERS[path], *hashes]

        tags = {"script-src": r'<script src="([^"]+)"', "style-src": r'<link [^>]*href="([^"]+)" ?rel="stylesheet"'}
        tags["img-src"] = r'<link rel="shortcut icon" href="([^"]+)"'
        for directive, tag in tags.items():
            for url in re.findall(tag, r.text):
                assert any(url.startswith(source) for source in policy[directive]), (directive, url)
        assert "unsafe-eval" not in r.headers["Content-Security-Policy"]
        assert policy["frame-ancestors"] == ["'none'"]
        assert policy["connect-src"] == ["'self'"]

    @pytest.mark.parametrize("path", ["/", "/api/health", "/settings/api/docs", "/api/docs/", "/api/docs/x"])
    def test_no_other_path_gets_that_policy(self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path, path: str) -> None:
        r = _make_client(monkeypatch, tmp_path).get(path, follow_redirects=False)
        assert r.headers["Content-Security-Policy"] == SECURITY_HEADERS["Content-Security-Policy"]

    def test_switched_off_leaves_the_page_alone(self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
        r = _make_client(monkeypatch, tmp_path, security_headers=False).get("/api/docs")
        assert r.status_code == 200
        assert "Content-Security-Policy" not in r.headers


# ── regression: existing routes still work ─────────────────────────


class TestRegressionExistingRoutes:
    def test_health_endpoint_returns_200_with_middleware(self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
        client = _make_client(monkeypatch, tmp_path, security_headers=True)
        r = client.get("/api/health")
        assert r.status_code == 200
        # Body still parseable, middleware doesn't tamper with payload
        assert "version" in r.json() or "status" in r.json()


# ── auto-detect helper ─────────────────────────────────────────────


class TestShouldEnableForHost:
    @pytest.mark.parametrize(
        "host,expected",
        [
            ("127.0.0.1", False),
            ("localhost", False),
            ("::1", False),
            ("0.0.0.0", True),
            ("192.168.1.10", True),
            ("evidentia.example.com", True),
            ("10.0.0.5", True),
        ],
    )
    def test_should_enable_for_host(self, host: str, expected: bool) -> None:
        assert should_enable_for_host(host) is expected


# ── always-set semantic (security wins) ───────────────────────────


class TestAlwaysSetSemantic:
    def test_middleware_overrides_route_set_header(self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
        """Per the always-set semantic: security headers win over any
        route-level customization. A future route that genuinely needs
        looser CSP must opt out via a different mechanism (e.g., a
        path-allow-list passed to the middleware constructor)."""
        from evidentia_core.catalogs.registry import FrameworkRegistry
        from evidentia_core.config import _load_config_cached
        from evidentia_core.network_guard import set_offline
        from fastapi import APIRouter, Response

        monkeypatch.setenv("EVIDENTIA_GAP_STORE_DIR", str(tmp_path / "gap_store"))
        monkeypatch.chdir(tmp_path)
        _load_config_cached.cache_clear()
        set_offline(False)
        FrameworkRegistry.reset_instance()

        app = create_app(security_headers=True)
        custom_router = APIRouter()

        @custom_router.get("/api/test/custom-header")
        def _custom(response: Response) -> dict[str, object]:
            # Route tries to set its own X-Frame-Options; middleware
            # should override.
            response.headers["X-Frame-Options"] = "SAMEORIGIN"
            return {"ok": True}

        app.include_router(custom_router)
        client = loopback_client(app)
        r = client.get("/api/test/custom-header")
        # Middleware DENY wins — security headers always set.
        assert r.headers["X-Frame-Options"] == "DENY"
        assert "Content-Security-Policy" in r.headers
