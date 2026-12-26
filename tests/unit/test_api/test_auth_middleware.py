"""Unit tests for v0.8.1 P3.3 + v0.8.2 F-V81-S2 FastAPI AuthProvider middleware.

Verifies that the AuthProvider middleware:
1. Gates `/api/*` routes when wired (closes v0.8.0 F-V08-S3).
2. Allows liveness probes (`/api/health`, `/api/version`,
   `/api/openapi.json`, `/api/docs`, `/api/redoc`) without
   auth (Kubernetes / load-balancer readiness convention).
3. Without a provider admits a local caller and refuses everybody
   else. `test_caller.py` covers what counts as local.
4. Returns 401 with `WWW-Authenticate: Bearer realm="evidentia"`
   on missing/invalid token (RFC 7235 §4.1).
5. Attaches the authenticated principal to `request.state` so
   downstream handlers can introspect.

v0.8.2 F-V81-S2 additions (TestAuthLifespan):
6. The FastAPI lifespan reads `EVIDENTIA_API_AUTH_TOKEN_FILE`
   at app STARTUP (not module import) and populates
   `app.state.auth_provider` accordingly.
7. Missing env var leaves `app.state.auth_provider = None` -
   only a local caller gets in.

TestTokenFileWithoutStartup:
8. The token file counts on a server that never runs the lifespan,
   and one that cannot be used lets nobody in.
"""

from __future__ import annotations

import logging
import os
from pathlib import Path
from typing import Any
from unittest import mock

import pytest
from evidentia_api.app import create_app
from evidentia_core.plugins.auth.local_token import LocalTokenAuthProvider
from fastapi import FastAPI, Request
from fastapi.testclient import TestClient
from loopback import loopback_client


def _make_token_file(tmp_path: Path, value: str = "test-token-abc") -> Path:
    token_file = tmp_path / "token.txt"
    token_file.write_text(value, encoding="utf-8")
    return token_file


TOKEN_FILE_VARIABLE = "EVIDENTIA_API_AUTH_TOKEN_FILE"
BEARER = {"Authorization": "Bearer test-token-abc"}
UNUSABLE = ["missing", "empty", "folder", "not-utf-8", "unreadable", "no-home"]


def _spoil(token_file: Path, how: str, monkeypatch: pytest.MonkeyPatch) -> None:
    """Leave a token file that LocalTokenAuthProvider cannot use. A missing one needs nothing done."""
    if how == "empty":
        token_file.write_text("\n", encoding="utf-8")
    elif how == "folder":
        token_file.mkdir()
    elif how == "not-utf-8":
        token_file.write_bytes(b"\xff\xfet\x00")
    elif how in {"unreadable", "no-home"}:
        token_file.write_text("test-token-abc", encoding="utf-8")
        method, error = {
            "unreadable": ("read_text", PermissionError(13, "Permission denied", str(token_file))),
            "no-home": ("expanduser", RuntimeError("Could not determine home directory.")),
        }[how]

        def fail(*args: Any, **kwargs: Any) -> Any:
            raise error

        monkeypatch.setattr(Path, method, fail)


class TestAuthMiddleware:
    def test_no_auth_provider_admits_only_a_local_caller(self) -> None:
        """auth_provider=None is the single-user deployment: a
        program on the same machine needs no credential, and a
        caller from the network is refused.
        """
        app = create_app(dev_mode=False, auth_provider=None)
        assert loopback_client(app).get("/api/metrics").status_code == 200

        response = TestClient(app).get("/api/metrics")
        assert response.status_code == 401
        assert response.headers["WWW-Authenticate"] == 'Bearer realm="evidentia"'
        assert response.json()["detail"]["error"] == "authentication_required"

    def test_auth_provider_gates_metrics_endpoint(self, tmp_path: Path) -> None:
        """v0.8.1 F-V08-S3 closure: with an AuthProvider wired,
        /api/metrics requires a valid bearer token.
        """
        token_file = _make_token_file(tmp_path)
        provider = LocalTokenAuthProvider(token_file=token_file)
        app = create_app(dev_mode=False, auth_provider=provider)
        client = TestClient(app)

        # No Authorization header → 401.
        response = client.get("/api/metrics")
        assert response.status_code == 401
        assert response.headers["WWW-Authenticate"] == 'Bearer realm="evidentia"'
        body = response.json()
        assert set(body) == {"detail", "reason", "provider"}
        assert set(body["detail"]) == {"error", "message"}
        assert body["detail"]["error"] == "authentication_required"
        assert body["provider"] == "local-token"

        # Wrong token → 401.
        response = client.get(
            "/api/metrics",
            headers={"Authorization": "Bearer wrong-token"},
        )
        assert response.status_code == 401

        # Right token → 200.
        response = client.get(
            "/api/metrics",
            headers={"Authorization": "Bearer test-token-abc"},
        )
        assert response.status_code == 200
        # The metrics body still renders Prometheus exposition.
        assert "evidentia_app_info" in response.text

    def test_health_probe_bypasses_auth(self, tmp_path: Path) -> None:
        """Liveness probe path /api/health is in the
        UNAUTHENTICATED_PATHS allowlist; it MUST be reachable
        without a token so Kubernetes/load-balancer readiness
        checks don't break.
        """
        token_file = _make_token_file(tmp_path)
        provider = LocalTokenAuthProvider(token_file=token_file)
        app = create_app(dev_mode=False, auth_provider=provider)
        client = TestClient(app)

        # No Authorization header → still 200 (allowlisted).
        response = client.get("/api/health")
        assert response.status_code == 200

    def test_version_probe_bypasses_auth(self, tmp_path: Path) -> None:
        """/api/version is allowlisted alongside /api/health -
        operator's CI gates often check the running version
        without a service-account credential.
        """
        token_file = _make_token_file(tmp_path)
        provider = LocalTokenAuthProvider(token_file=token_file)
        app = create_app(dev_mode=False, auth_provider=provider)
        client = TestClient(app)

        response = client.get("/api/version")
        assert response.status_code == 200

    def test_openapi_spec_bypasses_auth(self, tmp_path: Path) -> None:
        """/api/openapi.json must be reachable without a token
        so OpenAPI tooling (Stoplight, Swagger UI, etc.) can
        introspect the API + advertise the auth scheme to
        clients.
        """
        token_file = _make_token_file(tmp_path)
        provider = LocalTokenAuthProvider(token_file=token_file)
        app = create_app(dev_mode=False, auth_provider=provider)
        client = TestClient(app)

        response = client.get("/api/openapi.json")
        assert response.status_code == 200

    def test_static_spa_paths_bypass_auth(self, tmp_path: Path) -> None:
        """Non-/api/* paths fall through to the static SPA
        mount; they bypass auth at the API layer (the SPA
        itself handles client-side auth in the browser).
        """
        token_file = _make_token_file(tmp_path)
        provider = LocalTokenAuthProvider(token_file=token_file)
        app = create_app(dev_mode=False, auth_provider=provider)
        client = TestClient(app)

        # The SPA root path - without auth, returns either the
        # SPA index.html or the placeholder JSON (depending on
        # whether the static mount is populated). Either way,
        # NOT a 401.
        response = client.get("/")
        assert response.status_code != 401


class TestAuthLifespan:
    """v0.8.2 F-V81-S2: env-driven AuthProvider construction
    is deferred to FastAPI lifespan (not module import).
    """

    def test_lifespan_reads_env_at_startup_not_import(self, tmp_path: Path) -> None:
        """The lifespan reads EVIDENTIA_API_AUTH_TOKEN_FILE at
        app startup. This means setting the env var AFTER
        importing create_app + before entering the TestClient
        context manager populates app.state.auth_provider.

        v0.8.1 had the env-read at module import time, which
        meant the env var had to be set BEFORE the import or
        the provider was None forever. v0.8.2 F-V81-S2 fixes
        this by deferring to lifespan startup.
        """
        token_file = _make_token_file(tmp_path, value="lifespan-token")

        # Build the app with NO explicit auth_provider - the
        # lifespan should pick up the env var at startup.
        app = create_app(dev_mode=False, auth_provider=None)
        # Pre-startup: app.state.auth_provider is None (matches
        # v0.8.0 default; lifespan hasn't run yet).
        assert app.state.auth_provider is None

        # Set the env var AFTER create_app(); enter the
        # TestClient context manager to trigger the lifespan
        # startup event.
        with (
            mock.patch.dict(
                os.environ,
                {"EVIDENTIA_API_AUTH_TOKEN_FILE": str(token_file)},
            ),
            TestClient(app) as client,
        ):
            # After lifespan startup, the provider is populated.
            assert app.state.auth_provider is not None
            # /api/metrics now requires the token.
            response = client.get("/api/metrics")
            assert response.status_code == 401
            # Right token works.
            response = client.get(
                "/api/metrics",
                headers={
                    "Authorization": "Bearer lifespan-token",
                },
            )
            assert response.status_code == 200

    def test_no_env_var_leaves_provider_none(self) -> None:
        """When EVIDENTIA_API_AUTH_TOKEN_FILE is unset (or empty),
        the lifespan does not construct a provider -
        app.state.auth_provider stays None and only a local caller
        reaches /api/metrics without a token.
        """
        app = create_app(dev_mode=False, auth_provider=None)

        # Make sure the env var is unset for this test.
        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop("EVIDENTIA_API_AUTH_TOKEN_FILE", None)
            with loopback_client(app) as client:
                assert app.state.auth_provider is None
                assert client.get("/api/metrics").status_code == 200
                assert TestClient(app).get("/api/metrics").status_code == 401

    def test_lifespan_raises_loud_on_broken_token_file(self, tmp_path: Path) -> None:
        """If EVIDENTIA_API_AUTH_TOKEN_FILE points at a missing
        file, the lifespan raises during startup so the app
        fails loudly. This preserves the v0.8.1 fail-loud
        contract - operators don't get a silent fall-through to
        no-auth.
        """
        nonexistent = tmp_path / "no-such-file.txt"

        app = create_app(dev_mode=False, auth_provider=None)

        with (
            mock.patch.dict(
                os.environ,
                {"EVIDENTIA_API_AUTH_TOKEN_FILE": str(nonexistent)},
            ),
            pytest.raises((FileNotFoundError, ValueError)),
            TestClient(app),
        ):
            pass  # pragma: no cover - lifespan raises first

    @pytest.mark.parametrize("how", UNUSABLE)
    def test_startup_stops_and_names_a_token_file_it_cannot_use(
        self, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture, tmp_path: Path, how: str
    ) -> None:
        app = create_app()
        token_file = tmp_path / "token.txt"
        _spoil(token_file, how, monkeypatch)
        monkeypatch.setenv(TOKEN_FILE_VARIABLE, str(token_file))

        with pytest.raises((OSError, RuntimeError, ValueError)), TestClient(app):
            pass  # pragma: no cover - startup raises first

        [message] = [record.getMessage() for record in caplog.records if record.name.startswith("evidentia_api")]
        assert str(token_file) in message

    def test_explicit_injection_takes_precedence_over_env(self, tmp_path: Path) -> None:
        """v0.8.2 F-V81-S2: explicit ``auth_provider=...`` passed
        to ``create_app`` wins over the env-var path. The
        lifespan only constructs a provider when
        ``app.state.auth_provider is None`` at startup.
        """
        explicit_token_file = _make_token_file(tmp_path, value="explicit-token")
        explicit_provider = LocalTokenAuthProvider(token_file=explicit_token_file)

        # Different token file in the env - should be IGNORED
        # because explicit injection wins.
        # Use a different filename so they don't collide.
        env_token_file = tmp_path / "env-token.txt"
        env_token_file.write_text("env-token-IGNORED", encoding="utf-8")

        app = create_app(dev_mode=False, auth_provider=explicit_provider)

        with (
            mock.patch.dict(
                os.environ,
                {"EVIDENTIA_API_AUTH_TOKEN_FILE": str(env_token_file)},
            ),
            TestClient(app) as client,
        ):
            # Explicit token works; env token does NOT (was ignored).
            response = client.get(
                "/api/metrics",
                headers={
                    "Authorization": "Bearer explicit-token",
                },
            )
            assert response.status_code == 200
            response = client.get(
                "/api/metrics",
                headers={
                    "Authorization": ("Bearer env-token-IGNORED"),
                },
            )
            assert response.status_code == 401


class TestTokenFileWithoutStartup:
    """Not every server runs the lifespan, and the token file has to count on those as well."""

    @pytest.fixture(params=["lifespan-off", "mounted"])
    def served(self, request: pytest.FixtureRequest) -> tuple[FastAPI, str]:
        """The application that a server would call, and the prefix of Evidentia's paths in it.

        A TestClient outside a ``with`` block sends no lifespan event, like ``uvicorn --lifespan off``. A mounted
        application never gets one, because Starlette runs only the lifespan of the outer application.
        """
        app = create_app()
        if request.param == "lifespan-off":
            return app, ""
        outer = FastAPI()
        outer.mount("/ev", app)
        return outer, "/ev"

    def test_every_data_route_needs_the_token(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path, served: tuple[FastAPI, str]
    ) -> None:
        monkeypatch.setenv(TOKEN_FILE_VARIABLE, str(_make_token_file(tmp_path)))
        app, prefix = served
        local, stranger = loopback_client(app), TestClient(app)

        # Asked before any data route, so nothing has read the file yet.
        health = local.get(f"{prefix}/api/health").json()
        assert (health["auth_configured"], health["loopback_role"]) == (True, None)
        for client in (local, stranger):
            refused = client.get(f"{prefix}/api/metrics")
            assert refused.status_code == 401
            assert refused.json()["reason"] == "missing Authorization header"
            assert client.get(f"{prefix}/api/metrics", headers=BEARER).status_code == 200

    def test_a_route_that_needs_a_named_principal_accepts_the_token(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path, served: tuple[FastAPI, str]
    ) -> None:
        """These routes look for the provider on ``app.state`` themselves."""
        monkeypatch.setenv(TOKEN_FILE_VARIABLE, str(_make_token_file(tmp_path)))
        app, prefix = served

        answer = TestClient(app).post(f"{prefix}/api/collect/release-cadence", headers=BEARER, content=b"")

        # Without a content type the body is refused next, so the caller got past the check of the principal.
        assert (answer.status_code, answer.json()["code"]) == (415, "unsupported_media")

    @pytest.mark.parametrize("how", UNUSABLE)
    def test_a_token_file_that_cannot_be_used_lets_nobody_in(
        self, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture, tmp_path: Path, how: str
    ) -> None:
        app = create_app()
        token_file = tmp_path / "token.txt"
        _spoil(token_file, how, monkeypatch)
        monkeypatch.setenv(TOKEN_FILE_VARIABLE, str(token_file))
        caplog.set_level(logging.WARNING, logger="evidentia_api")

        health = loopback_client(app).get("/api/health").json()
        assert (health["auth_configured"], health["loopback_role"]) == (True, None)
        assert caplog.records == [], "a health probe every few seconds must not fill the log"

        for client in (loopback_client(app), loopback_client(app, headers=BEARER), TestClient(app, headers=BEARER)):
            caplog.clear()
            answer = client.get("/api/metrics")
            assert answer.status_code == 401
            assert answer.headers["WWW-Authenticate"] == 'Bearer realm="evidentia"'
            assert set(answer.json()) == {"detail"}, "the log has the reason, the answer does not"
            assert token_file.name not in answer.text
            [record] = caplog.records
            assert record.levelno == logging.ERROR
            message = record.getMessage()
            assert TOKEN_FILE_VARIABLE in message
            assert str(token_file) in message
            assert "0xff" not in message, "no byte of the file belongs in the log"

    def test_a_token_file_that_turns_up_later_is_read(self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
        monkeypatch.setenv(TOKEN_FILE_VARIABLE, str(tmp_path / "token.txt"))
        client = TestClient(create_app(), headers=BEARER)
        assert client.get("/api/metrics").status_code == 401

        _make_token_file(tmp_path)

        assert client.get("/api/metrics").status_code == 200

    def test_an_explicit_provider_still_wins(self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
        other = tmp_path / "other.txt"
        other.write_text("a-token-nobody-asked-for", encoding="utf-8")
        provider = LocalTokenAuthProvider(token_file=_make_token_file(tmp_path))
        client = TestClient(create_app(auth_provider=provider))
        monkeypatch.setenv(TOKEN_FILE_VARIABLE, str(other))

        assert client.get("/api/metrics", headers=BEARER).status_code == 200
        ignored = {"Authorization": "Bearer a-token-nobody-asked-for"}
        assert client.get("/api/metrics", headers=ignored).status_code == 401


def test_success_retains_actual_provider_without_extra_name_callback():
    from evidentia_api.auth_middleware import AuthProviderMiddleware
    from evidentia_core.plugins.auth import AuthProvider, AuthResult

    names = []
    app = FastAPI()

    class Provider(AuthProvider):
        def __init__(self, label, rotate_to=None):
            self.label = label
            self.rotate_to = rotate_to

        def authenticate(self, *, authorization_header):
            if self.rotate_to is not None:
                app.state.auth_provider = self.rotate_to
            return AuthResult(True, "Synthetic bound principal", None)

        def name(self):
            names.append(self.label)
            return self.label

    second = Provider("synthetic-second")
    first = Provider("synthetic-first", second)
    app.state.auth_provider = first
    app.add_middleware(AuthProviderMiddleware)

    @app.get("/api/provenance")
    async def provenance(request: Request):
        return {
            "actual_provider_retained": request.state.auth_provider is first,
            "current_provider_rotated": request.app.state.auth_provider is second,
            "principal": request.state.auth_principal,
        }

    with TestClient(app) as client:
        response = client.get("/api/provenance")
    assert response.status_code == 200
    assert response.json() == {
        "actual_provider_retained": True,
        "current_provider_rotated": True,
        "principal": "Synthetic bound principal",
    }
    assert names == []
