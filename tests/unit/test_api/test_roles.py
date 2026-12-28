"""What a caller may do, with and without a policy file.

Without one, whoever holds the token is an admin and a local caller has the loopback role. With one, the
policy decides for both. ``test_caller.py`` covers who counts as local and who is refused outright.
"""

from __future__ import annotations

from collections.abc import Callable
from pathlib import Path

import pytest
from evidentia_api.app import create_app
from evidentia_api.auth_middleware import SELF_AUTHORIZING_PATHS, AuthProviderMiddleware
from evidentia_api.rbac_dependency import require_role
from evidentia_api.routers import release_cadence
from evidentia_core.plugins.auth.local_token import LocalTokenAuthProvider
from evidentia_core.rbac import RBACPolicy, Role, TenantRBACPolicy
from fastapi import FastAPI
from fastapi.testclient import TestClient
from loopback import loopback_client
from starlette.middleware.base import BaseHTTPMiddleware

TOKEN = "a-test-token"
BEARER = {"Authorization": f"Bearer {TOKEN}"}
SOME_ID = "11111111-1111-4111-8111-111111111111"

# What each role gets from: a route without a role gate, a read, a write and an admin route. The write
# sends an empty body and the admin route names nothing that exists, so 422 and 404 mean "let through".
ANSWERS = {
    Role.DENY: (403, 403, 403, 403),
    Role.READER: (200, 200, 403, 403),
    Role.EDITOR: (200, 200, 422, 403),
    Role.ADMIN: (200, 200, 422, 404),
}


@pytest.fixture(autouse=True)
def _isolated(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    for name in (
        "EVIDENTIA_API_AUTH_TOKEN_FILE",
        "EVIDENTIA_API_LOOPBACK_ROLE",
        "EVIDENTIA_RBAC_POLICY_FILE",
        "EVIDENTIA_TRUST_PROXY_HEADERS",
    ):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("EVIDENTIA_POAM_STORE_DIR", str(tmp_path / "poam"))
    monkeypatch.chdir(tmp_path)


@pytest.fixture
def token_provider(tmp_path: Path) -> LocalTokenAuthProvider:
    token_file = tmp_path / "token"
    token_file.write_text(TOKEN, encoding="utf-8")
    return LocalTokenAuthProvider(token_file=token_file)


def _use_policy(monkeypatch: pytest.MonkeyPatch, tmp_path: Path, text: str) -> None:
    policy_file = tmp_path / "policy.yaml"
    policy_file.write_text(text, encoding="utf-8")
    monkeypatch.setenv("EVIDENTIA_RBAC_POLICY_FILE", str(policy_file))


def _answers(client: TestClient) -> tuple[int, int, int, int]:
    entry = {"slug": "pci-dss-11-6-1-weekly", "last_completed": "2026-10-01"}
    return (
        client.get("/api/poam/items").status_code,
        client.post("/api/conmon/check", json={"entries": [entry], "today": "2026-10-02"}).status_code,
        client.post("/api/poam/items", json={}).status_code,
        client.delete(f"/api/poam/items/{SOME_ID}").status_code,
    )


def _every_operation(app: FastAPI) -> list[tuple[str, str]]:
    operations = [(method.upper(), path) for path, item in app.openapi()["paths"].items() for method in item]
    assert len(operations) > 100, "the schema lists too few operations; the walk would prove nothing"
    return operations


# --- the loopback role ------------------------------------------------------------------------------


@pytest.mark.parametrize("role", list(Role))
def test_a_local_caller_has_the_loopback_role(role: Role) -> None:
    assert _answers(loopback_client(create_app(loopback_role=role.value))) == ANSWERS[role]


def test_the_loopback_role_is_editor_unless_the_operator_says_otherwise() -> None:
    assert _answers(loopback_client(create_app())) == ANSWERS[Role.EDITOR]


def test_the_environment_sets_the_loopback_role(monkeypatch: pytest.MonkeyPatch) -> None:
    """Plain uvicorn and gunicorn have no flag to pass it with."""
    monkeypatch.setenv("EVIDENTIA_API_LOOPBACK_ROLE", " reader ")
    assert _answers(loopback_client(create_app())) == ANSWERS[Role.READER]


def test_an_argument_wins_over_the_environment(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("EVIDENTIA_API_LOOPBACK_ROLE", "admin")
    assert _answers(loopback_client(create_app(loopback_role="deny"))) == ANSWERS[Role.DENY]


def test_an_empty_variable_is_an_unset_one(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("EVIDENTIA_API_LOOPBACK_ROLE", "")
    assert _answers(loopback_client(create_app())) == ANSWERS[Role.EDITOR]


@pytest.mark.parametrize("value", ["owner", "Admin", "editor,admin", "none", "0"])
def test_an_unknown_role_refuses_to_start(monkeypatch: pytest.MonkeyPatch, value: str) -> None:
    expected = "deny, reader, editor, admin"
    with pytest.raises(ValueError, match=expected):
        create_app(loopback_role=value)

    monkeypatch.setenv("EVIDENTIA_API_LOOPBACK_ROLE", value)
    with pytest.raises(ValueError, match=f"EVIDENTIA_API_LOOPBACK_ROLE.*{expected}"):
        create_app()


def test_an_empty_argument_refuses_to_start() -> None:
    with pytest.raises(ValueError, match="deny, reader, editor, admin"):
        create_app(loopback_role="")


def test_a_refused_local_caller_is_told_which_setting_to_change() -> None:
    response = loopback_client(create_app()).delete(f"/api/poam/items/{SOME_ID}")

    assert response.status_code == 403
    detail = response.json()["detail"]
    assert set(detail) == {"error", "action", "identity", "message"}
    assert (detail["error"], detail["action"], detail["identity"]) == ("rbac_denied", "admin", "anonymous")
    assert "--loopback-role" in detail["message"]
    assert "EVIDENTIA_API_LOOPBACK_ROLE" in detail["message"]
    assert "'editor'" in detail["message"]


def test_deny_covers_every_operation_outside_the_allowlist() -> None:
    """Many reads have no role gate of their own, so the gates alone would leave them open."""
    app = create_app(loopback_role="deny")
    client = loopback_client(app)

    answers = {(method, path): client.request(method, path) for method, path in _every_operation(app)}

    assert {path for (_, path), answer in answers.items() if answer.status_code != 403} == {
        "/api/health",
        "/api/version",
    }
    messages = {answer.json()["detail"]["message"] for answer in answers.values() if answer.status_code == 403}
    assert messages and all("--loopback-role" in message for message in messages)


# --- the holder of the token ------------------------------------------------------------------------


def test_the_holder_of_the_token_is_admin_without_a_policy(token_provider: LocalTokenAuthProvider) -> None:
    """The loopback role is about callers without a credential, so it does not limit this one."""
    app = create_app(auth_provider=token_provider, loopback_role="deny")

    assert _answers(TestClient(app, headers=BEARER)) == ANSWERS[Role.ADMIN]
    assert _answers(loopback_client(app, headers=BEARER)) == ANSWERS[Role.ADMIN]


def test_a_local_caller_needs_the_token_once_there_is_one(token_provider: LocalTokenAuthProvider) -> None:
    app = create_app(auth_provider=token_provider, loopback_role="admin")
    assert _answers(loopback_client(app)) == (401, 401, 401, 401)


# --- a policy file ----------------------------------------------------------------------------------


@pytest.mark.parametrize("default_role", list(Role))
def test_a_policy_decides_for_a_local_caller(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, default_role: Role
) -> None:
    _use_policy(monkeypatch, tmp_path, f"identities: {{}}\ndefault_role: {default_role.value}\n")
    loopback_role = "deny" if default_role is Role.ADMIN else "admin"
    assert _answers(loopback_client(create_app(loopback_role=loopback_role))) == ANSWERS[default_role]


@pytest.mark.parametrize("default_role", list(Role))
def test_the_default_tenant_decides_for_a_local_caller(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, default_role: Role
) -> None:
    other = "reader" if default_role is Role.ADMIN else "admin"
    _use_policy(
        monkeypatch,
        tmp_path,
        f"tenants:\n  acme: {{default_role: {default_role.value}}}\n  globex: {{default_role: {other}}}\n"
        "default_tenant: acme\n",
    )
    assert _answers(loopback_client(create_app(loopback_role=other))) == ANSWERS[default_role]


def test_a_local_caller_without_a_tenant_has_no_role(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    _use_policy(monkeypatch, tmp_path, "tenants:\n  acme: {default_role: admin}\n")
    assert _answers(loopback_client(create_app(loopback_role="admin"))) == ANSWERS[Role.DENY]


@pytest.mark.parametrize(
    "text",
    [
        "{}\n",
        "identities: {alice@example.com: admin}\n",
        "tenants:\n  acme: {identities: {alice@example.com: admin}}\ndefault_tenant: acme\n",
    ],
)
def test_a_policy_without_default_role_denies_whoever_it_does_not_list(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, token_provider: LocalTokenAuthProvider, text: str
) -> None:
    _use_policy(monkeypatch, tmp_path, text)
    assert _answers(loopback_client(create_app(loopback_role="admin"))) == ANSWERS[Role.DENY]

    unlisted = TestClient(create_app(auth_provider=token_provider), headers=BEARER)
    assert _answers(unlisted) == ANSWERS[Role.DENY]


@pytest.mark.parametrize(
    ("text", "release_answer"),
    [
        pytest.param("identities: {alice@example.com: admin}\n", 403, id="not-listed"),
        pytest.param("identities: {local-operator: deny}\ndefault_role: admin\n", 403, id="listed-as-deny"),
        pytest.param(
            "tenants:\n  acme: {identities: {alice@example.com: admin}}\n  globex: {default_role: admin}\n"
            "default_tenant: acme\n",
            403,
            id="not-listed-in-the-default-tenant",
        ),
        # The release routes keep their data by tenant, and this caller names none.
        pytest.param("tenants:\n  acme: {default_role: admin}\n", 503, id="no-default-tenant"),
    ],
)
def test_a_denied_holder_of_the_token_gets_into_no_operation(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    token_provider: LocalTokenAuthProvider,
    text: str,
    release_answer: int,
) -> None:
    """The token says who is calling. What this caller may do is up to the policy, and that includes reading."""
    _use_policy(monkeypatch, tmp_path, text)
    app = create_app(auth_provider=token_provider)
    client = TestClient(app, headers=BEARER)

    answers = {(method, path): client.request(method, path) for method, path in _every_operation(app)}

    others = {(path, answer.status_code) for (_, path), answer in answers.items() if answer.status_code != 403}
    without_a_tenant = {(path, release_answer) for path in SELF_AUTHORIZING_PATHS if release_answer != 403}
    assert others == {("/api/health", 200), ("/api/version", 200)} | without_a_tenant
    refusals = [answer.json()["detail"] for answer in answers.values() if answer.status_code == 403]
    assert {(detail["error"], detail["action"], detail["identity"]) for detail in refusals} == {
        ("rbac_denied", "read", "local-operator")
    }
    assert all("EVIDENTIA_RBAC_POLICY_FILE" in detail["message"] for detail in refusals)


def test_only_the_release_routes_check_the_policy_themselves() -> None:
    """The middleware leaves these paths to their routes, so one listed by mistake would be open to a denied caller."""
    assert {f"/api{route.path}" for route in release_cadence.router.routes} == SELF_AUTHORIZING_PATHS


def test_a_policy_refusal_names_the_policy(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """The loopback role has no effect here, so a message about it would send the operator astray."""
    _use_policy(monkeypatch, tmp_path, "identities: {}\ndefault_role: reader\n")
    message = loopback_client(create_app()).post("/api/poam/items", json={}).json()["detail"]["message"]
    assert "EVIDENTIA_RBAC_POLICY_FILE" in message
    assert "--loopback-role" not in message


def test_a_policy_decides_for_the_holder_of_the_token(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, token_provider: LocalTokenAuthProvider
) -> None:
    _use_policy(monkeypatch, tmp_path, "identities: {}\ndefault_role: reader\n")
    unlisted = TestClient(create_app(auth_provider=token_provider), headers=BEARER)
    assert _answers(unlisted) == ANSWERS[Role.READER]

    _use_policy(monkeypatch, tmp_path, "identities: {local-operator: editor}\ndefault_role: deny\n")
    listed = TestClient(create_app(auth_provider=token_provider), headers=BEARER)
    assert _answers(listed) == ANSWERS[Role.EDITOR]


# --- what /api/health says about it ------------------------------------------------------------------


@pytest.mark.parametrize("role", list(Role))
def test_health_tells_a_local_caller_its_role(role: Role) -> None:
    answer = loopback_client(create_app(loopback_role=role.value)).get("/api/health")
    assert answer.status_code == 200
    assert (answer.json()["auth_configured"], answer.json()["loopback_role"]) == (False, role.value)


def test_health_tells_a_local_caller_the_role_that_the_policy_gives(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    _use_policy(monkeypatch, tmp_path, "identities: {alice@example.com: admin}\ndefault_role: reader\n")
    assert loopback_client(create_app(loopback_role="admin")).get("/api/health").json()["loopback_role"] == "reader"


def test_health_names_no_role_once_there_is_a_token(token_provider: LocalTokenAuthProvider) -> None:
    app = create_app(auth_provider=token_provider, loopback_role="admin")
    for client in (loopback_client(app), loopback_client(app, headers=BEARER), TestClient(app, headers=BEARER)):
        body = client.get("/api/health").json()
        assert (body["auth_configured"], body["loopback_role"]) == (True, None)


def test_health_tells_a_remote_caller_nothing_about_roles(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """The answer is the same whatever the operator set, so it cannot give the setting away."""
    answers = set()
    for policy in (None, "identities: {}\ndefault_role: admin\n"):
        if policy is not None:
            _use_policy(monkeypatch, tmp_path, policy)
        for role in Role:
            app = create_app(loopback_role=role.value)
            answers.add(TestClient(app).get("/api/health").text)
            answers.add(loopback_client(app).get("/api/health", headers={"X-Forwarded-For": "127.0.0.1"}).text)
    [answer] = answers
    assert '"loopback_role":null' in answer


# --- an application that somebody else assembled ----------------------------------------------------


@pytest.mark.parametrize(
    "policy",
    [
        None,
        RBACPolicy(default_role=Role.ADMIN),
        TenantRBACPolicy(tenants={"acme": RBACPolicy(default_role=Role.ADMIN)}, default_tenant="acme"),
    ],
)
def test_a_gate_refuses_a_caller_that_no_middleware_vouched_for(policy: object) -> None:
    """Whoever mounts a router without the middleware must not get an open API out of it."""

    def build(*, with_middleware: bool) -> FastAPI:
        app = FastAPI()
        app.state.rbac_policy = policy
        if with_middleware:
            app.add_middleware(AuthProviderMiddleware)

        @app.get("/api/gated", dependencies=[require_role("read")])
        def gated() -> None:
            return None

        return app

    assert loopback_client(build(with_middleware=False)).get("/api/gated").status_code == 403
    assert loopback_client(build(with_middleware=True)).get("/api/gated").status_code == 200
    assert TestClient(build(with_middleware=True)).get("/api/gated").status_code == 401


def test_an_identity_from_other_middleware_counts_as_authenticated() -> None:
    app = _behind_a_login(FastAPI(), "alice@example.com")

    @app.get("/gated", dependencies=[require_role("admin")])
    def gated() -> None:
        return None

    assert TestClient(app).get("/gated").status_code == 200
    app.state.rbac_policy = RBACPolicy(identities={"alice@example.com": Role.READER}, default_role=Role.ADMIN)
    assert TestClient(app).get("/gated").status_code == 403


# --- a login of the operator's own in front of the application ---------------------------------------


def _behind_a_login(app: FastAPI, identity: object) -> FastAPI:
    """Add middleware that signs the caller in and writes the name down for the API."""

    async def sign_in(request, call_next):  # type: ignore[no-untyped-def]
        request.state.identity = identity
        return await call_next(request)

    app.add_middleware(BaseHTTPMiddleware, dispatch=sign_in)
    return app


@pytest.mark.parametrize("connect", [TestClient, loopback_client], ids=["from-the-network", "same-machine"])
@pytest.mark.parametrize(
    ("text", "identity", "role"),
    [
        (None, "alice@example.com", Role.ADMIN),
        ("identities: {alice@example.com: admin}\ndefault_role: deny\n", "alice@example.com", Role.ADMIN),
        ("identities: {alice@example.com: reader}\ndefault_role: admin\n", "alice@example.com", Role.READER),
        ("identities: {alice@example.com: admin}\n", "bob@example.com", Role.DENY),
        ("tenants:\n  acme: {identities: {alice@example.com: editor}}\n", "alice@example.com@@acme", Role.EDITOR),
        ("tenants:\n  acme: {identities: {alice@example.com: editor}}\n", "alice@example.com", Role.DENY),
    ],
)
def test_whoever_the_login_names_has_the_role_that_the_policy_gives(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    connect: Callable[[FastAPI], TestClient],
    text: str | None,
    identity: str,
    role: Role,
) -> None:
    if text is not None:
        _use_policy(monkeypatch, tmp_path, text)
    client = connect(_behind_a_login(create_app(loopback_role="reader"), identity))

    assert _answers(client) == ANSWERS[role]
    if role is not Role.ADMIN:
        detail = client.delete(f"/api/poam/items/{SOME_ID}").json()["detail"]
        assert (detail["error"], detail["identity"]) == ("rbac_denied", identity)
        assert "EVIDENTIA_RBAC_POLICY_FILE" in detail["message"]
        assert "--loopback-role" not in detail["message"]


def test_a_person_the_policy_denies_gets_into_no_operation(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """The release routes check the policy themselves only for a caller that an AuthProvider accepted."""
    _use_policy(monkeypatch, tmp_path, "identities: {alice@example.com: admin}\n")
    app = _behind_a_login(create_app(), "bob@example.com")
    client = TestClient(app)

    answers = {(method, path): client.request(method, path) for method, path in _every_operation(app)}

    assert {path for (_, path), answer in answers.items() if answer.status_code != 403} == {
        "/api/health",
        "/api/version",
    }
    assert {answer.json()["detail"]["error"] for answer in answers.values() if answer.status_code == 403} == {
        "rbac_denied"
    }


def test_a_login_does_not_stand_in_for_the_configured_token(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, token_provider: LocalTokenAuthProvider
) -> None:
    _use_policy(monkeypatch, tmp_path, "identities: {alice@example.com: admin, local-operator: reader}\n")
    app = _behind_a_login(create_app(auth_provider=token_provider), "alice@example.com")

    for client in (TestClient(app), loopback_client(app)):
        assert _answers(client) == (401, 401, 401, 401)
    assert _answers(TestClient(app, headers=BEARER)) == ANSWERS[Role.READER]


def test_a_login_does_not_stand_in_for_a_token_file_that_is_missing(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setenv("EVIDENTIA_API_AUTH_TOKEN_FILE", str(tmp_path / "no-such-file"))
    app = _behind_a_login(create_app(), "alice@example.com")

    for client in (TestClient(app), loopback_client(app)):
        assert _answers(client) == (401, 401, 401, 401)


@pytest.mark.parametrize("identity", [None, "", " \t", b"alice@example.com", 7, True, ["alice@example.com"]])
def test_a_login_that_names_nobody_changes_nothing(identity: object) -> None:
    """Some middleware writes an empty name for a visitor who has not signed in."""
    app = _behind_a_login(create_app(loopback_role="reader"), identity)

    assert _answers(TestClient(app)) == (401, 401, 401, 401)
    assert _answers(loopback_client(app)) == ANSWERS[Role.READER]
