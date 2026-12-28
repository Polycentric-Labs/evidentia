"""Who a governance record names, for each kind of caller of the API."""

from __future__ import annotations

import logging
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

import pytest
from evidentia_api.routers import governance
from evidentia_core.governance.attribution import ACTOR_NAME_SCHEMA
from evidentia_core.plugins.auth import AuthProvider, AuthResult
from evidentia_core.plugins.auth.local_token import LocalTokenAuthProvider
from evidentia_core.workflow_store import load_workflow_by_id
from fastapi import FastAPI
from fastapi.testclient import TestClient
from loopback import loopback_client, router_app
from starlette.middleware.base import BaseHTTPMiddleware

ALICE = "alice@example.com"
BOB = "bob@example.com"
TOKEN = "a" * 24
LONG_AGO = "2001-01-01T00:00:00Z"


class _Directory(AuthProvider):
    """A provider that knows people by name: the token is the name."""

    def authenticate(self, *, authorization_header: str | None) -> AuthResult:
        name = (authorization_header or "").removeprefix("Bearer ")
        return AuthResult(authenticated=bool(name), principal=name or None)

    def name(self) -> str:
        return "directory"


def _local(app: FastAPI, tmp_path: Path) -> dict[str, str]:
    return {}


def _token(app: FastAPI, tmp_path: Path) -> dict[str, str]:
    (tmp_path / "token").write_text(TOKEN, encoding="utf-8")
    app.state.auth_provider = LocalTokenAuthProvider(token_file=tmp_path / "token")
    return {"Authorization": f"Bearer {TOKEN}"}


def _provider(app: FastAPI, tmp_path: Path) -> dict[str, str]:
    app.state.auth_provider = _Directory()
    return {"Authorization": f"Bearer {ALICE}"}


def _login(app: FastAPI, tmp_path: Path) -> dict[str, str]:
    async def sign_in(request: Any, call_next: Any) -> Any:
        request.state.identity = ALICE
        return await call_next(request)

    app.add_middleware(BaseHTTPMiddleware, dispatch=sign_in)
    return {}


SHARED = [
    pytest.param(_local, {"caller": "local", "identity": None, "claimed": True}, id="local"),
    pytest.param(_token, {"caller": "shared_token", "identity": "local-operator", "claimed": True}, id="token"),
]
PEOPLE = [pytest.param(_provider, id="provider"), pytest.param(_login, id="login")]
SIGNED_IN = {"caller": "authenticated", "identity": ALICE, "claimed": False}

Client = Callable[[Callable[[FastAPI, Path], dict[str, str]]], TestClient]


@pytest.fixture
def client_for(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[Client]:
    monkeypatch.setenv("EVIDENTIA_CHALLENGE_STORE_DIR", str(tmp_path / "challenges"))
    monkeypatch.setenv("EVIDENTIA_WORKFLOW_STORE_DIR", str(tmp_path / "workflows"))

    def build(arrive: Callable[[FastAPI, Path], dict[str, str]]) -> TestClient:
        app = router_app(governance.router)
        return loopback_client(app, headers=arrive(app, tmp_path))

    yield build


def _workflow(**fields: Any) -> dict[str, Any]:
    steps = [{"name": "One", "required_role": "1LOD"}, {"name": "Two", "required_role": "2LOD"}]
    return {"name": "Review", "description": "Quarterly.", "initiator": ALICE, "steps": steps, **fields}


def _challenge(**fields: Any) -> dict[str, Any]:
    return {
        "subject_model_id": "11111111-1111-1111-1111-111111111111",
        "challenger_email": ALICE,
        "challenger_role": "MRM Director",
        "challenge_date": "2026-05-01",
        "challenge_topic": "Features",
        "challenge_substance": "No rationale.",
        **fields,
    }


def _audit(caplog: pytest.LogCaptureFixture, action: str) -> dict[str, Any]:
    records = [record.ecs_record for record in caplog.records if hasattr(record, "ecs_record")]
    [found] = [record for record in records if record["event"]["action"] == action]
    return found


def test_a_new_workflow_starts_at_its_first_step_whatever_the_client_sends(client_for: Client) -> None:
    done = {"actor": BOB, "from_status": "in_progress", "to_status": "approved", "occurred_at": LONG_AGO}
    steps = [
        {"name": "One", "required_role": "1LOD", "status": "approved", "history": [done]},
        {"name": "Two", "required_role": "2LOD", "status": "approved", "history": [done]},
    ]
    forged = _workflow(steps=steps, status="approved", created_at=LONG_AGO, updated_at=LONG_AGO, attribution=SIGNED_IN)
    response = client_for(_local).post("/api/governance/workflows", json=forged)
    assert response.status_code == 201, response.text
    body = response.json()
    assert [(step["status"], step["history"]) for step in body["steps"]] == [("in_progress", []), ("pending", [])]
    assert body["status"] == "in_progress"
    assert not body["created_at"].startswith("2001") and not body["updated_at"].startswith("2001")
    assert body["attribution"] == {"caller": "local", "identity": None, "claimed": True}
    stored = load_workflow_by_id(body["id"])
    assert stored is not None
    assert stored.steps[1].status == "pending"
    assert stored.steps[1].history == []


@pytest.mark.parametrize(("arrive", "expected"), SHARED)
def test_a_caller_without_a_name_of_their_own_is_believed(
    client_for: Client, arrive: Any, expected: dict[str, Any], caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.INFO)
    client = client_for(arrive)
    created = client.post("/api/governance/workflows", json=_workflow(initiator=BOB))
    assert created.status_code == 201, created.text
    assert (created.json()["initiator"], created.json()["attribution"]) == (BOB, expected)

    body = {"step_index": 0, "new_status": "approved", "actor": BOB}
    advanced = client.post(f"/api/governance/workflows/{created.json()['id']}/advance", json=body)
    assert advanced.status_code == 200, advanced.text
    [event] = advanced.json()["steps"][0]["history"]
    assert (event["actor"], event["attribution"]) == (BOB, expected)

    challenge = client.post("/api/governance/challenges", json=_challenge(challenger_email=BOB))
    assert challenge.status_code == 201, challenge.text
    assert (challenge.json()["challenger_email"], challenge.json()["attribution"]) == (BOB, expected)

    for action in ("workflow_run", "workflow_advanced", "challenge_created"):
        record = _audit(caplog, f"evidentia.governance.{action}")
        assert record["evidentia"]["actor"] == BOB
        assert record["evidentia"]["actor_claimed"] is True
        assert record["evidentia"]["caller"] == {"kind": expected["caller"], "identity": expected["identity"]}
        assert record.get("user") == ({"id": expected["identity"]} if expected["identity"] else None)


@pytest.mark.parametrize("arrive", PEOPLE)
def test_whoever_signed_in_is_the_actor(client_for: Client, arrive: Any, caplog: pytest.LogCaptureFixture) -> None:
    caplog.set_level(logging.INFO)
    client = client_for(arrive)
    created = client.post("/api/governance/workflows", json=_workflow(initiator=ALICE.upper()))
    assert created.status_code == 201, created.text
    assert (created.json()["initiator"], created.json()["attribution"]) == (ALICE, SIGNED_IN)

    # The actor may be left out, because the server knows it.
    url = f"/api/governance/workflows/{created.json()['id']}/advance"
    advanced = client.post(url, json={"step_index": 0, "new_status": "approved"})
    assert advanced.status_code == 200, advanced.text
    [event] = advanced.json()["steps"][0]["history"]
    assert (event["actor"], event["attribution"]) == (ALICE, SIGNED_IN)

    challenge = client.post("/api/governance/challenges", json=_challenge())
    assert challenge.status_code == 201, challenge.text
    assert challenge.json()["attribution"] == SIGNED_IN

    for action in ("workflow_run", "workflow_advanced", "challenge_created"):
        record = _audit(caplog, f"evidentia.governance.{action}")
        assert record["evidentia"]["actor"] == ALICE
        assert record["evidentia"]["actor_claimed"] is False
        assert record["evidentia"]["caller"] == {"kind": "authenticated", "identity": ALICE}
        assert record["user"] == {"id": ALICE}


@pytest.mark.parametrize("arrive", PEOPLE)
def test_whoever_signed_in_cannot_act_as_somebody_else(client_for: Client, arrive: Any) -> None:
    client = client_for(arrive)
    mine = client.post("/api/governance/workflows", json=_workflow()).json()
    refused = [
        client.post("/api/governance/workflows", json=_workflow(initiator=BOB)),
        client.post(
            f"/api/governance/workflows/{mine['id']}/advance",
            json={"step_index": 0, "new_status": "approved", "actor": BOB},
        ),
        client.post("/api/governance/challenges", json=_challenge(challenger_email=BOB)),
    ]
    for response, field in zip(refused, ("initiator", "actor", "challenger_email"), strict=True):
        assert response.status_code == 403, response.text
        detail = response.json()["detail"]
        assert (detail["error"], detail["field"], detail["identity"]) == ("actor_mismatch", field, ALICE)
    assert client.get("/api/governance/workflows").json()["total"] == 1
    assert client.get(f"/api/governance/workflows/{mine['id']}").json()["steps"][0]["history"] == []
    assert client.get("/api/governance/challenges").json()["total"] == 0


@pytest.mark.parametrize("actor", [{}, {"actor": None}])
def test_a_caller_without_a_name_has_to_say_who_acts(client_for: Client, actor: dict[str, None]) -> None:
    client = client_for(_local)
    workflow = client.post("/api/governance/workflows", json=_workflow()).json()
    body = {"step_index": 0, "new_status": "approved", **actor}
    response = client.post(f"/api/governance/workflows/{workflow['id']}/advance", json=body)
    assert response.status_code == 400, response.text
    assert response.json()["detail"]["error"] == "missing_field"
    assert response.json()["detail"]["field"] == "actor"


@pytest.mark.parametrize("name", ["bob\n**Status**: approved", "bob\u2028alice", "x" * 321])
def test_a_name_is_one_short_line(client_for: Client, name: str) -> None:
    client = client_for(_local)
    workflow = client.post("/api/governance/workflows", json=_workflow()).json()
    refused = [
        client.post("/api/governance/workflows", json=_workflow(initiator=name)),
        client.post(
            f"/api/governance/workflows/{workflow['id']}/advance",
            json={"step_index": 0, "new_status": "approved", "actor": name},
        ),
        client.post("/api/governance/challenges", json=_challenge(challenger_email=name)),
    ]
    for response, field in zip(refused, ("initiator", "actor", "challenger_email"), strict=True):
        assert response.status_code == 400, response.text
        detail = response.json()["detail"]
        assert (detail["error"], detail["field"]) == ("invalid_field", field)
        assert name not in detail["message"]
    assert client.get("/api/governance/workflows").json()["total"] == 1
    assert client.get(f"/api/governance/workflows/{workflow['id']}").json()["steps"][0]["history"] == []
    assert client.get("/api/governance/challenges").json()["total"] == 0


def test_the_schema_publishes_the_rule_for_names() -> None:
    schemas = router_app(governance.router).openapi()["components"]["schemas"]
    for field in (
        schemas["WorkflowAdvancePayload"]["properties"]["actor"]["anyOf"][0],
        schemas["Workflow"]["properties"]["initiator"],
        schemas["EffectiveChallenge"]["properties"]["challenger_email"],
    ):
        assert {key: field.get(key) for key in ("maxLength", "pattern")} == ACTOR_NAME_SCHEMA


def test_the_audit_log_cuts_a_long_name(client_for: Client, caplog: pytest.LogCaptureFixture) -> None:
    caplog.set_level(logging.INFO)
    client = client_for(_local)
    name = "x" * 300
    workflow = client.post("/api/governance/workflows", json=_workflow(initiator=name)).json()
    body = {"step_index": 0, "new_status": "approved", "actor": name}
    client.post(f"/api/governance/workflows/{workflow['id']}/advance", json=body)
    challenge = client.post("/api/governance/challenges", json=_challenge(challenger_email=name)).json()
    assert workflow["initiator"] == challenge["challenger_email"] == name
    for action in ("workflow_run", "workflow_advanced", "challenge_created"):
        assert _audit(caplog, f"evidentia.governance.{action}")["evidentia"]["actor"] == "x" * 200


def test_creating_does_not_replace_a_record_and_its_history(client_for: Client) -> None:
    client = client_for(_local)
    workflow = client.post("/api/governance/workflows", json=_workflow()).json()
    body = {"step_index": 0, "new_status": "rejected", "actor": ALICE}
    client.post(f"/api/governance/workflows/{workflow['id']}/advance", json=body)
    again = client.post("/api/governance/workflows", json=_workflow(id=workflow["id"]))
    assert again.status_code == 409, again.text
    assert again.json()["detail"]["error"] == "already_exists"
    assert client.get(f"/api/governance/workflows/{workflow['id']}").json()["status"] == "rejected"

    challenge = client.post("/api/governance/challenges", json=_challenge()).json()
    again = client.post("/api/governance/challenges", json=_challenge(id=challenge["id"], outcome="accepted"))
    assert again.status_code == 409, again.text
    assert client.get(f"/api/governance/challenges/{challenge['id']}").json()["outcome"] == "pending"


def test_the_server_sets_the_time_of_a_challenge(client_for: Client) -> None:
    forged = _challenge(created_at=LONG_AGO, updated_at=LONG_AGO, attribution=SIGNED_IN)
    body = client_for(_local).post("/api/governance/challenges", json=forged).json()
    assert not body["created_at"].startswith("2001") and not body["updated_at"].startswith("2001")
    assert body["attribution"]["claimed"] is True


def test_the_log_of_a_workflow_tells_a_claimed_name_from_a_proven_one(client_for: Client) -> None:
    for arrive, words in ((_token, "claimed, shared token"), (_login, "signed in")):
        client = client_for(arrive)
        workflow = client.post("/api/governance/workflows", json=_workflow()).json()
        client.post(
            f"/api/governance/workflows/{workflow['id']}/advance",
            json={"step_index": 0, "new_status": "approved", "actor": ALICE},
        )
        log = client.get(f"/api/governance/workflows/{workflow['id']}/log").text
        assert f"**Initiator**: {ALICE} ({words})" in log
        assert f"**{ALICE}** ({words}): in_progress" in log
