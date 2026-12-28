"""The server that ships writes its audit records, whichever way somebody starts it.

Every other test of a record attaches a handler or sets a level itself, and so it cannot tell. These start
the real server in a process of its own and read what comes out of it.
"""

from __future__ import annotations

import json
import os
import signal
import socket
import subprocess
import sys
import time
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Any

import httpx
import pytest

NOBODY = "00000000-0000-4000-8000-000000000000"
WORKFLOW = {
    "name": "Quarterly review",
    "description": "d",
    "initiator": "owner@example.com",
    "steps": [{"name": "One", "required_role": "1LOD"}],
}
AI_SYSTEM = {
    "descriptor": {"name": "resume-screener", "purpose": "Score applicants", "annex_iii_domain": "employment"},
    "provider": "acme-ai",
    "owner": "hr-team",
    "deployment_status": "pilot",
}
STARTED = "evidentia.governance.workflow_run"
REGISTERED = "evidentia.ai_governance.system_registered"
DELETED = "evidentia.tprm.vendor_deleted"

EVIDENTIA = [sys.executable, "-c", "from evidentia.cli.main import app; app()"]
UVICORN = [sys.executable, "-m", "uvicorn", "evidentia_api.app:app"]


def _json_records(output: str) -> list[dict[str, Any]]:
    """Return the records of a server with JSON logs. The lines of uvicorn are text all the same."""
    return [json.loads(line) for line in output.splitlines() if line.startswith("{")]


def _text_records(output: str) -> list[dict[str, Any]]:
    """Return the records of a server with text logs, each from the fields at the end of its line."""
    lines = [line for line in output.splitlines() if ' {"event": ' in line]
    return [json.loads(line[line.index(' {"event": ') :]) for line in lines]


def _stop(server: subprocess.Popen[bytes]) -> None:
    """End the server with every process that it started. ``evidentia serve`` runs uvicorn in a second one."""
    if sys.platform == "win32":
        subprocess.run(["taskkill", "/F", "/T", "/PID", str(server.pid)], capture_output=True, check=False)
    else:
        os.killpg(server.pid, signal.SIGKILL)
    server.wait(timeout=30)


@contextmanager
def _running(command: list[str], folder: Path, **variables: str) -> Iterator[tuple[httpx.Client, Callable[[], str]]]:
    """Start a server, and return a client for it and a function that reads what it has written so far."""
    with socket.socket() as free:
        free.bind(("127.0.0.1", 0))
        port = free.getsockname()[1]
    kept = {name: value for name, value in os.environ.items() if not name.startswith(("EVIDENTIA_", "PYTEST_"))}
    stores = {f"EVIDENTIA_{name}_DIR": str(folder / name) for name in ("WORKFLOW_STORE", "AI_REGISTRY", "VENDOR_STORE")}
    log = folder / "server.log"
    with log.open("wb") as output:
        server = subprocess.Popen(
            [*command, "--port", str(port)],
            stdout=output,
            stderr=subprocess.STDOUT,
            cwd=folder,
            env={**kept, **stores, "PYTHONIOENCODING": "utf-8", "PYTHONUNBUFFERED": "1", **variables},
            start_new_session=sys.platform != "win32",
        )

    def written() -> str:
        return log.read_text(encoding="utf-8", errors="replace")

    try:
        with httpx.Client(base_url=f"http://127.0.0.1:{port}", timeout=30, trust_env=False) as client:
            for _ in range(240):
                assert server.poll() is None, written()
                try:
                    client.get("/api/health")
                    break
                except httpx.TransportError:
                    time.sleep(0.5)
            else:
                pytest.fail(f"The server did not answer.\n{written()}")
            yield client, written
    finally:
        _stop(server)


def _wait_for(read: Callable[[], Any], ready: Callable[[Any], bool]) -> Any:
    """Read again until it is there, or give back what there is after a few seconds."""
    for _ in range(40):
        found = read()
        if ready(found):
            break
        time.sleep(0.25)
    return found


@pytest.mark.parametrize(
    ("command", "records"),
    [
        pytest.param([*EVIDENTIA, "serve", "--no-browser"], _text_records, id="serve"),
        pytest.param([*EVIDENTIA, "--json-logs", "serve", "--no-browser"], _json_records, id="serve-json"),
        pytest.param(UVICORN, _text_records, id="uvicorn"),
    ],
)
def test_a_server_writes_a_record_for_what_it_did_and_for_what_it_refused(
    command: list[str], records: Callable[[str], list[dict[str, Any]]], tmp_path: Path
) -> None:
    with _running(command, tmp_path) as (client, written):
        assert client.post("/api/governance/workflows", json=WORKFLOW).status_code == 201
        assert client.post("/api/ai-gov/register", json=AI_SYSTEM).status_code == 200
        assert client.delete(f"/api/tprm/vendors/{NOBODY}").status_code == 403
        found = _wait_for(lambda: records(written()), lambda found: len(found) >= 3)

    assert [(record["event"]["action"], record["event"]["outcome"]) for record in found] == [
        (STARTED, "success"),
        (REGISTERED, "success"),
        (DELETED, "failure"),
    ], written()
    assert [record["evidentia"]["caller"] for record in found] == [{"kind": "local", "identity": None}] * 3
    assert found[0]["evidentia"]["actor"] == WORKFLOW["initiator"]
    assert found[2]["evidentia"]["vendor_id"] == NOBODY
    assert found[2]["evidentia"]["result"] == "refused"


def test_a_quiet_server_leaves_the_records_out(tmp_path: Path) -> None:
    with _running([*EVIDENTIA, "--quiet", "serve", "--no-browser"], tmp_path) as (client, written):
        assert client.delete(f"/api/tprm/vendors/{NOBODY}").status_code == 403
        # uvicorn writes its line after the answer, and so after the record would have come.
        output = _wait_for(written, lambda text: "403" in text)
    assert DELETED not in output
    assert "/api/tprm/vendors/{vendor_id}" not in output
