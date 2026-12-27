"""Nested JSON must not end the server where a thread gets little stack.

Python 3.12 and 3.13 refuse nested JSON at a fixed depth and do not look at the stack that is left. In
the container image and on Alpine a thread has 1 MB, and that is gone before Python refuses anything.
"""

from __future__ import annotations

import json
import subprocess
import sys
import threading

import pytest
from evidentia_api.app import _give_threads_enough_stack
from nested_json import nested_json

MIB = 1024 * 1024

SERVER = """
import asyncio
import json
import sys
import threading

threading.stack_size(1024 * 1024)

from evidentia_api.app import app
from httpx import ASGITransport, AsyncClient


async def main():
    # As under uvicorn, the event loop runs in the main thread, and the routes run in others.
    transport = ASGITransport(app=app, client=("127.0.0.1", 50000))
    async with AsyncClient(transport=transport, base_url="http://127.0.0.1:8000") as client:
        for path, body in json.load(sys.stdin):
            answer = await client.post(path, content=body, headers={"content-type": "application/json"})
            print(path, answer.status_code, answer.json()["detail"]["error"], flush=True)


asyncio.run(main())
"""


@pytest.mark.usefixtures("api_environment")
def test_nested_json_gets_an_answer_where_a_thread_has_little_stack() -> None:
    # From 3.14 on, the depth depends on the stack, and the server's threads have another size than this one.
    nested = nested_json(at_most=10_000)
    inventory = {"frameworks": ["nist-800-53-rev5-low"], "inventory_format": "json", "inventory_content": nested}
    requests = [
        ("/api/oscal/verify", json.dumps({"content": "[" * 200_000})),
        ("/api/gap/analyze", json.dumps(inventory)),
        ("/api/collectors/ocsf/collect", f'{{"content": {nested}}}'),
    ]
    server = subprocess.run(
        [sys.executable, "-c", SERVER],
        input=json.dumps(requests),
        capture_output=True,
        encoding="utf-8",
        timeout=120,
    )
    assert (server.returncode, server.stdout.splitlines()) == (
        0,
        [
            "/api/oscal/verify 400 verification_failed",
            "/api/gap/analyze 400 invalid_body",
            "/api/collectors/ocsf/collect 400 invalid_body",
        ],
    ), server.stderr


@pytest.mark.parametrize(
    ("platform", "before", "after"),
    [
        pytest.param("linux", 0, 16 * MIB, id="platform-default"),
        pytest.param("linux", MIB, 16 * MIB, id="small"),
        pytest.param("linux", 64 * MIB, 64 * MIB, id="larger"),
        pytest.param("win32", 0, 0, id="windows"),
    ],
)
def test_the_stack_of_a_thread_grows_but_never_shrinks(
    platform: str, before: int, after: int, monkeypatch: pytest.MonkeyPatch
) -> None:
    kept = threading.stack_size(before)
    try:
        with monkeypatch.context() as patched:
            patched.setattr(sys, "platform", platform)
            _give_threads_enough_stack()
        assert threading.stack_size() == after
    finally:
        threading.stack_size(kept)
