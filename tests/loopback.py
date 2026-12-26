"""Test clients that reach the API the way a program on the same machine does.

Starlette's ``TestClient`` presents the peer ``testclient`` and the Host ``testserver``. Neither is a
loopback address, so the API treats such a client as a stranger from the network and refuses it. A test
that is not about who may call the server uses :func:`loopback_client` instead.
"""

from __future__ import annotations

from typing import Any

from evidentia_api.auth_middleware import AuthProviderMiddleware
from fastapi import APIRouter, FastAPI
from fastapi.testclient import TestClient

LOOPBACK_PEER = ("127.0.0.1", 50000)
LOOPBACK_URL = "http://127.0.0.1:8000"


def loopback_client(app: Any, **kwargs: Any) -> TestClient:
    """Build a client that the API classifies as a local caller."""
    return TestClient(app, base_url=LOOPBACK_URL, client=LOOPBACK_PEER, **kwargs)


def as_loopback(app: Any) -> Any:
    """Wrap an application so that every request reaches it from a local caller.

    For a client that picks its own peer and Host, as schemathesis does.
    """
    host = LOOPBACK_URL.removeprefix("http://").encode()

    async def wrapped(scope: Any, receive: Any, send: Any) -> None:
        if scope["type"] == "http":
            headers = [(b"host", host), *(header for header in scope["headers"] if header[0] != b"host")]
            scope = {**scope, "client": LOOPBACK_PEER, "headers": headers}
        await app(scope, receive, send)

    return wrapped


def router_app(*routers: APIRouter, policy: Any = None, loopback_role: str = "editor") -> FastAPI:
    """Build an application that holds only ``routers``, below ``/api`` and behind the caller check.

    The middleware is part of it because ``require_role`` refuses a caller that no middleware vouched for.
    """
    app = FastAPI()
    app.add_middleware(AuthProviderMiddleware)
    app.state.rbac_policy = policy
    app.state.loopback_role = loopback_role
    for router in routers:
        app.include_router(router, prefix="/api")
    return app
