"""Write one audit record for the outcome of every request that does more than show something.

:mod:`evidentia_core.operations` says which routes those are and which events they can end with. The handler can
add to the record with :func:`evidentia_core.audit.note`, or write the event itself.
"""

from __future__ import annotations

import re
from typing import Any

from evidentia_core.audit import Result, get_logger, running_operation
from evidentia_core.operations import ROUTES, Operation
from starlette._utils import get_route_path
from starlette.requests import Request
from starlette.routing import compile_path
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from evidentia_api.actor import audit_fields
from evidentia_api.server_log import LogSettings, set_up_server_log

_audit = get_logger("evidentia.api")

_REFUSALS = {401, 403, 429}


def _patterns() -> dict[str, list[tuple[re.Pattern[str], str, Operation]]]:
    """Return the routes with a record by method, each with the pattern of its path."""
    patterns: dict[str, list[tuple[re.Pattern[str], str, Operation]]] = {}
    for name, operation in ROUTES.items():
        if operation.events:
            method, _, path = name.partition(" ")
            patterns.setdefault(method, []).append((compile_path(path)[0], name, operation))
    return patterns


class AuditMiddleware:
    """Run each such request as an operation, and tell from the status how it ended.

    This is not a ``BaseHTTPMiddleware``, because the status of a stream is known long before its end.
    """

    def __init__(self, app: ASGIApp, log_settings: LogSettings) -> None:
        self.app = app
        self._patterns = _patterns()
        # Starlette builds the middleware when the first message arrives: at the start of the server, or with
        # the first request if nobody runs the startup code. So an import changes no logging.
        set_up_server_log(log_settings)

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        found = self._find(scope) if scope["type"] == "http" else None
        if found is None:
            await self.app(scope, receive, send)
            return
        name, operation, parameters = found
        status: int | None = None

        async def send_and_look(message: Message) -> None:
            nonlocal status
            if message["type"] == "http.response.start":
                status = message["status"]
            await send(message)

        with running_operation(
            _audit,
            name,
            operation.events,
            operation.failure,
            parameters,
            # The middleware that finds out who is calling runs inside of this one.
            caller=lambda: audit_fields(Request(scope)),
        ) as running:
            await self.app(scope, receive, send_and_look)
            running.fields["status_code"] = status
            running.finish(_result(status))

    def _find(self, scope: Scope) -> tuple[str, Operation, dict[str, Any]] | None:
        path = get_route_path(scope)
        for pattern, name, operation in self._patterns.get(scope["method"], ()):
            if match := pattern.match(path):
                return name, operation, match.groupdict()
        return None


def _result(status: int | None) -> Result:
    if status in _REFUSALS:
        return Result.REFUSED
    return Result.DONE if status is not None and status < 400 else Result.FAILED
