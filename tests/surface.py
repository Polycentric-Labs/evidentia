"""Every command and every REST operation there is, read from the running code.

The tests of :mod:`evidentia_core.operations` compare the table with this.
"""

from __future__ import annotations

from collections.abc import Iterator
from typing import Any

from fastapi.routing import APIRoute

ROLE_CHECK = "require_role_cli.<locals>.decorator.<locals>.wrapper"
ROLE_GATE = "require_role.<locals>._dependency"


def _closure(function: Any) -> dict[str, Any]:
    cells = function.__closure__ or ()
    return {name: cell.cell_contents for name, cell in zip(function.__code__.co_freevars, cells, strict=True)}


def leaf_commands(command: Any, path: tuple[str, ...] = ()) -> Iterator[tuple[str, Any]]:
    """Yield the full name and the Click command of every command below ``command``."""
    children = getattr(command, "commands", None)
    if children is None:
        yield " ".join(path), command
        return
    for name, child in children.items():
        yield from leaf_commands(child, (*path, name))


def checked_actions(command: Any) -> list[str]:
    """Return the action of every role check in front of a command, the outermost first."""
    actions = []
    function = command.callback
    while function is not None:
        # functools.wraps() copies the names of the command, but not its code.
        if getattr(getattr(function, "__code__", None), "co_qualname", None) == ROLE_CHECK:
            actions.append(_closure(function)["action"])
        function = getattr(function, "__wrapped__", None)
    return actions


def _gates(route: APIRoute, inherited: list[Any]) -> list[str]:
    calls = [getattr(gate, "call", None) or getattr(gate, "dependency", None) for gate in inherited]
    calls += [gate.call for gate in route.dependant.dependencies]
    return [_closure(call)["action"] for call in calls if getattr(call, "__qualname__", "") == ROLE_GATE]


def api_operations(routes: Any, prefix: str = "", inherited: tuple[Any, ...] = ()) -> Iterator[tuple[str, list[str]]]:
    """Yield ``"METHOD /path"`` and the actions its role gates ask for, for every API operation.

    FastAPI keeps an included router as a record of its own, and a router can include others.
    """
    for route in routes:
        if isinstance(route, APIRoute):
            path = prefix + route.path
            if path.startswith("/api/"):
                for method in sorted(route.methods - {"HEAD", "OPTIONS"}):
                    yield f"{method} {path}", _gates(route, list(inherited))
            continue
        router, include = getattr(route, "original_router", None), getattr(route, "include_context", None)
        if router is not None and include is not None:
            gates = (*inherited, *include.dependencies)
            yield from api_operations(router.routes, prefix + include.prefix, gates)
