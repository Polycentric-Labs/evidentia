"""Put the role check in front of every command, and an audit record behind it.

:mod:`evidentia_core.operations` says which role a command needs and which
audit events it can end with. Both are added here, after all commands are
registered, and not at each command, so a new command cannot be without them.
"""

from __future__ import annotations

import functools
from collections.abc import Callable, Iterator
from contextlib import AbstractContextManager, contextmanager
from typing import Any

import typer
from evidentia_core.audit import Result, get_logger, result_of_exit_code, running_operation
from evidentia_core.governance import CallerType, caller_fields
from evidentia_core.operations import COMMANDS, Operation
from typer.main import get_command_name

from evidentia.cli._rbac import require_role_cli
from evidentia.cli._rbac_lifecycle import get_rbac_caller

_audit = get_logger("evidentia.cli")

_UNLISTED = Operation("admin")
"""For a command without a row in the table. A test names it, and until then it is not open to everybody."""


def name_the_operator() -> AbstractContextManager[None]:
    """Put whoever runs the command into every audit event of the block."""
    return _audit.scope(**caller_fields(CallerType.COMMAND_LINE.value, get_rbac_caller()))


def guard_commands(app: typer.Typer, group: tuple[str, ...] = ()) -> None:
    """Check the role of the caller before any command of ``app`` runs, and record how the command ended."""
    for info in app.registered_commands:
        callback = info.callback
        if callback is not None and not hasattr(callback, "__evidentia_command__"):
            name = " ".join((*group, info.name or get_command_name(callback.__name__)))
            info.callback = _guarded(name, callback)
    for sub in app.registered_groups:
        if sub.typer_instance is not None:
            guard_commands(sub.typer_instance, (*group, str(sub.name or sub.typer_instance.info.name)))


def _guarded(name: str, callback: Callable[..., Any]) -> Callable[..., Any]:
    operation = COMMANDS.get(name, _UNLISTED)
    guarded = callback if operation.action is None else require_role_cli(operation.action)(callback)

    @functools.wraps(guarded)
    def run(*args: Any, **kwargs: Any) -> Any:
        with name_the_operator():
            if not operation.events:
                return guarded(*args, **kwargs)
            with _recorded(name, operation, kwargs):
                return guarded(*args, **kwargs)

    run.__evidentia_command__ = name  # type: ignore[attr-defined]
    return run


@contextmanager
def _recorded(name: str, operation: Operation, arguments: dict[str, Any]) -> Iterator[None]:
    """Write one audit record for the outcome of the command, which its exit code tells.

    An argument that Click refuses never gets here. The command has not started, so there is no record.
    """
    ids = {key: value for key, value in arguments.items() if key.endswith("_id")}
    with running_operation(_audit, name, operation.events, operation.failure, ids) as running:
        try:
            yield
        except typer.Exit as stop:
            running.finish(result_of_exit_code(stop.exit_code))
            raise
        except SystemExit as stop:
            running.finish(result_of_exit_code(stop.code if isinstance(stop.code, int) else int(bool(stop.code))))
            raise
        except typer.Abort:
            running.finish(Result.CANCELLED)
            raise
