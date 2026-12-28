"""An audit record for the outcome of each operation.

:mod:`evidentia_core.operations` lists what Evidentia does and which events an
operation can end with. The command line and the REST API run every operation
that has such events inside :func:`running_operation`. When it ends, one of
them has been written, also after an error or a refusal:

- Code can write the event itself. The logger notices.
- Otherwise the record is written here, from the result of the operation and
  from what the code added with :func:`note`.
- An operation can break after it wrote its event, for example while it saves
  the report. If it ended worse than the event says, a record follows here.
"""

from __future__ import annotations

from collections.abc import Callable, Iterator, Mapping
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass, field
from enum import Enum
from typing import TYPE_CHECKING, Any

from evidentia_core.audit.events import EventAction, EventOutcome
from evidentia_core.exit_codes import ExitCode

if TYPE_CHECKING:
    from evidentia_core.audit.logger import EvidentiaLogger

MAX_TEXT = 200
"""Enough for every ID. A caller can put anything into a path, and a record holds no document."""


class Result(str, Enum):
    """How an operation ended."""

    DONE = "done"

    INCOMPLETE = "incomplete"
    """It wrote a result that lacks some of the evidence."""

    NOT_VERIFIED = "not_verified"
    """There was nothing to check."""

    GATE_FAILED = "gate_failed"
    """It checked something, and the answer is no."""

    CANCELLED = "cancelled"
    """Somebody stopped it, or answered no when it asked."""

    REFUSED = "refused"
    """The caller may not do this."""

    FAILED = "failed"


# ECS has no outcome for "partly", so that is "unknown". Every other result is a failure.
_OUTCOMES = {
    Result.DONE: EventOutcome.SUCCESS,
    Result.INCOMPLETE: EventOutcome.UNKNOWN,
    Result.NOT_VERIFIED: EventOutcome.UNKNOWN,
}

# From good to bad, by the text that a record has.
_SEVERITY = {EventOutcome.SUCCESS.value: 0, EventOutcome.UNKNOWN.value: 1, EventOutcome.FAILURE.value: 2}

_EXIT_CODES: dict[int, Result] = {
    ExitCode.OK: Result.DONE,
    ExitCode.GATE_FAILED: Result.GATE_FAILED,
    ExitCode.INCOMPLETE: Result.INCOMPLETE,
    ExitCode.NOT_VERIFIED: Result.NOT_VERIFIED,
    ExitCode.PERMISSION_DENIED: Result.REFUSED,
}


def result_of_exit_code(code: int | None) -> Result:
    """Return what the exit code of a command says about its result."""
    return _EXIT_CODES.get(code or 0, Result.FAILED)


@dataclass(slots=True)
class RunningOperation:
    """What is known so far about the operation that is running."""

    name: str
    events: tuple[EventAction, ...]
    failure: EventAction
    fields: dict[str, Any] = field(default_factory=dict)
    result: Result = Result.DONE
    error: str | None = None
    finished: bool = False
    written: str | None = None
    """The outcome of the last event that the operation wrote itself."""
    nothing_changed: bool = False
    """True if a run that works out needs no record. One that fails has one all the same."""

    def finish(self, result: Result, *, error: str | None = None) -> None:
        """Say how the operation ended. ``DONE`` does not take back what :func:`note` said."""
        self.finished = True
        if result is not Result.DONE:
            self.result = result
        self.error = error or self.error

    def write(self, log: EvidentiaLogger) -> None:
        """Write the record, unless an event of the operation has said as much."""
        outcome = _OUTCOMES.get(self.result, EventOutcome.FAILURE)
        failed = outcome is EventOutcome.FAILURE
        if self.nothing_changed and not failed:
            return
        if self.written is not None and _SEVERITY[outcome.value] <= _SEVERITY.get(self.written, 0):
            return
        (log.warning if failed else log.info)(
            action=self.failure if failed else self.events[0],
            outcome=outcome,
            message=f"{self.name}: {self.result.value}",
            error={"type": self.error} if self.error else None,
            evidentia={**self.fields, "result": self.result.value},
        )


_running: ContextVar[RunningOperation | None] = ContextVar("evidentia_running_operation", default=None)


@contextmanager
def running_operation(
    log: EvidentiaLogger,
    name: str,
    events: tuple[EventAction, ...],
    failure: EventAction | None = None,
    fields: Mapping[str, object] | None = None,
    caller: Callable[[], Mapping[str, Any]] = dict,
) -> Iterator[RunningOperation]:
    """Make sure that a record says how the block ended.

    The block says how it ended with :meth:`RunningOperation.finish`. Without
    that, an error means failed and anything else done. ``caller`` returns the
    fields that name the caller. It is asked at the end, for a server that
    finds out on the way who sent the request.
    """
    operation = RunningOperation(name=name, events=events, failure=failure or events[0], fields=_short(fields or {}))
    outer = _running.set(operation)
    try:
        with log.scope(evidentia={"operation": name}):
            try:
                yield operation
            except BaseException as error:
                if not operation.finished:
                    # Imported here, because asyncio loads the network modules, and an import of the core must not.
                    from asyncio import CancelledError

                    stopped = isinstance(error, (KeyboardInterrupt, CancelledError))
                    operation.finish(Result.CANCELLED if stopped else Result.FAILED, error=type(error).__name__)
                raise
            finally:
                with log.scope(**caller()):
                    operation.write(log)
    finally:
        _running.reset(outer)


def note(*, result: Result | None = None, error: str | None = None, **fields: object) -> None:
    """Add to the record of the running operation, or do nothing if none is running.

    ``fields`` are IDs, names and counts, never a secret or a whole document.
    ``error`` is the class of an exception. Its text can quote a credential.
    """
    operation = _running.get()
    if operation is not None:
        operation.fields.update(_short(fields))
        operation.result = result or operation.result
        operation.error = error or operation.error


def nothing_to_record() -> None:
    """Say that the running operation changes nothing this time, for example without ``--persist``."""
    operation = _running.get()
    if operation is not None:
        operation.nothing_changed = True


def event_written(action: str, outcome: str) -> None:
    """Take note of an event. The logger calls this for each one."""
    operation = _running.get()
    if operation is not None and action in (*operation.events, operation.failure):
        operation.written = outcome


def _short(fields: Mapping[str, object]) -> dict[str, Any]:
    return {
        key: value[:MAX_TEXT] if isinstance(value, str) else value for key, value in fields.items() if value is not None
    }


__all__ = [
    "Result",
    "RunningOperation",
    "event_written",
    "note",
    "nothing_to_record",
    "result_of_exit_code",
    "running_operation",
]
