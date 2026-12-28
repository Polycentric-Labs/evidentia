"""Tests for :mod:`evidentia_core.audit.operation`: the last record of an operation says how it ended."""

from __future__ import annotations

import asyncio
import contextvars
import logging
import threading
from collections.abc import Iterator
from typing import Any

import pytest
from evidentia_core.audit import (
    EventAction,
    EventOutcome,
    Result,
    get_logger,
    note,
    nothing_to_record,
    result_of_exit_code,
    running_operation,
)
from evidentia_core.audit.logger import _reset_for_tests
from evidentia_core.exit_codes import ExitCode

CREATED = EventAction.POAM_CREATED
UPDATED = EventAction.POAM_UPDATED
CLOSED = EventAction.POAM_CLOSED
FAILED = EventAction.AI_EXPLAIN_FAILED

log = get_logger("evidentia.test.operation")


@pytest.fixture(autouse=True)
def _plain_logger() -> Iterator[None]:
    _reset_for_tests()
    yield
    _reset_for_tests()


@pytest.fixture
def records(caplog: pytest.LogCaptureFixture) -> Any:
    caplog.set_level(logging.INFO)

    def read() -> list[dict[str, Any]]:
        return [record.ecs_record for record in caplog.records if hasattr(record, "ecs_record")]

    return read


def test_a_block_that_writes_nothing_ends_with_the_first_event(records: Any) -> None:
    with running_operation(log, "poam create", (CREATED, UPDATED), fields={"poam_id": "p1", "owner": None}):
        note(gaps=3)

    [record] = records()
    assert record["event"]["action"] == CREATED.value
    assert record["event"]["outcome"] == "success"
    assert record["evidentia"] == {"operation": "poam create", "poam_id": "p1", "gaps": 3, "result": "done"}
    assert "error" not in record


@pytest.mark.parametrize("action", [CREATED, UPDATED, FAILED])
def test_the_event_that_the_block_writes_is_the_record(records: Any, action: EventAction) -> None:
    with running_operation(log, "poam create", (CREATED, UPDATED), FAILED):
        log.info(action=action, message="written by the operation")

    [record] = records()
    assert record["message"] == "written by the operation"
    assert record["evidentia"] == {"operation": "poam create"}


def test_an_error_after_the_event_gets_a_record_of_its_own(records: Any) -> None:
    """The event said that it worked. What came after that did not."""
    with pytest.raises(OSError), running_operation(log, "poam create", (CREATED,), FAILED):
        note(created=1)
        log.info(action=CREATED, message="written by the operation")
        raise OSError("disk full at /home/owner")

    first, last = records()
    assert first["event"]["outcome"] == "success"
    assert last["event"]["outcome"] == "failure"
    assert last["event"]["action"] == FAILED.value
    assert last["error"] == {"type": "OSError"}
    assert last["evidentia"] == {"operation": "poam create", "created": 1, "result": "failed"}


@pytest.mark.parametrize(
    ("written", "result", "outcomes"),
    [
        (["success"], Result.DONE, ["success"]),
        (["success"], Result.INCOMPLETE, ["success", "unknown"]),
        (["success"], Result.NOT_VERIFIED, ["success", "unknown"]),
        (["success"], Result.REFUSED, ["success", "failure"]),
        (["success", "success"], Result.CANCELLED, ["success", "success", "failure"]),
        (["failure", "success"], Result.FAILED, ["failure", "success", "failure"]),
        (["unknown"], Result.INCOMPLETE, ["unknown"]),
        (["unknown"], Result.FAILED, ["unknown", "failure"]),
        # The event has said it already, with more details.
        (["failure"], Result.FAILED, ["failure"]),
        (["success", "failure"], Result.GATE_FAILED, ["success", "failure"]),
        (["failure"], Result.INCOMPLETE, ["failure"]),
        (["failure"], Result.DONE, ["failure"]),
    ],
)
def test_a_record_follows_if_the_run_ended_worse_than_its_last_event(
    records: Any, written: list[str], result: Result, outcomes: list[str]
) -> None:
    with running_operation(log, "poam create", (CREATED,)) as operation:
        for outcome in written:
            log.info(action=CREATED, outcome=EventOutcome(outcome), message="written by the operation")
        operation.finish(result)

    assert [record["event"]["outcome"] for record in records()] == outcomes


def test_another_event_does_not_replace_the_record(records: Any) -> None:
    with running_operation(log, "poam create", (CREATED,)):
        log.info(action=CLOSED, message="something that happened on the way")

    assert [record["event"]["action"] for record in records()] == [CLOSED.value, CREATED.value]


@pytest.mark.parametrize(
    ("result", "outcome", "level"),
    [
        (Result.DONE, "success", "info"),
        (Result.INCOMPLETE, "unknown", "info"),
        (Result.NOT_VERIFIED, "unknown", "info"),
        (Result.GATE_FAILED, "failure", "warning"),
        (Result.CANCELLED, "failure", "warning"),
        (Result.REFUSED, "failure", "warning"),
        (Result.FAILED, "failure", "warning"),
    ],
)
def test_the_outcome_follows_from_the_result(records: Any, result: Result, outcome: str, level: str) -> None:
    with running_operation(log, "explain", (CREATED,), FAILED) as operation:
        operation.finish(result)

    [record] = records()
    assert record["event"]["outcome"] == outcome
    assert record["log"]["level"] == level
    assert record["evidentia"]["result"] == result.value
    # The failure event is for what went wrong, and an incomplete result did not.
    assert record["event"]["action"] == (FAILED if outcome == "failure" else CREATED).value


def test_every_result_has_been_decided_on() -> None:
    assert {result_of_exit_code(code) for code in ExitCode} == set(Result) - {Result.CANCELLED}


@pytest.mark.parametrize(
    ("code", "result"),
    [
        (None, Result.DONE),
        (0, Result.DONE),
        (1, Result.FAILED),
        (2, Result.FAILED),
        (3, Result.GATE_FAILED),
        (4, Result.INCOMPLETE),
        (5, Result.NOT_VERIFIED),
        (77, Result.REFUSED),
        (99, Result.FAILED),
    ],
)
def test_result_of_exit_code(code: int | None, result: Result) -> None:
    assert result_of_exit_code(code) is result


def test_an_error_is_recorded_by_its_class_and_goes_on(records: Any) -> None:
    with pytest.raises(ValueError, match="hunter2"), running_operation(log, "poam create", (CREATED,)):
        raise ValueError("cannot sign in with hunter2")

    [record] = records()
    assert record["evidentia"]["result"] == "failed"
    assert record["error"] == {"type": "ValueError"}
    assert "hunter2" not in str(record)


@pytest.mark.parametrize("error", [KeyboardInterrupt, asyncio.CancelledError])
def test_an_interruption_is_a_cancellation(records: Any, error: type[BaseException]) -> None:
    with pytest.raises(error), running_operation(log, "conmon watch", (CREATED,)):
        raise error

    assert [record["evidentia"]["result"] for record in records()] == ["cancelled"]


def test_finish_done_keeps_what_the_operation_noted(records: Any) -> None:
    with running_operation(log, "oscal verify", (CREATED,)) as operation:
        note(result=Result.GATE_FAILED, error="DigestMismatch")
        operation.finish(Result.DONE)

    [record] = records()
    assert record["evidentia"]["result"] == "gate_failed"
    assert record["error"] == {"type": "DigestMismatch"}


def test_nothing_to_record(records: Any) -> None:
    with running_operation(log, "collect nessus", (CREATED,)):
        nothing_to_record()

    assert records() == []


def test_a_failure_is_recorded_even_if_there_was_nothing_to_record(records: Any) -> None:
    """A run that was refused or that broke is a fact of its own."""
    with pytest.raises(OSError), running_operation(log, "collect nessus", (CREATED,)):
        nothing_to_record()
        raise OSError

    assert [record["evidentia"]["result"] for record in records()] == ["failed"]


@pytest.mark.parametrize(
    ("hidden", "seen"),
    [(EventOutcome.FAILURE, []), (EventOutcome.SUCCESS, ["failed"])],
)
def test_an_event_that_quiet_hides_still_counts_as_written(
    hidden: EventOutcome, seen: list[str], records: Any, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.WARNING)
    logging.getLogger("evidentia").setLevel(logging.WARNING)
    try:
        with (
            pytest.raises(OSError),
            running_operation(log, "poam create", (CREATED,)),
        ):
            log.info(action=CREATED, outcome=hidden, message="hidden")
            raise OSError
    finally:
        logging.getLogger("evidentia").setLevel(logging.NOTSET)

    assert [record["evidentia"]["result"] for record in records()] == seen


def test_long_text_is_cut(records: Any) -> None:
    with running_operation(log, "poam create", (CREATED,), fields={"poam_id": "x" * 5000}):
        note(name="y" * 5000)

    [record] = records()
    assert len(record["evidentia"]["poam_id"]) == 200
    assert len(record["evidentia"]["name"]) == 200


def test_a_thread_with_a_copy_of_the_context_reaches_the_record(records: Any) -> None:
    """FastAPI runs the plain functions of a route like this."""
    with running_operation(log, "poam create", (CREATED,)):
        context = contextvars.copy_context()
        thread = threading.Thread(target=lambda: context.run(lambda: note(poam_id="p1")))
        thread.start()
        thread.join()

    assert records()[0]["evidentia"]["poam_id"] == "p1"


def test_outside_of_an_operation_the_helpers_do_nothing(records: Any) -> None:
    note(result=Result.FAILED, poam_id="p1")
    nothing_to_record()
    log.info(action=CREATED, message="on its own")

    assert [record["message"] for record in records()] == ["on its own"]


def test_the_scope_ends_with_the_operation(records: Any) -> None:
    with running_operation(log, "poam create", (CREATED,)):
        pass
    log.info(action=UPDATED, message="later")

    assert "evidentia" not in records()[1]
