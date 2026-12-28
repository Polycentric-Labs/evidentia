"""Which logging the server sets up, and what it leaves alone."""

from __future__ import annotations

import io
import json
import logging
from collections.abc import Iterator

import pytest
from evidentia_api.server_log import LogSettings, TextFormatter, set_up_server_log
from evidentia_core.audit import EventAction, EventOutcome, get_logger
from evidentia_core.audit.logger import ECSFormatter, _reset_for_tests

EVIDENTIA = logging.getLogger("evidentia")


@pytest.fixture(autouse=True)
def _put_the_logging_back() -> Iterator[None]:
    level = EVIDENTIA.level
    yield
    _reset_for_tests()
    EVIDENTIA.setLevel(level)


def _new_process(monkeypatch: pytest.MonkeyPatch, *root_handlers: logging.Handler) -> None:
    """Leave the loggers as a new process has them. A test calls this, because pytest adds its handlers late."""
    _reset_for_tests()
    EVIDENTIA.setLevel(logging.NOTSET)
    monkeypatch.setattr(logging.getLogger(), "handlers", list(root_handlers))


def _formatters() -> list[type]:
    return [type(handler.formatter) for handler in EVIDENTIA.handlers]


def test_a_new_process_writes_text_from_info_on(monkeypatch: pytest.MonkeyPatch) -> None:
    _new_process(monkeypatch)
    for _ in range(2):  # a second application in the same process does not double the lines
        set_up_server_log(LogSettings())
    assert _formatters() == [TextFormatter]
    assert EVIDENTIA.level == logging.INFO


def test_the_operator_picks_json_and_a_level(monkeypatch: pytest.MonkeyPatch) -> None:
    _new_process(monkeypatch)
    set_up_server_log(LogSettings(json_lines=True, level=logging.ERROR))
    assert _formatters() == [ECSFormatter]
    assert EVIDENTIA.level == logging.ERROR


def test_the_logging_of_somebody_else_stays_and_gets_the_records(monkeypatch: pytest.MonkeyPatch) -> None:
    output = io.StringIO()
    # A library that logs at import leaves the root logger like this: with a handler, and closed below a warning.
    _new_process(monkeypatch, logging.StreamHandler(output))
    set_up_server_log(LogSettings())
    get_logger("evidentia.api").info(action=EventAction.TPRM_VENDOR_CREATED, message="A vendor")
    assert EVIDENTIA.handlers == []
    assert output.getvalue() == "A vendor\n"


def test_a_level_that_somebody_set_stays(monkeypatch: pytest.MonkeyPatch) -> None:
    _new_process(monkeypatch)
    EVIDENTIA.setLevel(logging.ERROR)
    set_up_server_log(LogSettings())
    assert EVIDENTIA.level == logging.ERROR


def test_a_line_of_text_says_who_did_what(monkeypatch: pytest.MonkeyPatch) -> None:
    output = io.StringIO()
    _new_process(monkeypatch)
    set_up_server_log(LogSettings())
    [handler] = EVIDENTIA.handlers
    assert isinstance(handler, logging.StreamHandler)
    handler.setStream(output)
    get_logger("evidentia.api").warning(
        action=EventAction.TPRM_VENDOR_DELETED,
        outcome=EventOutcome.FAILURE,
        message="refused\nand a line that somebody made up",
        user={"id": "alice@example.com"},
        error={"type": "Conflict"},
        evidentia={"vendor_id": "7", "note": "two\nlines"},
    )
    logging.getLogger("evidentia.api").warning("Not a record")

    record, other = output.getvalue().splitlines()
    text, _, fields = record.partition(' {"event": ')
    assert text.endswith("[WARNING] evidentia.api: refused\\nand a line that somebody made up")
    assert json.loads('{"event": ' + fields) == {
        "event": {"action": "evidentia.tprm.vendor_deleted", "outcome": "failure"},
        "user": {"id": "alice@example.com"},
        "error": {"type": "Conflict"},
        "evidentia": {"vendor_id": "7", "note": "two\nlines"},
    }
    assert other.endswith("[WARNING] evidentia.api: Not a record")
