"""What every test in this repository needs."""

import logging
import socket
from collections.abc import Iterator

import pytest
from evidentia_core import network_guard
from evidentia_core.audit import logger as audit_logger


@pytest.fixture(autouse=True)
def _resolver_of_the_system() -> Iterator[None]:
    """Give the next test the resolver that this one found.

    The guard against private addresses puts a wrapper into ``socket``, which stays there and passes a name on to the
    resolver that was there before. If that was the fake of a test, every later test would get its answers.
    """
    lookup, delegate = socket.getaddrinfo, network_guard._GETADDRINFO_DELEGATE
    yield
    socket.getaddrinfo = lookup
    network_guard._GETADDRINFO_DELEGATE = delegate


@pytest.fixture(autouse=True)
def _wide_terminal(monkeypatch: pytest.MonkeyPatch) -> None:
    """Let a command write each message on one line.

    With the usual 80 columns, a line breaks somewhere in the path of ``tmp_path``. That path is short on Linux and
    long on macOS, so a test would find the name of its file on one system only. A test of the layout sets its width.
    """
    monkeypatch.setenv("COLUMNS", "1000")


@pytest.fixture(autouse=True)
def _log_of_evidentia() -> Iterator[None]:
    """Give the next test the logger that this one found.

    ``--json-logs`` and the start of the API set up that logger for the life of a process. The handler of a test
    writes to a stream that is closed afterwards, and a later test would find an error in its output.
    """
    log = logging.getLogger(audit_logger.SERVICE_NAME)
    handlers, propagate, level, json_mode = log.handlers[:], log.propagate, log.level, audit_logger._json_mode
    yield
    log.handlers[:] = handlers
    log.propagate = propagate
    log.setLevel(level)
    audit_logger._json_mode = json_mode
