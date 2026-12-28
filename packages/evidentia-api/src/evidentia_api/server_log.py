"""Where the server writes its log, and with it every audit record.

uvicorn sets up its own loggers and no other. Without more, Python drops every record below a warning, and
prints only the message of a warning. So the server sets up the ``evidentia`` logger itself. The settings come
from the environment, because ``evidentia serve`` runs uvicorn in a process of its own.
"""

from __future__ import annotations

import json
import logging
import os
from dataclasses import dataclass

from evidentia_core.audit import enable_json_logs
from evidentia_core.audit.logger import SERVICE_NAME

JSON_LOGS_ENV = "EVIDENTIA_API_JSON_LOGS"
LOG_LEVEL_ENV = "EVIDENTIA_API_LOG_LEVEL"

_LEVELS = {
    "debug": logging.DEBUG,
    "info": logging.INFO,
    "warning": logging.WARNING,
    "error": logging.ERROR,
    "critical": logging.CRITICAL,
}


@dataclass(frozen=True, slots=True)
class LogSettings:
    """What the operator asked for."""

    json_lines: bool = False
    level: int | None = None
    """``None`` if the operator named none."""


def resolve_log_settings(level: str | None = None) -> LogSettings:
    """Return the settings from the environment, with ``level`` in the place of the variable if there is one.

    A level that does not exist raises ValueError.
    """
    source = LOG_LEVEL_ENV if level is None else "The log level"
    name = os.environ.get(LOG_LEVEL_ENV, "").strip() if level is None else level
    if name and name.lower() not in _LEVELS:
        raise ValueError(f"{source} is {name!r}, which is not one of: {', '.join(_LEVELS)}.")
    json_lines = os.environ.get(JSON_LOGS_ENV, "").strip().lower() in {"1", "true", "yes"}
    return LogSettings(json_lines=json_lines, level=_LEVELS.get(name.lower()))


class TextFormatter(logging.Formatter):
    """A line of text, and for an audit record its fields as JSON at the end of that line."""

    def __init__(self) -> None:
        super().__init__("%(asctime)s [%(levelname)s] %(name)s: %(message)s")

    def format(self, record: logging.LogRecord) -> str:
        line = super().format(record)
        ecs = getattr(record, "ecs_record", None)
        if ecs is None:
            return line
        fields = {
            "event": {"action": ecs["event"]["action"], "outcome": ecs["event"]["outcome"]},
            **{key: ecs[key] for key in ("user", "error", "evidentia") if key in ecs},
        }
        return f"{line} {json.dumps(fields, ensure_ascii=False, default=str)}"


def set_up_server_log(settings: LogSettings) -> None:
    """Give the ``evidentia`` logger a place to write to and a level that lets the records through.

    A handler that is there already stays, because then somebody else set up the logging of this process:
    an application that Evidentia is mounted in, or ``uvicorn --log-config``. A level stays as well, unless
    the operator named another.
    """
    log = logging.getLogger(SERVICE_NAME)
    if settings.json_lines:
        enable_json_logs()
    elif not log.hasHandlers():
        handler = logging.StreamHandler()
        handler.setFormatter(TextFormatter())
        log.addHandler(handler)
        log.propagate = False
    if settings.level is not None:
        log.setLevel(settings.level)
    elif log.level == logging.NOTSET:
        log.setLevel(logging.INFO)


def log_failed_generation(logger: logging.Logger, subject: str, error: Exception) -> None:
    """Log why there is no generated text for ``subject``, without what the model answered.

    The error for an answer that does not fit has all of those answers in its text and in its causes, so only
    its class is logged. Any other error is logged with its traceback, because the caller never sees it.
    """
    from evidentia_ai.exceptions import LLMValidationError

    has_answers = isinstance(error, LLMValidationError)
    logger.error("%s: %s", subject, type(error).__name__, exc_info=None if has_answers else error)
