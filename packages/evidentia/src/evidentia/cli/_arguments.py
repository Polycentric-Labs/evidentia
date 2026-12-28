"""Refuse a wrong argument in the same way in every command: exit 2, and standard error names the option.

Exit 2 also means that nothing was attempted. Judge the value before the command
opens a record, connects to a system or asks for a token.
"""

from __future__ import annotations

from collections.abc import Iterable, Iterator, Mapping
from contextlib import contextmanager
from datetime import date
from enum import Enum
from typing import overload
from urllib.parse import urlsplit

import typer
from pydantic import ValidationError

from evidentia.cli._console_text import plain


@contextmanager
def wrong_argument(error: type[Exception], name: str) -> Iterator[None]:
    """Report ``error`` as a wrong value of the option or argument ``name``."""
    try:
        yield
    except error as exc:
        raise typer.BadParameter(plain(exc), param_hint=name) from exc


def one_of(value: str, valid: Iterable[str], name: str) -> str:
    """Return ``value`` if it is one of ``valid``. The message has the words of Typer's own choices."""
    names = list(valid)
    if value not in names:
        raise typer.BadParameter(f"{value!r} is not one of {', '.join(map(repr, names))}.", param_hint=name)
    return value


def member[E: Enum](kind: type[E], value: str, name: str) -> E:
    """Return the member of ``kind`` that has this value."""
    return kind(one_of(value, [each.value for each in kind], name))


@overload
def iso_date(value: str, name: str) -> date: ...
@overload
def iso_date(value: str | None, name: str) -> date | None: ...
def iso_date(value: str | None, name: str) -> date | None:
    """Read a date. Typer has no type for one without a time."""
    if value is None:
        return None
    try:
        return date.fromisoformat(value)
    except ValueError as exc:
        reason = f"{value!r} is not an ISO-8601 date (YYYY-MM-DD): {plain(exc)}"
        raise typer.BadParameter(reason, param_hint=name) from exc


def web_address(value: str, name: str) -> None:
    """Refuse an address that no HTTP client could use. It can hold a password, so the message leaves it out."""
    try:
        parts = urlsplit(value)
        usable = parts.scheme in {"http", "https"} and parts.hostname and parts.port != 0
    except ValueError:  # a port that is no number, or brackets that do not match
        usable = False
    if not usable:
        raise typer.BadParameter("Expected an address such as https://api.example.com.", param_hint=name)


def refused(error: ValidationError, names: Mapping[str, str] | None = None) -> typer.BadParameter:
    """Name the option behind the first problem of a record that a command built from its options.

    An option is called like its field, unless ``names`` says otherwise. The
    field of a rule about the whole record is ``""``.
    """
    first = error.errors()[0]
    field = str(first["loc"][0]) if first["loc"] else ""
    name = (names or {}).get(field) or (f"--{field.replace('_', '-')}" if field else None)
    return typer.BadParameter(plain(first["msg"].removeprefix("Value error, ")), param_hint=name)
