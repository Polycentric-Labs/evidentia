"""The shared refusal of data in a format that a later version of Evidentia writes.

A format without a number is the first one, so a file without the number and a
file with ``1`` read the same. A later format has a higher number. A reader that
does not know it cannot tell what the rest of the file means, and reading a part
of it would be worse than not reading it.

Every other value comes from a person or from another tool, and an upgrade would
not help with it. It counts as an unknown field: a strict reader refuses it, and
the others read the file without it.

A reader that parses a mapping itself calls :func:`refuse_newer_format` before
it takes anything from the mapping. A strict reader that knows its versions by
name calls :func:`refuse_later_version`. ``EvidentiaModel`` covers the records
that are validated as a model. The API, the command line and the MCP server
find the reason with :func:`newer_format_refusal` and show it.

A writer that replaces a file without loading it first calls
:func:`refuse_to_replace_newer`, because the later version still needs the file.
"""

from __future__ import annotations

import json
import re
import reprlib
from collections.abc import Callable, Mapping
from pathlib import Path, PureWindowsPath
from typing import Any

import yaml
from pydantic import ValidationError

# Long enough for a version, and short enough for whatever a damaged file holds instead.
# Not Repr(maxstring=80): the fuzz build imports this module with Python 3.11, which has no such argument.
_short = reprlib.Repr()
_short.maxstring = 80
_shorten = _short.repr

# A number such as 2 or 1.9.0, with up to nine digits in each part.
# A longer row of digits is no version, and int() is slow for it.
_NUMBER = re.compile(r"(?<![0-9])[0-9]{1,9}(?:\.[0-9]{1,9})*(?![0-9])")


class NewerFormatError(ValueError):
    """The data is in a format that this version of Evidentia does not know.

    The text may name a file with its folder. ``public`` leaves the folder out,
    for an answer to somebody who does not own the machine.
    """

    def __init__(self, text: str, public: str | None = None) -> None:
        super().__init__(text)
        self.public = text if public is None else public


def _number(value: object) -> float | None:
    """The number that ``value`` is or spells, so that 2, "2" and "2.0" are the same."""
    # Nine digits are enough for a version, whatever a damaged file holds instead.
    if isinstance(value, str) and re.fullmatch(r"[0-9]{1,9}(\.[0-9]{1,9})?", value):
        return float(value)
    return value if isinstance(value, int | float) else None


def is_first_format(value: object) -> bool:
    """Whether a format number, or the lack of one, means the first format."""
    return value is None or _number(value) == 1


def is_later_format(value: object) -> bool:
    """Whether a format number is higher than the first one."""
    number = _number(value)
    return number is not None and number > 1


def refuse_newer_format(document: Mapping[Any, Any], what: str, *, field: str = "schema_version") -> None:
    """Raise :class:`NewerFormatError` if ``document`` names a format after the first."""
    found = document.get(field)
    if is_later_format(found):
        raise _refusal(what, _unknown(field, found))


def refuse_to_replace_newer(
    path: Path, parse: Callable[[str], Any] = json.loads, *, own_version: object = None
) -> None:
    """Raise :class:`NewerFormatError` if ``path`` holds a file of a later version.

    A file that is missing or damaged does not stop the write. ``own_version`` is
    the ``schema_version`` in the new record, for a type that has versions of its
    own. Then only a version after that one is a later one, such as ``"1.10"`` or
    ``2`` after ``"1.9"``.
    """
    try:
        document = parse(path.read_text(encoding="utf-8"))
    except (OSError, ValueError, yaml.YAMLError):
        return
    found = document.get("schema_version") if isinstance(document, Mapping) else None
    kept = "The file was left as it is."
    if own_version is None and is_later_format(found):
        raise _refusal(str(path), f"{_unknown('schema_version', found)} {kept}")
    if own_version is not None and _is_later(found, own_version):
        # No advice to upgrade Evidentia, because the type may come from another package.
        versions = f"has schema_version {_shorten(found)}, and the new record has {_shorten(own_version)}."
        raise _refusal(str(path), f"{versions} {kept}")


def refuse_later_version(found: object, known: int | str, what: str, *, field: str = "schema_version") -> None:
    """Raise :class:`NewerFormatError` if ``found`` is ``known`` with a higher number.

    That is ``2`` after ``1``, or ``"<name>/v2"`` after ``"<name>/v1"``. The
    caller goes on to refuse every other wrong value with an error of its own.
    """
    # A strict reader takes only one type, so a text in place of a number is one of those other values.
    if type(found) is type(known) and _is_later(found, known):
        raise _refusal(what, _unknown(field, found))


def _is_later(found: object, known: object) -> bool:
    """Whether two versions differ only in their numbers, and ``found`` has the higher ones."""
    if isinstance(found, int | float) and isinstance(known, int | float):
        return found > known
    if not isinstance(found, str | int | float) or not isinstance(known, str | int | float):
        return False
    versions = [str(found), str(known)]
    names = [_NUMBER.sub("0", version) for version in versions]
    numbers = [[_parts(number) for number in _NUMBER.findall(version)] for version in versions]
    return names[0] == names[1] and numbers[0] > numbers[1]


def _parts(number: str) -> list[int]:
    """The parts of a number without the zeros at its end, so that ``2.0`` equals ``2``."""
    parts = [int(part) for part in number.split(".")]
    while parts and parts[-1] == 0:
        parts.pop()
    return parts


def _unknown(field: str, found: object) -> str:
    return (
        f"has {field} {_shorten(found)}, which this version of Evidentia does not know. Upgrade Evidentia to read it."
    )


def _refusal(what: str, reason: str) -> NewerFormatError:
    # PureWindowsPath splits at both kinds of slashes.
    return NewerFormatError(f"{what} {reason}", f"{PureWindowsPath(what).name} {reason}")


def newer_format_refusal(error: BaseException | None, *, public: bool = False) -> str | None:
    """The reason to show if a newer format caused ``error``, else ``None``.

    ``public`` gives the text that leaves out the folder of a file.
    """
    if isinstance(error, NewerFormatError):
        return error.public if public else str(error)
    if isinstance(error, ValidationError):
        for detail in error.errors(include_url=False, include_context=False, include_input=False):
            if detail["type"] == "newer_schema_version":
                return detail["msg"]
    return None


def without_format_number(document: Mapping[Any, Any], what: str) -> dict[Any, Any]:
    """Return ``document`` without the number of the first format, or refuse a later one.

    For a reader that hands on or interprets every key, so that the number does
    not pass for one of the entries.
    """
    refuse_newer_format(document, what)
    if not is_first_format(document.get("schema_version")):
        return dict(document)
    return {key: value for key, value in document.items() if key != "schema_version"}
