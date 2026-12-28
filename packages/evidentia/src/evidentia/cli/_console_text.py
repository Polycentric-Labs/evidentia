"""Bring text and data to the terminal, or to the program behind a pipe, unchanged."""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path

import typer


def plain(text: str | int | Path | BaseException) -> str:
    """Prepare text that the command did not write, such as a title from a file or an error.

    It must not control the terminal or add a line that looks like one of the command, so
    the result is one line. Only an exception keeps the lines of its message, because a
    parser lays it out in them. Each line after the first begins with a mark. A terminal
    still breaks a line that is too long for it, and there the mark is missing.

    ``None`` is not accepted, because it would become the word None. A value that can be
    missing needs a word for that case: ``printable(title or "-")``.
    """
    lines = str(text).splitlines() if isinstance(text, BaseException) else [str(text)]
    return "\n  | ".join("".join(char if char.isprintable() else " " for char in line) for line in lines)


def printable(text: str | int | Path | BaseException) -> str:
    """Prepare such text for a Rich console, which reads a word in brackets as markup.

    A character that standard output cannot encode must not stop the command. It
    becomes an escape, as Python writes it to stderr.
    """
    encoding = getattr(sys.stdout, "encoding", None) or "utf-8"
    return without_markup(plain(text).encode(encoding, "backslashreplace").decode(encoding))


def without_markup(text: str) -> str:
    """Escape text for Rich, which then shows it as it is, whatever comes after it.

    Rich halves the backslashes in front of a tag and shows all others. ``rich.markup.escape``
    has to guess what follows the text. Here a tag without effect comes after the backslashes
    that could touch a bracket.
    """
    return re.sub(r"(\\+)(?=\[|\Z)|\[", lambda found: found[1] * 2 + "[none][/none]" if found[1] else r"\[", text)


def write_data(data: str | bytes) -> None:
    """Write data for another program to standard output, byte for byte.

    Rich would break a long line in two and read brackets as markup. The text
    layer of a Windows pipe would change the line ends and stop at a character
    that its code page does not have.
    """
    content = data if isinstance(data, bytes) else data.encode("utf-8", "backslashreplace")
    typer.echo(content, nl=not content.endswith(b"\n"))


def write_json(text: str) -> None:
    """Write JSON to standard output, with escapes for the characters outside ASCII.

    The value stays the same, and it survives a reader that does not expect UTF-8,
    such as a pipeline in PowerShell.
    """
    write_data(re.sub(r"[^\x00-\x7f]+", lambda run: json.dumps(run[0])[1:-1], text))
