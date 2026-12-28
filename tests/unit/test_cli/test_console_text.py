"""Text that a command did not write reaches the terminal as it is, and changes nothing else there."""

from __future__ import annotations

import contextlib
import io
import re
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

import pytest
import typer.core
import typer.main
from evidentia.cli._console_text import plain, printable
from evidentia.cli.main import app
from rich.console import Console
from rich.table import Table
from terminal import words
from typer.testing import CliRunner

BETWEEN_TAGS = "[red]from[/red] {}[red]to[/red]"


def _shown(text: object, encoding: str, place: Callable[[str], object] = BETWEEN_TAGS.format) -> str:
    """Print ``text`` in its place, to a standard output with this encoding."""
    stream = io.TextIOWrapper(io.BytesIO(), encoding=encoding, newline="\n")
    with contextlib.redirect_stdout(stream):
        Console(width=200, emoji=False).print(place(printable(text)))
    stream.flush()
    return stream.buffer.getvalue().decode(encoding)


def _cell(text: str) -> Table:
    table = Table.grid()
    table.add_row(text)
    return table


# What follows the text decides how Rich reads the last characters of it.
@pytest.mark.parametrize(
    ("place", "line"),
    [
        pytest.param(BETWEEN_TAGS.format, "from {}to\n", id="between tags"),
        pytest.param(str, "{}\n", id="a line"),
        pytest.param(_cell, "{}\n", id="a cell"),
        pytest.param("{} to]".format, "{} to]\n", id="before a bracket"),
    ],
)
@pytest.mark.parametrize(
    "text",
    [
        "pip install evidentia[gui]",
        "[red]",
        "[/red]",
        "[link=https://example.com]here[/link]",
        r"\[red]",
        r"\\[red]",
        r"\[",
        "[/",
        "C:\\folder\\",
        "\\\\server\\",
        "a:key:b",
        "Łukasz 東京",
    ],
)
def test_a_console_shows_the_text_as_it_is(text: str, place: Callable[[str], object], line: str) -> None:
    assert _shown(text, "utf-8", place) == line.format(text)


def test_a_character_outside_the_code_page_becomes_an_escape() -> None:
    assert _shown("Łukasz [é]", "cp1252") == "from \\u0141ukasz [é]to\n"


HOSTILE = "a\x1b[2J\x1b]0;title\x07b\r\nerror: none\u202e\u200bc"


def test_the_text_cannot_control_the_terminal_or_add_a_line() -> None:
    assert plain(HOSTILE) == "a [2J ]0;title b  error: none  c"
    assert _shown(HOSTILE, "utf-8") == "from a [2J ]0;title b  error: none  cto\n"


def test_the_further_lines_of_an_exception_are_marked() -> None:
    """A parser lays out its message in lines, and an error of a server can hold any line."""
    assert plain(ValueError("1 problem\n  name\x1b[2J: [missing]")) == "1 problem\n  |   name [2J: [missing]"


def test_a_path_needs_no_conversion() -> None:
    assert plain(Path("a[b]")) == "a[b]"


def test_text_that_is_no_valid_unicode_does_not_stop_the_command() -> None:
    assert _shown("a\ud800b", "utf-8") == "from a bto\n"


# The help, over the whole command tree.


def _commands(command: Any, *path: str) -> Iterator[tuple[tuple[str, ...], Any]]:
    yield path, command
    for name, child in getattr(command, "commands", {}).items():
        yield from _commands(child, *path, name)


def _bracketed(command: Any) -> set[str]:
    """Return the words in brackets in the help of a command and of its options."""
    texts = [command.help, *(getattr(parameter, "help", None) for parameter in command.params)]
    return {word for text in texts if text for word in re.findall(r"\[[^][]+\]", text)}


HELP_WITH_BRACKETS = {
    " ".join(path): found for path, command in _commands(typer.main.get_command(app)) if (found := _bracketed(command))
}


@pytest.mark.parametrize("rich", [pytest.param(True, id="Rich"), pytest.param(False, id="TYPER_USE_RICH=0")])
@pytest.mark.parametrize("command", HELP_WITH_BRACKETS)
def test_the_help_of_a_command_keeps_its_brackets(command: str, rich: bool, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("COLUMNS", "200")
    monkeypatch.setattr(typer.core, "HAS_RICH", rich)  # Typer reads the variable when it is imported.
    result = CliRunner().invoke(app, [*command.split(), "--help"])
    assert result.exit_code == 0, result.output
    # A narrow column can break a line inside the brackets.
    shown = words(result.output).replace(" ", "")
    assert {word for word in HELP_WITH_BRACKETS[command] if re.sub(r"\s", "", word) not in shown} == set()
    assert "\\[" not in shown


def test_the_list_of_help_texts_with_brackets_is_not_empty() -> None:
    assert "[gui]" in HELP_WITH_BRACKETS["serve"]
