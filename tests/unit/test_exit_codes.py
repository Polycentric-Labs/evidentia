"""The exit-code vocabulary is a contract: scripts and CI jobs branch on it."""

from __future__ import annotations

import re
from collections.abc import Iterator
from itertools import takewhile
from pathlib import Path
from typing import Any

import pytest
from evidentia.cli._rbac import require_role_cli
from evidentia.cli.main import app
from evidentia_core.exit_codes import ExitCode, most_important
from typer.main import get_command

PAGE = Path(__file__).resolve().parents[2] / "docs" / "exit-codes.md"
COMMANDS = "Commands that answer with their exit code"
ROLE_CHECK = require_role_cli("read")(lambda: None).__code__


def test_every_code_keeps_its_published_number() -> None:
    assert {code.name: int(code) for code in ExitCode} == {
        "OK": 0,
        "ERROR": 1,
        "USAGE": 2,
        "GATE_FAILED": 3,
        "INCOMPLETE": 4,
        "NOT_VERIFIED": 5,
        "PERMISSION_DENIED": 77,
    }


def test_codes_stay_clear_of_the_ranges_shells_reserve() -> None:
    # 126 to 165 and 255 carry shell and signal meanings, so a script could
    # not tell ours from "command not found" or "killed".
    assert all(0 <= int(code) <= 125 for code in ExitCode)


@pytest.mark.parametrize(
    ("codes", "expected"),
    [
        ([], ExitCode.OK),
        ([ExitCode.OK, ExitCode.OK], ExitCode.OK),
        ([ExitCode.INCOMPLETE, ExitCode.OK], ExitCode.INCOMPLETE),
        ([ExitCode.NOT_VERIFIED, ExitCode.INCOMPLETE], ExitCode.INCOMPLETE),
        ([ExitCode.INCOMPLETE, ExitCode.GATE_FAILED], ExitCode.GATE_FAILED),
        ([ExitCode.NOT_VERIFIED, ExitCode.GATE_FAILED], ExitCode.GATE_FAILED),
        ([ExitCode.GATE_FAILED, ExitCode.ERROR], ExitCode.ERROR),
        ([ExitCode.ERROR, ExitCode.USAGE], ExitCode.USAGE),
        ([ExitCode.USAGE, ExitCode.PERMISSION_DENIED], ExitCode.PERMISSION_DENIED),
    ],
)
def test_the_most_important_code_wins(codes: list[ExitCode], expected: ExitCode) -> None:
    assert most_important(codes) is expected
    assert most_important(list(reversed(codes))) is expected


def test_every_code_has_a_place_in_the_precedence_order() -> None:
    for code in ExitCode:
        assert most_important([code]) is code


# ---------------------------------------------------------------------------
# docs/exit-codes.md
# ---------------------------------------------------------------------------


def _table(heading: str) -> list[list[str]]:
    """The cells of the table in one section of the page, header first."""
    section = PAGE.read_text(encoding="utf-8").split(f"\n## {heading}\n", 1)[1].split("\n## ", 1)[0]
    lines = [line.strip() for line in section.splitlines() if line.startswith("|")]
    rows = [[cell.strip() for cell in line[1:-1].split("|")] for line in lines]
    return [rows[0], *rows[2:]]  # rows[1] is the rule below the header


def _published_commands() -> list[str]:
    """Every command the page names in its table, without the options."""
    _, *rows = _table(COMMANDS)
    names = [name for row in rows for name in re.findall(r"`([^`]+)`", row[0])]
    return [" ".join(takewhile(lambda word: not word.startswith("-"), name.split())) for name in names]


def _leaf_commands(command: Any, path: tuple[str, ...] = ()) -> Iterator[tuple[str, Any]]:
    children = getattr(command, "commands", None)
    if children is None:
        yield " ".join(path), command
        return
    for name, child in children.items():
        yield from _leaf_commands(child, (*path, name))


def _looks_like_a_check(path: str, command: Any) -> bool:
    words = {"check", "diff", "doctor", "health", "series", "validate", "verify", "watch"}
    options = [option for param in command.params for option in param.opts]
    return not words.isdisjoint(path.split()[-1].split("-")) or any(
        option.startswith(("--check", "--fail-on-", "--strict")) for option in options
    )


def _asks_the_role_policy(command: Any) -> bool:
    # The decorator keeps the name of the command it wraps, but not its code.
    function = command.callback
    while function is not None and getattr(function, "__code__", None) is not ROLE_CHECK:
        function = getattr(function, "__wrapped__", None)
    return function is not None


def test_the_published_table_lists_every_code_by_number_and_name() -> None:
    header, *rows = _table("The codes")
    assert header == ["Code", "Name", "Meaning"]
    assert [(int(code), name.strip("`")) for code, name, _ in rows] == [(int(code), code.name) for code in ExitCode]
    assert all(meaning for _, _, meaning in rows)


def test_the_command_table_uses_published_numbers() -> None:
    header, *rows = _table(COMMANDS)
    assert header[0] == "Command"
    assert {int(number) for number in header[1:]} <= {int(code) for code in ExitCode}
    assert all(len(row) == len(header) for row in rows)


def test_every_command_in_the_table_exists() -> None:
    leaves = [path for path, _ in _leaf_commands(get_command(app))]
    unknown = [
        name
        for name in _published_commands()
        if not any(leaf == name or leaf.startswith(f"{name} ") for leaf in leaves)
    ]
    assert unknown == []


def test_every_command_that_checks_something_is_in_the_table() -> None:
    # Its name or an option gives a check away. A new one has to choose its
    # codes and get a row, or a CI job cannot know what a failure means.
    checks = {path for path, command in _leaf_commands(get_command(app)) if _looks_like_a_check(path, command)}
    assert checks - set(_published_commands()) == set()


def test_the_page_names_every_command_that_a_role_policy_can_refuse() -> None:
    text = PAGE.read_text(encoding="utf-8").partition("\n### Commands that can exit 77\n")[2].partition("\n#")[0]
    can_refuse = {path for path, command in _leaf_commands(get_command(app)) if _asks_the_role_policy(command)}
    assert can_refuse, "no command carries the role check any more, so this test compares nothing"
    assert set(re.findall(r"`([^`]+)`", text)) == can_refuse
