"""The exit-code vocabulary is a contract: scripts and CI jobs branch on it."""

from __future__ import annotations

import re
from itertools import takewhile
from pathlib import Path
from typing import Any

import pytest
from evidentia.cli.main import app
from evidentia_core.exit_codes import ExitCode, most_important
from evidentia_core.operations import COMMANDS as OPERATIONS
from evidentia_core.rbac.policy import ACTION_MIN_ROLE
from surface import leaf_commands
from typer.main import get_command

PAGE = Path(__file__).resolve().parents[2] / "docs" / "exit-codes.md"
COMMANDS = "Commands that answer with their exit code"
ROLES = "Commands that can exit 77"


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
    section = re.split(r"\n##+ ", PAGE.read_text(encoding="utf-8").split(f"\n## {heading}\n", 1)[1])[0]
    lines = [line.strip() for line in section.splitlines() if line.startswith("|")]
    rows = [[cell.strip() for cell in line[1:-1].split("|")] for line in lines]
    return [rows[0], *rows[2:]]  # rows[1] is the rule below the header


def _published_commands() -> list[str]:
    """Every command the page names in its table, without the options."""
    _, *rows = _table(COMMANDS)
    names = [name for row in rows for name in re.findall(r"`([^`]+)`", row[0])]
    return [" ".join(takewhile(lambda word: not word.startswith("-"), name.split())) for name in names]


def _looks_like_a_check(path: str, command: Any) -> bool:
    words = {"check", "diff", "doctor", "health", "series", "validate", "verify", "watch"}
    options = [option for param in command.params for option in param.opts]
    return not words.isdisjoint(path.split()[-1].split("-")) or any(
        option.startswith(("--check", "--fail-on-", "--strict")) for option in options
    )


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
    leaves = [path for path, _ in leaf_commands(get_command(app))]
    unknown = [
        name
        for name in _published_commands()
        if not any(leaf == name or leaf.startswith(f"{name} ") for leaf in leaves)
    ]
    assert unknown == []


def test_every_command_that_checks_something_is_in_the_table() -> None:
    # Its name or an option gives a check away. A new one has to choose its
    # codes and get a row, or a CI job cannot know what a failure means.
    checks = {path for path, command in leaf_commands(get_command(app)) if _looks_like_a_check(path, command)}
    assert checks - set(_published_commands()) == set()


def test_the_page_names_every_command_that_a_role_policy_can_refuse() -> None:
    # test_operations.py proves that the commands do what evidentia_core.operations says.
    section = PAGE.read_text(encoding="utf-8").partition(f"\n### {ROLES}\n")[2].partition("\n#")[0]
    before, _, table = section.partition("\n|")
    open_to_all = {name for name, operation in OPERATIONS.items() if operation.action is None}
    assert set(re.findall(r"`([^`]+)`", before)) == open_to_all
    published = {}
    for line in table.splitlines()[2:]:
        if line.startswith("|"):
            role, names = (cell.strip() for cell in line[1:-1].split("|"))
            published[role.strip("`")] = re.findall(r"`([^`]+)`", names)
    listed = [name for names in published.values() for name in names]
    assert len(listed) == len(set(listed))
    assert {role: set(names) for role, names in published.items()} == {
        role.value: {name for name, operation in OPERATIONS.items() if operation.action == action}
        for action, role in ACTION_MIN_ROLE.items()
    }
