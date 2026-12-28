"""Every command that a docstring, a help text or a message shows exists.

Nothing runs these commands, so one that was renamed, or an option in the wrong place, stays there
until a reader tries it.
"""

from __future__ import annotations

import ast
import re
from collections.abc import Iterator
from pathlib import Path
from typing import Any

from evidentia.cli.main import app
from typer.main import get_command

ROOT = Path(__file__).resolve().parents[2]
ROOT_COMMAND: Any = get_command(app)

#: A command on a line of its own, and one in backticks.
_SHOWN = (re.compile(r"^\s*(?:\$ )?evidentia +(\S.*)$", re.MULTILINE), re.compile(r"`evidentia\s+([^`]+)`"))


def _texts(tree: ast.AST) -> Iterator[str]:
    for node in ast.walk(tree):
        if isinstance(node, ast.JoinedStr):
            yield "".join(str(part.value) if isinstance(part, ast.Constant) else "<value>" for part in node.values)
        elif isinstance(node, ast.Constant) and isinstance(node.value, str):
            yield node.value


def _unknown(shown: str) -> str | None:
    """Return the first word of ``shown`` that the command line does not know."""
    command, value_follows = ROOT_COMMAND, False
    for word in (raw.strip("[](),.;:'\"") for raw in shown.split()):
        if word.startswith("#") or word in {"|", ">", "&&"}:
            return None
        if word.startswith("-"):
            name, _, value = word.partition("=")
            option = next((p for p in command.params if name in (*p.opts, *p.secondary_opts)), None)
            if option is None and name != "--help" and "<" not in name:  # "--<field>" stands for any option
                return name
            value_follows = option is not None and not value and not option.is_flag
        elif value_follows or not hasattr(command, "commands"):
            value_follows = False
        elif word in command.commands:
            command = command.commands[word]
        else:
            # "<verb>", "..." and "show|list" stand for a command.
            return word if re.fullmatch(r"[\w.-]*\w", word) else None
    return None


def test_every_shown_command_exists() -> None:
    read = 0
    wrong = []
    for path in sorted(ROOT.glob("packages/*/src/**/*.py")):
        for text in set(_texts(ast.parse(path.read_text(encoding="utf-8")))):
            for shown in (found for pattern in _SHOWN for found in pattern.findall(text.replace("\\\n", " "))):
                read += 1
                if unknown := _unknown(shown):
                    wrong.append(f"{path.relative_to(ROOT).as_posix()}: {unknown!r} in 'evidentia {shown}'")
    assert read > 200
    assert not wrong, "\n".join(wrong)
