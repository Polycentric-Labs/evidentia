"""The tasks and debug launches in ``.vscode`` start commands that exist.

``docs/ide-setup.md`` lists them. Only a person who uses the editor starts them, so no other
check notices when a command changes and its entry stays behind.
"""

from __future__ import annotations

import importlib.util
import json
import re
import shlex
from pathlib import Path
from typing import Any

import pytest
import typer
import yaml
from evidentia.cli.main import app

ROOT = Path(__file__).resolve().parents[2]
PAGE = (ROOT / "docs/ide-setup.md").read_text(encoding="utf-8")


def _settings(name: str) -> dict[str, Any]:
    """Read a file of ``.vscode``, where each comment has a line of its own."""
    lines = (ROOT / ".vscode" / name).read_text(encoding="utf-8").splitlines()
    loaded: dict[str, Any] = json.loads("\n".join(line for line in lines if not line.lstrip().startswith("//")))
    return loaded


LAUNCHES = {launch["name"]: launch for launch in _settings("launch.json")["configurations"]}
TASKS = {task["label"]: task["command"] for task in _settings("tasks.json")["tasks"]}


def _parse(args: list[str]) -> None:
    """Let the command line read all of ``args`` and check them, but run nothing."""
    root = typer.main.get_command(app)
    commands: list[Any] = [root]
    while commands:
        command = commands.pop()
        command.callback = None
        commands.extend(getattr(command, "commands", {}).values())
    root.main(args=args, prog_name="evidentia", standalone_mode=False)


def _starts(module: str) -> bool:
    """Say whether ``python -m module`` runs something."""
    spec = importlib.util.find_spec(module)
    if spec is None or spec.origin is None:
        return False
    if spec.submodule_search_locations is not None:
        return importlib.util.find_spec(f"{module}.__main__") is not None
    return 'if __name__ == "__main__":' in Path(spec.origin).read_text(encoding="utf-8")


def _mypy_call(command: str) -> list[str]:
    """Return the arguments of the mypy call in a command line, in alphabetical order."""
    call = re.search(r"\bmypy\b((?:\s+(?!&&)\S+)+)", command.replace("\\\n", " "))
    assert call is not None, command
    return sorted(call.group(1).split())


@pytest.mark.parametrize("name", LAUNCHES)
def test_a_debug_launch_starts_a_command_that_exists(name: str, monkeypatch: pytest.MonkeyPatch) -> None:
    launch = LAUNCHES[name]
    assert _starts(launch["module"])
    if launch["module"].startswith("evidentia"):
        monkeypatch.chdir(ROOT)
        _parse([arg.replace("${input:controlId}", "AC-2") for arg in launch["args"]])


@pytest.mark.parametrize("label", [label for label, command in TASKS.items() if " evidentia " in command])
def test_a_task_starts_a_command_that_exists(label: str, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(ROOT)
    _parse(shlex.split(TASKS[label].partition(" evidentia ")[2]))


def test_the_type_check_tasks_make_the_same_call_as_ci() -> None:
    workflow = yaml.safe_load((ROOT / ".github/workflows/test.yml").read_text(encoding="utf-8"))
    in_ci = [step["run"] for step in workflow["jobs"]["typecheck"]["steps"] if step.get("name") == "Run mypy"]
    calls = [_mypy_call(command) for command in TASKS.values() if re.search(r"\bmypy\b", command)]
    assert len(calls) == 2
    assert all(call == _mypy_call(in_ci[0]) for call in calls)


def test_the_page_lists_every_task_and_every_launch() -> None:
    lists = PAGE.partition("## Defined tasks")[2].partition("## Pre-commit hooks")[0]
    assert set(re.findall(r"\*\*`([^`]+)`\*\*", lists)) == set(TASKS) | set(LAUNCHES)


def test_nothing_uses_the_type_check_settings_that_the_editor_dropped() -> None:
    """The mypy extension reads ``mypy-type-checker.*``. ``python.linting.*`` is gone."""
    assert not [key for key in _settings("settings.json") if key.startswith("python.linting.")]
    assert "python.linting." not in PAGE
