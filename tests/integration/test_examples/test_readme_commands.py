"""The commands that the README of the flagship example shows, run in order in a copy of its folder.

The smoke tests next door call the library with frameworks of their own choice, so they
pass while the page or its ``evidentia.yaml`` asks for something that ends in an error.
"""

from __future__ import annotations

import json
import os
import re
import shlex
import shutil
from collections.abc import Iterator
from pathlib import Path
from typing import NamedTuple

import pytest
from evidentia.cli.main import app
from evidentia_ai.explain.cache import get_cache_dir
from evidentia_core.catalogs.registry import FrameworkRegistry
from evidentia_core.gap_store import load_latest_report
from typer.testing import CliRunner

REPO = Path(__file__).resolve().parents[3]
EXAMPLE = REPO / "examples" / "meridian-fintech-v2"

# These ask the model that evidentia.yaml names, which takes a key and the network.
# The test only checks that the command and its options exist.
NEEDS_A_MODEL = {
    'evidentia risk generate --context system-context.yaml --gap-id "<id of the gap>"',
    "evidentia explain control AC-2 --framework nist-800-53-rev5-moderate",
    "evidentia explain control AC-2 --framework nist-800-53-rev5-moderate --format markdown",
    "evidentia explain control AC-2 --framework nist-800-53-rev5-moderate --format json",
    "evidentia explain control AC-2 --framework nist-800-53-rev5-moderate --refresh",
}


class Shown(NamedTuple):
    command: str
    exit_code: int


def _shown(page: str) -> list[Shown]:
    """The commands in the shell blocks, each with the exit code that its comment names, or 0."""
    shown = []
    for block in re.findall(r"^```bash\n(.*?)^```", page, re.MULTILINE | re.DOTALL):
        comment = ""
        for line in block.replace("\\\n", "").splitlines():
            command, *note = re.split(r"(?:^|\s)#", line, maxsplit=1)
            comment += " ".join(note)
            if command.strip():
                named = re.search(r"\bexits (\d+)\b", comment)
                shown.append(Shown(" ".join(command.split()), int(named[1]) if named else 0))
            if command.strip() or not line.strip():
                comment = ""
    return shown


def _store_variables() -> set[str]:
    """The variables that move a store of Evidentia, read from the code so that a new one counts too."""
    texts = (source.read_text(encoding="utf-8") for source in (REPO / "packages").glob("*/src/**/*.py"))
    return {name for text in texts for name in re.findall(r"\bEVIDENTIA_\w+_DIR\b", text)}


@pytest.fixture
def example(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[Path]:
    """A copy of the example as the current folder, with every store of Evidentia below ``tmp_path``."""
    for name in [name for name in os.environ if name.startswith("EVIDENTIA_")]:
        monkeypatch.delenv(name)
    for name in _store_variables():
        monkeypatch.setenv(name, str(tmp_path / "stores" / name))
    # The page clears this cache. It must never be the one of the person who runs the tests.
    assert get_cache_dir().is_relative_to(tmp_path.resolve())
    # A new command that asks the model has to fail here instead of spending somebody's key.
    monkeypatch.delenv("OPENAI_API_KEY", raising=False)
    folder = tmp_path / EXAMPLE.name
    shutil.copytree(EXAMPLE, folder)
    monkeypatch.chdir(folder)
    yield folder
    FrameworkRegistry.reset_instance()


def test_every_command_of_the_page_ends_as_the_page_says(example: Path) -> None:
    page = (example / "README.md").read_text(encoding="utf-8")
    shown = _shown(page)
    # No command outside the blocks that were read, and no entry above for a command that is gone.
    on_the_page = re.findall(r"^\s*(?:\$ )?evidentia ", page, re.MULTILINE)
    assert len(on_the_page) == sum(command.startswith("evidentia ") for command, _ in shown)
    assert {command for command, _ in shown} >= NEEDS_A_MODEL

    wrong = []
    for command, exit_code in shown:
        if command == f"cd examples/{EXAMPLE.name}":
            continue  # The test starts in a copy of this folder.
        # `head` only shortens what a reader sees.
        program, *args = shlex.split(re.sub(r" \| head -\d+$", "", command))
        assert program == "evidentia", f"the test cannot run {command!r}"
        if command in NEEDS_A_MODEL:
            args.append("--help")
        # Every command is a process of its own and reads the catalogs again.
        FrameworkRegistry.reset_instance()
        result = CliRunner().invoke(app, args)
        if result.exit_code != exit_code or isinstance(result.exception, Exception):
            wrong.append(
                f"$ {command}\n{result.output}exit {result.exit_code}, the page says {exit_code} ({result.exception!r})"
            )
    assert not wrong, "\n\n".join(wrong)

    # `risk generate --gap-id` looks in the newest report, and the page takes the ID from this one.
    newest = load_latest_report()
    assert newest is not None
    assert newest.id == json.loads((example / "report-soc2-licensed.json").read_text(encoding="utf-8"))["id"]
