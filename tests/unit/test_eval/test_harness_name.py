"""Every page writes out DFAH the way the paper behind it does.

A review corrected the name once, and a later page brought the wrong form back.
"""

from __future__ import annotations

import re
import subprocess
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]

#: arXiv 2601.15322
NAME = "Determinism-Faithfulness Assurance Harness"

#: Capital letters make it a name. "determinism + faithfulness harness" only describes the thing.
_WRITTEN_OUT = re.compile(r"\bD\w+(?:-| \+ | and )Faithfulness(?: \w+)* Harness\b")

#: Records of a past state.
_HISTORY = ("CHANGELOG.md", "docs/releases/", "docs/wiki/6-project/changelog.md")


def test_every_page_writes_out_the_name_of_the_paper() -> None:
    listing = subprocess.run(
        ["git", "ls-files", "-z", "*.md", "*.py", "*.toml"],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        encoding="utf-8",
        check=True,
    ).stdout
    found: dict[str, set[str]] = {}
    for name in filter(None, listing.split("\0")):
        path = REPO_ROOT / name
        if name.startswith(_HISTORY) or not path.is_file():
            continue
        # A name can continue on the next line, in a block quote and in a comment as well.
        text = re.sub(r"[\s>#*]+", " ", path.read_text(encoding="utf-8"))
        if names := set(_WRITTEN_OUT.findall(text)):
            found[name] = names

    # PyPI shows the description and the README of the package.
    assert {"packages/evidentia-eval/pyproject.toml", "packages/evidentia-eval/README.md"} <= found.keys()
    wrong = {name: sorted(names - {NAME}) for name, names in found.items() if names != {NAME}}
    assert not wrong
