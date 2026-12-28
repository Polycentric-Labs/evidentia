"""Published text names no place that only one computer has.

Nobody else can open a file in one person's home folder, a private note, or a file that somebody
keeps in the ignored folder ``.local/``. A page that points there leaves its reader without an
answer, so it has to say what it means instead.
"""

from __future__ import annotations

import re
import subprocess
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]

#: Data from other publishers, and what is generated from checked sources.
_NOT_CHECKED = (
    "packages/evidentia-core/src/evidentia_core/catalogs/data/",
    "packages/evidentia-ui/",
    "tests/",
    # This hook leaves such files out of its scan, so it has to name them.
    "scripts/standing_rule_sweep.sh",
)

#: Records of a past state. They may still name a private note, but no folder with a person's name.
_HISTORY = ("CHANGELOG.md", "docs/releases/", "docs/wiki/6-project/changelog.md")


def _is_live(name: str) -> bool:
    return not name.startswith(_HISTORY)


def _is_page(name: str) -> bool:
    return name.endswith(".md") and _is_live(name)


def _is_code(name: str) -> bool:
    return name.startswith(("packages/", "scripts/")) and name.endswith((".py", ".sh"))


_KINDS = {
    "a home folder": (re.compile(r"[\\/]Users[\\/]+\w"), lambda name: True),
    "the settings or notes of one developer": (
        re.compile(r"~/\.claude\b|\bMEMORY\.md\b|(?<!-)\bmemory (?:note|pointer|entry|entries)\b", re.IGNORECASE),
        _is_live,
    ),
    # The pre-push hook writes its log to .local/hooks/ in every clone.
    "a file in the ignored folder": (re.compile(r"(?<![\w/])\.local/(?!hooks/)\w"), _is_page),
    # CLAUDE.md is ignored as well, so a rule that code cites from it cannot be looked up.
    "a rule from an ignored file": (re.compile(r"\bCLAUDE\.md\b"), _is_code),
}


@pytest.fixture(scope="module")
def published() -> dict[str, list[str]]:
    listing = subprocess.run(
        ["git", "ls-files", "-z"], cwd=REPO_ROOT, capture_output=True, text=True, encoding="utf-8", check=True
    ).stdout
    texts: dict[str, list[str]] = {}
    for name in filter(None, listing.split("\0")):
        if name.startswith(_NOT_CHECKED) or not (REPO_ROOT / name).is_file():
            continue
        try:
            texts[name] = (REPO_ROOT / name).read_text(encoding="utf-8").splitlines()
        except UnicodeDecodeError:  # an image, a font or a key ring
            continue
    return texts


@pytest.mark.parametrize("kind", _KINDS)
def test_no_published_text_names(kind: str, published: dict[str, list[str]]) -> None:
    pattern, applies = _KINDS[kind]
    checked = {name: lines for name, lines in published.items() if applies(name)}
    assert len(checked) > 100

    found = [
        f"{name}:{n}" for name, lines in checked.items() for n, line in enumerate(lines, 1) if pattern.search(line)
    ]
    assert not found, f"these places name {kind}: {found}"
