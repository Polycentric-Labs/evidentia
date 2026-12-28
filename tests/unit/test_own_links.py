"""A link into this repository leads to a file that exists.

``scripts/check_docs_health.py`` checks the relative links in Markdown. It skips HTML links and
absolute ones, so nothing noticed when a file moved and one of those stayed behind.
"""

from __future__ import annotations

import re
import subprocess
from pathlib import Path, PurePosixPath
from posixpath import dirname, join, normpath

REPO_ROOT = Path(__file__).resolve().parents[2]

_ABSOLUTE = re.compile(
    r"https://(?:github\.com/polycentric-labs/evidentia/(?:blob|tree|raw)"
    r"|raw\.githubusercontent\.com/polycentric-labs/evidentia)/main/([^\s\"'`<>()\[\]#?]+)",
    re.IGNORECASE,
)
#: The address of a link or an image, unless it starts with a scheme such as ``https:``.
_HTML = re.compile(r"<(?:a|img|source)\b[^>]*\b(?:href|src|srcset)=\"(?![a-z]+:|#)([^\"#?]+)", re.IGNORECASE)
_CODE_BLOCK = re.compile(r"^( *)(`{3,}).*?^\1\2", re.MULTILINE | re.DOTALL)

#: Records of a past state, and documents of other publishers.
_NOT_CHECKED = (
    "CHANGELOG.md",
    "docs/releases/",
    "docs/wiki/6-project/changelog.md",
    "packages/evidentia-core/src/evidentia_core/catalogs/data/",
)


def _tracked(*patterns: str) -> list[str]:
    listing = subprocess.run(
        ["git", "ls-files", "-z", *patterns],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        encoding="utf-8",
        check=True,
    ).stdout
    return [name for name in listing.split("\0") if name]


def test_a_link_into_this_repository_leads_somewhere() -> None:
    files = set(_tracked())
    existing = files | {str(folder) for name in files for folder in PurePosixPath(name).parents}

    links: list[tuple[str, str]] = []
    for name in _tracked("*.md", "*.yml", "*.yaml", "*.toml", "*.cff"):
        if name.startswith(_NOT_CHECKED) or not (REPO_ROOT / name).is_file():
            continue
        text = (REPO_ROOT / name).read_text(encoding="utf-8")
        links += [(name, target.rstrip(".,;:/")) for target in _ABSOLUTE.findall(text)]
        if name.endswith(".md"):
            prose = _CODE_BLOCK.sub("", text)
            links += [(name, normpath(join(dirname(name), target))) for target in _HTML.findall(prose)]

    assert len(links) > 200
    assert not [link for link in links if link[1] not in existing]
