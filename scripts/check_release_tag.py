#!/usr/bin/env python3
"""Check that a release tag, the package files and the changelog name one version.

    python scripts/check_release_tag.py v1.2.3

release.yml runs this before it builds anything. The tag decides what gets published, the package
files decide what is inside, and the changelog block becomes the text of the Release page. Without
a tag, as in a preflight, the package files are compared with the changelog alone.

Standard library only: the workflow runs it on the runner's own interpreter.
"""

from __future__ import annotations

import argparse
import re
import sys
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

# The same shape that extract_changelog_block.py needs to find the block later.
_BLOCK_RE = re.compile(r"^## \[([^\]]+)\][ -]", re.MULTILINE)


def named_versions(root: Path, tag: str | None = None) -> dict[str, str]:
    """The version that each place names, written as a tag."""
    named = {} if tag is None else {"the tag": tag}
    for path in [root / "pyproject.toml", *sorted(root.glob("packages/*/pyproject.toml"))]:
        project = tomllib.loads(path.read_text(encoding="utf-8"))["project"]
        named[path.relative_to(root).as_posix()] = f"v{project['version']}"
    blocks = _BLOCK_RE.findall((root / "CHANGELOG.md").read_text(encoding="utf-8"))
    released = [block for block in blocks if block != "Unreleased"]
    named["the newest block in CHANGELOG.md"] = f"v{released[0]}" if released else "none"
    return named


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Check that a release names one version everywhere.")
    parser.add_argument("tag", nargs="?", help="the release tag, for example v1.2.3 or v1.2.3rc1")
    named = named_versions(ROOT, parser.parse_args(argv).tag)
    for place, version in named.items():
        print(f"{version}  {place}")
    versions = sorted(set(named.values()))
    if len(versions) == 1:
        return 0
    print(f"::error::A release has one version, and the places above name {', '.join(versions)}")
    return 1


if __name__ == "__main__":
    sys.exit(main())
