#!/usr/bin/env python3
"""Extract a single ``[X.Y.Z]`` block from CHANGELOG.md.

v0.7.13 P2.2.1 deliverable. Wired into ``.github/workflows/release.yml``
so every release auto-populates its GitHub Release body with the
substantive CHANGELOG content + canonical PEP 740 verify stanza,
preventing the v0.7.5–v0.7.12 stub-body gap from recurring.

Usage:

    python scripts/extract_changelog_block.py 0.7.13

Reads ``CHANGELOG.md`` from the repo root, locates the
``## [0.7.13] - <date>`` heading, captures every line until the
next ``## [`` heading (or EOF), strips the heading line itself,
and prints the captured block to stdout.

A block that is too long for a release page is shortened: the introduction and the Security
section stay as they are, and each other entry keeps its headline.

Exit codes:
- 0: block found + emitted
- 1: no matching block found, or a block that is too long even when it
  is shortened (release.yml fails fast; surfaces as a CI failure rather
  than silently shipping a stub body)
- 2: CLI usage error

Self-test: see ``tests/unit/test_extract_changelog_block.py`` —
the test exercises every shipped release block (v0.7.0 → v0.7.12)
+ the [Unreleased] block + a synthetic edge-case block.
"""

from __future__ import annotations

import re
import sys
from pathlib import Path

# GitHub takes at most 125,000 characters for the text of a release. The action that creates the page
# cuts a longer text off at the end, where the security notes and the commands to verify the release
# stand. The rest is room for what release.yml adds: the image, the kit and the note of a candidate.
MAX_CHARS = 115_000


def extract_block(changelog_text: str, version: str) -> str | None:
    """Return the lines between ``## [<version>]`` and the next
    ``## [`` heading, exclusive of both heading lines.

    The function is whitespace-strict on the leading ``## [`` so
    the YAML changelog convention's dash bullets (``- ``) inside
    blocks aren't confused for section starts.
    """
    # Match `## [X.Y.Z]` allowing optional `- YYYY-MM-DD` suffix.
    # Anchor at line-start; VERSION must be exact (literal, escaped).
    start_pattern = re.compile(
        rf"^## \[{re.escape(version)}\][ \-].*$",
        re.MULTILINE,
    )
    next_heading_pattern = re.compile(r"^## \[", re.MULTILINE)

    start_match = start_pattern.search(changelog_text)
    if start_match is None:
        return None

    # Block content starts immediately after the heading's newline.
    block_start = start_match.end()
    # Skip the newline after the heading line itself.
    if block_start < len(changelog_text) and changelog_text[block_start] == "\n":
        block_start += 1

    # Find the next `## [` heading after our block-start position.
    next_match = next_heading_pattern.search(changelog_text, pos=block_start)
    block_end = next_match.start() if next_match else len(changelog_text)

    block = changelog_text[block_start:block_end].rstrip()
    return block if block.strip() else None


def _headline(entry: str) -> str:
    """Return the bold beginning of an entry on one line, or its first sentence if it has none."""
    text = " ".join(entry.split())
    bold = re.match(r"- \*\*.+?\*\*(?= |$)", text)
    return bold[0] if bold else re.split(r"(?<=[.!?]) ", text, maxsplit=1)[0]


def shorten(version: str, block: str) -> str:
    """Reduce each entry outside the introduction and the Security section to its headline."""
    introduction, *sections = re.split(r"^(?=### )", block, flags=re.MULTILINE)
    note = (
        "This page has the headline of each entry, and the Security section in full. The other entries are in\n"
        f"[CHANGELOG.md](https://github.com/Polycentric-Labs/evidentia/blob/v{version}/CHANGELOG.md).\n\n"
    )
    short = []
    for section in sections:
        heading, _, entries = section.partition("\n")
        if heading.strip() != "### Security":
            lines = [_headline(entry) for entry in re.split(r"^(?=- )", entries, flags=re.MULTILINE) if entry.strip()]
            section = f"{heading}\n\n" + "\n".join(lines) + "\n\n"
        short.append(section)
    return introduction + note + "".join(short)


def render_release_body(version: str, block: str) -> str:
    """Return the text of the release page, shortened if the whole block does not fit."""
    body = _render(version, block)
    if len(body) > MAX_CHARS:
        body = _render(version, shorten(version, block))
    if len(body) > MAX_CHARS:
        raise ValueError(
            f"the release page of {version} would have {len(body)} characters, and at most {MAX_CHARS} fit; "
            "shorten its Security section or its introduction in CHANGELOG.md"
        )
    return body


def _render(version: str, block: str) -> str:
    """Wrap the CHANGELOG block in a release-body template with
    PEP 740 wheel verification stanza.

    The container-image stanza is appended downstream by
    ``publish-container`` (release.yml line 358) via
    ``softprops/action-gh-release@... append_body: true``, so we
    only emit the wheels half here.
    """
    return f"""## Highlights

{block}

---

### Verify the wheels (PEP 740 publish attestations)

Every wheel uploaded to PyPI from this release carries a
Sigstore-signed PEP 740 publish attestation. Verify locally:

```bash
pip install pypi-attestations
pypi-attestations verify pypi \\
  --repository https://github.com/Polycentric-Labs/evidentia \\
  "pypi:evidentia-{version}-py3-none-any.whl"
```

Verification confirms the wheel was built + published from
``polycentric-labs/evidentia/release.yml@refs/tags/v{version}``
under GitHub Actions OIDC — i.e., a malicious mirror cannot
serve a tampered wheel without the verification failing.

See [docs/sigstore-quickstart.md](https://github.com/polycentric-labs/evidentia/blob/main/docs/sigstore-quickstart.md)
for the full verification narrative + supply-chain framing.

### CHANGELOG

Full changelog (every release): [CHANGELOG.md](https://github.com/polycentric-labs/evidentia/blob/v{version}/CHANGELOG.md)
"""


def main() -> int:
    if len(sys.argv) < 2:
        print(
            "usage: extract_changelog_block.py <version> [--changelog PATH]",
            file=sys.stderr,
        )
        return 2

    version = sys.argv[1]
    changelog_arg = "CHANGELOG.md"
    if len(sys.argv) >= 4 and sys.argv[2] == "--changelog":
        changelog_arg = sys.argv[3]

    changelog_path = Path(changelog_arg).resolve()
    if not changelog_path.is_file():
        print(
            f"error: CHANGELOG file not found at {changelog_path}",
            file=sys.stderr,
        )
        return 1

    text = changelog_path.read_text(encoding="utf-8")
    block = extract_block(text, version)
    if block is None:
        print(
            f"error: no `## [{version}]` block found in {changelog_path}",
            file=sys.stderr,
        )
        return 1

    try:
        body = render_release_body(version, block)
    except ValueError as error:
        print(f"error: {error}", file=sys.stderr)
        return 1
    # Force UTF-8 encoding on stdout so Unicode chars (≈, →, etc.)
    # in CHANGELOG entries survive the Windows cp1252 default
    # encoding. release.yml runs on ubuntu-latest where this is a
    # no-op, but local self-tests on Windows benefit from the
    # explicit reconfigure.
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")
    sys.stdout.write(body)
    return 0


if __name__ == "__main__":
    sys.exit(main())
