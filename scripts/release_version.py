"""What an Evidentia version looks like: the one definition that every script under scripts/ uses.

A version is ``X.Y.Z`` for a final release or ``X.Y.ZrcN`` for a release candidate, with N from
1 and no leading zeros. That is the PEP 440 spelling, and the tag is the same text behind a
``v``.

Two versions matter at any moment. The *current build* is the version in evidentia-core's
pyproject.toml. The *latest final release* is the newest final block in CHANGELOG.md. They
differ only while a candidate is out.

Standard library only: CI runs some of the importing scripts on a bare interpreter.
"""

from __future__ import annotations

import re
import tomllib
from typing import NamedTuple

# Fragments, to build patterns from.
NUMBER = r"(?:0|[1-9][0-9]*)"
CANDIDATE = r"rc[1-9][0-9]*"
FINAL = rf"{NUMBER}\.{NUMBER}\.{NUMBER}"
VERSION = rf"{FINAL}(?:{CANDIDATE})?"
# Two hot fixes of May 2026 carry a fourth number (0.7.7.1 and 0.8.3.1). The changelog still
# lists them; ``parse`` does not accept the form, so no new one can be cut.
RELEASED = rf"{FINAL}(?:\.{NUMBER})?"
# A roadmap heading may also name a cycle: ``0.14``, ``0.10.x`` or ``1.1+``.
ROADMAP = rf"{NUMBER}\.{NUMBER}(?:\.(?:{NUMBER}|x))?\+?"

# The words that PEP 440 lets follow the numbers, in every spelling. Only ``rcN`` is ours, but a scan
# has to know the others too, or v1.0.0-rc.1 passes for 1.0.0.
SUFFIX = r"[-._]?(?i:alpha|beta|preview|pre|post|rev|dev|rc|[abcr])(?:[-._]?[0-9]+)?(?!\w)"

# A project version in arbitrary text, with or without the ``v``. The range, 0.7 to 0.99 and 1.0
# to 1.99, keeps nearly every third-party version out. Beyond it this pattern sees nothing, which
# is why its users ask ``in_scan_range`` about the version they expect to find.
LITERAL_RE = re.compile(
    r"(?<![\w.])(?P<v>v?)"
    rf"(?P<version>(?:0\.(?:[7-9]|[1-9][0-9])|1\.[0-9]{{1,2}})\.[0-9]+(?:\.[0-9]+)?(?:{SUFFIX})*)"
    r"(?!\w)"
)

# For ``git describe --exclude``.
CANDIDATE_TAGS = "v*rc*"

_VERSION_RE = re.compile(
    rf"(?P<major>{NUMBER})\.(?P<minor>{NUMBER})\.(?P<patch>{NUMBER})(?:rc(?P<candidate>[1-9][0-9]*))?"
)
_BLOCK_RE = re.compile(
    rf"^## \[(?P<version>{VERSION}|{RELEASED})\](?: - (?P<date>[0-9]{{4}}-[0-9]{{2}}-[0-9]{{2}})[ \t]*$)?",
    re.MULTILINE,
)


class Version(NamedTuple):
    """A parsed version. Tuple order is release order: a candidate sorts before its final release."""

    major: int
    minor: int
    patch: int
    final: bool = True
    candidate: int = 0

    def __str__(self) -> str:
        text = f"{self.major}.{self.minor}.{self.patch}"
        return text if self.final else f"{text}rc{self.candidate}"

    @property
    def is_prerelease(self) -> bool:
        return not self.final

    @property
    def tag(self) -> str:
        return f"v{self}"

    @property
    def release(self) -> Version:
        """The final release this is, or is a candidate for."""
        return Version(self.major, self.minor, self.patch)

    @property
    def cycle(self) -> str:
        return f"{self.major}.{self.minor}"

    @property
    def next_minor(self) -> Version:
        return Version(self.major, self.minor + 1, 0)


def parse(text: str) -> Version:
    """Read ``X.Y.Z`` or ``X.Y.ZrcN``. Any other spelling raises ValueError."""
    match = _VERSION_RE.fullmatch(text)
    if match is None:
        raise ValueError(
            f"{text!r} is not a version: write X.Y.Z, or X.Y.ZrcN with N from 1 for a release candidate "
            f"(1.0.0rc1, not 1.0.0-rc.1)"
        )
    candidate = match["candidate"]
    return Version(
        int(match["major"]), int(match["minor"]), int(match["patch"]), candidate is None, int(candidate or 0)
    )


def successors(current: Version) -> tuple[Version, ...]:
    """Every version that can follow ``current`` without skipping a number."""
    if current.is_prerelease:
        return (current._replace(candidate=current.candidate + 1), current.release)
    finals = (
        current._replace(patch=current.patch + 1),
        current.next_minor,
        Version(current.major + 1, 0, 0),
    )
    return tuple(version for final in finals for version in (final._replace(final=False, candidate=1), final))


def same_cycle(version: Version) -> str:
    """A pattern for every version of this X.Y: finals, candidates and the two hot fixes."""
    return rf"{version.major}\.{version.minor}\.{NUMBER}(?:{CANDIDATE}|\.{NUMBER})?"


def in_scan_range(version: Version) -> bool:
    """Whether ``LITERAL_RE`` can see ``version`` at all."""
    return LITERAL_RE.fullmatch(str(version)) is not None


def current_build(pyproject_text: str) -> Version:
    """The version in the ``[project]`` table of a pyproject.toml."""
    version = tomllib.loads(pyproject_text).get("project", {}).get("version")
    if not isinstance(version, str):
        raise ValueError("no [project] version field")
    return parse(version)


def block_versions(changelog_text: str) -> list[str]:
    """The version of every release block in a changelog, newest first."""
    return [match["version"] for match in _BLOCK_RE.finditer(changelog_text)]


def block_date(changelog_text: str, version: str) -> str | None:
    """The date in the heading of a version's block, or None without such a heading."""
    return next((match["date"] for match in _BLOCK_RE.finditer(changelog_text) if match["version"] == version), None)


def stray_headings(changelog_text: str) -> list[str]:
    """Every ``## [`` heading that is neither ``[Unreleased]`` nor a release with its date.

    Each one ends the block above it, so the text below it is on no release page. The list stops at
    the latest final release, because the headings from before this grammar are further down.
    """
    stray = []
    for heading in re.findall(r"^## \[.*", changelog_text, re.MULTILINE):
        block = _BLOCK_RE.match(heading)
        if not (block and block["date"]) and heading.rstrip() != "## [Unreleased]":
            stray.append(heading)
        if block and "rc" not in block["version"]:
            break
    return stray


def latest_final(changelog_text: str) -> Version:
    """The newest final release in a changelog."""
    for version in block_versions(changelog_text):
        if "rc" not in version:
            return parse(version)
    raise ValueError("no final release block (## [X.Y.Z] - date) in the changelog")
