"""The edits of a version bump that need more than a pattern: changelog, roadmap and uv.lock.

Each function takes the text of a file and returns the new text. When it cannot make its edit it
raises ValueError and says what to change first. ``bump_version.py`` runs all of them before it
writes anything, so a problem in one file leaves every file as it was.
"""

from __future__ import annotations

import re
import sys
from collections.abc import Iterable
from pathlib import Path

# The checks also load these scripts by path, which leaves scripts/ off the import path.
sys.path.insert(0, str(Path(__file__).resolve().parent))
import check_roadmap_currency
from release_version import Version

NO_CHANGES = "_No changes yet._"
_NO_CHANGES_RE = re.compile(r"^_No changes yet\b.*_$\n?", re.MULTILINE)

# The order in which Keep a Changelog lists its sections.
_SECTION_ORDER = ("Added", "Changed", "Deprecated", "Removed", "Fixed", "Security")


def fold_changelog(text: str, current: Version, target: Version, date: str) -> str:
    """Move what is under Unreleased into the one block that ``target`` has.

    A final release or its first candidate opens the block. While candidates are out, the next
    version renames that block, gives it the new date and adds to its sections.
    """
    unreleased = re.search(r"^## \[Unreleased\][^\n]*\n", text, re.MULTILINE)
    if unreleased is None:
        raise ValueError("CHANGELOG.md has no ## [Unreleased] heading; add it above the newest release block")
    below = _next_block(text, unreleased.end())
    newest = re.compile(rf"## \[{re.escape(str(current))}\][^\n]*\n").match(text, below)
    if newest is None:
        raise ValueError(
            f"the first block below ## [Unreleased] in CHANGELOG.md has to be ## [{current}], the current build, "
            f"but the bump finds {text[below:].partition(chr(10))[0] or 'none'}"
        )
    notes = _NO_CHANGES_RE.sub("", text[unreleased.end() : below]).strip("\n")
    head = f"{text[: unreleased.end()]}\n{NO_CHANGES}\n\n## [{target}] - {date}\n"

    if not current.is_prerelease:
        if not _sections(notes):
            raise ValueError(
                f"CHANGELOG.md has nothing under ## [Unreleased]; write the release notes for {target} there first"
            )
        return f"{head}\n{notes}\n\n{text[below:]}"

    end = _next_block(text, newest.end())
    block = text[newest.end() : end]
    if _sections(notes):
        block = f"\n{_merge(block, notes)}\n\n"
    return f"{head}{block}{text[end:]}"


def _next_block(text: str, after: int) -> int:
    """Where the next release block starts, or the end of the text."""
    # The search starts at the newline that ends the heading, for a block without any text.
    found = text.find("\n## [", after - 1)
    return len(text) if found < 0 else found + 1


def _sections(notes: str) -> dict[str, str]:
    """The text under each ### heading, in order. Text above the first one has the title ''."""
    collected: dict[str, list[str]] = {"": []}
    lines = collected[""]
    in_code = False
    for line in notes.splitlines():
        in_code ^= line.lstrip().startswith("```")
        if line.startswith("### ") and not in_code:
            lines = collected.setdefault(line.removeprefix("### ").strip(), [])
        else:
            lines.append(line)
    bodies = {title: "\n".join(body).strip("\n") for title, body in collected.items()}
    return {title: body for title, body in bodies.items() if body}


def _merge(block: str, notes: str) -> str:
    """Add ``notes`` to the text of a block, each section to the section of the same name."""

    def rank(title: str) -> int:
        if not title:
            return -1
        return _SECTION_ORDER.index(title) if title in _SECTION_ORDER else len(_SECTION_ORDER)

    merged = list(_sections(block).items())
    for title, added in _sections(notes).items():
        titles = [t for t, _ in merged]
        if title in titles:
            i = titles.index(title)
            body = merged[i][1]
            both_lists = body.startswith("- ") and added.startswith("- ")
            merged[i] = (title, f"{body}\n{added}" if both_lists else f"{body}\n\n{added}")
        else:
            later = [i for i, t in enumerate(titles) if rank(title) < rank(t)]
            merged.insert(later[0] if later else len(merged), (title, added))
    return "\n\n".join(f"### {title}\n\n{body}" if title else body for title, body in merged)


def advance_roadmap(text: str, released: Version) -> str:
    """Mark the cycle that ``released`` completes SHIPPED, and the next RESERVED one PLANNED.

    Only the two status words change. ``check_roadmap_currency.py`` judges the result, which
    includes the plan that the newly opened cycle has to link.
    """
    headings = [h for h in check_roadmap_currency.parse_roadmap(text)[0] if h.level == 2]

    def number(heading: check_roadmap_currency.Heading) -> tuple[int, ...]:
        return tuple(int(part) for part in heading.cycle.split("."))

    own = [h for h in headings if h.cycle == released.cycle and (h.is_umbrella or h.version == str(released))]
    if not own:
        raise ValueError(
            f"docs/ROADMAP.md has no ## heading for v{released.cycle} with a status word; add "
            f"`## v{released.cycle} - <theme> - PLANNED`"
        )
    if own[0].status != "PLANNED":
        raise ValueError(
            f"docs/ROADMAP.md line {own[0].line_no}: v{released.cycle} is {own[0].status}, but the cycle that a "
            f"final release completes has to be PLANNED; correct its status word first"
        )
    waiting = [h for h in headings if h.status == "RESERVED" and number(h) > (released.major, released.minor)]
    if not waiting:
        raise ValueError(
            f"docs/ROADMAP.md has no RESERVED ## heading above v{released.cycle}, so there is no cycle to open "
            f"next; add `## v<X.Y> - <theme> - RESERVED` with a link to releases/plans/v<X.Y>-plan.md, and that plan"
        )

    lines = text.splitlines(keepends=True)
    for heading, status in ((own[0], "SHIPPED"), (min(waiting, key=number), "PLANNED")):
        before, _, after = lines[heading.line_no - 1].rpartition(heading.status)
        lines[heading.line_no - 1] = f"{before}{status}{after}"
    return "".join(lines)


def bump_lock(text: str, members: Iterable[str], current: Version, target: Version) -> str:
    """Move the version of every workspace member in uv.lock, the way ``uv lock`` would."""
    for member in members:
        text, n = re.subn(
            rf'^(name = "{re.escape(member)}"\nversion = "){re.escape(str(current))}"$',
            rf'\g<1>{target}"',
            text,
            flags=re.MULTILINE,
        )
        if n != 1:
            raise ValueError(
                f"uv.lock does not have {member} at {current}; run `uv lock`, commit the result and start again"
            )
    return text
