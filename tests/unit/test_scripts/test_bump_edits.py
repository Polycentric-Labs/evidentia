"""Tests for scripts/bump_edits.py: the changelog fold, the roadmap step and the lock edit."""

from __future__ import annotations

import re
import sys
from collections import Counter
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(REPO_ROOT / "scripts"))

import bump_edits  # noqa: E402
import release_version as rv  # noqa: E402

# ── The changelog ──────────────────────────────────────────────────────

FROM_A_FINAL = """\
# Changelog

Intro.

## [Unreleased]

### Changed

- **The lock moves.** A long line
  that wraps.

### Security

- An advisory is cleared.

## [0.13.3] - 2026-12-01

### Fixed

- An older fix.

[0.1.0]: https://example.com/v0.1.0
"""

FROM_A_CANDIDATE = """\
# Changelog

## [Unreleased]

A sentence about the second candidate.

### Added

- A new option.

### Changed

- A second change.

### Notes

- A note.

## [0.14.0rc1] - 2027-01-10

**Theme**: *Convergence.* What the release is about.

### Changed

- **The lock moves.** A long line
  that wraps.
  - A nested point.

### Security

- An advisory is cleared.

## [0.13.3] - 2026-12-01

### Fixed

- An older fix.
"""


def fold(text: str, current: str, target: str, date: str = "2027-02-01") -> str:
    return bump_edits.fold_changelog(text, rv.parse(current), rv.parse(target), date)


@pytest.mark.parametrize("target", ["0.14.0rc1", "0.14.0", "0.13.4"])
def test_a_new_block_takes_the_unreleased_text_as_it_is(target: str) -> None:
    assert fold(FROM_A_FINAL, "0.13.3", target) == FROM_A_FINAL.replace(
        "## [Unreleased]\n", f"## [Unreleased]\n\n_No changes yet._\n\n## [{target}] - 2027-02-01\n"
    )


@pytest.mark.parametrize("target", ["0.14.0rc2", "0.14.0"])
def test_the_next_step_renames_the_candidate_block_and_adds_to_it(target: str) -> None:
    assert (
        fold(FROM_A_CANDIDATE, "0.14.0rc1", target)
        == f"""\
# Changelog

## [Unreleased]

_No changes yet._

## [{target}] - 2027-02-01

**Theme**: *Convergence.* What the release is about.

A sentence about the second candidate.

### Added

- A new option.

### Changed

- **The lock moves.** A long line
  that wraps.
  - A nested point.
- A second change.

### Security

- An advisory is cleared.

### Notes

- A note.

## [0.13.3] - 2026-12-01

### Fixed

- An older fix.
"""
    )


def test_a_final_with_nothing_new_only_renames_the_block() -> None:
    start = FROM_A_CANDIDATE.index("A sentence about")
    end = FROM_A_CANDIDATE.index("## [0.14.0rc1]")
    quiet = f"{FROM_A_CANDIDATE[:start]}_No changes yet._\n\n{FROM_A_CANDIDATE[end:]}"
    assert fold(quiet, "0.14.0rc1", "0.14.0") == quiet.replace("[0.14.0rc1] - 2027-01-10", "[0.14.0] - 2027-02-01")


def test_folding_loses_and_repeats_nothing() -> None:
    before = Counter(line for line in FROM_A_CANDIDATE.splitlines() if line.strip())
    after = Counter(line for line in fold(FROM_A_CANDIDATE, "0.14.0rc1", "0.14.0rc2").splitlines() if line.strip())
    assert before - after == Counter(["## [0.14.0rc1] - 2027-01-10", "### Changed"])
    assert after - before == Counter(["## [0.14.0rc2] - 2027-02-01", "_No changes yet._"])


def test_a_heading_inside_a_code_block_is_text() -> None:
    fenced = "```yaml\n### Added\nkey: value\n```"
    text = FROM_A_CANDIDATE.replace("- A second change.", f"- A second change.\n\n{fenced}")
    folded = fold(text, "0.14.0rc1", "0.14.0rc2")
    assert f"- A second change.\n\n{fenced}\n\n### Security" in folded


@pytest.mark.parametrize(
    "placeholder", ["", "_No changes yet._", "_No changes yet on the v0.13.4 development branch._"]
)
def test_a_new_block_needs_release_notes(placeholder: str) -> None:
    start, end = FROM_A_FINAL.index("### Changed"), FROM_A_FINAL.index("## [0.13.3]")
    empty = f"{FROM_A_FINAL[:start]}{placeholder}\n\n{FROM_A_FINAL[end:]}"
    with pytest.raises(ValueError, match=r"nothing under ## \[Unreleased\].*release notes for 0\.14\.0rc1"):
        fold(empty, "0.13.3", "0.14.0rc1")


def test_a_leftover_placeholder_does_not_reach_the_release() -> None:
    text = FROM_A_FINAL.replace("### Changed", "_No changes yet on the v0.13.4 development branch._\n\n### Changed")
    assert fold(text, "0.13.3", "0.14.0rc1") == fold(FROM_A_FINAL, "0.13.3", "0.14.0rc1")


def test_fold_needs_an_unreleased_heading() -> None:
    with pytest.raises(ValueError, match=r"no ## \[Unreleased\] heading"):
        fold(FROM_A_FINAL.replace("## [Unreleased]", "## Unreleased"), "0.13.3", "0.14.0rc1")


@pytest.mark.parametrize(
    ("text", "current", "target", "found"),
    [
        (FROM_A_CANDIDATE, "0.14.0rc2", "0.14.0rc3", "0.14.0rc1"),
        (FROM_A_FINAL, "0.13.4", "0.14.0rc1", "0.13.3"),
    ],
)
def test_the_newest_block_has_to_be_the_current_build(text: str, current: str, target: str, found: str) -> None:
    expected = (
        rf"below ## \[Unreleased\].*## \[{re.escape(current)}\], the current build.*finds ## \[{re.escape(found)}\]"
    )
    with pytest.raises(ValueError, match=expected):
        fold(text, current, target)


# ── The roadmap ────────────────────────────────────────────────────────

ROADMAP = """\
# Roadmap

## v1.0 - Compliance shipped + stability - RESERVED

Plan: [`v1.0-prep-plan.md`](releases/plans/v1.0-prep-plan.md).

### v1.1+ - Later - RESERVED (added 2026-05-24)

## v0.15 - The next one - RESERVED

Plan: [`v0.15-plan.md`](releases/plans/v0.15-plan.md).

## v0.14 - Convergence - PLANNED

Plan: [`v0.14-plan.md`](releases/plans/v0.14-plan.md).

## v0.13 - The shared spine - SHIPPED

### v0.13.3 - A rebuild - SHIPPED (tagged 2026-12-01)

## v0.10.x - Integrations - SHIPPED
"""


def advance(text: str, released: str) -> str:
    return bump_edits.advance_roadmap(text, rv.parse(released))


def test_the_released_cycle_is_shipped_and_the_next_one_planned() -> None:
    assert advance(ROADMAP, "0.14.0") == ROADMAP.replace(
        "## v0.14 - Convergence - PLANNED", "## v0.14 - Convergence - SHIPPED"
    ).replace("## v0.15 - The next one - RESERVED", "## v0.15 - The next one - PLANNED")


def test_a_heading_may_carry_the_whole_version_and_a_remark() -> None:
    text = ROADMAP.replace("## v0.14 - Convergence - PLANNED", "## v0.14.0 - Was PLANNED late - PLANNED (Q1)")
    assert "## v0.14.0 - Was PLANNED late - SHIPPED (Q1)\n" in advance(text, "0.14.0")


@pytest.mark.parametrize(
    ("old", "new", "expected"),
    [
        ("## v0.14 - Convergence - PLANNED", "## v0.14 - Convergence", r"no ## heading for v0\.14.*- PLANNED`"),
        (
            "## v0.14 - Convergence - PLANNED",
            "## v0.14 - Convergence - RESERVED",
            r"line 13: v0\.14 is RESERVED.*has to be PLANNED",
        ),
        (
            "## v0.14 - Convergence - PLANNED",
            "## v0.14 - Convergence - SHIPPED",
            r"line 13: v0\.14 is SHIPPED.*has to be PLANNED",
        ),
    ],
)
def test_the_roadmap_step_says_what_is_wrong_with_the_released_cycle(old: str, new: str, expected: str) -> None:
    with pytest.raises(ValueError, match=expected):
        advance(ROADMAP.replace(old, new), "0.14.0")


def test_the_roadmap_step_needs_a_reserved_cycle_to_open() -> None:
    planned = ROADMAP.replace("stability - RESERVED", "stability - PLANNED")
    with pytest.raises(ValueError, match=r"no RESERVED ## heading above v1\.0.*releases/plans/v<X\.Y>-plan\.md"):
        advance(planned, "1.0.0")


# ── The lock ───────────────────────────────────────────────────────────

LOCK = """\
version = 1

[[package]]
name = "botocore"
version = "0.13.3"
source = { registry = "https://pypi.org/simple" }

[[package]]
name = "evidentia-ai"
version = "0.13.3"
source = { editable = "packages/evidentia-ai" }
dependencies = [
    { name = "evidentia-core" },
]

[[package]]
name = "evidentia-core"
version = "0.13.3"
source = { editable = "packages/evidentia-core" }
"""


def test_the_lock_moves_only_the_workspace_members() -> None:
    members = ["evidentia-ai", "evidentia-core"]
    moved = bump_edits.bump_lock(LOCK, members, rv.parse("0.13.3"), rv.parse("0.14.0rc1"))
    changed = [(a, b) for a, b in zip(LOCK.splitlines(), moved.splitlines(), strict=True) if a != b]
    assert changed == [('version = "0.13.3"', 'version = "0.14.0rc1"')] * 2
    assert 'name = "botocore"\nversion = "0.13.3"' in moved


@pytest.mark.parametrize(("member", "current"), [("evidentia-api", "0.13.3"), ("evidentia-core", "0.13.2")])
def test_a_stale_lock_stops_the_bump(member: str, current: str) -> None:
    with pytest.raises(ValueError, match=rf"uv\.lock does not have {member} at {current}.*uv lock"):
        bump_edits.bump_lock(LOCK, [member], rv.parse(current), rv.parse("0.14.0rc1"))
