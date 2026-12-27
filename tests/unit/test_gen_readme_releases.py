"""Unit tests for ``scripts/gen_readme_releases.py`` (v0.10.7 E5a).

The generator turns the top-3 dated CHANGELOG blocks into the README
"Recent Releases" section, and (in ``--check`` mode) guards against the
block going stale relative to the project version.

These tests exercise the pure functions against inline fixtures — no
filesystem CHANGELOG/README and no network. The module is imported via
importlib and registered in ``sys.modules`` so its frozen ``@dataclass``
resolves its own ``__module__`` (CPython dataclass machinery requirement).
"""

from __future__ import annotations

import importlib.util
import re
import sys
from pathlib import Path
from typing import Any

import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]
GEN_PATH = REPO_ROOT / "scripts" / "gen_readme_releases.py"


def _load_gen_module() -> Any:
    mod_name = "gen_readme_releases_under_test"
    spec = importlib.util.spec_from_file_location(mod_name, GEN_PATH)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    # Register BEFORE exec so @dataclass(frozen=True) can resolve __module__.
    sys.modules[mod_name] = module
    spec.loader.exec_module(module)
    return module


@pytest.fixture(scope="module")
def gen() -> Any:
    return _load_gen_module()


# A 3-block inline CHANGELOG fixture in the real Evidentia house format,
# plus an [Unreleased] block (must be skipped) and an older 4th block.
CHANGELOG_FIXTURE = """\
# Changelog

## [Unreleased]

_No changes yet on the v9.9.9 development branch._

## [1.2.3] - 2026-06-01

**Theme**: *v1.2.3 — alpha feature + beta hardening (carried over) + hygiene*. Patch bump.

**Release summary**: Some prose here. **100 tests pass.**

### Added

- `evidentia thing do` (Phase 7): does the alpha thing for users. See commit `abc1234`.
- A second additive surface that should be summarized too.

### Fixed

- Some fix that should not lead the summary because Added exists.

## [1.2.2] - 2026-05-20

**Theme**: *v1.2.2 — beta-only theme*. Patch bump.

### Changed

- Changed-only cycle: no Added section, so summary comes from Changed.

## [1.2.1] - 2026-05-10

**Theme**: *v1.2.1 — gamma theme*. Patch bump.

### Added

- The gamma addition.

## [1.2.0] - 2026-05-01

**Theme**: *v1.2.0 — should not appear (4th newest)*. Minor bump.

### Added

- Old addition.
"""


class TestParseChangelogBlocks:
    def test_parses_dated_blocks_newest_first_skipping_unreleased(self, gen: Any) -> None:
        blocks = gen.parse_changelog_blocks(CHANGELOG_FIXTURE)
        versions = [b.version for b in blocks]
        # [Unreleased] is skipped (no date); dated blocks in document order.
        assert versions == ["1.2.3", "1.2.2", "1.2.1", "1.2.0"]
        assert blocks[0].date == "2026-06-01"

    def test_block_body_bounded_by_next_h2(self, gen: Any) -> None:
        blocks = gen.parse_changelog_blocks(CHANGELOG_FIXTURE)
        first = blocks[0]
        # The first block's body must contain its own bullets but NOT the
        # next release's theme.
        assert "alpha thing" in first.body
        assert "beta-only theme" not in first.body


class TestCondenseTheme:
    def test_strips_self_version_prefix(self, gen: Any) -> None:
        blocks = gen.parse_changelog_blocks(CHANGELOG_FIXTURE)
        theme = gen.condense_theme(blocks[0].body, blocks[0].version)
        # Leading "v1.2.3 — " prefix removed.
        assert not theme.startswith("v1.2.3")
        assert theme.startswith("alpha feature")

    def test_caps_clauses_and_drops_trailing_parenthetical(self, gen: Any) -> None:
        # "alpha feature + beta hardening (carried over) + hygiene" -> the
        # per-clause trailing parenthetical is dropped.
        theme = gen.condense_theme(CHANGELOG_FIXTURE.split("## [1.2.3]")[1], "1.2.3")
        assert "(carried over)" not in theme
        assert "beta hardening" in theme


class TestCondenseSummary:
    def test_summary_from_added_section(self, gen: Any) -> None:
        blocks = gen.parse_changelog_blocks(CHANGELOG_FIXTURE)
        summary = gen.condense_summary(blocks[0].body)
        assert "does the alpha thing" in summary
        # "See commit ..." tail stripped.
        assert "See commit" not in summary
        # The "(Phase 7):" label is collapsed (no raw "(Phase 7)").
        assert "(Phase 7)" not in summary

    def test_summary_falls_back_to_changed_when_no_added(self, gen: Any) -> None:
        blocks = gen.parse_changelog_blocks(CHANGELOG_FIXTURE)
        # 1.2.2 has only a Changed section.
        v122 = next(b for b in blocks if b.version == "1.2.2")
        summary = gen.condense_summary(v122.body)
        assert "Changed-only cycle" in summary


class TestRenderBlock:
    def test_three_entries_newest_first(self, gen: Any) -> None:
        blocks = gen.parse_changelog_blocks(CHANGELOG_FIXTURE)
        block = gen.render_block(blocks)
        entries = [ln for ln in block.splitlines() if ln.startswith("**v")]
        assert len(entries) == 3
        assert entries[0].startswith("**v1.2.3 (2026-06-01)**")
        assert entries[1].startswith("**v1.2.2 (2026-05-20)**")
        assert entries[2].startswith("**v1.2.1 (2026-05-10)**")
        # The 4th-newest must NOT appear.
        assert "1.2.0" not in block

    def test_entry_has_theme_and_summary_shape(self, gen: Any) -> None:
        blocks = gen.parse_changelog_blocks(CHANGELOG_FIXTURE)
        entry = gen.render_entry(blocks[0])
        # Shape: **vX.Y.Z (date)** — *theme*. summary.
        assert entry.startswith("**v1.2.3 (2026-06-01)** — *")
        assert entry.rstrip().endswith(".")


class TestSpliceIntoReadme:
    README_FIXTURE = (
        "# Project\n\n"
        "## Documentation\n\n"
        "Some docs.\n\n"
        "## Recent Releases\n\n"
        "**v0.0.1 (2020-01-01)** — *old*. old entry.\n\n"
        "Full release history: [CHANGELOG.md](CHANGELOG.md)\n\n"
        "## License\n\n"
        "MIT.\n"
    )

    def test_replaces_only_the_block(self, gen: Any) -> None:
        new_body = "**v1.2.3 (2026-06-01)** — *new*. new entry."
        updated = gen.splice_into_readme(self.README_FIXTURE, new_body)
        # Old entry gone, new entry present.
        assert "v0.0.1" not in updated
        assert "**v1.2.3 (2026-06-01)** — *new*. new entry." in updated
        # Surrounding sections untouched.
        assert "## Documentation\n\nSome docs." in updated
        assert "## License\n\nMIT." in updated
        # Exactly one blank line after the header (no double blank).
        assert "## Recent Releases\n\n**v1.2.3" in updated
        assert "## Recent Releases\n\n\n" not in updated
        # The 'Full release history:' pointer line is preserved.
        assert "Full release history: [CHANGELOG.md](CHANGELOG.md)" in updated

    def test_missing_header_raises(self, gen: Any) -> None:
        with pytest.raises(ValueError, match="Recent Releases"):
            gen.splice_into_readme("# No section here\n", "x")

    def test_missing_full_history_raises(self, gen: Any) -> None:
        text = "## Recent Releases\n\nsome entry\n\n## License\n"
        with pytest.raises(ValueError, match="Full release history"):
            gen.splice_into_readme(text, "x")


class TestCheckReadmeCurrent:
    def _readme_with_versions(self, versions: list[str]) -> str:
        entries = "\n\n".join(f"**v{v} (2026-01-01)** — *t*. s." for v in versions)
        return f"## Recent Releases\n\n{entries}\n\nFull release history: [CHANGELOG.md](CHANGELOG.md)\n"

    def _changelog_with_versions(self, versions: list[str]) -> str:
        blocks = "\n".join(f"## [{v}] - 2026-01-01\n\n**Theme**: *t*.\n\n### Added\n\n- s.\n" for v in versions)
        return f"# Changelog\n\n## [Unreleased]\n\n{blocks}"

    def test_passes_when_three_entries_newest_matches(self, gen: Any) -> None:
        versions = ["0.10.7", "0.10.6", "0.10.5"]
        changelog = self._changelog_with_versions([*versions, "0.10.4"])
        ok, msg = gen.check_readme_current(self._readme_with_versions(versions), changelog, "0.10.7")
        assert ok, msg

    def test_fails_when_newest_mismatch(self, gen: Any) -> None:
        versions = ["0.10.6", "0.10.5", "0.10.4"]
        readme, changelog = self._readme_with_versions(versions), self._changelog_with_versions(versions)
        ok, msg = gen.check_readme_current(readme, changelog, "0.10.7")
        assert not ok
        assert "0.10.7" in msg

    def test_fails_when_wrong_count(self, gen: Any) -> None:
        versions = ["0.10.7", "0.10.6"]
        readme, changelog = self._readme_with_versions(versions), self._changelog_with_versions(versions)
        ok, msg = gen.check_readme_current(readme, changelog, "0.10.7")
        assert not ok
        assert "expected exactly 3" in msg

    @pytest.mark.parametrize(
        ("old", "new"),
        [
            ("**v0.10.7", "**v0.11.0rc1 (2026-02-01)**. A candidate.\n\n**v0.10.7"),
            ("Full release", "**v0.11.0rc1 (2026-02-01)**. A candidate.\n\nFull release"),
            ("**v0.10.6", "**v0.10.4"),
            ("(2026-01-01)", "(2026-01-02)"),
            ("*t*. s.", "*t*. A better sentence."),
        ],
        ids=["candidate_first", "candidate_last", "another_release", "another_date", "another_text"],
    )
    def test_fails_when_the_list_is_not_the_one_from_the_changelog(self, gen: Any, old: str, new: str) -> None:
        versions = ["0.10.7", "0.10.6", "0.10.5"]
        readme = self._readme_with_versions(versions)
        assert old in readme
        changelog = self._changelog_with_versions(versions)
        ok, msg = gen.check_readme_current(readme.replace(old, new, 1), changelog, "0.10.7")
        assert not ok
        assert "python scripts/gen_readme_releases.py" in msg

    def test_fails_without_the_line_that_ends_the_list(self, gen: Any) -> None:
        versions = ["0.10.7", "0.10.6", "0.10.5"]
        readme = self._readme_with_versions(versions).partition("Full release history:")[0]
        ok, msg = gen.check_readme_current(readme, self._changelog_with_versions(versions), "0.10.7")
        assert not ok
        assert "Full release history:" in msg

    def test_extract_versions(self, gen: Any) -> None:
        readme = self._readme_with_versions(["0.10.7", "0.10.6", "0.10.5"])
        assert gen.extract_readme_block_versions(readme) == [
            "0.10.7",
            "0.10.6",
            "0.10.5",
        ]


class TestCandidates:
    """The list names final releases only, so it stays put while a candidate is out."""

    CHANGELOG = (
        "# Changelog\n\n## [Unreleased]\n\n"
        "## [1.0.0rc2] - 2027-02-03\n\n- A candidate.\n\n"
        "## [0.14.1] - 2027-01-02\n\n- A patch.\n\n"
        "## [0.8.3.1] - 2026-05-06\n\n- A hot fix.\n"
    )

    def test_candidate_blocks_are_skipped(self, gen: Any) -> None:
        assert [b.version for b in gen.parse_changelog_blocks(self.CHANGELOG)] == ["0.14.1", "0.8.3.1"]
        released = self.CHANGELOG.replace("[1.0.0rc2]", "[1.0.0]")
        assert [b.version for b in gen.parse_changelog_blocks(released)] == ["1.0.0", "0.14.1", "0.8.3.1"]

    @pytest.mark.parametrize(
        ("build", "newest"),
        [("1.0.0rc2", "0.14.1"), ("0.14.1", "0.14.1"), ("1.0.0", "1.0.0")],
    )
    def test_newest_entry_is_the_build_or_the_release_before_a_candidate(
        self, gen: Any, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, build: str, newest: str
    ) -> None:
        """At a final build the changelog cannot hide a missing entry."""
        (tmp_path / "CHANGELOG.md").write_text(self.CHANGELOG, encoding="utf-8")
        (tmp_path / "pyproject.toml").write_text(f'[project]\nversion = "{build}"\n', encoding="utf-8")
        monkeypatch.setattr(gen, "CHANGELOG_PATH", tmp_path / "CHANGELOG.md")
        monkeypatch.setattr(gen, "CORE_PYPROJECT_PATH", tmp_path / "pyproject.toml")
        assert gen.newest_release() == newest

    @pytest.mark.parametrize(
        "prefix",
        [
            "",
            "v1.0.0 - ",
            "1.0.0: ",
            "v1.0.0rc1 - ",
            "v1.0.0rc12 \N{EM DASH} ",
            "1.0.0rc2 -",
            "v1.0.0rc1: ",
            "v1.0.0-rc.1 - ",
            "v1.0.0-rc1: ",
            "1.0.0RC2 \N{EN DASH} ",
        ],
    )
    def test_the_entry_of_a_final_release_does_not_name_its_candidate(self, gen: Any, prefix: str) -> None:
        """The final release keeps the theme that was written for its first candidate."""
        block = f"## [1.0.0] - 2027-03-04\n\n**Theme**: *{prefix}Faster checks*.\n\n### Added\n\n- A collector.\n"
        entry = gen.render_block(gen.parse_changelog_blocks(block))
        assert entry.startswith("**v1.0.0 (2027-03-04)**")
        assert entry.endswith(" *Faster checks*. A collector.")

    def test_a_theme_about_another_version_is_left_alone(self, gen: Any) -> None:
        for theme in (
            "v0.14.1 - Its follow-up",
            "v1.0.0rc1 and what came after it",
            "v1.0.0-rc.1 and what came after it",
            "v1.0.0.1 - A hot fix",
        ):
            assert gen.condense_theme(f"**Theme**: *{theme}*.", "1.0.0") == theme

    @pytest.mark.parametrize(
        ("theme", "bullet", "named"),
        [
            ("v1.0.0rc1 Faster checks", "A collector", "v1.0.0rc1"),
            ("v1.0.0rc1. Faster checks", "A collector", "v1.0.0rc1"),
            ("v1.0.0rc1, Faster checks", "A collector", "v1.0.0rc1"),
            ("v1.0.0rc1 and what came after it", "A collector", "v1.0.0rc1"),
            ("v1.0.0-rc.1 Faster checks", "A collector", "v1.0.0-rc.1"),
            ("v1.0.0 RC 1 - Faster checks", "A collector", "v1.0.0 RC 1"),
            ("V1.0.0rc1 - Faster checks", "A collector", "1.0.0rc1"),
            ("Faster checks", "What `1.0.0rc2` left out", "1.0.0rc2"),
        ],
    )
    def test_an_entry_that_would_still_name_a_candidate_is_refused(
        self, gen: Any, theme: str, bullet: str, named: str
    ) -> None:
        """Without a dash or a colon behind it, the number can be a part of the sentence."""
        block = f"## [1.0.0] - 2027-03-04\n\n**Theme**: *{theme}*.\n\n### Added\n\n- {bullet}.\n"
        with pytest.raises(ValueError, match=rf"v1\.0\.0 would name {re.escape(repr(named))}.*reword.*CHANGELOG\.md"):
            gen.render_block(gen.parse_changelog_blocks(block))

    @pytest.mark.parametrize("bullet", ["What 0.14.1rc2 left out", "Support for x 11.0.0rc1", "The hot fix 1.0.0.1"])
    def test_an_entry_can_name_another_version(self, gen: Any, bullet: str) -> None:
        block = f"## [1.0.0] - 2027-03-04\n\n### Added\n\n- {bullet}.\n"
        assert gen.render_block(gen.parse_changelog_blocks(block)) == f"**v1.0.0 (2027-03-04)**. {bullet}."

    @pytest.mark.parametrize(("argv", "code"), [(["--check"], 1), (["--print"], 2), ([], 2)])
    def test_every_mode_refuses_it(
        self,
        gen: Any,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str],
        argv: list[str],
        code: int,
    ) -> None:
        """The README has the entry already, so nothing but its text is wrong."""
        theme = "*v1.0.0rc1 Faster checks*."
        files = {
            "CHANGELOG.md": self.CHANGELOG.replace(
                "## [1.0.0rc2] - 2027-02-03\n\n- A candidate.", f"## [1.0.0] - 2027-03-04\n\n**Theme**: {theme}"
            ),
            "README.md": f"## Recent Releases\n\n**v1.0.0 (2027-03-04)** \N{EM DASH} {theme}\n\n"
            "**v0.14.1 (2027-01-02)**.\n\n**v0.8.3.1 (2026-05-06)**.\n\nFull release history: `CHANGELOG.md`\n",
            "pyproject.toml": '[project]\nversion = "1.0.0"\n',
        }
        for (name, text), constant in zip(
            files.items(), ("CHANGELOG_PATH", "README_PATH", "CORE_PYPROJECT_PATH"), strict=True
        ):
            (tmp_path / name).write_text(text, encoding="utf-8")
            monkeypatch.setattr(gen, constant, tmp_path / name)
        assert gen.main(argv) == code
        assert "would name 'v1.0.0rc1'" in "".join(capsys.readouterr())
        assert (tmp_path / "README.md").read_text(encoding="utf-8") == files["README.md"]


class TestRealReadmeIsCurrent:
    """The shipped README block must satisfy the staleness guard against the
    real CHANGELOG + project version (the same assertion the pre-tag gate
    runs). This is the regression that catches a future stale README."""

    def test_real_readme_block_is_current(self, gen: Any) -> None:
        readme_text = (REPO_ROOT / "README.md").read_text(encoding="utf-8")
        changelog_text = (REPO_ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
        ok, msg = gen.check_readme_current(readme_text, changelog_text, gen.newest_release())
        assert ok, msg

    def test_real_changelog_produces_three_entries(self, gen: Any) -> None:
        changelog_text = (REPO_ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
        blocks = gen.parse_changelog_blocks(changelog_text)
        assert len(blocks) >= 3
        rendered = gen.render_block(blocks)
        entries = [ln for ln in rendered.splitlines() if ln.startswith("**v")]
        assert len(entries) == 3
        assert entries[0].startswith(f"**v{gen.newest_release()} (")
