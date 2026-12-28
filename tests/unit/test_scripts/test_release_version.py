"""Tests for scripts/release_version.py, the one definition of an Evidentia version.

The last test in this module fails when any other script, hook or workflow states a version
pattern of its own. That is how the tooling once came to know only ``0.x`` in five places.
"""

from __future__ import annotations

import ast
import re
import sys
from pathlib import Path

import pytest
from packaging.version import Version as PackagingVersion

REPO_ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(REPO_ROOT / "scripts"))

import release_version as rv  # noqa: E402

IN_ORDER = [
    "0.13.3",
    "0.14.0rc1",
    "0.14.0rc2",
    "0.14.0rc10",
    "0.14.0",
    "0.14.1rc1",
    "0.14.1",
    "1.0.0rc1",
    "1.0.0",
    "1.0.1",
    "1.1.0",
    "1.10.0",
]


@pytest.mark.parametrize("text", IN_ORDER)
def test_parse_round_trips(text: str) -> None:
    version = rv.parse(text)
    assert str(version) == text
    assert version.is_prerelease is ("rc" in text)
    assert version.tag == f"v{text}"


@pytest.mark.parametrize(
    "text",
    [
        "",
        "1.0",
        "1.0.0.1",
        "1.0.0-rc.1",
        "1.0.0-rc1",
        "1.0.0rc",
        "1.0.0rc0",
        "1.0.0rc01",
        "1.0.0RC1",
        "1.0.0a1",
        "1.0.0b2",
        "1.0.0.dev1",
        "1.0.0.post1",
        "1.0.0+local",
        "v1.0.0",
        " 1.0.0",
        "1.0.0\n",
        "01.0.0",
        "1.00.0",
        "1.0.00",
        "\u0661.0.0",
    ],
)
def test_parse_refuses_every_other_spelling(text: str) -> None:
    with pytest.raises(ValueError, match=r"X\.Y\.ZrcN"):
        rv.parse(text)


def test_order_puts_each_candidate_before_its_final_release() -> None:
    versions = [rv.parse(text) for text in IN_ORDER]
    assert sorted(reversed(versions)) == versions


def test_order_and_spelling_agree_with_pep_440() -> None:
    for text in IN_ORDER:
        assert str(PackagingVersion(text)) == text
        assert PackagingVersion(text).is_prerelease is rv.parse(text).is_prerelease
    assert sorted(IN_ORDER, key=PackagingVersion) == IN_ORDER


def test_derived_versions() -> None:
    candidate = rv.parse("1.0.0rc2")
    assert str(candidate.release) == "1.0.0"
    assert candidate.cycle == "1.0"
    assert str(candidate.next_minor) == "1.1.0"
    assert rv.parse("0.9.4").release == rv.parse("0.9.4")
    assert str(rv.parse("0.9.4").next_minor) == "0.10.0"


def test_successors_skip_no_number() -> None:
    def after(text: str) -> list[str]:
        return [str(v) for v in rv.successors(rv.parse(text))]

    assert after("0.13.3") == ["0.13.4rc1", "0.13.4", "0.14.0rc1", "0.14.0", "1.0.0rc1", "1.0.0"]
    assert after("1.0.0rc2") == ["1.0.0rc3", "1.0.0"]


@pytest.mark.parametrize(
    ("text", "found"),
    [
        ("Latest patch: v0.13.3 shipped", "0.13.3"),
        ("0.7.0", "0.7.0"),
        ("the 0.7.7.1 hot fix", "0.7.7.1"),
        ("evidentia:v1.0.0 ", "1.0.0"),
        ("evidentia:v1.0.0rc1 \\", "1.0.0rc1"),
        ("pypi:evidentia-1.0.0rc12-py3-none-any.whl", "1.0.0rc12"),
        ("release 1.12.40.", "1.12.40"),
        ("evidentia-1.0.0-py3-none-any.whl", "1.0.0"),
        ("evidentia-1.0.0.tar.gz", "1.0.0"),
        ("evidentia:1.0.0-alpine", "1.0.0"),
        ("docs/releases/plans/v1.0.0-plan.md", "1.0.0"),
        ("v1.0.0-previous", "1.0.0"),
        ("v1.0.0-bar", "1.0.0"),
    ],
)
def test_literal_scan_finds_our_versions(text: str, found: str) -> None:
    match = rv.LITERAL_RE.search(text)
    assert match is not None
    assert match.group("version") == found
    assert match.group("v") == ("v" if f"v{found}" in text else "")
    assert len(rv.LITERAL_RE.findall(text)) == 1


@pytest.mark.parametrize(
    "suffix",
    [
        *("-rc.1", "-rc1", ".rc1", "rc.1", "RC1", "-RC.1", "rc", "rc01", "rc1.dev2"),
        *("a1", "-beta.2", ".dev1", ".post1", "-preview", "c3"),
    ],
)
def test_literal_scan_reads_a_suffix_that_is_not_ours(suffix: str) -> None:
    """Without the suffix, v1.0.0-rc.1 would pass for 1.0.0, and nothing would see 1.0.0RC1."""
    for text in (f"Latest patch: v1.0.0{suffix}.", f"evidentia:v1.0.0{suffix} (verified)", f"v1.0.0{suffix}-py3"):
        assert rv.LITERAL_RE.findall(text) == [("v", f"1.0.0{suffix}")]


@pytest.mark.parametrize(
    "text",
    [
        "annotated-types 0.6.0",
        "0.1.2",
        "python 3.12.4",
        "800.53.7",
        "10.1.0",
        "1.737.468",
        "x1.0.0",
        "1.0.0x",
        "1.0.0rcN",
        "1.0",
    ],
)
def test_literal_scan_ignores_other_numbers(text: str) -> None:
    assert rv.LITERAL_RE.search(text) is None


def test_scan_range_says_when_the_project_outgrows_it() -> None:
    """Outside the range the scan sees nothing, so its users must refuse and not pass."""
    assert all(rv.in_scan_range(rv.parse(text)) for text in IN_ORDER)
    assert not rv.in_scan_range(rv.parse("2.0.0"))
    assert not rv.in_scan_range(rv.parse("1.100.0"))


CHANGELOG = """# Changelog

## [Unreleased]

- Something.

## [1.0.0rc2] - 2027-02-03

- A candidate.

## [0.14.1] - 2027-01-02

- A patch.

## [0.8.3.1] - 2026-05-06

- A hot fix.
"""


def test_latest_final_skips_a_candidate_on_top() -> None:
    assert str(rv.latest_final(CHANGELOG)) == "0.14.1"
    released = CHANGELOG.replace("[1.0.0rc2]", "[1.0.0]")
    assert str(rv.latest_final(released)) == "1.0.0"


def test_block_versions_lists_every_block_newest_first() -> None:
    assert rv.block_versions(CHANGELOG) == ["1.0.0rc2", "0.14.1", "0.8.3.1"]
    assert rv.block_versions(CHANGELOG.replace("[1.0.0rc2]", "[1.0.0-rc.2]")) == ["0.14.1", "0.8.3.1"]


def test_stray_headings_are_the_ones_that_no_tool_finds() -> None:
    assert rv.stray_headings(CHANGELOG) == []
    assert rv.stray_headings(CHANGELOG.replace("[1.0.0rc2]", "[1.0.0-rc.2]")) == ["## [1.0.0-rc.2] - 2027-02-03"]
    assert rv.stray_headings(CHANGELOG.replace("[0.14.1] - 2027-01-02", "[0.14.1]")) == ["## [0.14.1]"]
    # Below the latest final release are headings from before this grammar.
    assert rv.stray_headings(CHANGELOG.replace("[0.8.3.1]", "[0.4.0-alpha.1]")) == []


def test_block_date_reads_the_heading_of_that_version() -> None:
    assert rv.block_date(CHANGELOG, "0.14.1") == "2027-01-02"
    assert rv.block_date(CHANGELOG, "1.0.0rc2") == "2027-02-03"
    assert rv.block_date(CHANGELOG, "1.0.0") is None
    assert rv.block_date(CHANGELOG.replace(" - 2027-01-02", ""), "0.14.1") is None


def test_latest_final_reports_a_changelog_without_one() -> None:
    with pytest.raises(ValueError, match="no final release"):
        rv.latest_final("# Changelog\n\n## [Unreleased]\n\n## [1.0.0rc1] - 2027-01-01\n")


def test_current_build_reads_the_project_table() -> None:
    text = '[build-system]\nrequires = []\n\n[project]\nname = "evidentia-core"\nversion = "1.0.0rc1"\n'
    assert str(rv.current_build(text)) == "1.0.0rc1"
    with pytest.raises(ValueError, match="version"):
        rv.current_build("[project]\nname = 'x'\n")


def test_the_repository_is_on_its_latest_final_or_on_a_candidate_for_a_later_one() -> None:
    current = rv.current_build((REPO_ROOT / "packages/evidentia-core/pyproject.toml").read_text(encoding="utf-8"))
    final = rv.latest_final((REPO_ROOT / "CHANGELOG.md").read_text(encoding="utf-8"))
    assert current > final if current.is_prerelease else current == final


# One digit class, a dot, another digit class: the core of any dotted-number pattern. Whatever else
# stands between them is syntax for groups, repeats, alternatives and escapes. Skipping all of it
# covers Python, grep, sed, jq and shell globs.
_DIGIT = r"(?:\\d|\[[0-9]-9\]|\[\[:digit:\]\])"
_SYNTAX = r"(?:[\\()+*?:]|P?<\w+>|\{[0-9,]+\\?\}|0\\?\||\|0)*"
# One class for the digits and the dot counts only after a `v`. Anywhere else it can be for the version
# of another tool, like `pip[0-9.]*`.
_DIGITS_AND_DOT = r"\[(?:\\?\.|0-9|\\d|\[:digit:\]){2,}\]"
_DOTTED_NUMBER_PATTERN = re.compile(rf"{_DIGIT}{_SYNTAX}(?:\.|\[\\?\.\]){_SYNTAX}{_DIGIT}|v{_SYNTAX}{_DIGITS_AND_DOT}")
_NOT_OUR_VERSION = {
    "scripts/release_version.py": "the definition itself",
    "scripts/check_doc_counts.py": "a percentage in a badge URL",
    "scripts/verify_osps_conformance.py": "a control identifier such as OSPS-AC-01.01",
    "scripts/pre_push/check_gitleaks.py": "the version of the gitleaks tool",
    "scripts/acceptance_kit.py": "the version ranges of any package, in a file that runs without the repository",
    # These read a tag name in a shell step, where scripts/ is not always checked out.
    ".github/workflows/release.yml": "the tag guard",
    ".github/workflows/post-publish-smoke.yml": "the tag guard",
    ".github/workflows/verify-recipes.yml": "the tag guard",
}


def _patterns_in(path: Path) -> list[str]:
    text = path.read_text(encoding="utf-8")
    if path.suffix == ".py":
        strings = [n.value for n in ast.walk(ast.parse(text)) if isinstance(n, ast.Constant)]
        return [s for s in strings if isinstance(s, str) and _DOTTED_NUMBER_PATTERN.search(s)]
    return [line.strip() for line in text.splitlines() if _DOTTED_NUMBER_PATTERN.search(line)]


@pytest.mark.parametrize(
    "copy",
    [
        r"\d+\.\d+\.\d+",
        r"0\.(?:[7-9]|[1-9][0-9])\.\d+",
        r"(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)",
        r"^v[0-9]+\.[0-9]+\.[0-9]+$",
        "v[0-9]*.[0-9]*.[0-9]*",
        r"\d{1,3}(?:\.\d{1,3}){2}",
        r"v?(?P<major>\d+)\.(?P<minor>\d+)\.(?P<patch>\d+)(?:-?rc\.?(?P<rc>\d+))?",
        r"^v(?<major>[0-9]+)\.(?<minor>[0-9]+)$",
        r"^v[[:digit:]]+\.[[:digit:]]+\.[[:digit:]]+$",
        r"(?:[1-9][0-9]*|0)\.(?:[1-9][0-9]*|0)",
        r"(?:\d+\.){2}\d+",
        # Plain grep and sed want a backslash before the signs that other dialects take without one.
        r"^v[0-9]\+\.[0-9]\+\.[0-9]\+$",
        r"[0-9]\{1,\}\.[0-9]\{1,\}",
        r"s/^v\([0-9]*\)\.\([0-9]*\)\..*/\1.\2/",
        r"\(0\|[1-9][0-9]*\)\.\(0\|[1-9][0-9]*\)",
        # A jq program in a workflow, where the dot has two of them.
        r'test("^v[0-9]+\\.[0-9]+\\.[0-9]+$")',
        "v[0-9.]+",
        "v[.0-9]+",
        r"v?(?P<version>[\d.]+)",
        "v[[:digit:].]+",
    ],
)
def test_the_detector_knows_the_shapes_a_copy_takes(copy: str) -> None:
    assert _DOTTED_NUMBER_PATTERN.search(copy)


@pytest.mark.parametrize(
    "other",
    [
        r"\d{4}-\d{2}-\d{2}",
        r"[0-9]\{4\}-[0-9]\{2\}-[0-9]\{2\}",
        "v[0-9]+",
        "pip[0-9.]*",
        "[A-Za-z0-9._-]+",
    ],
)
def test_the_detector_leaves_other_patterns_alone(other: str) -> None:
    assert not _DOTTED_NUMBER_PATTERN.search(other)


def test_no_second_copy_of_the_version_pattern() -> None:
    files = [
        *REPO_ROOT.glob("scripts/**/*.py"),
        *REPO_ROOT.glob("scripts/**/*.sh"),
        *REPO_ROOT.glob(".github/**/*.yml"),
        *REPO_ROOT.glob(".github/**/*.sh"),
        *(p for p in REPO_ROOT.glob(".githooks/*") if p.is_file()),
    ]
    assert len(files) > 60, "the scan lost most of its files"
    copies = {
        path.relative_to(REPO_ROOT).as_posix(): found
        for path in files
        if path.relative_to(REPO_ROOT).as_posix() not in _NOT_OUR_VERSION and (found := _patterns_in(path))
    }
    assert copies == {}, "take the pattern from scripts/release_version.py"


@pytest.mark.parametrize(("workflow", "prefix"), [("release.yml", "refs/tags/v"), ("post-publish-smoke.yml", "v")])
def test_the_tag_guard_has_the_same_grammar(workflow: str, prefix: str) -> None:
    """Bash has no group that only groups, so the copy in shell writes ``(?:`` as ``(``."""
    text = (REPO_ROOT / ".github/workflows" / workflow).read_text(encoding="utf-8")
    in_shell = rv.VERSION.replace("(?:", "(")
    assert re.findall(r"^ *version_tag='(.*)'$", text, re.MULTILINE) == [f"^{prefix}{in_shell}$"]
