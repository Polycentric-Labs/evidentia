"""Take a copy of the repository through every kind of version step, with the real scripts.

A release candidate, its final release and the step to 1.0 happen in public once each. Here they
happen on a copy of the tracked files. The chain starts at the version the repository has today,
and after every bump the checks of the consistency scope have to pass. The tests at the end plant
mistakes in the copy, and the check that guards against each one has to name it.
"""

from __future__ import annotations

import contextlib
import fnmatch
import importlib
import io
import itertools
import json
import os
import re
import subprocess
import sys
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(REPO_ROOT / "scripts"))

import release_version as rv  # noqa: E402
from release_version import Version  # noqa: E402

# These three import the packages and take 15 to 40 seconds each, so they do not run after every
# step. What they read is in READ_BY_THE_SLOW_CHECKS, and no step may touch it.
SLOW_CHECKS = {"catalog_truth", "public_surface", "wiki_reference_drift"}
READ_BY_THE_SLOW_CHECKS = (
    "packages/*/src/*",
    "scripts/*",
    "docs/api-stability.md",
    "docs/wiki/4-reference/*",
    "docs/wiki/5-compliance/catalog-inventory.md",
)

# The release pages are on GitHub.
OFFLINE_ARGUMENTS = {"docs_health": ("--skip-release-body",)}

NPM_LOCK = "packages/evidentia-ui/package-lock.json"

# With the pyproject.toml of every package, all that a candidate moves.
FILES_OF_THE_BUILD = {
    ".github/actions/gap-analysis/action.yml",
    "CHANGELOG.md",
    "docs/wiki/6-project/changelog.md",
    "packages/evidentia-ui/openapi.json",
    NPM_LOCK,
    "packages/evidentia-ui/package.json",
    "pyproject.toml",
    "uv.lock",
}

# The first bullet fills the summary that the README takes from the notes, so the size of the README
# does not depend on what the repository has under Unreleased. It names no candidate, because the
# README entry of the final release must not.
THEME = "**Theme**: *v{target} - A release on a copy of the repository*."
NOTES = """\
### Added

- **The notes start here.** This sentence takes the place of the text that a maintainer writes for
  the readers of a release page, and it is long enough to use up all the room that the release list
  in the README has for one entry, whatever else the changelog says about the release

### Fixed

- **A second section in the notes of {target}.** The text of a release page has to have at least
  1500 bytes, and a part of that comes from the template around it. These lines add what is still
  missing, for the releases of the chain that have no other notes than the ones written here. When
  the next candidate or the final release comes, they have to be in its block as well, and once.
"""


def chain_from(current: Version) -> list[Version]:
    """A minor cycle with two candidates, a patch, and the same again for 1.0 and the start of 1.1.

    From a candidate, the chain finishes the release that the candidate is for.
    """

    def cycle(final: Version, first: int = 1) -> list[Version]:
        candidates = [final._replace(final=False, candidate=number) for number in range(first, 3)]
        return [*candidates, final, final._replace(patch=final.patch + 1)]

    if current.is_prerelease:
        after = current._replace(candidate=current.candidate + 1)
        chain = [after, *cycle(current.release, first=3)]
    else:
        chain = cycle(current.next_minor)
    if current.major == 0:
        chain += cycle(Version(1, 0, 0))
    last = chain[-1].next_minor
    return [*chain, last._replace(final=False, candidate=1), last]


@pytest.mark.parametrize(
    ("current", "expected"),
    [
        ("0.13.3", "0.14.0rc1 0.14.0rc2 0.14.0 0.14.1 1.0.0rc1 1.0.0rc2 1.0.0 1.0.1 1.1.0rc1 1.1.0"),
        ("0.14.0rc1", "0.14.0rc2 0.14.0 0.14.1 1.0.0rc1 1.0.0rc2 1.0.0 1.0.1 1.1.0rc1 1.1.0"),
        ("0.14.1rc3", "0.14.1rc4 0.14.1 0.14.2 1.0.0rc1 1.0.0rc2 1.0.0 1.0.1 1.1.0rc1 1.1.0"),
        ("1.0.0rc2", "1.0.0rc3 1.0.0 1.0.1 1.1.0rc1 1.1.0"),
        ("1.0.0", "1.1.0rc1 1.1.0rc2 1.1.0 1.1.1 1.2.0rc1 1.2.0"),
    ],
)
def test_the_chain_covers_every_kind_of_step(current: str, expected: str) -> None:
    chain = [rv.parse(current), *chain_from(rv.parse(current))]
    assert " ".join(map(str, chain[1:])) == expected
    assert all(after in rv.successors(before) for before, after in itertools.pairwise(chain))


# ── The copy ───────────────────────────────────────────────────────────


def read(name: str) -> str:
    return Path(name).read_text(encoding="utf-8")


def git(tree: Path, *arguments: str, stdin: str = "") -> str:
    done = subprocess.run(["git", *arguments], cwd=tree, input=stdin.encode(), capture_output=True)
    if done.returncode:
        raise RuntimeError(f"git {' '.join(arguments)} failed: {done.stderr.decode(errors='replace')}")
    return done.stdout.decode()


def copy_tracked_files(tree: Path) -> None:
    """Make ``tree`` a repository of the tracked files, as they are on disk now.

    It borrows the objects of this repository instead of writing 80 MB again. Every platform gets
    LF, because some checks count bytes.
    """
    objects = (REPO_ROOT / git(REPO_ROOT, "rev-parse", "--git-path", "objects").strip()).resolve()
    git(tree, "init", "-q")
    (tree / ".git" / "objects" / "info" / "alternates").write_bytes(f"{objects.as_posix()}\n".encode())
    with (tree / ".git" / "config").open("a", encoding="utf-8") as config:
        config.write(
            "[core]\n\tautocrlf = false\n\tfsmonitor = false\n\thooksPath = none\n"
            "[user]\n\tname = t\n\temail = t@example.invalid\n"
            "[commit]\n\tgpgsign = false\n[checkout]\n\tworkers = 0\n[gc]\n\tauto = 0\n"
        )
    git(tree, "update-index", "-z", "--index-info", stdin=git(REPO_ROOT, "ls-files", "-s", "-z"))
    git(tree, "checkout-index", "-a", "-u")
    for name in filter(None, git(REPO_ROOT, "ls-files", "-m", "-z").split("\0")):
        edited = REPO_ROOT / name
        if edited.exists():
            data = edited.read_bytes()
            (tree / name).write_bytes(data if b"\0" in data else data.replace(b"\r\n", b"\n"))
        else:
            (tree / name).unlink()


@contextlib.contextmanager
def working_in_a_copy(tree: Path) -> Iterator[None]:
    """Fill ``tree``, work in it, and import its scripts instead of the ones of this checkout."""
    with pytest.MonkeyPatch.context() as patch:
        # A git hook that runs the tests points git at the repository it was called for.
        for variable in [name for name in os.environ if name.startswith("GIT_")]:
            patch.delenv(variable)
        copy_tracked_files(tree)
        names = {path.stem for path in (tree / "scripts").rglob("*.py")}
        ours = {name: sys.modules.pop(name) for name in names & sys.modules.keys()}
        patch.syspath_prepend(str(tree / "scripts" / "wiki"))
        patch.syspath_prepend(str(tree / "scripts"))
        patch.chdir(tree)
        try:
            yield
        finally:
            for name in names:
                sys.modules.pop(name, None)
            sys.modules.update(ours)


def run_script(script: str, *arguments: str) -> tuple[int, str]:
    """Do what ``python scripts/x.py`` does, in this process. Return the exit code and the output."""
    output = io.StringIO()
    with (
        pytest.MonkeyPatch.context() as patch,
        contextlib.redirect_stdout(output),
        contextlib.redirect_stderr(output),
    ):
        patch.setattr(sys, "argv", [script, *arguments])
        try:
            code = importlib.import_module(Path(script).stem).main()
        except SystemExit as stop:
            code = stop.code
    if isinstance(code, str):
        return 1, output.getvalue() + code
    return code or 0, output.getvalue()


def failing_checks() -> dict[str, str]:
    """Run the consistency scope and return the output of every check that fails."""
    failing = {}
    for check in importlib.import_module("run_gate_suite").checks_for_scope("consistency"):
        if check.name not in SLOW_CHECKS:
            code, output = run_script(*check.argv[1:], *OFFLINE_ARGUMENTS.get(check.name, ()))
            if code:
                failing[check.name] = output
    return failing


# ── What a maintainer does before a bump ───────────────────────────────


def write_notes(target: Version) -> None:
    text = read("CHANGELOG.md")
    heading = "## [Unreleased]\n\n"
    assert text.count(heading) == 1
    notes = NOTES.format(target=target)
    # A second candidate adds to a block that has its theme already.
    notes = notes if target.candidate > 1 else f"{THEME.format(target=target)}\n\n{notes}"
    Path("CHANGELOG.md").write_bytes(text.replace(heading, f"{heading}{notes}\n").encode())


def plan_cycles(chain: list[Version]) -> None:
    """Give every cycle of the chain, and one after it, a roadmap heading and a plan.

    The first one is open. The roadmap itself may plan a cycle that the chain leaves out, so the
    headings of its open cycles lose their status word.
    """
    lines = read("docs/ROADMAP.md").splitlines(keepends=True)
    headings, _ = importlib.import_module("check_roadmap_currency").parse_roadmap("".join(lines))
    for heading in headings:
        if heading.status != "SHIPPED":
            lines[heading.line_no - 1] = lines[heading.line_no - 1].replace(heading.status, "LATER")
    newest_shipped = min(heading.line_no for heading in headings if heading.level == 2 and heading.status == "SHIPPED")

    finals = [version for version in chain if version.final and version.patch == 0]
    status = "PLANNED"
    for version in [*finals, finals[-1].next_minor]:
        plan = f"releases/plans/v{version.cycle}-copy-plan.md"
        Path("docs", plan).write_bytes(f"# The v{version.cycle} plan\n".encode())
        section = f"## v{version.cycle} - A cycle of the copy - {status}\n\nPlan: [`v{version.cycle}`]({plan}).\n\n"
        lines.insert(newest_shipped - 1, section)
        status = "RESERVED"
    Path("docs/ROADMAP.md").write_bytes("".join(lines).encode())


# ── The chain ──────────────────────────────────────────────────────────


@dataclass(frozen=True)
class Step:
    version: Version
    release_tags: list[str]
    locked: dict[str, str]
    open_cycles: list[str]
    release_page: str
    release_list: list[str]
    failing: dict[str, str]


@dataclass(frozen=True)
class Matrix:
    tree: Path
    steps: list[Step]
    # By version: the commit of the bump and the files in it.
    bumps: dict[str, tuple[str, set[str]]]

    def changed_by(self, version: Version) -> set[str]:
        return self.bumps[str(version)][1]

    def back_to(self, version: Version) -> None:
        """Put the copy back to how the bump to ``version`` left it."""
        git(self.tree, "checkout", "-q", "--force", self.bumps[str(version)][0])


def open_cycles() -> list[str]:
    headings, _ = importlib.import_module("check_roadmap_currency").parse_roadmap(read("docs/ROADMAP.md"))
    return [heading.cycle for heading in headings if heading.level == 2 and heading.status == "PLANNED"]


def accepted_tags(versions: list[Version]) -> list[str]:
    """The tags that would get past the first check of release.yml."""
    return [version.tag for version in versions if run_script("scripts/check_release_tag.py", version.tag)[0] == 0]


@pytest.fixture(scope="module")
def matrix(tmp_path_factory: pytest.TempPathFactory) -> Iterator[Matrix]:
    tree = tmp_path_factory.mktemp("copy")
    with working_in_a_copy(tree):
        start = rv.current_build(read("packages/evidentia-core/pyproject.toml"))
        chain = chain_from(start)
        plan_cycles(chain)
        run_script("scripts/wiki/sync_mirrors.py")
        git(tree, "add", "-A")
        git(tree, "commit", "-q", "-m", "Start")

        steps = []
        for version in chain:
            # The final release after a candidate has nothing new to say.
            if version.is_prerelease or version.patch:
                write_notes(version)
                git(tree, "commit", "-q", "-a", "-m", f"Notes for {version}")
            code, output = run_script("scripts/bump_version.py", "--to", str(version))
            if code:
                pytest.fail(f"the bump to {version} stopped:\n{output}")
            git(tree, "commit", "-q", "-a", "-m", str(version))
            steps.append(
                Step(
                    version=version,
                    release_tags=accepted_tags([start, *chain]),
                    locked=dict(
                        re.findall(r'^name = "(evidentia.*)"\nversion = "(.+)"$', read("uv.lock"), re.MULTILINE)
                    ),
                    open_cycles=open_cycles(),
                    release_page=run_script("scripts/extract_changelog_block.py", str(version))[1],
                    release_list=re.findall(r"^\*\*v.*", read("README.md"), re.MULTILINE),
                    failing=failing_checks(),
                )
            )
        log = git(tree, "log", "--format=%x00%s%n%H", "--name-only")
        commits = (entry.split("\n") for entry in log.split("\0")[1:])
        bumps = {subject: (commit, set(filter(None, names))) for subject, commit, *names in commits}
        yield Matrix(tree, steps, bumps)


def test_every_step_passes_every_check(matrix: Matrix) -> None:
    report = [f"after {step.version}:\n{output}" for step in matrix.steps for output in step.failing.values()]
    assert not report, "\n".join(["If the consistency gate fails without a bump as well, start there.", *report])


def test_only_the_tag_of_the_version_can_be_released(matrix: Matrix) -> None:
    for step in matrix.steps:
        assert step.release_tags == [step.version.tag]


def test_no_step_touches_what_the_slow_checks_read(matrix: Matrix) -> None:
    scope = {check.name for check in importlib.import_module("run_gate_suite").checks_for_scope("consistency")}
    assert scope >= SLOW_CHECKS
    changed = {name for step in matrix.steps for name in matrix.changed_by(step.version)}
    assert not [name for name in changed if any(fnmatch.fnmatch(name, read) for read in READ_BY_THE_SLOW_CHECKS)]


def test_a_candidate_moves_the_build_and_nothing_else(matrix: Matrix) -> None:
    build = FILES_OF_THE_BUILD | {path.as_posix() for path in Path("packages").glob("*/pyproject.toml")}
    for step in matrix.steps:
        if step.version.is_prerelease:
            assert matrix.changed_by(step.version) == build, step.version
        else:
            assert matrix.changed_by(step.version) > build | {"CITATION.cff", "README.md", "docker/requirements.in"}


def test_the_lock_has_the_version_of_every_package(matrix: Matrix) -> None:
    members = {"evidentia-workspace", *(path.parent.name for path in Path("packages").glob("*/pyproject.toml"))}
    for step in matrix.steps:
        assert step.locked == dict.fromkeys(members, str(step.version))


def test_two_versions_in_the_npm_lock_move_and_nothing_else(matrix: Matrix) -> None:
    for step in matrix.steps:
        bump = matrix.bumps[str(step.version)][0]
        before, after = (json.loads(git(matrix.tree, "show", f"{commit}:{NPM_LOCK}")) for commit in (f"{bump}^", bump))
        before["version"] = before["packages"][""]["version"] = str(step.version)
        assert after == before, step.version


def test_a_block_gathers_the_notes_of_its_candidates(matrix: Matrix) -> None:
    for step in matrix.steps:
        same_target = [other.version for other in matrix.steps if other.version.release == step.version.release]
        noted = [str(v) for v in same_target if v <= step.version and (v.is_prerelease or v.patch)]
        assert re.findall(r"A second section in the notes of (\S+)\.\*\*", step.release_page) == noted
        # What verify-changelog.yml asks of the current version.
        assert len(step.release_page.encode()) >= 1500, step.version


def test_the_release_list_names_final_releases(matrix: Matrix) -> None:
    """The theme of a block starts with the version it was written for, a candidate in most steps."""
    start = matrix.steps[0]
    finals = [entry.split()[0] for entry in start.release_list]
    # From a candidate, the chain first finishes a block whose theme is not its own.
    not_ours = start.version.release if start.version.candidate > 1 else None
    for step in matrix.steps:
        if step.version.final:
            finals.insert(0, f"**v{step.version}")
            if step.version != not_ours:
                assert " *A release on a copy of the repository*. " in step.release_list[0]
            assert f"{step.version}rc" not in step.release_list[0]
        assert [entry.split()[0] for entry in step.release_list] == finals[:3]


def test_the_final_release_of_a_cycle_opens_the_next_one(matrix: Matrix) -> None:
    finals = [step.version for step in matrix.steps if step.version.final and step.version.patch == 0]
    cycles = [*finals, finals[-1].next_minor]
    for step in matrix.steps:
        assert step.open_cycles == [next(final.cycle for final in cycles if final > step.version)], step.version


# ── Planted mistakes ───────────────────────────────────────────────────

CONSOLE = "packages/evidentia-ui/src/App.tsx"


def plant(name: str, pattern: str, new: str) -> None:
    text, found = re.subn(pattern, new, read(name), count=1)
    assert found, f"{name} has no {pattern}"
    Path(name).write_bytes(text.encode())


def assert_named(script: str, expected: dict[str, list[str]]) -> None:
    """The check fails, and it reports these findings and no others."""
    code, output = run_script(script, "--json")
    report = json.loads(output)
    assert (code, report["ok"]) == (1, False)
    found = {kind: messages for kind, messages in report.items() if kind.endswith("_failures") and messages}
    assert found.keys() == expected.keys()
    for kind, messages in expected.items():
        assert len(found[kind]) == len(messages), found[kind]
        assert all(message in text for message, text in zip(messages, found[kind], strict=True)), found[kind]


def test_what_a_final_release_leaves_behind_is_named(matrix: Matrix) -> None:
    before, candidate, final = (step.version for step in matrix.steps[-3:])
    matrix.back_to(final)
    Path("CANDIDATE.md").write_text(f"This page is about {candidate}.\n", encoding="utf-8")
    Path("RELEASE.md").write_text(f"This page is about {before}.\n", encoding="utf-8")
    git(matrix.tree, "add", "CANDIDATE.md", "RELEASE.md")
    plant(CONSOLE, "^", f'const shown = "v{before}";\n')
    plant("docs/ROADMAP.md", f"(Last updated:.*){final}", rf"\g<1>{before}")
    plant("CHANGELOG.md", "### Fixed\n", f"## [{candidate}] - 2026-01-01\n\n### Fixed\n")
    assert_named(
        "scripts/check_version_consistency.py",
        {
            "never_skip_failures": [
                "untracked version reference in CANDIDATE.md",
                "untracked version reference in RELEASE.md",
            ],
            "anchor_failures": [
                f"anchor stale in docs/ROADMAP.md: line containing 'Last updated:' shows v{before} not {final}"
            ],
            "changelog_failures": [
                f"CHANGELOG.md still has a block for {candidate}; move its text into the block for {final}"
            ],
            "frontend_failures": [f"hardcoded project-version literal 'v{before}' in frontend file {CONSOLE}"],
        },
    )


def test_what_goes_wrong_while_a_candidate_is_out_is_named(matrix: Matrix) -> None:
    second = next(step.version for step in reversed(matrix.steps) if step.version.candidate > 1)
    first = second._replace(candidate=second.candidate - 1)
    matrix.back_to(second)
    released = rv.latest_final(read("CHANGELOG.md"))
    date_of_the_release = rv.block_date(read("CHANGELOG.md"), str(released))
    plant(NPM_LOCK, rf'("": \{{\s*"name": "@evidentia/ui",\s*"version": )"{second}"', rf'\g<1>"{first}"')
    plant("packages/evidentia-ui/openapi.json", f'"version": "{second}"', f'"version": "{first}"')
    plant("packages/evidentia/pyproject.toml", f">={second},<", f">={first},<")
    plant("docs/ROADMAP.md", f"(Last updated:.*){released}", rf"\g<1>{second}")
    plant("CITATION.cff", "date-released: '.*'", "date-released: '2025-01-01'")
    assert_named(
        "scripts/check_version_consistency.py",
        {
            "coverage_failures": [
                f"stale tracked file {NPM_LOCK} (kind=npm_lock_version): does not contain {second}",
                f"stale tracked file packages/evidentia-ui/openapi.json (kind=json_version): does not contain {second}",
                f"stale tracked file CITATION.cff (kind=cff_date): does not contain {date_of_the_release}, the date of",
            ],
            "anchor_failures": [
                f"anchor stale in docs/ROADMAP.md: line containing 'Last updated:' shows v{second} not {released}"
            ],
            "sibling_pin_failures": [
                f"packages/evidentia/pyproject.toml [dependencies] 'evidentia-core>={first},<{second.next_minor}': "
                f"a pin between the packages has to be >={second},<{second.next_minor} while the project is at {second}"
            ],
        },
    )

    plant("docs/ROADMAP.md", "(A cycle of the copy - )RESERVED", r"\g<1>PLANNED")
    assert_named(
        "scripts/check_roadmap_currency.py",
        {"a0_failures": ["2 PLANNED h2 headings found (exactly one open cycle allowed)"]},
    )

    plant("README.md", "(## Recent Releases\n\n)", rf"\g<1>**v{second} (2027-01-01)**. A candidate.\n\n")
    code, output = run_script("scripts/gen_readme_releases.py", "--check")
    assert code == 1
    assert "is not the list that CHANGELOG.md gives" in output
