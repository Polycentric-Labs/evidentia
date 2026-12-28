"""Tests for the ``bump_version.py`` command: what it refuses, what it moves, and that it never does half.

They run on a repository of a few files, with one of every sort that a bump changes.
``test_release_transitions.py`` runs the same command on a copy of the real tree.
"""

from __future__ import annotations

import datetime
import re
import shlex
import subprocess
import sys
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[3]
sys.path[:0] = [str(REPO_ROOT / "scripts"), str(REPO_ROOT / "scripts" / "wiki")]

import bump_version as bump  # noqa: E402
import check_docs_health  # noqa: E402
import release_version as rv  # noqa: E402
import sync_mirrors  # noqa: E402

MANIFEST = """\
tracked:
  - {path: pyproject.toml, kind: python_version, follows: current_build}
  - {path: "packages/*/pyproject.toml", kind: python_version, follows: current_build}
  - {path: "packages/*/pyproject.toml", kind: workspace_pins, follows: current_build}
  - {path: packages/evidentia-ui/package.json, kind: json_version, follows: current_build}
  - {path: packages/evidentia-ui/package-lock.json, kind: npm_lock_version, follows: current_build}
  - {path: CITATION.cff, kind: cff_version, follows: latest_final}
  - {path: CITATION.cff, kind: cff_date, follows: latest_final}
  - {path: README.md, kind: readme_container_tag, follows: latest_final}
frozen:
  - {path: docs/ROADMAP.md}
  - {path: docker/requirements.in}
anchors:
  - {path: docs/ROADMAP.md, line_contains: "Last updated:", follows: latest_final}
  - {path: docker/requirements.in, line_contains: "evidentia[gui]==", follows: latest_final}
"""

CHANGELOG = """\
# Changelog

## [Unreleased]

### Added

- **A new command.** {filler}

{candidate}## [0.13.3] - 2026-12-01

### Fixed

- A fix.

## [0.13.2] - 2026-11-20

### Fixed

- An older fix.

## [0.13.1] - 2026-11-10

### Fixed

- The oldest fix.
"""

README = """\
# Evidentia

Container: `docker pull ghcr.io/polycentric-labs/evidentia:v0.13.3`

## Recent Releases

**v0.13.3 (2026-12-01)**. A fix.

**v0.13.2 (2026-11-20)**. An older fix.

**v0.13.1 (2026-11-10)**. The oldest fix.

Full release history: `CHANGELOG.md`
"""

ROADMAP = """\
# Roadmap

**Last updated: 2026-12-01; v0.13.3 shipped.**

## v0.15 - The next one - RESERVED

Plan: [`v0.15-plan.md`](releases/plans/v0.15-plan.md).

## v0.14 - Convergence - PLANNED

Plan: [`v0.14-plan.md`](releases/plans/v0.14-plan.md).

## v0.13 - The shared spine - SHIPPED
"""

# A dependency has the version of the project as well, and it is not ours to move.
NPM_LOCK = """\
{{
  "name": "@evidentia/ui",
  "version": "{version}",
  "lockfileVersion": 3,
  "requires": true,
  "packages": {{
    "": {{
      "name": "@evidentia/ui",
      "version": "{package_version}",
      "dependencies": {{
        "clsx": "0.13.3"
      }}
    }},
    "node_modules/clsx": {{
      "version": "0.13.3",
      "license": "MIT"
    }}
  }}
}}
"""

# The files that name the build, and the ones that name the release a reader should install.
OF_THE_BUILD = {
    "CHANGELOG.md",
    "docs/wiki/6-project/changelog.md",
    "packages/evidentia-ai/pyproject.toml",
    "packages/evidentia-core/pyproject.toml",
    "packages/evidentia-ui/package-lock.json",
    "packages/evidentia-ui/package.json",
    "pyproject.toml",
    "uv.lock",
}
OF_THE_RELEASE = {
    "CITATION.cff",
    "README.md",
    "docker/requirements.in",
    "docs/ROADMAP.md",
    "docs/wiki/6-project/roadmap.md",
}


def package(name: str, version: str, pin: str = "") -> str:
    dependencies = f'dependencies = [\n    "evidentia-core{pin}",\n    "botocore>=0.13.3",\n]\n' if pin else ""
    return f'[project]\nname = "{name}"\nversion = "{version}"\n{dependencies}'


def npm_lock(version: str, package_version: str) -> str:
    return NPM_LOCK.format(version=version, package_version=package_version)


def files_at(current: str) -> dict[str, str]:
    build = rv.parse(current)
    members = "\n".join(
        f'[[package]]\nname = "{name}"\nversion = "{version}"\n'
        for name, version in (
            ("botocore", "0.13.3"),
            ("evidentia-ai", current),
            ("evidentia-core", current),
            ("evidentia-workspace", current),
        )
    )
    filler = "What it does, and why a reader of the release page wants to know. " * 9
    candidate = f"## [{current}] - 2027-01-10\n\n### Fixed\n\n- A fix in the candidate.\n\n"
    files = {
        "CHANGELOG.md": CHANGELOG.format(filler=filler.strip(), candidate=candidate if build.is_prerelease else ""),
        "CITATION.cff": "cff-version: 1.2.0\nversion: 0.13.3\ndate-released: '2026-12-01'\n",
        "README.md": README,
        "docker/requirements.in": "evidentia[gui]==0.13.3\nurllib3>=2.7.0\n",
        "docs/ROADMAP.md": ROADMAP,
        "docs/releases/plans/v0.14-plan.md": "# The v0.14 plan\n",
        "docs/releases/plans/v0.15-plan.md": "# The v0.15 plan\n",
        "packages/evidentia-ai/pyproject.toml": package("evidentia-ai", current, f">={build},<{build.next_minor}"),
        "packages/evidentia-core/pyproject.toml": package("evidentia-core", current),
        "packages/evidentia-ui/package-lock.json": npm_lock(current, current),
        "packages/evidentia-ui/package.json": f'{{\n  "name": "ui",\n  "version": "{current}"\n}}\n',
        "pyproject.toml": package("evidentia-workspace", current)
        + "\n[tool.uv.sources]\nevidentia-ai = { workspace = true }\nevidentia-core = { workspace = true }\n",
        "scripts/version_tracked_files.yaml": MANIFEST,
        "uv.lock": f"version = 1\n\n{members}",
    }
    for source, mirror in (("CHANGELOG.md", "changelog.md"), ("docs/ROADMAP.md", "roadmap.md")):
        files[f"docs/wiki/6-project/{mirror}"] = sync_mirrors.render_mirror(files[source], source)
    return files


@dataclass
class Repo:
    root: Path
    start: dict[str, bytes]

    def text(self, name: str) -> str:
        return (self.root / name).read_text(encoding="utf-8")

    def changed(self) -> set[str]:
        """Every file that is not what it was at the start, new and deleted ones included."""
        names = {p.relative_to(self.root).as_posix() for p in self.root.rglob("*") if p.is_file()}
        names = {name for name in names if not name.startswith(".git/")}
        return {n for n in names if (self.root / n).read_bytes() != self.start.get(n)} | (self.start.keys() - names)


@pytest.fixture
def repo(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Callable[..., Repo]:
    """Build the files at a version, with some of them replaced or left out (None).

    Git is only real where a test asks for it: every call starts a process.
    """

    def build(
        current: str = "0.13.3", overrides: dict[str, str | None] | None = None, *, real_git: bool = False
    ) -> Repo:
        files = {**files_at(current), **(overrides or {})}
        start = {name: text.encode("utf-8") for name, text in files.items() if text is not None}
        for name, data in start.items():
            path = tmp_path / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(data)
        monkeypatch.chdir(tmp_path)
        monkeypatch.setattr(bump, "MANIFEST_PATH", tmp_path / "scripts" / "version_tracked_files.yaml")
        if real_git:
            identity = ["-c", "user.name=t", "-c", "user.email=t@example.invalid", "-c", "core.autocrlf=false"]
            for command in (["init", "-q"], ["add", "-A"], ["commit", "-q", "--no-gpg-sign", "-m", "x"]):
                subprocess.run(["git", *identity, *command], check=True, capture_output=True)
        else:
            monkeypatch.setattr(bump, "tracked_files", lambda: [Path(name) for name in sorted(start)])
            monkeypatch.setattr(bump, "uncommitted_changes", list, raising=False)
        return Repo(tmp_path, start)

    return build


# ── What it refuses ────────────────────────────────────────────────────

AFTER_0_13_3 = r"after 0\.13\.3 comes 0\.13\.4rc1, 0\.13\.4, 0\.14\.0rc1, 0\.14\.0, 1\.0\.0rc1 or 1\.0\.0\b"
AFTER_RC1 = r"after 0\.14\.0rc1 comes 0\.14\.0rc2 or 0\.14\.0\b"
BESIDE = r"comes after 0\.13\.3, the latest final release.*at {}.*maintenance branch.*Step 2\.B in docs/release-check"


@pytest.mark.parametrize(
    ("current", "target", "message"),
    [
        ("0.13.3", "0.14", r"'0\.14' is not a version: write X\.Y\.Z"),
        ("0.13.3", "0.14.0-rc.1", r"'0\.14\.0-rc\.1' is not a version.*0rc1, not"),
        ("0.13.3", "0.13.3rc1", rf"0\.13\.3 is already released.*{AFTER_0_13_3}"),
        ("0.13.3", "0.13.2rc4", rf"0\.13\.2 is already released.*{AFTER_0_13_3}"),
        ("0.13.3", "0.13.3", rf"0\.13\.3 is not higher than 0\.13\.3.*{AFTER_0_13_3}"),
        ("0.13.3", "0.12.9", rf"0\.12\.9 is not higher than 0\.13\.3.*{AFTER_0_13_3}"),
        ("0.13.3", "0.14.0rc2", rf"0\.14\.0rc2 skips a number.*{AFTER_0_13_3}"),
        ("0.13.3", "0.13.5", rf"0\.13\.5 skips a number.*{AFTER_0_13_3}"),
        ("0.13.3", "0.15.0", rf"0\.15\.0 skips a number.*{AFTER_0_13_3}"),
        ("0.14.0rc1", "0.14.0rc3", rf"0\.14\.0rc3 skips a number; {AFTER_RC1}"),
        ("0.14.0rc1", "0.14.1", rf"0\.14\.1 skips a number; {AFTER_RC1}"),
        ("0.14.0rc1", "0.14.0rc1", rf"0\.14\.0rc1 is not higher than 0\.14\.0rc1.*{AFTER_RC1}"),
        ("0.14.0rc2", "0.14.0rc1", r"0\.14\.0rc1 is not higher than 0\.14\.0rc2"),
        ("0.14.0rc1", "0.13.4", rf"0\.13\.4 {BESIDE.format('0.14.0rc1')}"),
        ("0.14.0rc2", "0.13.4rc1", rf"0\.13\.4rc1 {BESIDE.format('0.14.0rc2')}"),
        ("1.0.0rc1", "0.14.0", rf"0\.14\.0 {BESIDE.format('1.0.0rc1')}"),
        ("0.14.0rc1", "0.13.5", rf"0\.13\.5 is not higher than 0\.14\.0rc1.*{AFTER_RC1}"),
        ("0.14.0rc1", "0.13.3", rf"0\.13\.3 is not higher than 0\.14\.0rc1.*{AFTER_RC1}"),
        ("1.9.0", "2.0.0", r"LITERAL_RE in scripts/release_version\.py does not cover 2\.0\.0.*widen"),
    ],
)
def test_a_version_that_cannot_follow_is_refused(
    repo: Callable[..., Repo], current: str, target: str, message: str
) -> None:
    here = repo(current)
    with pytest.raises(SystemExit, match=rf"(?s){message}.*No file was changed"):
        bump.main(["--to", target])
    assert here.changed() == set()


def test_the_checklist_has_the_step_that_the_command_names() -> None:
    checklist = (REPO_ROOT / "docs" / "release-checklist.md").read_text(encoding="utf-8")
    step = checklist.partition("\n## Step 2.B ")[2].partition("\n## ")[0]
    assert "maintenance branch" in step
    assert "tag its last commit instead of one on `main`" in step


@pytest.mark.parametrize(
    ("argv", "message"),
    [
        (["--to", "0.14.0", "--from", "0.13.2"], r"--from 0\.13\.2.*the current build is 0\.13\.3"),
        (
            ["--to", "0.14.0rc1", "--regenerate-requirements"],
            r"docker/requirements\.in stays at the latest final release.*without --regenerate-requirements",
        ),
    ],
)
def test_options_that_contradict_the_bump_are_refused(repo: Callable[..., Repo], argv: list[str], message: str) -> None:
    here = repo()
    with pytest.raises(SystemExit, match=rf"(?s){message}.*No file was changed"):
        bump.main(argv)
    assert here.changed() == set()


@pytest.mark.parametrize("name", ["README.md", "notes.txt"])
def test_a_dirty_tree_is_refused(repo: Callable[..., Repo], name: str) -> None:
    here = repo(real_git=True)
    (here.root / name).write_text("An edit that nobody committed.\n", encoding="utf-8")
    with pytest.raises(SystemExit, match=rf"(?s)not clean.*commit.*{re.escape(name)}.*No file was changed"):
        bump.main(["--to", "0.14.0rc1"])
    assert here.changed() == {name}


START = files_at("0.13.3")
AI = "packages/evidentia-ai/pyproject.toml"
SHORT_NOTES = CHANGELOG.format(filler="Short.", candidate="")
NO_NOTES = SHORT_NOTES.replace("### Added\n\n- **A new command.** Short.\n\n", "")

# Pins that the bump cannot move, each with the form in which it can.
PIN = "evidentia-core>=0.13.3,<0.14.0"
UNMOVABLE_PINS = {
    "evidentia-core<0.14.0,>=0.13.3": PIN,
    "evidentia-core >=0.13.3, <0.14.0": PIN,
    "evidentia_core>=0.13.3,<0.14.0": PIN,
    "Evidentia-Core>=0.13.3,<0.14.0": PIN,
    "evidentia-core": PIN,
    "evidentia-core>=0.13.3": PIN,
    "evidentia-core>=0.13.3,<0.15.0rc1": PIN,
    "evidentia-core>=0.13.3,<0.14.0,!=0.13.2": PIN,
    "evidentia-core [worm]>=0.13.3,<0.14.0": "evidentia-core[worm]>=0.13.3,<0.14.0",
    "evidentia_core[worm, ai]~=0.13.3; python_version > '3'": (
        "evidentia-core[ai,worm]>=0.13.3,<0.14.0; python_version > '3'"
    ),
}


@pytest.mark.parametrize(
    ("target", "name", "text", "message"),
    [
        ("0.14.0rc1", "CHANGELOG.md", NO_NOTES, r"nothing under ## \[Unreleased\]"),
        (
            "0.14.0rc1",
            "CHANGELOG.md",
            SHORT_NOTES,
            r"0\.14\.0rc1.*\d+ bytes.*at least 1500.*## \[Unreleased\]",
        ),
        ("0.14.0rc1", "uv.lock", START["uv.lock"].replace("evidentia-ai", "x"), r"uv\.lock does not have evidentia-ai"),
        *(
            (
                "0.14.0rc1",
                AI,
                START[AI].replace(PIN, pin),
                rf"`>=0\.13\.3,<0\.14\.0`.*{re.escape(f'{AI} [dependencies] {pin!r} -> {form!r}')}\n",
            )
            for pin, form in UNMOVABLE_PINS.items()
        ),
        (
            "0.14.0",
            AI,
            f'{START[AI]}[project.optional-dependencies]\nworm = ["evidentia-core[worm]>=0.10.0,<0.11.0"]\n',
            r"\[optional-dependencies\.worm\] 'evidentia-core\[worm\]>=0\.10\.0,<0\.11\.0'"
            r" -> 'evidentia-core\[worm\]>=0\.13\.3,<0\.14\.0'\n",
        ),
        (
            "0.14.0rc1",
            AI,
            START[AI].replace(PIN, "evidentia-core=="),
            r"\[dependencies\] 'evidentia-core==', which is not a valid requirement\n",
        ),
        (
            "0.14.0rc1",
            "scripts/version_tracked_files.yaml",
            re.sub(r".*workspace_pins.*\n", "", MANIFEST),
            rf"{re.escape(f'[dependencies] {PIN!r}')}, which needs a workspace_pins entry.*version_tracked_files\.yaml\n",
        ),
        (
            "0.14.0rc1",
            "packages/evidentia-ui/package.json",
            '{\n  "version": "0.13.2"\n}\n',
            r"packages/evidentia-ui/package\.json should hold one json_version for 0\.13\.3.*finds 0",
        ),
        *(
            (
                "0.14.0rc1",
                "packages/evidentia-ui/package-lock.json",
                lock,
                r"packages/evidentia-ui/package-lock\.json should hold one npm_lock_version for 0\.13\.3.*finds 0",
            )
            for lock in (npm_lock("0.13.2", "0.13.3"), npm_lock("0.13.3", "0.13.2"))
        ),
        (
            "0.14.0rc1",
            "pyproject.toml",
            START["pyproject.toml"].partition("\n[tool.uv.sources]")[0],
            r"no workspace packages.*\[tool\.uv\.sources\]",
        ),
        (
            "0.14.0rc1",
            "scripts/version_tracked_files.yaml",
            MANIFEST.replace("packages/evidentia-ui/", "packages/gone/"),
            r"packages/gone/package\.json.*matches no tracked file",
        ),
        (
            "0.14.0rc1",
            "scripts/version_tracked_files.yaml",
            MANIFEST.replace("latest_final", "latest-final"),
            r"CITATION\.cff.*'follows'.*'current_build' or 'latest_final'",
        ),
        (
            "0.14.0",
            "docker/requirements.in",
            "urllib3>=2.7.0\n",
            r"anchor marker 'evidentia\[gui\]==' matched 0 lines in docker/requirements\.in",
        ),
        (
            "0.14.0",
            "docs/ROADMAP.md",
            ROADMAP.replace("- PLANNED", "- RESERVED"),
            r"v0\.14 is RESERVED.*has to be PLANNED",
        ),
        (
            "0.14.0",
            "docs/releases/plans/v0.15-plan.md",
            None,
            r"docs/ROADMAP\.md.*v0\.15.*releases/plans/v0\.15-plan\.md' does not exist",
        ),
        (
            "0.14.0",
            "README.md",
            README.replace("# Evidentia\n", "# Evidentia\n" + "x" * 11_000),
            r"README\.md.*bytes.*11300.*CHANGELOG\.md",
        ),
        (
            "0.14.0",
            "CHANGELOG.md",
            START["CHANGELOG.md"].replace("### Added", "**Theme**: *v0.14.0rc1 A new command*.\n\n### Added"),
            r"v0\.14\.0 would name 'v0\.14\.0rc1'.*reword the theme.*CHANGELOG\.md",
        ),
    ],
)
def test_an_edit_that_cannot_be_made_stops_all_of_them(
    repo: Callable[..., Repo], target: str, name: str, text: str | None, message: str
) -> None:
    here = repo(overrides={name: text})
    with pytest.raises(SystemExit, match=rf"(?s){message}.*No file was changed"):
        bump.main(["--to", target])
    assert here.changed() == set()


@pytest.mark.parametrize("form", sorted(set(UNMOVABLE_PINS.values())))
def test_a_pin_in_the_form_that_the_refusal_asks_for_is_moved(repo: Callable[..., Repo], form: str) -> None:
    here = repo(overrides={AI: START[AI].replace(PIN, form)})
    assert bump.main(["--to", "0.14.0rc1"]) == 0
    moved = form.replace(">=0.13.3,<0.14.0", ">=0.14.0rc1,<0.15.0")
    assert f'"{moved}"' in here.text(AI)


# ── What it writes ─────────────────────────────────────────────────────


def today() -> str:
    return datetime.datetime.now(datetime.UTC).strftime("%Y-%m-%d")


def test_a_candidate_moves_the_build_and_leaves_the_release(
    repo: Callable[..., Repo], capsys: pytest.CaptureFixture[str]
) -> None:
    here = repo(real_git=True)
    assert bump.main(["--to", "0.14.0rc1", "--from", "0.13.3"]) == 0

    assert here.changed() == OF_THE_BUILD
    pin = ">=0.14.0rc1,<0.15.0"
    assert here.text("packages/evidentia-ai/pyproject.toml") == package("evidentia-ai", "0.14.0rc1", pin)
    lock = here.text("uv.lock")
    assert (lock.count('version = "0.14.0rc1"'), lock.count('version = "0.13.3"')) == (3, 1)
    assert here.text("packages/evidentia-ui/package-lock.json") == npm_lock("0.14.0rc1", "0.14.0rc1")
    changelog = here.text("CHANGELOG.md")
    assert rv.block_versions(changelog) == ["0.14.0rc1", "0.13.3", "0.13.2", "0.13.1"]
    assert f"## [0.14.0rc1] - {today()}\n\n### Added\n\n- **A new command.**" in changelog
    assert "git tag -s v0.14.0rc1" in capsys.readouterr().out


def test_a_final_release_moves_both_and_turns_the_roadmap(repo: Callable[..., Repo]) -> None:
    here = repo("0.14.0rc1")
    assert bump.main(["--to", "0.14.0"]) == 0

    assert here.changed() == OF_THE_BUILD | OF_THE_RELEASE
    pin = ">=0.14.0,<0.15.0"
    assert here.text("packages/evidentia-ai/pyproject.toml") == package("evidentia-ai", "0.14.0", pin)
    assert here.text("CITATION.cff") == f"cff-version: 1.2.0\nversion: 0.14.0\ndate-released: '{today()}'\n"
    assert here.text("docker/requirements.in") == "evidentia[gui]==0.14.0\nurllib3>=2.7.0\n"
    changelog = here.text("CHANGELOG.md")
    assert rv.block_versions(changelog) == ["0.14.0", "0.13.3", "0.13.2", "0.13.1"]
    assert "### Fixed\n\n- A fix in the candidate.\n\n## [0.13.3]" in changelog
    readme = here.text("README.md")
    assert "evidentia:v0.14.0`" in readme
    assert re.findall(r"^\*\*v(\S+)", readme, re.MULTILINE) == ["0.14.0", "0.13.3", "0.13.2"]
    roadmap = here.text("docs/ROADMAP.md")
    turned = ROADMAP.replace("- PLANNED", "- SHIPPED").replace("- RESERVED", "- PLANNED")
    assert roadmap == turned.replace("v0.13.3 shipped", "v0.14.0 shipped")
    assert here.text("docs/wiki/6-project/roadmap.md") == sync_mirrors.render_mirror(roadmap, "docs/ROADMAP.md")


def test_a_patch_release_leaves_the_roadmap_headings(repo: Callable[..., Repo]) -> None:
    here = repo()
    assert bump.main(["--to", "0.13.4"]) == 0
    assert here.changed() == OF_THE_BUILD | OF_THE_RELEASE
    assert here.text("docs/ROADMAP.md") == ROADMAP.replace("v0.13.3 shipped", "v0.13.4 shipped")


@pytest.mark.parametrize("target", ["0.13.4rc1", "0.13.4", "0.14.0"])
def test_the_next_steps_fit_main_and_a_maintenance_branch(
    repo: Callable[..., Repo], capsys: pytest.CaptureFixture[str], target: str
) -> None:
    """Both have the same files at this point, so the command cannot know which of them it runs on."""
    repo()
    assert bump.main(["--to", target]) == 0
    steps = capsys.readouterr().out.partition("\nNext steps:\n")[2].splitlines()
    [on_main] = [line for line in steps if "open a pull request" in line]
    assert "`main`" in on_main
    assert "maintenance" not in on_main
    [on_the_branch] = [line for line in steps if "maintenance branch" in line]
    assert "no pull request" in on_the_branch
    assert "Step 2.B in docs/release-checklist.md" in on_the_branch
    assert "last commit of that branch" in on_the_branch
    [tag] = [line for line in steps if "git tag" in line]
    assert "Only with explicit approval" in tag
    assert f"`git tag -s v{target} <that commit>`" in tag


@pytest.mark.parametrize("target", ["0.14.0rc2", "0.14.0"])
def test_a_patch_from_a_maintenance_branch_stays_below_the_candidate(repo: Callable[..., Repo], target: str) -> None:
    """The tree is what Step 2.B of the checklist makes of it once 0.13.4 is out."""
    files = files_at("0.14.0rc1")
    block = "## [0.13.4] - 2027-01-12\n\n### Fixed\n\n- A rebuild.\n\n"
    carried = {name: files[name].replace("0.13.3", "0.13.4") for name in OF_THE_RELEASE}
    carried["CHANGELOG.md"] = files["CHANGELOG.md"].replace("## [0.13.3]", f"{block}## [0.13.3]")
    here = repo("0.14.0rc1", carried)
    assert bump.main(["--to", target]) == 0

    assert here.changed() == OF_THE_BUILD | (OF_THE_RELEASE if target == "0.14.0" else set())
    changelog = here.text("CHANGELOG.md")
    assert rv.block_versions(changelog) == [target, "0.13.4", "0.13.3", "0.13.2", "0.13.1"]
    assert f"\n{block}## [0.13.3]" in changelog
    if target == "0.14.0":
        listed = re.findall(r"^\*\*v(\S+)", here.text("README.md"), re.MULTILINE)
        assert listed == ["0.14.0", "0.13.4", "0.13.3"]


def test_every_file_keeps_its_line_endings(repo: Callable[..., Repo]) -> None:
    names = ("uv.lock", "packages/evidentia-ui/package-lock.json", "CHANGELOG.md", "README.md")
    crlf = {name: START[name].replace("\n", "\r\n") for name in names}
    here = repo(overrides=dict(crlf))
    bump.main(["--to", "0.13.4"])
    for name in OF_THE_BUILD | OF_THE_RELEASE:
        data = (here.root / name).read_bytes()
        assert data.count(b"\n") > 0
        assert data.count(b"\r\n") == (data.count(b"\n") if name in crlf else 0), name


def test_a_failed_write_puts_every_file_back(repo: Callable[..., Repo], monkeypatch: pytest.MonkeyPatch) -> None:
    here = repo()
    write_bytes = Path.write_bytes
    written: list[Path] = []

    def fail_on_the_fifth(path: Path, data: bytes) -> int:
        written.append(path)
        if len(written) == 5:
            write_bytes(path, data[:10])
            raise PermissionError(13, "Permission denied", str(path))
        return write_bytes(path, data)

    monkeypatch.setattr(Path, "write_bytes", fail_on_the_fifth)
    with pytest.raises(SystemExit, match=r"(?s)Permission denied.*No file was changed"):
        bump.main(["--to", "0.14.0"])
    assert len(set(written)) == 5
    assert here.changed() == set()


def test_a_file_that_cannot_be_put_back_is_named(repo: Callable[..., Repo], monkeypatch: pytest.MonkeyPatch) -> None:
    here = repo()
    write_bytes = Path.write_bytes

    def fail_on_the_lock(path: Path, data: bytes) -> int:
        if path.name != "uv.lock":
            return write_bytes(path, data)
        write_bytes(path, b"half")
        raise PermissionError(13, "Permission denied", str(path))

    monkeypatch.setattr(Path, "write_bytes", fail_on_the_lock)
    with pytest.raises(RuntimeError, match=r"(?s)Permission denied.*could not be put back.*git restore uv\.lock"):
        bump.main(["--to", "0.14.0"])
    assert here.changed() == {"uv.lock"}


def test_a_dry_run_lists_the_edits_and_writes_nothing(
    repo: Callable[..., Repo], capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    here = repo()
    monkeypatch.setattr(bump, "uncommitted_changes", lambda: ["?? notes.txt"])
    assert bump.main(["--to", "0.14.0", "--dry-run"]) == 0
    assert here.changed() == set()
    out = capsys.readouterr().out
    listed = {line.partition(":")[0].strip() for line in out.splitlines() if line.endswith("edit(s)")}
    assert listed == OF_THE_BUILD | OF_THE_RELEASE
    assert "[DRY RUN]" in out
    assert "not clean" in out
    assert "git tag" not in out


def test_the_requirements_can_be_regenerated_without_a_bump(
    repo: Callable[..., Repo], capsys: pytest.CaptureFixture[str]
) -> None:
    here = repo()
    assert bump.main(["--to", "0.13.3", "--regenerate-requirements", "--dry-run"]) == 0
    assert "would have run uv build" in capsys.readouterr().out
    assert here.changed() == set()


def test_the_regenerated_hashes_come_from_the_build_of_the_release(
    repo: Callable[..., Repo], monkeypatch: pytest.MonkeyPatch
) -> None:
    """The flag promises the hashes of release.yml, and another build backend writes other wheels."""
    here = repo()
    calls: list[list[str]] = []

    def run(command: list[str], **_options: object) -> subprocess.CompletedProcess[str]:
        calls.append(command)
        # git answers with a time, and the build fails, so that nothing runs after it
        return subprocess.CompletedProcess(command, int(command[0] == "uv"), "1700000000\n", "no build here")

    monkeypatch.setattr(bump, "__file__", str(here.root / "scripts" / "bump_version.py"))
    monkeypatch.setattr(subprocess, "run", run)
    assert bump.main(["--to", "0.13.3", "--regenerate-requirements"]) == 0

    [build] = [command for command in calls if command[0] == "uv"]
    release = (REPO_ROOT / ".github" / "workflows" / "release.yml").read_text(encoding="utf-8")
    assert f"run: {shlex.join(build)}\n" in release


def test_the_limits_are_the_ones_the_checks_use() -> None:
    assert check_docs_health.README_MAX_BYTES == 11_300
    for workflow in ("verify-changelog.yml", "release.yml"):
        text = (REPO_ROOT / ".github" / "workflows" / workflow).read_text(encoding="utf-8")
        assert f'"$body_size" -lt {bump.RELEASE_BODY_MIN_BYTES} ]' in text, workflow
