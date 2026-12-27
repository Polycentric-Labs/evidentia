"""The tag, the package files and the changelog name one version before anything is built."""

from __future__ import annotations

import shutil
from pathlib import Path

import pytest

from ._workflow_step import ROOT, Outcome, run_step, workflow

STEP = "Check that the tag, the packages and the changelog name one version"
PACKAGES = sorted(path.parent.name for path in ROOT.glob("packages/*/pyproject.toml"))


def repository(root: Path, version: str, *, changelog: str | None = None, other: tuple[str, str] | None = None) -> None:
    """A checkout with one version everywhere, except for the package named in ``other``."""
    work = root / "work"
    (work / "scripts").mkdir(parents=True)
    shutil.copy(ROOT / "scripts/check_release_tag.py", work / "scripts")
    versions = {"evidentia-workspace": version, **dict.fromkeys(PACKAGES, version), **dict([other] if other else [])}
    for name, its_version in versions.items():
        folder = work if name == "evidentia-workspace" else work / "packages" / name
        folder.mkdir(parents=True, exist_ok=True)
        text = f'[tool.first]\nversion = "9.9.9"\n\n[project]\nname = "{name}"\nversion = "{its_version}"\n'
        (folder / "pyproject.toml").write_text(text, encoding="utf-8")
    (work / "CHANGELOG.md").write_text(
        f"# Changelog\n\n## [Unreleased]\n\n## [{changelog or version}] - 2026-12-25\n\nText\n\n"
        "## [0.13.3] - 2026-12-01\n\n## [0.13.2] - 2026-10-21\n",
        encoding="utf-8",
    )


def check(root: Path, event: str, ref_name: str) -> Outcome:
    return run_step(root, "release.yml", "gate", STEP, runner={"GITHUB_EVENT_NAME": event, "GITHUB_REF_NAME": ref_name})


@pytest.mark.parametrize("version", ["0.14.0", "0.14.0rc1", "0.13.3"])
def test_one_version_everywhere_passes(tmp_path: Path, version: str) -> None:
    repository(tmp_path, version)
    outcome = check(tmp_path, "push", f"v{version}")
    assert outcome.returncode == 0, outcome.log


@pytest.mark.parametrize(
    ("tag", "version", "changelog", "other"),
    [
        ("v0.14.0", "0.14.0rc1", None, None),
        ("v0.14.0rc1", "0.14.0", None, None),
        ("v0.14.0rc2", "0.14.0rc1", None, None),
        ("v0.14.0-rc.1", "0.14.0rc1", None, None),
        ("0.14.0", "0.14.0", None, None),
        ("vv0.14.0", "0.14.0", None, None),
        ("v0.14.0rc1", "0.14.0rc1", "0.14.0", None),
        ("v0.14.0", "0.14.0", "0.14.0rc3", None),
        ("v0.14.0rc1", "0.14.0rc1", None, ("evidentia-mcp", "0.13.3")),
        ("v0.14.0", "0.14.0", None, ("evidentia-workspace", "0.14.0rc3")),
    ],
)
def test_a_version_that_differs_anywhere_stops_the_release(
    tmp_path: Path, tag: str, version: str, changelog: str | None, other: tuple[str, str] | None
) -> None:
    repository(tmp_path, version, changelog=changelog, other=other)
    outcome = check(tmp_path, "push", tag)
    assert outcome.returncode == 1, outcome.log
    assert "::error::" in outcome.log


def test_a_changelog_without_a_block_stops_the_release(tmp_path: Path) -> None:
    repository(tmp_path, "0.14.0")
    (tmp_path / "work/CHANGELOG.md").write_text("# Changelog\n\n## [Unreleased]\n", encoding="utf-8")
    assert check(tmp_path, "push", "v0.14.0").returncode == 1


@pytest.mark.parametrize("ref_name", ["main", "v0.12.0"])
def test_a_preflight_compares_the_packages_with_the_changelog(tmp_path: Path, ref_name: str) -> None:
    repository(tmp_path / "same", "0.14.0rc1")
    assert check(tmp_path / "same", "workflow_dispatch", ref_name).returncode == 0
    repository(tmp_path / "different", "0.14.0rc1", changelog="0.14.0")
    assert check(tmp_path / "different", "workflow_dispatch", ref_name).returncode == 1


def test_nothing_is_built_before_the_check() -> None:
    jobs = workflow("release.yml")["jobs"]
    checkout, first = jobs["gate"]["steps"][:2]
    assert checkout["uses"].startswith("actions/checkout@")
    assert first["name"] == STEP
    assert "gate" in jobs["build"]["needs"]
