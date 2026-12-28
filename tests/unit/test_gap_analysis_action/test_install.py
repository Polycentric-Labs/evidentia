"""Which release the action installs, and what it does when the index does not have it."""

from __future__ import annotations

import importlib.util
import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path
from types import ModuleType

import pytest

from ._project import ACTION, ROOT, Project, build_release, build_wheel, inventory
from ._runner import ActionResult, github_bash
from .conftest import NEW, OLD

RELEASE_LINE = re.compile(r"^(\s*EVIDENTIA_RELEASE: )'([^']+)'$", re.MULTILINE)


@pytest.fixture
def index(project: Project) -> Path:
    """The package index, with two releases on it. pip looks nowhere else, and every run installs again."""
    folder = project.folder / "index"
    for version in (OLD, NEW):
        build_release(folder, version)
    del project.inputs["wheel-dir"]
    # As a URL, because pip splits this variable at spaces and the temporary folder can have one in its path.
    project.environment["PIP_FIND_LINKS"] = folder.as_uri()
    project.reuses_environments = False
    return folder


def files_of_release(project: Project, version: str) -> None:
    """Use the action as the tag of another release has it."""
    folder = project.folder / "action"
    shutil.copytree(ACTION, folder)
    text, count = RELEASE_LINE.subn(rf"\g<1>'{version}'", (folder / "action.yml").read_text(encoding="utf-8"))
    assert count == 1
    (folder / "action.yml").write_text(text, encoding="utf-8")
    project.action = folder


def test_the_action_names_the_release_that_it_belongs_to() -> None:
    [(_, release)] = RELEASE_LINE.findall((ACTION / "action.yml").read_text(encoding="utf-8"))
    built = re.search(r'^version = "(.+)"$', (ROOT / "packages/evidentia/pyproject.toml").read_text("utf-8"), re.M)
    assert built and release == built[1], "scripts/version_tracked_files.yaml has to list this line"


def test_a_clean_runner_gets_the_release_of_the_action(project: Project, index: Path) -> None:
    """Without help from the workspace, where modules with well-known names lie on the path of Python."""
    files_of_release(project, OLD)
    trap = "raise SystemExit('imported from the repository')\n"
    planted = {f"{name}.py": trap for name in ("json", "argparse", "evidentia_stand_in", "pip", "venv")}

    result = project.run(project.push(inventory(), files=planted), environment={"PYTHONPATH": "."})

    assert not result.failed, result.log
    assert result.outputs["evidentia-version"] == OLD, "newer releases are left alone"
    assert result.annotations == []
    assert project.job and project.job.path == [], "the job keeps its own Python"


def python_for_linux(home: Path) -> Path:
    """GitHub's build of Python, which finds its library only where a hosted runner has it.

    The name of the library is made up. The real Python that runs behind this script can be linked
    to one as well, and it would load an empty file that has the right name.
    """
    for folder in ("bin", "lib"):
        (home / folder).mkdir(parents=True)
    (home / "lib/libpython.test").touch()
    script = f"""#!/usr/bin/env bash
IFS=:
for folder in $LD_LIBRARY_PATH; do
  [ ! -e "$folder/libpython.test" ] || exec "{Path(sys.executable).as_posix()}" "$@"
done
echo "$0: error while loading shared libraries: libpython.test: cannot open shared object file" >&2
exit 127
"""
    python = home / "bin/python"
    python.write_text(script, encoding="utf-8", newline="\n")
    python.chmod(0o755)
    return python


@pytest.mark.parametrize("named_by_the_job", [[], ["other"]], ids=["nothing", "another folder"])
def test_a_runner_that_github_does_not_host(project: Project, named_by_the_job: list[str]) -> None:
    """A self-hosted runner has a tool folder of its own, and so has a job container on any runner."""
    home, others = project.folder / "_tool/Python/3.12.1/x64", [project.folder / name for name in named_by_the_job]
    project.python = python_for_linux(home)
    calls = project.folder / "calls"
    environment = {"RUNNER_OS": "Linux", "EVIDENTIA_TEST_CALLS": str(calls)}
    if others:
        environment["LD_LIBRARY_PATH"] = ":".join(folder.as_posix() for folder in others)
    project.push(inventory())

    result = project.run(project.pull_request(inventory({"CE.1": "planned"})), environment=environment)

    assert result.outputs["result"] == "regression", result.log
    assert "Compliance regression" in result.messages("error"), "the last step starts too"
    # An empty entry would be the workspace, where the pull request can put a library of its own.
    [libraries] = {json.loads(line)["libraries"] for line in calls.read_text(encoding="utf-8").splitlines()}
    assert [Path(folder) for folder in libraries.split(os.pathsep)] == [home / "lib", *others]


def test_a_release_that_the_index_does_not_have_yet(project: Project, index: Path) -> None:
    """On the commit that bumps the version, and for the minutes in which the packages are uploaded."""
    files_of_release(project, "0.15.0rc1")
    build_wheel(index, "evidentia-core", "0.15.0rc1")

    before = project.run(project.push(inventory()))

    assert not before.failed, before.log
    assert before.outputs["evidentia-version"] == NEW
    assert "0.15.0rc1" in before.messages("warning") and NEW in before.messages("warning")
    # pip goes back to an older release for a Python that is too new as well, and does not say so.
    assert "Python {}.{}".format(*sys.version_info) in before.messages("warning")

    build_release(index, "0.15.0rc1")
    after = project.run(project.push(inventory()))

    assert after.outputs["evidentia-version"] == "0.15.0rc1", after.log
    assert after.annotations == []


def variables_of_the_documented_step(project: Project) -> dict[str, str]:
    """What the step of the reference adds to the job. The reference has one step that adds something."""
    [script] = re.findall(r"^ +run: (.*GITHUB_ENV.*)$", (ACTION / "README.md").read_text(encoding="utf-8"), re.M)
    # As a URL, because pip splits this variable at spaces too.
    workspace = (project.folder / project.work / "controls").as_uri()
    added = project.folder / "added"
    environment = {**os.environ, "GITHUB_ENV": added.as_posix(), "GITHUB_WORKSPACE": workspace}
    subprocess.run([github_bash(), "-e", "-o", "pipefail", "-c", script], env=environment, check=True)
    lines = added.read_text(encoding="utf-8").splitlines()
    return dict(line.split("=", 1) for line in lines)


def test_a_constraints_file_fixes_the_other_packages(project: Project, index: Path) -> None:
    """The reference recommends it, because the action itself only limits the packages of Evidentia."""
    for version in ("1.0", "1.1"):
        build_wheel(index, "some-library", version)
    for release in (OLD, NEW):
        build_wheel(index, "evidentia-core", release, requires=("some-library>=1",))
    files_of_release(project, NEW)
    variables = variables_of_the_documented_step(project)
    assert list(variables) == ["PIP_CONSTRAINT"]

    def installed(constraints: str) -> ActionResult:
        event = project.push(inventory(), files={".github/evidentia-constraints.txt": constraints})
        return project.run(event, environment=variables)

    newest = project.run(project.push(inventory()))
    assert "some-library-1.1" in newest.log, "without a file, pip takes the newest one"

    fixed = installed(f"evidentia=={NEW}\nevidentia-core=={NEW}\nsome-library==1.0\n")
    assert not fixed.failed, fixed.log
    assert "some-library-1.0" in fixed.log and "some-library-1.1" not in fixed.log
    assert fixed.outputs["evidentia-version"] == NEW and fixed.annotations == []

    outdated = installed(f"evidentia=={OLD}\nevidentia-core=={OLD}\nsome-library==1.0\n")
    assert outdated.outputs["evidentia-version"] == OLD, outdated.log
    assert f"Evidentia {OLD} instead of {NEW}" in outdated.messages("warning")


def test_a_version_in_the_workflow_is_never_replaced(project: Project, index: Path) -> None:
    event = project.push(inventory())
    assert project.run(event, evidentia_version=f"v{OLD}").outputs["evidentia-version"] == OLD

    result = project.run(event, evidentia_version="0.15.0")

    assert result.failed
    assert "evidentia==0.15.0" in result.messages("error")
    assert result.outputs["evidentia-version"] == ""


def test_text_that_is_not_a_version(project: Project) -> None:
    result = project.run(project.push(inventory()), evidentia_version="0.13; touch INJECTED", wheel_dir="")

    assert result.failed
    assert "evidentia-version" in result.messages("error")
    assert project.job and not (project.job.workspace / "INJECTED").exists()


def test_a_folder_of_wheels_needs_both_packages(project: Project) -> None:
    folder = project.folder / "wheels"
    build_wheel(folder, "evidentia-core", NEW)

    result = project.run(project.push(inventory()), wheel_dir=str(folder))

    assert result.failed
    assert "wheel-dir" in result.messages("error")


# ── the text that pip gets ───────────────────────────────────────────────────


@pytest.fixture(scope="module")
def steps() -> ModuleType:
    spec = importlib.util.spec_from_file_location("gap_analysis_steps", ACTION / "gap_analysis.py")
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.mark.parametrize(
    ("text", "limits"),
    [
        ("0.13.3", "==0.13.3"),
        ("v0.13.3", "==0.13.3"),
        ("0.14.0rc1", "==0.14.0rc1"),
        ("==0.13.*", "==0.13.*"),
        (">=0.7,<0.8", ">=0.7,<0.8"),
        (">= 0.13, != 0.13.1", ">= 0.13,!= 0.13.1"),
        ("~=0.13.0", "~=0.13.0"),
        ("latest", ""),
        ("Latest", ""),
    ],
)
def test_forms_of_a_version(steps: ModuleType, text: str, limits: str) -> None:
    assert steps.requirements(text, "") == [f"evidentia{limits}", f"evidentia-core{limits}"]
    assert steps.requirements(text, "[sigstore]")[1] == f"evidentia-core[sigstore]{limits}"


@pytest.mark.parametrize(
    "text",
    [
        "0.13.3 --index-url https://example.org/simple",
        "git+https://example.org/evidentia",
        "@ https://example.org/evidentia.whl",
        "--pre",
        "[sigstore]",
        ">=0.13,",
        "newest",
    ],
)
def test_pip_options_and_addresses_are_not_versions(steps: ModuleType, text: str) -> None:
    with pytest.raises(steps.Stop, match="is not a version"):
        steps.requirements(text, "")
