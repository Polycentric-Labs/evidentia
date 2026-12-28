"""Properties of action.yml and of its smoke job that a run does not show."""

from __future__ import annotations

import json
import re
import tomllib
from typing import Any

import pytest
import yaml

from ._project import ACTION, ROOT

FILE = ACTION / "action.yml"
SMOKE_JOB = ROOT / ".github/workflows/action-smoke-test.yml"


@pytest.fixture(scope="module")
def action() -> dict[str, Any]:
    source: dict[str, Any] = yaml.safe_load(FILE.read_text(encoding="utf-8"))
    return source


def test_the_names_that_workflows_already_use(action: dict[str, Any]) -> None:
    """GitHub only warns about an input that does not exist, and gives an empty text for such an output."""
    inputs = {
        "inventory",
        "frameworks",
        "evidentia-version",
        "python-version",
        "github-token",
        "fail-on-regression",
        "emit-oscal-ar",
        "emit-sigstore-bundle",
        "output-dir",
    }
    outputs = {"gap-report-path", "baseline-path", "diff-markdown-path", "oscal-ar-path", "sigstore-bundle-path"}
    assert inputs <= set(action["inputs"])
    assert outputs <= set(action["outputs"])
    required = {name for name, definition in action["inputs"].items() if definition.get("required")}
    assert required == {"inventory", "github-token"}, "a new required input would break every workflow"


def test_no_script_holds_an_expression(action: dict[str, Any]) -> None:
    """GitHub pastes the value into the script before Bash reads it, so quotes in the script do not help."""
    scripts = [step["run"] for step in action["runs"]["steps"] if "run" in step]
    assert len(scripts) >= 4
    assert [script for script in scripts if "${{" in script] == []


def test_zizmor_reads_the_action() -> None:
    """It reports such an expression, and a pull request cannot be merged with a finding."""
    workflow = yaml.safe_load((ROOT / ".github/workflows/zizmor.yml").read_text(encoding="utf-8"))
    [step] = [step for step in workflow["jobs"]["zizmor"]["steps"] if "zizmor-action" in step["uses"]]
    assert any(FILE.is_relative_to(ROOT / folder) for folder in step["with"]["inputs"].split())


def test_only_the_comment_gets_the_token(action: dict[str, Any]) -> None:
    """The tool reads an evidentia.yaml that the pull request controls, and that file can quote the environment."""
    with_token = [
        step["name"] for step in action["runs"]["steps"] if re.search(r"token|secrets", json.dumps(step), re.I)
    ]
    assert with_token == ["Comment on the pull request"]


def test_other_actions_are_pinned_to_a_commit() -> None:
    """Dependabot moves the commit and the version behind it together, if both are in this form."""
    uses = [line.strip() for line in FILE.read_text(encoding="utf-8").splitlines() if re.match(r"\s*(- )?uses:", line)]
    assert len(uses) >= 5
    assert [line for line in uses if not re.fullmatch(r"uses: [\w./-]+@[0-9a-f]{40}  # v\d+\.\d+\.\d+", line)] == []


def test_the_smoke_job_builds_every_package_that_the_command_needs() -> None:
    """pip gets a wheel that is not in the folder from PyPI. The job would test older code then, and stay green."""
    needs: dict[str, set[str]] = {}
    for file in (ROOT / "packages").glob("*/pyproject.toml"):
        project = tomllib.loads(file.read_text(encoding="utf-8"))["project"]
        needs[project["name"]] = set(re.findall(r"^evidentia[\w-]*", "\n".join(project["dependencies"]), re.M))
    needed, todo = set[str](), {"evidentia"}
    while todo:
        needed |= todo
        todo = set[str]().union(*(needs[name] for name in todo)) - needed

    assert set(packages_of_the_smoke_job()) == needed


def packages_of_the_smoke_job() -> list[str]:
    [built] = re.findall(r"for package in (.*); do", SMOKE_JOB.read_text(encoding="utf-8"))
    return built.split()


def test_a_change_to_anything_that_the_smoke_job_uses_starts_it() -> None:
    """A dependency limit that pip cannot meet is enough to stop the action, whichever package has it."""
    workflow = yaml.safe_load(SMOKE_JOB.read_text(encoding="utf-8"))
    paths = workflow[True]["pull_request"]["paths"]  # YAML reads the key "on" as a truth value.
    [steps] = [job["steps"] for job in workflow["jobs"].values()]
    used = [f"packages/{package}/pyproject.toml" for package in packages_of_the_smoke_job()]
    used += [step["with"]["inventory"] for step in steps if "inventory" in step.get("with", {})]
    used += [f"{step['uses'][2:]}/action.yml" for step in steps if step.get("uses", "").startswith("./")]
    used += re.findall(r"tests/\S+\.py", "\n".join(step.get("run", "") for step in steps))
    assert len(used) >= 11 and all((ROOT / path).is_file() for path in used), used

    folders = [path.removesuffix("**") for path in paths if path.endswith("/**")]
    assert [path for path in used if not path.startswith(tuple(folders))] == []
