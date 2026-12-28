"""The life of a repository that uses the action, with the real ``evidentia`` command.

The other files use a stand-in for the command, because it answers faster. Here the command is the
installed one of this test environment. On a clean runner, which has none, EVIDENTIA_ACTION_WHEELS
names a folder with the wheels of the release, and pip installs them with all they need.
"""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path

import pytest

from ._project import INVENTORY, Project, inventory

WHEELS = os.environ.get("EVIDENTIA_ACTION_WHEELS")


@pytest.fixture
def repository(project: Project) -> Project:
    if WHEELS:
        project.inputs["wheel-dir"] = WHEELS
        project.environment.clear()
    else:
        command = [sys.executable, "-I", "-c", "from evidentia.cli.main import app; app()"]
        project.environment["EVIDENTIA_TEST_COMMAND"] = json.dumps(command)
    return project


def test_pushes_and_pull_requests(repository: Project) -> None:
    first = repository.run(repository.push(inventory({"CE.5": "not_implemented"})), emit_oscal_ar="true")
    assert not first.failed, first.log
    assert first.outputs["result"] == "not-compared"
    assert first.outputs["baseline-path"] == ""
    assert Path(first.outputs["oscal-ar-path"]).is_file()

    second = repository.run(repository.push(inventory()))
    assert not second.failed, second.log
    assert len(repository.service.cache) == 2

    # Worse than the second push and as good as the first: an old baseline would let it pass.
    worse = repository.run(repository.pull_request(inventory({"CE.5": "not_implemented"})))
    assert worse.failed, worse.log
    assert worse.outputs["result"] == "regression"
    assert "New gap: CE.5" in worse.messages("error")

    repository.push(inventory({"CE.1": "partially_implemented"}))
    better = repository.run(repository.pull_request(inventory()))
    assert not better.failed, better.log
    assert better.outputs["result"] == "no-regression"
    summary = json.loads(Path(better.outputs["diff-json-path"]).read_text(encoding="utf-8"))["summary"]
    assert (summary["closed"], summary["opened"]) == (1, 0)


def test_the_first_pull_request_of_a_repository_without_any_baseline(repository: Project) -> None:
    repository.push(inventory())

    result = repository.run(repository.pull_request(inventory({"CE.2": "planned"})))

    assert result.failed, result.log
    assert result.outputs["result"] == "regression"
    assert repository.service.cache == [], "a pull request must not record a baseline"


def test_an_inventory_that_the_pull_request_adds(repository: Project) -> None:
    repository.push(files={"README.md": "Nothing about controls yet\n"})

    result = repository.run(repository.pull_request(inventory({"CE.2": "planned"})))

    assert not result.failed, result.log
    assert result.outputs["result"] == "not-compared"
    assert INVENTORY in result.messages("warning")
    assert "no regression" not in (result.summary + result.log).lower()
