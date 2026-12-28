"""Workflows that call ``evidentia gap diff`` compare a pull request with the commit that it starts from."""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
from pathlib import Path

import pytest

from ._workflow_step import ROOT, Outcome, run_step, workflow

GUIDE = ROOT / "docs/github-action/README.md"
PULL_REQUEST = "github.event_name == 'pull_request'"
WORSE, BETTER = "not_implemented", "implemented"
GIT = {"GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_NOSYSTEM": "1"}

EVIDENTIA = """exec "$STEP_PYTHON" -I -X utf8 -c 'from evidentia.cli.main import app; app()' "$@" """
"""The command of this test environment, with the text encoding of the Ubuntu runner."""
UV = f"""
case "$1" in
  sync) echo "$PWD" >> "$RUNNER_TEMP/synced" ;;
  run) shift 3; {EVIDENTIA} ;;
esac
"""
"""``uv run --locked evidentia ...`` starts the same command."""


@pytest.fixture(params=["Meridian", "guide"])
def source(request: pytest.FixtureRequest, tmp_path: Path) -> str:
    """Our own workflow, or the one that the guide shows for a repository without the action."""
    if request.param == "Meridian":
        return "evidentia.yml"
    blocks = re.findall(r"^```yaml\n(.*?)^```", GUIDE.read_text(encoding="utf-8"), re.M | re.S)
    [block] = [block for block in blocks if "jobs:" in block and "evidentia gap diff" in block]
    copy = tmp_path / "guide.yml"
    copy.write_text(block, encoding="utf-8")
    return str(copy)


def scripts_of(source: str) -> tuple[str, dict[str, str]]:
    """The job of a workflow, and the script of each step that has one."""
    [(job, details)] = workflow(source)["jobs"].items()
    steps = [step for step in details["steps"] if "run" in step]
    assert {step.get("if", PULL_REQUEST) for step in steps} == {PULL_REQUEST}, "a pull request skips a script"
    return job, {step["name"]: step["run"] for step in steps}


def pull_request(root: Path, source: str, before: str | None, after: str) -> dict[str, Outcome]:
    """Run the scripts of the job on a merge commit, until one fails. Nothing is in the cache.

    ``before`` is None if the base commit has no inventory.
    """
    work = root / "work"
    git = shutil.which("git")
    assert git
    job, scripts = scripts_of(source)
    [inventory] = set(re.findall(r"--inventory (\S+)", " ".join(scripts.values())))

    def commit(state: str | None, *parents: str) -> str:
        if state:
            path = work / inventory
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(json.dumps({"organization": "Meridian", "controls": [{"id": "AC-2", "status": state}]}))
        given = [option for parent in parents for option in ("-p", parent)]
        run("add", "--all")
        return run("commit-tree", *given, "-m", state or "no inventory", run("write-tree"))

    def run(*arguments: str) -> str:
        identity = {f"GIT_{who}_{what}": "dev" for who in ("AUTHOR", "COMMITTER") for what in ("NAME", "EMAIL")}
        done = subprocess.run(
            [git, *arguments], cwd=work, env={**os.environ, **GIT, **identity}, capture_output=True, check=True
        )
        return done.stdout.decode().strip()

    work.mkdir()
    run("init", "--quiet")
    base = commit(before)
    run("checkout", "--quiet", "--detach", commit(after, base, commit(after, base)))

    done: dict[str, Outcome] = {}
    for name in scripts:
        done[name] = run_step(
            root,
            source,
            job,
            name,
            runner={**GIT, "EVIDENTIA_GAP_STORE_DIR": str(root / "store")},
            tools={"evidentia": EVIDENTIA, "git": f'exec "{Path(git).as_posix()}" "$@"', "pip": ":", "uv": UV},
        )
        if done[name].returncode:
            break
    return done


def test_a_regression_stops_the_pull_request(source: str, tmp_path: Path) -> None:
    """The report of the pull request itself must never stand in for a baseline that is missing."""
    done = pull_request(tmp_path, source, BETTER, WORSE)

    _, scripts = scripts_of(source)
    assert list(done) == list(scripts), "every step runs, and the last one is the gate"
    gate = list(done.values())[-1]
    assert gate.returncode == 3, gate.log
    assert "ac-2" in gate.log.lower()


def test_an_improvement_passes(source: str, tmp_path: Path) -> None:
    done = pull_request(tmp_path, source, WORSE, BETTER)

    assert {name: outcome.log for name, outcome in done.items() if outcome.returncode} == {}
    _, scripts = scripts_of(source)
    assert list(done) == list(scripts)
    if source == "evidentia.yml":
        synced = [Path(line).name for line in (tmp_path / "temp/synced").read_text(encoding="utf-8").splitlines()]
        assert synced == ["work", "base"], "a change to a catalog shows only if the base side has its own"


def test_a_pull_request_that_adds_the_inventory_does_not_pass(source: str, tmp_path: Path) -> None:
    """There is nothing to compare it with. The guide names the step that stops the job."""
    *_, (step, outcome) = pull_request(tmp_path, source, None, BETTER).items()

    assert outcome.returncode, outcome.log
    assert "--inventory" in outcome.log
    if source != "evidentia.yml":
        assert f'fails in the step "{step}"' in " ".join(GUIDE.read_text(encoding="utf-8").split())
