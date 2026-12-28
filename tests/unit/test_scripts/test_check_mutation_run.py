"""The weekly mutation run: its settings load, its workflow hides no failure, and its result is checked.

Until 2026-12-28 mutmut stopped while it loaded its settings, and the workflow was green all the same.
"""

from __future__ import annotations

import dataclasses
import importlib.util
import json
import re
import shutil
import sys
import tomllib
import warnings
from collections.abc import Iterator
from pathlib import Path
from types import ModuleType
from typing import Any

import pytest

from ._workflow_step import ROOT, Outcome, find_step, run_step, workflow

SCRIPT = ROOT / "scripts" / "check_mutation_run.py"
WORKFLOW, JOB = "mutmut.yml", "mutation-run"
EXPORTED = "mutants/mutmut-cicd-stats.json"

# What mutmut 3.10.0 exported on 2026-12-28 for the settings in pyproject.toml.
REAL_RUN = {
    "killed": 1970,
    "survived": 980,
    "total": 2959,
    "no_tests": 9,
    "skipped": 0,
    "suspicious": 0,
    "timeout": 0,
    "check_was_interrupted_by_user": 0,
    "segfault": 0,
}
NOTHING = dict.fromkeys(REAL_RUN, 0)


@pytest.fixture(scope="module")
def script() -> ModuleType:
    spec = importlib.util.spec_from_file_location("check_mutation_run_under_test", SCRIPT)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


def check(script: ModuleType, folder: Path, content: object) -> int:
    path = folder / "stats.json"
    path.write_text(content if isinstance(content, str) else json.dumps(content), encoding="utf-8")
    result = script.main([str(path)])
    assert isinstance(result, int)
    return result


def test_a_run_with_survivors_passes_and_prints_its_counts(
    script: ModuleType, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    assert check(script, tmp_path, REAL_RUN) == 0
    printed = capsys.readouterr()
    assert printed.err == ""
    counts = dict(re.findall(r"^ *(.+?): +(\d+)$", printed.out, re.MULTILINE))
    assert counts == {
        "created": "2959",
        "killed": "1970",
        "survived": "980",
        "timed out": "0",
        "crashed Python": "0",
        "unclear result": "0",
        "skipped": "0",
        "no selected test reaches them": "9",
        "interrupted": "0",
        "not checked": "0",
    }
    assert "2950 mutants were tested. Score: 66.8 percent" in printed.out


@pytest.mark.parametrize(
    ("counts", "reason"),
    [
        pytest.param(NOTHING, "mutmut tested no mutant", id="none created"),
        pytest.param({**NOTHING, "total": 9, "no_tests": 9}, "mutmut tested no mutant", id="no test reaches one"),
        pytest.param({**NOTHING, "total": 4, "skipped": 4}, "mutmut tested no mutant", id="all skipped"),
        pytest.param({**NOTHING, "total": 7, "survived": 7}, "No test noticed a mutant", id="none killed"),
        pytest.param({**NOTHING, "total": 7, "segfault": 7}, "No test noticed a mutant", id="all crashed"),
        pytest.param({**REAL_RUN, "total": 3000}, "41 mutants were not checked", id="stopped half way"),
        pytest.param({**REAL_RUN, "total": 2000}, "add up to 2959, not to 2000", id="more results than mutants"),
    ],
)
def test_a_run_that_shows_nothing_fails(
    script: ModuleType, tmp_path: Path, capsys: pytest.CaptureFixture[str], counts: dict[str, int], reason: str
) -> None:
    assert check(script, tmp_path, counts) == 1
    assert reason in capsys.readouterr().err


@pytest.mark.parametrize(
    "content",
    [
        "",
        "{",
        "[]",
        {},
        {key: count for key, count in REAL_RUN.items() if key != "survived"},
        {**REAL_RUN, "killed": "1970"},
        {**REAL_RUN, "killed": True},
        {**REAL_RUN, "killed": -1},
    ],
    ids=["empty", "broken", "list", "no counts", "one count missing", "text", "boolean", "negative"],
)
def test_statistics_of_another_form_fail(
    script: ModuleType, tmp_path: Path, capsys: pytest.CaptureFixture[str], content: object
) -> None:
    assert check(script, tmp_path, content) == 1
    assert capsys.readouterr().err.startswith("::error::")


def test_a_missing_file_fails(script: ModuleType, tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert script.main([str(tmp_path / "none.json")]) == 1
    assert "none.json is missing" in capsys.readouterr().err


# --- The settings ---


def settings() -> dict[str, Any]:
    table = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))["tool"]["mutmut"]
    assert isinstance(table, dict)
    return table


@pytest.fixture
def mutmut_configuration(monkeypatch: pytest.MonkeyPatch) -> Iterator[ModuleType]:
    monkeypatch.chdir(ROOT)
    from mutmut import configuration

    configuration.reset_config()
    yield configuration
    configuration.reset_config()


def test_the_locked_mutmut_loads_the_settings(mutmut_configuration: ModuleType) -> None:
    """mutmut ignores a name it does not know, and only warns about an old one."""
    with warnings.catch_warnings():
        warnings.simplefilter("error")
        loaded = mutmut_configuration.config()
    known = {field.name for field in dataclasses.fields(mutmut_configuration.Config)}
    assert settings().keys() <= known
    assert [path.as_posix() for path in loaded.source_paths] == settings()["source_paths"]


def linked_sources() -> dict[str, Path]:
    """The links below ``src/`` that the workflow makes, and the folder that each one points to."""
    commands = find_step(WORKFLOW, JOB, "Lay out the sources")["run"]
    links = re.findall(r"^ln -s \.\./(\S+) (src/\S+)$", commands, re.MULTILINE)
    return {link: ROOT / target for target, link in links}


def test_each_part_of_the_scope_has_code_and_tests() -> None:
    """mutmut says nothing when a path is gone, so a renamed package would leave the run without a word."""
    links = linked_sources()
    assert sorted(links) == sorted(settings()["source_paths"])
    assert settings()["only_mutate"]
    for pattern in settings()["only_mutate"]:
        [link] = [link for link in links if pattern.startswith(link + "/")]
        assert list(links[link].glob(pattern.removeprefix(link + "/") + ".py")), pattern
    for path in [*settings()["also_copy"], *settings()["pytest_add_cli_args_test_selection"]]:
        assert (ROOT / path).is_dir(), path


# --- The workflow ---


def count_the_mutants(root: Path, exported: str) -> Outcome:
    """Run the step with a mutmut that exports ``exported``, or nothing at all."""
    scripts = root / "work" / "scripts"
    scripts.mkdir(parents=True)
    shutil.copy(SCRIPT, scripts)
    (root / "work" / "mutants").mkdir()
    save = f"printf '%s' '{exported}' > {EXPORTED}" if exported else "echo 'No previous mutation data found.'"
    uv = f"""
        case "$*" in
          "run --locked mutmut export-cicd-stats") {save} ;;
          "run --locked python "*) shift 3; exec "$STEP_PYTHON" "$@" ;;
          *) exit 98 ;;
        esac
    """
    return run_step(root, WORKFLOW, JOB, "Count the mutants", tools={"uv": uv})


def test_the_job_passes_with_survivors(tmp_path: Path) -> None:
    outcome = count_the_mutants(tmp_path, json.dumps(REAL_RUN))
    assert outcome.returncode == 0, outcome.log
    assert re.search(r"survived: +980", outcome.log)


@pytest.mark.parametrize(
    ("exported", "reason"),
    [("", "is missing"), (json.dumps(NOTHING), "mutmut tested no mutant")],
    ids=["nothing exported", "zero mutants"],
)
def test_the_job_fails_without_tested_mutants(tmp_path: Path, exported: str, reason: str) -> None:
    """``mutmut export-cicd-stats`` ends with exit code 0 when it has nothing to export."""
    outcome = count_the_mutants(tmp_path, exported)
    assert outcome.returncode == 1, outcome.log
    assert reason in outcome.log


def test_a_crash_of_mutmut_fails_the_job(tmp_path: Path) -> None:
    outcome = run_step(tmp_path, WORKFLOW, JOB, "Run mutmut", tools={"uv": "echo TypeError; exit 1"})
    assert outcome.calls_of("uv") == [["run", "--locked", "mutmut", "run"]]
    assert outcome.returncode == 1, outcome.log


def test_no_step_hides_a_failure() -> None:
    job = workflow(WORKFLOW)["jobs"][JOB]
    assert "continue-on-error" not in job
    for step in job["steps"]:
        assert "continue-on-error" not in step
        assert not re.search(r"\|\||\bset \+e\b|(?<!\|)\|(?!\|)", step.get("run", "")), step["name"]
