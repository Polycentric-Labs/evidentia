"""A command that meets a former name says so, and a new report carries the current one."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import warnings
from collections.abc import Iterator
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest
import yaml
from evidentia.cli.main import app
from evidentia_ai.explain.models import PlainEnglishExplanation
from evidentia_core.gap_analyzer import GapAnalyzer
from evidentia_core.models.control import ControlImplementation, ControlInventory, ControlStatus
from typer.testing import CliRunner, Result

OLD_FRAMEWORK, NEW_FRAMEWORK = "occ-sr-26-02", "occ-sr-26-2"
OLD_CADENCE, NEW_CADENCE = "occ-2026-13a-model-risk", "occ-2026-13-model-risk"
FRAMEWORK_NOTICE = (
    f"Warning: the framework ID {OLD_FRAMEWORK!r} is now {NEW_FRAMEWORK!r}. The former name works until v2.0.0."
)
CADENCE_NOTICE = (
    f"Warning: the cadence slug {OLD_CADENCE!r} is now {NEW_CADENCE!r}. The former name works until v2.0.0."
)


@pytest.fixture
def _as_in_a_terminal() -> Iterator[None]:
    """Python hides a DeprecationWarning, and pytest shows it."""
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", DeprecationWarning)
        yield


def _run(*arguments: str | Path) -> Result:
    return CliRunner().invoke(app, [str(argument) for argument in arguments])


def _inventory(tmp_path: Path) -> Path:
    path = tmp_path / "inventory.yaml"
    path.write_text("organization: Example\ncontrols:\n  - {id: I.1, status: implemented}\n", encoding="utf-8")
    return path


# --- the analysis --------------------------------------------------------------


@pytest.mark.filterwarnings("ignore:framework id:DeprecationWarning")
@pytest.mark.parametrize("given", [[OLD_FRAMEWORK], [OLD_FRAMEWORK, NEW_FRAMEWORK]])
def test_a_new_report_carries_the_current_id(given: list[str]) -> None:
    control = ControlImplementation(id="I.1", status=ControlStatus.PLANNED)
    inventory = ControlInventory(organization="Example", controls=[control])

    report = GapAnalyzer().analyze(inventory, given)
    current = GapAnalyzer().analyze(inventory, [NEW_FRAMEWORK])

    assert report.frameworks_analyzed == [NEW_FRAMEWORK]
    assert {gap.framework for gap in report.gaps} == {NEW_FRAMEWORK}
    assert OLD_FRAMEWORK not in report.model_dump_json()
    assert (report.total_controls_required, report.total_gaps) == (current.total_controls_required, current.total_gaps)


# --- a new project -------------------------------------------------------------


@pytest.mark.usefixtures("_as_in_a_terminal")
def test_a_new_project_carries_the_current_id(tmp_path: Path) -> None:
    given = f"{OLD_FRAMEWORK}, soc2-tsc,{NEW_FRAMEWORK}"

    result = _run("init", "--directory", tmp_path, "--frameworks", given)

    assert result.exit_code == 0 and result.stderr.splitlines() == [FRAMEWORK_NOTICE]
    config = yaml.safe_load((tmp_path / "evidentia.yaml").read_text(encoding="utf-8"))
    context = yaml.safe_load((tmp_path / "system-context.yaml").read_text(encoding="utf-8"))
    assert config["frameworks"] == context["regulatory_requirements"] == [NEW_FRAMEWORK, "soc2-tsc"]
    assert f"--frameworks {NEW_FRAMEWORK},soc2-tsc --output" in " ".join(result.stdout.split())
    assert OLD_FRAMEWORK not in result.stdout


# --- an explanation ------------------------------------------------------------


@pytest.fixture
def model(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[MagicMock]:
    """The call to the model, which answers with a name of its own for the framework."""
    monkeypatch.setenv("EVIDENTIA_EXPLAIN_CACHE_DIR", str(tmp_path / "explanations"))
    with patch("evidentia_ai.explain.generator.get_instructor_client") as client:
        client.return_value.chat.completions.create.return_value = PlainEnglishExplanation(
            framework_id="example",
            control_id="example",
            control_title="Example",
            plain_english="Example text about the control. " * 3,
            why_it_matters="Example text about the reason. " * 3,
            what_to_do=["One step", "Another step", "The last step"],
            effort_estimate="One day for one engineer",
        )
        yield client.return_value.chat.completions.create


@pytest.mark.usefixtures("_as_in_a_terminal")
@pytest.mark.parametrize("configured", [False, True])
def test_an_explanation_carries_the_current_id(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, model: MagicMock, configured: bool
) -> None:
    monkeypatch.chdir(tmp_path)
    if configured:
        Path("evidentia.yaml").write_text(f"frameworks: [{OLD_FRAMEWORK}]\n", encoding="utf-8")
    command = ["explain", "control", "I.1", "--format", "json", "--model", "example"]

    result = _run(*command, *([] if configured else ["--framework", OLD_FRAMEWORK]))

    assert result.exit_code == 0, result.output
    assert json.loads(result.stdout)["framework_id"] == NEW_FRAMEWORK
    assert result.stderr.splitlines().count(FRAMEWORK_NOTICE) == 1 and result.stderr.count(OLD_FRAMEWORK) == 1
    assert OLD_FRAMEWORK not in str(model.call_args)

    again = _run(*command, "--framework", NEW_FRAMEWORK)
    assert again.stdout == result.stdout and model.call_count == 1, "both names share one stored explanation"


# --- the notice ----------------------------------------------------------------


@pytest.mark.usefixtures("_as_in_a_terminal")
def test_a_command_names_the_current_framework_id_once(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("EVIDENTIA_GAP_STORE_DIR", str(tmp_path / "gaps"))
    output = tmp_path / "report.json"

    result = _run("gap", "analyze", "-i", _inventory(tmp_path), "-f", OLD_FRAMEWORK, "-o", output)

    assert result.exit_code == 0, result.output
    assert result.stderr.splitlines().count(FRAMEWORK_NOTICE) == 1 and result.stderr.count("occ-sr-26-02") == 1
    assert json.loads(output.read_text(encoding="utf-8"))["frameworks_analyzed"] == [NEW_FRAMEWORK]

    again = _run("catalog", "where", OLD_FRAMEWORK)
    assert again.stderr.splitlines() == [FRAMEWORK_NOTICE], "every run says it"
    assert _run("catalog", "where", NEW_FRAMEWORK).stderr == ""


@pytest.mark.usefixtures("_as_in_a_terminal")
@pytest.mark.parametrize("names", [(OLD_FRAMEWORK, "soc2-tsc"), ("soc2-tsc", OLD_FRAMEWORK)])
def test_a_lookup_between_two_frameworks_says_it_too(names: tuple[str, str]) -> None:
    result = _run("catalog", "crosswalk", "--source", names[0], "--target", names[1], "--control", "I.1")

    assert result.exit_code == 0 and FRAMEWORK_NOTICE in result.stderr.splitlines()
    assert NEW_FRAMEWORK in result.stdout and OLD_FRAMEWORK not in result.stdout


@pytest.mark.usefixtures("_as_in_a_terminal")
def test_a_command_names_the_current_cadence_slug_once(tmp_path: Path) -> None:
    state = tmp_path / "state.yaml"
    state.write_text(f"{OLD_CADENCE}: 2026-01-07\n", encoding="utf-8")

    result = _run("conmon", "check", "--state-file", state, "--today", "2026-02-01")

    assert result.stderr.splitlines().count(CADENCE_NOTICE) == 1, result.output
    assert OLD_CADENCE not in result.stdout


def test_a_warning_that_python_shows_stays_visible() -> None:
    """With PYTHONWARNINGS=default the notice comes in addition to it."""
    with pytest.warns(DeprecationWarning, match=OLD_FRAMEWORK):
        result = _run("catalog", "where", OLD_FRAMEWORK)

    assert result.stderr.splitlines() == [FRAMEWORK_NOTICE]


@pytest.mark.usefixtures("_as_in_a_terminal")
def test_the_command_leaves_the_warnings_of_python_as_they_were() -> None:
    before = (list(warnings.filters), warnings.showwarning)

    _run("catalog", "where", OLD_FRAMEWORK)

    assert (list(warnings.filters), warnings.showwarning) == before


def test_the_installed_command_prints_the_notice(tmp_path: Path) -> None:
    environment = {key: value for key, value in os.environ.items() if key != "PYTHONWARNINGS"}
    command = [sys.executable, "-m", "evidentia.cli.main", "catalog", "where", OLD_FRAMEWORK]

    result = subprocess.run(
        command,
        env=environment | {"EVIDENTIA_CATALOG_DIR": str(tmp_path), "PYTHONIOENCODING": "utf-8"},
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=120,
        check=False,
    )

    assert result.returncode == 0, result.stderr
    assert result.stderr.splitlines() == [FRAMEWORK_NOTICE]
