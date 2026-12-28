"""A command that calls a model takes it from the evidentia.yaml that the root command loaded.

Every row leaves the other sources in place, so a command that skips one of
them asks a model that nobody chose for this run.
"""

from __future__ import annotations

from collections.abc import Callable
from pathlib import Path

import pytest
import typer
from evidentia.cli.main import app
from evidentia_core.models.gap import ControlGap, GapAnalysisReport
from evidentia_core.models.risk import RiskStatement
from typer.testing import CliRunner, Result

RISK_GENERATOR = "evidentia_ai.risk_statements.RiskStatementGenerator"
GENERATORS = {
    "risk generate": RISK_GENERATOR,
    "eval risk-determinism": RISK_GENERATOR,
    "explain control": "evidentia_ai.explain.ExplanationGenerator",
}

Run = Callable[..., Result]


def _configuration(path: Path, model: str, temperature: float) -> Path:
    path.write_text(f"llm:\n  model: {model}\n  temperature: {temperature}\n", encoding="utf-8")
    return path


@pytest.fixture
def run(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Run:
    """Run a command in a folder with an evidentia.yaml, once the sources that a row names are in place."""
    for name in ("EVIDENTIA_LLM_MODEL", "EVIDENTIA_LLM_TEMPERATURE"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("EVIDENTIA_GAP_STORE_DIR", str(tmp_path / "gaps"))
    monkeypatch.chdir(tmp_path)
    _configuration(tmp_path / "evidentia.yaml", "ollama/folder", 0.2)
    named = _configuration(tmp_path / "named.yaml", "ollama/named", 0.3)

    context = tmp_path / "context.yaml"
    context.write_text(
        "organization: Synthetic Co\nsystem_name: Synthetic System\nsystem_description: minimal\nhosting: cloud\n",
        encoding="utf-8",
    )
    gap = ControlGap(
        framework="nist-800-53-rev5",
        control_id="AC-2",
        control_title="Account Management",
        control_description="Manage system accounts.",
        gap_severity="high",
        implementation_status="missing",
        gap_description="Synthetic gap.",
        remediation_guidance="Synthetic guidance.",
        implementation_effort="medium",
    )
    report = GapAnalysisReport(
        organization="Synthetic Co",
        frameworks_analyzed=["nist-800-53-rev5"],
        total_controls_required=10,
        total_controls_in_inventory=9,
        total_gaps=1,
        critical_gaps=0,
        high_gaps=1,
        medium_gaps=0,
        low_gaps=0,
        coverage_percentage=90.0,
        gaps=[gap],
    )
    gaps = tmp_path / "gaps.json"
    gaps.write_text(report.model_dump_json(), encoding="utf-8")
    arguments = {
        "risk generate": ["--context", context, "--gaps", gaps, "--output", tmp_path / "risks.json"],
        "eval risk-determinism": ["--context", context, "--gaps", gaps],
        "explain control": ["AC-2", "--framework", "nist-800-53-rev5"],
    }

    def invoke(command: str, *options: object, sources: tuple[str, ...] = ()) -> Result:
        if "variable" in sources:
            monkeypatch.setenv("EVIDENTIA_LLM_MODEL", "ollama/variable")
            monkeypatch.setenv("EVIDENTIA_LLM_TEMPERATURE", "0.4")
        root = ["--config", named] if "named" in sources else []
        flag = ["--model", "ollama/flag"] if "flag" in sources else []
        words = [*root, *command.split(), *arguments[command], *options, *flag]
        return CliRunner().invoke(app, [str(word) for word in words])

    return invoke


@pytest.mark.parametrize("command", GENERATORS)
@pytest.mark.parametrize(
    ("sources", "expected"),
    [
        pytest.param((), ("ollama/folder", 0.2), id="folder"),
        pytest.param(("named",), ("ollama/named", 0.3), id="named"),
        pytest.param(("named", "variable"), ("ollama/variable", 0.4), id="variable"),
        pytest.param(("named", "variable", "flag"), ("ollama/flag", 0.4), id="flag"),
    ],
)
def test_the_model_and_the_temperature_come_from_the_nearest_source(
    run: Run, monkeypatch: pytest.MonkeyPatch, command: str, sources: tuple[str, ...], expected: tuple[str, float]
) -> None:
    settings: list[tuple[str | None, float | None]] = []

    class Generator:
        def __init__(self, *, model: str | None = None, temperature: float | None = None) -> None:
            settings.append((model, temperature))

        def generate(self, *_: object, **__: object) -> None:
            raise typer.Exit

    monkeypatch.setattr(GENERATORS[command], Generator)
    result = run(command, sources=sources)
    assert settings == [expected], result.output


def test_a_temperature_of_zero_is_a_choice(run: Run, monkeypatch: pytest.MonkeyPatch) -> None:
    settings: list[tuple[str | None, float | None]] = []

    def generator(*, model: str | None, temperature: float | None) -> None:
        settings.append((model, temperature))
        raise ValueError("synthetic")

    monkeypatch.setattr(RISK_GENERATOR, generator)
    result = run("eval risk-determinism", "--temperature", "0.0", sources=("named", "variable"))
    assert settings == [("ollama/variable", 0.0)], result.output


@pytest.mark.parametrize(
    ("sources", "expected"),
    [
        pytest.param((), "ollama/folder", id="folder"),
        pytest.param(("named",), "ollama/named", id="named"),
        pytest.param(("named", "variable"), "ollama/variable", id="variable"),
    ],
)
def test_the_claims_of_an_answer_go_to_the_configured_model(
    run: Run, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, sources: tuple[str, ...], expected: str
) -> None:
    """The text of the answer leaves with that request, so the hosted default must not get it by accident."""
    asked: list[str] = []

    def complete(*, model: str, **_: object) -> str:
        asked.append(model)
        return "Accounts are reviewed."

    monkeypatch.setattr("evidentia_eval.claim_extraction._default_completion_fn", complete)
    monkeypatch.setattr(f"{RISK_GENERATOR}.generate", lambda *_, **__: RiskStatement.model_construct(id="synthetic"))
    clauses = tmp_path / "clauses.yaml"
    clauses.write_text("nist-800-53-rev5:AC-2: [Accounts are reviewed.]\n", encoding="utf-8")

    result = run(
        "eval risk-determinism",
        *("--check-faithfulness", "--source-clauses-file", clauses, "--samples-per-prompt", 2),
        sources=sources,
    )

    assert result.exit_code == 0, result.output
    assert asked == [expected]
