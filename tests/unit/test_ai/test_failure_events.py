"""What the audit log says when a generator gives up: the class of the error, and nothing that a model wrote."""

from __future__ import annotations

import asyncio
import json
import logging
from collections.abc import Callable
from typing import Any
from unittest.mock import AsyncMock, MagicMock

import pytest
from evidentia_ai.exceptions import EvidentiaAIError
from evidentia_ai.explain.generator import ExplanationGenerator
from evidentia_ai.risk_statements import RiskStatementGenerator, SystemContext
from evidentia_core.audit.retry import TEST_MODE_ENV
from evidentia_core.models.catalog import CatalogControl
from evidentia_core.models.gap import ControlGap, GapSeverity, ImplementationEffort
from instructor.core import InstructorRetryException
from instructor.core.exceptions import FailedAttempt
from litellm.exceptions import RateLimitError

ANSWER = "The model wrote this about the payroll system."

CONTROL = CatalogControl(id="AC-2", title="Account Management", description="Manage system accounts.")
GAP = ControlGap(
    framework="nist-800-53-rev5",
    control_id="AC-2",
    control_title="Account Management",
    control_description="Manage system accounts.",
    gap_severity=GapSeverity.HIGH,
    implementation_status="missing",
    gap_description="No automated lifecycle.",
    remediation_guidance="Automate it.",
    implementation_effort=ImplementationEffort.MEDIUM,
)
SYSTEM = SystemContext(
    organization="Acme", system_name="Payroll", system_description="Pays people.", hosting="On premises."
)


def _explain(client: MagicMock, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("evidentia_ai.explain.generator.get_instructor_client", lambda *a, **k: client)
    ExplanationGenerator(use_cache=False).generate(CONTROL, framework_id="nist-800-53-rev5")


def _risk(client: MagicMock, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("evidentia_ai.risk_statements.generator.get_instructor_client", lambda *a, **k: client)
    RiskStatementGenerator().generate(GAP, SYSTEM)


def _risk_async(client: MagicMock, monkeypatch: pytest.MonkeyPatch) -> None:
    generator = "evidentia_ai.risk_statements.generator"
    monkeypatch.setattr(f"{generator}.get_instructor_client", lambda *a, **k: client)
    monkeypatch.setattr(f"{generator}.get_async_instructor_client", lambda *a, **k: client)
    client.chat.completions.create = AsyncMock(side_effect=client.chat.completions.create.side_effect)
    asyncio.run(RiskStatementGenerator().generate_async(GAP, SYSTEM))


def _invalid_answers() -> Exception:
    """instructor puts every answer of the model into the text of this one."""
    attempts = [FailedAttempt(number, ValueError("field required"), ANSWER) for number in (1, 2)]
    error = InstructorRetryException("no valid answer", n_attempts=2, total_usage=0, failed_attempts=attempts)
    assert ANSWER in str(error)
    return error


@pytest.mark.parametrize(
    ("made", "kind", "name", "attempts"),
    [
        (_invalid_answers, "validation_exhausted", "InstructorRetryException", 2),
        (
            lambda: RateLimitError(message=ANSWER, llm_provider="stub", model="stub"),
            "transient_after_retries",
            "RateLimitError",
            3,
        ),
        (lambda: RuntimeError(ANSWER), "unexpected", "RuntimeError", None),
    ],
)
@pytest.mark.parametrize(
    ("generate", "action"),
    [
        (_explain, "evidentia.ai.explain_failed"),
        (_risk, "evidentia.ai.risk_failed"),
        (_risk_async, "evidentia.ai.risk_failed"),
    ],
)
def test_a_failure_is_recorded_without_what_the_model_wrote(
    generate: Callable[[MagicMock, pytest.MonkeyPatch], None],
    action: str,
    made: Callable[[], Exception],
    kind: str,
    name: str,
    attempts: int | None,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    monkeypatch.setenv(TEST_MODE_ENV, "1")  # no waiting between the attempts
    caplog.set_level(logging.INFO)
    client = MagicMock()
    client.chat.completions.create.side_effect = made()

    with pytest.raises(EvidentiaAIError):
        generate(client, monkeypatch)

    found: list[Any] = [record for record in caplog.records if hasattr(record, "ecs_record")]
    [failure] = [record for record in found if record.ecs_record["event"]["action"] == action]
    assert ANSWER not in json.dumps(failure.ecs_record, default=str)
    assert ANSWER not in failure.getMessage()
    assert failure.ecs_record["error"] == {"type": name}
    assert failure.ecs_record["message"].endswith(f"({kind}): {name}")
    assert failure.ecs_record["evidentia"]["failure_kind"] == kind
    assert failure.ecs_record["evidentia"].get("attempts") == attempts
