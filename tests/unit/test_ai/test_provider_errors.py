"""What the generators make of a failed call, with the installed instructor client and only LiteLLM replaced.

instructor turns every failure into its own exception. A test with a stubbed client does not see that.
"""

from __future__ import annotations

import asyncio
import json
import logging
import traceback
from collections.abc import Callable
from typing import Any

import litellm
import pytest
from evidentia_ai.client import provider_errors
from evidentia_ai.exceptions import (
    EvidentiaAIError,
    ExplainGenerationFailed,
    LLMUnavailableError,
    LLMValidationError,
    RiskGenerationFailed,
)
from evidentia_ai.explain.generator import ExplanationGenerator
from evidentia_ai.explain.models import PlainEnglishExplanation
from evidentia_ai.risk_statements import RiskStatementGenerator, SystemContext
from evidentia_core.audit.retry import TEST_MODE_ENV
from evidentia_core.models.catalog import CatalogControl
from evidentia_core.models.gap import ControlGap, GapSeverity, ImplementationEffort
from evidentia_core.network_guard import OfflineViolationError, offline_mode
from instructor.core import InstructorRetryException
from instructor.core.exceptions import FailedAttempt
from litellm.exceptions import APIConnectionError, AuthenticationError, RateLimitError, Timeout
from pydantic import ValidationError
from tenacity import Future, RetryError

MODEL = "gpt-4o"
WRITTEN = "The provider or the model wrote this about the payroll system."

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


def _explain() -> Any:
    return ExplanationGenerator(model=MODEL, use_cache=False).generate(CONTROL, framework_id="nist-800-53-rev5")


def _risk() -> Any:
    return RiskStatementGenerator(model=MODEL).generate(GAP, SYSTEM)


def _risk_async() -> Any:
    return asyncio.run(RiskStatementGenerator(model=MODEL).generate_async(GAP, SYSTEM))


EVERY_GENERATOR = pytest.mark.parametrize(
    ("generate", "events", "failed"),
    [
        pytest.param(_explain, "evidentia.ai.explain", ExplainGenerationFailed, id="explain"),
        pytest.param(_risk, "evidentia.ai.risk", RiskGenerationFailed, id="risk"),
        pytest.param(_risk_async, "evidentia.ai.risk", RiskGenerationFailed, id="risk-async"),
    ],
)


def _answer(values: dict[str, Any], name: str = "PlainEnglishExplanation") -> litellm.ModelResponse:
    call = {"id": "1", "type": "function", "function": {"name": name, "arguments": json.dumps(values)}}
    message = {"role": "assistant", "content": None, "tool_calls": [call]}
    return litellm.ModelResponse(model=MODEL, choices=[{"finish_reason": "tool_calls", "message": message}])


class _Provider:
    """Stands in for LiteLLM. Every call takes the next thing to answer or to raise, and the last one stays."""

    def __init__(self) -> None:
        self.answers: list[Any] = []
        self.calls = 0

    def completion(self, **request: Any) -> Any:
        answer = self.answers[min(self.calls, len(self.answers) - 1)]
        self.calls += 1
        if isinstance(answer, Exception):
            raise answer
        return answer(request) if callable(answer) else answer

    async def acompletion(self, **request: Any) -> Any:
        return self.completion(**request)


@pytest.fixture
def provider(monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture) -> _Provider:
    stub = _Provider()
    monkeypatch.setattr(litellm, "completion", stub.completion)
    monkeypatch.setattr(litellm, "acompletion", stub.acompletion)
    monkeypatch.setenv(TEST_MODE_ENV, "1")  # no waiting between the attempts
    caplog.set_level(logging.INFO)
    return stub


def _records(caplog: pytest.LogCaptureFixture, action: str) -> list[dict[str, Any]]:
    found: list[Any] = [record for record in caplog.records if hasattr(record, "ecs_record")]
    return [record.ecs_record for record in found if record.ecs_record["event"]["action"] == action]


def _error(kind: Callable[..., Exception]) -> Exception:
    return kind(message=WRITTEN, llm_provider="openai", model=MODEL)


@EVERY_GENERATOR
@pytest.mark.parametrize("kind", [RateLimitError, Timeout, APIConnectionError])
def test_a_failure_that_can_pass_is_tried_again_and_then_recorded_by_its_name(
    generate: Callable[[], Any],
    events: str,
    failed: type[Exception],
    kind: type[Exception],
    provider: _Provider,
    caplog: pytest.LogCaptureFixture,
) -> None:
    provider.answers = [_error(kind)]
    with pytest.raises(LLMUnavailableError) as raised:
        generate()
    assert type(raised.value.__cause__) is kind
    assert provider.calls == 3

    [failure] = _records(caplog, f"{events}_failed")
    assert failure["error"] == {"type": kind.__name__}
    assert failure["evidentia"]["failure_kind"] == "transient_after_retries"
    assert failure["evidentia"]["attempts"] == 3
    retries = _records(caplog, f"{events}_retry")
    assert [record["error"] for record in retries] == [{"type": kind.__name__}] * 2
    assert WRITTEN not in json.dumps([failure, retries], default=str)


@EVERY_GENERATOR
def test_a_wrong_key_is_final_and_recorded_by_its_name(
    generate: Callable[[], Any],
    events: str,
    failed: type[Exception],
    provider: _Provider,
    caplog: pytest.LogCaptureFixture,
) -> None:
    provider.answers = [_error(AuthenticationError)]
    with pytest.raises(failed) as raised:
        generate()
    assert type(raised.value.__cause__) is AuthenticationError
    assert provider.calls == 1

    [failure] = _records(caplog, f"{events}_failed")
    assert failure["error"] == {"type": "AuthenticationError"}
    assert failure["evidentia"]["failure_kind"] == "unexpected"
    assert _records(caplog, f"{events}_retry") == []


@EVERY_GENERATOR
def test_only_an_invalid_answer_is_recorded_as_one(
    generate: Callable[[], Any],
    events: str,
    failed: type[Exception],
    provider: _Provider,
    caplog: pytest.LogCaptureFixture,
) -> None:
    provider.answers = [lambda request: _answer({"asset": WRITTEN}, request["tools"][0]["function"]["name"])]
    with pytest.raises(LLMValidationError):
        generate()
    assert provider.calls == 4  # the first call and the three retries of instructor

    [failure] = _records(caplog, f"{events}_failed")
    assert failure["error"] == {"type": "InstructorRetryException"}
    assert failure["evidentia"]["failure_kind"] == "validation_exhausted"
    assert failure["evidentia"]["attempts"] == 4
    assert WRITTEN not in json.dumps(failure, default=str)
    assert _records(caplog, f"{events}_retry") == []


@EVERY_GENERATOR
def test_a_provider_that_fails_after_an_invalid_answer_is_not_blamed_on_the_answer(
    generate: Callable[[], Any],
    events: str,
    failed: type[Exception],
    provider: _Provider,
    caplog: pytest.LogCaptureFixture,
) -> None:
    provider.answers = [
        lambda request: _answer({"asset": WRITTEN}, request["tools"][0]["function"]["name"]),
        AuthenticationError(message="No such key.", llm_provider="openai", model=MODEL),
    ]
    with pytest.raises(failed) as raised:
        generate()
    [failure] = _records(caplog, f"{events}_failed")
    assert failure["error"] == {"type": "AuthenticationError"}
    trace = "".join(traceback.format_exception(raised.value))
    assert "No such key." in trace
    assert WRITTEN not in trace


def test_the_second_attempt_can_succeed(provider: _Provider, caplog: pytest.LogCaptureFixture) -> None:
    texts = {
        "plain_english": "Know every account and remove the ones that nobody needs.",
        "why_it_matters": "An account that outlives its owner is a way in that nobody watches, and attackers look for it.",
        "effort_estimate": "Medium, mostly process work.",
    }
    labels = {"framework_id": "nist-800-53-rev5", "control_id": "AC-2", "control_title": "Account Management"}
    provider.answers = [
        _error(RateLimitError),
        _answer({**labels, **texts, "what_to_do": ["List them.", "Name owners.", "Review."]}),
    ]
    explanation = _explain()
    assert explanation.generation_context.attempts == 2
    [done] = _records(caplog, "evidentia.ai.explain_generated")
    assert done["evidentia"]["attempts"] == 2


@EVERY_GENERATOR
def test_a_model_that_is_not_allowed_offline_stops_the_caller(
    generate: Callable[[], Any], events: str, failed: type[Exception], provider: _Provider
) -> None:
    with offline_mode(), pytest.raises(OfflineViolationError) as raised:
        generate()
    assert not isinstance(raised.value, EvidentiaAIError)
    assert provider.calls == 0


def _raise_like_an_older_instructor(error: Exception) -> None:
    """Up to 1.15 instructor put an error of tenacity in between, and listed every error as a failed answer."""
    last: Future = Future(3)
    last.set_exception(error)
    raise InstructorRetryException(
        error, n_attempts=3, total_usage=0, failed_attempts=[FailedAttempt(3, error, None)]
    ) from RetryError(last)


def test_an_older_instructor_does_not_hide_the_error_of_the_provider() -> None:
    error = _error(RateLimitError)
    with pytest.raises(RateLimitError) as raised, provider_errors():
        _raise_like_an_older_instructor(error)
    assert raised.value is error


def test_an_invalid_answer_stays_one_with_an_older_instructor() -> None:
    with pytest.raises(ValidationError) as invalid:
        PlainEnglishExplanation.model_validate({})
    with pytest.raises(InstructorRetryException), provider_errors():
        _raise_like_an_older_instructor(invalid.value)
