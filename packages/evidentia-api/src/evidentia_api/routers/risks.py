"""Risk-generation router — SSE-streamed LLM risk statements.

``POST /api/risk/generate`` runs an asyncio fan-out over the selected
gaps, streaming per-gap progress events to the browser. The generator
reuses :class:`evidentia_ai.RiskStatementGenerator` (which already
exposes an async ``agenerate`` path via ``get_async_instructor_client``),
so offline-mode enforcement works identically to the CLI path.

Stream event shape (JSON-per-message, SSE ``event: message`` default)::

    {"phase": "start",    "total": 10}
    {"phase": "progress", "gap_id": "GAP-0001", "index": 0, "total": 10,
     "status": "generating"}
    {"phase": "progress", "gap_id": "GAP-0001", "index": 0, "total": 10,
     "status": "done", "risk": <RiskStatement>}
    {"phase": "error",    "gap_id": "GAP-0002", "detail": "..."}
    {"phase": "done",     "generated": 9, "failed": 1}
"""

from __future__ import annotations

import asyncio
import json
import logging
from collections.abc import AsyncIterator
from importlib import import_module
from pathlib import Path

from evidentia_core.audit import Result, note
from evidentia_core.gap_store import (
    InvalidReportKeyError,
    load_report_by_key,
)
from evidentia_core.models.gap import ControlGap, GapAnalysisReport
from evidentia_core.risk_quant import OpenFAIRScenario
from evidentia_core.risk_quant.monte_carlo import (
    SimulationResult,
    simulate_ale,
)
from evidentia_core.risk_quant.open_fair import (
    categorize_risk,
    compute_ale,
    compute_lef,
    compute_loss_magnitude,
)
from evidentia_core.schema_version import newer_format_refusal
from evidentia_core.security.paths import PathTraversalError, validate_within
from fastapi import APIRouter
from pydantic import BaseModel, ConfigDict, Field, ValidationError
from sse_starlette.sse import EventSourceResponse

from evidentia_api._egress import MODEL_403, model_name
from evidentia_api.config_file import UNREADABLE_CONFIG_500, server_llm_settings
from evidentia_api.errors import api_error, error_responses
from evidentia_api.rbac_dependency import require_role
from evidentia_api.schemas import RiskGenerateRequest
from evidentia_api.server_log import log_failed_generation

logger = logging.getLogger(__name__)
router = APIRouter()

# Quantification methods accepted by ``POST /api/risk/quantify`` —
# mirrors the CLI ``risk quantify --method`` allow-list.
_QUANTIFY_METHODS: tuple[str, ...] = ("open-fair", "fair-mc")

# Upper bound on Monte Carlo iterations. The CLI defaults to 10,000
# (FAIR-U recommended convergence point) with no hard cap, because it uses
# its own user's CPU. Here a bound keeps a single request from monopolizing
# the server. 1,000,000 is well above any sane convergence need while
# staying sub-second per scenario.
_MAX_ITERATIONS = 1_000_000


def _load_report(key: str) -> GapAnalysisReport:
    try:
        report = load_report_by_key(key)
    except (InvalidReportKeyError, PathTraversalError) as exc:
        # Both errors reflect client-supplied bad keys; normalize to
        # 400 (the F-V08-DAST-3 status normalization is unchanged)
        # with the structured detail object from
        # :mod:`evidentia_api.errors`.
        raise api_error(400, "invalid_id", str(exc), resource="gap_report") from exc
    if report is None:
        raise api_error(
            404,
            "not_found",
            f"Report {key} not found.",
            resource="gap_report",
            resource_id=key,
        )
    return report


def _single_line(text: str) -> str:
    """Remove line breaks so a request-derived value cannot start a new log record."""
    return text.replace("\r\n", " ").replace("\r", " ").replace("\n", " ")


def _warn_malformed_context(context_path: Path, exc: BaseException) -> None:
    """Log a malformed system-context file without forging log lines (CWE-117).

    Both values are request-derived (the path comes from the body, the parser
    text from the file it names). Line breaks are removed before logging and
    ``%r`` escapes the remaining control characters.
    """
    logger.warning("Malformed system context %r: %r", _single_line(str(context_path)), _single_line(str(exc)))


def _pick_gaps(
    report: GapAnalysisReport,
    gap_ids: list[str] | None,
    top_n: int,
) -> list[ControlGap]:
    if gap_ids:
        wanted = set(gap_ids)
        return [g for g in report.gaps if g.id in wanted]
    return sorted(report.gaps, key=lambda g: g.priority_score, reverse=True)[:top_n]


async def _stream_risk_generation(
    report: GapAnalysisReport,
    selected_gaps: list[ControlGap],
    model: str,
    temperature: float | None,
    context_path: Path | None,
) -> AsyncIterator[str]:
    """Produce SSE-compatible JSON strings for each generation phase."""
    # Deferred import: RiskStatementGenerator pulls in LiteLLM which is
    # expensive to load on cold-start. The import only fires on the first
    # /api/risk/generate call, and in a thread, so that other requests are
    # answered meanwhile.
    try:
        await asyncio.to_thread(import_module, "evidentia_ai.risk_statements.generator")
        from evidentia_ai.risk_statements.generator import (
            RiskStatementGenerator,
        )
    except ImportError as e:  # pragma: no cover — evidentia-ai is required
        note(result=Result.FAILED, error=type(e).__name__)
        yield json.dumps({"phase": "error", "detail": f"evidentia-ai not available: {e}"})
        return

    total = len(selected_gaps)
    note(result=Result.CANCELLED, total=total)  # the caller can leave before the end
    yield json.dumps({"phase": "start", "total": total})

    if total == 0:
        note(result=Result.DONE, succeeded=0, failed=0)
        yield json.dumps({"phase": "done", "generated": 0, "failed": 0})
        return

    generator = RiskStatementGenerator(model=model, temperature=temperature)

    # Load context. RiskStatementGenerator requires a typed SystemContext;
    # there's no raw-dict overload. If no path given or the file can't be
    # parsed, the endpoint fails fast rather than generating risks with
    # empty org context (which produces near-useless statements).
    from evidentia_ai.risk_statements.templates import SystemContext

    if context_path is None or not context_path.is_file():
        note(result=Result.FAILED)
        yield json.dumps(
            {
                "phase": "error",
                "detail": (
                    "system_context YAML not found. Pass context_path pointing at "
                    "a valid system-context.yaml; see `evidentia init` for a template."
                ),
            }
        )
        return
    try:
        system_context = SystemContext.from_yaml(context_path)
    except Exception as e:
        # v0.13.0 review H2 (CWE-209): the parser error used to be echoed to
        # the client, and a pydantic error carries an excerpt of the file's
        # values. Log the detail server-side and send a fixed message.
        _warn_malformed_context(context_path, e)
        note(result=Result.FAILED, error=type(e).__name__)
        problem = "could not be parsed as a SystemContext; see the server log for the parser message."
        if newer_format_refusal(e) is not None:
            problem = "has a schema_version that this version of Evidentia does not know. Upgrade Evidentia to read it."
        yield json.dumps({"phase": "error", "detail": f"system_context YAML {problem}"})
        return

    generated = 0
    failed = 0

    # Use asyncio.as_completed for true parallelism. Streaming in arrival
    # order keeps the UI responsive even if one gap is slow.
    tasks: list[asyncio.Task[tuple[int, ControlGap, object | None, str | None]]] = []

    async def _one(index: int, gap: ControlGap) -> tuple[int, ControlGap, object | None, str | None]:
        try:
            # `generate_async` is the async path shipped since v0.3.0.
            risk = await generator.generate_async(gap, system_context)
            return index, gap, risk, None
        except Exception as e:
            log_failed_generation(logger, f"Risk generation failed for gap {gap.id}", e)
            # Provider error text stays in the log (v0.13.0 review, CWE-209).
            return (
                index,
                gap,
                None,
                f"Risk generation failed ({type(e).__name__}); see the server log for gap {gap.id}.",
            )

    for idx, gap in enumerate(selected_gaps):
        tasks.append(asyncio.create_task(_one(idx, gap)))
        # Emit "generating" status as each task is scheduled so the UI can
        # show a progress row per gap immediately.
        yield json.dumps(
            {
                "phase": "progress",
                "gap_id": gap.id,
                "control_id": gap.control_id,
                "framework": gap.framework,
                "index": idx,
                "total": total,
                "status": "generating",
            }
        )

    for coro in asyncio.as_completed(tasks):
        index, gap, risk, err = await coro
        if risk is not None:
            generated += 1
            risk_payload = risk.model_dump(mode="json") if hasattr(risk, "model_dump") else risk
            yield json.dumps(
                {
                    "phase": "progress",
                    "gap_id": gap.id,
                    "control_id": gap.control_id,
                    "framework": gap.framework,
                    "index": index,
                    "total": total,
                    "status": "done",
                    "risk": risk_payload,
                }
            )
        else:
            failed += 1
            yield json.dumps(
                {
                    "phase": "error",
                    "gap_id": gap.id,
                    "control_id": gap.control_id,
                    "framework": gap.framework,
                    "index": index,
                    "total": total,
                    "detail": err,
                }
            )

    result = Result.DONE if not failed else Result.INCOMPLETE if generated else Result.FAILED
    note(result=result, succeeded=generated, failed=failed)
    yield json.dumps({"phase": "done", "generated": generated, "failed": failed})


@router.post(
    "/risk/generate",
    dependencies=[require_role("write")],
    responses=error_responses(
        {
            403: MODEL_403,
            400: (
                "Malformed ``report_key`` (``error: invalid_id``) or a "
                "``context_path`` outside the server's working directory "
                "(``error: invalid_body``); raised before the SSE stream starts."
            ),
            404: ("No such stored report (``error: not_found``); raised before the SSE stream starts."),
            500: f"{UNREADABLE_CONFIG_500} Raised before the SSE stream starts.",
        }
    ),
)
# Not async: FastAPI then runs it in a thread, and a large report does not hold up other requests.
def generate(payload: RiskGenerateRequest) -> EventSourceResponse:
    """Generate risk statements for selected gaps, streaming progress via SSE.

    The 400 / 403 / 404 / 500 documented above are raised by the checks of
    ``model`` and ``context_path``, the ``_load_report`` lookup and the
    reading of the configuration file BEFORE the stream starts; mid-stream
    failures ride inside the event stream as ``phase: error`` messages
    instead.
    """
    chosen = model_name(payload.model)
    # v0.13.0 review H2 (CWE-22): context_path is a server filesystem path
    # taken from the body. Confine it to the working directory, as
    # ``inventory_path`` already is on ``POST /api/gap/analyze``; a path
    # anywhere else is refused before ``is_file()`` can act as an
    # existence oracle.
    context_path: Path | None = None
    if payload.context_path is not None:
        try:
            context_path = validate_within(Path(payload.context_path), Path.cwd())
        except PathTraversalError as exc:
            raise api_error(
                400,
                "invalid_body",
                "context_path must point inside the server's working directory.",
                field="context_path",
            ) from exc
    report = _load_report(payload.report_key)
    selected = _pick_gaps(report, payload.gap_ids, payload.top_n)
    model, temperature = server_llm_settings(chosen)

    async def _event_stream() -> AsyncIterator[dict[str, str]]:
        async for chunk in _stream_risk_generation(
            report=report,
            selected_gaps=selected,
            model=model,
            temperature=temperature,
            context_path=context_path,
        ):
            yield {"data": chunk}

    return EventSourceResponse(_event_stream())


# ── Open FAIR risk quantification (v0.10.12) ───────────────────────
#
# HTTP mirror of the ``evidentia risk quantify`` CLI verb. Pure local
# math (Open FAIR / Monte Carlo): no credentials, no network, no state
# mutation, so ``read`` is enough.


class RiskQuantifyRequest(BaseModel):
    """Body of ``POST /api/risk/quantify``.

    Mirrors the CLI ``risk quantify`` options: a ``method`` selector,
    the list of FAIR ``scenarios`` (the core :class:`OpenFAIRScenario`
    schema, reused directly), and the Monte-Carlo-only ``iterations`` /
    ``seed`` knobs. The CLI loads scenarios from a YAML/JSON file; over
    HTTP the caller sends them inline.
    """

    model_config = ConfigDict(extra="forbid")

    method: str = Field(
        default="open-fair",
        description=(
            "Quantification method: 'open-fair' (deterministic PERT-mean "
            "expected value) or 'fair-mc' (Monte Carlo simulation with "
            "P10/P50/P90 percentile bands)."
        ),
    )
    scenarios: list[OpenFAIRScenario] = Field(
        min_length=1,
        max_length=1000,
        description="One or more Open FAIR scenarios to quantify.",
    )
    iterations: int = Field(
        default=10_000,
        ge=1,
        le=_MAX_ITERATIONS,
        description=(
            "Monte Carlo iteration count (only used when method='fair-mc'). "
            "Default 10,000 (FAIR-U recommended convergence point); the API "
            f"caps it at {_MAX_ITERATIONS:,} for bounded compute."
        ),
    )
    seed: int | None = Field(
        default=None,
        description=(
            "Random seed for deterministic Monte Carlo runs (only used when "
            "method='fair-mc'). Pass an explicit int for reproducible bands."
        ),
    )


class OpenFairScenarioResult(BaseModel):
    """Per-scenario deterministic Open FAIR result (method='open-fair')."""

    model_config = ConfigDict(extra="forbid")

    id: str = Field(description="The scenario's ID.")
    name: str = Field(description="The scenario's name.")
    lef: float = Field(description="Loss Event Frequency (events/yr).")
    loss_magnitude: float = Field(description="Loss Magnitude per event ($).")
    ale: float = Field(description="Annualized Loss Expectancy ($).")
    risk_category: str = Field(description="FAIR risk band (severe/high/significant/moderate/low).")


class OpenFairQuantifyResponse(BaseModel):
    """Response for method='open-fair' — deterministic per-scenario ALE."""

    model_config = ConfigDict(extra="forbid")

    method: str = Field(default="open-fair")
    scenario_count: int = Field(description="Number of scenarios quantified.")
    total_ale: float = Field(description="Sum of per-scenario ALE ($).")
    scenarios: list[OpenFairScenarioResult]


class FairMcQuantifyResponse(BaseModel):
    """Response for method='fair-mc' — one SimulationResult per scenario."""

    model_config = ConfigDict(extra="forbid")

    method: str = Field(default="fair-mc")
    scenario_count: int = Field(description="Number of scenarios simulated.")
    simulations: list[SimulationResult]


@router.post(
    "/risk/quantify",
    dependencies=[require_role("read")],
    response_model=OpenFairQuantifyResponse | FairMcQuantifyResponse,
    responses=error_responses(
        {
            403: "Read permission denied (``error: rbac_denied``).",
            400: (
                "Unknown ``method`` (``error: unknown_method``; "
                "``detail`` carries ``method`` + ``valid``) or a "
                "degenerate/invalid Monte Carlo run "
                "(``error: invalid_body``)."
            ),
        }
    ),
)
def quantify(
    payload: RiskQuantifyRequest,
) -> OpenFairQuantifyResponse | FairMcQuantifyResponse:
    """Quantify Open FAIR risk scenarios (deterministic or Monte Carlo).

    The HTTP mirror of ``evidentia risk quantify``. ``method='open-fair'``
    returns the deterministic PERT-mean ALE per scenario; ``method='fair-mc'``
    runs a seeded Monte Carlo simulation returning P10/P50/P90 bands. Pure
    local computation — no credentials, no network, no persisted state.
    """
    if payload.method not in _QUANTIFY_METHODS:
        # Runtime body-content error → 400 (not Pydantic's 422 array;
        # the F-V08-DAST-3 status normalization is unchanged) with the
        # structured detail object from evidentia_api.errors.
        raise api_error(
            400,
            "unknown_method",
            (f"method must be one of {', '.join(_QUANTIFY_METHODS)} (got {payload.method!r})."),
            method=payload.method,
            valid=list(_QUANTIFY_METHODS),
        )

    if payload.method == "open-fair":
        results: list[OpenFairScenarioResult] = []
        total_ale = 0.0
        for scenario in payload.scenarios:
            ale = compute_ale(scenario)
            total_ale += ale
            results.append(
                OpenFairScenarioResult(
                    id=scenario.id,
                    name=scenario.name,
                    lef=compute_lef(scenario),
                    loss_magnitude=compute_loss_magnitude(scenario),
                    ale=ale,
                    risk_category=categorize_risk(ale).value,
                )
            )
        return OpenFairQuantifyResponse(
            scenario_count=len(results),
            total_ale=total_ale,
            scenarios=results,
        )

    # method == "fair-mc"
    try:
        simulations = [
            simulate_ale(
                scenario,
                iterations=payload.iterations,
                seed=payload.seed,
            )
            for scenario in payload.scenarios
        ]
    except (ValueError, ValidationError) as exc:
        # simulate_ale raises ValueError on a degenerate / invalid run;
        # normalize to a 400 structured detail like the rest of the
        # surface.
        raise api_error(400, "invalid_body", str(exc)) from exc

    return FairMcQuantifyResponse(
        scenario_count=len(simulations),
        simulations=simulations,
    )
