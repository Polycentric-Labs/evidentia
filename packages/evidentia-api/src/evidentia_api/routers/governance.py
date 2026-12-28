"""Governance router — 3LOD + Effective Challenge + KRI/KPI/KGI + workflows (v0.10.12).

Surfaces the ``evidentia governance`` CLI verb tree over HTTP. Mirrors
the poam / model-risk / evidence routers one-for-one: an
``APIRouter()`` with no prefix (the app applies ``/api`` at registration
time), bare-segment paths, ``evidentia_core.audit`` emits, the
``{total, skip, limit, items}`` list envelope, ``Invalid*IdError`` →
404 normalization, and 400 for domain / body-content errors. Markdown
report endpoints return :class:`PlainTextResponse` (matching the
model-risk router's ``/documentation`` + ``/validation-report``).

Endpoints (16 CLI verbs → REST):

  Effective Challenge log (``governance challenge {add,list,show}``)
    - ``POST /governance/challenges``                - create  (write)
    - ``GET  /governance/challenges``                - list+filter (read)
    - ``GET  /governance/challenges/{challenge_id}`` - show    (read)

  KRI/KPI/KGI metrics (``governance metrics {add,observe,list,show,delete,report}``)
    - ``POST   /governance/metrics``                          - create  (write)
    - ``POST   /governance/metrics/{metric_id}/observations`` - observe (write)
    - ``GET    /governance/metrics``                          - list+filter (read)
    - ``GET    /governance/metrics/report``                   - report  (read)
    - ``GET    /governance/metrics/{metric_id}``              - show    (read)
    - ``DELETE /governance/metrics/{metric_id}``              - delete  (admin)

  Process-as-code workflows (``governance workflow {run,advance,status,list,log,delete}``)
    - ``POST   /governance/workflows``                    - run     (write)
    - ``POST   /governance/workflows/{workflow_id}/advance`` - advance (write)
    - ``GET    /governance/workflows/{workflow_id}``      - status  (read)
    - ``GET    /governance/workflows``                    - list    (read)
    - ``GET    /governance/workflows/{workflow_id}/log``  - log     (read)
    - ``DELETE /governance/workflows/{workflow_id}``      - delete  (admin)

  Three Lines of Defense (``governance lines-report``)
    - ``POST /governance/lines-report``  - render from posted owners (read)

Naming guard: this router deliberately mounts metrics under
``/governance/metrics`` — the existing ``routers/metrics.py`` already
serves the Prometheus ``GET /api/metrics`` surface, so the namespace
prefix avoids a collision.

Who did it: the server decides which name a workflow, a step event or a
challenge gets, and records how it knows the name
(:mod:`evidentia_api.actor`). Somebody who signed in under a name of
their own cannot act under another one. Any other name is a claim. No
rule here forbids that the same person starts a workflow and approves
its steps: ``required_role`` is a text for people.

RBAC posture: like the governance commands, the REST mutations gate on
``write`` (create / observe / run / advance) and ``admin`` (delete) via
:func:`evidentia_api.rbac_dependency.require_role`. Reads + report
renders need ``read``, which AuthProviderMiddleware asks for in front of
every route. Without a policy file (``EVIDENTIA_RBAC_POLICY_FILE``)
an authenticated caller passes both gates, and a local caller, an editor
by default, passes ``write`` but not ``admin``.

Computed status: metric ``status`` (:func:`evaluate_metric`) and the
workflow ``status`` field (:func:`evaluate_workflow`, persisted on the
model) are derived, not stored on the metric. Metric responses splice
``status`` alongside ``model_dump(mode="json")`` — mirroring how the
CLI surfaces ``evaluate_metric(metric).value``. Workflow ``status`` is
already a model field (the run + advance flows persist the computed
value), so it round-trips natively.
"""

from __future__ import annotations

from datetime import date
from typing import Annotated, Any

from evidentia_core.audit import EventAction, EventOutcome, get_logger
from evidentia_core.effective_challenge_store import (
    ChallengeExistsError,
    InvalidChallengeIdError,
    load_challenge_by_id,
    read_challenges,
    save_challenge,
)
from evidentia_core.governance import (
    ChallengeOutcome,
    EffectiveChallenge,
    Metric,
    MetricKind,
    MetricObservation,
    Owner,
    Workflow,
    WorkflowAdvanceError,
    WorkflowStepStatus,
    actor_fields,
    advance_workflow_step,
    evaluate_metric,
    generate_lines_report,
    generate_metrics_report,
    generate_workflow_log,
    start_workflow,
)
from evidentia_core.governance.attribution import ACTOR_NAME_SCHEMA
from evidentia_core.metric_store import (
    InvalidMetricIdError,
    delete_metric,
    get_metric_store_dir,
    load_metric_by_id,
    read_metrics,
    save_metric,
)
from evidentia_core.models.common import NonBlankStr, current_version, utc_now
from evidentia_core.models.common import enum_value as _enum_value
from evidentia_core.record_files import locked_store
from evidentia_core.schema_version import NewerFormatError
from evidentia_core.workflow_store import (
    InvalidWorkflowIdError,
    WorkflowExistsError,
    delete_workflow,
    get_workflow_store_dir,
    load_workflow_by_id,
    read_workflows,
    save_workflow,
)
from fastapi import APIRouter, Query, Request, Response
from fastapi.responses import PlainTextResponse
from pydantic import BaseModel, Field

from evidentia_api._listing import UNREADABLE_200, UNREADABLE_HEADER
from evidentia_api.actor import attribute_to_caller
from evidentia_api.errors import (
    RBAC_DENIED_403,
    STORE_LOCKED_503,
    api_error,
    error_responses,
)
from evidentia_api.rbac_dependency import require_role

router = APIRouter()
_log = get_logger("evidentia.api.governance")

_ACTOR_403 = (
    f"{RBAC_DENIED_403} Or the request names somebody else than the person who signed in "
    "(``error: actor_mismatch``; context: ``field``, ``identity``)."
)


_ACTOR_400 = (
    "The name has a line break or another control character in it, or more than 320 characters "
    "(``error: invalid_field``), or it is missing and the server does not know the caller "
    "(``error: missing_field``)."
)

_ActorName = Annotated[NonBlankStr, Field(json_schema_extra=ACTOR_NAME_SCHEMA)]


def _metric_with_status(metric: Metric) -> dict[str, Any]:
    """Serialize a metric with its computed (non-stored) status spliced in.

    Mirrors how the CLI surfaces ``evaluate_metric(metric).value`` —
    ``status`` is derived from the latest observation against the
    thresholds, never persisted, so we recompute on every read/write.
    """
    return {
        **metric.model_dump(mode="json"),
        "status": evaluate_metric(metric).value,
    }


# ════════════════════════════════════════════════════════════════════
# Effective Challenge log
# ════════════════════════════════════════════════════════════════════


@router.post(
    "/governance/challenges",
    response_model=EffectiveChallenge,
    status_code=201,
    dependencies=[require_role("write")],
    responses=error_responses(
        {
            400: _ACTOR_400,
            403: _ACTOR_403,
            409: ("There is already a challenge with this ``id`` (``error: already_exists``)."),
            422: ("Client-supplied empty/malformed ``id`` (``error: invalid_body``)."),
            503: STORE_LOCKED_503,
        }
    ),
)
def create_challenge(payload: EffectiveChallenge, request: Request) -> EffectiveChallenge:
    """Log a new effective-challenge record.

    Body shape is the full :class:`EffectiveChallenge` model. The server
    sets ``created_at``, ``updated_at``, ``evidentia_version`` and
    ``attribution``, whatever the client sends, and an ``id`` if there
    is none.
    """
    challenger, attribution = attribute_to_caller(request, payload.challenger_email, field="challenger_email")
    now = utc_now()
    challenge = payload.model_copy(
        update={
            "challenger_email": challenger,
            "attribution": attribution,
            "created_at": now,
            "updated_at": now,
            "evidentia_version": current_version(),
        }
    )
    try:
        save_challenge(challenge, new=True)
    except NewerFormatError:
        raise
    except ChallengeExistsError as exc:
        raise api_error(409, "already_exists", str(exc), resource="challenge", resource_id=challenge.id) from exc
    except (InvalidChallengeIdError, ValueError) as exc:
        # A client-supplied empty/malformed ``id`` (Pydantic accepts ``""`` as a
        # valid str, so the UUID default_factory only fires on an OMITTED id)
        # reaches the store's id-shape validation. Return 422 rather than letting
        # it propagate as an unhandled 500 — a response-contract fix mirroring
        # the GET/PUT paths in this router (F-V1012-S4-1).
        raise api_error(422, "invalid_body", str(exc)) from exc
    _log.info(
        action=EventAction.GOVERNANCE_CHALLENGE_CREATED,
        outcome=EventOutcome.SUCCESS,
        message=(f"Effective challenge logged via API: {challenge.challenge_topic}"),
        evidentia={
            "challenge_id": challenge.id,
            "subject_model_id": challenge.subject_model_id,
            "outcome": _enum_value(challenge.outcome),
            **actor_fields(challenger, attribution),
        },
    )
    return challenge


@router.get(
    "/governance/challenges",
    responses=error_responses(
        {
            400: (
                "Unknown ``outcome`` filter value (``error: "
                "unknown_outcome``); ``detail`` carries ``outcome`` "
                "+ ``valid``."
            ),
        }
    ),
)
async def list_challenge_records(
    skip: int = Query(0, ge=0, description="Pagination offset."),
    limit: int = Query(100, ge=1, le=1000, description="Max records (1-1000)."),
    subject_model_id: str | None = Query(
        None,
        description="Filter by subject ModelInventory.id (exact-equality).",
    ),
    outcome: str | None = Query(
        None,
        description="Filter by outcome: accepted / rejected / modify / pending.",
    ),
) -> dict[str, object]:
    """List effective-challenge records (newest-first by challenge_date).

    Filter + paginate semantics match the poam router (pagination
    applies AFTER filtering so ``total`` reflects the filter-matched
    count).
    """
    if outcome and outcome not in {o.value for o in ChallengeOutcome}:
        raise api_error(
            400,
            "unknown_outcome",
            (f"Unknown outcome {outcome!r}; valid: {sorted(o.value for o in ChallengeOutcome)}"),
            outcome=outcome,
            valid=sorted(o.value for o in ChallengeOutcome),
        )
    listing = read_challenges()
    challenges = listing.records
    if subject_model_id:
        challenges = [c for c in challenges if c.subject_model_id == subject_model_id]
    if outcome:
        challenges = [c for c in challenges if _enum_value(c.outcome) == outcome]
    total = len(challenges)
    page = challenges[skip : skip + limit]
    return {
        "total": total,
        "skip": skip,
        "limit": limit,
        "items": [c.model_dump(mode="json") for c in page],
        "unreadable_records": len(listing.unreadable),
    }


@router.get(
    "/governance/challenges/{challenge_id}",
    response_model=EffectiveChallenge,
    responses=error_responses(
        {
            404: ("Unknown or malformed ``challenge_id`` (``error: not_found``)."),
        }
    ),
)
async def get_challenge(challenge_id: str) -> EffectiveChallenge:
    """Fetch a single challenge by ID. 404 on unknown OR malformed ID."""
    try:
        challenge = load_challenge_by_id(challenge_id)
    except InvalidChallengeIdError as exc:
        raise api_error(
            404,
            "not_found",
            f"Challenge {challenge_id!r} not found.",
            resource="challenge",
            resource_id=challenge_id,
        ) from exc
    if challenge is None:
        raise api_error(
            404,
            "not_found",
            f"Challenge {challenge_id!r} not found.",
            resource="challenge",
            resource_id=challenge_id,
        )
    return challenge


# ════════════════════════════════════════════════════════════════════
# KRI / KPI / KGI metrics
# ════════════════════════════════════════════════════════════════════


class MetricObservationPayload(BaseModel):
    """Body shape for POST /governance/metrics/{id}/observations."""

    value: float = Field(allow_inf_nan=False, description="Observation value (finite).")
    observed_at: date = Field(description="ISO-8601 date (YYYY-MM-DD) the observation was recorded.")
    note: str | None = Field(default=None, description="Optional contextual note.")


@router.post(
    "/governance/metrics",
    status_code=201,
    dependencies=[require_role("write")],
    responses=error_responses(
        {
            403: RBAC_DENIED_403,
            422: ("Client-supplied empty/malformed ``id`` (``error: invalid_body``)."),
            503: STORE_LOCKED_503,
        }
    ),
)
def create_metric(payload: Metric) -> dict[str, Any]:
    """Define a new KRI / KPI / KGI metric.

    Body shape is the full :class:`Metric` model. Server fills
    ``id`` / timestamps / ``evidentia_version`` via Pydantic
    ``default_factory`` when omitted.

    Returns the created metric with its computed ``status`` spliced in
    (via :func:`_metric_with_status`) — consistent with the list / show
    / observe endpoints. A freshly-created metric has no observations,
    so ``status`` is ``"no_data"``. ``response_model=Metric`` is
    deliberately omitted: it would strip the non-model ``status`` key
    and re-impose the bare-model shape this fix removes.
    """
    metric = payload.model_copy()
    try:
        save_metric(metric)
    except NewerFormatError:
        raise
    except (InvalidMetricIdError, ValueError) as exc:
        # See create_challenge — a client-supplied empty/malformed id must be a
        # 422, not an unhandled 500 (F-V1012-S4-1).
        raise api_error(422, "invalid_body", str(exc)) from exc
    _log.info(
        action=EventAction.GOVERNANCE_METRIC_CREATED,
        outcome=EventOutcome.SUCCESS,
        message=f"Metric defined via API: {metric.name}",
        evidentia={
            "metric_id": metric.id,
            "kind": _enum_value(metric.kind),
        },
    )
    return _metric_with_status(metric)


@router.post(
    "/governance/metrics/{metric_id}/observations",
    dependencies=[require_role("write")],
    responses=error_responses(
        {
            403: RBAC_DENIED_403,
            404: ("Unknown or malformed ``metric_id`` (``error: not_found``)."),
            503: STORE_LOCKED_503,
        }
    ),
)
def observe_metric(metric_id: str, payload: MetricObservationPayload) -> dict[str, Any]:
    """Append an observation + return the updated metric with computed status.

    Loads the metric (404 on unknown / malformed ID), appends a new
    :class:`MetricObservation`, persists, then returns the full metric
    with the recomputed ``status`` field spliced in (mirroring the
    CLI's ``current status: <evaluate_metric>`` surface).
    """
    with locked_store(get_metric_store_dir()):
        try:
            metric = load_metric_by_id(metric_id)
        except InvalidMetricIdError as exc:
            raise api_error(
                404,
                "not_found",
                f"Metric {metric_id!r} not found.",
                resource="metric",
                resource_id=metric_id,
            ) from exc
        if metric is None:
            raise api_error(
                404,
                "not_found",
                f"Metric {metric_id!r} not found.",
                resource="metric",
                resource_id=metric_id,
            )
        new_obs = MetricObservation(
            observed_at=payload.observed_at,
            value=payload.value,
            note=payload.note,
        )
        metric = metric.model_copy(update={"observations": [*metric.observations, new_obs]})
        save_metric(metric)
    _log.info(
        action=EventAction.GOVERNANCE_METRIC_OBSERVED,
        outcome=EventOutcome.SUCCESS,
        message=(
            f"Observation {payload.value} recorded via API for {metric.name}; status={evaluate_metric(metric).value}"
        ),
        evidentia={
            "metric_id": metric.id,
            "value": payload.value,
            "status": evaluate_metric(metric).value,
        },
    )
    return _metric_with_status(metric)


@router.get(
    "/governance/metrics",
    responses=error_responses(
        {
            400: ("Unknown ``kind`` filter value (``error: unknown_kind``); ``detail`` carries ``kind`` + ``valid``."),
        }
    ),
)
async def list_metric_records(
    skip: int = Query(0, ge=0, description="Pagination offset."),
    limit: int = Query(100, ge=1, le=1000, description="Max records (1-1000)."),
    kind: str | None = Query(None, description="Filter by kind: kri / kpi / kgi."),
) -> dict[str, object]:
    """List metrics, each with its computed status.

    Filter + paginate semantics match the poam router. Each item
    carries a computed ``status`` (:func:`evaluate_metric`) spliced
    alongside the persisted fields.
    """
    if kind and kind not in {k.value for k in MetricKind}:
        raise api_error(
            400,
            "unknown_kind",
            (f"Unknown kind {kind!r}; valid: {sorted(k.value for k in MetricKind)}"),
            kind=kind,
            valid=sorted(k.value for k in MetricKind),
        )
    listing = read_metrics()
    metrics = listing.records
    if kind:
        metrics = [m for m in metrics if _enum_value(m.kind) == kind]
    total = len(metrics)
    page = metrics[skip : skip + limit]
    return {
        "total": total,
        "skip": skip,
        "limit": limit,
        "items": [_metric_with_status(m) for m in page],
        "unreadable_records": len(listing.unreadable),
    }


@router.get("/governance/metrics/report", response_class=PlainTextResponse, responses=UNREADABLE_200)
async def metrics_report(response: Response) -> str:
    """Return the Markdown KRI/KPI/KGI dashboard report as plain text.

    Declared BEFORE ``/governance/metrics/{metric_id}`` so the static
    ``report`` segment is not captured by the path-parameter route (a
    test asserts the ordering — ``report`` must not be parsed as an ID).
    Same content as ``evidentia governance metrics report``.
    """
    listing = read_metrics()
    response.headers[UNREADABLE_HEADER] = str(len(listing.unreadable))
    return generate_metrics_report(listing.records)


@router.get(
    "/governance/metrics/{metric_id}",
    responses=error_responses(
        {
            404: ("Unknown or malformed ``metric_id`` (``error: not_found``)."),
        }
    ),
)
async def get_metric(metric_id: str) -> dict[str, Any]:
    """Fetch a single metric with computed status. 404 on unknown/malformed."""
    try:
        metric = load_metric_by_id(metric_id)
    except InvalidMetricIdError as exc:
        raise api_error(
            404,
            "not_found",
            f"Metric {metric_id!r} not found.",
            resource="metric",
            resource_id=metric_id,
        ) from exc
    if metric is None:
        raise api_error(
            404,
            "not_found",
            f"Metric {metric_id!r} not found.",
            resource="metric",
            resource_id=metric_id,
        )
    return _metric_with_status(metric)


@router.delete(
    "/governance/metrics/{metric_id}",
    status_code=204,
    dependencies=[require_role("admin")],
    responses=error_responses(
        {
            403: RBAC_DENIED_403,
            404: ("Unknown or malformed ``metric_id`` (``error: not_found``)."),
            503: STORE_LOCKED_503,
        }
    ),
)
def delete_metric_record(metric_id: str) -> None:
    """Delete a metric by ID. 204 on success, 404 on unknown/malformed."""
    try:
        removed = delete_metric(metric_id)
    except InvalidMetricIdError as exc:
        raise api_error(
            404,
            "not_found",
            f"Metric {metric_id!r} not found.",
            resource="metric",
            resource_id=metric_id,
        ) from exc
    if not removed:
        raise api_error(
            404,
            "not_found",
            f"Metric {metric_id!r} not found.",
            resource="metric",
            resource_id=metric_id,
        )
    _log.info(
        action=EventAction.GOVERNANCE_METRIC_DELETED,
        outcome=EventOutcome.SUCCESS,
        message=f"Metric {metric_id[:8]} deleted via API",
        evidentia={"metric_id": metric_id},
    )


# ════════════════════════════════════════════════════════════════════
# Process-as-code workflows
# ════════════════════════════════════════════════════════════════════


class WorkflowAdvancePayload(BaseModel):
    """Body shape for POST /governance/workflows/{id}/advance."""

    step_index: int = Field(ge=0, description="Step index (0-based) to transition.")
    new_status: WorkflowStepStatus = Field(description="approved / rejected / skipped / in_progress.")
    actor: _ActorName | None = Field(
        default=None,
        description=(
            "Actor identity (typically email). Somebody who signed in under a name of their own can leave it "
            "out, and can name nobody else. Every other caller has to give it, and it is recorded as a claim."
        ),
    )
    note: str | None = Field(default=None, description="Optional rationale / approval note.")


@router.post(
    "/governance/workflows",
    response_model=Workflow,
    status_code=201,
    dependencies=[require_role("write")],
    responses=error_responses(
        {
            400: _ACTOR_400,
            403: _ACTOR_403,
            409: ("There is already a workflow with this ``id`` (``error: already_exists``)."),
            422: ("Client-supplied empty/malformed ``id`` (``error: invalid_body``)."),
            503: STORE_LOCKED_503,
        }
    ),
)
def run_workflow(payload: Workflow, request: Request) -> Workflow:
    """Instantiate + persist a workflow run.

    Unlike the CLI (which takes a YAML *file path*), this endpoint takes
    the already-parsed :class:`Workflow` model as the JSON body. It is
    only a definition: the server sets the status, the history and the
    times, whatever the client sends. The first step is in progress and
    every other one pending.
    """
    initiator, attribution = attribute_to_caller(request, payload.initiator, field="initiator")
    wf = start_workflow(payload, initiator=initiator, attribution=attribution)
    try:
        save_workflow(wf, new=True)
    except NewerFormatError:
        raise
    except WorkflowExistsError as exc:
        raise api_error(409, "already_exists", str(exc), resource="workflow", resource_id=wf.id) from exc
    except (InvalidWorkflowIdError, ValueError) as exc:
        # See create_challenge — a client-supplied empty/malformed id must be a
        # 422, not an unhandled 500 (F-V1012-S4-1).
        raise api_error(422, "invalid_body", str(exc)) from exc
    _log.info(
        action=EventAction.GOVERNANCE_WORKFLOW_RUN,
        outcome=EventOutcome.SUCCESS,
        message=(f"Workflow started via API: {wf.name}; status={_enum_value(wf.status)}"),
        evidentia={
            "workflow_id": wf.id,
            "status": _enum_value(wf.status),
            "step_count": len(wf.steps),
            **actor_fields(initiator, attribution),
        },
    )
    return wf


@router.post(
    "/governance/workflows/{workflow_id}/advance",
    response_model=Workflow,
    dependencies=[require_role("write")],
    responses=error_responses(
        {
            400: (
                f"Workflow-rule violation on the step transition (``error: invalid_body``). Or ``actor``: {_ACTOR_400}"
            ),
            403: _ACTOR_403,
            404: ("Unknown or malformed ``workflow_id`` (``error: not_found``)."),
            503: STORE_LOCKED_503,
        }
    ),
)
def advance_workflow(workflow_id: str, payload: WorkflowAdvancePayload, request: Request) -> Workflow:
    """Transition a workflow step to a new status.

    Loads (404 on unknown / malformed ID), calls
    :func:`advance_workflow_step`, normalizes
    :class:`WorkflowAdvanceError` → 400 (rule violation), persists the
    new workflow, and returns it with the re-evaluated ``status``.
    """
    actor, attribution = attribute_to_caller(request, payload.actor, field="actor")
    with locked_store(get_workflow_store_dir()):
        try:
            wf = load_workflow_by_id(workflow_id)
        except InvalidWorkflowIdError as exc:
            raise api_error(
                404,
                "not_found",
                f"Workflow {workflow_id!r} not found.",
                resource="workflow",
                resource_id=workflow_id,
            ) from exc
        if wf is None:
            raise api_error(
                404,
                "not_found",
                f"Workflow {workflow_id!r} not found.",
                resource="workflow",
                resource_id=workflow_id,
            )
        try:
            new_wf = advance_workflow_step(
                wf,
                step_index=payload.step_index,
                new_status=payload.new_status,
                actor=actor,
                note=payload.note,
                attribution=attribution,
            )
        except WorkflowAdvanceError as exc:
            raise api_error(400, "invalid_body", str(exc)) from exc
        save_workflow(new_wf)
    _log.info(
        action=EventAction.GOVERNANCE_WORKFLOW_ADVANCED,
        outcome=EventOutcome.SUCCESS,
        message=(
            f"Workflow {workflow_id[:8]} step {payload.step_index} "
            f"→ {_enum_value(payload.new_status)} via API; "
            f"status={_enum_value(new_wf.status)}"
        ),
        evidentia={
            "workflow_id": new_wf.id,
            "step_index": payload.step_index,
            "new_status": _enum_value(payload.new_status),
            "workflow_status": _enum_value(new_wf.status),
            **actor_fields(actor, attribution),
        },
    )
    return new_wf


@router.get("/governance/workflows")
async def list_workflow_records(
    skip: int = Query(0, ge=0, description="Pagination offset."),
    limit: int = Query(100, ge=1, le=1000, description="Max records (1-1000)."),
) -> dict[str, object]:
    """List workflows (newest-first). Standard envelope + pagination."""
    listing = read_workflows()
    workflows = listing.records
    total = len(workflows)
    page = workflows[skip : skip + limit]
    return {
        "total": total,
        "skip": skip,
        "limit": limit,
        "items": [w.model_dump(mode="json") for w in page],
        "unreadable_records": len(listing.unreadable),
    }


@router.get(
    "/governance/workflows/{workflow_id}",
    response_model=Workflow,
    responses=error_responses(
        {
            404: ("Unknown or malformed ``workflow_id`` (``error: not_found``)."),
        }
    ),
)
async def get_workflow(workflow_id: str) -> Workflow:
    """Fetch a single workflow by ID. 404 on unknown OR malformed ID."""
    try:
        wf = load_workflow_by_id(workflow_id)
    except InvalidWorkflowIdError as exc:
        raise api_error(
            404,
            "not_found",
            f"Workflow {workflow_id!r} not found.",
            resource="workflow",
            resource_id=workflow_id,
        ) from exc
    if wf is None:
        raise api_error(
            404,
            "not_found",
            f"Workflow {workflow_id!r} not found.",
            resource="workflow",
            resource_id=workflow_id,
        )
    return wf


@router.get(
    "/governance/workflows/{workflow_id}/log",
    response_class=PlainTextResponse,
    responses=error_responses(
        {
            404: ("Unknown or malformed ``workflow_id`` (``error: not_found``)."),
        }
    ),
)
async def workflow_log(workflow_id: str) -> str:
    """Return the Markdown workflow audit-log as plain text.

    404 on unknown / malformed ID. Same content as
    ``evidentia governance workflow log``.
    """
    try:
        wf = load_workflow_by_id(workflow_id)
    except InvalidWorkflowIdError as exc:
        raise api_error(
            404,
            "not_found",
            f"Workflow {workflow_id!r} not found.",
            resource="workflow",
            resource_id=workflow_id,
        ) from exc
    if wf is None:
        raise api_error(
            404,
            "not_found",
            f"Workflow {workflow_id!r} not found.",
            resource="workflow",
            resource_id=workflow_id,
        )
    return generate_workflow_log(wf)


@router.delete(
    "/governance/workflows/{workflow_id}",
    status_code=204,
    dependencies=[require_role("admin")],
    responses=error_responses(
        {
            403: RBAC_DENIED_403,
            404: ("Unknown or malformed ``workflow_id`` (``error: not_found``)."),
            503: STORE_LOCKED_503,
        }
    ),
)
def delete_workflow_record(workflow_id: str) -> None:
    """Delete a workflow by ID. 204 on success, 404 on unknown/malformed."""
    try:
        removed = delete_workflow(workflow_id)
    except InvalidWorkflowIdError as exc:
        raise api_error(
            404,
            "not_found",
            f"Workflow {workflow_id!r} not found.",
            resource="workflow",
            resource_id=workflow_id,
        ) from exc
    if not removed:
        raise api_error(
            404,
            "not_found",
            f"Workflow {workflow_id!r} not found.",
            resource="workflow",
            resource_id=workflow_id,
        )
    _log.info(
        action=EventAction.GOVERNANCE_WORKFLOW_DELETED,
        outcome=EventOutcome.SUCCESS,
        message=f"Workflow {workflow_id[:8]} deleted via API",
        evidentia={"workflow_id": workflow_id},
    )


# ════════════════════════════════════════════════════════════════════
# Three Lines of Defense report
# ════════════════════════════════════════════════════════════════════


@router.post("/governance/lines-report", response_class=PlainTextResponse, dependencies=[require_role("read")])
async def lines_report(owners: list[Owner]) -> str:
    """Render a 3LOD distribution report from a posted owner list.

    Stateless: the CLI reads owners from a YAML overlay file, but the
    API takes the parsed ``list[Owner]`` directly as the JSON body.
    Returns the deterministic Markdown report as plain text. Same
    content as ``evidentia governance lines-report``.
    """
    return generate_lines_report(owners)
