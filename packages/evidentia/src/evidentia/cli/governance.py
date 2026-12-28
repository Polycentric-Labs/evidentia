"""`evidentia governance`: lines of defense, effective challenge, metrics and workflows.

Whoever starts a workflow, advances a step or raises a challenge goes into
the record. :mod:`evidentia.cli._actor` decides under which name.
"""

from __future__ import annotations

import json
from pathlib import Path

import typer
import yaml
from evidentia_core.audit import EventAction, Result, get_logger, note
from evidentia_core.effective_challenge_store import (
    InvalidChallengeIdError,
    load_challenge_by_id,
    read_challenges,
    save_challenge,
)
from evidentia_core.governance import (
    ChallengeOutcome,
    EffectiveChallenge,
    LineOfDefense,
    Metric,
    MetricDirection,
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
from evidentia_core.metric_store import (
    InvalidMetricIdError,
    delete_metric,
    get_metric_store_dir,
    load_metric_by_id,
    read_metrics,
    save_metric,
)
from evidentia_core.models.common import enum_value
from evidentia_core.record_files import locked_store
from evidentia_core.workflow_store import (
    InvalidWorkflowIdError,
    WorkflowExistsError,
    delete_workflow,
    get_workflow_store_dir,
    load_workflow_by_id,
    read_workflows,
    save_workflow,
)
from pydantic import ValidationError
from rich.console import Console
from rich.table import Table

from evidentia.cli._actor import attribute_to_operator
from evidentia.cli._arguments import iso_date, member, one_of, refused, wrong_argument
from evidentia.cli._console_text import plain, printable, write_data, write_json
from evidentia.cli._listing import records_of

app = typer.Typer(help="Governance commands (3LOD + Effective Challenge + KRI/KPI/KGI + workflows).")
challenge_app = typer.Typer(help="Effective Challenge log commands.")
metrics_app = typer.Typer(help="KRI / KPI / KGI metric definitions + observations + reports.")
workflow_app = typer.Typer(help="Process-as-code governance workflows (change-approval, review cycles, etc.).")
app.add_typer(challenge_app, name="challenge")
app.add_typer(metrics_app, name="metrics")
app.add_typer(workflow_app, name="workflow")

console = Console(emoji=False)
_log = get_logger("evidentia.cli.governance")


def _load_classifications(path: Path) -> list[Owner]:
    """Load a YAML overlay mapping email → line-of-defense classification.

    Expected YAML shape (one entry per owner)::

        - email: alice@example.com
          line_of_defense: first
          team: Loan Origination
          title: Senior Underwriter
        - email: bob@example.com
          line_of_defense: second
          team: MRM
          title: VP, Model Risk

    Returns the parsed list of :class:`Owner` instances. Exits
    cleanly with a clear error on parse failure.
    """
    try:
        with path.open("r", encoding="utf-8") as fh:
            raw = yaml.safe_load(fh)
    except OSError as e:
        console.print(f"[red]Error:[/red] could not read {printable(path)}: {printable(e)}")
        raise typer.Exit(code=1) from e
    except yaml.YAMLError as e:
        console.print(f"[red]Error:[/red] {printable(path)} is not valid YAML: {printable(e)}")
        raise typer.Exit(code=1) from e

    if raw is None:
        # Empty file = no owners; let the report generator render
        # the empty-case narrative.
        return []
    if not isinstance(raw, list):
        console.print(
            f"[red]Error:[/red] {printable(path)} must be a YAML list of owner records (got {type(raw).__name__})."
        )
        raise typer.Exit(code=1)

    owners: list[Owner] = []
    for i, entry in enumerate(raw):
        if not isinstance(entry, dict):
            console.print(
                f"[red]Error:[/red] entry {i} in {printable(path)} is not a mapping; got {type(entry).__name__}."
            )
            raise typer.Exit(code=1)
        try:
            owners.append(Owner.model_validate(entry))
        except ValidationError as e:
            console.print(f"[red]Error:[/red] entry {i} in {printable(path)} failed validation: {printable(e)}")
            raise typer.Exit(code=1) from e
    return owners


@app.command("lines-report")
def lines_report(
    classifications: Path = typer.Option(
        ...,
        "--classifications",
        "-c",
        help=(
            "Path to a YAML overlay listing owners + line-of-defense "
            "classifications. See `evidentia governance lines-report "
            "--help` for the expected YAML shape."
        ),
    ),
    output: Path | None = typer.Option(
        None,
        "--output",
        "-o",
        help="Output path. If omitted, prints to stdout.",
    ),
    force: bool = typer.Option(
        False,
        "--force",
        help="Overwrite the output path if it already exists.",
    ),
) -> None:
    """Generate a Three Lines of Defense distribution report.

    Reads classified owners from a YAML overlay file and produces a
    Markdown distribution report covering:

      - Per-line counts + percentages
      - Crossover warning (any owner classified across multiple
        lines is flagged as a regulator-noted anti-pattern)
      - Per-line owner listing
      - Per-team breakdown showing which lines each team
        participates in

    The report is deterministic — same input produces the same
    output. Operators can therefore commit generated reports to git
    + audit-diff them across review cycles.
    """
    owners = _load_classifications(classifications)
    rendered = generate_lines_report(owners)

    if output is None:
        write_data(rendered)
        return

    if output.exists() and not force:
        console.print(f"[red]Error:[/red] {printable(output)} already exists; pass --force to overwrite.")
        raise typer.Exit(code=1)

    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(rendered, encoding="utf-8")
    n_first = sum(1 for o in owners if o.line_of_defense == LineOfDefense.FIRST.value)
    n_second = sum(1 for o in owners if o.line_of_defense == LineOfDefense.SECOND.value)
    n_third = sum(1 for o in owners if o.line_of_defense == LineOfDefense.THIRD.value)
    console.print(
        f"[green]Wrote[/green] 3LOD report to [bold]{printable(output)}[/bold] "
        f"({len(owners)} owner(s); 1st={n_first} / 2nd={n_second} / 3rd={n_third})."
    )


# ── effective challenge log (v0.7.10 P1.5 G2) ──────────────────────


@challenge_app.command("add")
def challenge_add(
    subject_model_id: str = typer.Option(
        ...,
        "--subject-model-id",
        help="ModelInventory.id being challenged.",
    ),
    challenger_email: str | None = typer.Option(
        None,
        "--challenger-email",
        help="Email of the independent challenger. Default: your --rbac-identity, and then it can name nobody else.",
    ),
    challenger_role: str = typer.Option(
        ...,
        "--challenger-role",
        help="Challenger's role label (e.g., 'MRM Director').",
    ),
    challenge_date_str: str = typer.Option(
        ...,
        "--challenge-date",
        help="ISO-8601 date the challenge event occurred (YYYY-MM-DD).",
    ),
    challenge_topic: str = typer.Option(
        ...,
        "--challenge-topic",
        help="Short topic label.",
    ),
    challenge_substance: str = typer.Option(
        ...,
        "--challenge-substance",
        help="Full substantive challenge text.",
    ),
    response: str | None = typer.Option(
        None,
        "--response",
        help="Model owner's documented response (optional; can be added later via edit).",
    ),
    outcome: str = typer.Option(
        "pending",
        "--outcome",
        help="Outcome: accepted / rejected / modify / pending.",
    ),
    outcome_rationale: str | None = typer.Option(
        None,
        "--outcome-rationale",
        help="Rationale for the outcome decision.",
    ),
    resolved_at_str: str | None = typer.Option(
        None,
        "--resolved-at",
        help="ISO-8601 date the challenge was resolved.",
    ),
) -> None:
    """Add a new effective-challenge log record."""
    challenge_date_val = iso_date(challenge_date_str, "--challenge-date")
    resolved_at_val = iso_date(resolved_at_str, "--resolved-at")
    outcome_enum = member(ChallengeOutcome, outcome, "--outcome")

    challenger, attribution = attribute_to_operator(challenger_email, source="--challenger-email")
    try:
        challenge = EffectiveChallenge(
            subject_model_id=subject_model_id,
            challenger_email=challenger,
            attribution=attribution,
            challenger_role=challenger_role,
            challenge_date=challenge_date_val,
            challenge_topic=challenge_topic,
            challenge_substance=challenge_substance,
            response=response,
            outcome=outcome_enum,
            outcome_rationale=outcome_rationale,
            resolved_at=resolved_at_val,
        )
    except ValidationError as e:
        raise refused(e) from e

    save_challenge(challenge)
    _log.info(
        action=EventAction.GOVERNANCE_CHALLENGE_CREATED,
        message=f"Effective challenge logged: {challenge.challenge_topic}",
        evidentia={
            "challenge_id": challenge.id,
            "subject_model_id": challenge.subject_model_id,
            "outcome": enum_value(challenge.outcome),
            **actor_fields(challenger, attribution),
        },
    )
    console.print(
        f"[green]Logged[/green] challenge [bold]{printable(challenge.challenge_topic)}[/bold] "
        f"(id: {printable(challenge.id)})"
    )


@challenge_app.command("list")
def challenge_list(
    subject_model_id: str | None = typer.Option(
        None,
        "--subject-model-id",
        help="Filter by subject ModelInventory.id.",
    ),
    outcome: str | None = typer.Option(
        None,
        "--outcome",
        help="Filter by outcome: accepted / rejected / modify / pending.",
    ),
    json_out: bool = typer.Option(
        False,
        "--json",
        help="Emit machine-readable JSON array instead of a table.",
    ),
) -> None:
    """List challenge records sorted newest-first by challenge_date."""
    if outcome:
        one_of(outcome, [o.value for o in ChallengeOutcome], "--outcome")

    challenges = records_of(read_challenges(), "challenge record")
    total = len(challenges)
    if subject_model_id:
        challenges = [c for c in challenges if c.subject_model_id == subject_model_id]
    if outcome:
        challenges = [c for c in challenges if c.outcome == outcome]

    if json_out:
        write_json(json.dumps([c.model_dump(mode="json") for c in challenges], indent=2))
        return

    if not challenges:
        console.print(f"[dim]No challenges in the log ({total} total without filter).[/dim]")
        return

    table = Table(title=f"Effective Challenge log ({len(challenges)} matching)")
    table.add_column("ID", style="dim")
    table.add_column("Date")
    table.add_column("Topic", style="bold")
    table.add_column("Challenger")
    table.add_column("Role")
    table.add_column("Outcome", style="cyan")
    for c in challenges:
        table.add_row(
            printable(c.id[:8]),
            str(c.challenge_date),
            printable(c.challenge_topic),
            printable(c.challenger_email),
            printable(c.challenger_role),
            c.outcome,
        )
    console.print(table)


@challenge_app.command("show")
def challenge_show(
    challenge_id: str = typer.Argument(..., help="Challenge ID (UUID)."),
    json_out: bool = typer.Option(
        False,
        "--json",
        help="Emit machine-readable JSON instead of formatted text.",
    ),
) -> None:
    """Show a single challenge record by ID."""
    with wrong_argument(InvalidChallengeIdError, "CHALLENGE_ID"):
        challenge = load_challenge_by_id(challenge_id)
    if challenge is None:
        console.print(f"[red]Error:[/red] No challenge with ID {printable(repr(challenge_id))} found.")
        raise typer.Exit(code=1)

    if json_out:
        write_json(challenge.model_dump_json(indent=2))
        return

    role = challenge.challenger_role
    if challenge.attribution:
        role += f", {challenge.attribution.describe()}"
    console.print(f"[bold]{printable(challenge.challenge_topic)}[/bold]  [dim]({printable(challenge.id)})[/dim]")
    console.print(f"  Subject model:      {printable(challenge.subject_model_id)}")
    console.print(f"  Challenger:         {printable(challenge.challenger_email)} ({printable(role)})")
    console.print(f"  Challenge date:     {challenge.challenge_date}")
    console.print(f"  Outcome:            [cyan]{challenge.outcome}[/cyan]")
    if challenge.resolved_at:
        console.print(f"  Resolved:           {challenge.resolved_at}")
    console.print(f"  Substance:          {printable(challenge.challenge_substance)}")
    if challenge.response:
        console.print(f"  Response:           {printable(challenge.response)}")
    if challenge.outcome_rationale:
        console.print(f"  Outcome rationale:  {printable(challenge.outcome_rationale)}")
    console.print(
        f"  [dim]Created: {challenge.created_at}  Updated: {challenge.updated_at}  "
        f"evidentia: {printable(challenge.evidentia_version)}[/dim]"
    )


# ── KRI / KPI / KGI metrics (v0.7.11 P1.5 G3) ─────────────────────


def _load_metric_or_exit(metric_id: str) -> Metric:
    with wrong_argument(InvalidMetricIdError, "METRIC_ID"):
        metric = load_metric_by_id(metric_id)
    if metric is None:
        console.print(f"[red]Error:[/red] No metric with ID {printable(repr(metric_id))} found.")
        raise typer.Exit(code=1)
    return metric


@metrics_app.command("add")
def metrics_add(
    name: str = typer.Option(..., "--name", "-n", help="Metric name."),
    description: str = typer.Option(
        ...,
        "--description",
        help="What this metric measures + why it's tracked.",
    ),
    kind: str = typer.Option(
        ...,
        "--kind",
        help="kri / kpi / kgi.",
    ),
    direction: str = typer.Option(
        ...,
        "--direction",
        help="higher_is_worse / higher_is_better.",
    ),
    unit: str = typer.Option(
        ...,
        "--unit",
        help="Measurement unit (e.g., 'per 1000 logins', 'days', '%').",
    ),
    owner_email: str | None = typer.Option(
        None,
        "--owner-email",
        help="Email of the metric owner (optional).",
    ),
    warning_threshold: float | None = typer.Option(
        None,
        "--warning-threshold",
        help="Watch threshold; semantics drive direction.",
    ),
    critical_threshold: float | None = typer.Option(
        None,
        "--critical-threshold",
        help="Breach threshold; semantics drive direction.",
    ),
    notes: str | None = typer.Option(
        None,
        "--notes",
        help="Optional free-text notes.",
    ),
) -> None:
    """Add a new KRI / KPI / KGI metric."""
    kind_enum = member(MetricKind, kind, "--kind")
    direction_enum = member(MetricDirection, direction, "--direction")

    try:
        metric = Metric(
            name=name,
            description=description,
            kind=kind_enum,
            direction=direction_enum,
            unit=unit,
            owner_email=owner_email,
            warning_threshold=warning_threshold,
            critical_threshold=critical_threshold,
            notes=notes,
        )
    except ValidationError as e:
        raise refused(e) from e

    save_metric(metric)
    _log.info(
        action=EventAction.GOVERNANCE_METRIC_CREATED,
        message=f"Metric defined: {metric.name}",
        evidentia={"metric_id": metric.id, "kind": enum_value(metric.kind)},
    )
    console.print(f"[green]Added[/green] metric [bold]{printable(metric.name)}[/bold] (id: {printable(metric.id)})")


@metrics_app.command("observe")
def metrics_observe(
    metric_id: str = typer.Argument(..., help="Metric ID (UUID)."),
    value: float = typer.Option(..., "--value", help="Observation value."),
    observed_at: str = typer.Option(
        ...,
        "--observed-at",
        help="ISO-8601 date (YYYY-MM-DD) the observation was recorded.",
    ),
    note: str | None = typer.Option(
        None,
        "--note",
        help="Optional contextual note.",
    ),
) -> None:
    """Record a new observation against an existing metric."""
    try:
        new_obs = MetricObservation(
            observed_at=iso_date(observed_at, "--observed-at"),
            value=value,
            note=note,
        )
    except ValidationError as e:
        raise refused(e) from e
    _load_metric_or_exit(metric_id)  # The lock would create a store, even for an unknown ID.
    with locked_store(get_metric_store_dir()):
        metric = _load_metric_or_exit(metric_id)
        metric = metric.model_copy(update={"observations": [*metric.observations, new_obs]})
        save_metric(metric)
    _log.info(
        action=EventAction.GOVERNANCE_METRIC_OBSERVED,
        message=f"Observation {value} recorded for {metric.name}; status={evaluate_metric(metric).value}",
        evidentia={"metric_id": metric.id, "value": value, "status": evaluate_metric(metric).value},
    )
    console.print(
        f"[green]Recorded[/green] observation {value} {printable(metric.unit)} on "
        f"{printable(observed_at)} for [bold]{printable(metric.name)}[/bold]; "
        f"current status: [cyan]{evaluate_metric(metric).value}[/cyan]"
    )


@metrics_app.command("list")
def metrics_list(
    kind: str | None = typer.Option(None, "--kind", help="Filter by kri / kpi / kgi."),
    json_out: bool = typer.Option(False, "--json", help="Emit machine-readable JSON array."),
) -> None:
    """List metrics (filterable by kind)."""
    if kind:
        one_of(kind, [k.value for k in MetricKind], "--kind")
    metrics = records_of(read_metrics(), "metric record")
    if kind:
        metrics = [m for m in metrics if m.kind == kind]

    if json_out:
        write_json(json.dumps([m.model_dump(mode="json") for m in metrics], indent=2))
        return

    if not metrics:
        console.print("[dim]No metrics defined.[/dim]")
        return

    table = Table(title=f"Metrics inventory ({len(metrics)} total)")
    table.add_column("ID", style="dim")
    table.add_column("Name", style="bold")
    table.add_column("Kind")
    table.add_column("Direction")
    table.add_column("Unit")
    table.add_column("Status", style="cyan")
    table.add_column("Latest")
    for m in metrics:
        latest = f"{max(m.observations, key=lambda o: o.observed_at).value}" if m.observations else "—"
        table.add_row(
            printable(m.id[:8]),
            printable(m.name),
            m.kind,
            m.direction,
            printable(m.unit),
            evaluate_metric(m).value,
            latest,
        )
    console.print(table)


@metrics_app.command("show")
def metrics_show(
    metric_id: str = typer.Argument(..., help="Metric ID (UUID)."),
    json_out: bool = typer.Option(False, "--json", help="Emit machine-readable JSON."),
) -> None:
    """Show a single metric with full observation history."""
    metric = _load_metric_or_exit(metric_id)

    if json_out:
        write_json(metric.model_dump_json(indent=2))
        return

    console.print(f"[bold]{printable(metric.name)}[/bold]  [dim]({printable(metric.id)})[/dim]")
    console.print(f"  Kind:               [cyan]{metric.kind}[/cyan]")
    console.print(f"  Direction:          {metric.direction}")
    console.print(f"  Unit:               {printable(metric.unit)}")
    console.print(f"  Owner:              {printable(metric.owner_email or '(none)')}")
    console.print(f"  Warning threshold:  {metric.warning_threshold or '(none)'}")
    console.print(f"  Critical threshold: {metric.critical_threshold or '(none)'}")
    console.print(f"  Status:             [cyan]{evaluate_metric(metric).value}[/cyan]")
    console.print(f"  Description:        {printable(metric.description)}")
    if metric.notes:
        console.print(f"  Notes:              {printable(metric.notes)}")
    if metric.observations:
        console.print(f"  Observations ({len(metric.observations)}):")
        for o in sorted(metric.observations, key=lambda x: x.observed_at):
            note = f" — {o.note}" if o.note else ""
            console.print(f"    - {o.observed_at}: {o.value} {printable(metric.unit)}{printable(note)}")
    console.print(f"  [dim]Created: {metric.created_at}  Updated: {metric.updated_at}[/dim]")


@metrics_app.command("delete")
def metrics_delete(
    metric_id: str = typer.Argument(..., help="Metric ID (UUID)."),
    yes: bool = typer.Option(False, "--yes", help="Skip confirmation prompt."),
) -> None:
    """Delete a metric by ID."""
    metric = _load_metric_or_exit(metric_id)
    if not yes:
        confirmed = typer.confirm(
            f"Delete metric '{plain(metric.name)}' (id: {plain(metric.id)})?",
            default=False,
        )
        if not confirmed:
            console.print("[yellow]Aborted.[/yellow]")
            note(result=Result.CANCELLED)
            raise typer.Exit(code=0)
    deleted = delete_metric(metric_id)
    if deleted:
        _log.info(
            action=EventAction.GOVERNANCE_METRIC_DELETED,
            message=f"Metric deleted: {metric.name}",
            evidentia={"metric_id": metric.id},
        )
        console.print(f"[green]Deleted[/green] metric [bold]{printable(metric.name)}[/bold].")


@metrics_app.command("report")
def metrics_report(
    output: Path | None = typer.Option(
        None,
        "--output",
        "-o",
        help="Output path. If omitted, prints to stdout.",
    ),
    force: bool = typer.Option(
        False,
        "--force",
        help="Overwrite the output path if it exists.",
    ),
) -> None:
    """Generate a Markdown dashboard report across all metrics."""
    metrics = records_of(read_metrics(), "metric record")
    rendered = generate_metrics_report(metrics)

    if output is None:
        write_data(rendered)
        return

    if output.exists() and not force:
        console.print(f"[red]Error:[/red] {printable(output)} already exists; pass --force.")
        raise typer.Exit(code=1)

    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(rendered, encoding="utf-8")
    console.print(
        f"[green]Wrote[/green] metrics report to [bold]{printable(output)}[/bold] ({len(metrics)} metric(s))."
    )


# ── Process-as-code workflows (v0.7.11 P1.5 G5) ────────────────────


def _load_workflow_or_exit(workflow_id: str) -> Workflow:
    with wrong_argument(InvalidWorkflowIdError, "WORKFLOW_ID"):
        wf = load_workflow_by_id(workflow_id)
    if wf is None:
        console.print(f"[red]Error:[/red] No workflow with ID {printable(repr(workflow_id))} found.")
        raise typer.Exit(code=1)
    return wf


def _load_workflow_template(path: Path) -> Workflow:
    """Load a workflow template (YAML) + return an instantiated Workflow.

    Expected YAML shape::

        name: Credit-model v3 quarterly review 2026-Q1
        template: model-quarterly-review-v1
        description: Quarterly review of the credit-scoring model.
        subject: Model 80e8b404
        initiator: model-owner@bank.example
        steps:
          - name: Model owner self-review
            description: Verify performance metrics are within tolerance.
            required_role: 1LOD model owner
            sla_days: 7
          - name: MRM 2nd-line review
            required_role: MRM Director (2LOD)
            sla_days: 14
          - name: CISO sign-off
            required_role: CISO
            sla_days: 21

    ``initiator`` may be left out if there is a configured identity. The
    first step is in progress and every other one pending, whatever the
    template says about status and history.
    """
    try:
        with path.open("r", encoding="utf-8") as fh:
            raw = yaml.safe_load(fh)
    except OSError as e:
        console.print(f"[red]Error:[/red] could not read {printable(path)}: {printable(e)}")
        raise typer.Exit(code=1) from e
    except yaml.YAMLError as e:
        console.print(f"[red]Error:[/red] {printable(path)} is not valid YAML: {printable(e)}")
        raise typer.Exit(code=1) from e

    if not isinstance(raw, dict):
        console.print(f"[red]Error:[/red] {printable(path)} must be a YAML mapping; got {type(raw).__name__}.")
        raise typer.Exit(code=1)

    named = raw.get("initiator")
    if named is None or isinstance(named, str):
        initiator, attribution = attribute_to_operator(named, source="the initiator in the template")
        raw = {**raw, "initiator": initiator}
    try:
        definition = Workflow.model_validate(raw)
    except ValidationError as e:
        console.print(f"[red]Invalid workflow data:[/red] {printable(e)}")
        raise typer.Exit(code=1) from e

    return start_workflow(definition, initiator=initiator, attribution=attribution)


@workflow_app.command("run")
def workflow_run(
    template: Path = typer.Option(
        ...,
        "--template",
        "-t",
        help="Path to a YAML workflow-template file.",
    ),
) -> None:
    """Instantiate a workflow from a YAML template + persist it."""
    wf = _load_workflow_template(template)
    try:
        save_workflow(wf, new=True)
    except (InvalidWorkflowIdError, WorkflowExistsError) as e:
        console.print(f"[red]Error:[/red] {printable(e)}")
        raise typer.Exit(code=1) from e
    _log.info(
        action=EventAction.GOVERNANCE_WORKFLOW_RUN,
        message=f"Workflow started: {wf.name}; status={enum_value(wf.status)}",
        evidentia={
            "workflow_id": wf.id,
            "status": enum_value(wf.status),
            "step_count": len(wf.steps),
            **actor_fields(wf.initiator, wf.attribution),
        },
    )
    console.print(
        f"[green]Started[/green] workflow [bold]{printable(wf.name)}[/bold] "
        f"(id: {printable(wf.id)}); status: [cyan]{enum_value(wf.status)}[/cyan]"
    )


@workflow_app.command("advance")
def workflow_advance(
    workflow_id: str = typer.Argument(..., help="Workflow ID (UUID)."),
    step: int = typer.Option(
        ...,
        "--step",
        help="Step index (0-based) to transition.",
    ),
    new_status: str = typer.Option(
        ...,
        "--new-status",
        help="approved / rejected / skipped / in_progress.",
    ),
    actor: str | None = typer.Option(
        None,
        "--actor",
        help="Actor identity (typically email). Default: your --rbac-identity, and then it can name nobody else.",
    ),
    note: str | None = typer.Option(
        None,
        "--note",
        help="Optional rationale / approval note.",
    ),
) -> None:
    """Transition a workflow step to a new status."""
    status_enum = member(WorkflowStepStatus, new_status, "--new-status")
    name, attribution = attribute_to_operator(actor, source="--actor")
    _load_workflow_or_exit(workflow_id)  # The lock would create a store, even for an unknown ID.
    with locked_store(get_workflow_store_dir()):
        wf = _load_workflow_or_exit(workflow_id)
        try:
            new_wf = advance_workflow_step(
                wf,
                step_index=step,
                new_status=status_enum,
                actor=name,
                note=note,
                attribution=attribution,
            )
        except WorkflowAdvanceError as e:
            console.print(f"[red]Error:[/red] {printable(e)}")
            raise typer.Exit(code=1) from e
        save_workflow(new_wf)
    _log.info(
        action=EventAction.GOVERNANCE_WORKFLOW_ADVANCED,
        message=f"Workflow {new_wf.id[:8]} step {step} advanced to {new_status}; status={enum_value(new_wf.status)}",
        evidentia={
            "workflow_id": new_wf.id,
            "step_index": step,
            "new_status": new_status,
            "workflow_status": enum_value(new_wf.status),
            **actor_fields(name, attribution),
        },
    )
    console.print(
        f"[green]Advanced[/green] step {step} of [bold]{printable(wf.name)}[/bold] "
        f"to [cyan]{printable(new_status)}[/cyan]; workflow status: "
        f"[cyan]{enum_value(new_wf.status)}[/cyan]"
    )


@workflow_app.command("status")
def workflow_status(
    workflow_id: str = typer.Argument(..., help="Workflow ID (UUID)."),
    json_out: bool = typer.Option(
        False,
        "--json",
        help="Emit machine-readable JSON instead of formatted text.",
    ),
) -> None:
    """Show a single workflow's current state."""
    wf = _load_workflow_or_exit(workflow_id)

    if json_out:
        write_json(wf.model_dump_json(indent=2))
        return

    known = f" ({wf.attribution.describe()})" if wf.attribution else ""
    console.print(f"[bold]{printable(wf.name)}[/bold]  [dim]({printable(wf.id)})[/dim]")
    console.print(f"  Subject:     {printable(wf.subject or '_(none)_')}")
    console.print(f"  Initiator:   {printable(wf.initiator)}{printable(known)}")
    console.print(f"  Status:      [cyan]{printable(wf.status)}[/cyan]")
    console.print(f"  Description: {printable(wf.description)}")
    console.print(f"  Steps ({len(wf.steps)}):")
    for i, step in enumerate(wf.steps):
        sla = f" SLA {step.sla_days}d" if step.sla_days else ""
        console.print(
            f"    {i}. {printable(step.name)}  [dim]({printable(step.required_role)})[/dim]"
            f"{sla} → [cyan]{printable(step.status)}[/cyan] "
            f"[dim]({len(step.history)} event(s))[/dim]"
        )


@workflow_app.command("list")
def workflow_list(
    json_out: bool = typer.Option(False, "--json", help="Emit machine-readable JSON array."),
) -> None:
    """List all workflows newest-first."""
    workflows = records_of(read_workflows(), "workflow record")
    if json_out:
        write_json(json.dumps([w.model_dump(mode="json") for w in workflows], indent=2))
        return

    if not workflows:
        console.print("[dim]No workflows defined.[/dim]")
        return

    table = Table(title=f"Workflows ({len(workflows)} total)")
    table.add_column("ID", style="dim")
    table.add_column("Name", style="bold")
    table.add_column("Subject")
    table.add_column("Initiator")
    table.add_column("Status", style="cyan")
    table.add_column("Steps")
    for w in workflows:
        table.add_row(
            printable(w.id[:8]),
            printable(w.name),
            printable(w.subject or "—"),
            printable(w.initiator),
            printable(w.status),
            str(len(w.steps)),
        )
    console.print(table)


@workflow_app.command("log")
def workflow_log(
    workflow_id: str = typer.Argument(..., help="Workflow ID (UUID)."),
    output: Path | None = typer.Option(
        None,
        "--output",
        "-o",
        help="Output path. If omitted, prints to stdout.",
    ),
    force: bool = typer.Option(
        False,
        "--force",
        help="Overwrite the output path if it exists.",
    ),
) -> None:
    """Emit a Markdown audit-log of the workflow's full lifecycle."""
    wf = _load_workflow_or_exit(workflow_id)
    rendered = generate_workflow_log(wf)

    if output is None:
        write_data(rendered)
        return

    if output.exists() and not force:
        console.print(f"[red]Error:[/red] {printable(output)} already exists; pass --force.")
        raise typer.Exit(code=1)
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(rendered, encoding="utf-8")
    console.print(f"[green]Wrote[/green] workflow log to [bold]{printable(output)}[/bold].")


@workflow_app.command("delete")
def workflow_delete(
    workflow_id: str = typer.Argument(..., help="Workflow ID (UUID)."),
    yes: bool = typer.Option(
        False,
        "--yes",
        help="Skip confirmation prompt.",
    ),
) -> None:
    """Delete a workflow record by ID."""
    wf = _load_workflow_or_exit(workflow_id)
    if not yes:
        confirmed = typer.confirm(
            f"Delete workflow '{plain(wf.name)}' (id: {plain(wf.id)})?",
            default=False,
        )
        if not confirmed:
            console.print("[yellow]Aborted.[/yellow]")
            note(result=Result.CANCELLED)
            raise typer.Exit(code=0)
    delete_workflow(workflow_id)
    _log.info(
        action=EventAction.GOVERNANCE_WORKFLOW_DELETED,
        message=f"Workflow deleted: {wf.name}",
        evidentia={"workflow_id": wf.id},
    )
    console.print(f"[green]Deleted[/green] workflow [bold]{printable(wf.name)}[/bold].")
