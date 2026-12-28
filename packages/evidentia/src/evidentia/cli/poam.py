"""`evidentia poam` — Plan-of-Action-and-Milestones commands (v0.9.0 P2).

Provides the user-facing CLI surface on top of the v0.9.0 P1 POA&M
data layer (:mod:`evidentia_core.models.gap` POAMState + Milestone
+ ControlGap.poam_milestones + :mod:`evidentia_core.poam_store`
JSON-file persistence + :mod:`evidentia_core.poam` state/milestone
helpers).

Subcommand structure:

    evidentia poam create --from-gap-report <path>
        # Auto-generate POA&M items from a saved gap-analysis report.
        # By default materializes CRITICAL + HIGH gaps only; --all
        # opts into the full set.

    evidentia poam list [--all] [--severity LEVEL] [--json]
        # List POA&M items in canonical order (severity-rank, has-
        # open-milestones, earliest-open-target-date, control_id).
        # --all forces the listing to include closed (REMEDIATED)
        # POA&Ms; default shows only those with open work.

    evidentia poam show <poam-id> [--json]
        # Render a single POA&M in human-readable form (default) or
        # raw JSON (--json). Shows control gap details + the
        # milestone timeline.

    evidentia poam update <poam-id> --<field>=<value>...
        # Edit a POA&M's top-level fields (status, assigned_to,
        # remediation_guidance, tags, etc.). The status never goes
        # back (evidentia_core.poam.rules).

    evidentia poam milestone add <poam-id> --target-date Y --description D
        # Add a new milestone to an existing POA&M.

    evidentia poam milestone update <poam-id> <milestone-id> --status S
        # Update an existing milestone's status, which never goes back.

    evidentia poam calendar [--window-days N] [--today YYYY-MM-DD]
        # Read-only attention-state surface: lists overdue + due-
        # soon milestones across ALL POA&Ms in the store. Bridge
        # to the v0.9.0 P3 CONMON cycle calendar.

Output format defaults to a rich table; ``--json`` for machine-
readable on list/show/calendar. Mirrors the v0.7.9 TPRM precedent's
"human first, machine on demand" convention.

Audit-trail emit: every persisted mutation (create / update /
milestone state change) fires the corresponding POAM_* EventAction
via :mod:`evidentia_core.audit`. See :mod:`docs/log-schema.md`
``evidentia.poam.*`` section for the field shape.
"""

from __future__ import annotations

import json
from collections import Counter
from datetime import date, datetime
from pathlib import Path
from typing import Any

import typer
from evidentia_core.audit import EventAction, EventOutcome, Result, get_logger, note, nothing_to_record
from evidentia_core.exit_codes import ExitCode, most_important
from evidentia_core.models.common import enum_value as _enum_value
from evidentia_core.models.gap import (
    ControlGap,
    GapAnalysisReport,
    GapSeverity,
    GapStatus,
    Milestone,
    POAMState,
)
from evidentia_core.poam.milestone import (
    AmbiguousMilestoneIdError,
    MilestoneNotFoundError,
    derive_attention_state,
    resolve_milestone_id,
)
from evidentia_core.poam.rules import PoamRuleError, removed_milestones
from evidentia_core.poam_store import (
    InvalidPoamIdError,
    PoamExistsError,
    PoamUnreadableError,
    create_poam,
    delete_poam,
    get_poam_store_dir,
    load_poam_by_id,
    read_poams,
    update_poam,
)
from evidentia_core.record_files import locked_store
from evidentia_core.schema_version import NewerFormatError
from evidentia_core.security.paths import PathTraversalError
from rich.console import Console
from rich.table import Table

from evidentia.cli._console_text import plain, printable, write_json
from evidentia.cli._listing import records_of

app = typer.Typer(help="Plan-of-Action-and-Milestones commands (v0.9.0).")
milestone_app = typer.Typer(help="Milestone sub-commands.")
app.add_typer(milestone_app, name="milestone")

console = Console(emoji=False)
_log = get_logger("evidentia.cli.poam")

# ── helpers ────────────────────────────────────────────────────────


def _parse_date_or_exit(value: str | None, flag: str, *, exit_code: ExitCode = ExitCode.USAGE) -> date | None:
    """Parse an ISO-8601 date or exit cleanly."""
    if value is None:
        return None
    try:
        return date.fromisoformat(value)
    except ValueError as exc:
        console.print(
            f"[red]Error:[/red] {printable(flag)} must be ISO-8601 date (YYYY-MM-DD); "
            f"got {printable(repr(value))}: {printable(exc)}"
        )
        raise typer.Exit(code=exit_code) from exc


def _load_poam_or_exit(poam_id: str) -> ControlGap:
    """Load a POA&M by ID or exit with a clear error message."""
    try:
        loaded = load_poam_by_id(poam_id)
    except InvalidPoamIdError as exc:
        console.print(f"[red]Error:[/red] {printable(exc)}")
        raise typer.Exit(code=ExitCode.USAGE) from exc
    if loaded is None:
        console.print(f"[red]Error:[/red] No POA&M with ID {printable(repr(poam_id))} found in the store.")
        raise typer.Exit(code=1)
    return loaded


def _update_or_exit(poam: ControlGap) -> None:
    """Save a changed POA&M, or say which rule it breaks and exit."""
    try:
        update_poam(poam)
    except PoamRuleError as exc:
        reason = str(exc)
        console.print(f"[red]Error:[/red] {printable(reason[0].lower() + reason[1:])}")
        raise typer.Exit(code=1) from exc


def _next_open_milestone(poam: ControlGap) -> Milestone | None:
    """Return the earliest open (PLANNED/IN_PROGRESS/OVERDUE) milestone, if any."""
    open_states = {
        POAMState.PLANNED.value,
        POAMState.IN_PROGRESS.value,
        POAMState.OVERDUE.value,
    }
    open_ms = [m for m in poam.poam_milestones if m.status in open_states]
    if not open_ms:
        return None
    return min(open_ms, key=lambda m: m.target_date)


def _poam_to_row(poam: ControlGap) -> tuple[str, ...]:
    """Project a POA&M into the list-table columns."""
    next_open = _next_open_milestone(poam)
    return (
        printable(poam.id[:8]),
        printable(poam.framework),
        printable(poam.control_id),
        poam.gap_severity,
        printable(poam.status),
        next_open.target_date.isoformat() if next_open else "—",
        str(len(poam.poam_milestones)),
        printable(poam.assigned_to or "—"),
    )


def _render_poam_table(poams: list[ControlGap]) -> Table:
    """Build a rich Table for ``poam list`` output."""
    table = Table(title=f"POA&M items ({len(poams)} total)")
    table.add_column("ID", style="dim")
    table.add_column("Framework")
    table.add_column("Control")
    table.add_column("Severity")
    table.add_column("Gap status")
    table.add_column("Next due")
    table.add_column("Ms", justify="right")
    table.add_column("Assigned")
    for poam in poams:
        table.add_row(*_poam_to_row(poam))
    return table


def _render_poam_show(poam: ControlGap) -> None:
    """Render a POA&M in human-readable form for ``poam show``."""
    console.print(
        f"[bold]{printable(poam.framework)}:{printable(poam.control_id)}[/bold]  [dim]({printable(poam.id)})[/dim]"
    )
    console.print(f"  Control title:      {printable(poam.control_title)}")
    console.print(f"  Severity:           [cyan]{poam.gap_severity}[/cyan]")
    console.print(f"  Gap status:         [cyan]{printable(poam.status)}[/cyan]")
    console.print(f"  Implementation:     {printable(poam.implementation_status)}")
    console.print(f"  Effort:             {poam.implementation_effort}")
    console.print(f"  Priority score:     {poam.priority_score}")
    if poam.assigned_to:
        console.print(f"  Assigned to:        {printable(poam.assigned_to)}")
    console.print(f"  Gap description:    {printable(poam.gap_description)}")
    console.print(f"  Remediation:        {printable(poam.remediation_guidance)}")
    if poam.tags:
        console.print(f"  Tags:               {printable(', '.join(poam.tags))}")
    if poam.poam_milestones:
        console.print(f"  Milestones ({len(poam.poam_milestones)}):")
        for ms in poam.poam_milestones:
            ev_tag = f" [dim](evidence: {printable(ms.evidence_ref)})[/dim]" if ms.evidence_ref else ""
            console.print(
                f"    - [{ms.target_date.isoformat()}] "
                f"[cyan]{printable(ms.status)}[/cyan] {printable(ms.description)}"
                f"{ev_tag}  [dim]({printable(ms.id[:8])})[/dim]"
            )
    else:
        console.print("  Milestones: [dim](none — schedule pending)[/dim]")
    console.print(f"  [dim]Created: {poam.created_at}[/dim]")
    if poam.remediated_at:
        console.print(f"  [dim]Remediated: {poam.remediated_at}[/dim]")


def _gap_passes_severity_filter(
    gap: ControlGap,
    materialize_all: bool,
) -> bool:
    """Return True if the gap should be materialized as a POA&M item.

    Default policy: critical + high severity only. ``--all`` opt-in
    materializes every severity (medium / low / informational too).
    """
    if materialize_all:
        return True
    return gap.gap_severity in {GapSeverity.CRITICAL, GapSeverity.HIGH}


def _store_gap(gap: ControlGap, overwrite: bool) -> tuple[str, list[dict[str, str]]]:
    """Store a gap as a POA&M item.

    Returns what happened (created, updated, or left alone as the same or
    different), and the milestones that an update dropped.
    """
    with locked_store(get_poam_store_dir()):
        try:
            _, created = create_poam(gap)
        except PoamUnreadableError:
            raise
        except PoamExistsError:
            if not overwrite:
                return "different", []
            return "updated", removed_milestones(update_poam(gap), gap)
    return "created" if created else "same", []


# ── create ─────────────────────────────────────────────────────────


@app.command("create")
def poam_create(
    from_gap_report: Path = typer.Option(
        ...,
        "--from-gap-report",
        exists=True,
        file_okay=True,
        dir_okay=False,
        readable=True,
        help=(
            "Path to a JSON-serialized GapAnalysisReport (from "
            "`evidentia gap analyze --output report.json` or the "
            "saved gap_store). Each contained gap becomes one "
            "POA&M item, subject to the severity filter below."
        ),
    ),
    materialize_all: bool = typer.Option(
        False,
        "--all",
        help=(
            "Materialize ALL gaps as POA&M items. Without this flag, "
            "only CRITICAL + HIGH gaps are materialized (the auditor-"
            "expected default per FedRAMP POA&M guidance: open POA&M "
            "items for material findings; document non-material gaps "
            "elsewhere)."
        ),
    ),
    overwrite: bool = typer.Option(
        False,
        "--overwrite",
        help=(
            "Update a POA&M item that already exists with the same ID "
            "(gap.id) from the report. The rules of `poam update` apply: "
            "an item whose status would go back, or that would lose a "
            "finished milestone, is refused and stays. Without this "
            "flag, existing POA&Ms are skipped."
        ),
    ),
) -> None:
    """Auto-generate POA&M items from a gap-analysis report.

    Each gap becomes one POA&M item carrying the gap's metadata
    (framework/control_id/severity/remediation_guidance) plus an
    empty initial milestone list. Operators add milestones via
    ``evidentia poam milestone add`` after creation.

    Default policy materializes only CRITICAL + HIGH severity gaps —
    the auditor-defensible default per FedRAMP POA&M Template
    Completion Guide v3.0 §3.1 (POA&M items track *material*
    findings; lower-severity gaps are documented in the SSP risk
    register without ceremony).

    A gap with a milestone that is already completed or verified must
    name its evidence in evidence_ref. Exits 1 when an item was refused
    or a stored one cannot be read. The others are saved.
    """
    try:
        report = GapAnalysisReport.model_validate_json(from_gap_report.read_text(encoding="utf-8"))
    except Exception as exc:
        console.print(f"[red]Error:[/red] could not parse gap report {printable(from_gap_report)}: {printable(exc)}")
        raise typer.Exit(code=1) from exc

    note(source_report_id=report.id)
    stored: Counter[str] = Counter()
    skipped_severity = 0
    skipped_malformed = 0
    refused = 0
    unreadable = 0
    for gap in report.gaps:
        if not _gap_passes_severity_filter(gap, materialize_all):
            skipped_severity += 1
            continue
        try:
            outcome, removed = _store_gap(gap, overwrite)
        except InvalidPoamIdError as exc:
            # A malformed gap.id usually indicates a hand-edited or
            # foreign-produced gap report; warn so the operator can
            # spot it without losing the other materializations.
            console.print(
                f"[yellow]Warning:[/yellow] skipping gap "
                f"{printable(gap.framework)}:{printable(gap.control_id)} with malformed id "
                f"{printable(repr(gap.id))}: {printable(exc)}"
            )
            skipped_malformed += 1
            continue
        except PoamRuleError as exc:
            console.print(f"[red]Refused[/red] {printable(f'{gap.framework}:{gap.control_id} ({gap.id}): {exc}')}")
            refused += 1
            continue
        except (PoamUnreadableError, NewerFormatError) as exc:
            console.print(f"[red]Not readable[/red] {printable(f'{gap.framework}:{gap.control_id} ({gap.id}): {exc}')}")
            unreadable += 1
            continue
        stored[outcome] += 1
        if outcome not in ("created", "updated"):
            continue
        note(created=stored["created"], updated=stored["updated"] or None)
        _log.info(
            action=EventAction.POAM_CREATED if outcome == "created" else EventAction.POAM_UPDATED,
            outcome=EventOutcome.SUCCESS,
            message=(f"POA&M item {outcome} for {gap.framework}:{gap.control_id} (severity={gap.gap_severity})"),
            evidentia={
                "poam_id": gap.id,
                "control_id": f"{gap.framework}:{gap.control_id}",
                "source_report_id": report.id,
                **({"removed_milestones": removed} if removed else {}),
            },
        )

    if skipped_malformed or refused or unreadable:
        note(
            result=Result.INCOMPLETE,
            created=stored["created"],
            malformed=skipped_malformed,
            refused=refused,
            unreadable=unreadable,
        )
    elif not stored["created"] and not stored["updated"]:
        nothing_to_record()

    different_phrase = f"; {stored['different']} of them differ from the report" if stored["different"] else ""
    if overwrite:
        kept_phrase = f"{stored['updated']} updated, {stored['same']} unchanged"
    else:
        kept = stored["same"] + stored["different"]
        kept_phrase = f"{kept} skipped (already exist{different_phrase}; pass --overwrite to replace)"
    malformed_phrase = f", {skipped_malformed} skipped (malformed gap.id)" if skipped_malformed else ""
    refused_phrase = f", [red]{refused} refused[/red]" if refused else ""
    unreadable_phrase = f", [red]{unreadable} not readable[/red]" if unreadable else ""
    console.print(
        f"[green]POA&M materialization complete:[/green] "
        f"{stored['created']} created, {kept_phrase}, "
        f"{skipped_severity} skipped (severity filter; pass --all "
        f"to include)"
        f"{malformed_phrase}{refused_phrase}{unreadable_phrase}"
    )
    if refused or unreadable:
        raise typer.Exit(code=ExitCode.ERROR)


# ── list ───────────────────────────────────────────────────────────


@app.command("list")
def poam_list(
    show_all: bool = typer.Option(
        False,
        "--all",
        help=(
            "Include POA&Ms whose underlying gap is REMEDIATED or ACCEPTED. Default shows only OPEN / IN_PROGRESS gaps."
        ),
    ),
    severity: str | None = typer.Option(
        None,
        "--severity",
        help=(f"Filter by gap severity. Comma-separated; choices: {', '.join(s.value for s in GapSeverity)}."),
    ),
    owner: str | None = typer.Option(
        None,
        "--owner",
        help=(
            "v0.9.5 P3.1: filter to POA&M items where at least one "
            "milestone's `owner` matches (exact-equality). Combine "
            "with --severity for owner-scoped triage views."
        ),
    ),
    reviewer: str | None = typer.Option(
        None,
        "--reviewer",
        help=("v0.9.5 P3.1: filter to POA&M items where at least one milestone's `reviewer` matches (exact-equality)."),
    ),
    output_json: bool = typer.Option(
        False,
        "--json",
        help="Emit machine-readable JSON instead of a rich table.",
    ),
) -> None:
    """List POA&M items in the store."""
    poams = records_of(read_poams(), "POA&M record")

    # Filter on status (default: open work only)
    if not show_all:
        # Use raw values for consistency with the routers/poam.py
        # filter pattern (both EvidentiaModel fields round-trip
        # through use_enum_values=True as strings).
        open_statuses = {GapStatus.OPEN.value, GapStatus.IN_PROGRESS.value}
        poams = [p for p in poams if p.status in open_statuses]

    # Filter on severity
    if severity:
        wanted = {s.strip() for s in severity.split(",") if s.strip()}
        valid = {s.value for s in GapSeverity}
        bad = wanted - valid
        if bad:
            console.print(
                f"[red]Error:[/red] unknown severity {printable(str(sorted(bad)))}; valid choices: {sorted(valid)}"
            )
            raise typer.Exit(code=ExitCode.USAGE)
        poams = [p for p in poams if p.gap_severity in wanted]

    # v0.9.5 P3.1: owner / reviewer filtering across milestone collection
    if owner is not None:
        poams = [p for p in poams if any(m.owner == owner for m in p.poam_milestones)]
    if reviewer is not None:
        poams = [p for p in poams if any(m.reviewer == reviewer for m in p.poam_milestones)]

    if output_json:
        typer.echo(
            json.dumps(
                [json.loads(p.model_dump_json()) for p in poams],
                indent=2,
            )
        )
        return

    console.print(_render_poam_table(poams))


# ── show ───────────────────────────────────────────────────────────


@app.command("show")
def poam_show(
    poam_id: str = typer.Argument(..., help="POA&M item UUID."),
    output_json: bool = typer.Option(
        False,
        "--json",
        help="Emit machine-readable JSON instead of human form.",
    ),
) -> None:
    """Show a single POA&M item in detail."""
    poam = _load_poam_or_exit(poam_id)
    if output_json:
        write_json(poam.model_dump_json(indent=2))
        return
    _render_poam_show(poam)


# ── update ─────────────────────────────────────────────────────────


@app.command("update")
def poam_update(
    poam_id: str = typer.Argument(..., help="POA&M item UUID."),
    status: str | None = typer.Option(
        None,
        "--status",
        help=(
            "Set the gap-level status (open / in_progress / "
            "accepted / remediated / not_applicable). It never goes "
            "back in this order, and the last two are final: file a new "
            "item to re-open work."
        ),
    ),
    assigned_to: str | None = typer.Option(
        None,
        "--assigned-to",
        help="Set or clear the assigned-owner email/LDAP.",
    ),
    remediation_guidance: str | None = typer.Option(
        None,
        "--remediation-guidance",
        help="Replace the remediation_guidance text.",
    ),
    add_tag: str | None = typer.Option(
        None,
        "--add-tag",
        help="Append a tag to the POA&M's tags list (deduplicated).",
    ),
    remove_tag: str | None = typer.Option(
        None,
        "--remove-tag",
        help="Remove a tag from the POA&M's tags list.",
    ),
) -> None:
    """Edit a POA&M item's top-level fields.

    Milestone edits go through ``evidentia poam milestone update``
    (preserves the per-milestone state-machine semantics).
    """
    new_status: GapStatus | None = None
    if status is not None:
        try:
            new_status = GapStatus(status)
        except ValueError as exc:
            console.print(
                f"[red]Error:[/red] invalid --status {printable(repr(status))}; valid: {[s.value for s in GapStatus]}"
            )
            raise typer.Exit(code=ExitCode.USAGE) from exc

    _load_poam_or_exit(poam_id)  # The lock would create a store, even for an unknown ID.
    with locked_store(get_poam_store_dir()):
        poam = _load_poam_or_exit(poam_id)
        prior_status = poam.status
        changed: list[str] = []

        if new_status is not None:
            poam.status = new_status
            if new_status == GapStatus.REMEDIATED:
                poam.remediated_at = datetime.now(tz=poam.created_at.tzinfo)
            changed.append("status")

        if assigned_to is not None:
            poam.assigned_to = assigned_to or None
            changed.append("assigned_to")

        if remediation_guidance is not None:
            poam.remediation_guidance = remediation_guidance
            changed.append("remediation_guidance")

        if add_tag and add_tag not in poam.tags:
            poam.tags.append(add_tag)
            changed.append("tags")

        if remove_tag and remove_tag in poam.tags:
            poam.tags.remove(remove_tag)
            changed.append("tags")

        if not changed:
            console.print("[yellow]No changes specified; nothing to persist.[/yellow]")
            return

        _update_or_exit(poam)
    _log.info(
        action=EventAction.POAM_UPDATED,
        outcome=EventOutcome.SUCCESS,
        message=(f"POA&M item {poam_id[:8]} updated: {', '.join(changed)}"),
        evidentia={
            "poam_id": poam.id,
            "control_id": f"{poam.framework}:{poam.control_id}",
            "prior_state": (_enum_value(prior_status) if "status" in changed else None),
            "new_state": (_enum_value(poam.status) if "status" in changed else None),
            "fields_changed": changed,
        },
    )
    # If the status transitioned to REMEDIATED, fire the dedicated
    # CLOSED event in addition to the UPDATED record.
    if "status" in changed and poam.status == GapStatus.REMEDIATED:
        _log.info(
            action=EventAction.POAM_CLOSED,
            outcome=EventOutcome.SUCCESS,
            message=f"POA&M {poam_id[:8]} closed (status=remediated)",
            evidentia={
                "poam_id": poam.id,
                "control_id": f"{poam.framework}:{poam.control_id}",
                "prior_state": _enum_value(prior_status),
                "new_state": GapStatus.REMEDIATED.value,
            },
        )
    console.print(f"[green]Updated[/green] POA&M {printable(poam_id[:8])} ({', '.join(changed)})")


# ── milestone add ──────────────────────────────────────────────────


@milestone_app.command("add")
def milestone_add(
    poam_id: str = typer.Argument(..., help="POA&M item UUID."),
    target_date: str = typer.Option(
        ...,
        "--target-date",
        help="ISO-8601 target completion date (YYYY-MM-DD).",
    ),
    description: str = typer.Option(
        ...,
        "--description",
        "-d",
        help="Human-readable milestone description.",
    ),
    status: str = typer.Option(
        POAMState.PLANNED.value,
        "--status",
        help=(f"Initial status. Default: planned. Valid: {[s.value for s in POAMState]}."),
    ),
    evidence_ref: str | None = typer.Option(
        None,
        "--evidence-ref",
        help=(
            "Reference to the evidence artifact (URL/URI/Sigstore bundle path/Jira key/etc.). "
            "Required with --status completed or verified."
        ),
    ),
) -> None:
    """Add a new milestone to an existing POA&M."""
    parsed_date = _parse_date_or_exit(target_date, "--target-date")
    assert parsed_date is not None  # ... required by Typer
    try:
        parsed_status = POAMState(status)
    except ValueError as exc:
        console.print(
            f"[red]Error:[/red] invalid --status {printable(repr(status))}; valid: {[s.value for s in POAMState]}"
        )
        raise typer.Exit(code=ExitCode.USAGE) from exc

    ms = Milestone(
        target_date=parsed_date,
        description=description,
        status=parsed_status,
        evidence_ref=evidence_ref,
    )
    with locked_store(get_poam_store_dir()):
        poam = _load_poam_or_exit(poam_id)
        poam.poam_milestones.append(ms)
        _update_or_exit(poam)
    _log.info(
        action=EventAction.POAM_UPDATED,
        outcome=EventOutcome.SUCCESS,
        message=(f"Milestone added to POA&M {poam_id[:8]}: {description!r} ({parsed_status.value} @ {parsed_date})"),
        evidentia={
            "poam_id": poam.id,
            "control_id": f"{poam.framework}:{poam.control_id}",
            "milestone_id": ms.id,
            "new_state": parsed_status.value,
        },
    )
    console.print(
        f"[green]Added milestone[/green] {printable(ms.id[:8])} to POA&M {printable(poam_id[:8])} "
        f"({parsed_status.value} @ {parsed_date})"
    )


# ── milestone update ───────────────────────────────────────────────


@milestone_app.command("update")
def milestone_update(
    poam_id: str = typer.Argument(..., help="POA&M item UUID."),
    milestone_id: str = typer.Argument(..., help="Milestone UUID."),
    status: str | None = typer.Option(
        None,
        "--status",
        help=(
            "Set the milestone status. Backward transitions blocked "
            "by the state machine (auditor-defensible monotonic "
            "progress). Valid: "
            f"{[s.value for s in POAMState]}."
        ),
    ),
    target_date: str | None = typer.Option(
        None,
        "--target-date",
        help="Replace the target completion date (YYYY-MM-DD).",
    ),
    description: str | None = typer.Option(
        None,
        "--description",
        "-d",
        help="Replace the milestone description.",
    ),
    evidence_ref: str | None = typer.Option(
        None,
        "--evidence-ref",
        help="Set or replace the evidence reference.",
    ),
) -> None:
    """Update an existing milestone. Backward state transitions blocked.

    The ``milestone_id`` argument accepts either the full milestone
    UUID or a unique leading prefix of it — including the 8-char
    prefix that ``poam show`` / ``poam milestone add`` / ``poam
    calendar`` display in ``(3f70eae3)`` form. A prefix matching more
    than one milestone is rejected with an "ambiguous" error; a prefix
    matching none is rejected as not-found.
    """
    new_state: POAMState | None = None
    if status is not None:
        try:
            new_state = POAMState(status)
        except ValueError as exc:
            console.print(
                f"[red]Error:[/red] invalid --status {printable(repr(status))}; valid: {[s.value for s in POAMState]}"
            )
            raise typer.Exit(code=ExitCode.USAGE) from exc
    parsed = _parse_date_or_exit(target_date, "--target-date")

    _load_poam_or_exit(poam_id)  # The lock would create a store, even for an unknown ID.
    with locked_store(get_poam_store_dir()):
        poam = _load_poam_or_exit(poam_id)
        try:
            resolved_id = resolve_milestone_id(poam, milestone_id)
        except AmbiguousMilestoneIdError as exc:
            console.print(f"[red]Error:[/red] {printable(exc)}")
            raise typer.Exit(code=1) from exc
        except MilestoneNotFoundError as exc:
            console.print(f"[red]Error:[/red] {printable(exc)}")
            raise typer.Exit(code=1) from exc
        # Pin the local handle to the canonical full id so every downstream
        # display (`milestone_id[:8]`) + audit payload reflects the real
        # milestone, not the (possibly truncated) string the operator typed.
        milestone_id = resolved_id
        target_ms = next(m for m in poam.poam_milestones if m.id == milestone_id)

        prior_state = POAMState(target_ms.status)
        changed: list[str] = []

        if new_state is not None:
            target_ms.status = new_state
            changed.append("status")

        if parsed is not None:
            target_ms.target_date = parsed
            changed.append("target_date")

        if description is not None:
            target_ms.description = description
            changed.append("description")

        if evidence_ref is not None:
            target_ms.evidence_ref = evidence_ref or None
            changed.append("evidence_ref")

        if not changed:
            console.print("[yellow]No changes specified; nothing to persist.[/yellow]")
            return

        _update_or_exit(poam)

    new_state = POAMState(target_ms.status)

    # Fire the appropriate event(s) for the transition.
    if "status" in changed and new_state == POAMState.COMPLETED:
        _log.info(
            action=EventAction.POAM_MILESTONE_REACHED,
            outcome=EventOutcome.SUCCESS,
            message=(f"Milestone {milestone_id[:8]} on POA&M {poam_id[:8]} completed"),
            evidentia={
                "poam_id": poam.id,
                "control_id": f"{poam.framework}:{poam.control_id}",
                "milestone_id": target_ms.id,
                "prior_state": prior_state.value,
                "new_state": new_state.value,
            },
        )
    elif "status" in changed and new_state == POAMState.VERIFIED:
        _log.info(
            action=EventAction.POAM_VERIFIED,
            outcome=EventOutcome.SUCCESS,
            message=(f"Milestone {milestone_id[:8]} on POA&M {poam_id[:8]} verified"),
            evidentia={
                "poam_id": poam.id,
                "control_id": f"{poam.framework}:{poam.control_id}",
                "milestone_id": target_ms.id,
                "prior_state": prior_state.value,
                "new_state": new_state.value,
            },
        )
    elif "status" in changed and new_state == POAMState.OVERDUE:
        _log.info(
            action=EventAction.POAM_OVERDUE,
            outcome=EventOutcome.SUCCESS,
            message=(f"Milestone {milestone_id[:8]} on POA&M {poam_id[:8]} marked overdue"),
            evidentia={
                "poam_id": poam.id,
                "control_id": f"{poam.framework}:{poam.control_id}",
                "milestone_id": target_ms.id,
                "prior_state": prior_state.value,
                "new_state": new_state.value,
            },
        )
    else:
        _log.info(
            action=EventAction.POAM_UPDATED,
            outcome=EventOutcome.SUCCESS,
            message=(f"Milestone {milestone_id[:8]} on POA&M {poam_id[:8]} edited: {', '.join(changed)}"),
            evidentia={
                "poam_id": poam.id,
                "control_id": f"{poam.framework}:{poam.control_id}",
                "milestone_id": target_ms.id,
                "fields_changed": changed,
            },
        )

    console.print(
        f"[green]Updated[/green] milestone {printable(milestone_id[:8])} on POA&M {printable(poam_id[:8])} "
        f"({', '.join(changed)})"
    )


# ── delete ─────────────────────────────────────────────────────────


@app.command("delete")
def poam_delete(
    poam_id: str = typer.Argument(..., help="POA&M item UUID."),
    yes: bool = typer.Option(
        False,
        "--yes",
        "-y",
        help="Skip the interactive confirmation prompt.",
    ),
) -> None:
    """Remove a POA&M item from the store.

    Auditors generally prefer transitioning a POA&M's gap status
    to REMEDIATED or ACCEPTED (preserving the record) over
    deletion. Use ``poam delete`` only for records that should
    never have existed (e.g., a mis-imported gap or test fixture).
    """
    poam = _load_poam_or_exit(poam_id)
    if not yes:
        confirmation = typer.confirm(
            f"Delete POA&M {plain(poam_id[:8])} ({plain(poam.framework)}:{plain(poam.control_id)})? "
            "This cannot be undone."
        )
        if not confirmation:
            console.print("[yellow]Cancelled.[/yellow]")
            note(result=Result.CANCELLED)
            raise typer.Exit(code=0)
    try:
        deleted = delete_poam(poam_id)
    except (InvalidPoamIdError, PathTraversalError) as exc:
        console.print(f"[red]Error:[/red] {printable(exc)}")
        raise typer.Exit(code=1) from exc
    if not deleted:
        console.print(f"[red]Error:[/red] POA&M {printable(poam_id[:8])} could not be deleted (no file on disk).")
        raise typer.Exit(code=1)
    note(control_id=f"{poam.framework}:{poam.control_id}")
    console.print(
        f"[green]Deleted[/green] POA&M {printable(poam_id[:8])} "
        f"({printable(poam.framework)}:{printable(poam.control_id)})"
    )


# ── calendar ───────────────────────────────────────────────────────


@app.command("calendar")
def poam_calendar(
    window_days: int = typer.Option(
        7,
        "--window-days",
        min=0,
        help=(
            "How many days ahead to look for 'due soon' milestones. "
            "Default: 7 days. Overdue milestones are always included "
            "regardless of this window."
        ),
    ),
    today_override: str | None = typer.Option(
        None,
        "--today",
        help=(
            "Override 'today' for deterministic CLI snapshots "
            "(YYYY-MM-DD). Useful for CI assertions; production "
            "operators omit this flag."
        ),
    ),
    output_json: bool = typer.Option(
        False,
        "--json",
        help="Emit machine-readable JSON instead of a rich table.",
    ),
) -> None:
    """Show overdue + due-soon milestones across all POA&Ms.

    Read-only attention-state surface. The cycle calendar's full
    cadence-rule library (CONMON) lands in v0.9.0 P3; this command
    consumes the v0.9.0 P1 derive_attention_state helper to give
    operators a forward look right now.

    Exits 0 when no milestone is overdue (a due-soon one still has
    time), 3 when one is, 4 when a record in the store could not be
    read, and 5 when the store holds no milestone to check.
    """
    today = _parse_date_or_exit(today_override, "--today", exit_code=ExitCode.USAGE) if today_override else date.today()
    assert today is not None  # date.today() never returns None

    listing = read_poams()
    poams = listing.records
    unreadable = len(listing.unreadable)

    all_milestones: list[tuple[ControlGap, Milestone]] = []
    for poam in poams:
        for ms in poam.poam_milestones:
            all_milestones.append((poam, ms))

    buckets = derive_attention_state([ms for _, ms in all_milestones], today=today, window_days=window_days)
    poam_by_milestone_id = {ms.id: poam for poam, ms in all_milestones}
    exit_code = most_important(
        [
            ExitCode.GATE_FAILED if buckets["overdue"] else ExitCode.OK,
            ExitCode.INCOMPLETE if unreadable else ExitCode.OK,
            ExitCode.OK if all_milestones else ExitCode.NOT_VERIFIED,
        ]
    )

    if output_json:
        out: dict[str, Any] = {
            bucket: [
                {
                    "milestone_id": ms.id,
                    "poam_id": poam_by_milestone_id[ms.id].id,
                    "control_id": (f"{poam_by_milestone_id[ms.id].framework}:{poam_by_milestone_id[ms.id].control_id}"),
                    "target_date": ms.target_date.isoformat(),
                    "status": ms.status,
                    "description": ms.description,
                }
                for ms in milestones
            ]
            for bucket, milestones in buckets.items()
        }
        out["window_days"] = window_days
        out["today"] = today.isoformat()
        out["unreadable_records"] = unreadable
        typer.echo(json.dumps(out, indent=2))
        raise typer.Exit(code=exit_code)

    if unreadable:
        console.print(f"[yellow]Warning:[/yellow] {unreadable} POA&M record(s) could not be read and were not checked.")
    if not all_milestones:
        reason = "no record that could be read has a milestone" if unreadable else "the store holds no POA&M milestone"
        console.print(f"[yellow]Nothing was checked:[/yellow] {reason}.")
        raise typer.Exit(code=exit_code)

    overdue_count = len(buckets["overdue"])
    due_soon_count = len(buckets["due_soon"])
    if overdue_count == 0 and due_soon_count == 0:
        # The all-clear is only for a check that covered everything.
        verdict = (
            f"None of the {len(all_milestones)} milestone(s) that were checked is overdue or due soon"
            if unreadable
            else "[green]No overdue or due-soon milestones[/green]"
        )
        console.print(f"{verdict} as of {today.isoformat()}.")

    if overdue_count > 0:
        table = Table(
            title=f"OVERDUE milestones ({overdue_count}) as of {today.isoformat()}",
            title_style="bold red",
        )
        table.add_column("Milestone", style="dim")
        table.add_column("POA&M")
        table.add_column("Control")
        table.add_column("Due", style="red")
        table.add_column("Status")
        table.add_column("Description")
        for ms in buckets["overdue"]:
            poam = poam_by_milestone_id[ms.id]
            table.add_row(
                printable(ms.id[:8]),
                printable(poam.id[:8]),
                f"{printable(poam.framework)}:{printable(poam.control_id)}",
                ms.target_date.isoformat(),
                printable(ms.status),
                printable(ms.description[:60]),
            )
        console.print(table)

    if due_soon_count > 0:
        table = Table(
            title=(f"Due within {window_days} day(s) ({due_soon_count}) as of {today.isoformat()}"),
            title_style="bold yellow",
        )
        table.add_column("Milestone", style="dim")
        table.add_column("POA&M")
        table.add_column("Control")
        table.add_column("Due", style="yellow")
        table.add_column("Status")
        table.add_column("Description")
        for ms in buckets["due_soon"]:
            poam = poam_by_milestone_id[ms.id]
            table.add_row(
                printable(ms.id[:8]),
                printable(poam.id[:8]),
                f"{printable(poam.framework)}:{printable(poam.control_id)}",
                ms.target_date.isoformat(),
                printable(ms.status),
                printable(ms.description[:60]),
            )
        console.print(table)

    raise typer.Exit(code=exit_code)
