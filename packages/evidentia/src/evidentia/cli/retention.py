"""`evidentia retention` — audit chain-of-custody CLI (v0.7.11 P0).

Manages per-record retention metadata aligned with US/EU regulator
record-retention regimes (SEC 17a-4 / FINRA 3110 / IRS / SOX / HIPAA
/ GLBA / PCI / SR 11-7 / GDPR).

Subcommand structure:

    evidentia retention set      # add a retention record
    evidentia retention list     # show all tracked records
    evidentia retention show     # show one record's details
    evidentia retention extend   # extend lock-until on a record
    evidentia retention transition  # transition lifecycle stage
    evidentia retention report   # Markdown audit report

WORM backend operations (S3 Object Lock, Azure Immutable Blob,
GCS Bucket Lock) are deferred to v0.7.12; the abstract
:class:`evidentia_core.retention.WORMBackend` ships in v0.7.11
documenting the contract.
"""

from __future__ import annotations

import json
from datetime import date
from pathlib import Path

import typer
from evidentia_core.audit import Result, note
from evidentia_core.models.common import enum_value
from evidentia_core.record_files import locked_store
from evidentia_core.retention import (
    RetentionClassification,
    RetentionLifecycleStage,
    RetentionMetadata,
    generate_retention_report,
    is_locked,
    transition_lifecycle,
)
from evidentia_core.retention.metadata import (
    RetentionTransitionError,
    default_retention_days,
)
from evidentia_core.retention_metadata_store import (
    InvalidRetentionIdError,
    delete_retention,
    get_retention_store_dir,
    load_retention_by_id,
    read_retention,
    save_retention,
)
from pydantic import ValidationError
from rich.console import Console
from rich.table import Table

from evidentia.cli._arguments import iso_date, member, one_of, refused, wrong_argument
from evidentia.cli._console_text import plain, printable, write_data, write_json
from evidentia.cli._listing import records_of

app = typer.Typer(help="Audit chain-of-custody — retention metadata + WORM.")
console = Console(emoji=False)


def _load_retention_or_exit(retention_id: str) -> RetentionMetadata:
    with wrong_argument(InvalidRetentionIdError, "RETENTION_ID"):
        metadata = load_retention_by_id(retention_id)
    if metadata is None:
        console.print(f"[red]Error:[/red] No retention record with ID {printable(repr(retention_id))} found.")
        raise typer.Exit(code=1)
    return metadata


@app.command("set")
def retention_set(
    classification: str = typer.Option(
        ...,
        "--classification",
        help=(
            "Retention classification: sec-17a-4 / finra-3110 / "
            "irs-tax / sox-404 / hipaa / glba / pci-dss / "
            "model-risk / gdpr / generic."
        ),
    ),
    retention_period_days: int | None = typer.Option(
        None,
        "--retention-period-days",
        help=("Retention period in calendar days. Defaults to the regulator-stated minimum for the classification."),
    ),
    record_pointer: str | None = typer.Option(
        None,
        "--record-pointer",
        help="Pointer to the underlying record (file/S3/Azure URL).",
    ),
    legal_hold: bool = typer.Option(
        False,
        "--legal-hold",
        help="Mark this record as under legal hold from the start.",
    ),
    policy_name: str | None = typer.Option(
        None,
        "--policy-name",
        help="Optional cross-reference to a RetentionPolicy.",
    ),
    notes: str | None = typer.Option(
        None,
        "--notes",
        help="Free-text operator notes.",
    ),
) -> None:
    """Add a new retention metadata record."""
    cls_enum = member(RetentionClassification, classification, "--classification")
    days = retention_period_days if retention_period_days is not None else default_retention_days(cls_enum)
    try:
        with wrong_argument(OverflowError, "--retention-period-days"):
            metadata = RetentionMetadata(
                classification=cls_enum,
                retention_period_days=days,
                legal_hold=legal_hold,
                record_pointer=record_pointer,
                policy_name=policy_name,
                notes=notes,
            )
    except ValidationError as e:
        raise refused(e) from e

    save_retention(metadata)
    note(retention_id=metadata.id, classification=cls_enum.value)
    console.print(
        f"[green]Tracked[/green] retention record (id: {printable(metadata.id)}); "
        f"classification: [cyan]{cls_enum.value}[/cyan]; "
        f"lock_until: [cyan]{metadata.lock_until}[/cyan]"
    )


@app.command("list")
def retention_list(
    classification: str | None = typer.Option(
        None,
        "--classification",
        help="Filter by classification.",
    ),
    lifecycle: str | None = typer.Option(
        None,
        "--lifecycle",
        help="Filter by lifecycle stage: active / preserved / expired / purged.",
    ),
    json_out: bool = typer.Option(False, "--json", help="Emit machine-readable JSON array."),
) -> None:
    """List retention records."""
    if classification:
        one_of(classification, [c.value for c in RetentionClassification], "--classification")
    if lifecycle:
        one_of(lifecycle, [s.value for s in RetentionLifecycleStage], "--lifecycle")

    items = records_of(read_retention(), "retention record")
    if classification:
        items = [m for m in items if m.classification == classification]
    if lifecycle:
        items = [m for m in items if m.lifecycle_stage == lifecycle]

    if json_out:
        write_json(json.dumps([m.model_dump(mode="json") for m in items], indent=2))
        return

    if not items:
        console.print("[dim]No retention records.[/dim]")
        return

    table = Table(title=f"Retention records ({len(items)} total)")
    table.add_column("ID", style="dim")
    table.add_column("Classification")
    table.add_column("Stage", style="cyan")
    table.add_column("Lock-until")
    table.add_column("Locked?", justify="center")
    table.add_column("Hold?", justify="center")
    table.add_column("Pointer")
    today = date.today()
    for m in items:
        table.add_row(
            printable(m.id[:8]),
            printable(m.classification),
            m.lifecycle_stage,
            str(m.lock_until) if m.lock_until else "—",
            "✓" if is_locked(m, today=today) else "—",
            "✓" if m.legal_hold else "—",
            printable(m.record_pointer or "—"),
        )
    console.print(table)


@app.command("show")
def retention_show(
    retention_id: str = typer.Argument(..., help="Retention record ID."),
    json_out: bool = typer.Option(False, "--json", help="Emit machine-readable JSON."),
) -> None:
    """Show a retention record's full details."""
    metadata = _load_retention_or_exit(retention_id)

    if json_out:
        write_json(metadata.model_dump_json(indent=2))
        return

    today = date.today()
    console.print(f"[bold]Retention record[/bold]  [dim]({printable(metadata.id)})[/dim]")
    console.print(f"  Classification:     [cyan]{printable(metadata.classification)}[/cyan]")
    console.print(f"  Lifecycle stage:    [cyan]{metadata.lifecycle_stage}[/cyan]")
    console.print(f"  Retention period:   {metadata.retention_period_days} days")
    console.print(f"  Lock-until:         {metadata.lock_until or '—'}")
    console.print(f"  Currently locked:   {'[red]YES[/red]' if is_locked(metadata, today=today) else 'no'}")
    console.print(f"  Legal hold:         {'[red]YES[/red]' if metadata.legal_hold else 'no'}")
    if metadata.policy_name:
        console.print(f"  Policy:             {printable(metadata.policy_name)}")
    if metadata.record_pointer:
        console.print(f"  Record pointer:     {printable(metadata.record_pointer)}")
    if metadata.notes:
        console.print(f"  Notes:              {printable(metadata.notes)}")
    console.print(f"  [dim]Created: {metadata.created_at}  Updated: {metadata.updated_at}[/dim]")


@app.command("extend")
def retention_extend(
    retention_id: str = typer.Argument(..., help="Retention record ID."),
    new_lock_until: str = typer.Option(
        ...,
        "--new-lock-until",
        help="ISO-8601 date the new lock-until should be (YYYY-MM-DD).",
    ),
) -> None:
    """Extend a record's lock-until date.

    WORM-style retention only allows extending — never shortening.
    """
    from evidentia_core.models.common import utc_now

    new_date = iso_date(new_lock_until, "--new-lock-until")
    _load_retention_or_exit(retention_id)  # The lock would create a store, even for an unknown ID.
    with locked_store(get_retention_store_dir()):
        metadata = _load_retention_or_exit(retention_id)
        if metadata.lock_until is not None and new_date < metadata.lock_until:
            console.print(
                f"[red]Error:[/red] WORM forbids shortening retention "
                f"(current lock_until={metadata.lock_until}; "
                f"requested={new_date.isoformat()})."
            )
            raise typer.Exit(code=1)
        new_metadata = metadata.model_copy(update={"lock_until": new_date, "updated_at": utc_now()})
        save_retention(new_metadata)
    note(
        prior_lock_until=metadata.lock_until.isoformat() if metadata.lock_until else None,
        new_lock_until=new_date.isoformat(),
    )
    console.print(
        f"[green]Extended[/green] retention id={printable(metadata.id[:8])}; "
        f"lock_until: {metadata.lock_until} → [cyan]{new_date.isoformat()}[/cyan]"
    )


@app.command("transition")
def retention_transition(
    retention_id: str = typer.Argument(..., help="Retention record ID."),
    new_stage: str = typer.Option(
        ...,
        "--new-stage",
        help="Target lifecycle stage: active / preserved / expired / purged.",
    ),
) -> None:
    """Transition a record's lifecycle stage."""
    stage_enum = member(RetentionLifecycleStage, new_stage, "--new-stage")
    _load_retention_or_exit(retention_id)  # The lock would create a store, even for an unknown ID.
    with locked_store(get_retention_store_dir()):
        metadata = _load_retention_or_exit(retention_id)
        try:
            new_metadata = transition_lifecycle(metadata, stage_enum)
        except RetentionTransitionError as e:
            console.print(f"[red]Error:[/red] {printable(e)}")
            raise typer.Exit(code=1) from e
        save_retention(new_metadata)
    note(prior_state=enum_value(metadata.lifecycle_stage), new_state=stage_enum.value)
    console.print(
        f"[green]Transitioned[/green] retention id={printable(metadata.id[:8])}: "
        f"{metadata.lifecycle_stage} → [cyan]{printable(new_stage)}[/cyan]"
    )


@app.command("delete")
def retention_delete(
    retention_id: str = typer.Argument(..., help="Retention record ID."),
    yes: bool = typer.Option(False, "--yes", help="Skip confirmation prompt."),
) -> None:
    """Delete a retention metadata record.

    This deletes only the metadata, not the underlying record.
    Useful for cleaning up tracking entries for records that were
    deleted by other means; for actual evidence purge, transition
    the lifecycle to PURGED first.
    """
    metadata = _load_retention_or_exit(retention_id)
    if not yes:
        confirmed = typer.confirm(
            f"Delete retention record {plain(metadata.id)} ({plain(metadata.classification)})?",
            default=False,
        )
        if not confirmed:
            console.print("[yellow]Aborted.[/yellow]")
            note(result=Result.CANCELLED)
            raise typer.Exit(code=0)
    delete_retention(retention_id)
    console.print(f"[green]Deleted[/green] retention record [bold]{printable(metadata.id[:8])}[/bold].")


@app.command("report")
def retention_report(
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
    """Generate a Markdown retention-posture audit report."""
    items = records_of(read_retention(), "retention record")
    rendered = generate_retention_report(items)
    if output is None:
        write_data(rendered)
        return

    if output.exists() and not force:
        console.print(f"[red]Error:[/red] {printable(output)} already exists; pass --force.")
        raise typer.Exit(code=1)
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(rendered, encoding="utf-8")
    console.print(
        f"[green]Wrote[/green] retention report to [bold]{printable(output)}[/bold] ({len(items)} record(s))."
    )
