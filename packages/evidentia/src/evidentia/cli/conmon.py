"""`evidentia conmon` — Continuous Monitoring cycle-calendar commands.

v0.9.0 P3 read-only library + v0.9.3 P1.1 poll-mode daemon.
Operators consult the bundled cadence catalog, compute next-due
dates from a known anchor, and (v0.9.3+) optionally run a long-
lived daemon to poll cycle state on a fixed interval.

Subcommand structure:

    evidentia conmon list [--framework FW] [--json]
        # List all bundled (+ runtime-registered) cadences.

    evidentia conmon next <slug> --last-completed YYYY-MM-DD
        # Compute the next-due date for a specific cadence.

    evidentia conmon check --state-file <path> [--today Y] [--window-days N] [--json]
        # Read a YAML mapping of {cadence_slug: last_completed_date}
        # and report due-soon + overdue cycles via derive_status.
        # Fires CONMON_CYCLE_DUE / CONMON_CYCLE_OVERDUE events for
        # each cycle that surfaces.
        # v0.9.6 P1.4: `--last-completed-file` accepted as deprecated
        # alias (DeprecationWarning emitted; removal target v1.0).

    evidentia conmon watch --state-file <path> [--poll-interval N] [--window-days N]
        # v0.9.3 P1.1: long-running poll daemon. Re-reads the state
        # file at each poll interval and fires CONMON_CYCLE_DUE /
        # CONMON_CYCLE_OVERDUE events on state transitions.
        # SIGINT/SIGTERM trigger graceful shutdown.

    evidentia conmon mark-completed <slug> --when YYYY-MM-DD --state-file <path>
        # v0.9.3 P1.1: record a cycle completion in the state file.
        # Emits CONMON_CYCLE_MARKED_COMPLETED with previous + new
        # last_completed values for auditor reconciliation.

The CONMON live-trigger daemon (event-driven, vs the v0.9.3 poll
mode) remains reserved for v1.0.
"""

from __future__ import annotations

import json
import os
import signal
import sys
import threading
import warnings
from collections.abc import Hashable
from datetime import UTC, date, datetime, timedelta
from pathlib import Path
from typing import Any, NoReturn

import typer
from evidentia_core import network_guard
from evidentia_core.audit import EventAction, EventOutcome, get_logger, note
from evidentia_core.conmon import (
    DEFAULT_POLL_INTERVAL_SECONDS,
    DEFAULT_SUPPRESSION_HOURS,
    MIN_POLL_INTERVAL_SECONDS,
    AlertChannel,
    AlertDeduper,
    CycleAttentionState,
    DaemonConfig,
    assert_series,
    compute_health,
    derive_status,
    get_cadence,
    list_cadences,
    load_state_file,
    make_alert_handler,
    mark_completed,
    migrate_deprecated_slugs,
    next_due,
    read_cadence_evidence,
    read_series_evidence,
    resolve_secret,
    resolve_window,
    run_daemon,
    series_to_finding,
    series_verdicts,
)
from evidentia_core.conmon.series import (
    DEFAULT_LOOKBACK_DAYS,
    MAX_LOOKBACK_DAYS,
    SeriesVerdict,
)
from evidentia_core.evidence_store import get_evidence_store_dir
from evidentia_core.exit_codes import ExitCode, most_important
from evidentia_core.network_guard import OfflineViolationError
from evidentia_core.release_cadence._limits import _start_invocation
from evidentia_core.schema_version import NewerFormatError, without_format_number
from rich.console import Console
from rich.table import Table

from evidentia.cli._console_text import plain, printable

app = typer.Typer(help="Continuous Monitoring cycle calendar (v0.9.0 P3).")
console = Console(emoji=False)
_log = get_logger("evidentia.cli.conmon")

# The text output names this many unreadable records; --json always lists all.
_UNREADABLE_SHOWN = 20


# ── helpers ────────────────────────────────────────────────────────


def _parse_date_or_exit(value: str | None, flag: str, *, exit_code: ExitCode = ExitCode.USAGE) -> date | None:
    """Parse an ISO-8601 date or exit cleanly. Mirrors cli/poam.py.

    A mistyped date must not look like a broken run.
    """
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


def _cycle_exit_code(*, checked: int, overdue: int, not_checked: bool) -> ExitCode:
    """What a cycle check tells its caller. A cycle that is only due soon is fine."""
    return most_important(
        [
            ExitCode.GATE_FAILED if overdue else ExitCode.OK,
            ExitCode.INCOMPLETE if not_checked else ExitCode.OK,
            ExitCode.OK if checked else ExitCode.NOT_VERIFIED,
        ]
    )


def _quoted(names: list[str]) -> str:
    """List names that come from a file. Any markup or control character in them is printed as text."""
    return ", ".join(printable(repr(name)) for name in names)


def _warn_about_unused_evidence(*, left_out: list[str], unreadable: list[str]) -> None:
    """Name what the evidence store could not add, so that a missing cycle does not pass for a good one."""
    if unreadable:
        more = len(unreadable) - _UNREADABLE_SHOWN
        console.print(
            f"[yellow]Warning:[/yellow] {len(unreadable)} evidence record(s) could not be read and were not "
            f"checked: {_quoted(unreadable[:_UNREADABLE_SHOWN])}{f' and {more} more' if more > 0 else ''}"
        )
    if left_out:
        console.print(
            f"[yellow]Warning:[/yellow] {len(left_out)} cadence(s) not checked, because none of their stored "
            f"evidence counts: {_quoted(left_out)}. Evidence counts when its record can be read and its newest "
            "version still names the cadence, its run is complete, and its date comes from the run itself and is "
            "not after the day of the check."
        )


def _load_last_completed_map(
    path: Path,
) -> dict[str, date]:
    """Load a YAML mapping of {cadence_slug: last_completed_date}.

    Schema (YAML):

        nist-800-53-rev5-ca7: 2026-04-01
        fedramp-conmon-poam: 2026-04-15

    Raises :class:`typer.Exit` (code 1) on parse failure or invalid
    schema. Unknown slugs surface a warning at use time, not at
    parse time, so operators can keep entries for cadences they
    haven't yet rolled out.
    """
    import yaml as yaml_mod  # lazy import — keeps the CLI lean
    from evidentia_core._yaml_loaders import DatesAsWritten

    try:
        raw = yaml_mod.load(path.read_text(encoding="utf-8"), Loader=DatesAsWritten) or {}
    except (yaml_mod.YAMLError, ValueError) as exc:
        console.print(f"[red]Error:[/red] could not parse {printable(path)}: {printable(exc)}")
        raise typer.Exit(code=1) from exc

    if not isinstance(raw, dict):
        console.print(
            f"[red]Error:[/red] {printable(path)} must be a YAML mapping of slug → ISO-8601 date; "
            f"got {type(raw).__name__}"
        )
        raise typer.Exit(code=1)
    try:
        raw = without_format_number(raw, str(path))
    except NewerFormatError as exc:
        console.print(f"[red]Error:[/red] {printable(exc)}", soft_wrap=True)
        raise typer.Exit(code=1) from exc

    out: dict[str, date] = {}
    for slug, value in raw.items():
        if not isinstance(slug, str):
            console.print(
                f"[red]Error:[/red] {printable(path)}: cadence keys must be strings; got {printable(repr(slug))}"
            )
            raise typer.Exit(code=1)
        if isinstance(value, datetime):
            # A YAML timestamp parses as datetime (a date subclass); the
            # day-based cadences compare it with a date and raised TypeError
            # (v0.13.0 review).
            value = value.date()
        if isinstance(value, date):
            out[slug] = value
        elif isinstance(value, str):
            try:
                out[slug] = date.fromisoformat(value)
            except ValueError as exc:
                console.print(
                    f"[red]Error:[/red] {printable(path)}: {printable(repr(slug))} → {printable(repr(value))}: "
                    f"expected ISO-8601 date ({printable(exc)})"
                )
                raise typer.Exit(code=1) from exc
        else:
            console.print(
                f"[red]Error:[/red] {printable(path)}: {printable(repr(slug))} → {printable(repr(value))}: "
                "expected ISO-8601 date string"
            )
            raise typer.Exit(code=1)
    return migrate_deprecated_slugs(out)


def _stop_on_date(source: Path | None, problem: ValueError) -> NoReturn:
    """Exit 1 for a completion date that has no next cycle. ``problem`` names the entry."""
    console.print(f"[red]Error:[/red] {printable(str(source))}: {printable(problem)}", soft_wrap=True)
    raise typer.Exit(code=ExitCode.ERROR) from problem


# ── list ───────────────────────────────────────────────────────────


@app.command("list")
def conmon_list(
    framework: str | None = typer.Option(
        None,
        "--framework",
        "-f",
        help=("Filter to cadences for a specific framework (e.g., nist-800-53-rev5, fedramp-rev5-mod, cmmc-v2)."),
    ),
    output_json: bool = typer.Option(
        False,
        "--json",
        help="Emit machine-readable JSON instead of a rich table.",
    ),
) -> None:
    """List bundled + registered CONMON cadences."""
    cadences = list_cadences(framework=framework)

    if output_json:
        typer.echo(
            json.dumps(
                [json.loads(c.model_dump_json()) for c in cadences],
                indent=2,
            )
        )
        return

    table = Table(title=f"CONMON cadences ({len(cadences)} total)")
    table.add_column("Slug", style="bold")
    table.add_column("Framework")
    table.add_column("Activity")
    table.add_column("Frequency", style="cyan")
    table.add_column("Citation")
    for cadence in cadences:
        table.add_row(
            printable(cadence.slug),
            printable(cadence.framework),
            cadence.activity,
            cadence.frequency,
            cadence.citation or "[dim]—[/dim]",
        )
    console.print(table)


# ── next ───────────────────────────────────────────────────────────


@app.command("next")
def conmon_next(
    slug: str = typer.Argument(..., help="Cadence slug."),
    last_completed: str = typer.Option(
        ...,
        "--last-completed",
        help="ISO-8601 date of the last completed cycle.",
    ),
    output_json: bool = typer.Option(
        False,
        "--json",
        help="Emit JSON instead of human form.",
    ),
) -> None:
    """Compute the next-due date for a registered cadence."""
    cadence = get_cadence(slug)
    if cadence is None:
        console.print(
            f"[red]Error:[/red] unknown cadence slug {printable(repr(slug))}. "
            "Run `evidentia conmon list` to see available."
        )
        raise typer.Exit(code=ExitCode.USAGE)

    anchor = _parse_date_or_exit(last_completed, "--last-completed")
    assert anchor is not None  # required by Typer (...)

    try:
        due = next_due(slug, anchor)
    except ValueError as exc:
        console.print(f"[red]Error:[/red] --last-completed: {printable(exc)}", soft_wrap=True)
        raise typer.Exit(code=ExitCode.USAGE) from exc

    if output_json:
        typer.echo(
            json.dumps(
                {
                    "slug": cadence.slug,
                    "framework": cadence.framework,
                    "activity": cadence.activity,
                    "frequency": cadence.frequency,
                    "last_completed": anchor.isoformat(),
                    "next_due": due.isoformat(),
                },
                indent=2,
            )
        )
        return

    console.print(f"[bold]{printable(cadence.slug)}[/bold] ({cadence.frequency})")
    console.print(f"  Framework:       {printable(cadence.framework)}")
    console.print(f"  Activity:        {cadence.activity}")
    console.print(f"  Last completed:  {anchor.isoformat()}")
    console.print(f"  Next due:        [cyan]{due.isoformat()}[/cyan]")
    if cadence.citation:
        console.print(f"  Citation:        [dim]{cadence.citation}[/dim]")


# ── check ──────────────────────────────────────────────────────────


@app.command("check")
def conmon_check(
    state_file: Path | None = typer.Option(
        None,
        "--state-file",
        exists=True,
        file_okay=True,
        dir_okay=False,
        readable=True,
        help=(
            "YAML mapping {cadence_slug: ISO-8601-date} of last-"
            "completed dates per cycle. Canonical flag (v0.9.6 "
            "P1.4 normalized name; matches `conmon watch`, "
            "`conmon health`, and `conmon mark-completed`). "
            "Unknown slugs are warned about and not checked."
        ),
    ),
    last_completed_file: Path | None = typer.Option(
        None,
        "--last-completed-file",
        exists=True,
        file_okay=True,
        dir_okay=False,
        readable=True,
        help=(
            "DEPRECATED since v0.9.6: use --state-file. The old name "
            "works until v1.0, which removes it. Emits a "
            "DeprecationWarning when set."
        ),
    ),
    today_override: str | None = typer.Option(
        None,
        "--today",
        help=("Override 'today' for deterministic CLI snapshots (YYYY-MM-DD). Production operators omit this flag."),
    ),
    window_days: int = typer.Option(
        14,
        "--window-days",
        min=0,
        help=(
            "Due-soon window (days from today). Default: 14 days. "
            "Overdue cycles always surface regardless of this window."
        ),
    ),
    output_json: bool = typer.Option(
        False,
        "--json",
        help="Emit JSON instead of human-readable tables.",
    ),
    evidence_store: Path | None = typer.Option(
        None,
        "--evidence-store",
        exists=True,
        file_okay=False,
        dir_okay=True,
        readable=True,
        help=(
            "Evidence store root. When given, a cadence missing from the state "
            "file takes the date of its latest evidence artifact (matched by "
            "metadata.cadence_slug), and every row gains a series verdict over "
            "the default window of its cadence, see conmon series. --state-file becomes optional."
        ),
    ),
) -> None:
    """Report due-soon + overdue cycles from a tracked-state YAML.

    Fires :attr:`EventAction.CONMON_CYCLE_DUE` per due-soon cycle
    and :attr:`EventAction.CONMON_CYCLE_OVERDUE` per overdue cycle.
    Pure-current cycles (next_due_date > today + window_days) do
    NOT emit audit events — the absence of events is itself an
    auditor signal (no attention needed).

    Exits 0 when no tracked cycle is overdue (a due-soon cycle still
    has time), 3 when one is, and 5 when no cycle is tracked. 4 means
    that something was not checked: an unknown slug, an evidence record
    that cannot be read, or a cadence whose stored evidence does not
    count. An unreadable state file exits 1, a bad argument 2.
    """
    # v0.9.6 P1.4: resolve which flag the operator supplied.
    # Both-set is a user-error; neither-set is also a user-error.
    # Old flag emits DeprecationWarning so CI logs surface the
    # migration ask before v1.0 removal.
    if state_file is not None and last_completed_file is not None:
        console.print(
            "[red]Error:[/red] cannot specify both --state-file "
            "and --last-completed-file (the latter is deprecated; "
            "use --state-file only)."
        )
        raise typer.Exit(code=2)
    if last_completed_file is not None:
        warnings.warn(
            "--last-completed-file is deprecated in v0.9.6 and will be removed in v1.0. Use --state-file instead.",
            DeprecationWarning,
            stacklevel=2,
        )
        resolved_state_file = last_completed_file
    elif state_file is not None:
        resolved_state_file = state_file
    elif evidence_store is not None:
        resolved_state_file = None
    else:
        console.print("[red]Error:[/red] --state-file is required (or --evidence-store).")
        raise typer.Exit(code=2)

    today_parsed = _parse_date_or_exit(today_override, "--today", exit_code=ExitCode.USAGE)
    today: date = today_parsed if today_parsed is not None else date.today()

    last_completed_map = _load_last_completed_map(resolved_state_file) if resolved_state_file is not None else {}
    verdicts: dict[str, str] = {}
    left_out: list[str] = []
    unreadable: list[str] = []
    if evidence_store is not None:
        # The override only: evidence is dated in UTC, and the local date can be a day behind.
        evidence = read_cadence_evidence(get_evidence_store_dir(evidence_store), last_completed_map, as_of=today_parsed)
        last_completed_map = evidence.anchors
        left_out, unreadable = evidence.left_out_slugs, evidence.unreadable_files
        verdicts = {
            slug: verdict.value
            for slug, verdict in series_verdicts(evidence.artifacts, last_completed_map, today=today_parsed).items()
        }

    try:
        # Before the loop, because the loop writes to the audit log for each cycle.
        due_dates = {slug: next_due(slug, anchor) for slug, anchor in last_completed_map.items() if get_cadence(slug)}
    except ValueError as exc:
        _stop_on_date(resolved_state_file or evidence_store, exc)

    overdue: list[dict[str, str]] = []
    due_soon: list[dict[str, str]] = []
    unknown: list[str] = []

    for slug, anchor in last_completed_map.items():
        cadence = get_cadence(slug)
        if cadence is None:
            unknown.append(slug)
            continue
        due = due_dates[slug]
        state = derive_status(due, today, window_days=window_days)
        days_until_due = (due - today).days
        row = {
            "slug": slug,
            "framework": cadence.framework,
            "activity": cadence.activity,
            "frequency": cadence.frequency,
            "last_completed": anchor.isoformat(),
            "next_due": due.isoformat(),
            "days_until_due": str(days_until_due),
        }
        if evidence_store is not None:
            row["series"] = verdicts.get(slug, "unknown")
        if state == CycleAttentionState.OVERDUE:
            overdue.append(row)
            _log.warning(
                action=EventAction.CONMON_CYCLE_OVERDUE,
                outcome=EventOutcome.FAILURE,
                message=(f"CONMON cycle {slug!r} is overdue ({days_until_due} days past next-due)"),
                evidentia={
                    "cadence_slug": slug,
                    "framework": cadence.framework,
                    "activity": cadence.activity,
                    "last_completed": anchor.isoformat(),
                    "next_due": due.isoformat(),
                    "days_until_due": days_until_due,
                },
            )
        elif state == CycleAttentionState.DUE_SOON:
            due_soon.append(row)
            _log.info(
                action=EventAction.CONMON_CYCLE_DUE,
                outcome=EventOutcome.SUCCESS,
                message=(f"CONMON cycle {slug!r} due within {window_days} day(s) (next-due {due.isoformat()})"),
                evidentia={
                    "cadence_slug": slug,
                    "framework": cadence.framework,
                    "activity": cadence.activity,
                    "last_completed": anchor.isoformat(),
                    "next_due": due.isoformat(),
                    "days_until_due": days_until_due,
                },
            )

    checked = len(last_completed_map) - len(unknown)
    exit_code = _cycle_exit_code(
        checked=checked, overdue=len(overdue), not_checked=bool(unknown or left_out or unreadable)
    )

    if output_json:
        typer.echo(
            json.dumps(
                {
                    "today": today.isoformat(),
                    "window_days": window_days,
                    "overdue": overdue,
                    "due_soon": due_soon,
                    "unknown_slugs": unknown,
                    "left_out_slugs": left_out,
                    "unreadable_records": len(unreadable),
                    "unreadable_files": unreadable,
                },
                indent=2,
            )
        )
        raise typer.Exit(code=exit_code)

    if unknown:
        console.print(
            f"[yellow]Warning:[/yellow] {len(unknown)} unknown cadence slug(s), not checked: {_quoted(unknown)}"
        )
    _warn_about_unused_evidence(left_out=left_out, unreadable=unreadable)

    if not checked:
        console.print("[yellow]Nothing was checked:[/yellow] no known cadence has a completion date to check.")
    elif not overdue and not due_soon:
        # The all-clear is only for a check that covered everything.
        answer = (
            f"[green]No CONMON cycles overdue or due within {window_days} day(s)[/green]"
            if exit_code is ExitCode.OK
            else f"None of the {checked} cycle(s) that were checked is overdue or due within {window_days} day(s)"
        )
        console.print(f"{answer} as of {today.isoformat()}.")

    if overdue:
        table = Table(
            title=(f"OVERDUE cycles ({len(overdue)}) as of {today.isoformat()}"),
            title_style="bold red",
        )
        table.add_column("Slug", style="bold")
        table.add_column("Framework")
        table.add_column("Activity")
        table.add_column("Next due", style="red")
        table.add_column("Days past", justify="right", style="red")
        if evidence_store is not None:
            table.add_column("Series")
        for row in overdue:
            table.add_row(
                printable(row["slug"]),
                printable(row["framework"]),
                row["activity"],
                row["next_due"],
                row["days_until_due"],
                *([row["series"]] if evidence_store is not None else []),
            )
        console.print(table)

    if due_soon:
        table = Table(
            title=(f"Due within {window_days} day(s) ({len(due_soon)}) as of {today.isoformat()}"),
            title_style="bold yellow",
        )
        table.add_column("Slug", style="bold")
        table.add_column("Framework")
        table.add_column("Activity")
        table.add_column("Next due", style="yellow")
        table.add_column("Days ahead", justify="right")
        if evidence_store is not None:
            table.add_column("Series")
        for row in due_soon:
            table.add_row(
                printable(row["slug"]),
                printable(row["framework"]),
                row["activity"],
                row["next_due"],
                row["days_until_due"],
                *([row["series"]] if evidence_store is not None else []),
            )
        console.print(table)

    raise typer.Exit(code=exit_code)


# ── watch (v0.9.3 P1.1 — poll daemon) ─────────────────────────────


def _refuse_offline_egress(url: str, *, subsystem: str, flag: str) -> None:
    """Under --offline an alert channel may only point at a loopback or private host.

    Before v0.13.0 nothing in the alert path consulted the offline guard, so
    conmon watch under --offline still resolved and posted to the public
    internet (review finding, CWE-693).
    """
    try:
        network_guard.check_url(
            url,
            subsystem=subsystem,
            remediation="Point the channel at a loopback or private endpoint, or run without --offline.",
        )
    except OfflineViolationError as exc:
        raise typer.BadParameter(plain(exc), param_hint=flag) from exc


def _build_alert_channels(
    smtp_host: str | None,
    smtp_port: int,
    smtp_username: str | None,
    smtp_password_file: Path | None,
    smtp_sender: str | None,
    smtp_recipients: list[str] | None,
    webhook_url: str | None,
    webhook_secret_file: Path | None,
    webhook_allow_plaintext: bool = False,
    webhook_allow_private_network: bool = False,
) -> list[AlertChannel]:
    """Construct AlertChannel instances from operator-supplied flags.

    Returns an empty list if no alerting flags are set — the daemon
    runs without alerts, emitting only audit events. Caller decides
    whether that's acceptable for the operator's posture.
    """
    channels: list[AlertChannel] = []

    if smtp_host is not None:
        _refuse_offline_egress(f"smtp://{smtp_host}:{smtp_port}", subsystem="conmon-smtp", flag="--smtp-host")
        # All SMTP flags are required together once host is set.
        if smtp_sender is None or not smtp_recipients:
            raise typer.BadParameter("--smtp-host requires --smtp-sender and at least one --smtp-recipient")
        password = resolve_secret(
            smtp_password_file,
            "EVIDENTIA_SMTP_PASSWORD",
            "SMTP password",
        )
        # Lazy import: keeps the core CLI lean for non-alerting usage.
        from evidentia_integrations.alerting import (
            SMTPAlertChannel,
            SMTPConfig,
        )

        channels.append(
            SMTPAlertChannel(
                SMTPConfig(
                    host=smtp_host,
                    port=smtp_port,
                    username=smtp_username or "",
                    password=password,
                    sender=smtp_sender,
                    recipients=smtp_recipients,
                )
            )
        )

    if webhook_url is not None:
        _refuse_offline_egress(webhook_url, subsystem="conmon-webhook", flag="--webhook-url")
        secret = resolve_secret(
            webhook_secret_file,
            "EVIDENTIA_WEBHOOK_SECRET",
            "webhook HMAC secret",
        )
        from evidentia_integrations.alerting import (
            WebhookAlertChannel,
            WebhookConfig,
        )

        channels.append(
            WebhookAlertChannel(
                WebhookConfig(
                    url=webhook_url,
                    secret=secret,
                    allow_plaintext=webhook_allow_plaintext,
                    allow_private_network=webhook_allow_private_network,
                )
            )
        )

    return channels


@app.command("watch")
def conmon_watch(
    state_file: Path = typer.Option(
        ...,
        "--state-file",
        exists=False,  # daemon tolerates missing file (retries)
        file_okay=True,
        dir_okay=False,
        help=(
            "YAML mapping {cadence_slug: ISO-8601-date} of last-"
            "completed dates. Re-read each poll cycle so operators "
            "can mark cycles completed without daemon restart. "
            "Missing file is tolerated — the daemon logs + retries."
        ),
    ),
    poll_interval_seconds: int = typer.Option(
        DEFAULT_POLL_INTERVAL_SECONDS,
        "--poll-interval",
        min=MIN_POLL_INTERVAL_SECONDS,
        help=(
            f"Seconds between poll cycles. Default: "
            f"{DEFAULT_POLL_INTERVAL_SECONDS}s (1 hour). "
            f"Minimum: {MIN_POLL_INTERVAL_SECONDS}s — sub-minute "
            f"polling adds no signal for daily/weekly/monthly "
            f"CONMON cadences."
        ),
    ),
    window_days: int = typer.Option(
        14,
        "--window-days",
        min=0,
        help=(
            "Due-soon window (days from today). Default: 14 days. "
            "Overdue cycles always surface regardless of this window."
        ),
    ),
    alert_dedup_file: Path | None = typer.Option(
        None,
        "--alert-dedup-file",
        file_okay=True,
        dir_okay=False,
        help=(
            "Path to alerting deduplication state file (JSON). "
            "Required when any --smtp-* or --webhook-* flag is set. "
            "Prevents the same (slug, state) from re-alerting on "
            "the same channel on every poll within the suppression "
            "window."
        ),
    ),
    alert_suppression_hours: float = typer.Option(
        DEFAULT_SUPPRESSION_HOURS,
        "--alert-suppression-hours",
        min=0.0,
        help=(
            f"Suppression window per (slug, state, channel). Default: "
            f"{DEFAULT_SUPPRESSION_HOURS}h. Set to 0 to alert on "
            f"every detection (useful for testing; never in prod)."
        ),
    ),
    # ── SMTP alerting ─────────────────────────────────────────────
    smtp_host: str | None = typer.Option(
        None,
        "--smtp-host",
        help="SMTP server hostname. Enables SMTP alerting when set.",
    ),
    smtp_port: int = typer.Option(
        587,
        "--smtp-port",
        min=1,
        max=65535,
        help="SMTP server port. Default: 587 (STARTTLS submission).",
    ),
    smtp_username: str | None = typer.Option(
        None,
        "--smtp-username",
        help="SMTP auth username. Omit for unauthenticated relays.",
    ),
    smtp_password_file: Path | None = typer.Option(
        None,
        "--smtp-password-file",
        file_okay=True,
        dir_okay=False,
        help=(
            "Path to file containing SMTP password. Resolution "
            "precedence: this flag > EVIDENTIA_SMTP_PASSWORD env. "
            "CLI value flags for passwords are not accepted."
        ),
    ),
    smtp_sender: str | None = typer.Option(
        None,
        "--smtp-sender",
        help="From: address. Required when --smtp-host is set.",
    ),
    smtp_recipients: list[str] | None = typer.Option(
        None,
        "--smtp-recipient",
        help=("To: address (repeatable). At least one required when --smtp-host is set."),
    ),
    # ── Webhook alerting ──────────────────────────────────────────
    webhook_url: str | None = typer.Option(
        None,
        "--webhook-url",
        help=("HTTPS webhook URL. POSTs signed JSON payload on each alert. Enables webhook alerting when set."),
    ),
    webhook_secret_file: Path | None = typer.Option(
        None,
        "--webhook-secret-file",
        file_okay=True,
        dir_okay=False,
        help=(
            "Path to file containing webhook HMAC-SHA256 secret. "
            "Resolution precedence: this flag > "
            "EVIDENTIA_WEBHOOK_SECRET env. CLI value flags for "
            "secrets are not accepted."
        ),
    ),
    webhook_allow_plaintext: bool = typer.Option(
        False,
        "--webhook-allow-plaintext",
        help=(
            "Permit http:// (cleartext) webhook URLs. Default off "
            "rejects cleartext to prevent payload + HMAC-header "
            "leakage to on-path attackers. v0.9.4 P1.2 closes "
            "F-V93-S2 MEDIUM (CWE-918 SSRF)."
        ),
    ),
    webhook_allow_private_network: bool = typer.Option(
        False,
        "--webhook-allow-private-network",
        help=(
            "Permit webhook URLs resolving to loopback / RFC1918 / "
            "link-local / reserved IP ranges. Default off prevents "
            "SSRF + cloud-metadata-service exfiltration "
            "(169.254.169.254 IAM-credential leak vector). Opt in for "
            "legitimate on-host proxies or on-cluster receivers. "
            "v0.9.4 P1.2 closes F-V93-S2 MEDIUM (CWE-918)."
        ),
    ),
    # ── Concurrency hardening (v0.9.4 P1.1) ───────────────────────
    state_lock: bool = typer.Option(
        False,
        "--state-lock",
        help=(
            "Acquire sidecar file locks (<state-file>.lock and "
            "<alert-dedup-file>.lock) around read-modify-write "
            "cycles. Opt-in (default off) preserves v0.9.3 "
            "single-writer perf path. Use when multiple processes "
            "(automation + human; multiple daemon instances against "
            "shared state) may race. Closes v0.9.3 F-V93-Q3 HIGH."
        ),
    ),
    # ── Daemon health visibility (v0.9.4 P2.1) ────────────────────
    status_file: Path | None = typer.Option(
        None,
        "--status-file",
        file_okay=True,
        dir_okay=False,
        help=(
            "JSON sidecar path the daemon writes after each poll "
            "cycle (last_poll_at, outcome, tracked_cadence_count, "
            "uptime). Pairs with GET /api/conmon/daemon-status "
            "for operator health-check visibility. Configure the "
            "server with EVIDENTIA_CONMON_DAEMON_STATUS_FILE=<same "
            "path>. Default off."
        ),
    ),
    # ── Daemon history (v0.9.5 P2.3) ──────────────────────────────
    history_file: Path | None = typer.Option(
        None,
        "--history-file",
        file_okay=True,
        dir_okay=False,
        help=(
            "JSONL rolling-history path the daemon appends to after "
            "each poll cycle. Pairs with GET /api/conmon/daemon-"
            "history for operator flap-detection visibility. "
            "Configure the server with EVIDENTIA_CONMON_DAEMON_"
            "HISTORY_FILE=<same path>. Trimmed to --history-max-"
            "entries entries on each append. Default off."
        ),
    ),
    history_max_entries: int = typer.Option(
        100,
        "--history-max-entries",
        min=1,
        max=10000,
        help=(
            "Cap on retained history entries. 100 × 1-hour poll "
            "interval = ~4 days of flap-detection visibility. "
            "Operators with shorter intervals or wanting longer "
            "history can raise this."
        ),
    ),
) -> None:
    """Long-running poll daemon for CONMON cycle attention-state.

    Reads ``--state-file`` on each poll cycle and emits
    :attr:`EventAction.CONMON_CYCLE_DUE` /
    :attr:`EventAction.CONMON_CYCLE_OVERDUE` audit events when
    cycles enter due-soon or overdue states.

    Lifecycle audit events bracket the run:
    :attr:`EventAction.CONMON_DAEMON_STARTED` at boot,
    :attr:`EventAction.CONMON_DAEMON_STOPPED` at graceful shutdown.

    Optional alerting (v0.9.3 P1.2): set ``--smtp-host`` and/or
    ``--webhook-url`` to dispatch alerts on due-soon / overdue
    transitions. Alerts are deduplicated per (slug, state, channel)
    within ``--alert-suppression-hours`` (default 24h). A channel whose
    delivery failed is tried again at the next poll.

    Graceful shutdown: SIGINT (Ctrl+C) and SIGTERM trigger the
    shutdown event. The daemon finishes the current poll cycle,
    fires CONMON_DAEMON_STOPPED, and exits 0. An overdue cycle does
    not end the daemon; `conmon check` is the command to gate on.

    **SIGINT race window** (v0.9.5 F-V93-S6 documentation): a
    very narrow window exists between the `_handle_signal`
    function being installed and the `shutdown.set()` call inside
    it. If SIGINT arrives BEFORE `signal.signal(SIGINT, ...)`
    completes its registration on line 770, the default SIGINT
    handler runs (KeyboardInterrupt). In practice the gap is
    sub-microsecond — operators piping a signal that fast must
    expect the default behavior; this is the documented limit of
    Python's signal model. Operators wanting deterministic
    shutdown should send a second signal which the installed
    handler then catches, OR wrap the daemon in a service
    manager (systemd, launchd) that handles the race upstream.

    Operator deployment guidance in
    ``docs/conmon-daemon-deployment.md``.
    """
    config = DaemonConfig(
        state_file=state_file,
        poll_interval_seconds=poll_interval_seconds,
        window_days=window_days,
        status_file=status_file,
        history_file=history_file,
        history_max_entries=history_max_entries,
    )

    # Construct alerting channels. Errors here surface as
    # typer.BadParameter / ValueError before the daemon starts.
    try:
        channels = _build_alert_channels(
            smtp_host=smtp_host,
            smtp_port=smtp_port,
            smtp_username=smtp_username,
            smtp_password_file=smtp_password_file,
            smtp_sender=smtp_sender,
            smtp_recipients=smtp_recipients,
            webhook_url=webhook_url,
            webhook_secret_file=webhook_secret_file,
            webhook_allow_plaintext=webhook_allow_plaintext,
            webhook_allow_private_network=webhook_allow_private_network,
        )
    except ValueError as exc:
        console.print(f"[red]Error:[/red] {printable(exc)}")
        raise typer.Exit(code=1) from exc

    deduper: AlertDeduper | None = None
    handler = None
    if channels:
        if alert_dedup_file is None:
            console.print("[red]Error:[/red] --alert-dedup-file required when any --smtp-* or --webhook-* flag is set")
            raise typer.Exit(code=ExitCode.USAGE)
        deduper = AlertDeduper.from_hours(
            alert_dedup_file,
            alert_suppression_hours,
            use_lock=state_lock,
        )
        handler = make_alert_handler(channels, deduper=deduper)

    shutdown = threading.Event()

    def _handle_signal(signum: int, _frame: object) -> None:
        sig_name = signal.Signals(signum).name
        console.print(f"\n[yellow]Received {printable(sig_name)}; finishing current poll cycle...[/yellow]")
        shutdown.set()

    signal.signal(signal.SIGINT, _handle_signal)
    if sys.platform != "win32":
        # SIGTERM is POSIX-only; Windows uses other mechanisms.
        signal.signal(signal.SIGTERM, _handle_signal)

    alerting_note = (
        f" alerting={len(channels)} channel(s) (suppression={alert_suppression_hours}h)" if channels else " no alerting"
    )
    console.print(
        f"[green]CONMON daemon starting[/green] (poll every "
        f"{poll_interval_seconds}s; window={window_days}d; "
        f"state-file={printable(state_file)};{alerting_note})"
    )
    console.print("[dim]Press Ctrl+C for graceful shutdown.[/dim]")

    run_daemon(
        config,
        on_due_soon=handler,
        on_overdue=handler,
        shutdown_event=shutdown,
    )

    console.print("[green]CONMON daemon stopped cleanly.[/green]")


# ── mark-completed (v0.9.3 P1.1) ──────────────────────────────────


@app.command("mark-completed")
def conmon_mark_completed(
    slug: str = typer.Argument(
        ...,
        help="Cadence slug (e.g., 'nist-800-53-rev5-ca7').",
    ),
    when: str = typer.Option(
        ...,
        "--when",
        help="ISO-8601 date of cycle completion (YYYY-MM-DD).",
    ),
    state_file: Path = typer.Option(
        ...,
        "--state-file",
        file_okay=True,
        dir_okay=False,
        help=("Path to the YAML state file the daemon polls. Created if it does not exist."),
    ),
    state_lock: bool = typer.Option(
        False,
        "--state-lock",
        help=(
            "Acquire a sidecar file lock on <state-file>.lock around "
            "the read-modify-write cycle. Opt-in (default off) preserves "
            "v0.9.3 single-writer perf path. Use when multiple "
            "processes (automation + human; multiple CI jobs) may mark "
            "completion against the same state file. Closes "
            "v0.9.3 F-V93-Q3 HIGH (race-condition)."
        ),
    ),
) -> None:
    """Record a CONMON cycle completion in the state file.

    Emits :attr:`EventAction.CONMON_CYCLE_MARKED_COMPLETED` with
    both the previous and new ``last_completed`` values. The audit
    event is the auditor's primary evidence that the cycle was
    actually performed, NOT just scheduled.
    """
    parsed_when = _parse_date_or_exit(when, "--when")
    assert parsed_when is not None
    if parsed_when > date.today() + timedelta(days=1):
        # A typo such as 2062 would silence overdue alerts for decades
        # (v0.13.0 review); completions are recorded after the fact.
        console.print(
            f"[red]Error:[/red] --when {parsed_when.isoformat()} is in the future; record completions after the fact."
        )
        raise typer.Exit(code=2)

    try:
        previous = mark_completed(state_file, slug, parsed_when, use_lock=state_lock)
    except ValueError as exc:
        console.print(f"[red]Error:[/red] {printable(exc)}", soft_wrap=True)
        if get_cadence(slug) is None:
            console.print("[dim]Run `evidentia conmon list` to see available cadences.[/dim]")
            raise typer.Exit(code=ExitCode.USAGE) from exc
        raise typer.Exit(code=ExitCode.ERROR) from exc

    cadence = get_cadence(slug)
    assert cadence is not None  # validated by mark_completed

    if previous is None:
        console.print(
            f"[green]Marked[/green] [bold]{printable(slug)}[/bold] completed on "
            f"{parsed_when.isoformat()} (first recorded completion)"
        )
    else:
        console.print(
            f"[green]Marked[/green] [bold]{printable(slug)}[/bold] completed on "
            f"{parsed_when.isoformat()} "
            f"(previous: {previous.isoformat()})"
        )
    if cadence.citation:
        console.print(f"  [dim]Citation: {cadence.citation}[/dim]")


# ── ksi (v0.11 Wave 2 — FedRAMP CR26 SDR emit) ────────────────────


@app.command("ksi")
def conmon_ksi(
    status_file: Path = typer.Option(
        ...,
        "--status-file",
        exists=True,
        file_okay=True,
        dir_okay=False,
        readable=True,
        help=(
            "YAML KSI status file (operator-authored per-KSI statements; "
            "schema: evidentia_core.models.fedramp_ksi.KsiStatusDocument). "
            "Indicator IDs are checked against the bundled "
            "fedramp-ksi-2026 catalog."
        ),
    ),
    output: Path = typer.Option(
        ...,
        "--out",
        file_okay=True,
        dir_okay=False,
        help="Path to write the SDR JSON document.",
    ),
    state_file: Path | None = typer.Option(
        None,
        "--state-file",
        exists=True,
        file_okay=True,
        dir_okay=False,
        readable=True,
        help=(
            "Optional CONMON state file (same YAML as `conmon check`). "
            "When set, persistence-cycle statements include last-completed "
            "and next-due dates from the cadence calendar."
        ),
    ),
    last_updated: str | None = typer.Option(
        None,
        "--last-updated",
        help=(
            "ISO-8601 datetime for the SDR metadata lastUpdated field "
            "(SDR-CSO-MTD). Defaults to now (UTC); pass explicitly for "
            "deterministic snapshots."
        ),
    ),
) -> None:
    """Emit a FedRAMP CR26 Security Decision Record with the KSI block.

    Third `conmon` output mode (v0.11 Wave 2): assembles the operator's
    KSI status file into a Security Decision Record JSON document per
    ``fedramp-security-decision-record-schema-2026-06-24.json`` and
    validates it offline against the vendored schema before writing
    (SDR-CSO-FRR / SDR-CSX-KSI / SDR-CSO-MTD). Reports bundled-catalog
    coverage. Which Key Security Indicators are required depends on the
    certification class: the guidance of each fedramp-ksi-2026 entry gives
    its force for each class.
    """
    import yaml as yaml_mod  # lazy import — keeps the CLI lean
    from evidentia_core._yaml_loaders import PlacedSafeLoader
    from evidentia_core.fedramp import (
        build_sdr_document,
        frr_coverage,
        ksi_coverage,
        removed_requirements,
        validate_sdr_document,
    )
    from evidentia_core.models.fedramp_ksi import KsiStatusDocument
    from pydantic import ValidationError

    # A duplicate mapping key in the status file (e.g. the same KSI ID
    # listed twice) is last-wins-merged by the stock YAML loader, silently
    # dropping the earlier block from the emitted federal SDR. Reject it —
    # a submission artifact must not lose data to a copy-paste slip.
    # PlacedSafeLoader refuses a date that does not exist. Kept as text, one
    # could pass into a text field of that document.
    class _NoDupKeyLoader(PlacedSafeLoader):
        pass

    def _construct_no_dup(loader: yaml_mod.SafeLoader, node: yaml_mod.MappingNode) -> dict[Any, Any]:
        # Reject duplicate EXPLICIT keys (a copy-paste slip) before merge
        # expansion — a `<<` merge override of a key is legal YAML and must
        # still work, so detect dupes among the explicit key nodes only,
        # then delegate to the stock construct_mapping (which flattens the
        # merge keys and applies their precedence).
        seen: set[Any] = set()
        for key_node, _ in node.value:
            if key_node.tag == "tag:yaml.org,2002:merge":
                continue
            key = loader.construct_object(key_node, deep=True)
            if not isinstance(key, Hashable):
                continue  # The stock loader refuses it below and names the line.
            if key in seen:
                raise yaml_mod.constructor.ConstructorError(
                    "while constructing a mapping",
                    node.start_mark,
                    f"found duplicate key {key!r}",
                    key_node.start_mark,
                )
            seen.add(key)
        loader.flatten_mapping(node)
        return loader.construct_mapping(node, deep=True)

    _NoDupKeyLoader.add_constructor("tag:yaml.org,2002:map", _construct_no_dup)

    try:
        raw = yaml_mod.load(status_file.read_text(encoding="utf-8"), Loader=_NoDupKeyLoader)
    except (yaml_mod.YAMLError, ValueError) as exc:
        console.print(f"[red]Error:[/red] could not parse {printable(status_file)}: {printable(exc)}")
        raise typer.Exit(code=2) from exc

    try:
        status = KsiStatusDocument.model_validate(raw)
    except ValidationError as exc:
        console.print(f"[red]Error:[/red] {printable(status_file)} is not a valid KSI status file:\n{printable(exc)}")
        raise typer.Exit(code=2) from exc

    if last_updated is not None:
        try:
            last_updated_dt = datetime.fromisoformat(last_updated)
        except ValueError as exc:
            console.print(
                f"[red]Error:[/red] --last-updated must be ISO-8601 datetime; "
                f"got {printable(repr(last_updated))}: {printable(exc)}"
            )
            raise typer.Exit(code=ExitCode.USAGE) from exc
    else:
        last_updated_dt = datetime.now(tz=UTC)

    last_completed = _load_last_completed_map(state_file) if state_file is not None else None

    # A state-file anchor keyed by a slug that matches no bundled cadence
    # (usually a typo) never joins onto a persistence cycle, so its
    # last-completed / next-due dates would silently be absent from the
    # emitted SDR. Warn — the emit still succeeds, but the operator sees
    # which anchors were ignored rather than shipping a quietly-incomplete
    # federal artifact.
    if state_file and last_completed:
        unknown = sorted(slug for slug in last_completed if get_cadence(slug) is None)
        if unknown:
            console.print(
                f"[yellow]Warning:[/yellow] {printable(state_file)} has "
                f"{len(unknown)} anchor(s) for unknown cadence slug(s) "
                f"{_quoted(unknown)}; their dates will "
                f"NOT appear in the SDR. Run `evidentia conmon list` to "
                f"see valid slugs."
            )

    try:
        document = build_sdr_document(
            status,
            last_updated=last_updated_dt,
            last_completed=last_completed,
        )
    except ValueError as exc:
        console.print(f"[red]Error:[/red] {printable(exc)}")
        raise typer.Exit(code=2) from exc

    if removed := removed_requirements(status):
        console.print(
            f"[yellow]Warning:[/yellow] FedRAMP has removed {len(removed)} "
            f"rule(s) that {printable(status_file)} addresses: {printable(', '.join(removed))}. "
            f"The SDR still contains your statements, but they do not count "
            f"toward coverage. Delete the entries once you no longer need them."
        )

    errors = validate_sdr_document(document)
    if errors:
        console.print(
            "[red]Error:[/red] emitted document failed schema validation "
            "(this is a bug in the emitter, not your status file — please "
            "report it):"
        )
        for error in errors:
            console.print(f"  {printable(error)}")
        raise typer.Exit(code=1)

    payload = json.dumps(document, indent=2, ensure_ascii=False) + "\n"
    # Atomic write via a sibling temp file + os.replace, and a clean
    # error contract (exit 1) instead of a raw pathlib traceback when the
    # target dir is missing or unwritable — an operator scripting this in
    # a CONMON pipeline gets the typed exit the rest of the command keeps.
    try:
        tmp = output.with_name(f"{output.name}.tmp")
        tmp.write_text(payload, encoding="utf-8")
        os.replace(tmp, output)
    except OSError as exc:
        console.print(f"[red]Error:[/red] could not write {printable(output)}: {printable(exc.strerror or exc)}")
        raise typer.Exit(code=1) from exc

    coverage = ksi_coverage(status)
    requirements = frr_coverage(status)
    n_ksi = len(document["keySecurityIndicators"])
    n_frr = len(document["fedRampRequirements"])
    note(indicators=n_ksi, requirements=n_frr)
    console.print(
        f"[green]Wrote[/green] SDR with "
        f"{n_ksi} KSI entr{'y' if n_ksi == 1 else 'ies'} and "
        f"{n_frr} FRR entr{'y' if n_frr == 1 else 'ies'} "
        f"to [bold]{printable(output)}[/bold] (schema-valid)."
    )
    console.print(f"  KSI coverage: {coverage.addressed}/{coverage.total} indicators addressed.")
    if not coverage.complete:
        console.print(
            f"  [yellow]{len(coverage.missing)} indicator(s) not yet "
            f"addressed[/yellow] (which ones are required depends on your "
            f"certification class: `evidentia catalog show fedramp-ksi-2026 "
            f"--control <ID>` gives the force for each class). First few: "
            f"{', '.join(coverage.missing[:5])}"
        )
    # SDR-CSO-FRR is a MUST for every class: the SDR has to explain each
    # applicable rule. An empty block is schema-valid and rule-incomplete,
    # so the gap is always reported, and the hint cites the rule.
    console.print(
        f"  FRR coverage: {requirements.addressed}/{requirements.total} provider-facing requirements addressed."
    )
    if not requirements.complete:
        console.print(
            f"  [yellow]{len(requirements.missing)} requirement(s) not yet "
            f"addressed[/yellow] (FedRAMP SDR-CSO-FRR — MUST: the SDR must "
            f"cover each applicable rule; an empty block validates against "
            f"the schema but does not satisfy the rule). First few: "
            f"{', '.join(requirements.missing[:5])}"
        )


# ── health (v0.9.3 P1.3) ──────────────────────────────────────────


@app.command("health")
def conmon_health(
    state_file: Path | None = typer.Option(
        None,
        "--state-file",
        exists=True,
        file_okay=True,
        dir_okay=False,
        readable=True,
        help=(
            "YAML mapping {cadence_slug: ISO-8601-date} of last-"
            "completed dates. Same schema as `evidentia conmon "
            "check --state-file`. Optional when --evidence-store is given."
        ),
    ),
    evidence_store: Path | None = typer.Option(
        None,
        "--evidence-store",
        exists=True,
        file_okay=False,
        dir_okay=True,
        readable=True,
        help=(
            "Evidence store root. A cadence missing from the state file takes "
            "the date of its latest evidence artifact (metadata.cadence_slug)."
        ),
    ),
    today_override: str | None = typer.Option(
        None,
        "--today",
        help=("Override 'today' for deterministic snapshots (YYYY-MM-DD). Omit for real-time reports."),
    ),
    window_days: int = typer.Option(
        14,
        "--window-days",
        min=0,
        help="Due-soon window in days. Default: 14.",
    ),
    framework: str | None = typer.Option(
        None,
        "--framework",
        "-f",
        help=("Restrict report to a single framework (e.g., nist-800-53-rev5)."),
    ),
    output_json: bool = typer.Option(
        False,
        "--json",
        help="Emit machine-readable JSON instead of a rich table.",
    ),
) -> None:
    """Aggregate CONMON cycle health by framework.

    Produces per-framework counts of cycles in each attention bucket
    (current / due_soon / overdue) plus a health-score percentage
    (current + due_soon / total). Emits
    :attr:`EventAction.CONMON_HEALTH_REPORT_GENERATED` so the
    audit log captures the snapshot.

    Exits like `conmon check`: 0 when no cycle is overdue, 3 when one
    is, 4 when something was not checked, 5 when no cycle is tracked, 1
    for an unreadable state file, 2 for a bad argument.
    """
    today_parsed = _parse_date_or_exit(today_override, "--today", exit_code=ExitCode.USAGE)
    today: date = today_parsed if today_parsed is not None else date.today()

    if state_file is None and evidence_store is None:
        console.print("[red]Error:[/red] --state-file is required (or --evidence-store).")
        raise typer.Exit(code=2)
    try:
        state = load_state_file(state_file) if state_file is not None else {}
    except ValueError as exc:
        console.print(f"[red]Error:[/red] {printable(exc)}", soft_wrap=True)
        raise typer.Exit(code=ExitCode.ERROR) from exc
    left_out: list[str] = []
    unreadable: list[str] = []
    if evidence_store is not None:
        # The override only: evidence is dated in UTC, and the local date can be a day behind.
        evidence = read_cadence_evidence(get_evidence_store_dir(evidence_store), state, as_of=today_parsed)
        state, left_out, unreadable = evidence.anchors, evidence.left_out_slugs, evidence.unreadable_files
    try:
        report = compute_health(
            state=state,
            today=today,
            window_days=window_days,
            framework_filter=framework,
            left_out_slugs=left_out,
            unreadable_files=unreadable,
        )
    except ValueError as exc:
        _stop_on_date(state_file or evidence_store, exc)

    _log.info(
        action=EventAction.CONMON_HEALTH_REPORT_GENERATED,
        outcome=EventOutcome.SUCCESS,
        message=(
            f"CONMON health report generated: "
            f"{report.total_cycles} cycle(s) across "
            f"{len(report.frameworks)} framework(s); "
            f"overall_health_score={report.overall_health_score:.2f}"
        ),
        evidentia={
            "today": today.isoformat(),
            "window_days": window_days,
            "framework_filter": framework,
            "total_cycles": report.total_cycles,
            "total_overdue": report.total_overdue,
            "total_due_soon": report.total_due_soon,
            "total_current": report.total_current,
            "overall_health_score": report.overall_health_score,
            "framework_count": len(report.frameworks),
        },
    )

    exit_code = _cycle_exit_code(
        checked=report.total_cycles,
        overdue=report.total_overdue,
        not_checked=bool(report.unknown_slugs or report.left_out_slugs or report.unreadable_files),
    )

    if output_json:
        typer.echo(json.dumps(report.to_dict(), indent=2))
        raise typer.Exit(code=exit_code)

    if not report.frameworks:
        console.print("[yellow]Nothing was checked:[/yellow] no tracked cycles produced a health report.")
        if report.unknown_slugs:
            console.print(
                f"  [dim]({len(report.unknown_slugs)} unknown slug(s): {_quoted(report.unknown_slugs)})[/dim]"
            )
        _warn_about_unused_evidence(left_out=report.left_out_slugs, unreadable=report.unreadable_files)
        raise typer.Exit(code=exit_code)

    table = Table(
        title=(f"CONMON health as of {today.isoformat()} (window={window_days}d)"),
        title_style="bold cyan",
    )
    table.add_column("Framework", style="bold")
    table.add_column("Total", justify="right")
    table.add_column("Current", justify="right", style="green")
    table.add_column("Due soon", justify="right", style="yellow")
    table.add_column("Overdue", justify="right", style="red")
    table.add_column("Health", justify="right")
    for fh in report.frameworks:
        score_style = "green" if fh.health_score >= 0.95 else "yellow" if fh.health_score >= 0.80 else "red"
        table.add_row(
            printable(fh.framework),
            str(fh.total),
            str(fh.current),
            str(fh.due_soon),
            str(fh.overdue),
            f"[{score_style}]{fh.health_score:.0%}[/{score_style}]",
        )
    console.print(table)

    overall_style = (
        "green" if report.overall_health_score >= 0.95 else "yellow" if report.overall_health_score >= 0.80 else "red"
    )
    console.print(
        f"\n[bold]Overall:[/bold] {report.total_cycles} cycle(s); "
        f"score [{overall_style}]"
        f"{report.overall_health_score:.0%}[/{overall_style}]"
    )
    if report.unknown_slugs:
        console.print(f"[dim]Unknown slugs ({len(report.unknown_slugs)}): {_quoted(report.unknown_slugs)}[/dim]")
    _warn_about_unused_evidence(left_out=report.left_out_slugs, unreadable=report.unreadable_files)

    raise typer.Exit(code=exit_code)


# ── dedup-list (v0.9.4 P2.2) ──────────────────────────────────────


@app.command("dedup-list")
def conmon_dedup_list(
    alert_dedup_file: Path = typer.Option(
        ...,
        "--alert-dedup-file",
        exists=False,
        file_okay=True,
        dir_okay=False,
        help=(
            "Path to the alert deduplication state file written by "
            "the conmon watch daemon. Missing file yields empty result."
        ),
    ),
    slug: str | None = typer.Option(
        None,
        "--slug",
        help="Optional cadence-slug filter (exact match).",
    ),
    suppression_hours: float = typer.Option(
        DEFAULT_SUPPRESSION_HOURS,
        "--suppression-hours",
        min=0.0,
        help=(
            f"Suppression window used for the 'remaining' column. "
            f"Should match the daemon's --alert-suppression-hours. "
            f"Default: {DEFAULT_SUPPRESSION_HOURS}."
        ),
    ),
    output_json: bool = typer.Option(
        False,
        "--json",
        help="Emit JSON instead of a rich table.",
    ),
) -> None:
    """Inspect the alert-dedup state file.

    Lists (cadence_slug, state, channel, last_dispatched_at,
    suppression_remaining_minutes) tuples sorted by
    ``last_dispatched_at`` descending. Useful for "why didn't I get
    an alert?" debugging — entries within the suppression window
    are intentionally not re-alerted on that channel. An entry
    without a channel comes from an earlier version and stands for
    every channel.

    Only reads: a damaged file is reported on stderr and left as it is.
    """
    from datetime import UTC, datetime, timedelta

    deduper = AlertDeduper.from_hours(alert_dedup_file, suppression_hours)
    listing = deduper.read_entries(slug_filter=slug)
    entries = listing.entries
    if listing.file_unreadable:
        typer.echo(
            f"Warning: {plain(alert_dedup_file)} cannot be read and was left as it is. The daemon sets a damaged "
            "file aside at its next alert and starts a new one.",
            err=True,
        )
    if listing.unreadable_records:
        typer.echo(
            f"Warning: {plain(listing.unreadable_records)} entry(s) could not be read and are left out: "
            f"{plain(alert_dedup_file)}",
            err=True,
        )
    now = datetime.now(tz=UTC)
    window = timedelta(hours=suppression_hours)

    if output_json:
        rows = []
        for entry in entries:
            remaining_seconds = max(0.0, (entry.last_dispatched + window - now).total_seconds())
            rows.append(
                {
                    "cadence_slug": entry.slug,
                    "state": entry.state,
                    "channel": entry.channel,
                    "last_dispatched_at": entry.last_dispatched.isoformat(),
                    "suppression_remaining_minutes": round(remaining_seconds / 60.0, 1),
                }
            )
        typer.echo(json.dumps(rows, indent=2))
        return

    if not entries:
        console.print("[dim]No dedup entries found.[/dim]")
        if slug is not None:
            console.print(f"[dim](filtered to slug={printable(repr(slug))}; try without --slug to confirm)[/dim]")
        return

    table = Table(title=f"Alert dedup state — {printable(alert_dedup_file)}")
    # In a narrow terminal every value stays complete, on two lines if necessary. A name that is cut off
    # does not say which cadence it is.
    table.add_column("Slug", style="cyan", no_wrap=True)
    table.add_column("State", style="yellow", overflow="fold")
    table.add_column("Channel", overflow="fold")
    table.add_column("Sent (UTC)", overflow="fold", min_width=10)
    table.add_column("Time left", justify="right", overflow="fold", max_width=7)

    for entry in entries:
        remaining_seconds = (entry.last_dispatched + window - now).total_seconds()
        if remaining_seconds <= 0:
            remaining_label = "[dim]elapsed[/dim]"
        else:
            remaining_minutes = remaining_seconds / 60.0
            if remaining_minutes >= 60:
                remaining_label = f"{remaining_minutes / 60:.1f}h"
            else:
                remaining_label = f"{remaining_minutes:.1f}m"
        channel = "all" if entry.channel is None else printable(entry.channel)
        dispatched = entry.last_dispatched.astimezone(UTC).strftime("%Y-%m-%d %H:%M:%S")
        table.add_row(printable(entry.slug), printable(entry.state), channel, dispatched, remaining_label)

    console.print(table)
    console.print(f"\n[dim]{len(entries)} entry/entries.[/dim]")


# ── series (v0.13, V13-01: cadence evidence series) ──────────────


# No entry for UNKNOWN: an unknown slug ends as a usage error before the store
# is read.
_SERIES_EXIT_CODES = {
    SeriesVerdict.CONTINUOUS: ExitCode.OK,
    SeriesVerdict.GAPPED: ExitCode.GATE_FAILED,
    SeriesVerdict.INSUFFICIENT: ExitCode.INCOMPLETE,
}


@app.command("series")
def conmon_series(
    slug: str = typer.Argument(..., help="Cadence slug (e.g., 'pci-dss-11-6-1-weekly')."),
    evidence_store: Path | None = typer.Option(
        None,
        "--evidence-store",
        exists=True,
        file_okay=False,
        dir_okay=True,
        readable=True,
        help=(
            "Evidence store root directory. Defaults to "
            "EVIDENTIA_EVIDENCE_STORE_DIR, else the platform user-data "
            "directory (evidentia_core.evidence_store.get_evidence_store_dir)."
        ),
    ),
    since: str | None = typer.Option(
        None,
        "--since",
        help=(
            "ISO-8601 date; window start. Without it the window starts "
            "--lookback-days before today. Without that option too, the "
            "default length counts back from --until, or from today if "
            "--until is omitted or later than today."
        ),
    ),
    until: str | None = typer.Option(
        None,
        "--until",
        help="ISO-8601 date; window end. Omit for today.",
    ),
    lookback_days: int | None = typer.Option(
        None,
        "--lookback-days",
        min=1,
        max=MAX_LOOKBACK_DAYS,
        help=(
            "Start the window this many days before today, also when "
            "--until is given. Not used with --since. Omit for the default "
            f"length of the cadence: {DEFAULT_LOOKBACK_DAYS} days, or longer "
            "if two intervals with tolerance need more."
        ),
    ),
    tolerance_days: int | None = typer.Option(
        None,
        "--tolerance-days",
        min=0,
        help=(
            "Grace period (days) added to the cadence's interval before "
            "a spacing counts as a gap. Omit for the cadence-appropriate "
            "default (evidentia_core.conmon.series.default_tolerance_days)."
        ),
    ),
    output_json: bool = typer.Option(
        False,
        "--json",
        help="Emit machine-readable JSON instead of rich tables.",
    ),
    emit_findings: Path | None = typer.Option(
        None,
        "--emit-findings",
        help=(
            "Write a JSON array to this path holding the SecurityFinding "
            "of a series that is gapped, insufficient, or continuous without "
            "all of its evidence, because a record could not be read "
            "(evidentia_core.conmon.series.series_to_finding). The array is "
            "empty for every other continuous series."
        ),
    ),
) -> None:
    """Assert the cadence evidence series for SLUG over a window.

    Reads artifacts linked to SLUG via ``metadata.cadence_slug`` from the
    evidence store
    (:func:`evidentia_core.conmon.evidence.read_series_evidence`)
    inside the resolved window, then asserts the dated series
    (:func:`evidentia_core.conmon.series.assert_series`). The verdict is
    one of ``continuous``, ``gapped``, ``insufficient``, or ``unknown``.

    A gap-free series is evidence of cadence and nothing more: the
    reported counts are what the evidence store holds, not what was
    performed.

    The default window depends on the cadence, because an annual one needs
    about two years to hold two observations. The output says which window
    was used and why.

    Exits 0 for ``continuous``, 3 for ``gapped`` and 4 for
    ``insufficient``. ``continuous`` exits 4 as well when a stored record
    that may belong to the cadence could not be read; the output names
    each such record. An unknown cadence slug, a malformed date and an
    invalid window (``--until`` before ``--since``) exit 2.
    """
    cadence = get_cadence(slug)
    if cadence is None:
        console.print(
            f"[red]Error:[/red] unknown cadence slug {printable(repr(slug))}. "
            "Run `evidentia conmon list` to see available."
        )
        raise typer.Exit(code=2)

    since_parsed = _parse_date_or_exit(since, "--since", exit_code=ExitCode.USAGE)
    until_parsed = _parse_date_or_exit(until, "--until", exit_code=ExitCode.USAGE)

    window = resolve_window(
        cadence, since=since_parsed, until=until_parsed, lookback_days=lookback_days, tolerance_days=tolerance_days
    )
    if window.end < window.start:
        console.print(
            f"[red]Error:[/red] --until ({window.end.date().isoformat()}) is before "
            f"--since ({window.start.date().isoformat()})."
        )
        raise typer.Exit(code=2)

    evidence = read_series_evidence(
        get_evidence_store_dir(evidence_store), slug, window_start=window.start, window_end=window.end
    )
    series = assert_series(
        slug,
        evidence.artifacts,
        window_start=window.start,
        window_end=window.end,
        tolerance_days=tolerance_days,
        unreadable_files=evidence.unreadable_files,
        window_basis=window.basis,
    )

    note(slug=slug, verdict=series.verdict, unreadable_records=len(series.unreadable_files))

    if emit_findings is not None:
        finding = series_to_finding(series)
        payload = [finding.model_dump(mode="json")] if finding is not None else []
        emit_findings.write_text(json.dumps(payload, indent=2), encoding="utf-8")

    exit_code = most_important(
        [
            _SERIES_EXIT_CODES[SeriesVerdict(series.verdict)],
            ExitCode.INCOMPLETE if series.unreadable_files else ExitCode.OK,
        ]
    )

    if output_json:
        typer.echo(
            json.dumps(
                {
                    "series": series.model_dump(mode="json"),
                    "description": series.describe(),
                    "unreadable_records": len(series.unreadable_files),
                    "unreadable_files": series.unreadable_files,
                },
                indent=2,
            )
        )
        raise typer.Exit(code=exit_code)

    _warn_about_unused_evidence(left_out=[], unreadable=series.unreadable_files)

    # Green is for an all-clear, which a continuous series without all of its evidence is not.
    verdict_style = {ExitCode.OK: "green", ExitCode.GATE_FAILED: "red"}.get(exit_code, "yellow")
    console.print(
        f"[bold]{printable(series.slug)}[/bold]  window "
        f"{series.window_start.date().isoformat()} .. "
        f"{series.window_end.date().isoformat()}  verdict: "
        f"[{verdict_style}]{series.verdict}[/{verdict_style}]"
    )

    if series.observations:
        obs_table = Table(title=f"Observations ({len(series.observations)})")
        obs_table.add_column("Collected at")
        obs_table.add_column("Lineage ID")
        obs_table.add_column("Version", justify="right")
        obs_table.add_column("Source system")
        for obs in series.observations:
            obs_table.add_row(
                obs.collected_at.isoformat(),
                printable(obs.lineage_id),
                f"{obs.version}{'*' if obs.newer_version_unreadable else ''}",
                printable(obs.source_system),
            )
        if any(obs.newer_version_unreadable for obs in series.observations):
            obs_table.caption = "* not the current version, which could not be read"
        console.print(obs_table)
    else:
        console.print("[dim]No observations in the window.[/dim]")

    if series.gaps:
        gaps_table = Table(title=f"Gaps ({len(series.gaps)})", title_style="bold red")
        gaps_table.add_column("After")
        gaps_table.add_column("Before")
        gaps_table.add_column("Days", justify="right")
        gaps_table.add_column("Allowed", justify="right")
        gaps_table.add_column("Boundary")
        for gap in series.gaps:
            gaps_table.add_row(
                gap.after.isoformat(),
                gap.before.isoformat(),
                str(gap.days),
                str(gap.allowed_days),
                "yes" if gap.boundary else "no",
            )
        console.print(gaps_table)

    console.print(printable(series.describe()))
    if emit_findings is not None:
        console.print(f"[dim]Wrote finding array to {printable(emit_findings)}[/dim]")

    raise typer.Exit(code=exit_code)


@app.command("release-series")
def conmon_release_series(
    owner: str = typer.Option(..., "--owner", help="Recorded public GitHub repository owner."),
    repository: str = typer.Option(..., "--repository", help="Repository name, without the owner."),
    channel: str = typer.Option(..., "--channel", help="full_releases or all_published."),
    window_start: str = typer.Option(..., "--window-start", help="Explicit UTC observation-window start."),
    window_end: str = typer.Option(..., "--window-end", help="Explicit UTC observation-window end."),
    interval_days: int = typer.Option(..., "--interval-days", min=1, max=3660),
    tolerance_days: int = typer.Option(..., "--tolerance-days", min=0, max=3660),
    evidence_store: Path | None = typer.Option(None, "--evidence-store", help="Operator-owned local evidence base."),
) -> None:
    """Evaluate recorded upstream publication spacing without a provider call.

    Exits 0 for a ``continuous`` series, 3 for ``gapped`` and 4 for
    ``insufficient``. Records that contradict each other (``conflict``) or
    cannot be read (``unavailable``) exit 1, an invalid argument 2, and a
    denied role 77.
    """
    try:
        clock = _start_invocation()
    except Exception:
        typer.echo("The release operation failed.", err=True)
        raise typer.Exit(1) from None
    try:
        from evidentia.cli._release_cadence_io import run_release_series
    except Exception:
        typer.echo("Release support failed.", err=True)
        raise typer.Exit(1) from None
    run_release_series(
        _clock=clock,
        owner=owner,
        repository=repository,
        channel=channel,
        window_start=window_start,
        window_end=window_end,
        interval_days=interval_days,
        tolerance_days=tolerance_days,
        evidence_store=evidence_store,
    )
