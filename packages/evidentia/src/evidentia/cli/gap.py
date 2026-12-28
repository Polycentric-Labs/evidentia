"""`evidentia gap` — gap analysis commands."""

from __future__ import annotations

import csv
import json
import sys
from pathlib import Path
from typing import TYPE_CHECKING, Any, NoReturn

import typer
import yaml
from evidentia_core.exit_codes import ExitCode
from evidentia_core.gap_analyzer import GapAnalyzer, UnusableFrameworkError, export_report, load_inventory
from evidentia_core.models.control import ControlInventory
from evidentia_core.models.gap import GapAnalysisReport
from evidentia_core.ocsf import OCSFMappingError
from evidentia_core.schema_version import NewerFormatError, newer_format_refusal
from rich.console import Console
from rich.markup import escape
from rich.table import Table

from evidentia.cli._console_text import printable

if TYPE_CHECKING:
    from evidentia_core.audit.provenance import CollectionManifest
    from evidentia_core.models.finding import SecurityFinding
    from evidentia_core.oscal.collection_runs import CollectionRun

app = typer.Typer(help="Gap analysis commands.")
console = Console()


def _load_collection_runs(
    findings_path: Path | None, findings: list[SecurityFinding], extra_records: list[Path]
) -> list[CollectionRun]:
    """Read the run records of the findings, or stop when one does not fit.

    ``evidentia collect`` writes the record of FINDINGS.json to
    FINDINGS.json.manifest.json. A record in that place that belongs to other
    findings is an error and not a reason to go on without it: the report would
    then hide that the evidence may be incomplete.
    """
    from evidentia_core.oscal.collection_runs import CollectionManifestError, match_collection_runs

    manifests = [_read_run_record(path) for path in extra_records]
    sibling = Path(f"{findings_path}.manifest.json") if findings_path else None
    if sibling and sibling.exists():
        manifest = _read_run_record(sibling)
        if findings and manifest.run_id not in {finding.collection_context.run_id for finding in findings}:
            _stop(
                f"{sibling} is the record of run {manifest.run_id}, but no finding in {findings_path} comes from "
                "that run. Collect again, or remove the record if it is left over from an earlier collection."
            )
        manifests.insert(0, manifest)

    try:
        runs = list(match_collection_runs(findings, manifests).values())
    except CollectionManifestError as exc:
        _stop(str(exc))

    for run in runs:
        name = printable(f"{run.manifest.collector_id} run {run.manifest.run_id}", console)
        if run.shortfall:
            console.print(f"[yellow]{name}: incomplete.[/yellow] {printable(run.shortfall, console)}", emoji=False)
        elif run.open_question:
            console.print(
                f"[yellow]{name}: completeness not recorded.[/yellow] {printable(run.open_question, console)}",
                emoji=False,
            )
        else:
            console.print(f"[dim]{name}: complete, {run.embedded_findings} finding(s).[/dim]", emoji=False)
    unrecorded = len(findings) - sum(len(run.findings) for run in runs)
    if unrecorded:
        console.print(
            f"[yellow]Note:[/yellow] {unrecorded} finding(s) came without a run record, so the report says that "
            "their completeness is not recorded. Pass the record with --collection-manifest."
        )
    return runs


def _read_run_record(path: Path) -> CollectionManifest:
    from evidentia_core.audit.provenance import CollectionManifest
    from pydantic import ValidationError

    try:
        return CollectionManifest.model_validate_json(path.read_bytes())
    except ValidationError as exc:
        first = exc.errors()[0]
        where = ".".join(str(part) for part in first["loc"])
        _stop(f"{path} is not a run record: {f'{where}: ' if where else ''}{first['msg']}")
    except OSError as exc:
        _stop(f"cannot read the run record {path}: {exc.strerror or exc}")


def _stop(problem: str) -> NoReturn:
    console.print(f"[red]Error:[/red] {printable(problem, console)}", emoji=False)
    raise typer.Exit(code=ExitCode.ERROR)


def _load_inventory_or_exit(path: Path) -> ControlInventory:
    """Read the inventory, or say why that is not possible and exit 1."""
    try:
        return load_inventory(path)
    except NewerFormatError:
        raise
    except (OSError, ValueError, yaml.YAMLError, csv.Error) as exc:
        console.print(f"[red]Error: cannot read the inventory {escape(str(path))}[/red]")
        console.print(escape(str(exc)))
        raise typer.Exit(code=ExitCode.ERROR) from exc


@app.command("analyze")
def analyze(
    ctx: typer.Context,
    inventory: Path = typer.Option(
        ...,
        "--inventory",
        "-i",
        exists=True,
        file_okay=True,
        dir_okay=False,
        readable=True,
        help="Path to control inventory (YAML, CSV, or JSON).",
    ),
    frameworks: str | None = typer.Option(
        None,
        "--frameworks",
        "-f",
        help=(
            "Comma-separated framework IDs, e.g. 'nist-800-53-mod,soc2-tsc'. "
            "Defaults to `frameworks:` list in evidentia.yaml when omitted."
        ),
    ),
    output: Path = typer.Option(
        ...,
        "--output",
        "-o",
        help="Output file path for the report.",
    ),
    format: str = typer.Option(
        "json",
        "--format",
        help=(
            "Output format: json, csv, markdown, oscal-ar, sarif, ocsf, "
            "ocsf-detection (v0.10.5 — OCSF class_uid 2004, SIEM-target), "
            "cyclonedx-vex (control-gap observations; CycloneDX 1.6 by default)."
        ),
    ),
    vex_spec_version: str | None = typer.Option(
        None,
        "--vex-spec-version",
        help="CycloneDX version: 1.6 (default) or 1.7. Only valid with --format cyclonedx-vex.",
    ),
    show_efficiency_opportunities: bool = typer.Option(
        True,
        "--show-efficiency-opportunities/--no-efficiency",
        help="Include cross-framework efficiency analysis.",
    ),
    min_efficiency_frameworks: int = typer.Option(
        3,
        "--min-efficiency-frameworks",
        help="Minimum frameworks for an efficiency opportunity.",
    ),
    organization: str | None = typer.Option(
        None,
        "--organization",
        "-O",
        help=(
            "Override the organization name in the loaded inventory. "
            "Useful for CSV inputs (which have no org field) or when the "
            "inventory file's org name doesn't match the report recipient."
        ),
    ),
    system_name: str | None = typer.Option(
        None,
        "--system-name",
        help=(
            "Override the system / product name in the loaded inventory. "
            "Surfaces in report headers alongside the organization name."
        ),
    ),
    findings: Path | None = typer.Option(
        None,
        "--findings",
        exists=True,
        file_okay=True,
        dir_okay=False,
        readable=True,
        help=(
            "Optional collector findings JSON (v0.7.0). When supplied with "
            "--format oscal-ar, each finding is embedded in the AR's "
            "back-matter with a SHA-256 digest and cross-referenced from "
            "observations sharing a control ID. Produce with `evidentia "
            "collect aws --output ...` or `evidentia collect github ...`. "
            "The run record next to the file (FINDINGS.json.manifest.json) "
            "is read too."
        ),
    ),
    collection_manifest: list[Path] | None = typer.Option(
        None,
        "--collection-manifest",
        exists=True,
        file_okay=True,
        dir_okay=False,
        readable=True,
        help=(
            "Run record (collection manifest) of a collection run whose "
            "findings are embedded, or of a run that has none. Repeat it for "
            "several runs. "
            "Only valid with --format oscal-ar. The report then states "
            "whether its evidence is complete, and the command exits 4 when "
            "it is not."
        ),
    ),
    allow_incomplete: bool = typer.Option(
        False,
        "--allow-incomplete",
        help=(
            "Exit 0 instead of 4 when some of the embedded evidence is missing. "
            "The report still says what is missing and why."
        ),
    ),
    vendor_inventory: Path | None = typer.Option(
        None,
        "--vendor-inventory",
        exists=True,
        file_okay=True,
        dir_okay=False,
        readable=True,
        help=(
            "Optional TPRM vendor inventory JSON (v0.7.9 P0.5). When "
            "supplied with --format oscal-ar, each vendor is added to "
            "the AR's metadata.parties[] (standard OSCAL discovery) "
            "AND back-matter.resources[] (tamper-evident vendor "
            "record with SHA-256 hash). Produce with `evidentia tprm "
            "vendor list --json > vendors.json`."
        ),
    ),
    sign_with_gpg: str | None = typer.Option(
        None,
        "--sign-with-gpg",
        help=(
            "Optional GPG key ID (v0.7.0). When supplied with "
            "--format oscal-ar, the exported JSON is signed with a detached "
            "ASCII-armored signature written to <output>.asc. Verify with "
            "`evidentia oscal verify <output> --require-signature`."
        ),
    ),
    sign_with_sigstore: bool = typer.Option(
        False,
        "--sign-with-sigstore",
        help=(
            "Optional Sigstore/Rekor signing (v0.7.0). When supplied with "
            "--format oscal-ar, the exported JSON is keyless-signed via "
            "Fulcio + Rekor using the workflow's ambient OIDC identity "
            "(GitHub Actions, Google Cloud, GitLab CI, Buildkite, CircleCI). Bundle "
            "written to <output>.sigstore.json by default. Coexists with "
            "--sign-with-gpg for defence-in-depth. Refused in air-gap mode "
            "(use GPG instead). Requires the [sigstore] extra: "
            "`pip install 'evidentia-core[sigstore]'`."
        ),
    ),
    sigstore_bundle: Path | None = typer.Option(
        None,
        "--sigstore-bundle",
        help=(
            "Custom Sigstore bundle output path. Defaults to "
            "<output>.sigstore.json. Only used with --sign-with-sigstore."
        ),
    ),
    sigstore_identity_token: str | None = typer.Option(
        None,
        "--sigstore-identity-token",
        envvar="SIGSTORE_ID_TOKEN",
        help=(
            "Optional explicit OIDC token for Sigstore signing. When omitted, "
            "sigstore-python's detect_credential() looks for the identity of "
            "GitHub Actions, Google Cloud, GitLab CI, Buildkite or CircleCI. "
            "On any other platform a token is needed. Read from "
            "$SIGSTORE_ID_TOKEN if not passed."
        ),
    ),
    sign_with_key: Path | None = typer.Option(
        None,
        "--sign-with-key",
        exists=True,
        file_okay=True,
        dir_okay=False,
        readable=True,
        help=(
            "Optional PEM/PKCS#8 private key (Ed25519 or RSA). With "
            "--format oscal-ar, the exported JSON is DSSE-signed (in-toto "
            "Statement v1) to <output>.dsse.json — air-gap-clean, no gpg "
            "binary. Encrypted keys: supply the passphrase via "
            "$EVIDENTIA_SIGNING_KEY_PASSPHRASE (never a flag). Verify with "
            "`evidentia oscal verify <output> --verify-key <pubkey.pem>`."
        ),
    ),
) -> None:
    """Run gap analysis against one or more frameworks."""
    if vex_spec_version is not None:
        if vex_spec_version not in ("1.6", "1.7"):
            raise typer.BadParameter("Expected exactly 1.6 or 1.7.", param_hint="--vex-spec-version")
        if format != "cyclonedx-vex":
            raise typer.BadParameter("Only valid with --format cyclonedx-vex.", param_hint="--vex-spec-version")
    if collection_manifest and format != "oscal-ar":
        raise typer.BadParameter("Only valid with --format oscal-ar.", param_hint="--collection-manifest")

    # v0.2.1: resolve inputs via the config-aware precedence chain:
    # CLI flag > evidentia.yaml > required-or-error.
    from evidentia_core.config import EvidentiaConfig, get_default

    cfg_obj = ctx.obj.get("config") if ctx.obj else None
    cfg: EvidentiaConfig = cfg_obj if cfg_obj is not None else EvidentiaConfig()

    resolved_frameworks = get_default(cfg, frameworks, "frameworks", builtin_default=[])
    if isinstance(resolved_frameworks, str):
        resolved_frameworks = resolved_frameworks.split(",")
    framework_list = [f.strip() for f in resolved_frameworks if isinstance(f, str) and f.strip()]
    if not framework_list:
        console.print(
            "[red]Error: no frameworks specified.[/red] "
            "Pass --frameworks on the command line or add a `frameworks: [...]` "
            "list to your evidentia.yaml."
        )
        raise typer.Exit(code=1)

    console.print(f"[cyan]Loading inventory from[/cyan] [bold]{inventory}[/bold]...")
    inv = _load_inventory_or_exit(inventory)

    # v0.2.1: apply organization/system_name overrides via model_copy.
    # Precedence: CLI flag > yaml > inventory file > hardcoded default.
    resolved_org = get_default(cfg, organization, "organization", builtin_default=None)
    resolved_system = get_default(cfg, system_name, "system_name", builtin_default=None)
    overrides: dict[str, str] = {}
    if resolved_org:
        overrides["organization"] = resolved_org
    if resolved_system:
        overrides["system_name"] = resolved_system
    if overrides:
        inv = inv.model_copy(update=overrides)

    header = f"[bold]{inv.organization}[/bold]"
    if inv.system_name:
        header += f" / [bold]{inv.system_name}[/bold]"
    console.print(f"[green]Loaded[/green] {len(inv.controls)} controls for {header}")

    console.print(f"[cyan]Analyzing against[/cyan] {escape(', '.join(framework_list))}...")
    analyzer = GapAnalyzer()
    try:
        report = analyzer.analyze(
            inventory=inv,
            frameworks=framework_list,
            show_efficiency=show_efficiency_opportunities,
            min_efficiency_frameworks=min_efficiency_frameworks,
        )
    except UnusableFrameworkError as exc:
        console.print(f"[red]Error: {escape(str(exc))}[/red]")
        if not frameworks:
            console.print(f"It is named under `frameworks:` in {escape(str(cfg.source_path))}.")
        help_text = "`evidentia catalog list --category control` lists the frameworks that work here."
        if exc.category is not None:
            help_text += f" `evidentia catalog where {exc.framework_id}` shows the file with the entries of this one."
        console.print(escape(help_text))
        raise typer.Exit(code=ExitCode.ERROR) from exc

    # Print summary
    table = Table(title="Gap Analysis Summary")
    table.add_column("Metric", style="cyan")
    table.add_column("Value", justify="right", style="bold")
    table.add_row("Total controls required", str(report.total_controls_required))
    table.add_row("Total gaps", str(report.total_gaps))
    table.add_row("Critical", f"[red]{report.critical_gaps}[/red]")
    table.add_row("High", f"[orange1]{report.high_gaps}[/orange1]")
    table.add_row("Medium", f"[yellow]{report.medium_gaps}[/yellow]")
    table.add_row("Low", str(report.low_gaps))
    table.add_row("Coverage", f"{report.coverage_percentage}%")
    table.add_row("Efficiency opportunities", str(len(report.efficiency_opportunities)))
    console.print(table)

    # Top 5 priority gaps
    if report.gaps:
        top_table = Table(title="Top 5 Priority Gaps")
        top_table.add_column("#", style="dim")
        top_table.add_column("Framework", style="cyan")
        top_table.add_column("Control")
        top_table.add_column("Severity")
        top_table.add_column("Effort")
        top_table.add_column("Priority", justify="right", style="bold")
        for i, gap in enumerate(report.gaps[:5], 1):
            top_table.add_row(
                str(i),
                gap.framework,
                f"{gap.control_id} - {gap.control_title}",
                str(gap.gap_severity),
                str(gap.implementation_effort),
                f"{gap.priority_score:.2f}",
            )
        console.print(top_table)

    # v0.7.0: load optional collector findings for OSCAL AR evidence embedding.
    findings_list: list[Any] | None = None
    if findings is not None:
        if format != "oscal-ar":
            console.print(
                "[yellow]Note:[/yellow] --findings is only used by "
                "--format oscal-ar. Ignoring for format=[bold]"
                f"{format}[/bold]."
            )
        else:
            from evidentia_core.models.finding import SecurityFinding

            raw = json.loads(findings.read_text(encoding="utf-8"))
            if not isinstance(raw, list):
                console.print(
                    "[red]Error:[/red] --findings file must be a JSON array "
                    "of SecurityFinding objects (as produced by "
                    "`evidentia collect`)."
                )
                raise typer.Exit(code=1)
            findings_list = [SecurityFinding.model_validate(item) for item in raw]
            console.print(
                f"[dim]Loaded {len(findings_list)} finding(s) from {findings} for AR evidence embedding.[/dim]"
            )

    runs: list[CollectionRun] = []
    if format == "oscal-ar":
        runs = _load_collection_runs(findings, findings_list or [], collection_manifest or [])

    # v0.7.9 P0.5: load optional TPRM vendor inventory for OSCAL AR
    # vendor-inventory back-matter embedding.
    vendor_list: list[Any] | None = None
    if vendor_inventory is not None:
        if format != "oscal-ar":
            console.print(
                "[yellow]Note:[/yellow] --vendor-inventory is only "
                "used by --format oscal-ar. Ignoring for format=[bold]"
                f"{format}[/bold]."
            )
        else:
            from evidentia_core.models.tprm import Vendor

            raw_vendors = json.loads(vendor_inventory.read_text(encoding="utf-8"))
            if not isinstance(raw_vendors, list):
                console.print(
                    "[red]Error:[/red] --vendor-inventory file must "
                    "be a JSON array of Vendor objects (as produced "
                    "by `evidentia tprm vendor list --json`)."
                )
                raise typer.Exit(code=1)
            vendor_list = [Vendor.model_validate(item) for item in raw_vendors]
            console.print(
                f"[dim]Loaded {len(vendor_list)} vendor(s) from {vendor_inventory} for AR back-matter embedding.[/dim]"
            )

    # v0.13.0 review (CWE-636): a signing flag with a format that cannot be
    # signed used to be dropped with a note and exit 0, so a pipeline that
    # treats exit 0 as signed published an unsigned report. Usage error now.
    if format != "oscal-ar":
        requested = [
            name
            for name, enabled in (
                ("--sign-with-gpg", bool(sign_with_gpg)),
                ("--sign-with-sigstore", bool(sign_with_sigstore)),
                ("--sign-with-key", bool(sign_with_key)),
            )
            if enabled
        ]
        if requested:
            raise typer.BadParameter(
                f"{', '.join(requested)} only applies to --format oscal-ar; got --format {format}.",
                param_hint=requested[0],
            )

    # Export
    vex_options: dict[str, Any] = {}
    if vex_spec_version is not None:
        vex_options["vex_spec_version"] = vex_spec_version
    try:
        out_path = export_report(
            report,
            output,
            format=format,  # type: ignore[arg-type]
            findings=findings_list,
            collection_manifests=[run.manifest for run in runs],
            vendor_inventory=vendor_list,
            gpg_key_id=sign_with_gpg,
            sign_with_sigstore=sign_with_sigstore,
            sigstore_bundle_path=sigstore_bundle,
            sigstore_identity_token=sigstore_identity_token,
            key_sign_path=sign_with_key,
            **vex_options,
        )
    except OCSFMappingError as exc:
        # Without escape() Rich takes the name of the extra, [ocsf], for markup and drops it.
        console.print(f"[red]Error:[/red] {escape(str(exc))}")
        raise typer.Exit(code=ExitCode.ERROR) from exc
    console.print(f"[green]Report exported:[/green] [bold]{out_path}[/bold] ({format})")
    if sign_with_gpg:
        sig_path = out_path.with_suffix(out_path.suffix + ".asc")
        console.print(f"[green]Detached signature written:[/green] [bold]{sig_path}[/bold] (key={sign_with_gpg})")
    if sign_with_sigstore:
        bundle_path = sigstore_bundle or out_path.with_suffix(out_path.suffix + ".sigstore.json")
        console.print(f"[green]Sigstore bundle written:[/green] [bold]{bundle_path}[/bold]")
    if sign_with_key:
        from evidentia_core.oscal.keysign import default_dsse_path

        console.print(f"[green]DSSE envelope written:[/green] [bold]{default_dsse_path(out_path)}[/bold]")

    # v0.2.1: save a canonical copy to the user-dir gap store so
    # `evidentia risk generate --gap-id GAP-…` can find the latest
    # report without the user re-specifying --gaps. Best-effort —
    # failures here shouldn't break the user's explicit --output export.
    try:
        from evidentia_core.gap_store import save_report

        store_path = save_report(report)
        console.print(f"[dim]Gap store snapshot: {store_path} (used by `risk generate --gap-id`)[/dim]")
    except Exception as exc:
        console.print(f"[yellow]Note: could not write gap store snapshot: {exc}[/yellow]")

    if any(run.shortfall for run in runs) and not allow_incomplete:
        console.print(
            "[yellow]The report is written, but some of its evidence is missing.[/yellow] "
            "Exiting 4. Use --allow-incomplete to exit 0 instead."
        )
        raise typer.Exit(code=ExitCode.INCOMPLETE)


# ---------------------------------------------------------------------------
# v0.3.0: `gap diff` — compare two gap snapshots (compliance-as-code)
# ---------------------------------------------------------------------------


def _load_report_or_exit(path: Path) -> GapAnalysisReport:
    """Read one side of the diff, or say why that is not possible and exit 1."""
    try:
        return GapAnalysisReport.model_validate_json(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        if newer_format_refusal(exc):
            raise
        console.print(f"[red]Error: cannot read the gap report {escape(str(path))}[/red]")
        console.print(escape(str(exc)))
        raise typer.Exit(code=ExitCode.ERROR) from exc


# Click would answer 2 for a missing file. A report that is not there is an
# unreadable input here, usually a baseline that an earlier CI step should have
# produced, so both options leave the check to _load_report_or_exit.
@app.command("diff")
def diff(
    base: Path | None = typer.Option(
        None,
        "--base",
        "-b",
        dir_okay=False,
        readable=False,
        help=(
            "Base gap report JSON (the 'before' state). "
            "If omitted with --head also omitted, auto-picks the two most "
            "recent reports from the gap store."
        ),
    ),
    head: Path | None = typer.Option(
        None,
        "--head",
        "-H",
        dir_okay=False,
        readable=False,
        help="Head gap report JSON (the 'after' state).",
    ),
    fail_on_regression: bool = typer.Option(
        False,
        "--fail-on-regression",
        help=(
            "Exit with code 3 if new gaps were opened or severities increased, "
            "and with code 4 if the head report leaves out a framework of the "
            "base report. Use this in CI to fail PR checks on compliance "
            "regressions."
        ),
    ),
    format: str = typer.Option(
        "console",
        "--format",
        help=(
            "Output format: console (Rich tables, default), json (machine-"
            "readable), markdown (PR-comment friendly), github (Actions "
            "workflow annotations)."
        ),
    ),
    output: Path | None = typer.Option(
        None,
        "--output",
        "-o",
        help="Write diff to this file instead of stdout.",
    ),
) -> None:
    """Compare two gap-analysis snapshots.

    Compares each ``(framework, control_id)`` pair across the two reports
    and classifies as one of: opened (new gap — regression), closed
    (gap fixed), severity_increased, severity_decreased, unchanged.

    Primary use: PR-level compliance checks. Pair with ``--fail-on-regression``
    in a GitHub Action to block PRs that make the compliance posture worse.
    See ``docs/github-action/`` for a full example workflow.

    With ``--fail-on-regression`` a regression exits 3. A report that cannot
    be read exits 1, so a job can tell a worse posture from a missing baseline.
    A head report without one of the base frameworks exits 4: its gaps were not
    compared, and dropping a framework must not look like closing them.
    """
    from evidentia_core.gap_diff import (
        compute_gap_diff,
        render_github_annotations,
        render_markdown,
    )

    if format not in ("console", "json", "markdown", "github"):
        console.print(f"[red]Unknown --format: {format!r}[/red]")
        raise typer.Exit(code=ExitCode.USAGE)

    # Resolve base and head — explicit files > gap store auto-pick.
    if base is None or head is None:
        from evidentia_core.gap_store import list_reports

        reports = list_reports()
        if len(reports) < 2:
            console.print(
                "[red]Error: need two gap reports to diff.[/red]\n"
                "[dim]Either pass --base and --head explicitly, or run "
                "`evidentia gap analyze` twice so the gap store has "
                "something to compare.[/dim]"
            )
            raise typer.Exit(code=ExitCode.ERROR)
        # Newest two — head is newest, base is second-newest
        if head is None:
            head = reports[0]
        if base is None:
            base = reports[1 if reports[0] == head else 0]
        console.print(f"[dim]Auto-picked from gap store — base: {base.name}, head: {head.name}[/dim]")

    diff_result = compute_gap_diff(_load_report_or_exit(base), _load_report_or_exit(head))

    # Render output. Non-console branches populate `text` (str); console
    # renders directly via Rich and leaves `text` unset.
    if format == "console":
        _render_diff_console(diff_result)
    elif format == "json":
        text = diff_result.model_dump_json(indent=2)
    elif format == "markdown":
        text = render_markdown(diff_result)
    else:
        text = render_github_annotations(diff_result)

    if format != "console":
        if output is not None:
            output.write_text(text, encoding="utf-8")
            console.print(f"[green]Diff written:[/green] {output}")
        else:
            # sys.stdout for json/markdown/github — bypass Rich so output
            # is byte-for-byte what downstream tooling expects.
            sys.stdout.write(text)
            sys.stdout.write("\n")

    # Exit code for CI gating
    if not fail_on_regression:
        return
    if diff_result.summary.is_regression:
        console.print(
            f"\n[red]Compliance regression detected:[/red] "
            f"{diff_result.summary.opened} new gap(s), "
            f"{diff_result.summary.severity_increased} severity increase(s). "
            f"Exiting with code {ExitCode.GATE_FAILED:d} (--fail-on-regression)."
        )
        raise typer.Exit(code=ExitCode.GATE_FAILED)
    if diff_result.frameworks_missing_from_head:
        console.print(
            f"\n[yellow]Comparison incomplete:[/yellow] the head report leaves out "
            f"{escape(', '.join(diff_result.frameworks_missing_from_head))}. "
            f"Exiting with code {ExitCode.INCOMPLETE:d} (--fail-on-regression)."
        )
        raise typer.Exit(code=ExitCode.INCOMPLETE)


def _render_diff_console(diff) -> None:  # type: ignore[no-untyped-def]
    """Rich-formatted tables for terminal use.

    Uses ASCII-only glyphs in the Rich output path so Windows legacy
    consoles (cp1252) don't raise UnicodeEncodeError. Emoji are reserved
    for the markdown renderer (PR comments) and the GitHub-annotation
    renderer, which target UTF-8-clean surfaces.
    """
    s = diff.summary
    missing = escape(", ".join(diff.frameworks_missing_from_head))
    if s.is_regression:
        title = "[red]FAIL - Compliance regression[/red]"
    elif missing:
        title = "[yellow]INCOMPLETE - Not every framework was compared[/yellow]"
    else:
        title = "[green]PASS - No regression[/green]"
    header = Table(title=f"Gap Diff -- {title}")
    header.add_column("Status", style="cyan")
    header.add_column("Count", justify="right", style="bold")
    header.add_row("Opened (regressions)", f"[red]{s.opened}[/red]")
    header.add_row("Severity increased", f"[red]{s.severity_increased}[/red]")
    header.add_row("Severity decreased", f"[green]{s.severity_decreased}[/green]")
    header.add_row("Closed", f"[green]{s.closed}[/green]")
    header.add_row("Unchanged", str(s.unchanged))
    console.print(header)
    if missing:
        console.print(
            f"[yellow]Not compared: {missing}.[/yellow] Gaps of a framework that the head "
            "report leaves out count neither as open nor as closed."
        )

    if diff.opened_entries:
        t = Table(title="Opened gaps")
        t.add_column("Framework", style="cyan")
        t.add_column("Control")
        t.add_column("Severity")
        for e in diff.opened_entries[:20]:
            t.add_row(
                e.framework,
                f"{e.control_id} - {e.control_title or ''}",
                str(e.head_severity),
            )
        console.print(t)

    if diff.severity_increased_entries:
        t = Table(title="Severity increased")
        t.add_column("Framework", style="cyan")
        t.add_column("Control")
        t.add_column("Base -> Head")
        for e in diff.severity_increased_entries[:20]:
            t.add_row(
                e.framework,
                f"{e.control_id} - {e.control_title or ''}",
                f"{e.base_severity} -> {e.head_severity}",
            )
        console.print(t)

    if diff.closed_entries:
        console.print(f"[green]{len(diff.closed_entries)} gap(s) closed[/green]")
