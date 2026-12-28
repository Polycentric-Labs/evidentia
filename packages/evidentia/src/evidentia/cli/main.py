"""Evidentia CLI entry point.

The CLI is a thin Typer wrapper around the evidentia_core, evidentia_ai,
evidentia_collectors, and evidentia_integrations libraries.
"""

from __future__ import annotations

import io
import logging
import sys
from pathlib import Path
from typing import Any

import typer
import typer.core
import yaml
from evidentia_core.catalogs.user_dir import UnreadableManifestError
from evidentia_core.config import EvidentiaConfig, find_config_file, load_config
from evidentia_core.evidence_store import EvidenceStoreModeError
from evidentia_core.exit_codes import ExitCode
from evidentia_core.rbac import Role
from evidentia_core.record_files import StoreLockError
from evidentia_core.schema_version import NewerFormatError, newer_format_refusal
from pydantic import ValidationError
from rich.console import Console
from rich.table import Table
from typer.core import TyperGroup

from evidentia.cli import _rbac_lifecycle
from evidentia.cli import ai_gov as ai_gov_cmd
from evidentia.cli import catalog as catalog_cmd
from evidentia.cli import collect as collect_cmd
from evidentia.cli import conmon as conmon_cmd
from evidentia.cli import eval as eval_cmd
from evidentia.cli import evidence as evidence_cmd
from evidentia.cli import explain as explain_cmd
from evidentia.cli import gap as gap_cmd
from evidentia.cli import governance as governance_cmd
from evidentia.cli import init as init_cmd
from evidentia.cli import integrations as integrations_cmd
from evidentia.cli import model_risk as model_risk_cmd
from evidentia.cli import oscal as oscal_cmd
from evidentia.cli import poam as poam_cmd
from evidentia.cli import retention as retention_cmd
from evidentia.cli import risk as risk_cmd
from evidentia.cli import tprm as tprm_cmd
from evidentia.cli import traceability as traceability_cmd
from evidentia.cli._console_text import plain, printable, without_markup
from evidentia.cli._former_names import announced
from evidentia.cli._operations import guard_commands, name_the_operator


class _RootGroup(TyperGroup):
    """The command tree, with a message in place of a traceback where stored data cannot be used."""

    def make_context(self, *args: Any, **extra: Any) -> Any:
        # Typer prints the help through Rich unless TYPER_USE_RICH=0 is set, and the texts of
        # shell completion always. Only a completion run has resilient_parsing.
        if typer.core.HAS_RICH or extra.get("resilient_parsing"):
            _keep_brackets_in_help(self)
        return super().make_context(*args, **extra)

    def main(self, *args: Any, **kwargs: Any) -> Any:
        if isinstance(sys.stdout, io.TextIOWrapper):
            # A pipe on Windows often has an encoding without the arrows and check marks of the messages.
            sys.stdout.reconfigure(errors="backslashreplace")
        return super().main(*args, **kwargs)

    def invoke(self, ctx: Any) -> Any:  # Typer does not export the class of this context.
        try:
            with announced():
                return super().invoke(ctx)
        except Exception as error:
            expected = isinstance(error, (UnreadableManifestError, StoreLockError, EvidenceStoreModeError))
            refusal = str(error) if expected else newer_format_refusal(error)
            if refusal is None:
                raise
            typer.echo(f"Error: {plain(refusal)}", err=True)
            raise typer.Exit(code=ExitCode.ERROR) from None


def _keep_brackets_in_help(command: Any) -> None:
    """Escape every help text for Rich, which takes the ``[gui]`` in ``evidentia[gui]`` for markup.

    No help text uses markup. The command tree is new for each run, so nothing is escaped twice.
    """
    for item in (command, *command.params):
        if text := getattr(item, "help", None):
            item.help = without_markup(text)
    for child in getattr(command, "commands", {}).values():
        _keep_brackets_in_help(child)


app = typer.Typer(
    name="evidentia",
    cls=_RootGroup,
    help=("Evidentia: open-source GRC tool for gap analysis, risk statements, and compliance automation."),
    no_args_is_help=True,
    rich_markup_mode="rich",
)

# Sub-applications
app.add_typer(gap_cmd.app, name="gap", help="Gap analysis commands.")
app.add_typer(catalog_cmd.app, name="catalog", help="Framework catalog commands.")
app.add_typer(risk_cmd.app, name="risk", help="AI risk statement commands.")
app.add_typer(
    explain_cmd.app,
    name="explain",
    help="Plain-English LLM-generated control explanations.",
)
app.add_typer(
    integrations_cmd.app,
    name="integrations",
    help="Output integrations — Jira, ServiceNow, etc.",
)
app.add_typer(
    collect_cmd.app,
    name="collect",
    help="Evidence collectors — AWS, GitHub, etc.",
)
app.add_typer(
    oscal_cmd.app,
    name="oscal",
    help="OSCAL integrity + signature tooling (v0.7.0).",
)
app.add_typer(
    tprm_cmd.app,
    name="tprm",
    help="Third-Party Risk Management — vendor inventory + DD (v0.7.9 P0.1).",
)
app.add_typer(
    model_risk_cmd.app,
    name="model-risk",
    help="Model Risk Management — SR 11-7 / SR 26-02 model inventory (v0.7.10 P0.6).",
)
app.add_typer(
    governance_cmd.app,
    name="governance",
    help="Governance — Three Lines of Defense + Effective Challenge (v0.7.10 P1.5).",
)
app.add_typer(
    retention_cmd.app,
    name="retention",
    help="Audit chain-of-custody — retention metadata + WORM (v0.7.11 P0).",
)
app.add_typer(
    poam_cmd.app,
    name="poam",
    help=("Plan-of-Action-and-Milestones — federal-compliance remediation tracking (v0.9.0 P2)."),
)
app.add_typer(
    conmon_cmd.app,
    name="conmon",
    help=("Continuous Monitoring cycle calendar — read-only library for assessment + reporting cadences (v0.9.0 P3)."),
)
app.add_typer(
    ai_gov_cmd.app,
    name="ai-gov",
    help=("AI governance — EU AI Act + NIST AI RMF classification + AI system inventory (v0.9.3 P2)."),
)
app.add_typer(
    evidence_cmd.app,
    name="evidence",
    help=("Evidence-artifact lineage commands — WORM-enforced append-only versioning (v0.9.6 P2)."),
)
app.add_typer(
    eval_cmd.app,
    name="eval",
    help=(
        "DFAH determinism harness (v0.8.0 P0.1). Validates that "
        "AI-driven artifact generation is auditor-defensibly "
        "reproducible."
    ),
)
app.add_typer(
    traceability_cmd.app,
    name="traceability",
    help=(
        "Control↔Threat Traceability Matrix — emit a signed OSCAL "
        "profile mapping controls to the threats they mitigate (v0.10.11)."
    ),
)

# v0.8.0 P0.3: MCP server — wired conditionally so operators
# without the `evidentia[mcp]` extra installed don't see an
# import error at CLI startup. When the extra IS installed,
# `evidentia mcp serve` and `evidentia mcp doctor` are
# available; when not, a stub command surfaces a helpful
# install hint.
try:
    from evidentia_mcp.cli import app as _mcp_app

    app.add_typer(
        _mcp_app,
        name="mcp",
        help=(
            "Model Context Protocol (MCP) server (v0.8.0 P0.3). "
            "Exposes gap analysis, control lookup, and gap diff "
            "to MCP-aware AI clients."
        ),
    )
except ImportError:
    _mcp_stub = typer.Typer(
        name="mcp",
        help=(
            "Model Context Protocol (MCP) server (v0.8.0 P0.3). Requires the `evidentia[mcp]` extra to be installed."
        ),
    )

    @_mcp_stub.callback(invoke_without_command=True)
    def _mcp_extra_not_installed(ctx: typer.Context) -> None:
        if ctx.invoked_subcommand is None:
            typer.echo(
                "The MCP server requires the `evidentia[mcp]` extra. Install with: pip install 'evidentia[mcp]'",
                err=True,
            )
            raise typer.Exit(code=2)

    app.add_typer(_mcp_stub, name="mcp")

app.command(name="init", help="Initialize a new Evidentia project.")(init_cmd.init)

console = Console(emoji=False)


def _load_config_or_exit(path: Path | None) -> EvidentiaConfig:
    """Read evidentia.yaml, or say what is wrong with it and exit 1."""
    path = path or find_config_file()
    try:
        return load_config(path)
    except NewerFormatError:
        raise
    except (OSError, ValueError, yaml.YAMLError) as exc:
        reason = plain(exc)
        if isinstance(exc, ValidationError):
            # Without the values: ${VAR} has been replaced by then, maybe with a secret.
            reason = "\n".join(
                plain(f"{'.'.join(map(str, error['loc']))}: {error['msg']}")
                for error in exc.errors(include_input=False, include_url=False)
            )
        typer.echo(f"Error: cannot read the configuration file {plain(str(path))}\n{reason}", err=True)
        raise typer.Exit(code=ExitCode.ERROR) from exc


@app.callback()
def _global_options(
    ctx: typer.Context,
    verbose: bool = typer.Option(False, "--verbose", "-v", help="Enable verbose (DEBUG) logging."),
    quiet: bool = typer.Option(False, "--quiet", "-q", help="Suppress non-error output."),
    config: typer.FileText | None = typer.Option(
        None,
        "--config",
        help=(
            "Path to a evidentia.yaml config file. Defaults to walking "
            "CWD -> parents for the first `evidentia.yaml` found."
        ),
    ),
    offline: bool = typer.Option(
        False,
        "--offline",
        help=(
            "Enable offline configuration guards. AI requires Ollama or a local "
            "OpenAI-compatible server. Environment proxies and redirects are "
            "disabled for these calls. Use network isolation as well."
        ),
    ),
    json_logs: bool = typer.Option(
        False,
        "--json-logs",
        help=(
            "v0.7.0: emit logs as ECS 8.11-compliant JSON (one record "
            "per line) instead of human-readable Rich console output. "
            "Drop-in ingestable by Splunk / Elastic / Datadog / Sumo "
            "Logic / Microsoft Sentinel. Use in SIEM-ingest pipelines "
            "and CI systems that parse structured logs."
        ),
    ),
    rbac_identity: str | None = typer.Option(
        None,
        "--rbac-identity",
        help=(
            "v0.9.6: identity string for CLI RBAC enforcement. "
            "Overrides EVIDENTIA_RBAC_IDENTITY env var when set. "
            "Policy is loaded from EVIDENTIA_RBAC_POLICY_FILE; "
            "default policy is permissive (single-tenant admin)."
        ),
    ),
    rbac_tenant: str | None = typer.Option(
        None,
        "--rbac-tenant",
        help=(
            "v0.9.8: tenant claim for multi-tenant CLI RBAC. "
            "Overrides EVIDENTIA_RBAC_TENANT env var when set. "
            "Combined with --rbac-identity as <identity>@@<tenant> "
            "at decision time. Ignored when the loaded policy is "
            "single-tenant (no behavior change for v0.9.6 operators)."
        ),
    ),
) -> None:
    """Global options applied to all commands."""
    level = logging.DEBUG if verbose else (logging.ERROR if quiet else logging.INFO)

    if json_logs:
        # v0.7.0: switch the ``evidentia`` logger hierarchy to ECS JSON
        # output BEFORE basicConfig so the caller's JSON-consumer pipeline
        # sees structured events from the first log line onward.
        from evidentia_core.audit import enable_json_logs as _enable_json_logs

        _enable_json_logs()
        logging.getLogger("evidentia").setLevel(level)
    else:
        logging.basicConfig(
            level=level,
            format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
        )

    # v0.4.0: flip the process-wide air-gap guard. Every LLM call and
    # every URL-based catalog import consults the module-level flag.
    if offline:
        from evidentia_core.network_guard import set_offline

        set_offline(True)
        logging.getLogger("evidentia.cli").info(
            "Offline configuration guards enabled. Supported call sites check "
            "their destinations; enforce network isolation separately."
        )

    # Before anything can go wrong with the file below, because the audit event of that says who called.
    if rbac_identity is not None:
        _rbac_lifecycle.set_rbac_identity_override(rbac_identity)
    if rbac_tenant is not None:
        _rbac_lifecycle.set_rbac_tenant_override(rbac_tenant)
    try:
        operator = name_the_operator()
        _rbac_lifecycle.get_rbac_tenant()  # not looked at without an identity
    except _rbac_lifecycle.NoIdentityError as error:
        typer.echo(f"Error: {plain(error)}.", err=True)
        raise typer.Exit(code=ExitCode.USAGE) from error

    # v0.2.1: load evidentia.yaml once and make it available to every
    # subcommand via ctx.obj. Subcommands consult it through
    # `evidentia_core.config.get_default()` with the precedence rule
    # CLI flag > env var > yaml > built-in default.
    config_file = None
    if config is not None:
        config_file = Path(config.name)
        config.close()  # The loader opens it by its name, and on Windows nobody can replace an open file.
    config_refused = False
    try:
        with operator:
            cfg = _load_config_or_exit(config_file)
    except NewerFormatError as refusal:
        # These commands can do without the file, and they help to sort out an old installation.
        if ctx.invoked_subcommand not in ("version", "doctor", "init"):
            raise
        typer.echo(f"Warning: {plain(refusal)}", err=True)
        cfg = EvidentiaConfig()
        config_refused = True
    ctx.obj = {
        "config": cfg,
        "config_file": config_file,
        "config_refused": config_refused,
        "offline": offline,
        "json_logs": json_logs,
        "log_level": "debug" if verbose else ("error" if quiet else None),
    }
    if cfg.source_path is not None:
        logging.getLogger("evidentia.config").debug("Loaded config from %s", cfg.source_path)


@app.command()
def version() -> None:
    """Show Evidentia version and Python environment information."""
    from evidentia import __version__ as cb_version

    py = ".".join(str(v) for v in sys.version_info[:3])
    console.print(f"[bold cyan]Evidentia[/bold cyan] v{cb_version}")
    console.print(f"Python {py}")


@app.command()
def doctor(
    ctx: typer.Context,
    check_air_gap: bool = typer.Option(
        False,
        "--check-air-gap",
        help=(
            "Report configured offline posture. This diagnostic does not "
            "exercise completions or prove network isolation."
        ),
    ),
) -> None:
    """Run a diagnostic check of the Evidentia installation.

    With --check-air-gap, exits 3 when a subsystem is configured in a way
    that may leave the network. Exit 0 covers the inspected configuration
    only: a row marked NOT CHECKED stays open.
    """
    from evidentia_core.catalogs.registry import FrameworkRegistry

    table = Table(title="Evidentia Diagnostics")
    table.add_column("Check", style="cyan")
    table.add_column("Status", style="green")
    table.add_column("Detail")

    py = ".".join(str(v) for v in sys.version_info[:3])
    table.add_row("Python", "OK", py)

    # Core packages
    for pkg in [
        "evidentia_core",
        "evidentia_ai",
        "evidentia_collectors",
        "evidentia_integrations",
    ]:
        try:
            __import__(pkg)
            table.add_row(pkg, "OK", "installed")
        except ImportError as e:
            table.add_row(pkg, "MISSING", printable(e))

    # evidentia-api (optional extra) — show only if installed
    try:
        __import__("evidentia_api")
        table.add_row("evidentia_api", "OK", "installed (web UI available)")
    except ImportError:
        table.add_row(
            "evidentia_api",
            "OPTIONAL",
            "not installed, `pip install 'evidentia\\[gui]'` for web UI",
        )

    # Catalogs and crosswalks
    try:
        FrameworkRegistry.reset_instance()
        registry = FrameworkRegistry.get_instance()
        frameworks = registry.list_frameworks()
        table.add_row(
            "OSCAL catalogs",
            "OK",
            f"{len(frameworks)} frameworks registered",
        )

        crosswalk = registry.crosswalk
        table.add_row(
            "Crosswalks",
            "OK",
            f"{len(crosswalk.available_frameworks)} frameworks mapped",
        )
    except Exception as e:
        table.add_row("OSCAL catalogs", "FAIL", printable(e))

    # LLM API key detection
    import os

    llm_keys = {
        "OPENAI_API_KEY": "OpenAI",
        "ANTHROPIC_API_KEY": "Anthropic",
        "GOOGLE_API_KEY": "Google",
        "AZURE_OPENAI_API_KEY": "Azure OpenAI",
    }
    detected = [name for env, name in llm_keys.items() if os.environ.get(env)]
    if detected:
        table.add_row("LLM provider", "OK", ", ".join(detected))
    else:
        table.add_row(
            "LLM provider",
            "WARN",
            "No API key detected (set OPENAI_API_KEY, ANTHROPIC_API_KEY, etc.)",
        )

    console.print(table)

    if check_air_gap:
        console.print()
        if _render_air_gap_report(ctx.obj["config"], config_refused=ctx.obj["config_refused"]):
            raise typer.Exit(code=ExitCode.GATE_FAILED)


def _render_air_gap_report(cfg: EvidentiaConfig | None = None, config_refused: bool = False) -> list[str]:
    """Print a per-subsystem air-gap posture table; return the subsystems to review.

    The rows describe selected configuration, not live network behavior or
    every effective completion option. A positive row does not establish
    isolation. Raw model and endpoint values are omitted from diagnostics.
    ``cfg`` is what the root command loaded, because the other commands use
    that and no other file. ``config_refused`` says that the configuration
    file is from a later version. It may name a hosted model, so the LLM
    client needs a review then.
    """
    import os
    from importlib.util import find_spec

    from evidentia_core.network_guard import inspect_llm_endpoint

    to_review: list[str] = []
    table = Table(title="Air-gap Posture Report")
    table.add_column("Subsystem", style="cyan")
    table.add_column("Posture", style="green")
    table.add_column("Detail")

    # 1. LLM client: the configured model and the server its provider would use
    model = os.environ.get("EVIDENTIA_LLM_MODEL") or (cfg.llm.model if cfg and cfg.llm else None) or "gpt-4o"
    local, detail = inspect_llm_endpoint(model)
    if config_refused and not os.environ.get("EVIDENTIA_LLM_MODEL"):
        local = False
        detail = "The configuration file is from a later version, so the configured model is not known."
    if not local:
        to_review.append("LLM client")
    table.add_row("LLM client", "CONFIG ONLY" if local else "REVIEW CONFIG", printable(detail))

    # 2. Catalog loader — v0.4.0 only loads from bundled + user data dirs,
    # no URL-based imports yet. Reserved for v0.5.0 when --from-url lands.
    table.add_row(
        "Catalog loader",
        "CONFIG ONLY",
        "v0.4.0 loads only from bundled + user-dir catalogs (no URL fetch)",
    )

    # Configuration inspection cannot establish dependency telemetry behavior.
    table.add_row(
        "AI telemetry",
        "NOT CHECKED",
        "Dependency telemetry is not checked here. Qualify the deployed workload under network isolation.",
    )

    # 4. Gap store — on-disk in platformdirs, no network.
    table.add_row(
        "Gap store",
        "CONFIG ONLY",
        "platformdirs user-data (local filesystem only)",
    )

    # 5. FastAPI server (if installed) — localhost bind recommended.
    if find_spec("evidentia_api") is not None:
        import evidentia_api  # noqa: F401

        table.add_row(
            "Web UI",
            "CONFIG ONLY",
            "`evidentia serve` binds to 127.0.0.1 by default",
        )

    console.print(table)
    console.print(
        "\n[dim]This report describes selected configuration only. Use --offline guards "
        "and host/container network isolation; verify actual workload behavior separately.[/dim]"
    )
    if to_review:
        console.print(f"[red]Review needed:[/red] {', '.join(to_review)}")
    return to_review


@app.command()
def serve(
    ctx: typer.Context,
    host: str = typer.Option(
        "127.0.0.1",
        "--host",
        help=(
            "Host to bind the web UI to. Default 127.0.0.1 (localhost-only). "
            "Binding to 0.0.0.0 makes the server reachable from your network. "
            "Without --auth-token-file it refuses every API request that comes "
            "from another machine."
        ),
    ),
    port: int = typer.Option(
        8000,
        "--port",
        "-p",
        help="Port to serve on (default: 8000).",
    ),
    dev: bool = typer.Option(
        False,
        "--dev",
        help=(
            "Dev mode: permissive CORS for the Vite dev server at :5173. "
            "Use with `npm run dev` in packages/evidentia-ui/."
        ),
    ),
    no_browser: bool = typer.Option(
        False,
        "--no-browser",
        help="Don't auto-open a browser on startup.",
    ),
    reload: bool = typer.Option(
        False,
        "--reload",
        help="Enable uvicorn --reload for backend development.",
    ),
    security_headers: bool | None = typer.Option(
        None,
        "--security-headers/--no-security-headers",
        help=(
            "Send defense-in-depth response headers (CSP, X-Frame-Options, "
            "X-Content-Type-Options, Referrer-Policy, Permissions-Policy, "
            "Strict-Transport-Security). Default: all of them when --host is "
            "non-loopback, and all but Strict-Transport-Security on localhost, "
            "because that one binds the whole domain of a proxy to https. "
            "--security-headers sends all of them, --no-security-headers none "
            "(for a proxy that sends its own)."
        ),
    ),
    auth_token_file: Path | None = typer.Option(
        None,
        "--auth-token-file",
        exists=True,
        file_okay=True,
        dir_okay=False,
        readable=True,
        help=(
            "Path to a file containing the bearer token. When set, every "
            "/api/* route requires `Authorization: Bearer <token>` from "
            "the file. Liveness probes (/api/health, /api/version, "
            "/api/openapi.json, /api/docs, /api/redoc) bypass auth "
            "for Kubernetes / load-balancer readiness checks. When "
            "omitted (default), only callers on the same machine get in, "
            "with the role that --loopback-role sets."
        ),
    ),
    loopback_role: Role | None = typer.Option(
        None,
        "--loopback-role",
        help=(
            "Role of a caller on the same machine while there is no "
            "--auth-token-file and no RBAC policy file. Default: "
            "EVIDENTIA_API_LOOPBACK_ROLE, else editor, which reads and "
            "writes but cannot delete records or change the server "
            "configuration."
        ),
    ),
) -> None:
    """Start the Evidentia web UI (REST API + React SPA).

    Requires the `[gui]` optional extra:

        pip install "evidentia[gui]"   # or `uv tool install ...`

    The server serves the React SPA at / and the REST API at /api/*.
    Press Ctrl+C to stop.
    """
    try:
        from evidentia_api.cli import serve as serve_impl
    except ImportError:
        console.print(
            "[bold red]Error:[/bold red] evidentia-api is not installed.\n\n"
            "Install the web UI extra:\n"
            "  [cyan]pip install 'evidentia\\[gui]'[/cyan]\n"
            "  [cyan]uv tool install 'evidentia\\[gui]'[/cyan]\n"
        )
        raise typer.Exit(code=1) from None

    # The server is a process of its own, so the global options have to be handed on.
    options = ctx.obj or {}
    # The server reads the named file itself, because its settings page shows and saves it.
    config_file = options.get("config_file")

    try:
        exit_code = serve_impl(
            host=host,
            port=port,
            offline=bool(options.get("offline", False)),
            dev=dev,
            open_browser=not no_browser,
            reload=reload,
            security_headers=security_headers,
            auth_token_file=str(auth_token_file) if auth_token_file else None,
            loopback_role=loopback_role.value if loopback_role else None,
            config_file=str(config_file.absolute()) if config_file else None,
            json_logs=bool(options.get("json_logs", False)),
            log_level=options.get("log_level"),
        )
    except ValueError as exc:
        console.print(f"[bold red]Error:[/bold red] {printable(exc)}")
        raise typer.Exit(code=1) from None
    if exit_code != 0:
        raise typer.Exit(code=exit_code)


# Has to stay below the last command.
guard_commands(app)


if __name__ == "__main__":
    app()
