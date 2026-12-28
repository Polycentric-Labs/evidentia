"""`evidentia collect`: evidence-collection CLI commands.

Most commands print a summary table and, with ``--output``, write a list of
:class:`SecurityFinding` objects as JSON together with the run record of the
same run (see ``_collection_io``). The other commands print or write a result
document that contains its own record.

A run that finished but missed some of the requested evidence still writes its
result, says on stderr what is missing, and exits 4. ``--allow-incomplete``
turns only that 4 into 0. :class:`~evidentia_core.exit_codes.ExitCode` lists
the other codes.

Credentials:

- **AWS**: the standard boto3 chain, that is env vars,
  ``~/.aws/credentials`` or an instance profile.
- **GitHub**: ``GITHUB_TOKEN`` env var (personal access token or
  workflow token). Public repos also work unauthenticated, rate-limited.
- **The others**: environment variables, which each command's help names.
"""

from __future__ import annotations

import json
import os
import re
import stat
import tempfile
from collections.abc import Iterable, Mapping
from pathlib import Path
from types import TracebackType
from typing import TYPE_CHECKING, BinaryIO, Self

import typer
from evidentia_core.audit import note, nothing_to_record
from evidentia_core.audit.provenance import CollectionManifest
from evidentia_core.exit_codes import ExitCode
from evidentia_core.models.finding import SecurityFinding
from evidentia_core.release_cadence._limits import _start_invocation
from evidentia_core.schema_version import NewerFormatError
from rich.console import Console
from rich.table import Table

from evidentia.cli._arguments import one_of, web_address, wrong_argument
from evidentia.cli._collection_io import (
    ALLOW_INCOMPLETE_OPTION,
    InputError,
    OutputError,
    exit_incomplete,
    read_records,
    report_incomplete,
    report_incomplete_source,
    report_warnings,
    say_incomplete,
    say_raisable,
    without_earlier_record,
    write_findings,
)
from evidentia.cli._console_text import plain, printable, write_json

if TYPE_CHECKING:
    from evidentia_collectors.entra_m365 import EntraM365CollectRequest, EntraM365CollectResult

app = typer.Typer(
    no_args_is_help=True,
    help="Evidence collectors — AWS, GitHub, etc.",
)

console = Console(emoji=False)


# SECURE-BY-DEFAULT (threat-model T2): the canonical SSRF opt-out flag,
# shared verbatim across every outbound `collect` verb so the surface is
# uniform. Mirrors the OCSF collector's --block-private-ips/--allow-
# private-ips flag exactly (default block). Internal-endpoint collection
# now requires the opt-out — a deliberate behavior change.
SSRF_BLOCK_OPTION = typer.Option(
    True,
    "--block-private-ips/--allow-private-ips",
    help=(
        "Reject hosts that resolve to RFC1918 / link-local / loopback / "
        "multicast / reserved ranges before opening the connection. "
        "Default True — closes the SSRF surface that could otherwise "
        "expose AWS / GCP / Azure instance-metadata endpoints "
        "(169.254.169.254) or internal services. Use --allow-private-ips "
        "to override for trusted internal endpoints."
    ),
)

FINDINGS_OUTPUT_OPTION = typer.Option(
    None,
    "--output",
    "-o",
    help=(
        "Where to write the findings JSON. The run record, which says whether the "
        "run is complete, goes next to it with .manifest.json appended to the name. "
        "Without this option only a summary is printed."
    ),
)


@app.command("aws")
def collect_aws(
    ctx: typer.Context,
    region: str | None = typer.Option(
        None,
        "--region",
        "-r",
        help="AWS region. Defaults to the SDK's resolved region.",
    ),
    profile: str | None = typer.Option(
        None,
        "--profile",
        "-p",
        help="Optional AWS profile from ~/.aws/credentials.",
    ),
    include_config: bool = typer.Option(
        True,
        "--include-config/--no-config",
        help="Pull AWS Config non-compliant rule evaluations.",
    ),
    include_security_hub: bool = typer.Option(
        True,
        "--include-security-hub/--no-security-hub",
        help="Pull Security Hub active findings.",
    ),
    max_findings: int = typer.Option(
        1000,
        "--max-findings",
        min=1,
        help="Read at most this many Security Hub findings. Default: 1000. If there are more, the run is incomplete.",
    ),
    output: Path | None = FINDINGS_OUTPUT_OPTION,
    allow_incomplete: bool = ALLOW_INCOMPLETE_OPTION,
) -> None:
    """Collect evidence from AWS Config + Security Hub."""
    try:
        from evidentia_collectors.aws import AwsCollector, AwsCollectorError
    except ImportError as e:
        console.print(
            "[red]Error:[/red] AWS collector is not installed. "
            "Run [cyan]pip install 'evidentia-collectors\\[aws]'[/cyan]."
        )
        raise typer.Exit(code=1) from e

    try:
        collector = AwsCollector(region=region, profile=profile)
        identity = collector.test_connection()
    except AwsCollectorError as e:
        console.print(f"[red]AWS connection failed:[/red] {printable(e)}")
        raise typer.Exit(code=1) from e

    console.print(
        f"[dim]Collecting from account [bold]{printable(identity['account'])}[/bold] "
        f"in region [bold]{printable(collector.region)}[/bold]...[/dim]"
    )
    findings, manifest = collector.collect_all_v2(
        include_config=include_config,
        include_security_hub=include_security_hub,
        max_findings=max_findings,
    )
    _finish(
        ctx, findings, manifest, output, title=f"AWS findings ({collector.region})", allow_incomplete=allow_incomplete
    )


def _refuse_wrong_base_url(base_url: str | None) -> None:
    """An empty value means the default address."""
    if base_url:
        web_address(base_url, "--base-url")


@app.command("github")
def collect_github(
    ctx: typer.Context,
    repo: str = typer.Option(
        ...,
        "--repo",
        "-r",
        help="GitHub repository in 'owner/repo' format.",
    ),
    token: str | None = typer.Option(
        None,
        "--token",
        help=(
            "GitHub personal access token. Defaults to $GITHUB_TOKEN. "
            "Required for private repos and higher rate limits."
        ),
    ),
    base_url: str | None = typer.Option(
        None,
        "--base-url",
        help=("GitHub API base URL. Default https://api.github.com. Override for GitHub Enterprise."),
    ),
    block_private_ips: bool = SSRF_BLOCK_OPTION,
    output: Path | None = FINDINGS_OUTPUT_OPTION,
    allow_incomplete: bool = ALLOW_INCOMPLETE_OPTION,
) -> None:
    """Collect evidence from a GitHub repository."""
    owner, _, repo_name = repo.partition("/")
    if not owner or not repo_name or "/" in repo_name:
        raise typer.BadParameter(f"{repo!r} is not in the form 'owner/repo'.", param_hint="--repo")
    _refuse_wrong_base_url(base_url)

    try:
        from evidentia_collectors.github import (
            GitHubApiError,
            GitHubCollector,
            GitHubCollectorError,
        )
    except ImportError as e:
        console.print(f"[red]Error:[/red] GitHub collector failed to import: {printable(e)}")
        raise typer.Exit(code=1) from e

    resolved_token = token or os.environ.get("GITHUB_TOKEN")

    try:
        with GitHubCollector(
            owner=owner,
            repo=repo_name,
            token=resolved_token,
            base_url=base_url,
            block_private_ips=block_private_ips,
        ) as collector:
            findings, manifest = collector.collect_v2()
    except (GitHubCollectorError, GitHubApiError) as e:
        console.print(f"[red]GitHub collection failed:[/red] {printable(e)}")
        raise typer.Exit(code=1) from e

    _finish(ctx, findings, manifest, output, title=f"GitHub findings ({repo})", allow_incomplete=allow_incomplete)


@app.command("okta")
def collect_okta(
    ctx: typer.Context,
    org_url: str = typer.Option(
        ...,
        "--org-url",
        "-u",
        help="Okta org URL (e.g., https://your-org.okta.com).",
    ),
    inactive_threshold_days: int = typer.Option(
        90,
        "--inactive-threshold-days",
        help=("Days since last login that mark an ACTIVE user as inactive. Default: 90 (per AC-2(3))."),
    ),
    max_users: int = typer.Option(
        10_000,
        "--max-users",
        min=1,
        help=("Hard cap on user enumeration. Default: 10000. Increase only if your org is genuinely larger."),
    ),
    max_mfa_users: int | None = typer.Option(
        None,
        "--max-mfa-users",
        min=1,
        help=(
            "Check the MFA factors of at most this many active users. Each user takes one request. "
            "Default: all of them. If there are more, the run is incomplete."
        ),
    ),
    block_private_ips: bool = SSRF_BLOCK_OPTION,
    output: Path | None = FINDINGS_OUTPUT_OPTION,
    allow_incomplete: bool = ALLOW_INCOMPLETE_OPTION,
) -> None:
    """Collect evidence from an Okta org (read-only).

    The API token is sourced from the OKTA_API_TOKEN env var per
    the secret-handling protocol — refused via CLI flag.
    """
    web_address(org_url, "--org-url")

    try:
        from evidentia_collectors.okta import (
            OktaCollector,
            OktaCollectorError,
        )
    except ImportError as e:
        console.print(f"[red]Error:[/red] Okta collector failed to import: {printable(e)}")
        raise typer.Exit(code=1) from e

    api_token = os.environ.get("OKTA_API_TOKEN")
    with wrong_argument(OktaCollectorError, "--org-url"):
        okta = OktaCollector(
            org_url=org_url,
            api_token=api_token,
            inactive_threshold_days=inactive_threshold_days,
            max_users=max_users,
            max_mfa_users=max_mfa_users,
            block_private_ips=block_private_ips,
        )
    if api_token is None:
        console.print("[red]Error:[/red] OKTA_API_TOKEN env var not set. Set it to a read-only Okta API token.")
        raise typer.Exit(code=1)

    try:
        with okta as collector:
            findings, manifest = collector.collect_v2()
    except OktaCollectorError as e:
        console.print(f"[red]Okta collection failed:[/red] {printable(e)}")
        raise typer.Exit(code=1) from e

    _finish(ctx, findings, manifest, output, title=f"Okta findings ({org_url})", allow_incomplete=allow_incomplete)


@app.command("google-workspace")
def collect_google_workspace(
    ctx: typer.Context,
    token_env: str = typer.Option(
        "GOOGLE_WORKSPACE_ACCESS_TOKEN",
        "--token-env",
        help=(
            "Name of the env var holding a pre-minted Google Workspace "
            "OAuth 2.0 access token. The CLI reads from this env var "
            "rather than accepting the token as a flag (per "
            "secret-handling protocol). Defaults to "
            "GOOGLE_WORKSPACE_ACCESS_TOKEN. The token must carry the "
            "admin.directory.user.readonly scope, and the "
            "admin.reports.audit.readonly scope when --login-window-days "
            "is greater than 0."
        ),
    ),
    customer: str = typer.Option(
        "my_customer",
        "--customer",
        help=("Directory API customer id. Default my_customer (Google's literal alias for the caller's own tenant)."),
    ),
    inactive_threshold_days: int = typer.Option(
        90,
        "--inactive-threshold-days",
        min=1,
        help="Days since last activity that mark an active account inactive. Default: 90 (per AC-2(3)).",
    ),
    max_users: int = typer.Option(
        10_000,
        "--max-users",
        min=1,
        max=100_000,
        help="Hard cap on Directory user enumeration. Default 10000.",
    ),
    login_window_days: int = typer.Option(
        30,
        "--login-window-days",
        min=0,
        max=180,
        help=(
            "How many days back the Reports API login-activity pull "
            "covers. 0 skips the Reports API entirely (no "
            "login-activity finding). Default 30, range [0, 180]."
        ),
    ),
    max_login_events: int = typer.Option(
        10_000,
        "--max-login-events",
        min=1,
        max=100_000,
        help="Hard cap on Reports API login-event enumeration. Default 10000.",
    ),
    base_url: str = typer.Option(
        "https://admin.googleapis.com",
        "--base-url",
        help="Google Workspace Admin SDK base URL. Override for testing.",
    ),
    block_private_ips: bool = SSRF_BLOCK_OPTION,
    output: Path | None = FINDINGS_OUTPUT_OPTION,
    allow_incomplete: bool = ALLOW_INCOMPLETE_OPTION,
) -> None:
    """Collect evidence from a Google Workspace tenant (read-only).

    v0.13 batch 7 ships six evidence sources against the Directory API and
    the Reports API: user inventory, inactive accounts, admin accounts
    (super admin + delegated admin), super admin 2-Step Verification
    enrollment, tenant-wide 2-Step Verification enrollment, and login
    activity, mapped to NIST AC-2, AC-6, IA-2, AU-6, AC-7 and SI-4.

    Auth: a pre-minted OAuth 2.0 access token carrying two read-only
    scopes, admin.directory.user.readonly and (when --login-window-days
    is greater than 0) admin.reports.audit.readonly. The collector never
    mints or refreshes a token itself and never accepts one via a CLI
    flag; it is sourced from the --token-env env var only.
    """
    if not customer.strip():
        raise typer.BadParameter("Expected a customer ID, or my_customer.", param_hint="--customer")
    _refuse_wrong_base_url(base_url)

    try:
        from evidentia_collectors.google_workspace import (
            GoogleWorkspaceCollector,
            GoogleWorkspaceCollectorError,
        )
    except ImportError as e:
        console.print(
            "[red]Error:[/red] Google Workspace collector module not importable. "
            "Run [cyan]pip install evidentia-collectors[/cyan]."
        )
        raise typer.Exit(code=1) from e

    api_token = os.environ.get(token_env)
    if not api_token:
        console.print(
            f"[red]Error:[/red] env var [cyan]{printable(token_env)}[/cyan] "
            "is not set or is empty. Set it to a pre-minted Google "
            "Workspace OAuth 2.0 access token."
        )
        raise typer.Exit(code=1)

    try:
        with GoogleWorkspaceCollector(
            api_token=api_token,
            base_url=base_url,
            customer=customer,
            inactive_threshold_days=inactive_threshold_days,
            max_users=max_users,
            login_window_days=login_window_days,
            max_login_events=max_login_events,
            block_private_ips=block_private_ips,
        ) as collector:
            findings, manifest = collector.collect_v2()
    except GoogleWorkspaceCollectorError as e:
        console.print(f"[red]Google Workspace collection failed:[/red] {printable(e)}")
        raise typer.Exit(code=1) from e

    _finish(
        ctx,
        findings,
        manifest,
        output,
        title=f"Google Workspace findings ({customer})",
        allow_incomplete=allow_incomplete,
    )


@app.command("sql")
def collect_sql(
    ctx: typer.Context,
    adapter: str = typer.Option(
        ...,
        "--adapter",
        "-a",
        help="SQL adapter: postgres, mysql, sqlite, mssql, oracle.",
    ),
    connection_uri: str = typer.Option(
        ...,
        "--connection-uri",
        "-u",
        help=(
            "Database connection URI WITHOUT embedded password. "
            "Example: postgres://reader@db.example.com/app?sslmode=require. "
            "Pass the password via the --password-env env var."
        ),
    ),
    password_env: str = typer.Option(
        "EVIDENTIA_POSTGRES_PASSWORD",
        "--password-env",
        help=(
            "Environment variable containing the DB password. "
            "Default: EVIDENTIA_POSTGRES_PASSWORD. The collector "
            "refuses to read the password from a CLI flag per the "
            "secret-handling protocol."
        ),
    ),
    active_write_test: bool = typer.Option(
        False,
        "--active-write-test",
        help=(
            "Also test for write rights by creating a temporary table, which is then "
            "removed. This writes to the inspected server. postgres and mysql only. "
            "Without this option the rights are read from the catalog and nothing is changed."
        ),
    ),
    block_private_ips: bool = SSRF_BLOCK_OPTION,
    output: Path | None = FINDINGS_OUTPUT_OPTION,
    allow_incomplete: bool = ALLOW_INCOMPLETE_OPTION,
) -> None:
    """Collect compliance evidence from a SQL database (read-only).

    Adapters: postgres, mysql, sqlite, mssql, oracle.

    Each adapter reads from the catalog whether its login could write,
    and changes nothing. Rights to write emit an
    EVIDENTIA-WRITE-PRIV-DETECTED finding mapped to NIST AC-6 (least
    privilege violation), which names the rights and says how they were
    found. If the catalog does not answer, the run is incomplete. For
    sqlite, which has no logins, the permission of the file counts.

    SQLite is special: no auth, no password env var. Pass the database
    file path via --connection-uri (e.g., --connection-uri /var/lib/app/data.db).
    The database file never changes, but for one in WAL mode SQLite may leave
    a -shm and an empty -wal file beside it.
    """
    one_of(adapter, ("postgres", "mysql", "sqlite", "mssql", "oracle"), "--adapter")
    if active_write_test and adapter not in ("postgres", "mysql"):
        raise typer.BadParameter("offered for postgres and mysql only", param_hint="--active-write-test")
    if not connection_uri:
        raise typer.BadParameter(
            "Expected a connection URI, or the path of the database file for sqlite.", param_hint="--connection-uri"
        )

    if adapter == "postgres":
        try:
            from evidentia_collectors.sql.postgres import (
                PostgresCollector,
                PostgresCollectorError,
            )
        except ImportError as e:
            console.print(
                "[red]Error:[/red] PostgreSQL collector is not installed. "
                "Run [cyan]pip install 'evidentia-collectors\\[sql-postgres]'[/cyan]."
            )
            raise typer.Exit(code=1) from e

        # Default env-var name follows per-adapter convention; override
        # via --password-env for non-default placements.
        if password_env == "EVIDENTIA_POSTGRES_PASSWORD":
            password = os.environ.get(password_env)
        else:
            password = os.environ.get(password_env)
        with wrong_argument(PostgresCollectorError, "--connection-uri"):
            postgres = PostgresCollector(
                connection_uri=connection_uri,
                password=password,
                block_private_ips=block_private_ips,
                active_write_test=active_write_test,
            )
        if password is None:
            console.print(
                f"[red]Error:[/red] {printable(password_env)} env var not set. "
                "Set it to the DB password before running this command."
            )
            raise typer.Exit(code=1)

        try:
            with postgres as collector:
                findings, manifest = collector.collect_v2()
        except PostgresCollectorError as e:
            console.print(f"[red]Postgres collection failed:[/red] {printable(e)}")
            raise typer.Exit(code=1) from e

        _finish(
            ctx,
            findings,
            manifest,
            output,
            title=f"Postgres findings ({connection_uri})",
            allow_incomplete=allow_incomplete,
        )
        return

    if adapter == "mysql":
        try:
            from evidentia_collectors.sql.mysql import (
                MySQLCollector,
                MySQLCollectorError,
            )
        except ImportError as e:
            console.print(
                "[red]Error:[/red] MySQL collector is not installed. "
                "Run [cyan]pip install 'evidentia-collectors\\[sql-mysql]'[/cyan]."
            )
            raise typer.Exit(code=1) from e

        # MySQL defaults to a different env-var name unless overridden
        effective_env = "EVIDENTIA_MYSQL_PASSWORD" if password_env == "EVIDENTIA_POSTGRES_PASSWORD" else password_env
        password = os.environ.get(effective_env)
        with wrong_argument(MySQLCollectorError, "--connection-uri"):
            mysql = MySQLCollector(
                connection_uri=connection_uri,
                password=password,
                block_private_ips=block_private_ips,
                active_write_test=active_write_test,
            )
        if password is None:
            console.print(
                f"[red]Error:[/red] {printable(effective_env)} env var not set. "
                "Set it to the DB password before running this command."
            )
            raise typer.Exit(code=1)

        try:
            with mysql as collector:
                findings, manifest = collector.collect_v2()
        except MySQLCollectorError as e:
            console.print(f"[red]MySQL collection failed:[/red] {printable(e)}")
            raise typer.Exit(code=1) from e

        _finish(
            ctx,
            findings,
            manifest,
            output,
            title=f"MySQL findings ({connection_uri})",
            allow_incomplete=allow_incomplete,
        )
        return

    if adapter == "sqlite":
        try:
            from evidentia_collectors.sql.sqlite import (
                SQLiteCollector,
                SQLiteCollectorError,
            )
        except ImportError as e:
            console.print(f"[red]Error:[/red] SQLite collector failed to import: {printable(e)}")
            raise typer.Exit(code=1) from e

        # SQLite has no auth — the connection_uri is treated as the
        # database file path. No password env var is required or read.
        # Honor EVIDENTIA_SQLITE_SAFE_ROOT for path-traversal containment
        # in multi-tenant deployments (CWE-22; see docs/sql-collectors.md).
        safe_root = os.environ.get("EVIDENTIA_SQLITE_SAFE_ROOT") or None
        with wrong_argument(SQLiteCollectorError, "--connection-uri"):
            sqlite = SQLiteCollector(
                database_path=connection_uri,
                safe_root=safe_root,
            )
        try:
            with sqlite as collector:
                findings, manifest = collector.collect_v2()
        except SQLiteCollectorError as e:
            console.print(f"[red]SQLite collection failed:[/red] {printable(e)}")
            raise typer.Exit(code=1) from e

        _finish(
            ctx,
            findings,
            manifest,
            output,
            title=f"SQLite findings ({connection_uri})",
            allow_incomplete=allow_incomplete,
        )
        return

    if adapter == "mssql":
        try:
            from evidentia_collectors.sql.mssql import (
                MSSQLCollector,
                MSSQLCollectorError,
            )
        except ImportError as e:
            console.print(
                "[red]Error:[/red] MSSQL collector is not installed. "
                "Run [cyan]pip install 'evidentia-collectors\\[sql-mssql]'[/cyan] "
                "and ensure Microsoft ODBC Driver 18 is installed."
            )
            raise typer.Exit(code=1) from e

        effective_env = "EVIDENTIA_MSSQL_PASSWORD" if password_env == "EVIDENTIA_POSTGRES_PASSWORD" else password_env
        password = os.environ.get(effective_env)
        with wrong_argument(MSSQLCollectorError, "--connection-uri"):
            mssql = MSSQLCollector(
                connection_uri=connection_uri,
                password=password,
                block_private_ips=block_private_ips,
            )
        if password is None:
            console.print(
                f"[red]Error:[/red] {printable(effective_env)} env var not set. "
                "Set it to the DB password before running this command."
            )
            raise typer.Exit(code=1)

        try:
            with mssql as collector:
                findings, manifest = collector.collect_v2()
        except MSSQLCollectorError as e:
            console.print(f"[red]MSSQL collection failed:[/red] {printable(e)}")
            raise typer.Exit(code=1) from e

        _finish(
            ctx,
            findings,
            manifest,
            output,
            title=f"MSSQL findings ({connection_uri})",
            allow_incomplete=allow_incomplete,
        )
        return

    if adapter == "oracle":
        try:
            from evidentia_collectors.sql.oracle import (
                OracleCollector,
                OracleCollectorError,
            )
        except ImportError as e:
            console.print(
                "[red]Error:[/red] Oracle collector is not installed. "
                "Run [cyan]pip install 'evidentia-collectors\\[sql-oracle]'[/cyan]."
            )
            raise typer.Exit(code=1) from e

        effective_env = "EVIDENTIA_ORACLE_PASSWORD" if password_env == "EVIDENTIA_POSTGRES_PASSWORD" else password_env
        password = os.environ.get(effective_env)
        with wrong_argument(OracleCollectorError, "--connection-uri"):
            oracle = OracleCollector(
                connection_uri=connection_uri,
                password=password,
                block_private_ips=block_private_ips,
            )
        if password is None:
            console.print(
                f"[red]Error:[/red] {printable(effective_env)} env var not set. "
                "Set it to the DB password before running this command."
            )
            raise typer.Exit(code=1)

        try:
            with oracle as collector:
                findings, manifest = collector.collect_v2()
        except OracleCollectorError as e:
            console.print(f"[red]Oracle collection failed:[/red] {printable(e)}")
            raise typer.Exit(code=1) from e

        _finish(
            ctx,
            findings,
            manifest,
            output,
            title=f"Oracle findings ({connection_uri})",
            allow_incomplete=allow_incomplete,
        )


@app.command("databricks")
def collect_databricks(
    ctx: typer.Context,
    workspace_url: str = typer.Option(
        ...,
        "--workspace-url",
        "-w",
        help=(
            "Databricks workspace URL. "
            "Example: https://my-workspace.cloud.databricks.com. "
            "Auth is delegated to the Databricks SDK's unified-auth "
            "resolver — set DATABRICKS_TOKEN env var (PAT) OR "
            "configure Azure AD / AWS IAM / OAuth M2M / "
            ".databrickscfg. The collector NEVER accepts a token "
            "via CLI flag per the secret-handling protocol."
        ),
    ),
    block_private_ips: bool = SSRF_BLOCK_OPTION,
    output: Path | None = FINDINGS_OUTPUT_OPTION,
    allow_incomplete: bool = ALLOW_INCOMPLETE_OPTION,
) -> None:
    """Collect compliance evidence from a Databricks workspace (read-only).

    v0.7.8 P0.1 ships 4 evidence sources:

    - PAT inventory (AC-2 / IA-5) + long-lived + never-expires checks
    - Cluster compliance (CM-2 / CM-8 / SI-2) + outdated-runtime
    - Service principal inventory (AC-2 / AC-3) + inactive-SP
    - Secret scope inventory (SC-12 / IA-5) + Key-Vault-vs-Databricks-
      backed advisories

    Auth modes (via SDK unified-auth):

    - PAT (DATABRICKS_TOKEN env var) — simplest for CI/dev
    - OAuth M2M (DATABRICKS_CLIENT_ID + DATABRICKS_CLIENT_SECRET)
      — recommended for production
    - Azure AD service principal (when on Azure Databricks)
    - AWS IAM (when on AWS Databricks)
    - .databrickscfg profile

    See `evidentia_collectors.databricks.__init__` for full docs.

    Deferred to subsequent v0.7.8 commits:

    - Workspace audit logs + table/column lineage (need SQL Warehouse)
    - Workspace network policies (need Account API auth path)
    """
    # The SDK puts https:// in front of a bare host name.
    web_address(workspace_url if "://" in workspace_url else f"https://{workspace_url}", "--workspace-url")

    try:
        from evidentia_collectors.databricks import (
            DatabricksCollector,
            DatabricksCollectorError,
        )
    except ImportError as e:
        console.print(
            "[red]Error:[/red] Databricks collector is not installed. "
            "Run [cyan]pip install 'evidentia-collectors\\[databricks]'[/cyan]."
        )
        raise typer.Exit(code=1) from e

    try:
        with DatabricksCollector(
            host=workspace_url,
            block_private_ips=block_private_ips,
        ) as collector:
            findings, manifest = collector.collect_v2()
    except DatabricksCollectorError as e:
        console.print(f"[red]Databricks collection failed:[/red] {printable(e)}")
        raise typer.Exit(code=1) from e

    _finish(
        ctx,
        findings,
        manifest,
        output,
        title=f"Databricks findings ({workspace_url})",
        allow_incomplete=allow_incomplete,
    )


@app.command("snowflake")
def collect_snowflake(
    ctx: typer.Context,
    account: str = typer.Option(
        ...,
        "--account",
        "-a",
        help=(
            "Snowflake account locator. "
            "Example: 'acme-prod' or 'acme-prod.us-east-1'. "
            "The driver appends '.snowflakecomputing.com' "
            "automatically."
        ),
    ),
    user: str = typer.Option(
        ...,
        "--user",
        "-u",
        help=(
            "Snowflake user for the audit principal. "
            "Recommended: dedicated EVIDENTIA_AUDIT_RO user with "
            "MONITOR USAGE on account + IMPORTED PRIVILEGES on "
            "the SNOWFLAKE shared database."
        ),
    ),
    password_env: str = typer.Option(
        "SNOWFLAKE_PASSWORD",
        "--password-env",
        help=(
            "Name of the env var holding the password. The CLI "
            "reads from this env var rather than accepting the "
            "password as a flag (per secret-handling protocol). "
            "Defaults to SNOWFLAKE_PASSWORD."
        ),
    ),
    private_key_path: Path | None = typer.Option(
        None,
        "--private-key-path",
        help=(
            "Path to a PEM-encoded RSA private key for key-pair "
            "authentication. Preferred over password for "
            "production deployments. When set, --password-env is "
            "ignored."
        ),
    ),
    warehouse: str | None = typer.Option(
        None,
        "--warehouse",
        "-w",
        help=(
            "Optional warehouse name. Audit principals SHOULD "
            "use a dedicated low-cost warehouse "
            "(e.g. EVIDENTIA_AUDIT_WH XS auto-suspend 60s)."
        ),
    ),
    role: str | None = typer.Option(
        None,
        "--role",
        "-r",
        help=("Optional role name. Defaults to the user's default role."),
    ),
    login_history_window_days: int = typer.Option(
        90,
        "--login-history-window-days",
        help=("How many days back to scan in LOGIN_HISTORY. Defaults to 90 (industry-standard window)."),
    ),
    login_history_max_rows: int = typer.Option(
        10_000,
        "--login-history-max-rows",
        min=1,
        help="Read at most this many LOGIN_HISTORY rows, newest first. Default: 10000.",
    ),
    block_private_ips: bool = SSRF_BLOCK_OPTION,
    output: Path | None = FINDINGS_OUTPUT_OPTION,
    allow_incomplete: bool = ALLOW_INCOMPLETE_OPTION,
) -> None:
    """Collect compliance evidence from a Snowflake account (read-only).

    v0.7.8 P0.2 ships 6 evidence sources:

    - LOGIN_HISTORY (AC-7 / AU-2) — per-user inventory + per-failed-
      login row over the configured window
    - USERS (AC-2 / AC-2(3) / IA-2(1)/IA-2(2)) — inventory + MFA-
      disabled + disabled-account + never-logged-in findings
    - GRANTS_TO_USERS (AC-3 / AC-6 / AC-6(7)) — inventory +
      privileged-role grant findings (ACCOUNTADMIN /
      SECURITYADMIN / ORGADMIN)
    - Network policies (SC-7 / SC-7(5)) — inventory + finding when
      no account-level policy is set
    - Masking + row-access policies (AC-3 / AC-3(7) / SC-28) — per-
      database inventory across every database the principal can see
    - Operator-attested encryption-key rotation (SC-12) — single
      resolved finding documenting the platform-managed default

    Auth modes:

    - Password (--password-env $VAR; default SNOWFLAKE_PASSWORD)
    - Key-pair (--private-key-path /path/to/rsa.pem) — preferred
      for production; Snowflake is deprecating password auth
    - OAuth (programmatic only — not supported via CLI)

    Required principal privileges:

    - IMPORTED PRIVILEGES on the SNOWFLAKE shared database
    - MONITOR USAGE on the account
    - USAGE on each database whose policies should be inventoried

    See `evidentia_collectors.snowflake.__init__` for the
    recommended setup script.

    Deferred to subsequent v0.7.8 commits:

    - ACCESS_HISTORY (data lineage; large rowcount — pagination +
      sampling design needed)
    - Failed-login spike detection (sliding-window heuristic;
      separate from inventory)
    """
    try:
        from evidentia_collectors.snowflake import (
            SnowflakeCollector,
            SnowflakeCollectorError,
        )
    except ImportError as e:
        console.print(
            "[red]Error:[/red] Snowflake collector is not installed. "
            "Run [cyan]pip install 'evidentia-collectors\\[snowflake]'[/cyan]."
        )
        raise typer.Exit(code=1) from e

    # Source the password from env (never accept as a flag value).
    # Skip when private_key_path is set — key-pair auth bypasses the
    # password requirement.
    password: str | None = None
    if private_key_path is None:
        password = os.environ.get(password_env)
        if not password:
            console.print(
                f"[red]Error:[/red] env var [cyan]{printable(password_env)}"
                f"[/cyan] is not set or is empty. Either set it "
                f"to the Snowflake password OR pass "
                f"[cyan]--private-key-path[/cyan] for key-pair auth."
            )
            raise typer.Exit(code=1)

    try:
        with SnowflakeCollector(
            account=account,
            user=user,
            password=password,
            private_key_path=(str(private_key_path) if private_key_path else None),
            warehouse=warehouse,
            role=role,
            login_history_window_days=login_history_window_days,
            login_history_max_rows=login_history_max_rows,
            block_private_ips=block_private_ips,
        ) as collector:
            findings, manifest = collector.collect_v2()
    except SnowflakeCollectorError as e:
        console.print(f"[red]Snowflake collection failed:[/red] {printable(e)}")
        raise typer.Exit(code=1) from e

    _finish(ctx, findings, manifest, output, title=f"Snowflake findings ({account})", allow_incomplete=allow_incomplete)


@app.command("vanta")
def collect_vanta(
    ctx: typer.Context,
    token_env: str = typer.Option(
        "VANTA_API_TOKEN",
        "--token-env",
        help=(
            "Name of the env var holding the Vanta API token. The "
            "CLI reads from this env var rather than accepting the "
            "token as a flag (per secret-handling protocol). "
            "Defaults to VANTA_API_TOKEN. The token can be either a "
            "Personal Access Token (developer / scripting use) or "
            "a pre-acquired OAuth 2.0 access token; both pass "
            "Authorization: Bearer <token>."
        ),
    ),
    base_url: str = typer.Option(
        "https://api.vanta.com",
        "--base-url",
        help=("Vanta Public API base URL. Override for staging / dev tenants."),
    ),
    max_vendors: int = typer.Option(
        2000,
        "--max-vendors",
        min=1,
        max=100_000,
        help=("Hard cap on vendor enumeration. Default 2000 — covers typical orgs without unbounded pagination."),
    ),
    block_private_ips: bool = SSRF_BLOCK_OPTION,
    output: Path | None = FINDINGS_OUTPUT_OPTION,
    allow_incomplete: bool = ALLOW_INCOMPLETE_OPTION,
) -> None:
    """Collect compliance evidence from a Vanta TPRM workspace (read-only).

    v0.7.9 P0.4 first slice ships ONE evidence source:

    - **Vanta vendor inventory** (NIST 800-53 SR-2 / SR-3 / SR-6 +
      OCC 2013-29 §III.A + FRB SR 13-19 §II + FFIEC IT Handbook
      Outsourcing booklet §II) — every vendor in the operator's
      Vanta workspace gets an INFORMATIONAL inventory finding;
      Vanta-flagged HIGH or CRITICAL risk-tier vendors additionally
      get a MEDIUM ACTIVE finding with OCC §III.A.4 ongoing-
      monitoring mappings calling for operator review.

    Auth: pass the API token via env var (default
    ``VANTA_API_TOKEN``). Vanta supports both Personal Access
    Tokens (developer / scripting use) and OAuth 2.0 access
    tokens (pre-acquired via client-credentials grant). Both pass
    ``Authorization: Bearer <token>``. Recommended scope:
    ``vendors:read`` only — no broader scopes needed for this
    first-slice surface.

    Deferred to subsequent v0.7.9 P0.4 slices:

    - Vanta control test results (/v1/controls + /v1/control-tests)
    - Ongoing-monitoring posture changes (state-diff)
    - OAuth 2.0 client-credentials grant (token exchange + refresh)
    - Webhook event ingestion (push model)

    See `evidentia_collectors.vanta.__init__` for the public-
    surface walkthrough.
    """
    _refuse_wrong_base_url(base_url)

    try:
        from evidentia_collectors.vanta import (
            VantaCollector,
            VantaCollectorError,
        )
    except ImportError as e:
        # Should never fire today (httpx is a base dep) but kept
        # for parity with the per-collector extras pattern in case
        # a future evidentia-collectors[vanta] extra brings in
        # extra deps.
        console.print(
            "[red]Error:[/red] Vanta collector module not importable. "
            "Run [cyan]pip install evidentia-collectors[/cyan]."
        )
        raise typer.Exit(code=1) from e

    api_token = os.environ.get(token_env)
    if not api_token:
        console.print(
            f"[red]Error:[/red] env var [cyan]{printable(token_env)}[/cyan] "
            "is not set or is empty. Set it to your Vanta API "
            "token (Personal Access Token or OAuth access token)."
        )
        raise typer.Exit(code=1)

    try:
        with VantaCollector(
            api_token=api_token,
            base_url=base_url,
            max_vendors=max_vendors,
            block_private_ips=block_private_ips,
        ) as collector:
            findings, manifest = collector.collect_v2()
    except VantaCollectorError as e:
        console.print(f"[red]Vanta collection failed:[/red] {printable(e)}")
        raise typer.Exit(code=1) from e

    _finish(ctx, findings, manifest, output, title=f"Vanta findings ({base_url})", allow_incomplete=allow_incomplete)


@app.command("drata")
def collect_drata(
    ctx: typer.Context,
    token_env: str = typer.Option(
        "DRATA_API_TOKEN",
        "--token-env",
        help=(
            "Name of the env var holding the Drata API token. The "
            "CLI reads from this env var rather than accepting the "
            "token as a flag (per secret-handling protocol). "
            "Defaults to DRATA_API_TOKEN."
        ),
    ),
    base_url: str = typer.Option(
        "https://public-api.drata.com",
        "--base-url",
        help=("Drata Public API base URL. Override for staging / dev tenants."),
    ),
    max_vendors: int = typer.Option(
        2000,
        "--max-vendors",
        min=1,
        max=100_000,
        help=("Hard cap on vendor enumeration. Default 2000 — covers typical orgs without unbounded pagination."),
    ),
    block_private_ips: bool = SSRF_BLOCK_OPTION,
    output: Path | None = FINDINGS_OUTPUT_OPTION,
    allow_incomplete: bool = ALLOW_INCOMPLETE_OPTION,
) -> None:
    """Collect compliance evidence from a Drata workspace (read-only).

    v0.7.9 P0.4 second slice ships ONE evidence source:

    - **Drata vendor inventory** (NIST 800-53 SR-2 / SR-3 / SR-6 +
      OCC 2013-29 §III.A + FRB SR 13-19 §II + FFIEC IT Handbook
      Outsourcing booklet §II) — every vendor in the operator's
      Drata workspace gets an INFORMATIONAL inventory finding;
      Drata-flagged HIGH or CRITICAL risk-level vendors additionally
      get a MEDIUM ACTIVE finding with OCC §III.A.4 ongoing-
      monitoring mappings calling for operator review.

    Auth: pass the API token via env var (default
    ``DRATA_API_TOKEN``). Drata uses Personal API tokens that pass
    ``Authorization: Bearer <token>`` headers. Recommended scope:
    read-only access to the vendor inventory surface.

    Deferred to subsequent v0.7.9 P0.4 slices:

    - Drata control test results
    - Ongoing-monitoring posture changes (state-diff)
    - OAuth 2.0 client-credentials grant
    - Webhook event ingestion (push model)
    """
    _refuse_wrong_base_url(base_url)

    try:
        from evidentia_collectors.drata import (
            DrataCollector,
            DrataCollectorError,
        )
    except ImportError as e:
        console.print(
            "[red]Error:[/red] Drata collector module not importable. "
            "Run [cyan]pip install evidentia-collectors[/cyan]."
        )
        raise typer.Exit(code=1) from e

    api_token = os.environ.get(token_env)
    if not api_token:
        console.print(
            f"[red]Error:[/red] env var [cyan]{printable(token_env)}[/cyan] "
            "is not set or is empty. Set it to your Drata API token."
        )
        raise typer.Exit(code=1)

    try:
        with DrataCollector(
            api_token=api_token,
            base_url=base_url,
            max_vendors=max_vendors,
            block_private_ips=block_private_ips,
        ) as collector:
            findings, manifest = collector.collect_v2()
    except DrataCollectorError as e:
        console.print(f"[red]Drata collection failed:[/red] {printable(e)}")
        raise typer.Exit(code=1) from e

    _finish(ctx, findings, manifest, output, title=f"Drata findings ({base_url})", allow_incomplete=allow_incomplete)


@app.command("bitsight")
def collect_bitsight(
    ctx: typer.Context,
    token_env: str = typer.Option(
        "BITSIGHT_API_TOKEN",
        "--token-env",
        help=(
            "Name of the env var holding the BitSight API token. "
            "Defaults to BITSIGHT_API_TOKEN. The collector wraps "
            "the token in HTTP Basic auth (token:empty-password) "
            "internally; the token never appears in URLs."
        ),
    ),
    base_url: str = typer.Option(
        "https://api.bitsighttech.com",
        "--base-url",
        help="BitSight API base URL.",
    ),
    max_companies: int = typer.Option(
        2000,
        "--max-companies",
        min=1,
        max=100_000,
        help=("Hard cap on portfolio enumeration. Default 2000 — covers typical portfolios."),
    ),
    rating_threshold: int = typer.Option(
        700,
        "--rating-threshold",
        min=250,
        max=900,
        help=(
            "BitSight rating below which to emit a low-rating "
            "finding. Default 700 (BitSight's 'Basic' boundary "
            "between B and C grades). Range 250-900."
        ),
    ),
    block_private_ips: bool = SSRF_BLOCK_OPTION,
    output: Path | None = FINDINGS_OUTPUT_OPTION,
    allow_incomplete: bool = ALLOW_INCOMPLETE_OPTION,
) -> None:
    """Collect compliance evidence from a BitSight portfolio (read-only).

    v0.7.9 P0.4 third slice ships portfolio inventory + per-company
    low-rating flag detection.

    BitSight is a continuous-rating provider; ratings are on a
    250-900 scale (A: 740-900, B: 670-739, C: 600-669, D: 530-599,
    F: <530). The collector emits an INFORMATIONAL finding per
    portfolio company (NIST SR-2 / SR-3 / SR-6 + OCC 2013-29 §III.A
    + FRB SR 13-19 §II + FFIEC IT Handbook Outsourcing booklet §II)
    plus a MEDIUM ACTIVE finding when the rating falls below the
    operator-configured threshold (default 700; RA-3 + CA-7 + OCC
    §III.A.4 + SR 13-19 §II.D).

    Auth: pass the API token via env var (default
    ``BITSIGHT_API_TOKEN``). BitSight uses HTTP Basic with token
    as username and empty password — the collector handles this
    internally.

    Deferred to subsequent v0.7.9 P0.4 slices:

    - Per-company factor scores (Botnet Infections, Spam,
      Patching Cadence, etc.)
    - Historical rating trends (90-day window)
    """
    _refuse_wrong_base_url(base_url)

    try:
        from evidentia_collectors.bitsight import (
            BitSightCollector,
            BitSightCollectorError,
        )
    except ImportError as e:
        console.print(
            "[red]Error:[/red] BitSight collector module not "
            "importable. Run [cyan]pip install evidentia-collectors[/cyan]."
        )
        raise typer.Exit(code=1) from e

    api_token = os.environ.get(token_env)
    if not api_token:
        console.print(
            f"[red]Error:[/red] env var [cyan]{printable(token_env)}[/cyan] "
            "is not set or is empty. Set it to your BitSight API token."
        )
        raise typer.Exit(code=1)

    try:
        with BitSightCollector(
            api_token=api_token,
            base_url=base_url,
            max_companies=max_companies,
            low_rating_threshold=rating_threshold,
            block_private_ips=block_private_ips,
        ) as collector:
            findings, manifest = collector.collect_v2()
    except BitSightCollectorError as e:
        console.print(f"[red]BitSight collection failed:[/red] {printable(e)}")
        raise typer.Exit(code=1) from e

    _finish(ctx, findings, manifest, output, title=f"BitSight findings ({base_url})", allow_incomplete=allow_incomplete)


@app.command("securityscorecard")
def collect_securityscorecard(
    ctx: typer.Context,
    portfolio_id: str | None = typer.Option(
        None,
        "--portfolio-id",
        help=(
            "SSC portfolio identifier. If omitted, the collector "
            "lists portfolios first and pulls from the first "
            "available one."
        ),
    ),
    token_env: str = typer.Option(
        "SECURITYSCORECARD_API_TOKEN",
        "--token-env",
        help=(
            "Name of the env var holding the SSC API token. "
            "Defaults to SECURITYSCORECARD_API_TOKEN. The collector "
            "passes Authorization: Token <value> headers."
        ),
    ),
    base_url: str = typer.Option(
        "https://api.securityscorecard.io",
        "--base-url",
        help="SecurityScorecard API base URL.",
    ),
    max_companies: int = typer.Option(
        2000,
        "--max-companies",
        min=1,
        max=100_000,
        help=("Hard cap on portfolio enumeration. Default 2000 — covers typical portfolios."),
    ),
    score_threshold: int = typer.Option(
        70,
        "--score-threshold",
        min=0,
        max=100,
        help=(
            "SSC score below which to emit a low-score finding. "
            "Default 70 (boundary between C and D grades). "
            "Range 0-100."
        ),
    ),
    block_private_ips: bool = SSRF_BLOCK_OPTION,
    output: Path | None = FINDINGS_OUTPUT_OPTION,
    allow_incomplete: bool = ALLOW_INCOMPLETE_OPTION,
) -> None:
    """Collect compliance evidence from a SecurityScorecard portfolio (read-only).

    v0.7.11 P3 closure of v0.7.9 L-6: PEP-257 single-line summary
    above; v0.7.9 P0.4 fourth slice ships portfolio inventory +
    per-company low-score flag detection. Sister collector to BitSight.

    SSC scores 0-100 with grades A (90+), B (80-89), C (70-79),
    D (60-69), F (<60). The collector emits an INFORMATIONAL
    finding per portfolio company plus a MEDIUM ACTIVE finding
    when the score falls below the operator-configured threshold
    (default 70).

    Auth: pass the API token via env var (default
    ``SECURITYSCORECARD_API_TOKEN``). SSC uses
    ``Authorization: Token <value>`` headers (distinct from
    BitSight's HTTP Basic).

    Deferred to subsequent v0.7.9 P0.4 slices:

    - Per-company factor scores (Application Security, DNS Health,
      Endpoint Security, Hacker Chatter, IP Reputation, Network
      Security, Patching Cadence, Social Engineering, etc.)
    - Historical grade trends
    """
    _refuse_wrong_base_url(base_url)

    try:
        from evidentia_collectors.securityscorecard import (
            SecurityScorecardCollector,
            SecurityScorecardCollectorError,
            SecurityScorecardInvalidPortfolioIdError,
            _validate_portfolio_id_shape,
        )
    except ImportError as e:
        console.print(
            "[red]Error:[/red] SecurityScorecard collector module "
            "not importable. Run "
            "[cyan]pip install evidentia-collectors[/cyan]."
        )
        raise typer.Exit(code=1) from e

    if portfolio_id is not None:
        with wrong_argument(SecurityScorecardInvalidPortfolioIdError, "--portfolio-id"):
            _validate_portfolio_id_shape(portfolio_id)

    api_token = os.environ.get(token_env)
    if not api_token:
        console.print(
            f"[red]Error:[/red] env var [cyan]{printable(token_env)}[/cyan] "
            "is not set or is empty. Set it to your "
            "SecurityScorecard API token."
        )
        raise typer.Exit(code=1)

    try:
        with SecurityScorecardCollector(
            api_token=api_token,
            portfolio_id=portfolio_id,
            base_url=base_url,
            max_companies=max_companies,
            low_score_threshold=score_threshold,
            block_private_ips=block_private_ips,
        ) as collector:
            findings, manifest = collector.collect_v2()
    except SecurityScorecardCollectorError as e:
        console.print(f"[red]SecurityScorecard collection failed:[/red] {printable(e)}")
        raise typer.Exit(code=1) from e

    _finish(
        ctx,
        findings,
        manifest,
        output,
        title=f"SecurityScorecard findings ({base_url})",
        allow_incomplete=allow_incomplete,
    )


# v0.10.1 ─────────────────────────────────────────────────────────────────


@app.command("ocsf")
def collect_ocsf(
    input_source: str = typer.Option(
        ...,
        "--input",
        "-i",
        help=(
            "OCSF JSON source — path to a local file OR an https:// URL. "
            "Accepts either a single OCSF finding or a JSON list."
        ),
    ),
    output: Path | None = typer.Option(
        None,
        "--output",
        "-o",
        help="Where to write the converted SecurityFinding JSON. Without this option only a summary is printed.",
    ),
    url_timeout: float = typer.Option(
        10.0,
        "--url-timeout",
        help="HTTP connect/read timeout in seconds (URL mode only). Default 10s.",
    ),
    url_max_bytes: int = typer.Option(
        50 * 1024 * 1024,
        "--url-max-bytes",
        help="HTTP response body cap in bytes (URL mode only). Default 50 MB.",
    ),
    block_private_ips: bool = typer.Option(
        True,
        "--block-private-ips/--allow-private-ips",
        help=(
            "(URL mode only, v0.10.2 F-V101-L1 close-out) Reject URLs that "
            "resolve to RFC1918 / link-local / loopback / multicast / "
            "reserved ranges before opening the connection. Default True — "
            "closes the SSRF surface that could otherwise expose AWS / "
            "GCP / Azure instance-metadata endpoints (169.254.169.254) or "
            "internal services. Use --allow-private-ips to override for "
            "trusted internal endpoints."
        ),
    ),
) -> None:
    """Ingest OCSF Compliance / Detection Finding JSON (v0.10.1).

    Supports OCSF 1.x Compliance Finding (``class_uid`` 2003 — what
    Evidentia itself emits) and Detection Finding (``class_uid`` 2004
    — what Prowler and AWS Security Hub emit). Trust-boundary aware:
    third-party OCSF input never controls Evidentia-native fields via
    the OCSF ``unmapped`` block. URL mode is HTTPS-only with no
    redirects + size + timeout caps — prefer file mode whenever the
    OCSF output can be written to disk first.
    """
    if input_source.lower().startswith("http://"):
        raise typer.BadParameter("URL mode is HTTPS-only; start the URL with https://.", param_hint="--input")
    is_url = input_source.lower().startswith("https://")
    if is_url:
        web_address(input_source, "--input")

    try:
        from evidentia_collectors.ocsf import (
            OCSFIngestError,
            collect_ocsf_file,
            collect_ocsf_url,
        )
    except ImportError as e:
        console.print(
            "[red]Error:[/red] OCSF ingestion needs the optional ocsf extra. "
            "Run [cyan]pip install 'evidentia-core\\[ocsf]'[/cyan]."
        )
        raise typer.Exit(code=1) from e

    console.print(
        f"[dim]Ingesting OCSF from {'URL' if is_url else 'file'} [bold]{printable(input_source)}[/bold]...[/dim]"
    )

    try:
        if is_url:
            findings = collect_ocsf_url(
                input_source,
                timeout=url_timeout,
                max_bytes=url_max_bytes,
                block_private_ips=block_private_ips,
            )
        else:
            findings = collect_ocsf_file(input_source)
    except OCSFIngestError as e:
        console.print(f"[red]OCSF ingestion failed:[/red] {printable(e)}")
        raise typer.Exit(code=1) from e

    _write_findings(findings, output, title="OCSF ingest")


def _refuse_unknown_cadence(slug: str) -> None:
    from evidentia_core.conmon.calendar import get_cadence

    if get_cadence(slug) is None:
        raise typer.BadParameter(
            f"unknown cadence slug {slug!r}. Run `evidentia conmon list` to see available.",
            param_hint="--cadence-slug",
        )


@app.command("nessus")
def collect_nessus(
    ctx: typer.Context,
    file: Path = typer.Option(
        ...,
        "--file",
        exists=True,
        file_okay=True,
        dir_okay=False,
        readable=True,
        help="Path to a Nessus v2 (.nessus) XML scan export.",
    ),
    cadence_slug: str = typer.Option(
        "fedramp-conmon-scans",
        "--cadence-slug",
        help=(
            "Cadence slug the saved evidence artifact declares via "
            "metadata.cadence_slug (evidentia conmon series reads it). "
            "Must name a registered cadence; run `evidentia conmon list` "
            "to see available."
        ),
    ),
    evidence_store: Path | None = typer.Option(
        None,
        "--evidence-store",
        help=(
            "Evidence store root directory override. Defaults to "
            "EVIDENTIA_EVIDENCE_STORE_DIR, else the platform user-data "
            "directory (evidentia_core.evidence_store.get_evidence_store_dir)."
        ),
    ),
    save_evidence_flag: bool = typer.Option(
        True,
        "--save-evidence/--no-save-evidence",
        help="Persist the scan-report evidence artifact. Default True.",
    ),
    plugin_output_max_chars: int = typer.Option(
        4000,
        "--plugin-output-max-chars",
        min=0,
        help="Cap on plugin_output length embedded in each finding's raw_data. Default 4000.",
    ),
    output: Path | None = FINDINGS_OUTPUT_OPTION,
    allow_incomplete: bool = ALLOW_INCOMPLETE_OPTION,
) -> None:
    """Ingest a Nessus v2 (.nessus) XML scan export (v0.13 V13-05).

    One ``SecurityFinding`` per ``ReportItem`` (host + plugin + port),
    mapped to NIST RA-5 (vulnerability scanning) + SI-2 (flaw
    remediation). Also builds one scan-report ``EvidenceArtifact``,
    saved to the evidence store unless ``--no-save-evidence`` is
    given: so ``evidentia conmon series <slug>`` has something to
    read. No network access: the input is a local file only.

    XML is parsed with ``defusedxml``, refusing entity expansion and
    external references (XXE / billion-laughs) before any element is
    read; input over 50 MB is refused. See ``docs/vuln-scan-collectors.md``
    for the full mapping table + blind spots.
    """
    _refuse_unknown_cadence(cadence_slug)

    try:
        from evidentia_collectors.nessus import NessusIngestError, collect_nessus_file
    except ImportError as e:
        console.print(
            "[red]Error:[/red] Nessus ingestion needs the optional scan extra. "
            "Run [cyan]pip install 'evidentia-collectors\\[scan]'[/cyan]."
        )
        raise typer.Exit(code=1) from e

    console.print(f"[dim]Ingesting Nessus scan from [bold]{printable(file)}[/bold]...[/dim]")

    try:
        findings, manifest, artifact = collect_nessus_file(
            file,
            cadence_slug=cadence_slug,
            plugin_output_max_chars=plugin_output_max_chars,
        )
    except NessusIngestError as e:
        console.print(f"[red]Nessus ingestion failed:[/red] {printable(e)}")
        raise typer.Exit(code=1) from e

    _write_findings(findings, output, title="Nessus scan", manifest=manifest, options=_options(ctx))

    completeness = "complete" if manifest.is_complete else "incomplete"
    if save_evidence_flag:
        from evidentia_core.evidence_store import get_evidence_store_dir, save_evidence

        store_dir = get_evidence_store_dir(evidence_store)
        note(lineage_id=artifact.effective_lineage_id)
        try:
            save_evidence(artifact, evidence_store_dir=evidence_store)
        except (OSError, ValueError) as exc:
            console.print(
                f"[red]Error:[/red] could not save evidence under {printable(store_dir)}: {exc.__class__.__name__}"
            )
            raise typer.Exit(code=1) from exc
        console.print(
            f"[green]Saved evidence[/green] lineage [bold]{printable(artifact.effective_lineage_id)}[/bold] "
            f"to {printable(store_dir)} ({completeness} scan)"
        )
    else:
        nothing_to_record()
        console.print(f"[dim]Evidence not saved (--no-save-evidence). Scan: {completeness}.[/dim]")

    if not manifest.is_complete:
        exit_incomplete(allow_incomplete)


@app.command("greenbone")
def collect_greenbone(
    ctx: typer.Context,
    file: Path = typer.Option(
        ...,
        "--file",
        exists=True,
        file_okay=True,
        dir_okay=False,
        readable=True,
        help="Path to a Greenbone GMP report XML export.",
    ),
    cadence_slug: str = typer.Option(
        "fedramp-conmon-scans",
        "--cadence-slug",
        help=(
            "Cadence slug the saved evidence artifact declares via "
            "metadata.cadence_slug (evidentia conmon series reads it). "
            "Must name a registered cadence; run `evidentia conmon list` "
            "to see available."
        ),
    ),
    evidence_store: Path | None = typer.Option(
        None,
        "--evidence-store",
        help=(
            "Evidence store root directory override. Defaults to "
            "EVIDENTIA_EVIDENCE_STORE_DIR, else the platform user-data "
            "directory (evidentia_core.evidence_store.get_evidence_store_dir)."
        ),
    ),
    save_evidence_flag: bool = typer.Option(
        True,
        "--save-evidence/--no-save-evidence",
        help="Persist the scan-report evidence artifact. Default True.",
    ),
    description_max_chars: int = typer.Option(
        4000,
        "--description-max-chars",
        min=0,
        help="Cap on each finding's description length. Default 4000.",
    ),
    output: Path | None = FINDINGS_OUTPUT_OPTION,
    allow_incomplete: bool = ALLOW_INCOMPLETE_OPTION,
) -> None:
    """Ingest a Greenbone Community Edition GMP report XML export (v0.13 V13-05).

    One ``SecurityFinding`` per ``<result>`` (host + NVT + port), mapped
    to NIST RA-5 (vulnerability scanning) + SI-2 (flaw remediation). Also
    builds one scan-report ``EvidenceArtifact``, saved to the evidence
    store unless ``--no-save-evidence`` is given, so
    ``evidentia conmon series <slug>`` has something to read. No network
    access: the input is a local file only.

    XML is parsed with ``defusedxml``, refusing entity expansion and
    external references (XXE / billion-laughs) before any element is
    read; input over 50 MB is refused. Accepts either the wrapping GMP
    ``<report>`` document or a bare inner ``<report>``. See
    ``docs/vuln-scan-collectors.md`` for the full mapping table + blind
    spots.
    """
    _refuse_unknown_cadence(cadence_slug)

    try:
        from evidentia_collectors.greenbone import GreenboneIngestError, collect_greenbone_file
    except ImportError as e:
        console.print(
            "[red]Error:[/red] Greenbone ingestion needs the optional scan extra. "
            "Run [cyan]pip install 'evidentia-collectors\\[scan]'[/cyan]."
        )
        raise typer.Exit(code=1) from e

    console.print(f"[dim]Ingesting Greenbone scan from [bold]{printable(file)}[/bold]...[/dim]")

    try:
        findings, manifest, artifact = collect_greenbone_file(
            file,
            cadence_slug=cadence_slug,
            description_max_chars=description_max_chars,
        )
    except GreenboneIngestError as e:
        console.print(f"[red]Greenbone ingestion failed:[/red] {printable(e)}")
        raise typer.Exit(code=1) from e

    _write_findings(findings, output, title="Greenbone scan", manifest=manifest, options=_options(ctx))

    completeness = "complete" if manifest.is_complete else "incomplete"
    if save_evidence_flag:
        from evidentia_core.evidence_store import get_evidence_store_dir, save_evidence

        store_dir = get_evidence_store_dir(evidence_store)
        note(lineage_id=artifact.effective_lineage_id)
        try:
            save_evidence(artifact, evidence_store_dir=evidence_store)
        except (OSError, ValueError) as exc:
            console.print(
                f"[red]Error:[/red] could not save evidence under {printable(store_dir)}: {exc.__class__.__name__}"
            )
            raise typer.Exit(code=1) from exc
        console.print(
            f"[green]Saved evidence[/green] lineage [bold]{printable(artifact.effective_lineage_id)}[/bold] "
            f"to {printable(store_dir)} ({completeness} scan)"
        )
    else:
        nothing_to_record()
        console.print(f"[dim]Evidence not saved (--no-save-evidence). Scan: {completeness}.[/dim]")

    if not manifest.is_complete:
        exit_incomplete(allow_incomplete)


@app.command("convert")
def collect_convert(
    input_path: Path = typer.Option(
        ...,
        "--input",
        "-i",
        exists=True,
        file_okay=True,
        dir_okay=False,
        readable=True,
        help=(
            "Path to a JSON file containing a list of SecurityFinding "
            "objects (as produced by any `evidentia collect ...` command)."
        ),
    ),
    format: str = typer.Option(
        "ocsf",
        "--format",
        "-f",
        help=(
            "Output format. Currently only `ocsf` (OCSF Compliance Finding "
            "bundle) is supported; future releases may add more."
        ),
    ),
    output: Path | None = typer.Option(
        None,
        "--output",
        "-o",
        help="Where to write the converted JSON. Default: stdout.",
    ),
) -> None:
    """Convert SecurityFinding JSON to another format (v0.10.1).

    Currently supports OCSF Compliance Finding output — pair with
    `evidentia collect ocsf --input` for full Evidentia ↔ OCSF
    round-trips. Each input finding is converted via
    :func:`evidentia_core.ocsf.finding_to_ocsf` and the resulting list
    of OCSF dicts is serialized as JSON.

    Emits an ``EventAction.COLLECT_OCSF_EMITTED`` audit event after the
    write succeeds.
    """
    if format != "ocsf":
        console.print(f"[red]Unsupported --format[/red] {printable(repr(format))}. v0.10.1 supports only `ocsf`.")
        raise typer.Exit(code=2)

    try:
        from evidentia_core.ocsf import OCSFMappingError, finding_to_ocsf
    except ImportError as e:
        console.print(
            "[red]Error:[/red] OCSF conversion needs the optional ocsf extra. "
            "Run [cyan]pip install 'evidentia-core\\[ocsf]'[/cyan]."
        )
        raise typer.Exit(code=1) from e

    try:
        findings = read_records(input_path, SecurityFinding, "evidentia collect")
    except InputError as exc:
        console.print(f"[red]Error:[/red] {printable(str(exc))}")
        raise typer.Exit(ExitCode.ERROR) from exc
    try:
        ocsf_bundle = [finding_to_ocsf(f) for f in findings]
    except OCSFMappingError as e:
        console.print(f"[red]OCSF conversion failed:[/red] {printable(e)}")
        raise typer.Exit(code=1) from e
    report_incomplete_source(input_path, findings)

    payload = json.dumps(ocsf_bundle, indent=2, default=str)
    if output is not None:
        try:
            # Converted in place, these are still the findings that the run record next to them describes.
            write_findings(output, payload, None, keep_record=output.exists() and output.samefile(input_path))
        except (OSError, OutputError) as exc:
            console.print(f"[red]Error:[/red] {printable(exc)}")
            raise typer.Exit(ExitCode.ERROR) from exc
        console.print(f"[green]Wrote {len(ocsf_bundle)} OCSF Compliance Finding(s) to[/green] {printable(output)}")
    else:
        write_json(payload)

    # Audit emit — replayable record of the conversion (v0.10.1).
    from evidentia_core.audit import (
        EventAction,
        EventCategory,
        EventType,
        get_logger,
    )

    _log = get_logger("evidentia.cli.collect.convert")
    _log.info(
        action=EventAction.COLLECT_OCSF_EMITTED,
        message=(f"Converted {len(ocsf_bundle)} SecurityFinding(s) to OCSF Compliance Finding bundle"),
        category=[EventCategory.CONFIGURATION],
        types=[EventType.INFO],
        evidentia={
            "input": str(input_path),
            "output": str(output) if output else "stdout",
            "count": len(ocsf_bundle),
            "format": format,
        },
    )


# ── rendering ────────────────────────────────────────────────────────────


def _finish(
    ctx: typer.Context,
    findings: Iterable[SecurityFinding],
    manifest: CollectionManifest,
    output: Path | None,
    *,
    title: str,
    allow_incomplete: bool,
) -> None:
    """Write and summarize what a run collected, and exit 4 if it missed something."""
    _write_findings(findings, output, title=title, manifest=manifest, options=_options(ctx))
    if not manifest.is_complete:
        exit_incomplete(allow_incomplete)


def _options(ctx: typer.Context) -> dict[str, str]:
    """Map each parameter of the running command to its option, such as max_users to --max-users.

    A limit is left out when it already has the highest value that its option
    accepts, because nobody can raise it.
    """
    options = {}
    for parameter in ctx.command.params:
        highest = getattr(parameter.type, "max", None)
        if parameter.name and (highest is None or ctx.params.get(parameter.name) != highest):
            options[parameter.name] = parameter.opts[0]
    return options


def _write_findings(
    findings: Iterable[SecurityFinding],
    output: Path | None,
    *,
    title: str,
    manifest: CollectionManifest | None = None,
    options: Mapping[str, str] | None = None,
) -> None:
    findings_list = list(findings)
    payload = [f.model_dump(mode="json") for f in findings_list]

    try:
        if output is not None:
            record = write_findings(output, json.dumps(payload, indent=2), manifest)
            console.print(f"[green]Wrote {len(findings_list)} findings to[/green] {printable(output)}")
            if record is not None:
                console.print(f"[green]Wrote the run record to[/green] {printable(record)}")
            elif manifest is not None:
                typer.echo(f"No run record was written, because {plain(output)} is not a regular file.", err=True)
        elif not findings_list:
            console.print("[yellow]No findings.[/yellow]")

        _render_summary(findings_list, title=title)
    except OutputError as exc:
        # A directory, a missing parent or a full disk: one line, exit 1
        # (v0.13.0 review, probe finding D4).
        console.print(f"[red]Error:[/red] {printable(exc)}")
        raise typer.Exit(ExitCode.ERROR) from exc
    finally:
        # Also after a failed write, when nothing on disk holds the warnings and the reasons.
        if manifest is not None:
            report_warnings(manifest, options or {})
            if not manifest.is_complete:
                report_incomplete(manifest, options or {})


def _render_summary(findings: list[SecurityFinding], *, title: str) -> None:
    total = len(findings)
    by_severity: dict[str, int] = {}
    by_source: dict[str, int] = {}
    for f in findings:
        sev = f.severity.value if hasattr(f.severity, "value") else str(f.severity)
        by_severity[sev] = by_severity.get(sev, 0) + 1
        by_source[f.source_system] = by_source.get(f.source_system, 0) + 1

    table = Table(title=f"{printable(title)} — {total} total")
    table.add_column("Severity", style="cyan")
    table.add_column("Count")
    for sev in ("critical", "high", "medium", "low", "informational"):
        if sev in by_severity:
            table.add_row(sev, str(by_severity[sev]))
    console.print(table)

    if by_source:
        src_table = Table(title="By source", show_header=True)
        src_table.add_column("Source")
        src_table.add_column("Count")
        for src, n in sorted(by_source.items()):
            src_table.add_row(printable(src), str(n))
        console.print(src_table)


class _EntraInputFailure(ValueError):
    """A fixed CLI input error without an operator path or source value."""


def _entra_input_output_distinct(source: Path | None, output: Path | None) -> None:
    if source is None or output is None:
        return
    try:
        if source.resolve() == output.resolve() or (source.exists() and output.exists() and source.samefile(output)):
            raise _EntraInputFailure("input_output_alias")
    except OSError:
        raise _EntraInputFailure("invalid_path") from None


def _read_entra_export(source: Path) -> str:
    limit = 4_194_304
    content = bytearray()
    try:
        if not source.is_file():
            raise _EntraInputFailure("invalid_input_file")
        with source.open("rb") as stream:
            if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
                raise _EntraInputFailure("invalid_input_file")
            while chunk := stream.read(min(65_536, limit + 1 - len(content))):
                content.extend(chunk)
                if len(content) > limit:
                    raise _EntraInputFailure("response_limit")
        return content.decode("utf-8", errors="strict")
    except UnicodeError:
        raise _EntraInputFailure("invalid_utf8") from None
    except OSError:
        raise _EntraInputFailure("invalid_input_file") from None


class _EntraOutput:
    """Reserve one exclusive sibling file before collection and publish atomically."""

    def __init__(self, output: Path | None, source: Path | None) -> None:
        self.output = output
        self.source = source
        self.temporary: Path | None = None
        self.stream: BinaryIO | None = None
        self.source_identity: tuple[int, int] | None = None

    def __enter__(self) -> Self:
        _entra_input_output_distinct(self.source, self.output)
        if self.source is not None:
            info = self.source.stat()
            self.source_identity = (info.st_dev, info.st_ino)
        if self.output is not None:
            if self.output.is_symlink():
                raise OSError("output_symlink_refused")
            if not self.output.parent.is_dir() or (
                self.output.exists() and (not self.output.is_file() or not os.access(self.output, os.W_OK))
            ):
                raise OSError("invalid_output")
            descriptor, name = tempfile.mkstemp(prefix=".evidentia-entra-", suffix=".tmp", dir=self.output.parent)
            self.temporary = Path(name)
            try:
                self.stream = os.fdopen(descriptor, "wb")
            except Exception:
                os.close(descriptor)
                self.temporary.unlink(missing_ok=True)
                raise OSError("output_reservation_failed") from None
        return self

    def publish(self, content: bytes) -> None:
        if self.output is None:
            typer.echo(content, nl=False)
            return
        if self.stream is None or self.temporary is None:
            raise OSError("output_not_reserved")
        _entra_input_output_distinct(self.source, self.output)
        if self.output.is_symlink():
            raise OSError("output_symlink_refused")
        if self.output.exists() and self.source_identity is not None:
            current = self.output.stat()
            if (current.st_dev, current.st_ino) == self.source_identity:
                raise _EntraInputFailure("input_output_alias")
        if self.stream.write(content) != len(content):
            raise OSError("output_write_failed")
        self.stream.flush()
        os.fsync(self.stream.fileno())
        self.stream.close()
        _entra_input_output_distinct(self.source, self.output)
        if self.output.is_symlink():
            raise OSError("output_symlink_refused")
        if self.output.exists() and self.source_identity is not None:
            current = self.output.stat()
            if (current.st_dev, current.st_ino) == self.source_identity:
                raise _EntraInputFailure("input_output_alias")
        with without_earlier_record(self.output):
            os.replace(self.temporary, self.output)
        self.temporary = None

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        traceback: TracebackType | None,
    ) -> None:
        failed = False
        if self.stream is not None and not self.stream.closed:
            try:
                self.stream.close()
            except OSError:
                failed = True
        if self.temporary is not None:
            try:
                self.temporary.unlink(missing_ok=True)
            except OSError:
                failed = True
        if failed and exc is None:
            raise OSError("output_cleanup_failed")


def _entra_integer(value: str) -> int:
    if len(value) > 5 or re.fullmatch(r"[0-9]+", value) is None:
        raise _EntraInputFailure("invalid_field")
    return int(value)


def _entra_raisable(request: EntraM365CollectRequest, result: EntraM365CollectResult) -> list[str]:
    """Return the options whose limit stopped the run and can still be raised."""
    from evidentia_collectors.entra_m365._contracts import RUN_ITEM_LIMIT

    met = {diagnostic.code for capability in result.capabilities for diagnostic in capability.diagnostics}
    # The fixed limit of a whole run leaves the same code as --max-items, and no option raises that one.
    run_limit_met = sum(capability.scanned for capability in result.capabilities) >= RUN_ITEM_LIMIT
    options = []
    if "item_limit" in met and request.max_items < 10_000 and not run_limit_met:
        options.append("--max-items")
    if "page_limit" in met and request.max_pages < 100:
        options.append("--max-pages")
    return options


@app.command("entra-m365")
def entra_m365(
    tenant_label: str = typer.Option(..., "--tenant-label", help="Nonsecret operator alias, not a verified tenant ID."),
    capability: list[str] | None = typer.Option(
        None, "--capability", help="Repeat a named capability; omitted means all nine."
    ),
    lookback_days: str = typer.Option(
        "30", "--lookback-days", metavar="INTEGER", help="Event window in days, 1 through 30."
    ),
    max_items: str = typer.Option(
        "10000", "--max-items", metavar="INTEGER", help="Per-capability source limit, 1 through 10000."
    ),
    max_pages: str = typer.Option(
        "100", "--max-pages", metavar="INTEGER", help="Per-capability page limit, 1 through 100."
    ),
    dlp_export: Path | None = typer.Option(None, "--dlp-export", help="Local UTF-8 JSON export, at most 4 MiB."),
    dlp_format: str | None = typer.Option(None, "--dlp-format", help="evidentia-dlp-v1 or scubagear-provider-v1."),
    output: Path | None = typer.Option(
        None, "--output", "-o", help="Atomically write full result JSON; omitted means stdout."
    ),
    allow_incomplete: bool = ALLOW_INCOMPLETE_OPTION,
) -> None:
    """Collect Entra/M365 observations with explicit completeness and provenance.

    Graph reads use ENTRA_M365_ACCESS_TOKEN. ENTRA_M365_AUTH_MODE declares
    application (default) or delegated access. Retention labels instead use
    ENTRA_M365_RETENTION_ACCESS_TOKEN with delegated access. Tokens are
    pre-minted; this command never acquires or refreshes them. DLP-only
    ingestion requires neither token. A tenant label does not verify identity.
    """
    try:
        from evidentia_collectors.entra_m365 import (
            EntraM365Collector,
            EntraM365CollectRequest,
            EntraM365CollectResult,
            EntraM365InputError,
        )
        from pydantic import ValidationError
    except ModuleNotFoundError as error:
        message = (
            "Entra/M365 collection is not installed."
            if error.name in {"evidentia_collectors", "evidentia_collectors.entra_m365"}
            else "Entra/M365 collection could not be loaded."
        )
        typer.echo(message, err=True)
        raise typer.Exit(1) from None
    except Exception:
        typer.echo("Entra/M365 collection could not be loaded.", err=True)
        raise typer.Exit(1) from None
    try:
        _entra_input_output_distinct(dlp_export, output)
        fields: dict[str, object] = {
            "tenant_label": tenant_label,
            "lookback_days": _entra_integer(lookback_days),
            "max_items": _entra_integer(max_items),
            "max_pages": _entra_integer(max_pages),
        }
        if capability is not None:
            fields["capabilities"] = capability
        if dlp_export is not None:
            fields["dlp_content"] = _read_entra_export(dlp_export)
        if dlp_format is not None:
            fields["dlp_format"] = dlp_format
        try:
            request = EntraM365CollectRequest.model_validate(fields)
        except ValidationError:
            raise _EntraInputFailure("invalid_field") from None
        with _EntraOutput(output, dlp_export) as destination, EntraM365Collector() as collector:
            result = EntraM365CollectResult.model_validate_json(
                collector.collect_v2(request).model_dump_json(warnings="error")
            )
            content = (result.model_dump_json(indent=2, warnings="error") + "\n").encode("utf-8")
            destination.publish(content)
    except NewerFormatError:
        raise
    except (_EntraInputFailure, EntraM365InputError):
        typer.echo("Invalid Entra/M365 collection input.", err=True)
        raise typer.Exit(2) from None
    except Exception:
        typer.echo("Entra/M365 collection or result output failed.", err=True)
        raise typer.Exit(1) from None
    if result.status != "complete":
        say_incomplete("; ".join(result.manifest.errors))
        say_raisable(_entra_raisable(request, result))
        typer.echo("Inspect the capability diagnostics in the result.", err=True)
        exit_incomplete(allow_incomplete)


@app.command("retention")
def collect_retention(
    request_file: str = typer.Option(
        ...,
        "--request-file",
        metavar="PATH",
        help="Named regular JSON request file, at most 65536 bytes; stdin is not accepted.",
    ),
    output: str | None = typer.Option(
        None, "--output", metavar="PATH", help="Atomically write full result JSON; omitted means stdout."
    ),
    allow_incomplete: bool = ALLOW_INCOMPLETE_OPTION,
) -> None:
    """Read retention configuration for explicitly selected storage resources.

    S3 uses AWS_ACCESS_KEY_ID, AWS_SECRET_ACCESS_KEY and optional AWS_SESSION_TOKEN.
    Azure uses STORAGE_RETENTION_AZURE_ACCESS_TOKEN.
    GCS uses STORAGE_RETENTION_GCS_ACCESS_TOKEN.
    Tokens must already exist; this command never acquires or refreshes them.
    Observations describe configuration, not object enforcement or compliance.
    """
    try:
        from evidentia_collectors.retention._contracts import (
            StorageRetentionCollectResult,
            StorageRetentionInputError,
            parse_request,
        )
        from evidentia_collectors.retention.collector import StorageRetentionCollector

        from ._retention_io import InputFailure, OutputFailure, ReservedOutput, read_request_file
    except ModuleNotFoundError as error:
        missing = error.name in {"evidentia_collectors", "evidentia_collectors.retention"}
        typer.echo(
            "Storage retention collection is not installed."
            if missing
            else "Storage retention collection could not be loaded.",
            err=True,
        )
        raise typer.Exit(1) from None
    except Exception:
        typer.echo("Storage retention collection could not be loaded.", err=True)
        raise typer.Exit(1) from None
    try:
        source = read_request_file(Path(request_file))
        request = parse_request(source.content)
        original = request.model_dump(mode="json")
    except (InputFailure, StorageRetentionInputError):
        typer.echo("Invalid storage retention request.", err=True)
        raise typer.Exit(2) from None
    except Exception:
        typer.echo("Invalid storage retention request.", err=True)
        raise typer.Exit(2) from None
    try:
        with ReservedOutput(source, Path(output) if output is not None else None) as destination:
            with StorageRetentionCollector() as collector:
                observed = collector.collect_v2(request)
            if type(observed) is not StorageRetentionCollectResult:
                raise ValueError("invalid_result")
            result = StorageRetentionCollectResult.model_validate_json(observed.model_dump_json(warnings="error"))
            echoed = {
                "provider": result.provider,
                "scope_label": result.scope_label,
                "targets": [item.target.model_dump(mode="json") for item in result.resources],
            }
            if echoed != original:
                raise ValueError("result_request_mismatch")
            content = (result.model_dump_json(warnings="error") + "\n").encode("utf-8")
            destination.publish(content)
    except InputFailure:
        typer.echo("Invalid storage retention request.", err=True)
        raise typer.Exit(2) from None
    except OutputFailure:
        typer.echo("Storage retention output failed.", err=True)
        raise typer.Exit(1) from None
    except ModuleNotFoundError as error:
        missing = original["provider"] == "s3" and error.name in {"botocore", "defusedxml"}
        typer.echo(
            "Storage retention S3 support is not installed; install evidentia-collectors[retention]."
            if missing
            else "Storage retention collection failed.",
            err=True,
        )
        raise typer.Exit(1) from None
    except Exception:
        typer.echo("Storage retention collection or result output failed.", err=True)
        raise typer.Exit(1) from None
    if result.status != "complete":
        say_incomplete("; ".join(result.manifest.errors))
        typer.echo("Inspect the resource and component diagnostics in the result.", err=True)
        exit_incomplete(allow_incomplete)


@app.command("enterprise-retention")
def collect_enterprise_retention(
    request_file: str = typer.Option(
        ...,
        "--request-file",
        metavar="PATH",
        help="Named regular JSON request file, at most 65536 bytes; stdin is not accepted.",
    ),
    output: str | None = typer.Option(
        None, "--output", metavar="PATH", help="Atomically write full result JSON; omitted means stdout."
    ),
    allow_incomplete: bool = ALLOW_INCOMPLETE_OPTION,
) -> None:
    """Read configuration for explicitly selected enterprise resources.

    EVIDENTIA_ENTERPRISE_RETENTION_PROFILES_FILE selects the trusted profile
    registry. The requested profile must permit local CLI collection.
    Credentials must already exist; this command never acquires or refreshes
    them. Observations describe configuration, not record coverage or deletion.
    """
    try:
        from evidentia_collectors.enterprise_retention._contracts import (
            EnterpriseRetentionCollectResult,
            EnterpriseRetentionInputError,
            parse_request,
        )
        from evidentia_collectors.enterprise_retention._profiles import (
            ProfileRegistry,
            ProfileUnavailable,
            authorize_cli_profile,
            load_profile_registry,
        )
        from evidentia_collectors.enterprise_retention.collector import EnterpriseRetentionCollector

        from ._retention_io import InputFailure, OutputFailure, ReservedOutput, read_request_file
    except ModuleNotFoundError as error:
        missing = error.name in {"evidentia_collectors", "evidentia_collectors.enterprise_retention"}
        typer.echo(
            "Enterprise retention collection is not installed."
            if missing
            else "Enterprise retention collection could not be loaded.",
            err=True,
        )
        raise typer.Exit(1) from None
    except Exception:
        typer.echo("Enterprise retention collection could not be loaded.", err=True)
        raise typer.Exit(1) from None
    try:
        source = read_request_file(Path(request_file))
        request = parse_request(source.content)
        original = request.model_dump(mode="python", warnings="error")
    except (InputFailure, EnterpriseRetentionInputError):
        typer.echo("Invalid enterprise retention request.", err=True)
        raise typer.Exit(2) from None
    except Exception:
        typer.echo("Invalid enterprise retention request.", err=True)
        raise typer.Exit(2) from None
    try:
        profile_file = os.environ.get("EVIDENTIA_ENTERPRISE_RETENTION_PROFILES_FILE")
        registry = load_profile_registry(Path(profile_file)) if profile_file else ProfileRegistry()
        profile = authorize_cli_profile(registry, provider=request.root.provider, alias=request.root.profile_alias)
    except NewerFormatError:
        raise
    except ProfileUnavailable:
        typer.echo("The selected collection profile is unavailable.", err=True)
        raise typer.Exit(77) from None
    except Exception:
        typer.echo("Enterprise retention profile configuration could not be loaded.", err=True)
        raise typer.Exit(1) from None
    if output is not None and profile_file and Path(output).resolve() == Path(profile_file).resolve():
        # The trusted profile registry is an input; it must never be the
        # output (v0.13.0 review, probe finding D1).
        typer.echo("The output path must not be the enterprise retention profile registry.", err=True)
        raise typer.Exit(2)
    try:
        with ReservedOutput(source, Path(output) if output is not None else None) as destination:
            with EnterpriseRetentionCollector(profile=profile) as collector:
                observed = collector.collect_v2(request)
            if type(observed) is not EnterpriseRetentionCollectResult:
                raise ValueError("invalid_result")
            content = observed.publication_bytes()
            result = EnterpriseRetentionCollectResult.model_validate_json(content)
            echoed = {
                "provider": result.root.provider,
                "profile_alias": result.root.profile_alias,
                "scope_label": result.root.scope_label,
                "targets": [item.target.model_dump(mode="python") for item in result.root.resources],
            }
            if echoed != original:
                raise ValueError("result_request_mismatch")
            destination.publish(content)
    except InputFailure:
        typer.echo("Invalid enterprise retention request.", err=True)
        raise typer.Exit(2) from None
    except OutputFailure:
        typer.echo("Enterprise retention output failed.", err=True)
        raise typer.Exit(1) from None
    except Exception:
        typer.echo("Enterprise retention collection or result output failed.", err=True)
        raise typer.Exit(1) from None
    if result.root.status != "complete":
        diagnosed = (result.root, *result.root.resources, *result.root.source_reads)
        codes = dict.fromkeys(diagnostic.code for item in diagnosed for diagnostic in item.diagnostics)
        say_incomplete("; ".join(codes) or result.root.status)
        typer.echo("Inspect the resource and source-read diagnostics in the result.", err=True)
        exit_incomplete(allow_incomplete)


@app.command("registry")
def collect_registry(
    registry: str = typer.Option(
        ..., "--registry", metavar="SELECTOR", help="Registry selector; must match the request file."
    ),
    request_file: str = typer.Option(
        ...,
        "--request-file",
        metavar="PATH",
        help="Named regular JSON request file, at most 65536 bytes; stdin is not accepted.",
    ),
    output: str | None = typer.Option(
        None, "--output", metavar="PATH", help="Atomically write full result JSON; omitted means stdout."
    ),
    allow_incomplete: bool = ALLOW_INCOMPLETE_OPTION,
) -> None:
    """Look up one selected public registry identity with explicit source limits.

    The request selects a typed target. Credentials are configured separately;
    snapshots are dated and SSL Labs remains live-disabled. No request can
    change transport, trust, source paths or collection bounds.

    Exit 4 means that the result does not settle the lookup: it is partial,
    unavailable, ambiguous, stale, or of unknown freshness.
    """
    try:
        from evidentia_collectors.registries import RegistryCollector, RegistryInputError, RegistryLookupResult
        from evidentia_collectors.registries._contracts import parse_request, result_bytes

        from ._retention_io import InputFailure, OutputFailure, ReservedOutput, read_request_file
    except ModuleNotFoundError as error:
        missing = error.name in {"evidentia_collectors", "evidentia_collectors.registries"}
        typer.echo(
            "Registry collection is not installed." if missing else "Registry collection could not be loaded.", err=True
        )
        raise typer.Exit(1) from None
    except Exception:
        typer.echo("Registry collection could not be loaded.", err=True)
        raise typer.Exit(1) from None
    try:
        source = read_request_file(Path(request_file))
        selected = parse_request(source.content)
        if selected.root.registry != registry:
            raise RegistryInputError()
        original = selected.model_dump(mode="python", warnings="error")
    except Exception:
        typer.echo("Invalid registry request or selector disagreement.", err=True)
        raise typer.Exit(2) from None
    try:
        with ReservedOutput(source, Path(output) if output is not None else None) as destination:
            with RegistryCollector() as collector:
                observed = collector.collect_v2(selected)
            if type(observed) is not RegistryLookupResult:
                raise ValueError("invalid_result")
            content = result_bytes(observed)
            result = RegistryLookupResult.model_validate_json(content)
            if result.request.model_dump(mode="python", warnings="error") != original:
                raise ValueError("result_request_mismatch")
            destination.publish(content)
    except InputFailure:
        typer.echo("Invalid registry request.", err=True)
        raise typer.Exit(2) from None
    except OutputFailure:
        typer.echo("Registry output failed.", err=True)
        raise typer.Exit(1) from None
    except Exception:
        typer.echo("Registry collection or result output failed.", err=True)
        raise typer.Exit(1) from None
    unsettled = [
        f"{name}:{value}"
        for name, value, settled in (
            ("lookup_outcome", result.lookup_outcome, {"found", "not_found"}),
            ("collection_status", result.collection_status, {"complete"}),
            ("freshness", result.freshness, {"current_observation", "dated_snapshot"}),
        )
        if value not in settled
    ]
    if unsettled:
        say_incomplete("; ".join([*unsettled, *result.manifest.errors]))
        typer.echo("Inspect the result's outcome, collection scope, freshness and diagnostics.", err=True)
        exit_incomplete(allow_incomplete)


@app.command("incident-clock")
def collect_incident_clock(
    provider: str = typer.Option(
        ..., "--provider", metavar="SELECTOR", help="Provider selector; must match the request file."
    ),
    request_file: str = typer.Option(
        ...,
        "--request-file",
        metavar="PATH",
        help="Named regular JSON request file, at most 16384 bytes; stdin is not accepted.",
    ),
    profiles_file: str | None = typer.Option(
        None,
        "--profiles-file",
        metavar="PATH",
        help="Trusted local profile store; otherwise use EVIDENTIA_INCIDENT_CLOCK_PROFILES_FILE.",
    ),
    output: str | None = typer.Option(
        None, "--output", metavar="PATH", help="Atomically write full result JSON; omitted means stdout."
    ),
    allow_incomplete: bool = ALLOW_INCOMPLETE_OPTION,
) -> None:
    """Observe one authorized incident workflow and its exact elapsed time.

    The request selects a profile, clock and record. A trusted profile defines
    event meaning and provider scope. Complete observations may contain an
    unresolved or reversed clock; source limitations remain in the full result.
    """
    try:
        from importlib import import_module
        from importlib.util import find_spec

        from evidentia_collectors.incident_clock import IncidentClockCollector, IncidentClockResult, IncidentInputError
        from evidentia_collectors.incident_clock._contracts import parse_request, request_identity, result_bytes
        from evidentia_collectors.incident_clock._parsing import PROFILE_BYTE_LIMIT, parse_strict_json
        from evidentia_collectors.incident_clock._profiles import (
            ProfileStore,
            ProfileUnavailable,
            authorize_cli_selection,
        )

        from ._incident_clock_io import (
            InputFailure,
            OutputFailure,
            ReservedOutput,
            read_profile_file,
            read_request_file,
        )

        for installed_provider in ("jira", "servicenow", "pagerduty"):
            adapter = import_module("evidentia_collectors.incident_clock." + installed_provider)
            if not callable(getattr(adapter, "collect", None)):
                raise ImportError("invalid_provider_export")
    except ModuleNotFoundError as error:
        missing = False
        if error.name in {"evidentia_collectors", "evidentia_collectors.incident_clock"}:
            try:
                missing = find_spec(error.name) is None
            except Exception:
                missing = False
        typer.echo(
            "Incident clock collection is not installed."
            if missing
            else "Incident clock collection could not be loaded.",
            err=True,
        )
        raise typer.Exit(1) from None
    except Exception:
        typer.echo("Incident clock collection could not be loaded.", err=True)
        raise typer.Exit(1) from None
    try:
        source = read_request_file(Path(request_file))
        selected = parse_request(source.content)
        if selected.provider != provider:
            raise IncidentInputError()
        expected = request_identity(selected)
    except Exception:
        typer.echo("Invalid incident clock request or selector disagreement.", err=True)
        raise typer.Exit(2) from None
    try:
        location = (
            profiles_file if profiles_file is not None else os.environ.get("EVIDENTIA_INCIDENT_CLOCK_PROFILES_FILE")
        )
        if not location:
            raise ProfileUnavailable()
        profile_source = read_profile_file(Path(location))
        store = ProfileStore(parse_strict_json(profile_source.content, max_bytes=PROFILE_BYTE_LIMIT))
        selection = authorize_cli_selection(store, selected)
    except NewerFormatError:
        raise
    except Exception:
        typer.echo("The selected collection profile is unavailable.", err=True)
        raise typer.Exit(77) from None
    try:
        with ReservedOutput(
            source, Path(output) if output is not None else None, protected_inputs=(profile_source,)
        ) as destination:
            with IncidentClockCollector(selection) as collector:
                observed = collector.collect_v2(selected)
            if type(observed) is not IncidentClockResult or request_identity(observed.request) != expected:
                raise ValueError("invalid_result")
            content = result_bytes(observed)
            complete = observed.source_state == "complete"
            destination.publish(content)
    except InputFailure:
        typer.echo("Invalid incident clock input or output alias.", err=True)
        raise typer.Exit(2) from None
    except OutputFailure:
        typer.echo("Incident clock output failed.", err=True)
        raise typer.Exit(1) from None
    except Exception:
        typer.echo("Incident clock collection or result output failed.", err=True)
        raise typer.Exit(1) from None
    if not complete:
        say_incomplete("; ".join(observed.manifest.errors))
        typer.echo("Inspect the result's source completeness and diagnostics.", err=True)
        exit_incomplete(allow_incomplete)


@app.command("scap")
def collect_scap(
    source: Path = typer.Option(..., "--file", metavar="PATH", help="Local SCAP XML results file."),
    source_profile: str = typer.Option(
        ..., "--source-profile", metavar="PROFILE", help="Explicit XCCDF or OVAL source profile."
    ),
    assessment_index: int = typer.Option(
        ..., "--assessment-index", metavar="INDEX", help="Zero-based source assessment occurrence."
    ),
    cadence_slug: str | None = typer.Option(None, "--cadence-slug", help="Optional existing cadence identifier."),
    completion_assertion: Path | None = typer.Option(
        None, "--completion-assertion", metavar="PATH", help="Optional bounded OVAL completion assertion JSON file."
    ),
    asserted_by: str | None = typer.Option(
        None, "--asserted-by", help="Caller label required with a completion assertion."
    ),
    output: Path | None = typer.Option(
        None, "--output", metavar="PATH", help="Write prepared JSON to a local file; omitted means stdout."
    ),
    output_view: str = typer.Option("result", "--output-view", help="Output result or artifact JSON."),
    allow_incomplete: bool = ALLOW_INCOMPLETE_OPTION,
) -> None:
    """Import one local SCAP results document with explicit profile selection.

    An assessment without a single evaluated outcome is published too, but the
    command then exits 4, or 0 with --allow-incomplete.
    """
    try:
        from ._scap_io import run_scap
    except Exception:
        typer.echo("SCAP collection could not be loaded.", err=True)
        raise typer.Exit(1) from None
    missing = run_scap(
        source=source,
        source_profile=source_profile,
        assessment_index=assessment_index,
        cadence_slug=cadence_slug,
        completion_assertion=completion_assertion,
        asserted_by=asserted_by,
        output=output,
        output_view=output_view,
    )
    if missing:
        say_incomplete("; ".join(missing))
        exit_incomplete(allow_incomplete)


@app.command("release-cadence")
def collect_release_cadence(
    owner: str = typer.Option(..., "--owner", help="Public GitHub repository owner."),
    repository: str = typer.Option(..., "--repository", help="Repository name, without the owner."),
    channel: str = typer.Option(..., "--channel", help="full_releases or all_published."),
    persist: bool = typer.Option(False, "--persist", help="Explicitly save verified local release records."),
    evidence_store: Path | None = typer.Option(None, "--evidence-store", help="Operator-owned local evidence base."),
    allow_incomplete: bool = ALLOW_INCOMPLETE_OPTION,
) -> None:
    """Observe upstream releases; publication is not evidence of patch installation."""
    try:
        clock = _start_invocation()
    except Exception:
        typer.echo("The release operation failed.", err=True)
        raise typer.Exit(1) from None
    try:
        from evidentia.cli._release_cadence_io import run_release_cadence
    except Exception:
        typer.echo("Release support failed.", err=True)
        raise typer.Exit(1) from None
    run_release_cadence(
        _clock=clock,
        owner=owner,
        repository=repository,
        channel=channel,
        persist=persist,
        evidence_store=evidence_store,
        allow_incomplete=allow_incomplete,
    )
