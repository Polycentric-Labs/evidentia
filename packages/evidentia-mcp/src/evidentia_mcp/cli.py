"""``evidentia mcp`` Typer subcommand group (v0.8.0 P0.3 + v0.8.1 P3.1 + v0.8.2 F-V81-S1).

Wires two CLI verbs:

- ``evidentia mcp serve --transport <stdio|sse|http> [--host ...] [--port ...] [--allow-root <path>]``
  — run the MCP server. v0.8.0 shipped stdio only; v0.8.1 P3.1
  adds HTTP (streamable-http) + SSE (server-sent events)
  transports for non-local MCP clients (browser-based agents,
  remote workers, multi-tenant deployments). v0.8.2 F-V81-S1
  adds ``--allow-root`` to gate file-path tool inputs against
  an operator-configured bound directory.
- ``evidentia mcp doctor`` — health check. Verifies the MCP
  SDK imports cleanly + that the bundled catalog registry
  loads + that the MCP server can be constructed without
  errors. Useful for shaking out missing-dep issues post-
  install.

The server lifecycle stays in :mod:`evidentia_mcp.server`;
this module is purely the user-facing CLI shim.

NETWORK-TRANSPORT TRUST MODEL (v0.8.2 F-V81-S1):
HTTP + SSE transports expose the server to non-local MCP
clients. Operators SHOULD pass ``--allow-root <path>`` so
file-path tool inputs (e.g., ``gap_analyze``'s
``inventory_path``) are gated against the bound directory
via ``evidentia_core.security.paths.validate_within``. The
canonical deployment pattern for non-loopback HTTP/SSE
is a loopback bind behind an authenticated reverse proxy
that binds each caller to its permitted identity, with
``--allow-root`` bounding file-path tool inputs.
"""

from __future__ import annotations

from enum import Enum
from pathlib import Path

import typer
from evidentia_core.audit import note, nothing_to_record
from evidentia_core.exit_codes import ExitCode, most_important


class _Transport(str, Enum):
    """v0.8.1 P3.1: explicit transport selection."""

    STDIO = "stdio"
    SSE = "sse"
    HTTP = "http"


app = typer.Typer(
    name="mcp",
    help=(
        "Model Context Protocol (MCP) server. Exposes Evidentia "
        "to MCP-aware AI clients (Claude Desktop, Claude Code, "
        "ChatGPT Desktop, custom MCP clients) via stdio (default), "
        "HTTP, or SSE."
    ),
    no_args_is_help=True,
)


@app.command("serve")
def serve(
    transport: _Transport = typer.Option(
        _Transport.STDIO,
        "--transport",
        "-t",
        help=(
            "Transport selection. ``stdio`` (default) is the "
            "canonical MCP transport — used by Claude Desktop, "
            "Claude Code, etc. ``sse`` (server-sent events) "
            "and ``http`` (streamable-http) are the non-local "
            "transports for browser-based agents and remote "
            "MCP clients (v0.8.1 P3.1)."
        ),
    ),
    host: str = typer.Option(
        "127.0.0.1",
        "--host",
        help=(
            "Bind address for HTTP / SSE transports. Default "
            "``127.0.0.1`` (loopback only). Use ``0.0.0.0`` to "
            "bind all interfaces. Requires an authenticated reverse proxy; "
            "set --allow-root to bound file-path tool inputs."
        ),
    ),
    port: int = typer.Option(
        8765,
        "--port",
        "-p",
        help=(
            "Bind port for HTTP / SSE transports. Default 8765 "
            "(arbitrary unprivileged port; chosen to avoid "
            "collisions with `evidentia serve`'s default 8000)."
        ),
    ),
    # Backward-compat: accept the v0.8.0 --stdio/--no-stdio shape
    # so existing operators don't break post-upgrade.
    stdio: bool = typer.Option(
        True,
        "--stdio/--no-stdio",
        help=(
            "Kept for scripts from v0.8.0; ``--transport`` replaces it. "
            "``--stdio`` changes nothing. ``--no-stdio`` exits with code 2 "
            "unless ``--transport`` selects ``sse`` or ``http``."
        ),
    ),
    # v0.8.2 F-V81-S1: file-path tool input gating.
    allow_root: Path | None = typer.Option(
        None,
        "--allow-root",
        help=(
            "Bound directory for file-path tool inputs (v0.8.2 "
            "F-V81-S1). When set, ``gap_analyze`` + ``gap_diff`` "
            "validate their path inputs against this root via "
            "``evidentia_core.security.paths.validate_within``. "
            "Out-of-root paths return an MCP tool error with generic SDK text. Strongly "
            "RECOMMENDED for non-loopback HTTP / SSE deployments. "
            "When unset, file-path tools accept any path the "
            "server's UID can read (preserves v0.8.1 behavior; "
            "appropriate for stdio + loopback HTTP/SSE)."
        ),
    ),
    cimd_registry_path: Path | None = typer.Option(
        None,
        "--cimd-registry",
        exists=True,
        file_okay=True,
        dir_okay=False,
        readable=True,
        help=(
            "v0.8.5 P4: path to a CIMD (Client ID Metadata "
            "Document) registry JSON file. When set, the server "
            "loads + attaches the registry; per-client scope-"
            "gating logic (v0.8.6 P1) consults it via "
            "``server.evidentia_cimd``. Pair with "
            "``--default-client-id`` for stdio. Optional. See "
            "``evidentia_mcp.cimd`` for the file format."
        ),
    ),
    default_client_id: str | None = typer.Option(
        None,
        "--default-client-id",
        help=(
            "Fallback client_id when request metadata is missing, null or an empty string. "
            "A request _meta.client_id takes precedence on every transport, including stdio. "
            "Malformed non-string identities are denied. Use a slug in the CIMD registry. "
            "CIMD is a scope policy, not authentication; network callers need transport "
            "authentication bound to their permitted identity."
        ),
    ),
) -> None:
    """Run the MCP server (blocks until the client disconnects)."""
    # Backward-compat: --no-stdio was the v0.8.0 way to surface
    # "I want a non-stdio transport". Surface a helpful error
    # pointing at the new flag.
    if not stdio and transport == _Transport.STDIO:
        typer.echo(
            "The v0.8.0 ``--no-stdio`` flag is replaced by "
            "``--transport sse`` or ``--transport http`` in "
            "v0.8.1. The ``--stdio/--no-stdio`` shape is "
            "retained for back-compat but does nothing on its "
            "own — pass ``--transport`` to select a non-stdio "
            "transport.",
            err=True,
        )
        raise typer.Exit(code=2)

    # Import lazily so `evidentia mcp doctor` works even when the
    # MCP SDK has a transient init issue (the doctor command
    # tells the operator what's wrong).
    from evidentia_mcp.cimd import CIMDRegistry
    from evidentia_mcp.server import (
        build_server,
        run_http,
        run_sse,
        run_stdio,
    )

    # v0.8.5 P4: load CIMD registry if requested.
    cimd_registry: CIMDRegistry | None = None
    if cimd_registry_path is not None:
        try:
            cimd_registry = CIMDRegistry.from_file(cimd_registry_path)
        except (ValueError, FileNotFoundError) as exc:
            typer.echo(
                f"Error loading --cimd-registry at {cimd_registry_path}: {exc}",
                err=True,
            )
            raise typer.Exit(code=2) from exc
        typer.echo(
            f"Loaded CIMD registry from {cimd_registry_path}: {len(cimd_registry.clients)} client(s) registered.",
            err=True,
        )

    # A configured fallback only applies when a registry enforces scopes.
    # Stdio clients without a fallback must provide identity metadata per request.
    if default_client_id is not None and cimd_registry is None:
        typer.echo(
            "WARNING: --default-client-id set without --cimd-registry. Flag is ignored (no scope to enforce against).",
            err=True,
        )
    if cimd_registry is not None and default_client_id is None and transport == _Transport.STDIO:
        typer.echo(
            "WARNING: --cimd-registry set without "
            "--default-client-id on stdio transport. Calls without "
            "a permitted request _meta.client_id will be denied. "
            "Set --default-client-id if the client does not send identity metadata.",
            err=True,
        )

    # v0.8.2 F-V81-S1: extra warning when binding non-loopback
    # WITHOUT --allow-root. Pairs with the existing reverse-proxy
    # auth warning to surface BOTH defenses to operators.
    def _warn_non_loopback(transport_name: str) -> None:
        typer.echo(
            f"WARNING: binding {transport_name} to non-loopback "
            f"{host}. Front with an authenticated reverse proxy "
            f"that binds each caller to its permitted identity.",
            err=True,
        )
        if allow_root is None:
            typer.echo(
                "WARNING: --allow-root not set on a non-loopback "
                "bind. File-path tool inputs (gap_analyze, "
                "gap_diff) will accept any path the server's UID "
                "can read. STRONGLY RECOMMENDED to set "
                "--allow-root <path> for v0.8.2 F-V81-S1 gating.",
                err=True,
            )

    if transport == _Transport.STDIO:
        run_stdio(
            allow_root=allow_root,
            cimd_registry=cimd_registry,
            default_client_id=default_client_id,
        )
    elif transport == _Transport.SSE:
        # SSE transport — the legacy MCP HTTP transport. Some
        # older MCP clients still expect this.
        if host != "127.0.0.1":
            _warn_non_loopback("SSE")
        run_sse(
            host=host,
            port=port,
            allow_root=allow_root,
            cimd_registry=cimd_registry,
            default_client_id=default_client_id,
        )
    elif transport == _Transport.HTTP:
        # Streamable-http transport — the modern MCP HTTP
        # transport supporting bi-directional streaming.
        if host != "127.0.0.1":
            _warn_non_loopback("HTTP")
        run_http(
            host=host,
            port=port,
            allow_root=allow_root,
            cimd_registry=cimd_registry,
            default_client_id=default_client_id,
        )
    else:  # pragma: no cover — exhaustive Enum
        typer.echo(f"Unknown transport: {transport}", err=True)
        raise typer.Exit(code=2)
    # `build_server` import included for symmetry; prevents the
    # lazy-import linter complaining that it's unused.
    _ = build_server


@app.command("doctor")
def doctor() -> None:
    """Validate the MCP server is ready to launch.

    Runs four checks:

    1. The ``mcp`` Python SDK imports cleanly.
    2. The bundled catalog registry loads.
    3. The MCP server can be constructed (all tool
       registrations succeed).
    4. All fifteen current tools are registered.

    Exits 0 when every check passes, 3 when one fails, and
    1 when one could not run. The diagnostic goes to stderr.
    """
    failures: list[tuple[ExitCode, str]] = []
    # v0.8.1 F-V08-CR-5: initialize report variables at top of
    # function so the report-block is unconditionally safe even
    # if a check fails before the variable would have been
    # populated. Defensive against a future refactor that moves
    # the report-block out of the success-path conditional.
    fws: list[dict[str, str]] = []
    registered: set[str] = set()

    # 1. MCP SDK import
    try:
        __import__("mcp.server.mcpserver")
    except Exception as exc:
        failures.append((ExitCode.ERROR, f"MCP SDK import failed: {exc!r}"))

    # 2. Catalog registry loads + has frameworks
    try:
        from evidentia_core.catalogs.registry import FrameworkRegistry

        fws = list(FrameworkRegistry().list_frameworks())
        if not fws:
            failures.append((ExitCode.GATE_FAILED, "Catalog registry loaded but is empty."))
    except Exception as exc:
        failures.append((ExitCode.ERROR, f"Catalog registry load failed: {exc!r}"))

    # 3. + 4. MCP server constructs + has expected tools
    expected_tools = {
        "collect_ocsf",
        "conmon_check_state",
        "conmon_health",
        "conmon_list_cadences",
        "conmon_next_due",
        "conmon_series",
        "gap_analyze",
        "gap_analyze_sarif",
        "gap_diff",
        "get_control",
        "list_frameworks",
        "poam_list",
        "tprm_vendor_list",
        "verify_signed_artifact",
        "get_catalog_native",
    }
    try:
        import asyncio

        from evidentia_mcp.server import build_server

        server = build_server()
        # v0.8.1 F-V08-CR-4: switch from FastMCP private API
        # (_tool_manager._tools) to the public ``list_tools()``
        # async method. Robust against SDK minor-version
        # internal renames.
        tools = asyncio.run(server.list_tools())
        registered = {t.name for t in tools}
        missing = expected_tools - registered
        if missing:
            failures.append((ExitCode.GATE_FAILED, f"Expected tools missing from server: {sorted(missing)}"))
    except Exception as exc:
        failures.append((ExitCode.ERROR, f"MCP server build failed: {exc!r}"))

    if failures:
        typer.echo("Evidentia MCP doctor: FAIL", err=True)
        for _, message in failures:
            typer.echo(f"  • {message}", err=True)
        raise typer.Exit(code=most_important(code for code, _ in failures))
    typer.echo("Evidentia MCP doctor: PASS")
    typer.echo("  • MCP SDK: importable")
    typer.echo(f"  • Catalog registry: {len(fws)} frameworks loaded")
    typer.echo(f"  • MCP server: {len(registered)} tools registered")


#: v0.9.7 P1.2: tools newly added in v0.9.6 that pre-v0.9.6 CIMD
#: registries don't grant by default. Operators running the
#: migrate verb get these added to each client's scope (idempotent
#: — clients already listing them are not modified).
V0_9_6_NEW_TOOLS = (
    "conmon_list_cadences",
    "conmon_next_due",
    "conmon_check_state",
    "conmon_health",
)

#: v0.13: the cadence evidence series tool (V13-01). Same rationale as
#: V0_9_6_NEW_TOOLS above; pre-v0.13 CIMD registries don't grant this by
#: default. The migrate verb's default set grants both tuples together
#: (see ``new_tools`` below); a registry already migrated for v0.9.6 just
#: picks up the one additional tool on its next migrate run.
V0_13_NEW_TOOLS = ("conmon_series",)


@app.command("cimd-migrate")
def cimd_migrate(
    registry_file: Path = typer.Argument(
        ...,
        exists=True,
        file_okay=True,
        dir_okay=False,
        readable=True,
        writable=True,
        help=(
            "Path to a CIMD registry JSON file. Operators ran this "
            "from `evidentia mcp serve --cimd-registry <path>` in "
            "v0.8.5+; the file is rewritten in place after the "
            "migration."
        ),
    ),
    client_id: str | None = typer.Option(
        None,
        "--client-id",
        help=("When set, apply the migration only to this client. Default: apply to every client in the registry."),
    ),
    tools: str | None = typer.Option(
        None,
        "--tools",
        help=(
            "Space-separated tool names to add (overrides the "
            "default v0.9.6 tool set). Use to migrate other "
            "future tool additions: "
            "--tools 'tool_a tool_b'."
        ),
    ),
    dry_run: bool = typer.Option(
        False,
        "--dry-run",
        help=("Print the diff without writing. Use to preview the changes before committing."),
    ),
) -> None:
    """Migrate a CIMD registry to grant the ``conmon_*`` MCP tools.

    Closes F-V96-conmon-mcp-cimd-migration (v0.9.6 cycle-close
    follow-up). The v0.9.6 CONMON MCP first-mover surface added
    four new tools (``conmon_list_cadences`` / ``conmon_next_due``
    / ``conmon_check_state`` / ``conmon_health``). Operators on
    v0.9.5 CIMD registries see these tools default-rejected at
    dispatch until per-client ``scope`` grants them. v0.13 adds a
    fifth tool, ``conmon_series`` (the cadence evidence series, V13-01),
    to the same default set; the two version tuples are granted
    together unless ``--tools`` overrides them.

    This verb adds the default tools to each client's ``scope``
    field and leaves everything else in the file as it is.
    Idempotent: a tool already in a client's scope is skipped
    (the diff output flags it as ``no-change``).

    Args:
        registry_file: Path to the CIMD registry JSON. Rewritten
            in place after migration (atomic via .tmp + replace).
            Use ``--dry-run`` to preview without writing.
        client_id: Restrict migration to a single client.
        tools: Override the default tool set (v0.9.6 + v0.13). Use
            to migrate future tool additions.
        dry_run: Preview the diff; do NOT write.

    Exit codes:
        0 — migration succeeded (or dry-run completed)
        1 — registry parse failure or client_id not found
        2 — CLI usage error (invalid combo of options)
    """
    import json
    import os

    from evidentia_mcp.cimd import CIMDRegistry

    new_tools = tuple(tools.split()) if tools else V0_9_6_NEW_TOOLS + V0_13_NEW_TOOLS
    if not new_tools:
        typer.echo("ERROR: --tools resolved to an empty set", err=True)
        raise typer.Exit(code=2)

    try:
        registry = CIMDRegistry.from_file(registry_file)
        # The model leaves out the entries that it does not know, so the change is made in the document itself.
        document = json.loads(registry_file.read_text(encoding="utf-8"))
    except (FileNotFoundError, ValueError) as exc:
        typer.echo(f"ERROR: {exc}", err=True)
        raise typer.Exit(code=1) from exc

    target_clients = [client_id] if client_id is not None else list(registry.clients.keys())
    if client_id is not None and client_id not in registry.clients:
        typer.echo(
            f"ERROR: client_id {client_id!r} not in registry ({len(registry.clients)} clients present)",
            err=True,
        )
        raise typer.Exit(code=1)

    changes: list[tuple[str, list[str], list[str]]] = []
    for cid in target_clients:
        doc = registry.clients[cid]
        existing = set(doc.scope.split()) if doc.scope else set()
        added = [t for t in new_tools if t not in existing]
        if not added:
            changes.append((cid, [], list(existing)))
            continue
        scope = sorted(existing | set(added))
        document["clients"][cid]["scope"] = " ".join(scope)
        changes.append((cid, added, scope))

    # Print the diff before any write so operators see exactly
    # what landed.
    any_added = any(added for _, added, _ in changes)
    typer.echo(f"CIMD migration plan ({'DRY RUN' if dry_run else 'APPLY'}) for {registry_file}:")
    for cid, added, final in changes:
        if added:
            typer.echo(f"  + {cid}: adding {sorted(added)} (final scope: {final})")
        else:
            typer.echo(f"  = {cid}: no change (already grants {sorted(new_tools)})")
    if dry_run or not any_added:
        nothing_to_record()
    if not any_added:
        typer.echo("No changes required; registry is already up-to-date.")
        return
    if dry_run:
        typer.echo("Dry run: registry file NOT modified. Re-run without --dry-run to apply.")
        return

    # Atomic write: temp file then os.replace.
    tmp_path = registry_file.with_suffix(registry_file.suffix + ".tmp")
    tmp_path.write_text(json.dumps(document, indent=2), encoding="utf-8")
    os.replace(tmp_path, registry_file)
    note(clients_changed=sum(bool(added) for _, added, _ in changes), tools=sorted(new_tools))
    typer.echo(f"Migration applied: {registry_file} updated atomically.")
