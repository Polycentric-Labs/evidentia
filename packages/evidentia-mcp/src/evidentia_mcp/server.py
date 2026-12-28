"""MCP server build and transport helpers.

The MCP server exposes a focused tool surface mapping
Evidentia's library functions into a shape MCP clients
(Claude Desktop, Claude Code, ChatGPT Desktop, custom
clients) can call directly.

Tool surface:

- Catalogs: ``list_frameworks``, ``get_control`` and
  ``get_catalog_native``.
- Gap analysis: ``gap_analyze`` loads a control inventory
  from disk and runs
  :class:`evidentia_core.gap_analyzer.GapAnalyzer` against
  the requested frameworks, ``gap_analyze_sarif`` returns
  the same result as SARIF, and ``gap_diff`` compares two
  ``GapAnalysisReport`` files with
  :func:`evidentia_core.gap_diff.compute_gap_diff`.
- Evidence: ``collect_ocsf`` and ``verify_signed_artifact``.
- Local records: ``tprm_vendor_list`` and ``poam_list``.
- Continuous monitoring: ``conmon_list_cadences``,
  ``conmon_next_due``, ``conmon_check_state``,
  ``conmon_health`` and ``conmon_series``.

No tool calls an LLM, and none writes to disk. A new tool
ships with a self-contained test fixture.

Per the Evidentia secret-handling protocol, the MCP server
NEVER accepts credentials in tool arguments — provider-specific
env vars are read at tool-call time, and the resulting auth
errors surface as structured tool errors (not raw stack
traces).
"""

from __future__ import annotations

import csv
import json
from collections.abc import Awaitable, Callable
from pathlib import Path
from typing import Annotated, Any, Literal, cast

import yaml
from evidentia_core._file_problem import first_problem
from evidentia_core._yaml_loaders import DatesAsWritten
from evidentia_core.catalogs.registry import FrameworkRegistry
from evidentia_core.catalogs.user_dir import UnreadableManifestError
from evidentia_core.gap_analyzer.analyzer import GapAnalyzer, UnusableFrameworkError
from evidentia_core.gap_analyzer.inventory import load_inventory
from evidentia_core.gap_diff import compute_gap_diff
from evidentia_core.models.control import ControlInventory
from evidentia_core.models.gap import GapAnalysisReport
from evidentia_core.models.open_corpora import NativeBundle, NativeReadRequest, NativeSourceError, native_operation
from evidentia_core.schema_version import NewerFormatError, newer_format_refusal, without_format_number
from evidentia_core.security.paths import validate_within
from mcp.server.context import ServerRequestContext
from mcp.server.mcpserver import Context, MCPServer
from mcp.server.mcpserver.exceptions import ToolError
from mcp.server.streamable_http_manager import DEFAULT_MAX_SESSIONS, DEFAULT_SESSION_IDLE_TIMEOUT
from mcp.server.transport_security import DEFAULT_MAX_REQUEST_BODY_SIZE
from mcp.types import CallToolRequestParams, CallToolResult, InputRequiredResult, TextContent
from pydantic import Field, ValidationError
from pydantic_core import PydanticSerializationError

from evidentia_mcp.cimd import CIMDRegistry

SERVER_NAME = "evidentia"

# v0.8.0 P0.3: keep the user-facing instructions short — MCP
# clients render this as the server description in their
# tool-picker UI. Long descriptions get truncated.
SERVER_INSTRUCTIONS = (
    "Evidentia GRC tooling — MCP server. Provides read-only "
    "gap analysis, control lookup, and gap-diff over a local "
    "control inventory. All tools operate on file paths the "
    "operator already has on disk; the server never fetches "
    "remote data unless an explicit collector tool is invoked. "
    "Use list_frameworks first to discover the bundled "
    "catalogs, then gap_analyze + gap_diff to surface findings. "
    "TRUST MODEL: stdio transport runs as the client's UID and "
    "inherits the client's filesystem authority. HTTP/SSE "
    "transports SHOULD pass --allow-root <path> at server start "
    "(v0.8.2 F-V81-S1) to gate file-path tool inputs (e.g., "
    "gap_analyze.inventory_path) against the bound directory. "
    "When --allow-root is unset, file-path tools accept any path "
    "the server's UID can read; this matches v0.8.1 stdio "
    "behavior but is risky for non-loopback HTTP/SSE deployments."
)


ToolDispatch = Callable[
    [str, dict[str, Any], Context[Any, Any] | None],
    Awaitable[CallToolResult | InputRequiredResult],
]


def _native_tool_refusal(error: BaseException) -> str | None:
    candidate: object = error
    if type(error) is PydanticSerializationError:
        candidate = error.__cause__
        if type(candidate) is ValidationError:
            validation = cast(ValidationError, candidate)
            if validation.error_count() != 1:
                return None
            details = validation.errors(include_input=False, include_url=False)
            if len(details) != 1:
                return None
            context = details[0].get("ctx")
            if type(context) is not dict:
                return None
            candidate = context.get("error")
    if type(candidate) is not NativeSourceError:
        return None
    code = getattr(candidate, "code", None)
    if type(code) is not str:
        return None
    try:
        return NativeSourceError(code).code
    except ValueError:
        return None


def _read_inventory(path: Path) -> ControlInventory:
    """Read the inventory of both gap tools, or give the client the first problem in it."""
    try:
        return load_inventory(path)
    except NewerFormatError:
        raise
    except FileNotFoundError as exc:
        raise ToolError(f"Cannot read the inventory {path.name}: there is no such file") from exc
    except (OSError, ValueError, yaml.YAMLError, csv.Error) as exc:
        # The headers of a CSV file can be of any length.
        raise ToolError(f"Cannot read the inventory {path.name}: {first_problem(exc)[:500]}") from exc


def _analyze_gaps(inventory: ControlInventory, frameworks: list[str], *, show_efficiency: bool) -> GapAnalysisReport:
    """Run the analysis behind both gap tools.

    The SDK passes on the text of a ``ToolError`` only, so a framework that
    cannot be used has to become one for the client to learn the reason.
    """
    if not frameworks:
        raise ToolError("Name at least one framework. Against none, every inventory has full coverage.")
    try:
        return GapAnalyzer().analyze(inventory=inventory, frameworks=frameworks, show_efficiency=show_efficiency)
    except UnusableFrameworkError as exc:
        raise ToolError(str(exc)) from exc


class EvidentiaMCPServer(MCPServer[Any]):
    """Route SDK dispatch through the typed authorization and signing chain."""

    def __init__(self, name: str = SERVER_NAME, *, instructions: str | None = None) -> None:
        super().__init__(name=name, instructions=instructions)
        self.evidentia_cimd: CIMDRegistry | None = None
        self._evidentia_scope_wrapped = False
        self._evidentia_signed_wrapped = False
        self._evidentia_dispatch: ToolDispatch = super().call_tool

    async def call_tool(
        self,
        name: str,
        arguments: dict[str, Any],
        context: Context[Any, Any] | None = None,
    ) -> CallToolResult | InputRequiredResult:
        """Forward the original context through every installed wrapper."""
        try:
            return await self._evidentia_dispatch(name, arguments, context)
        except ToolError as error:
            cause: BaseException | None = error
            while cause is not None:
                if isinstance(cause, UnreadableManifestError):
                    refusal: str | None = cause.public
                else:
                    refusal = newer_format_refusal(cause, public=True)
                if refusal is not None:
                    # Only a ToolError that a tool raises itself reaches the client with its text.
                    raise ToolError(f"Error executing tool {name}: {refusal}") from cause
                cause = cause.__cause__
            raise

    async def _handle_call_tool(
        self, ctx: ServerRequestContext[Any], params: CallToolRequestParams
    ) -> CallToolResult | InputRequiredResult:
        """Mark the results that the SDK builds from an exception, when signatures are asked for."""
        result = await super()._handle_call_tool(ctx, params)
        if not self._evidentia_signed_wrapped:
            return result
        from evidentia_mcp.signed_dispatch import mark_unwrapped

        return mark_unwrapped(result)


def build_server(
    *,
    allow_root: Path | None = None,
    cimd_registry: CIMDRegistry | None = None,
    default_client_id: str | None = None,
) -> EvidentiaMCPServer:
    """Construct the MCP server with all tools registered.

    Args:
        allow_root: Optional bound directory. When set, the
            file-path tools (``gap_analyze``, ``gap_diff``) gate
            their path inputs via
            :func:`evidentia_core.security.paths.validate_within`
            against this root. Out-of-root inputs return an MCP
            tool error with generic SDK text.
            When ``None`` (default), tools preserve the v0.8.1
            behavior of accepting any path the server's UID can
            read (appropriate for stdio + loopback HTTP/SSE).
        cimd_registry: v0.8.5 P4. Optional Client ID Metadata
            Document registry. When set, the server attaches the
            registry to its instance + (v0.8.6 P1) wires the
            scope-enforcement gate so every tool dispatch routes
            through :func:`evidentia_mcp.scope.enforce_cimd_scope`.
            The registry IS visible to tool implementations via
            ``server.evidentia_cimd`` attribute (custom-attached;
            not an upstream MCPServer field).
        default_client_id: v0.8.6 P1. Fallback ``client_id`` when
            the MCP request metadata is missing, null or an empty
            string. Applies to every transport. Combined
            with ``cimd_registry`` to wire the scope-enforcement
            gate. When ``cimd_registry`` is ``None`` this argument
            is informational only.

    Returns:
        An :class:`EvidentiaMCPServer` instance ready to
        be run over any MCP transport. Use :func:`run_stdio` /
        :func:`run_sse` / :func:`run_http` to launch the
        appropriate transport.
    """
    server = EvidentiaMCPServer(name=SERVER_NAME, instructions=SERVER_INSTRUCTIONS)
    server.evidentia_cimd = cimd_registry
    _register_tools(server, allow_root=allow_root)
    # v0.8.6 P1: wire the CIMD scope-enforcement gate AFTER tools
    # are registered. The gate is idempotent + checks
    # ``server.evidentia_cimd`` at call time (so a None registry
    # passes through with no audit emit; preserves v0.8.5
    # behavior). When a registry IS attached, every tool dispatch
    # routes through one authorization choke-point + emits
    # AI_MCP_TOOL_AUTHORIZED / AI_MCP_TOOL_DENIED audit events.
    from evidentia_mcp.scope import enforce_cimd_scope

    enforce_cimd_scope(server, default_client_id=default_client_id)

    # v0.9.8 P1.1: wire the SignedToolOutput auto-wrap LAST so it
    # composes outside the scope gate — authorization happens first,
    # then signing wraps the authorized result. Pass-through when the
    # operator hasn't set EVIDENTIA_MCP_SIGN_OUTPUTS, so the v0.9.7
    # default wire format is preserved.
    from evidentia_mcp.signed_dispatch import wrap_signed_output

    wrap_signed_output(server)
    return server


def run_stdio(
    *,
    allow_root: Path | None = None,
    cimd_registry: CIMDRegistry | None = None,
    default_client_id: str | None = None,
) -> None:
    """Run the MCP server over stdio (the canonical transport).

    Blocks until the client disconnects (or the operator presses
    Ctrl-C). Used by ``evidentia mcp serve``.

    Args:
        allow_root: See :func:`build_server`. Defaults to ``None``
            (no path gating) for stdio — the client process runs
            as the operator's UID, so an extra gate adds little
            value. Operators concerned about a malicious LLM
            client can still set the flag.
        cimd_registry: v0.8.5 P4. See :func:`build_server`.
        default_client_id: v0.8.6 P1. See :func:`build_server`.
            Request metadata client_id takes precedence over this
            fallback, including on stdio. Both are caller claims;
            neither authenticates the client. See
            :mod:`evidentia_mcp.scope`.
    """
    server = build_server(
        allow_root=allow_root,
        cimd_registry=cimd_registry,
        default_client_id=default_client_id,
    )
    server.run(transport="stdio")


def run_sse(
    *,
    host: str,
    port: int,
    allow_root: Path | None = None,
    cimd_registry: CIMDRegistry | None = None,
    default_client_id: str | None = None,
) -> None:
    """Run the MCP server over SSE (Server-Sent Events).

    v0.8.1 P3.1: legacy HTTP transport for older MCP clients.
    Binds an HTTP server on ``host:port``. Blocks until the
    process is interrupted.

    Args:
        host: Bind address (default in caller is ``127.0.0.1``).
        port: Bind port.
        allow_root: See :func:`build_server`. v0.8.2 F-V81-S1:
            non-loopback ``host`` SHOULD pair with a non-``None``
            ``allow_root`` so file-path tool inputs are gated
            against the bound directory.
        cimd_registry: v0.8.5 P4. See :func:`build_server`.
            Especially relevant for non-loopback HTTP/SSE
            deployments where multiple clients may connect.
        default_client_id: v0.8.6 P1. Fallback when MCP request
            meta does not carry a client_id. See
            :func:`build_server` + :mod:`evidentia_mcp.scope`.

    Operators binding to non-loopback addresses MUST also front
    the server with reverse-proxy auth. See
    ``docs/threat-model.md`` Surface 2 for the full posture.
    """
    server = build_server(
        allow_root=allow_root,
        cimd_registry=cimd_registry,
        default_client_id=default_client_id,
    )
    server.run(
        transport="sse",
        host=host,
        port=port,
        max_request_body_size=DEFAULT_MAX_REQUEST_BODY_SIZE,
    )


def run_http(
    *,
    host: str,
    port: int,
    allow_root: Path | None = None,
    cimd_registry: CIMDRegistry | None = None,
    default_client_id: str | None = None,
) -> None:
    """Run the MCP server over streamable-http.

    v0.8.1 P3.1: modern MCP HTTP transport supporting bi-
    directional streaming. Used by browser-based agents +
    remote MCP clients that don't speak stdio.

    SDK defaults remain in force: a 4 MiB request body limit,
    a 30-minute idle timeout, and at most 10,000 legacy stateful
    sessions. Legacy HTTP sessions remain stateful.

    Same security posture as :func:`run_sse` — operators
    binding to non-loopback MUST front with reverse-proxy
    auth AND set ``allow_root`` (v0.8.2 F-V81-S1).

    Args:
        host: Bind address.
        port: Bind port.
        allow_root: See :func:`build_server`.
        cimd_registry: v0.8.5 P4. See :func:`build_server`.
        default_client_id: v0.8.6 P1. See :func:`build_server`.
    """
    server = build_server(
        allow_root=allow_root,
        cimd_registry=cimd_registry,
        default_client_id=default_client_id,
    )
    server.run(
        transport="streamable-http",
        host=host,
        port=port,
        stateless_http=False,
        max_request_body_size=DEFAULT_MAX_REQUEST_BODY_SIZE,
        session_idle_timeout=DEFAULT_SESSION_IDLE_TIMEOUT,
        max_sessions=DEFAULT_MAX_SESSIONS,
    )


# ── Tool implementations ──────────────────────────────────────────


def _register_tools(server: EvidentiaMCPServer, *, allow_root: Path | None = None) -> None:
    """Wire the tool surface onto the server.

    Each tool is a regular Python function with a structured
    docstring (the SDK exposes the docstring as the tool's
    description in the MCP tool-picker). The function's type
    annotations drive the JSONSchema for the tool's input
    parameters.

    The ``allow_root`` argument is captured in the closure of
    the file-path tools (``gap_analyze``, ``gap_diff``). When
    set, those tools gate their path inputs via
    :func:`evidentia_core.security.paths.validate_within`
    before any filesystem I/O.
    """
    # v0.8.2 F-V81-S1: the bound allow-root is captured here
    # via closure + resolved once at server-build time so per-
    # tool-call resolution is cheap. The resolved root is what
    # ``validate_within`` will compare ``candidate.resolve()``
    # against.
    resolved_allow_root: Path | None = allow_root.resolve(strict=False) if allow_root is not None else None

    @server.tool()
    def list_frameworks() -> list[dict[str, str]]:
        """List the bundled compliance catalogs + their metadata.

        Returns one entry per framework. Each entry carries:

        - ``id``: catalog identifier (e.g., ``nist-800-53-rev5-moderate``)
        - ``name``: human-readable name
        - ``version``: catalog version string
        - ``tier``: ``A`` (authoritative public-domain text), ``B``
          (authoritative under license), or ``C`` (placeholder —
          control text is copyrighted; only id + title ship)
        - ``category``: ``control``, ``regulation``, ``standard``,
          or ``industry``
        - ``placeholder``: ``true`` if this is a tier-C placeholder
          (control descriptions show "see source" stubs)
        - ``license_required``: ``true`` if the catalog requires
          a separate license to use the full control text
        """
        registry = FrameworkRegistry()
        return list(registry.list_frameworks())

    @server.tool()
    def get_control(framework_id: str, control_id: str) -> dict[str, Any]:
        """Return the raw catalog entry for a single control.

        Args:
            framework_id: Catalog identifier (e.g.,
                ``nist-800-53-rev5-moderate``). Use
                ``list_frameworks`` to discover available IDs.
            control_id: Control identifier within the catalog
                (e.g., ``AC-2`` for NIST 800-53 access control).

        Returns:
            The control's raw catalog entry as a JSON-serializable
            dict (id + title + description + family + related
            controls). Tier-C placeholders return the title +
            stub description but no copyrighted body.

        Raises:
            ValueError: framework_id is not a known catalog OR
                control_id is not present in the catalog.
        """
        registry = FrameworkRegistry()
        control = registry.get_control(framework_id, control_id)
        if control is None:
            catalog = registry.get_catalog(framework_id)
            raise ValueError(
                f"Control {control_id!r} not found in catalog "
                f"{framework_id!r}. The catalog has "
                f"{len(catalog.controls)} controls; verify the "
                f"control_id matches the catalog's convention "
                "(e.g., 'AC-2' not 'ac-2' or 'AC2')."
            )
        return control.model_dump(mode="json")

    @server.tool()
    def gap_analyze(
        inventory_path: str,
        frameworks: list[str],
        show_efficiency: bool = True,
    ) -> dict[str, Any]:
        """Run a gap analysis against a local control inventory.

        Args:
            inventory_path: Filesystem path to a control inventory
                file (JSON / YAML / CSV — the loader auto-detects).
                Must already exist on disk; the server does not
                fetch remote inventories.
            frameworks: List of catalog IDs to assess against
                (e.g., ``["nist-800-53-rev5-moderate", "soc2-tsc"]``).
                Only catalogs of the category ``control`` can be
                analyzed; ``list_frameworks`` shows the category.
            show_efficiency: Whether to include cross-framework
                efficiency metrics in the report. Default True.

        Returns:
            The complete :class:`GapAnalysisReport` as a JSON-
            serializable dict. Includes per-framework gap counts,
            severity distribution, control-level findings, and
            cross-framework efficiency analysis if requested.

        Raises:
            ToolError: the inventory does not exist or cannot be read.
                The message names the file and the first problem.
            ToolError: a framework cannot be used: it is unknown, or
                its catalog is damaged or has no controls to compare.
                The message names the framework and the reason.
            ValueError: the server was started with ``--allow-root``
                and the inventory path resolves outside the bound
                directory (``PathTraversalError``, a ``ValueError``
                subclass).
        """
        # v0.8.2 F-V81-S1: when --allow-root is set, gate the
        # input path against it via validate_within. When unset
        # (stdio default), preserve v0.8.1 behavior of resolving
        # to absolute form without bound-directory checking.
        candidate = Path(inventory_path).expanduser()
        if resolved_allow_root is not None:
            path = validate_within(candidate, resolved_allow_root)
        else:
            path = candidate.resolve(strict=False)
        report = _analyze_gaps(_read_inventory(path), frameworks, show_efficiency=show_efficiency)
        return report.model_dump(mode="json")

    @server.tool()
    def gap_diff(base_report_path: str, head_report_path: str) -> dict[str, Any]:
        """Diff two gap analysis reports.

        Useful for tracking compliance posture changes over time
        (release N vs release N+1; pre-remediation vs post-
        remediation). The diff surfaces which gaps opened, which
        closed, and which had severity changes.

        Args:
            base_report_path: Filesystem path to the prior
                ``GapAnalysisReport`` JSON file (the baseline).
            head_report_path: Filesystem path to the newer
                ``GapAnalysisReport`` JSON file (compared against
                the baseline).

        Returns:
            The :class:`GapDiff` as a JSON-serializable dict.
            Includes opened / closed / severity-increased /
            severity-decreased entry lists + summary counts.

        Raises:
            FileNotFoundError: either path does not exist.
            ValueError: a path's contents cannot be parsed as a
                ``GapAnalysisReport``. Or — when the server was
                started with ``--allow-root`` — either path
                resolves outside the bound directory
                (``PathTraversalError``, a ``ValueError`` subclass).
        """
        # v0.8.2 F-V81-S1: same path-gating as gap_analyze.
        base_candidate = Path(base_report_path).expanduser()
        head_candidate = Path(head_report_path).expanduser()
        if resolved_allow_root is not None:
            base_path = validate_within(base_candidate, resolved_allow_root)
            head_path = validate_within(head_candidate, resolved_allow_root)
        else:
            base_path = base_candidate.resolve(strict=False)
            head_path = head_candidate.resolve(strict=False)
        if not base_path.exists():
            raise FileNotFoundError(f"Base report not found: {base_path}")
        if not head_path.exists():
            raise FileNotFoundError(f"Head report not found: {head_path}")
        base_data = json.loads(base_path.read_text(encoding="utf-8"))
        head_data = json.loads(head_path.read_text(encoding="utf-8"))
        try:
            base_report = GapAnalysisReport.model_validate(base_data)
        except Exception as exc:
            raise ValueError(f"Base report at {base_path} cannot be parsed as GapAnalysisReport: {exc}") from exc
        try:
            head_report = GapAnalysisReport.model_validate(head_data)
        except Exception as exc:
            raise ValueError(f"Head report at {head_path} cannot be parsed as GapAnalysisReport: {exc}") from exc
        diff = compute_gap_diff(base=base_report, head=head_report)
        return diff.model_dump(mode="json")

    # ── CONMON tools (v0.9.6 P4 — first-mover MCP wrap) ─────────
    # Wraps the v0.9.3 CONMON daemon's read-only library surface as
    # MCP tools. Verified-unclaimed at v0.9.5 Q3 2026 quarterly
    # resync: existing OSCAL MCPs (oscal-compass, awslabs) are
    # authoring-only; vendor MCPs (Vanta / Drata / Optro / ComplyAI)
    # expose platform data only. The open-source CONMON-cadence
    # lane is wide open until further notice.
    #
    # Tools are read-only (no daemon mutation; no state-file
    # writes). Operators who want write semantics use the CLI verbs
    # `conmon mark-completed` and `conmon watch`, which are gated
    # by RBAC at the CLI layer (v0.9.6 P1).

    @server.tool()
    def conmon_list_cadences(
        framework: str | None = None,
    ) -> list[dict[str, Any]]:
        """List bundled continuous-monitoring cadences.

        Args:
            framework: Optional framework filter (e.g.,
                ``fedramp-rev5-mod``). When omitted, lists all
                bundled cadences across all frameworks.

        Returns:
            One entry per matching cadence with ``slug``,
            ``framework``, ``activity``, ``frequency``, and
            ``citation`` fields. Empty list if the filter excludes
            all cadences.

        v0.9.6 P4: shipped as part of the CONMON MCP first-mover
        position. See ``docs/positioning-and-value.md`` §6 + §11
        for the moat-trinity framing.
        """
        from evidentia_core.conmon import list_cadences

        cadences = list_cadences(framework=framework)
        return [c.model_dump(mode="json") for c in cadences]

    @server.tool()
    def conmon_next_due(slug: str, last_completed: str) -> dict[str, Any]:
        """Compute the next-due date for a single CONMON cadence.

        Args:
            slug: Cadence slug (e.g.,
                ``nist-800-53-rev5-ca7``). Use ``conmon_list_cadences``
                to discover valid slugs.
            last_completed: ISO-8601 date (YYYY-MM-DD) of the most
                recent cycle completion for this cadence.

        Returns:
            A dict with ``slug``, ``last_completed``, and ``next_due``
            (ISO-8601 date).

        Raises:
            ValueError: ``slug`` is not a known cadence OR
                ``last_completed`` is not a valid ISO-8601 date.
        """
        from datetime import date as _date

        from evidentia_core.conmon import get_cadence, next_due

        cadence = get_cadence(slug)
        if cadence is None:
            raise ValueError(
                f"Unknown CONMON cadence slug: {slug!r}. Use conmon_list_cadences to discover valid slugs."
            )
        try:
            anchor = _date.fromisoformat(last_completed)
        except ValueError as exc:
            raise ValueError(
                f"last_completed must be ISO-8601 date (YYYY-MM-DD); got {last_completed!r}: {exc}"
            ) from exc
        try:
            due = next_due(slug, anchor)
        except ValueError as exc:
            raise ToolError(str(exc)) from exc
        return {
            "slug": slug,
            "last_completed": anchor.isoformat(),
            "next_due": due.isoformat(),
        }

    @server.tool()
    def conmon_check_state(
        state_file_path: str,
        window_days: int = 14,
    ) -> dict[str, Any]:
        """Read a state-file + report attention-state per cadence.

        Args:
            state_file_path: Path to a YAML mapping of
                ``{cadence_slug: ISO-8601-date}``. The file MUST
                exist; the tool does NOT create it.
            window_days: Due-soon window in days from today.
                Default 14.

        Returns:
            A dict with ``overdue``, ``due_soon``, and ``current``
            lists of cadences. Each entry carries the slug,
            framework, activity, next_due date, and days_until_due.
            Two more lists name what was not checked:
            ``unknown_slugs`` the names that are not a cadence, and
            ``left_out_slugs`` the cadences whose date cannot be
            used. No overdue cadence is an all-clear only when both
            are empty.

        Raises:
            FileNotFoundError: ``state_file_path`` does not exist.
            ValueError: state-file is not valid YAML / does not
                parse as a mapping.
        """
        from datetime import date as _date
        from datetime import datetime as _datetime

        from evidentia_core.conmon import (
            derive_status,
            get_cadence,
            migrate_deprecated_slugs,
            next_due,
        )

        candidate = Path(state_file_path).expanduser()
        if resolved_allow_root is not None:
            path = validate_within(candidate, resolved_allow_root)
        else:
            path = candidate.resolve(strict=False)
        if not path.exists():
            raise FileNotFoundError(f"State file not found: {path}")
        try:
            raw = yaml.load(path.read_text(encoding="utf-8"), Loader=DatesAsWritten) or {}
        except (yaml.YAMLError, ValueError) as exc:
            raise ValueError(f"Could not parse state file {path}: {exc}") from exc
        if not isinstance(raw, dict):
            raise ValueError(f"State file {path} must contain a mapping at top level")
        raw = without_format_number(raw, str(path))

        today = _date.today()
        overdue: list[dict[str, str]] = []
        due_soon: list[dict[str, str]] = []
        current: list[dict[str, str]] = []
        unknown_slugs: list[str] = []
        left_out_slugs: list[str] = []
        for slug, value in migrate_deprecated_slugs(raw).items():
            cadence = get_cadence(slug)
            if cadence is None:
                unknown_slugs.append(str(slug))
                continue
            try:
                # YAML reads a date with a time as a datetime, and the time does not matter here.
                anchor = _date.fromisoformat(str(value.date() if isinstance(value, _datetime) else value))
                due = next_due(slug, anchor)
            except ValueError:
                left_out_slugs.append(slug)
                continue
            state = derive_status(due, today, window_days=window_days)
            row = {
                "slug": slug,
                "framework": cadence.framework,
                "activity": cadence.activity,
                "next_due": due.isoformat(),
                "days_until_due": str((due - today).days),
            }
            if state.value == "overdue":
                overdue.append(row)
            elif state.value == "due_soon":
                due_soon.append(row)
            else:
                current.append(row)
        return {
            "today": today.isoformat(),
            "window_days": window_days,
            "overdue": overdue,
            "due_soon": due_soon,
            "current": current,
            "unknown_slugs": unknown_slugs,
            "left_out_slugs": left_out_slugs,
        }

    @server.tool()
    def conmon_health(state_file_path: str) -> dict[str, Any]:
        """Return the CONMON health report for a state-file.

        Args:
            state_file_path: Path to a YAML mapping of
                ``{cadence_slug: ISO-8601-date}``.

        Returns:
            The dict form of the v0.9.5 ``health_from_state_file``
            report — overall posture + per-framework breakdown +
            counts.

        Raises:
            FileNotFoundError: ``state_file_path`` does not exist.
            ValueError: state-file is not valid YAML.
        """
        import dataclasses

        from evidentia_core.conmon import health_from_state_file
        from evidentia_core.conmon.daemon import StateFileError

        candidate = Path(state_file_path).expanduser()
        if resolved_allow_root is not None:
            path = validate_within(candidate, resolved_allow_root)
        else:
            path = candidate.resolve(strict=False)
        if not path.exists():
            raise FileNotFoundError(f"State file not found: {path}")
        try:
            report = health_from_state_file(path)
        except NewerFormatError:
            raise
        except ValueError as exc:
            # The text of a StateFileError names the file already.
            reason = exc.public if isinstance(exc, StateFileError) else f"{path.name}: {exc}"
            raise ToolError(reason) from exc
        # HealthReport is a frozen dataclass — convert via
        # dataclasses.asdict for JSON-serializable output (mirrors
        # the conmon-health CLI verb's JSON serialization path).
        return dataclasses.asdict(report)

    @server.tool()
    def conmon_series(
        slug: str,
        evidence_store_dir: str | None = None,
        since: str | None = None,
        until: str | None = None,
        lookback_days: int | None = None,
        tolerance_days: int | None = None,
    ) -> dict[str, Any]:
        """Assert the cadence evidence series for a slug over a window (v0.13).

        Reads artifacts linked to ``slug`` via ``metadata.cadence_slug``
        from the evidence store, inside the resolved window, then asserts
        the dated series. A gap-free series is evidence of cadence and
        nothing more; the reported counts are what the evidence store
        holds, not what was actually performed.

        Args:
            slug: Cadence slug (e.g., 'pci-dss-11-6-1-weekly').
            evidence_store_dir: Optional evidence-store root directory.
                When ``None`` (default), resolves through
                ``EVIDENTIA_EVIDENCE_STORE_DIR``, else the platform
                user-data directory. Resolved against ``--allow-root``
                when set.
            since: ISO-8601 date; window start. Without it the window
                starts ``lookback_days`` before today. Without that
                argument too, the default length counts back from
                ``until``, or from today if ``until`` is omitted or
                later than today.
            until: ISO-8601 date; window end. Omit for today.
            lookback_days: Start the window this many days before today,
                also when ``until`` is given. Not used with ``since``.
                ``None`` (default) uses the default length of the
                cadence: 365 days, or longer if two intervals with
                tolerance need more. The result says which window was
                used and why (``window_basis`` in the series, and the
                description).
            tolerance_days: Grace period (days) added to the cadence's
                interval before a spacing counts as a gap. ``None``
                (default) uses the cadence-appropriate default.

        Returns:
            ``{"series": <CadenceSeries as a dict>, "description": <str>,
            "unreadable_records": <int>, "unreadable_files": [<str>, ...]}``.
            The last two count and name the stored records, as
            ``<lineage_id>/v<N>.json``, that may belong to the cadence and
            could not be read. A ``continuous`` verdict is an all-clear
            only when there are none.

        Raises:
            ValueError: ``slug`` is not a registered cadence, ``since``/
                ``until`` are not valid ISO-8601 dates, ``until``
                precedes ``since``, or (when ``--allow-root`` is set)
                ``evidence_store_dir`` resolves outside the bound root.
        """
        from datetime import date as _date

        from evidentia_core.conmon import get_cadence, read_series_evidence
        from evidentia_core.conmon.series import (
            assert_series,
            resolve_window,
        )
        from evidentia_core.evidence_store import get_evidence_store_dir

        cadence = get_cadence(slug)
        if cadence is None:
            raise ValueError(f"Unknown CONMON cadence slug {slug!r}; run conmon_list_cadences to see available.")

        def _parse_iso_date(value: str | None, flag: str) -> _date | None:
            if value is None:
                return None
            try:
                return _date.fromisoformat(value)
            except ValueError as exc:
                raise ValueError(f"{flag} must be an ISO-8601 date (YYYY-MM-DD); got {value!r}") from exc

        since_parsed = _parse_iso_date(since, "since")
        until_parsed = _parse_iso_date(until, "until")

        window = resolve_window(
            cadence,
            since=since_parsed,
            until=until_parsed,
            lookback_days=lookback_days,
            tolerance_days=tolerance_days,
        )
        if window.end < window.start:
            raise ValueError(
                f"until ({window.end.date().isoformat()}) is before since ({window.start.date().isoformat()})"
            )

        if evidence_store_dir is not None:
            candidate = Path(evidence_store_dir).expanduser()
            store = (
                validate_within(candidate, resolved_allow_root)
                if resolved_allow_root is not None
                else candidate.resolve(strict=False)
            )
        else:
            store = None
        resolved_store = get_evidence_store_dir(store)

        evidence = read_series_evidence(resolved_store, slug, window_start=window.start, window_end=window.end)
        series = assert_series(
            slug,
            evidence.artifacts,
            window_start=window.start,
            window_end=window.end,
            tolerance_days=tolerance_days,
            unreadable_files=evidence.unreadable_files,
            window_basis=window.basis,
        )
        return {
            "series": series.model_dump(mode="json"),
            "description": series.describe(),
            "unreadable_records": len(series.unreadable_files),
            "unreadable_files": series.unreadable_files,
        }

    # v0.10.2 Phase 1 — MCP tool surface expansion. These four
    # additions cover the highest-leverage gaps identified in the
    # 2026-05-21 integration research pass: gap-as-CI-gate (SARIF)
    # + third-party OCSF ingestion + TPRM read + POA&M read. All
    # read-only; write-mode tools (poam_create, vendor mutation)
    # deferred. See docs/releases/plans/v0.10.2-plan.md §2.

    @server.tool()
    def gap_analyze_sarif(
        inventory_path: str,
        frameworks: list[str],
        show_efficiency: bool = True,
    ) -> dict[str, Any]:
        """Run gap analysis + return the report as a SARIF 2.1.0 log.

        Same inputs and analysis pipeline as ``gap_analyze``, but the
        return is a SARIF 2.1.0 dict instead of the native
        :class:`GapAnalysisReport`. Use this when the AI client needs
        to publish the result into a SARIF consumer (GitHub code
        scanning, GitLab security dashboards, IDE SARIF viewers) or
        gate a CI pipeline on it.

        Args:
            inventory_path: Filesystem path to a control inventory
                file (JSON / YAML / CSV — the loader auto-detects).
            frameworks: List of catalog IDs to assess against. Only
                catalogs of the category ``control`` can be analyzed.
            show_efficiency: Whether to compute cross-framework
                efficiency metrics (consumed by the underlying gap
                analyzer; not rendered in the SARIF output).

        Returns:
            A SARIF 2.1.0 log dict with one ``result`` per ``ControlGap``
            and stable ``partialFingerprints`` so consumers can track
            findings across runs. See
            :func:`evidentia_core.gap_analyzer.sarif.gap_report_to_sarif`.

        Raises:
            ToolError: the inventory cannot be read or a framework
                cannot be used, for the reasons that ``gap_analyze``
                lists.
            ValueError: the path resolves outside the bound
                ``--allow-root``.
        """
        from evidentia_core.gap_analyzer.sarif import gap_report_to_sarif

        candidate = Path(inventory_path).expanduser()
        if resolved_allow_root is not None:
            path = validate_within(candidate, resolved_allow_root)
        else:
            path = candidate.resolve(strict=False)
        report = _analyze_gaps(_read_inventory(path), frameworks, show_efficiency=show_efficiency)
        return gap_report_to_sarif(report)

    @server.tool()
    def collect_ocsf(input_path: str) -> list[dict[str, Any]]:
        """Ingest OCSF JSON from a local file -> SecurityFinding list.

        Wraps :func:`evidentia_collectors.ocsf.collect_ocsf_file`
        (v0.10.1). Supports both OCSF Compliance Finding
        (``class_uid`` 2003 — Evidentia's own output) and Detection
        Finding (``class_uid`` 2004 — Prowler, AWS Security Hub).
        Trust-boundary aware: third-party input is NEVER allowed to
        control Evidentia-native fields via the OCSF ``unmapped``
        block (``trust_unmapped=False`` per the v0.10.1 collector).

        File mode only — the MCP server intentionally does NOT expose
        the URL ingest mode (`evidentia_collectors.ocsf.collect_ocsf_url`).
        URL ingest carries an SSRF surface (F-V101-L1) that operators
        can accept at the CLI but the MCP server hardens out by
        construction.

        Args:
            input_path: Filesystem path to a JSON file containing a
                single OCSF finding object OR a list of them.

        Returns:
            ``list[dict]`` of converted ``SecurityFinding`` records
            (each ``model_dump(mode="json")``).

        Raises:
            FileNotFoundError: ``input_path`` does not exist.
            ValueError: file is not valid JSON, contains an
                unsupported ``class_uid``, or resolves outside the
                bound ``--allow-root`` directory.
        """
        from evidentia_collectors.ocsf import OCSFIngestError, collect_ocsf_file

        candidate = Path(input_path).expanduser()
        if resolved_allow_root is not None:
            path = validate_within(candidate, resolved_allow_root)
        else:
            path = candidate.resolve(strict=False)
        if not path.exists():
            raise FileNotFoundError(f"OCSF input file not found: {path}")
        try:
            findings = collect_ocsf_file(path)
        except OCSFIngestError as exc:
            # The SDK would hide the text of an OCSFIngestError from the client.
            raise ToolError(str(exc)) from exc
        return [f.model_dump(mode="json") for f in findings]

    @server.tool()
    def tprm_vendor_list() -> list[dict[str, Any]]:
        """List every vendor in the local TPRM store.

        Reads from the user-data vendor store directory (override via
        ``EVIDENTIA_VENDOR_STORE_DIR`` env var). Returns the canonical
        ordering: criticality tier (critical → high → medium → low),
        then name case-insensitive.

        Read-only — vendor mutation tools are deferred to a future
        release per docs/releases/plans/v0.10.2-plan.md §2.

        Returns:
            ``list[dict]`` of ``Vendor`` records as JSON-serializable
            dicts. Empty list if the store directory doesn't exist
            or contains no records.
        """
        from evidentia_core.vendor_store import list_vendors

        return [v.model_dump(mode="json") for v in list_vendors()]

    @server.tool()
    def poam_list() -> list[dict[str, Any]]:
        """List every POA&M in the local store.

        Reads from the user-data POA&M store directory (override via
        ``EVIDENTIA_POAM_STORE_DIR`` env var). Returns the canonical
        ordering: gap severity (critical → high → medium → low →
        info), then has-open-milestones flag, then earliest-open-
        milestone target date, then control id.

        Read-only — POA&M creation + milestone transitions are
        deferred to a future release per docs/releases/plans/v0.10.2-plan.md §2.

        Returns:
            ``list[dict]`` of ``ControlGap`` records (POA&Ms are
            stored as gaps with milestone history) as JSON-
            serializable dicts. Empty list if the store directory
            doesn't exist or contains no records.
        """
        from evidentia_core.poam_store import list_poams

        return [p.model_dump(mode="json") for p in list_poams()]

    @server.tool()
    def verify_signed_artifact(
        ar_path: str,
        require_signature: bool = True,
        expected_sigstore_identity: str | None = None,
        expected_sigstore_issuer: str | None = None,
        verify_key_path: str | None = None,
        dsse_bundle_path: str | None = None,
    ) -> dict[str, Any]:
        """Verify an OSCAL Assessment Result file's signatures + digests.

        Wraps :func:`evidentia_core.oscal.verify.verify_ar_file` (v0.7.x+)
        as an MCP-surface tool so AI clients (Claude Desktop, Claude
        Code) can verify Evidentia-emitted OSCAL ARs end-to-end without
        shelling out to the CLI. Exposes the supply-chain provenance
        moat (Sigstore + GPG + back-matter SHA-256 digests) directly to
        the operator's chat agent — Evidentia's competitive
        differentiator §6.1.A moat trinity item 3.

        Notes:
        - Verifies in this order: back-matter SHA-256 digests, then
          GPG ``.asc`` signature (if present), then Sigstore bundle
          (``.sigstore.json`` if present). When ``require_signature``
          is True (default), EITHER GPG OR Sigstore satisfies the
          requirement.
        - Production audit pipelines SHOULD set both
          ``expected_sigstore_identity`` AND ``expected_sigstore_issuer``
          to pin signer identity; otherwise the verifier falls back
          to an UnsafeNoOp policy that accepts any signer (with a
          structured warning surfaced in the returned report's
          ``warnings`` list).
        - Identity pinning is both-or-neither (F-V109-1, the cosign
          model): supplying exactly one of the two ``expected_sigstore_*``
          arguments is rejected with a ``ValueError`` rather than
          silently verifying under the any-signer policy.
        - Read-only — never mutates the artifact.

        Args:
            ar_path: Filesystem path to the ``.oscal-ar.json`` file.
                Resolved against ``--allow-root`` when set.
            require_signature: When True (default), absence of any
                signature is a failure.
            expected_sigstore_identity: Required signer identity (email
                or OIDC subject) for Sigstore. Both-or-neither with
                ``expected_sigstore_issuer``.
            expected_sigstore_issuer: Required Sigstore identity issuer
                (e.g., ``https://token.actions.githubusercontent.com``).
                Both-or-neither with ``expected_sigstore_identity``.
            verify_key_path: Filesystem path to the PEM-encoded Ed25519
                or RSA public key used for DSSE envelope verification.
                Resolved against ``--allow-root`` when set. When ``None``
                the DSSE path is skipped. Signing stays CLI-only; this
                tool is read-only.
            dsse_bundle_path: Filesystem path to an explicit DSSE bundle
                (``.dsse.json``). Resolved against ``--allow-root`` when
                set. When ``None`` the verifier looks for the co-located
                ``<ar>.dsse.json`` sidecar automatically.

        Returns:
            JSON-serializable verification report — ``ar_path``,
            ``digest_checks`` (list of per-back-matter-resource
            digest outcomes), ``signature_valid``, ``errors`` (list
            of human-readable failure reasons), ``warnings``,
            ``dsse_signature_valid`` (bool or None when not checked),
            ``dsse_signer_key_id`` (SHA-256 hex of the signing key's
            SPKI), ``dsse_algorithm`` (``"ed25519"`` or
            ``"rsa-pss-sha256"``), ``collection_completeness``
            (whether the embedded evidence is all that the collection
            runs set out to read: ``value`` is ``complete``,
            ``incomplete`` or ``not-recorded``, ``remarks`` gives the
            reason, and ``problems`` lists where the document states
            something else, which fails it; None without collector
            evidence or when a digest does not fit).

        Raises:
            FileNotFoundError: ``ar_path`` does not exist (or
                resolves outside the bound ``--allow-root``).
            ValueError: exactly one of ``expected_sigstore_identity``
                / ``expected_sigstore_issuer`` was supplied.
        """
        import dataclasses

        from evidentia_core.oscal.verify import verify_ar_file

        # F-V109-1: the tool schema can't express both-or-neither, so
        # guard here. The SDK surfaces the raise as a structured tool
        # error (same pattern as the FileNotFoundError below), not a
        # stack trace.
        if (expected_sigstore_identity is None) != (expected_sigstore_issuer is None):
            raise ValueError(
                "expected_sigstore_identity and "
                "expected_sigstore_issuer must be provided together; "
                "identity pinning requires both (cosign model)."
            )

        candidate = Path(ar_path).expanduser()
        if resolved_allow_root is not None:
            path = validate_within(candidate, resolved_allow_root)
        else:
            path = candidate.resolve(strict=False)
        if not path.exists():
            raise FileNotFoundError(f"OSCAL AR file not found: {path}")

        def _resolve_opt(candidate_str: str | None) -> Path | None:
            """Resolve an optional path through the same allow-root gate."""
            if candidate_str is None:
                return None
            cand = Path(candidate_str).expanduser()
            return (
                validate_within(cand, resolved_allow_root)
                if resolved_allow_root is not None
                else cand.resolve(strict=False)
            )

        verify_key_resolved = _resolve_opt(verify_key_path)
        dsse_bundle_resolved = _resolve_opt(dsse_bundle_path)

        report = verify_ar_file(
            path,
            require_signature=require_signature,
            expected_sigstore_identity=expected_sigstore_identity,
            expected_sigstore_issuer=expected_sigstore_issuer,
            verify_key_path=verify_key_resolved,
            dsse_bundle_path=dsse_bundle_resolved,
        )
        # VerifyReport is a stdlib @dataclass (not Pydantic), so go
        # through dataclasses.asdict + add the computed properties
        # MCP consumers rely on for the pass/fail summary.
        report_dict: dict[str, Any] = dataclasses.asdict(report)
        report_dict["ar_path"] = str(report.ar_path)
        report_dict["status"] = report.status
        report_dict["overall_valid"] = report.overall_valid
        report_dict["digests_valid"] = report.digests_valid
        report_dict["has_verification_surface"] = report.has_verification_surface
        return report_dict

    @server.tool()
    def get_catalog_native(
        framework_id: Literal["au-ism", "cisa-scuba", "bsi-grundschutz-plus-plus"],
        bundle_sha256: Annotated[str, Field(pattern="^[0-9a-f]{64}$")],
    ) -> Annotated[CallToolResult, NativeBundle]:
        """Return the exact source bundle for the requested catalog generation."""
        try:
            with native_operation() as budget:
                selection = NativeReadRequest.model_validate(
                    {"framework_id": framework_id, "bundle_sha256": bundle_sha256}
                )
                try:
                    catalog = FrameworkRegistry().get_catalog(selection.framework_id)
                except (FileNotFoundError, KeyError):
                    raise NativeSourceError("native_source_unavailable") from None
                bundle = catalog.native_source
                if bundle is None:
                    raise NativeSourceError("native_source_unavailable")
                if bundle.bundle_sha256 != selection.bundle_sha256:
                    raise NativeSourceError("catalog_generation_changed")
                data = bundle.model_dump(mode="json")
                text = json.dumps(data, ensure_ascii=True, allow_nan=False, separators=(",", ":"))
                budget.check()
                return CallToolResult(content=[TextContent(type="text", text=text)], structured_content=data)
        except (NativeSourceError, PydanticSerializationError) as error:
            code = _native_tool_refusal(error)
            if code is None:
                raise
            raise ToolError(code) from None

    # Only this new tool declares closed arguments. Its raw argument gate runs
    # before SDK preprocessing, and every old tool contract remains intact.
    native_tool = server._tool_manager.get_tool("get_catalog_native")
    if native_tool is None:
        raise RuntimeError("Native catalog tool registration failed")
    native_tool.fn_metadata.arg_model.model_config = {
        **native_tool.fn_metadata.arg_model.model_config,
        "extra": "forbid",
    }
    native_tool.fn_metadata.arg_model.model_rebuild(force=True)
    native_tool.parameters = native_tool.fn_metadata.arg_model.model_json_schema(by_alias=True)
