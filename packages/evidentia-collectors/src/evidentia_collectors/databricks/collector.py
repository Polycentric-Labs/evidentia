"""Databricks evidence collector — main module (v0.7.8 P0.1).

Read-only collector that surfaces compliance-relevant evidence from a
Databricks workspace and emits NIST-mapped SecurityFinding objects for
each observation.

See ``evidentia_collectors.databricks.__init__`` for the public-
surface walkthrough + credential handling protocol.

Mirrors the v0.7.7 SQL collector pattern:

- Typed exception hierarchy (``DatabricksCollectorError`` /
  ``DatabricksAuthError`` / ``DatabricksPermissionError``)
- ``CollectionContext`` threaded through every emitted finding
- ``CollectionManifest`` returned by ``collect_v2()`` for completeness
  attestation
- ECS-structured audit logging via
  ``evidentia_core.audit.get_logger("evidentia.collectors.databricks")``
- Explicit ``BLIND_SPOTS`` list documenting coverage gaps

Four lists are read: access tokens, clusters, service principals and
secret scopes. Workspace audit logs and table lineage need a SQL
warehouse, and network policies need the Account API. The manifest
names those three in a warning.
"""

from __future__ import annotations

import contextlib
import inspect
import os
import re
from datetime import date
from typing import Any

from evidentia_core.audit import (
    CollectionContext,
    CollectionManifest,
    CoverageCount,
    EventAction,
    EventCategory,
    EventOutcome,
    EventType,
    get_logger,
    new_run_id,
)
from evidentia_core.models.common import (
    Severity,
    current_version,
    utc_now,
)
from evidentia_core.models.finding import (
    ComplianceStatus,
    FindingStatus,
    SecurityFinding,
)
from evidentia_core.security.egress import refuse_foreign_redirect

from evidentia_collectors._run_record import RunRecord, listed
from evidentia_collectors.databricks.mapping import (
    CLUSTER_INIT_SCRIPT_MAPPINGS,
    CLUSTER_INVENTORY_MAPPINGS,
    CLUSTER_OUTDATED_RUNTIME_MAPPINGS,
    CLUSTER_RUNTIME_NOT_DETERMINED_MAPPINGS,
    PAT_INVENTORY_MAPPINGS,
    PAT_LONG_LIVED_MAPPINGS,
    PAT_NEVER_EXPIRES_MAPPINGS,
    SECRET_SCOPE_DATABRICKS_BACKED_MAPPINGS,
    SECRET_SCOPE_INVENTORY_MAPPINGS,
    SECRET_SCOPE_KEY_VAULT_BACKED_MAPPINGS,
    SERVICE_PRINCIPAL_INACTIVE_MAPPINGS,
    SERVICE_PRINCIPAL_INVENTORY_MAPPINGS,
)

_log = get_logger("evidentia.collectors.databricks")

COLLECTOR_ID = "databricks-scan"


# ── Exceptions ──────────────────────────────────────────────────────


class DatabricksCollectorError(Exception):
    """Base for all Databricks collector errors."""


class DatabricksAuthError(DatabricksCollectorError):
    """Raised when SDK auth fails (invalid token, expired creds, etc.)."""


class DatabricksPermissionError(DatabricksCollectorError):
    """Raised when the principal lacks permission for a specific API call.

    Distinct from auth errors: auth succeeded, but the principal isn't
    authorized for the resource. Sub-checks catch this and continue
    collection — a single missing-permission doesn't fail the whole
    run.
    """


# ── Coverage gaps ───────────────────────────────────────────────────


BLIND_SPOTS: list[dict[str, str]] = [
    {
        "id": "EVIDENTIA-DATABRICKS-ACCOUNT-API-VS-WORKSPACE",
        "title": "Account-level vs. workspace-level API split",
        "description": (
            "Databricks splits its REST surface across the workspace "
            "API (per-workspace, used by data engineers) and the "
            "Account API (cross-workspace, account-admin only). The "
            "collector defaults to workspace-API-only — that's what "
            "an audit-readiness program scoped to a single workspace "
            "needs. To collect cross-workspace evidence (account-wide "
            "network configurations, workspace inventory, "
            "metastore-level grants), instantiate a separate "
            "DatabricksCollector with account-level auth and the "
            "account host URL. Operators MUST document which scope "
            "their evidence covers."
        ),
    },
    {
        "id": "EVIDENTIA-DATABRICKS-UC-SYSTEM-TABLES-PERMISSION",
        "title": "Unity Catalog `system.access.*` requires explicit grant",
        "description": (
            "The UC system tables that contain workspace audit logs + "
            "column/table lineage (system.access.audit, "
            "system.access.column_lineage, system.access.table_lineage) "
            "require explicit USE CATALOG + SELECT grants on the "
            "`system` catalog, and a SQL warehouse to run the query. "
            "The collector does not read them, and every manifest "
            "says so in a warning. Operators must collect audit logs "
            "and lineage separately."
        ),
    },
    {
        "id": "EVIDENTIA-DATABRICKS-PAT-MANAGEMENT-PERMISSION",
        "title": "PAT inventory requires `token_management` permission",
        "description": (
            "The collector lists the PATs of every user through the "
            "token management API, which Databricks reserves for "
            "administrators. A principal without the "
            "`token_management` permission or the workspace-admin "
            "role is refused. The run then has no PAT evidence at "
            "all: the manifest is incomplete, names the refused call "
            "and carries no PAT count."
        ),
    },
    {
        "id": "EVIDENTIA-DATABRICKS-CLUSTER-TERMINATED-30-DAYS",
        "title": "Clusters terminated more than 30 days ago are not listed",
        "description": (
            "The clusters API returns pinned clusters, active clusters "
            "and clusters terminated within the last 30 days. Older "
            "ones are left out by Databricks, not by the collector, so "
            "the manifest still says complete. To show what ran "
            "earlier in an audit period, operators must collect on a "
            "schedule shorter than 30 days or use the workspace audit "
            "logs."
        ),
    },
    {
        "id": "EVIDENTIA-DATABRICKS-CLUSTER-INIT-SCRIPT-CONTENT",
        "title": "Cluster init-script content not collectible via API",
        "description": (
            "Databricks cluster init scripts can be either workspace-"
            "file references (e.g., dbfs:/init/bootstrap.sh) or inline "
            "shell. The Workspace API surfaces the REFERENCE but does "
            "not return the script CONTENT — fetching content requires "
            "DBFS/UC-Volumes read access on the path. Init-script "
            "content matters for CM-3 + SI-2 (configuration management "
            "+ flaw remediation) since scripts often install patches. "
            "The collector reports the reference + path; operators "
            "must collect content out-of-band."
        ),
    },
    {
        "id": "EVIDENTIA-DATABRICKS-NOTEBOOK-CONTENT",
        "title": "Notebook source content not collected",
        "description": (
            "Notebooks are first-class Databricks resources but their "
            "source contains arbitrary user code (Python/SQL/Scala/R) "
            "and is not compliance-relevant per se. The collector does "
            "not enumerate notebooks. Audit-relevant notebook "
            "operations (executions, sharing changes) are in the "
            "workspace audit logs, which it does not read either."
        ),
    },
    {
        "id": "EVIDENTIA-DATABRICKS-DELTA-LIVE-TABLES-INTERNAL",
        "title": "DLT pipeline internals + lakehouse storage layer",
        "description": (
            "Delta Live Tables pipelines, materialized views, and the "
            "underlying Delta Lake storage are not enumerated, and "
            "neither is their lineage (system.access.table_lineage). "
            "For DLT evidence (pipeline definitions, expectations, "
            "lineage), operators query those surfaces separately."
        ),
    },
    {
        "id": "EVIDENTIA-DATABRICKS-CLOUD-PROVIDER-IAM",
        "title": "Underlying cloud-provider IAM not in scope",
        "description": (
            "Databricks workspaces run on AWS / Azure / GCP. The "
            "compute fabric's cloud-IAM posture (AWS IAM roles bound "
            "to clusters, Azure managed identities on Databricks "
            "workspaces, etc.) is collected by the corresponding "
            "evidentia_collectors.aws / azure / gcp collector. The "
            "Databricks collector treats cloud-IAM as out-of-scope "
            "and assumes operators run those sibling collectors as "
            "complementary evidence sources."
        ),
    },
]


# ── PAT-inventory helpers ───────────────────────────────────────────


# A PAT is considered "long-lived" if expiry > 90 days from issuance
# OR if it has no expiry. The 90-day threshold mirrors the
# OWASP / NIST AC-2(11) recommendation for credential rotation
# cadence.
_LONG_LIVED_THRESHOLD_DAYS = 90


# The releases of Databricks Runtime under support, each with the last day of
# that support, as listed in December 2026 at
# https://docs.databricks.com/aws/en/release-notes/runtime/. Release 19 gets a
# last day when it becomes an LTS release.
_SUPPORTED_RUNTIMES: dict[tuple[int, ...], date | None] = {
    (14, 3): date(2027, 2, 1),
    (15, 4): date(2027, 8, 19),
    (16, 4): date(2028, 5, 9),
    (17, 3): date(2028, 10, 22),
    (18,): date(2029, 6, 10),
    (19,): None,
}
_NEWEST_KNOWN_RUNTIME = max(_SUPPORTED_RUNTIMES)

# The releases whose support had ended by then, from
# https://docs.databricks.com/aws/en/release-notes/runtime/eos. Those before
# 14.3 are left out, because every release older than the oldest supported one
# has ended.
_ENDED_RUNTIMES = frozenset(
    (major, minor)
    for major, minors in {15: (0, 1, 2, 3), 16: (0, 1, 2, 3), 17: (0, 1, 2), 18: (0, 1, 2)}.items()
    for minor in minors
)

# The clusters API takes 18 LTS as "18.x" and as "18.3.x".
_SECOND_NAMES: dict[tuple[int, ...], tuple[int, ...]] = {(18, 3): (18,)}

_RUNTIME_NAME = re.compile(r"(\d+)\.(\d+|x)(?:\.(?:\d+|x))?(?=-|$)")


def _runtime_release(runtime: str) -> tuple[int, ...] | None:
    """Read the release from a runtime name, such as (17, 3) from "17.3.x-photon-scala2.13".

    A name without a minor version gives the major one: (19,) from
    "19.x-scala2.13". Release 18 LTS is (18,) under both of its names. A name of
    another form gives None. Clusters of managed pipelines have one, for example
    "dlt:17.3.1-delta-pipelines".
    """
    match = _RUNTIME_NAME.match(runtime.lower())
    if match is None:
        return None
    major, minor = match.groups()
    release = (int(major),) if minor == "x" else (int(major), int(minor))
    return _SECOND_NAMES.get(release, release)


def _release_name(release: tuple[int, ...]) -> str:
    return ".".join(map(str, release))


def _extra_lts_from_env() -> frozenset[str]:
    """Read the runtimes that the operator adds to the supported ones.

    ``DATABRICKS_EXTRA_LTS_RUNTIMES`` holds a comma-separated list, for a
    release that this version of the package does not know yet or that
    Databricks supports for longer. Each entry is a runtime name or the start
    of one. Case, spaces and empty entries do not count.

    Example::

        export DATABRICKS_EXTRA_LTS_RUNTIMES="20.x,17.2.x-photon"
    """
    raw = os.environ.get("DATABRICKS_EXTRA_LTS_RUNTIMES", "")
    if not raw:
        return frozenset()
    values = (entry.strip().lower() for entry in raw.split(","))
    return frozenset(v for v in values if v)


def _is_supported(runtime: str, today: date) -> bool | None:
    """Say whether Databricks supports a runtime, or None if this package cannot tell.

    A release is without support only when the vendor's lists say so. One that
    they do not name proves nothing.
    """
    # Runtime names do not say LTS, so an entry like "20.x-lts" stands for "20.x".
    extra = tuple(filter(None, (entry.replace("-lts", "") for entry in _extra_lts_from_env())))
    if runtime.lower().startswith(extra):
        return True
    release = _runtime_release(runtime)
    if release is None:
        return None
    if release in _SUPPORTED_RUNTIMES:
        last_day = _SUPPORTED_RUNTIMES[release]
        return last_day is None or today <= last_day
    # "14.x" may be 14.3, so without a minor version only the major one is compared.
    oldest = min(_SUPPORTED_RUNTIMES)[: len(release)]
    return False if release in _ENDED_RUNTIMES or release < oldest else None


# ── Main collector class ────────────────────────────────────────────


def _same_origin_transport(workspace_client: Any) -> dict[str, Any]:
    """Return the option that makes the SDK refuse a redirect to another origin.

    The SDK follows redirects. ``requests`` drops the Authorization header on the way to another host, but not
    the headers that carry the token of a cloud provider. An SDK without the option has only that much.
    """
    if "http_adapter" not in inspect.signature(workspace_client).parameters:
        return {}
    from requests.adapters import HTTPAdapter

    class SameOriginAdapter(HTTPAdapter):
        def send(self, *args: Any, **kwargs: Any) -> Any:
            return refuse_foreign_redirect(super().send(*args, **kwargs))

    return {"http_adapter": SameOriginAdapter()}


class DatabricksCollector:
    """Read-only Databricks workspace evidence collector.

    Construct with a workspace ``host`` URL. Auth is delegated to the
    Databricks SDK's unified-auth resolver (env vars / .databrickscfg
    / cloud-provider IAM). Optionally pass an injected ``client=``
    object for testing — must be a stand-in for
    ``databricks.sdk.WorkspaceClient``.

    Use as a context manager so the SDK client is released cleanly::

        with DatabricksCollector(host="https://...") as c:
            findings, manifest = c.collect_v2()
        if not manifest.is_complete:
            print(manifest.incomplete_reason)
    """

    def __init__(
        self,
        *,
        host: str | None = None,
        client: Any | None = None,
        block_private_ips: bool = True,
    ) -> None:
        if not host and client is None:
            raise DatabricksCollectorError(
                "DatabricksCollector requires either host= or client= (an injected WorkspaceClient for testing)."
            )
        self._host = host
        self._client = client
        self._owns_client = client is None
        # SECURE-BY-DEFAULT (threat-model T2): default-on SSRF guard,
        # enforced at the client-factory path (_ensure_client) where the
        # workspace host is bound. Operators on an internal/private
        # Databricks workspace must opt out via block_private_ips=False
        # (--allow-private-ips on the CLI).
        self._block_private_ips = block_private_ips
        # F-V1010-S1: the host + validated public IPs so the request paths
        # (test_connection + every sub-check) can PIN resolution through the
        # SDK's HTTP calls. The databricks-sdk uses requests/urllib3, which
        # resolve via socket.getaddrinfo, so the pin holds. Empty for an
        # injected test client (the caller owns its destination).
        self._pinned_host: str = ""
        self._pinned_ips: list[str] = []
        # Cached on first call to test_connection() so subsequent
        # sub-checks don't re-probe the SDK.
        self._cached_user_name: str | None = None
        self._cached_workspace_url: str | None = None
        self._cached_sdk_version: str | None = None
        self._record = RunRecord()

    # ── Lifecycle ───────────────────────────────────────────────────

    def __enter__(self) -> DatabricksCollector:
        self._ensure_client()
        return self

    def __exit__(self, *_: object) -> None:
        self.close()

    def close(self) -> None:
        # The Databricks SDK's WorkspaceClient is stateless w.r.t.
        # connection lifecycle — there's no .close() on the client
        # itself. We just drop our reference so a future call to
        # _ensure_client() rebuilds.
        if self._owns_client:
            self._client = None

    def _ensure_client(self) -> Any:
        if self._client is not None:
            return self._client
        # SECURE-BY-DEFAULT (threat-model T2): refuse a workspace host
        # that resolves to a private / loopback / link-local / metadata
        # address before the SDK client (which would issue outbound
        # requests) is constructed. Runs only on the owned-client path —
        # an injected test client skips it. A connection-class refusal
        # surfaces as DatabricksAuthError per the typed hierarchy.
        if self._host is not None:
            from evidentia_core.network_guard import (
                SSRFBlockedError,
                _extract_host,
                enforce_public_host,
            )

            try:
                self._pinned_ips = enforce_public_host(
                    self._host,
                    subsystem=COLLECTOR_ID,
                    block_private=self._block_private_ips,
                )
            except SSRFBlockedError as exc:
                raise DatabricksAuthError(str(exc)) from exc
            self._pinned_host = _extract_host(self._host)
        try:
            # Lazy import — the SDK is in [databricks] optional extra.
            from databricks.sdk import WorkspaceClient
        except ImportError as e:
            raise DatabricksCollectorError(
                "databricks-sdk is not installed. Install via:\n    pip install evidentia-collectors[databricks]"
            ) from e

        try:
            self._client = WorkspaceClient(host=self._host, **_same_origin_transport(WorkspaceClient))
        except Exception as e:
            raise DatabricksAuthError(f"Failed to construct Databricks WorkspaceClient: {e}") from e
        return self._client

    def _resolution_pin(self) -> Any:
        """Context manager pinning the validated resolution for SDK calls.

        F-V1010-S1: the databricks-sdk re-resolves the workspace host
        (via requests/urllib3 -> socket.getaddrinfo) on each new
        connection, so the pin must wrap the request region, not just
        client construction. No-op when ``_pinned_ips`` is empty
        (injected client / opt-out), keeping SNI / Host / cert
        verification on the hostname.
        """
        from evidentia_core.network_guard import pin_resolved_host

        return pin_resolved_host(self._pinned_host, self._pinned_ips)

    def test_connection(self) -> dict[str, str]:
        """Probe SDK auth + populate cached identity. Idempotent."""
        client = self._ensure_client()
        try:
            with self._resolution_pin():
                me = client.current_user.me()
        except Exception as e:
            raise DatabricksAuthError(f"current_user.me() failed — auth misconfigured? {e}") from e

        self._cached_user_name = getattr(me, "user_name", None) or "unknown"
        # workspace_id is part of the SDK config; we read it from the
        # client's config object rather than a separate API call.
        self._cached_workspace_url = getattr(getattr(client, "config", None), "host", None) or self._host or "unknown"
        try:
            from databricks.sdk import version as _sdk_version_mod

            self._cached_sdk_version = getattr(_sdk_version_mod, "__version__", "unknown")
        except Exception:
            self._cached_sdk_version = "unknown"
        return {
            "user_name": self._cached_user_name,
            "workspace": self._cached_workspace_url,
            "sdk_version": self._cached_sdk_version,
        }

    def _build_context(self, run_id: str) -> CollectionContext:
        user = self._cached_user_name or "unknown"
        workspace = self._cached_workspace_url or "unknown"
        return CollectionContext(
            collector_id=COLLECTOR_ID,
            collector_version=current_version(),
            run_id=run_id,
            credential_identity=f"databricks-user:{user}",
            source_system_id=f"databricks:{user}@{workspace}",
            filter_applied={"user": user, "workspace": workspace},
        )

    # ── Sub-check: PAT inventory (v0.7.8 P0.1 first slice) ──────────

    def _pat_inventory_findings(self, client: Any, context: CollectionContext) -> tuple[list[SecurityFinding], int]:
        """List workspace PATs and emit findings for security posture.

        Emits:

        - Per-PAT inventory finding (status=RESOLVED): one per token
          with `creation_time`, `expiry_time`, `comment`, owner.
        - PAT_LONG_LIVED finding (severity=MEDIUM) — for any PAT with
          expiry > 90 days from creation.
        - PAT_NEVER_EXPIRES finding (severity=HIGH) — for any PAT
          with no expiry set.

        Returns the findings and the number of tokens listed.

        See PAT-management API:
        https://docs.databricks.com/api/workspace/tokenmanagement
        """
        findings: list[SecurityFinding] = []
        try:
            tokens = list(client.token_management.list())
        except DatabricksPermissionError:
            raise
        except Exception as e:
            # v0.7.9 (closes v0.7.8 F-V08-CR-MEDIUM): use the SDK's
            # typed error hierarchy rather than a message-string
            # heuristic. databricks.sdk.errors.PermissionDenied +
            # Unauthenticated are documented + stable across SDK
            # versions >= 0.20.
            try:
                from databricks.sdk.errors import (
                    PermissionDenied as _SdkPermissionDenied,
                )
                from databricks.sdk.errors import (
                    Unauthenticated as _SdkUnauthenticated,
                )

                if isinstance(e, (_SdkPermissionDenied, _SdkUnauthenticated)):
                    raise DatabricksPermissionError(
                        "PAT inventory requires token_management or "
                        "workspace-admin permission; SDK "
                        f"{type(e).__name__}: {e}"
                    ) from e
            except ImportError:
                # Older SDK without the typed error module; fall back
                # to the v0.7.8 message-string heuristic so older
                # operator deployments still get the permission-flag
                # behavior.
                msg = str(e).lower()
                if "permission" in msg or "not authorized" in msg:
                    raise DatabricksPermissionError(
                        f"PAT inventory requires token_management or workspace-admin permission; SDK denied: {e}"
                    ) from e
            raise DatabricksCollectorError(f"PAT inventory call failed: {e}") from e

        # Per-PAT inventory findings — RESOLVED status because each
        # entry is just an enumeration (not a problem). Long-lived /
        # never-expires sub-findings emit as ACTIVE separately.
        undated = 0
        for tok in tokens:
            tok_id = getattr(tok, "token_id", "unknown")
            owner = getattr(tok, "owner_id", "unknown")
            comment = getattr(tok, "comment", "") or "(no comment)"
            created_at_ms = getattr(tok, "creation_time", None)
            expiry_ms = getattr(tok, "expiry_time", None)
            findings.append(
                SecurityFinding(
                    title=f"Databricks PAT {tok_id}",
                    description=(
                        f"Personal Access Token owned by {owner}. "
                        f"Comment: {comment!r}. created_at_ms="
                        f"{created_at_ms}, expiry_ms={expiry_ms}."
                    ),
                    severity=Severity.INFORMATIONAL,
                    status=FindingStatus.RESOLVED,
                    # v0.10.0: PAT inventory is informational
                    # enumeration, not a pass/fail check.
                    compliance_status=ComplianceStatus.UNKNOWN,
                    resource_id=str(tok_id),
                    resource_type="Databricks::PAT",
                    raw_data={
                        "token_id": str(tok_id),
                        "owner_id": str(owner),
                        "comment": str(comment),
                        "creation_time_ms": created_at_ms,
                        "expiry_time_ms": expiry_ms,
                    },
                    source_system="databricks",
                    source_finding_id=f"databricks-pat:{tok_id}",
                    control_mappings=PAT_INVENTORY_MAPPINGS,
                    collection_context=context,
                )
            )

            # Long-lived / never-expires checks. Both
            # creation_time and expiry_time are SDK-supplied
            # millisecond epochs.
            if expiry_ms in (None, 0, -1):
                findings.append(
                    SecurityFinding(
                        title=(f"Databricks PAT {tok_id} has no expiry"),
                        description=(
                            "PAT was issued without an expiry date. "
                            "OWASP + NIST AC-2(11) recommend "
                            "credential rotation cadences (90 days "
                            "typical). Long-lived secrets are a "
                            "credential-leakage amplifier."
                        ),
                        severity=Severity.HIGH,
                        status=FindingStatus.ACTIVE,
                        # v0.10.0: a PAT with no expiry fails the
                        # AC-2(11) credential-rotation check.
                        compliance_status=ComplianceStatus.FAIL,
                        resource_id=str(tok_id),
                        resource_type="Databricks::PAT",
                        raw_data={
                            "token_id": str(tok_id),
                            "owner_id": str(owner),
                            "expiry_time_ms": expiry_ms,
                        },
                        source_system="databricks",
                        source_finding_id=(f"databricks-pat-never-expires:{tok_id}"),
                        control_mappings=PAT_NEVER_EXPIRES_MAPPINGS,
                        collection_context=context,
                    )
                )
                continue

            if created_at_ms is None:
                undated += 1
            else:
                lifetime_ms = int(expiry_ms) - int(created_at_ms)
                lifetime_days = lifetime_ms / (1000 * 60 * 60 * 24)
                if lifetime_days > _LONG_LIVED_THRESHOLD_DAYS:
                    findings.append(
                        SecurityFinding(
                            title=(
                                f"Databricks PAT {tok_id} lifetime "
                                f"is {lifetime_days:.0f} days "
                                f"(> {_LONG_LIVED_THRESHOLD_DAYS} "
                                f"day threshold)"
                            ),
                            description=(
                                "PAT lifetime exceeds the 90-day "
                                "rotation threshold (NIST AC-2(11)). "
                                "Long-lived tokens accumulate "
                                "compromise risk over time. Rotate "
                                "or shorten the expiry."
                            ),
                            severity=Severity.MEDIUM,
                            status=FindingStatus.ACTIVE,
                            # v0.10.0: a PAT lifetime exceeding the
                            # 90-day rotation threshold fails the
                            # AC-2(11) check.
                            compliance_status=ComplianceStatus.FAIL,
                            resource_id=str(tok_id),
                            resource_type="Databricks::PAT",
                            raw_data={
                                "token_id": str(tok_id),
                                "owner_id": str(owner),
                                "lifetime_days": round(lifetime_days, 1),
                                "threshold_days": (_LONG_LIVED_THRESHOLD_DAYS),
                            },
                            source_system="databricks",
                            source_finding_id=(f"databricks-pat-long-lived:{tok_id}"),
                            control_mappings=PAT_LONG_LIVED_MAPPINGS,
                            collection_context=context,
                        )
                    )

        if undated:
            self._record.error(
                f"access tokens: {undated} of {len(tokens)} have no creation time, so their lifetime was not checked"
            )
        return findings, len(tokens)

    # ── Sub-check: cluster compliance ───────────────────────────────

    def _cluster_compliance_findings(
        self, client: Any, context: CollectionContext
    ) -> tuple[list[SecurityFinding], int]:
        """List workspace clusters and emit configuration-management findings.

        Emits:

        - Per-cluster inventory finding (RESOLVED, INFORMATIONAL) — captures
          cluster_id, name, runtime_version, node_type, autoscale config.
          Maps to CM-8 + CM-2.
        - Per-cluster outdated-runtime finding (ACTIVE, MEDIUM) when
          Databricks no longer supports the runtime. Maps to SI-2 +
          CM-2(2).
        - Per-cluster finding that the runtime was not determined (ACTIVE,
          LOW, UNKNOWN), for a release that is on neither of the vendor's
          lists and for a name without a release. Maps to SI-2.
        - Per-cluster init-script-present finding (RESOLVED, LOW) —
          informational; init scripts are inventoried for CM-3 even though
          their content can't be collected from this surface (see
          EVIDENTIA-DATABRICKS-CLUSTER-INIT-SCRIPT-CONTENT BLIND_SPOT).

        Returns the findings and the number of clusters listed.
        """
        findings: list[SecurityFinding] = []
        try:
            clusters = list(client.clusters.list())
        except Exception as e:
            msg = str(e).lower()
            if "permission" in msg or "not authorized" in msg:
                raise DatabricksPermissionError(f"Cluster inventory denied: {e}") from e
            raise DatabricksCollectorError(f"Cluster inventory call failed: {e}") from e

        today = utc_now().date()
        supported = {
            _release_name(release): f" (until {last_day})" if last_day else ""
            for release, last_day in _SUPPORTED_RUNTIMES.items()
            if last_day is None or today <= last_day
        }
        newest = _release_name(_NEWEST_KNOWN_RUNTIME)
        without_runtime = 0
        not_judged: list[str] = []
        for cl in clusters:
            cluster_id = getattr(cl, "cluster_id", "unknown")
            name = getattr(cl, "cluster_name", "unknown")
            runtime = getattr(cl, "spark_version", None)
            node_type = getattr(cl, "node_type_id", None)
            autoscale = getattr(cl, "autoscale", None)
            init_scripts = getattr(cl, "init_scripts", None) or []

            findings.append(
                SecurityFinding(
                    title=f"Databricks cluster {name}",
                    description=(
                        f"Cluster {cluster_id} (name={name!r}) runs "
                        f"runtime={runtime!r} on node_type={node_type!r}. "
                        f"autoscale={autoscale!r}. "
                        f"init_scripts_count={len(init_scripts)}."
                    ),
                    severity=Severity.INFORMATIONAL,
                    status=FindingStatus.RESOLVED,
                    # v0.10.0: cluster inventory is informational
                    # enumeration, not a pass/fail check.
                    compliance_status=ComplianceStatus.UNKNOWN,
                    source_system="databricks",
                    source_finding_id=f"databricks-cluster:{cluster_id}",
                    resource_id=str(cluster_id),
                    resource_type="Databricks::Cluster",
                    raw_data={
                        "cluster_id": str(cluster_id),
                        "cluster_name": str(name),
                        "spark_version": runtime,
                        "node_type_id": node_type,
                        "init_scripts_count": len(init_scripts),
                    },
                    control_mappings=CLUSTER_INVENTORY_MAPPINGS,
                    collection_context=context,
                )
            )

            if not runtime:
                without_runtime += 1
            elif (is_supported := _is_supported(runtime, today)) is None:
                not_judged.append(f"{name} ({runtime})")
                release = _runtime_release(runtime)
                if release is None:
                    reason = "its name does not give a release"
                elif release > _NEWEST_KNOWN_RUNTIME:
                    reason = f"it is newer than release {newest}, the newest one that this collector knows"
                else:
                    reason = (
                        f"release {_release_name(release)} is neither on Databricks' list of supported releases "
                        "nor on its list of ended ones"
                    )
                findings.append(
                    SecurityFinding(
                        title=f"Databricks cluster {name} runtime not determined",
                        description=(
                            f"Cluster {cluster_id} runs runtime {runtime!r}. Whether Databricks supports it was not "
                            f"determined, because {reason}. Look it up at "
                            f"https://docs.databricks.com/aws/en/release-notes/runtime/. The environment variable "
                            f"DATABRICKS_EXTRA_LTS_RUNTIMES adds a runtime to the supported ones."
                        ),
                        severity=Severity.LOW,
                        status=FindingStatus.ACTIVE,
                        compliance_status=ComplianceStatus.UNKNOWN,
                        source_system="databricks",
                        source_finding_id=f"databricks-cluster-runtime-not-determined:{cluster_id}",
                        resource_id=str(cluster_id),
                        resource_type="Databricks::Cluster",
                        raw_data={
                            "cluster_id": str(cluster_id),
                            "spark_version": runtime,
                            "newest_known_runtime": newest,
                        },
                        control_mappings=CLUSTER_RUNTIME_NOT_DETERMINED_MAPPINGS,
                        collection_context=context,
                    )
                )
            elif not is_supported:
                findings.append(
                    SecurityFinding(
                        title=(f"Databricks cluster {name} runtime is outdated"),
                        description=(
                            f"Cluster {cluster_id} runs runtime "
                            f"{runtime!r}, which Databricks no longer "
                            f"supports. Supported releases: "
                            f"{', '.join(release + until for release, until in supported.items())}. "
                            "Outdated runtimes accumulate Spark + JVM "
                            "+ Databricks platform CVEs over time. "
                            "Plan an upgrade to a supported release."
                        ),
                        severity=Severity.MEDIUM,
                        status=FindingStatus.ACTIVE,
                        # v0.10.0: an outdated cluster runtime fails
                        # the SI-2 flaw-remediation check.
                        compliance_status=ComplianceStatus.FAIL,
                        source_system="databricks",
                        source_finding_id=(f"databricks-cluster-outdated-runtime:{cluster_id}"),
                        resource_id=str(cluster_id),
                        resource_type="Databricks::Cluster",
                        raw_data={
                            "cluster_id": str(cluster_id),
                            "spark_version": runtime,
                            "current_lts_allowlist": list(supported),
                        },
                        control_mappings=(CLUSTER_OUTDATED_RUNTIME_MAPPINGS),
                        collection_context=context,
                    )
                )

            if init_scripts:
                # Init-script REFERENCES are present. Content is not
                # collectible from this surface (see BLIND_SPOT). Emit
                # as RESOLVED, LOW — informational evidence.
                findings.append(
                    SecurityFinding(
                        title=(
                            f"Databricks cluster {name} has "
                            f"{len(init_scripts)} init script"
                            f"{'s' if len(init_scripts) != 1 else ''}"
                        ),
                        description=(
                            f"Cluster {cluster_id} has init-script "
                            f"references inventoried "
                            f"({len(init_scripts)} entries). Content "
                            "review is operator-driven via DBFS / UC "
                            "Volumes (see "
                            "EVIDENTIA-DATABRICKS-CLUSTER-INIT-SCRIPT-"
                            "CONTENT BLIND_SPOT)."
                        ),
                        severity=Severity.LOW,
                        status=FindingStatus.RESOLVED,
                        # v0.10.0: init-script references are
                        # informational (content not collectible from
                        # this API surface — see BLIND_SPOT).
                        compliance_status=ComplianceStatus.UNKNOWN,
                        source_system="databricks",
                        source_finding_id=(f"databricks-cluster-init-scripts:{cluster_id}"),
                        resource_id=str(cluster_id),
                        resource_type="Databricks::Cluster",
                        raw_data={
                            "cluster_id": str(cluster_id),
                            "init_scripts_count": len(init_scripts),
                        },
                        control_mappings=CLUSTER_INIT_SCRIPT_MAPPINGS,
                        collection_context=context,
                    )
                )

        if without_runtime:
            self._record.error(
                f"clusters: {without_runtime} of {len(clusters)} report no runtime version, so it was not checked"
            )
        if not_judged:
            self._record.warn(
                f"clusters: {len(not_judged)} of {len(clusters)} run a runtime that this collector cannot judge, "
                f"because it is newer than release {newest}, is on neither of Databricks' lists or has a name "
                f"without a release: {listed(not_judged)}"
            )
        return findings, len(clusters)

    # ── Sub-check: service principals ───────────────────────────────

    def _service_principal_findings(self, client: Any, context: CollectionContext) -> tuple[list[SecurityFinding], int]:
        """List workspace service principals and emit AC-2 + AC-3 findings.

        Emits:

        - Per-SP inventory finding (RESOLVED, INFORMATIONAL) — captures
          application_id, display_name, active state, group memberships.
          Maps to AC-2 + AC-3.
        - Inactive-SP finding (ACTIVE, MEDIUM) — fires when active=false.
          Maps to AC-2(3) Disable Inactive Accounts.

        Returns the findings and the number of service principals listed.
        """
        findings: list[SecurityFinding] = []
        try:
            principals = list(client.service_principals.list())
        except Exception as e:
            msg = str(e).lower()
            if "permission" in msg or "not authorized" in msg:
                raise DatabricksPermissionError(f"Service principal inventory denied: {e}") from e
            raise DatabricksCollectorError(f"Service principal inventory call failed: {e}") from e

        without_state = 0
        for sp in principals:
            sp_id = getattr(sp, "id", "unknown")
            app_id = getattr(sp, "application_id", "unknown")
            display_name = getattr(sp, "display_name", "unknown")
            # The SDK leaves this at None when the answer has no such field.
            active = getattr(sp, "active", None)
            if active is None:
                without_state += 1
            groups = getattr(sp, "groups", None) or []

            findings.append(
                SecurityFinding(
                    title=(f"Databricks service principal {display_name}"),
                    description=(
                        f"Service principal {sp_id} "
                        f"(application_id={app_id}, "
                        f"display_name={display_name!r}) is "
                        f"active={'unknown' if active is None else active}. "
                        f"group_memberships_count={len(groups)}."
                    ),
                    severity=Severity.INFORMATIONAL,
                    status=FindingStatus.RESOLVED,
                    # v0.10.0: service principal inventory is
                    # informational enumeration, not a pass/fail check.
                    compliance_status=ComplianceStatus.UNKNOWN,
                    source_system="databricks",
                    source_finding_id=f"databricks-sp:{sp_id}",
                    resource_id=str(sp_id),
                    resource_type="Databricks::ServicePrincipal",
                    raw_data={
                        "id": str(sp_id),
                        "application_id": str(app_id),
                        "display_name": str(display_name),
                        "active": None if active is None else bool(active),
                        "group_memberships_count": len(groups),
                    },
                    control_mappings=(SERVICE_PRINCIPAL_INVENTORY_MAPPINGS),
                    collection_context=context,
                )
            )

            if active is not None and not active:
                findings.append(
                    SecurityFinding(
                        title=(f"Inactive service principal {display_name} still enabled"),
                        description=(
                            "Service principal is marked inactive in "
                            "the workspace identity graph but remains "
                            "enabled. Inactive non-interactive "
                            "accounts that aren't disabled are an "
                            "attack surface — disable + revoke "
                            "associated tokens."
                        ),
                        severity=Severity.MEDIUM,
                        status=FindingStatus.ACTIVE,
                        # v0.10.0: an inactive-but-enabled service
                        # principal fails the AC-2(3) disable-inactive
                        # check.
                        compliance_status=ComplianceStatus.FAIL,
                        source_system="databricks",
                        source_finding_id=(f"databricks-sp-inactive:{sp_id}"),
                        resource_id=str(sp_id),
                        resource_type="Databricks::ServicePrincipal",
                        raw_data={
                            "id": str(sp_id),
                            "application_id": str(app_id),
                            "active": False,
                        },
                        control_mappings=(SERVICE_PRINCIPAL_INACTIVE_MAPPINGS),
                        collection_context=context,
                    )
                )

        if without_state:
            self._record.error(
                f"service principals: {without_state} of {len(principals)} do not say whether they are active"
            )
        return findings, len(principals)

    # ── Sub-check: secret scopes ────────────────────────────────────

    def _secret_scope_findings(self, client: Any, context: CollectionContext) -> tuple[list[SecurityFinding], int]:
        """List workspace secret scopes and emit SC-12 findings.

        Emits:

        - Per-scope inventory finding (RESOLVED, INFORMATIONAL) — captures
          name, backend_type. Maps to SC-12 + IA-5.
        - Databricks-backed scope finding (RESOLVED, LOW) — informational;
          recommends Key Vault / Secrets Manager backing for higher-
          assurance deployments.
        - Key-Vault-backed scope finding (RESOLVED, INFORMATIONAL) —
          positive finding; documents the preferred SC-12 posture.

        Returns the findings and the number of secret scopes listed.
        """
        findings: list[SecurityFinding] = []
        try:
            scopes = list(client.secrets.list_scopes())
        except Exception as e:
            msg = str(e).lower()
            if "permission" in msg or "not authorized" in msg:
                raise DatabricksPermissionError(f"Secret scope inventory denied: {e}") from e
            raise DatabricksCollectorError(f"Secret scope inventory call failed: {e}") from e

        without_backend = 0
        for sc in scopes:
            name = getattr(sc, "name", "unknown")
            backend_type = getattr(sc, "backend_type", None)
            backend_str = str(backend_type) if backend_type is not None else "unknown"

            findings.append(
                SecurityFinding(
                    title=f"Databricks secret scope {name}",
                    description=(f"Secret scope {name!r} uses backend_type={backend_str}."),
                    severity=Severity.INFORMATIONAL,
                    status=FindingStatus.RESOLVED,
                    # v0.10.0: secret-scope inventory is informational
                    # enumeration, not a pass/fail check.
                    compliance_status=ComplianceStatus.UNKNOWN,
                    source_system="databricks",
                    source_finding_id=f"databricks-secret-scope:{name}",
                    resource_id=str(name),
                    resource_type="Databricks::SecretScope",
                    raw_data={
                        "name": str(name),
                        "backend_type": backend_str,
                    },
                    control_mappings=SECRET_SCOPE_INVENTORY_MAPPINGS,
                    collection_context=context,
                )
            )

            backend_lower = backend_str.lower()
            if "azure_keyvault" in backend_lower or "keyvault" in backend_lower:
                findings.append(
                    SecurityFinding(
                        title=(f"Secret scope {name} uses Azure Key Vault backing (preferred SC-12 posture)"),
                        description=(
                            "Azure Key Vault-backed scope delegates "
                            "secret encryption to a cloud-provider "
                            "KMS. This is the preferred posture for "
                            "SC-12 in regulated environments."
                        ),
                        severity=Severity.INFORMATIONAL,
                        status=FindingStatus.RESOLVED,
                        # v0.10.0: Azure Key Vault-backed scope is the
                        # preferred SC-12 posture — passes the check.
                        compliance_status=ComplianceStatus.PASS,
                        source_system="databricks",
                        source_finding_id=(f"databricks-secret-scope-keyvault:{name}"),
                        resource_id=str(name),
                        resource_type="Databricks::SecretScope",
                        raw_data={
                            "name": str(name),
                            "backend_type": backend_str,
                        },
                        control_mappings=(SECRET_SCOPE_KEY_VAULT_BACKED_MAPPINGS),
                        collection_context=context,
                    )
                )
            elif "databricks" in backend_lower:
                findings.append(
                    SecurityFinding(
                        title=(f"Secret scope {name} uses Databricks-backed storage (consider KMS-backed)"),
                        description=(
                            "Databricks-backed scope encrypts secrets "
                            "with a workspace-controlled key. For "
                            "higher-assurance deployments (FedRAMP, "
                            "financial), Azure Key Vault-backed or "
                            "AWS Secrets Manager-backed scopes are "
                            "preferred — they delegate key management "
                            "to the cloud provider's hardened KMS."
                        ),
                        severity=Severity.LOW,
                        status=FindingStatus.RESOLVED,
                        # v0.10.0: Databricks-backed scope works but
                        # is below the preferred SC-12 posture
                        # (KMS-backed) — surface as WARNING for high-
                        # assurance environments.
                        compliance_status=ComplianceStatus.WARNING,
                        source_system="databricks",
                        source_finding_id=(f"databricks-secret-scope-databricks-backed:{name}"),
                        resource_id=str(name),
                        resource_type="Databricks::SecretScope",
                        raw_data={
                            "name": str(name),
                            "backend_type": backend_str,
                        },
                        control_mappings=(SECRET_SCOPE_DATABRICKS_BACKED_MAPPINGS),
                        collection_context=context,
                    )
                )
            else:
                # The SDK also turns a backend type it does not know into None.
                without_backend += 1

        if without_backend:
            self._record.error(
                f"secret scopes: {without_backend} of {len(scopes)} report no known backend type, "
                "so their storage was not checked"
            )
        return findings, len(scopes)

    # ── High-level orchestration ────────────────────────────────────

    def collect(self, *, dry_run: bool = False) -> list[SecurityFinding]:
        """Run every enabled sub-check and return merged findings.

        Backward-compatible v0.6 API. Callers wanting the manifest
        should use :meth:`collect_v2`.
        """
        if dry_run:
            _log.info(
                action=EventAction.COLLECT_STARTED,
                message="Databricks dry-run — no API calls made",
                category=[EventCategory.CONFIGURATION],
                types=[EventType.INFO],
                evidentia={"dry_run": True},
            )
            return []
        findings, _manifest = self.collect_v2()
        return findings

    def collect_v2(self, *, run_id: str | None = None) -> tuple[list[SecurityFinding], CollectionManifest]:
        """Run every enabled sub-check and return findings + manifest.

        A sub-check that fails does not stop the others. Its reason goes
        into the manifest, which then says the run is incomplete, and it
        has no entry in ``coverage_counts``: a list that could not be
        read is not an empty one.
        """
        if run_id is None:
            run_id = new_run_id()

        try:
            self.test_connection()
        except DatabricksCollectorError:
            raise
        except Exception as e:
            raise DatabricksAuthError(f"Could not establish Databricks SDK auth: {e}") from e

        client = self._ensure_client()
        context = self._build_context(run_id)
        self._record = record = RunRecord()
        record.warn("not read by this collector: workspace audit logs, table lineage, network policies")
        findings: list[SecurityFinding] = []
        coverage: list[CoverageCount] = []

        with _log.scope(
            trace_id=run_id,
            user={"id": context.credential_identity},
            evidentia={
                "run_id": run_id,
                "collector": {
                    "id": COLLECTOR_ID,
                    "version": current_version(),
                },
                "workspace": self._cached_workspace_url,
            },
        ):
            _log.info(
                action=EventAction.COLLECT_STARTED,
                message=(f"Databricks collection starting for {self._cached_user_name}@{self._cached_workspace_url}"),
                category=[EventCategory.CONFIGURATION],
                types=[EventType.START],
            )

            # F-V1010-S1: hold the validated-resolution pin across every
            # sub-check's SDK calls (the SDK re-resolves the host per new
            # connection). No-op when _pinned_ips is empty.
            for resource_type, sub_check in (
                ("databricks-pat", self._pat_inventory_findings),
                ("databricks-cluster", self._cluster_compliance_findings),
                ("databricks-service-principal", self._service_principal_findings),
                ("databricks-secret-scope", self._secret_scope_findings),
            ):
                try:
                    with self._resolution_pin():
                        found, listed = sub_check(client, context)
                    findings.extend(found)
                    # Nothing is filtered out: every listed resource matches.
                    coverage.append(
                        CoverageCount(
                            resource_type=resource_type,
                            scanned=listed,
                            matched_filter=listed,
                            collected=len(found),
                        )
                    )
                except DatabricksPermissionError as e:
                    record.error(f"{sub_check.__name__}: {e}")
                    _log.warning(
                        action=EventAction.COLLECT_FAILED,
                        outcome=EventOutcome.FAILURE,
                        message=(f"Sub-check {sub_check.__name__} permission-denied: {e}"),
                        error={
                            "type": "DatabricksPermissionError",
                            "message": str(e),
                        },
                    )
                except DatabricksCollectorError as e:
                    record.error(f"{sub_check.__name__}: {e}")
                    _log.warning(
                        action=EventAction.COLLECT_FAILED,
                        outcome=EventOutcome.FAILURE,
                        message=(f"Sub-check {sub_check.__name__} failed: {e}"),
                        error={
                            "type": type(e).__name__,
                            "message": str(e),
                        },
                    )

            outcome = EventOutcome.SUCCESS if record.is_complete else EventOutcome.FAILURE
            _log.info(
                action=EventAction.COLLECT_COMPLETED,
                outcome=outcome,
                message=(f"Databricks collection completed: {len(findings)} findings, {len(record.errors)} errors"),
                category=[EventCategory.CONFIGURATION],
                types=[EventType.END],
            )

        manifest = CollectionManifest(
            run_id=run_id,
            collector_id=COLLECTOR_ID,
            collector_version=current_version(),
            collection_started_at=context.collected_at,
            collection_finished_at=utc_now(),
            source_system_ids=[
                f"databricks:{self._cached_user_name or 'unknown'}@{self._cached_workspace_url or 'unknown'}"
            ],
            filters_applied={
                "user": self._cached_user_name or "unknown",
                "workspace": self._cached_workspace_url or "unknown",
            },
            coverage_counts=coverage,
            total_findings=len(findings),
            empty_categories=[count.resource_type for count in coverage if count.collected == 0],
            **record.manifest_fields(COLLECTOR_ID),
        )

        with contextlib.suppress(Exception):
            # Final manifest-emission log entry — failures here MUST
            # NOT break collect_v2 since the findings + manifest are
            # already prepared.
            _log.info(
                action=EventAction.COLLECT_COMPLETED,
                message=(
                    f"Databricks manifest emitted: run_id={run_id}, findings={len(findings)}, "
                    f"errors={len(record.errors)}"
                ),
                category=[EventCategory.CONFIGURATION],
                types=[EventType.INFO],
            )

        return findings, manifest
