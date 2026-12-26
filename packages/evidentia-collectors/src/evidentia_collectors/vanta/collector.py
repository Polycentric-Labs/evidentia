"""Vanta evidence collector — main module (v0.7.9 P0.4 first slice).

Read-only collector that pulls a Vanta-managed vendor inventory via
the Vanta Public API (https://api.vanta.com) and emits NIST 800-53
+ OCC 2013-29 + FRB SR 13-19 + FFIEC Vendor Management mapped
SecurityFinding objects. See `evidentia_collectors.vanta.__init__`
for the public-surface walkthrough + credential handling protocol.

Mirrors the v0.7.7 Okta + v0.7.8 Snowflake collector pattern:

- Typed exception hierarchy (``VantaCollectorError`` /
  ``VantaAuthError`` / ``VantaConnectionError`` / ``VantaQueryError``)
- ``CollectionContext`` threaded through every emitted finding
- ``CollectionManifest`` returned by ``collect_v2()`` for completeness
  attestation
- ECS-structured audit logging via
  ``evidentia_core.audit.get_logger("evidentia.collectors.vanta")``
- Explicit ``BLIND_SPOTS`` list documenting coverage gaps
- httpx-based REST client (no Vanta SDK dep — ``httpx>=0.27`` is
  already a base dep of evidentia-collectors)

v0.7.9 P0.4 first slice ships the foundational scaffolding + ONE
complete evidence source (Vanta vendor inventory). Subsequent
slices in the v0.7.9 cycle will add Vanta control-test evidence,
ongoing-monitoring posture changes, and the other 3 vendor-risk
collectors (Drata / BitSight / SecurityScorecard) following the
same pattern.

Defensive parsing: Vanta's Public API field shapes are documented at
https://developer.vanta.com/ but field names + nesting can vary by
API version. The collector treats every JSON field other than
``id`` + ``name`` as Optional, passes the full per-vendor JSON dict
through to the SecurityFinding's ``metadata`` field unchanged so
operators get the full Vanta payload + the collector keeps working
even if the API adds or renames fields.
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

from evidentia_core.audit import (
    CollectionContext,
    CollectionManifest,
    CoverageCount,
    EventAction,
    EventOutcome,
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
from evidentia_core.plugins.collectors import (
    BaseSaaSCollector,
    SaaSAuthError,
    SaaSCollectorError,
    SaaSConnectionError,
    SaaSQueryError,
)

from evidentia_collectors._run_record import RunRecord, listed
from evidentia_collectors.vanta.mapping import (
    VENDOR_HIGH_RISK_MAPPINGS,
    VENDOR_INVENTORY_MAPPINGS,
)

if TYPE_CHECKING:
    import httpx


_log = get_logger("evidentia.collectors.vanta")

COLLECTOR_ID = "vanta-scan"

# Default Vanta Public API base URL. Override via the ``base_url``
# constructor argument for staging / dev tenants.
DEFAULT_BASE_URL = "https://api.vanta.com"

# Hard cap on vendor enumeration. Vanta orgs typically have <500
# vendors; the cap protects against accidental unbounded
# pagination if the cursor-loop logic encounters a malformed
# response. Operators with >2000 vendors should override.
DEFAULT_MAX_VENDORS = 2000

# Per-page count for paginated endpoints. Vanta's documented
# upper-bound is 100; the collector requests this to minimize
# request count.
DEFAULT_PAGE_SIZE = 100

# Connect + read timeout (seconds). Vanta's API is generally fast;
# 30s default leaves headroom for slow regions without making
# transient failures hang.
DEFAULT_TIMEOUT_SECONDS = 30.0

# Where a vendor record may state a risk level. Vanta documents the first two
# fields. The others are names that reshaped or exported records use.
_RISK_LEVEL_FIELDS = (
    "inherentRiskLevel",
    "residualRiskLevel",
    "riskTier",
    "risk_tier",
    "riskLevel",
    "risk_level",
    "riskRating",
    "risk_rating",
    "riskClass",
    "risk_class",
    "severity",
    "tier",
    "risk",
)
_RISK_BLOCKS = ("riskAssessment", "risk_assessment", "assessment", "risk_summary", "riskSummary")
_RISK_BLOCK_FIELDS = ("tier", "level", "severity", "rating", "class")

_HIGH_RISK_LEVELS = frozenset({"HIGH", "CRITICAL", "SEVERE"})
_RISK_LEVELS = _HIGH_RISK_LEVELS | {"MEDIUM", "LOW"}


# ── Typed exception hierarchy ──────────────────────────────────────
# v0.8.0 P0.4 / M-4: VantaCollectorError now subclasses
# SaaSCollectorError + the three typed errors multi-inherit from
# their generic SaaS* counterparts, preserving the existing
# `pytest.raises(VantaAuthError)` test semantics + adding the
# generic-class-hierarchy behavior so `pytest.raises(SaaSAuthError)`
# also matches.


class VantaCollectorError(SaaSCollectorError):
    """Base class for all Vanta collector failures."""


class VantaAuthError(VantaCollectorError, SaaSAuthError):
    """Authentication / authorization failure — 401 / 403 from the API.

    Distinguished from query errors so callers can surface a clear
    'check your VANTA_API_TOKEN' message rather than a generic
    'something went wrong' message.
    """


class VantaConnectionError(VantaCollectorError, SaaSConnectionError):
    """Network / TLS / timeout failure — could not reach api.vanta.com."""


class VantaQueryError(VantaCollectorError, SaaSQueryError):
    """A specific API call failed (4xx / 5xx other than auth, or a
    malformed response). Surfaced inside ``collect_v2`` and recorded
    in the manifest's ``errors`` list rather than failing the whole
    collection — partial evidence is more useful than no evidence.
    """


# ── BLIND_SPOTS list ───────────────────────────────────────────────

BLIND_SPOTS: list[dict[str, str]] = [
    {
        "id": "EVIDENTIA-VANTA-CONTROL-TESTS-DEFERRED",
        "title": ("Vanta control test results not yet collected"),
        "description": (
            "Vanta's per-control test evidence (the SOC-2-readiness "
            "signal that drives most operators' Vanta usage) is "
            "exposed via /v1/controls + /v1/control-tests but is NOT "
            "enumerated in the v0.7.9 P0.4 first slice. The collector "
            "ships vendor-inventory only; control test pull-in lands "
            "in a follow-up slice."
        ),
    },
    {
        "id": "EVIDENTIA-VANTA-OAUTH-CLIENT-CREDENTIALS",
        "title": ("OAuth 2.0 client-credentials flow not yet implemented"),
        "description": (
            "The collector authenticates via static Bearer token "
            "(Personal Access Token or pre-acquired OAuth access "
            "token). The full OAuth 2.0 client-credentials grant "
            "(token exchange + automatic refresh) lands in a "
            "follow-up slice. Operators using OAuth today should "
            "supply a pre-acquired access token via the env var."
        ),
    },
    {
        "id": "EVIDENTIA-VANTA-WEBHOOK-EVENTS",
        "title": ("Vanta webhook event ingestion not implemented"),
        "description": (
            "Vanta supports webhook subscriptions for vendor + control "
            "state changes (push model). The collector is pull-only "
            "in v0.7.9 P0.4 first slice. Webhook ingestion would be "
            "a separate v0.8.x feature once the API surface for "
            "receiving + verifying webhook signatures lands in "
            "evidentia-api."
        ),
    },
    {
        "id": "EVIDENTIA-VANTA-FIELD-SHAPE-DEFENSIVE",
        "title": ("Vendor JSON shape parsed defensively"),
        "description": (
            "The collector extracts only the well-known ``id`` + "
            "``name`` fields explicitly; everything else is "
            "passed through to the SecurityFinding's ``metadata`` "
            "field as-is. If Vanta's API renames or restructures "
            "fields, the collector keeps producing inventory "
            "evidence but specific field-derived signals (e.g., "
            "Vanta's risk-tier flag → high-risk-finding upgrade) "
            "may not trigger until the parser is updated. The run "
            "then carries a warning with the number of vendors "
            "whose risk level it could not read."
        ),
    },
]


# ── Collector ──────────────────────────────────────────────────────


class VantaCollector(BaseSaaSCollector):
    """Vanta vendor-inventory collector.

    Args:
        api_token: Vanta API token. Either a Personal Access Token
            (developer / scripting use) or an OAuth 2.0 access
            token pre-acquired via client-credentials grant. Both
            pass ``Authorization: Bearer <token>``. Sourced from
            the ``VANTA_API_TOKEN`` env var per the secret-handling
            protocol — never log or echo the token value.
        base_url: API base URL. Default
            ``https://api.vanta.com``. Override for staging /
            dev tenants.
        max_vendors: Hard cap on vendor enumeration; defaults to
            :data:`DEFAULT_MAX_VENDORS`. Operators with very large
            inventories should override; operators wanting a
            preview run can set this lower.
        timeout_seconds: HTTP connect + read timeout per request.
            Default :data:`DEFAULT_TIMEOUT_SECONDS`.
        client: Optional pre-configured ``httpx.Client``. When
            provided, the collector does NOT close it on exit
            (caller-owned). When None, the collector creates +
            owns its own client.

    Raises:
        VantaAuthError: missing API token at construction time.
    """

    # v0.8.0 P0.4 / M-4: Drive BaseSaaSCollector behavior via class
    # attributes. The base handles auth-token validation, httpx
    # client lifecycle (__enter__/__exit__/_ensure_client), and
    # GET + auth/connection/query error normalization (_get).
    # VantaCollector adds Vanta-specific cursor-based pagination
    # + the per-vendor finding projection below.
    COLLECTOR_ID = "vanta-scan"
    DEFAULT_BASE_URL = "https://api.vanta.com"
    TOKEN_ENV_VAR = "VANTA_API_TOKEN"
    DEFAULT_TIMEOUT_SECONDS = 30.0
    AUTH_ERROR_CLASS = VantaAuthError
    CONNECTION_ERROR_CLASS = VantaConnectionError
    QUERY_ERROR_CLASS = VantaQueryError

    def __init__(
        self,
        *,
        api_token: str | None = None,
        base_url: str = DEFAULT_BASE_URL,
        max_vendors: int = DEFAULT_MAX_VENDORS,
        timeout_seconds: float = DEFAULT_TIMEOUT_SECONDS,
        client: httpx.Client | None = None,
        block_private_ips: bool = True,
    ) -> None:
        super().__init__(
            api_token=api_token,
            base_url=base_url,
            timeout_seconds=timeout_seconds,
            client=client,
            block_private_ips=block_private_ips,
        )
        self._max_vendors = max_vendors

    def _paginate(self, path: str, record: RunRecord, **params: Any) -> list[Any]:
        """Pull a paginated endpoint to its natural end or the hard cap.

        Vanta uses cursor-based pagination: ``results`` holds the list in
        ``data`` and, in ``pageInfo``, ``hasNextPage`` and ``endCursor``.
        A response without ``pageInfo`` is the last page. A flat list in
        ``results`` with ``pageInfo`` beside it is accepted too. Stopping
        for any other reason goes into ``record``.
        """
        out: list[Any] = []
        cursor: str | None = None
        while True:
            page_params = dict(params)
            page_params.setdefault("pageSize", DEFAULT_PAGE_SIZE)
            if cursor:
                page_params["pageCursor"] = cursor
            data = self._get(path, **page_params)
            results = data.get("results")
            if isinstance(results, dict):
                data, results = results, results.get("data")
            if not isinstance(results, list):
                record.error(f"vendors: GET {path} answered without a vendor list this collector knows")
                return out
            out.extend(results)
            page_info = data.get("pageInfo") or data.get("page_info") or {}
            known = isinstance(page_info, dict)
            has_next = known and bool(page_info.get("hasNextPage") or page_info.get("has_next_page"))
            if record.reached("max_vendors", self._max_vendors, len(out), more=has_next, what="vendors"):
                return out[: self._max_vendors]
            if not known:
                record.error("vendors: Vanta sent paging details in an unknown form, so any next page was not read")
                return out
            if not has_next:
                return out
            next_cursor = page_info.get("endCursor") or page_info.get("end_cursor")
            if not next_cursor or not isinstance(next_cursor, str) or next_cursor == cursor:
                # Following a missing or repeated cursor would loop forever.
                record.error("vendors: Vanta offered a next page without a usable cursor, so it was not read")
                return out
            cursor = next_cursor

    # ── public collect API ─────────────────────────────────────────

    def collect(self) -> list[SecurityFinding]:
        """Legacy single-return collect. Use :meth:`collect_v2` for
        the manifest-aware contract."""
        findings, _manifest = self.collect_v2()
        return findings

    def collect_v2(
        self,
    ) -> tuple[list[SecurityFinding], CollectionManifest]:
        """Pull Vanta vendor inventory + emit NIST/OCC-mapped findings.

        Returns:
            ``(findings, manifest)`` — findings is the SecurityFinding
            list; manifest carries CollectionContext + per-source
            coverage counts + any non-fatal errors.
        """
        run_id = new_run_id()
        context = CollectionContext(
            collector_id=COLLECTOR_ID,
            collector_version=current_version(),
            run_id=run_id,
            credential_identity="vanta-api-token",
            source_system_id="vanta",
        )
        _log.info(
            action=EventAction.COLLECT_STARTED,
            outcome=EventOutcome.UNKNOWN,
            message="Vanta collection started",
            evidentia={"run_id": run_id, "collector_id": COLLECTOR_ID},
        )
        findings: list[SecurityFinding] = []
        record = RunRecord()
        record.warn("not read by this collector: control tests, ongoing monitoring events")
        scanned = 0
        try:
            vendors = record.objects(self._paginate("/v1/vendors", record), "vendors")
            scanned = len(vendors)
            for v in vendors:
                findings.extend(self._vendor_to_findings(v, context))
            if unrated := [self._vendor_name(v) for v in vendors if not self._risk_levels(v)]:
                record.warn(
                    f"vendors: {len(unrated)} of {scanned} have no risk level that this collector can read, "
                    f"so a high risk would not show: {listed(unrated)}"
                )
        except VantaAuthError:
            # Auth failures are fatal — no point continuing.
            _log.warning(
                action=EventAction.COLLECT_FAILED,
                outcome=EventOutcome.FAILURE,
                message="Vanta authentication failed",
                evidentia={"run_id": run_id, "collector_id": COLLECTOR_ID},
            )
            raise
        except (VantaConnectionError, VantaQueryError) as exc:
            record.error(f"vendors: {exc}")
            _log.warning(
                action=EventAction.COLLECT_FAILED,
                outcome=EventOutcome.FAILURE,
                message=f"Vanta vendor collection failed: {exc!r}",
                evidentia={"run_id": run_id, "collector_id": COLLECTOR_ID},
                error={"type": type(exc).__name__, "message": str(exc)},
            )

        manifest = CollectionManifest(
            run_id=run_id,
            collector_id=COLLECTOR_ID,
            collector_version=current_version(),
            collection_started_at=context.collected_at,
            collection_finished_at=utc_now(),
            source_system_ids=["vanta"],
            filters_applied={"max_vendors": str(self._max_vendors)},
            coverage_counts=[
                CoverageCount(
                    resource_type="vanta-vendor",
                    scanned=scanned,
                    matched_filter=scanned,
                    collected=scanned,
                ),
            ],
            total_findings=len(findings),
            **record.manifest_fields(COLLECTOR_ID),
        )

        # v0.7.12 P3 closure of v0.7.9 M-3: drop over-defensive
        # contextlib.suppress wrapping. `_log.info` is the audit
        # logger and should never raise; if it does, that's a bug
        # worth surfacing rather than silently swallowing.
        _log.info(
            action=EventAction.COLLECT_COMPLETED,
            outcome=(EventOutcome.SUCCESS if manifest.is_complete else EventOutcome.UNKNOWN),
            message=(f"Vanta collection finished: {len(findings)} finding(s) across {scanned} vendor(s)"),
            evidentia={
                "run_id": run_id,
                "collector_id": COLLECTOR_ID,
                "vendor_count": scanned,
                "finding_count": len(findings),
            },
        )

        return findings, manifest

    # ── per-vendor mapping ─────────────────────────────────────────

    @staticmethod
    def _vendor_name(vendor: dict[str, Any]) -> str:
        return str(vendor.get("name") or vendor.get("displayName") or vendor.get("vendorName") or "unknown")

    def _vendor_to_findings(self, vendor: dict[str, Any], context: CollectionContext) -> list[SecurityFinding]:
        """Project a Vanta vendor JSON dict into one or more findings.

        Always emits an inventory finding (RESOLVED + INFORMATIONAL
        — it's evidence-of-collection, not a gap). When Vanta has
        flagged the vendor as high-risk, emits an additional ACTIVE
        finding at MEDIUM severity calling for operator review.
        """
        # Defensive extraction — id + name are well-known; everything
        # else flows through to metadata.
        vendor_id = str(vendor.get("id") or vendor.get("vendorId") or "unknown")
        vendor_name = self._vendor_name(vendor)
        out: list[SecurityFinding] = [
            SecurityFinding(
                title=f"Vanta vendor inventoried: {vendor_name}",
                description=(
                    f"Vendor {vendor_name!r} (Vanta id: {vendor_id}) "
                    "is present in the operator's Vanta vendor "
                    "register. The full Vanta payload is preserved "
                    "in this finding's metadata for cross-tool "
                    "correlation; see the v0.7.9 P0.1 evidentia "
                    "tprm vendor surface for the curated TPRM "
                    "inventory."
                ),
                severity=Severity.INFORMATIONAL,
                status=FindingStatus.RESOLVED,
                # v0.10.0: vendor inventory is informational
                # enumeration — passing-by-default per spec rules
                # for vendor-risk SaaS dashboards.
                compliance_status=ComplianceStatus.UNKNOWN,
                source_system="vanta",
                source_finding_id=f"vendor-inventory:{vendor_id}",
                resource_type="vanta-vendor",
                resource_id=vendor_id,
                collection_context=context,
                control_mappings=VENDOR_INVENTORY_MAPPINGS,
                raw_data={"vanta_vendor_record": vendor},
            )
        ]
        # If Vanta tags the vendor as high-risk via any of the
        # documented or de-facto field names, emit an additional
        # finding so operators get a discrete review prompt rather
        # than burying the signal in the inventory metadata.
        if self._is_high_risk(vendor):
            out.append(
                SecurityFinding(
                    title=(f"Vanta-flagged high-risk vendor: {vendor_name}"),
                    description=(
                        f"Vendor {vendor_name!r} (Vanta id: "
                        f"{vendor_id}) carries a HIGH or CRITICAL "
                        "risk-tier flag in the operator's Vanta "
                        "register. Recommended action: review "
                        "Vanta's underlying assessment + confirm "
                        "ongoing-monitoring cadence in the v0.7.9 "
                        "P0.1 evidentia tprm vendor record + "
                        "consider whether contractual remediation "
                        "is warranted per OCC 2013-29 §III.A.4."
                    ),
                    severity=Severity.MEDIUM,
                    status=FindingStatus.ACTIVE,
                    # v0.10.0: Vanta's HIGH/CRITICAL risk-tier flag
                    # is a failed vendor-risk-tier check pending
                    # operator review per OCC 2013-29 §III.A.4.
                    compliance_status=ComplianceStatus.FAIL,
                    source_system="vanta",
                    source_finding_id=(f"vendor-high-risk:{vendor_id}"),
                    resource_type="vanta-vendor",
                    resource_id=vendor_id,
                    collection_context=context,
                    control_mappings=VENDOR_HIGH_RISK_MAPPINGS,
                    raw_data={"vanta_vendor_record": vendor},
                )
            )
        return out

    @classmethod
    def _is_high_risk(cls, vendor: dict[str, Any]) -> bool:
        """Say whether any risk level in the record is a high one."""
        return not _HIGH_RISK_LEVELS.isdisjoint(cls._risk_levels(vendor))

    @staticmethod
    def _risk_levels(vendor: dict[str, Any]) -> set[str]:
        """Return every risk level in the record, in capitals.

        The set is empty when nobody rated the vendor, which Vanta reports as
        ``UNSCORED``, and when the level sits in a field or on a scale that
        this collector does not know.
        """
        values = [vendor.get(key) for key in _RISK_LEVEL_FIELDS]
        for outer in _RISK_BLOCKS:
            block = vendor.get(outer)
            if isinstance(block, dict):
                values.extend(block.get(key) for key in _RISK_BLOCK_FIELDS)
        return {value.upper() for value in values if isinstance(value, str)} & _RISK_LEVELS
