"""Drata evidence collector — main module (v0.7.9 P0.4 second slice).

Read-only collector that pulls a Drata-managed vendor inventory via
the Drata Public API and emits NIST 800-53 + OCC 2013-29 + FRB
SR 13-19 + FFIEC Vendor Management mapped SecurityFinding objects.
See `evidentia_collectors.drata.__init__` for the public-surface
walkthrough + credential handling protocol.

Mirrors the v0.7.9 P0.4 first-slice Vanta collector pattern
(typed exception hierarchy, ECS-structured logging, BLIND_SPOTS
list, defensive field-shape parsing). Drata's vendor list is at
``/public/v2/vendors``. As at Vanta, a bearer token opens it and a
cursor leads from page to page.

v0.7.9 P0.4 second slice ships vendor-inventory only. Subsequent
slices add Drata control-test pulls + ongoing-monitoring posture
+ webhook ingestion.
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

from evidentia_collectors._run_record import RunRecord
from evidentia_collectors._vendor_risk import Ratings, read_ratings, warn_about_unread
from evidentia_collectors.drata.mapping import (
    VENDOR_HIGH_RISK_MAPPINGS,
    VENDOR_INVENTORY_MAPPINGS,
)

if TYPE_CHECKING:
    import httpx


_log = get_logger("evidentia.collectors.drata")

COLLECTOR_ID = "drata-scan"

# Default Drata Public API base URL. Drata exposes its public
# surface at https://public-api.drata.com (sub-domain split from
# the dashboard).
DEFAULT_BASE_URL = "https://public-api.drata.com"

# Hard cap on vendor enumeration. Drata orgs typically have <500
# vendors; the cap protects against accidental unbounded
# pagination if the cursor-loop logic encounters a malformed
# response.
DEFAULT_MAX_VENDORS = 2000

# Per-page count for paginated endpoints. Drata sends 50 entries
# to a request that names no number, and allows up to 500.
DEFAULT_PAGE_SIZE = 100

# Connect + read timeout (seconds).
DEFAULT_TIMEOUT_SECONDS = 30.0

# Where an answer keeps its paging details. Drata documents the first block and
# the first cursor. The others are names that a reshaped answer may use.
_PAGING_BLOCKS = ("pagination", "pageInfo", "page_info")
_CURSOR_FIELDS = ("cursor", "nextPageToken", "next_page_token", "endCursor", "end_cursor")

# Where a vendor record may state a risk level. Drata documents the first two
# fields: its console shows them as residual risk and as inherent risk. The
# others are names that reshaped or exported records use.
_RISK_LEVEL_FIELDS = (
    "risk",
    "impactLevel",
    "riskLevel",
    "risk_level",
    "riskTier",
    "risk_tier",
    "riskRating",
    "risk_rating",
    "riskClass",
    "risk_class",
    "severity",
    "tier",
)
# Drata documents the first two blocks too. They name a level on a scale that
# the customer may have defined, so not every name can be read.
_RISK_BLOCKS = (
    "inherentRiskLevel",
    "residualRiskLevel",
    "riskAssessment",
    "risk_assessment",
    "assessment",
    "risk_summary",
    "riskSummary",
)
_RISK_BLOCK_FIELDS = ("name", "level", "tier", "severity", "rating", "class")
# The request asks Drata for the first two blocks by name. These ids come with
# every answer.
_RISK_BLOCK_IDS = {"inherentRiskLevel": "inherentRiskLevelId", "residualRiskLevel": "residualRiskLevelId"}
_RISK_SCORE_FIELDS = ("inherentRisk", "residualRisk")

_HIGH_RISK_LEVELS = frozenset({"HIGH", "MAJOR", "CRITICAL", "SEVERE"})
_RISK_LEVELS = _HIGH_RISK_LEVELS | {"MODERATE", "MEDIUM", "LOW", "MINOR", "INSIGNIFICANT"}


# ── Typed exception hierarchy ──────────────────────────────────────
# v0.8.0 P0.4 / M-4: DrataCollectorError now subclasses
# SaaSCollectorError + the three typed errors multi-inherit from
# their generic SaaS* counterparts, preserving the existing
# `pytest.raises(DrataAuthError)` test semantics + adding the
# generic-class-hierarchy behavior so `pytest.raises(SaaSAuthError)`
# also matches.


class DrataCollectorError(SaaSCollectorError):
    """Base class for all Drata collector failures."""


class DrataAuthError(DrataCollectorError, SaaSAuthError):
    """Authentication / authorization failure — 401 / 403 from the API."""


class DrataConnectionError(DrataCollectorError, SaaSConnectionError):
    """Network / TLS / timeout failure — could not reach the Drata API."""


class DrataQueryError(DrataCollectorError, SaaSQueryError):
    """A specific API call failed (4xx / 5xx other than auth, or a
    malformed response). Surfaced inside ``collect_v2`` and recorded
    in the manifest's ``errors`` list rather than failing the whole
    collection.
    """


# ── BLIND_SPOTS list ───────────────────────────────────────────────

BLIND_SPOTS: list[dict[str, str]] = [
    {
        "id": "EVIDENTIA-DRATA-CONTROL-TESTS-DEFERRED",
        "title": ("Drata control test results not yet collected"),
        "description": (
            "Drata's per-control test evidence (the SOC-2 / ISO-27001 "
            "readiness signal that drives most operators' Drata usage) "
            "is exposed via /public/v2/workspaces/{workspaceId}/"
            "monitoring-tests but is NOT enumerated "
            "in the v0.7.9 P0.4 second slice. The collector ships "
            "vendor-inventory only; control test pull-in lands in a "
            "follow-up slice."
        ),
    },
    {
        "id": "EVIDENTIA-DRATA-OAUTH-CLIENT-CREDENTIALS",
        "title": ("OAuth 2.0 client-credentials flow not yet implemented"),
        "description": (
            "The collector authenticates via static Bearer token "
            "(Personal API token). The full OAuth 2.0 client-"
            "credentials grant (token exchange + automatic refresh) "
            "lands in a follow-up slice. Operators using OAuth today "
            "should supply a pre-acquired access token via the env var."
        ),
    },
    {
        "id": "EVIDENTIA-DRATA-WEBHOOK-EVENTS",
        "title": ("Drata webhook event ingestion not implemented"),
        "description": (
            "Drata supports webhook subscriptions for vendor + control "
            "state changes (push model). The collector is pull-only "
            "in v0.7.9 P0.4 second slice. Webhook ingestion would be "
            "a separate v0.8.x feature once the API surface for "
            "receiving + verifying webhook signatures lands in "
            "evidentia-api."
        ),
    },
    {
        "id": "EVIDENTIA-DRATA-FIELD-SHAPE-DEFENSIVE",
        "title": ("Vendor JSON shape parsed defensively"),
        "description": (
            "The collector extracts only the well-known ``id`` + "
            "``name`` fields explicitly; everything else is "
            "passed through to the SecurityFinding's ``raw_data`` "
            "field as-is. If Drata's API renames or restructures "
            "fields, the collector keeps producing inventory "
            "evidence but specific field-derived signals (e.g., "
            "Drata's risk-level flag → high-risk-finding upgrade) "
            "may not trigger until the parser is updated. The run "
            "then carries a warning with the number of vendors "
            "whose risk level it could not read."
        ),
    },
]


# ── Collector ──────────────────────────────────────────────────────


class DrataCollector(BaseSaaSCollector):
    """Drata vendor-inventory collector.

    Args:
        api_token: Drata Personal API token. Sourced from the
            ``DRATA_API_TOKEN`` env var per the secret-handling
            protocol — never log or echo the token value.
        base_url: API base URL. Default
            ``https://public-api.drata.com``. Override for staging /
            dev tenants.
        max_vendors: Hard cap on vendor enumeration; defaults to
            :data:`DEFAULT_MAX_VENDORS`.
        timeout_seconds: HTTP connect + read timeout per request.
        client: Optional pre-configured ``httpx.Client``. When
            provided, the collector does NOT close it on exit
            (caller-owned). When None, the collector creates +
            owns its own client.

    Raises:
        DrataAuthError: missing API token at construction time.
    """

    # v0.8.0 P0.4 / M-4: Drive BaseSaaSCollector behavior via class
    # attributes. The base handles auth-token validation, httpx
    # client lifecycle (__enter__/__exit__/_ensure_client), and
    # GET + auth/connection/query error normalization (_get).
    # DrataCollector adds Drata-specific cursor-based pagination
    # + the per-vendor finding projection below.
    COLLECTOR_ID = "drata-scan"
    DEFAULT_BASE_URL = "https://public-api.drata.com"
    TOKEN_ENV_VAR = "DRATA_API_TOKEN"
    DEFAULT_TIMEOUT_SECONDS = 30.0
    AUTH_ERROR_CLASS = DrataAuthError
    CONNECTION_ERROR_CLASS = DrataConnectionError
    QUERY_ERROR_CLASS = DrataQueryError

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

    def _paginate(self, path: str, record: RunRecord, out: list[Any], **params: Any) -> None:
        """Pull a paginated endpoint into ``out``, to its natural end or the hard cap.

        Drata uses cursor-based pagination: ``data`` holds the list, and
        ``cursor`` in ``pagination`` asks for the next page. It is null on
        the last one. Paging details in another known place count too, and
        a response without any is the last page. Stopping for any other
        reason goes into ``record``, and so does a reported total above
        what was read. An error leaves the pages before it in ``out``.
        """
        cursor: str | None = None
        total: object = None
        while True:
            page_params = dict(params)
            page_params.setdefault("size", DEFAULT_PAGE_SIZE)
            if cursor:
                page_params["cursor"] = cursor
            else:
                # Drata reports the total only on the first page.
                page_params["includeTotalCount"] = True
            data = self._get(path, **page_params)
            # v0.7.9 P0.4 Continuous H-2: explicit-key priority order
            # rather than `or`-fall-through. Falsy `[]` (legitimate
            # empty page) shouldn't fall through to alternative keys
            # — it's a real response shape that means "no results
            # this page".
            if "data" in data and isinstance(data["data"], list):
                results = data["data"]
            elif "results" in data and isinstance(data["results"], list):
                results = data["results"]
            elif "vendors" in data and isinstance(data["vendors"], list):
                results = data["vendors"]
            else:
                record.error(f"vendors: GET {path} answered without a vendor list this collector knows")
                return
            out.extend(results)
            paging: Any = next((data[block] for block in _PAGING_BLOCKS if data.get(block)), {})
            # A block without a cursor field belongs to a way of paging that is not followed here.
            known = isinstance(paging, dict) and (not paging or any(field in paging for field in _CURSOR_FIELDS))
            details = {**data, **paging} if known else data
            next_cursor = next((details[field] for field in _CURSOR_FIELDS if details.get(field)), None)
            total = details.get("totalCount") or details.get("total") or total
            if record.reached("max_vendors", self._max_vendors, len(out), more=bool(next_cursor), what="vendors"):
                del out[self._max_vendors :]
                return
            if not known:
                record.error("vendors: Drata sent paging details in an unknown form, so any next page was not read")
                return
            if not next_cursor:
                record.expect(total, len(out), "vendors")
                return
            if not isinstance(next_cursor, str) or next_cursor == cursor:
                # Following a repeated cursor would loop forever.
                record.error("vendors: Drata offered a next page without a usable cursor, so it was not read")
                return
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
        """Pull Drata vendor inventory + emit NIST/OCC-mapped findings."""
        run_id = new_run_id()
        context = CollectionContext(
            collector_id=COLLECTOR_ID,
            collector_version=current_version(),
            run_id=run_id,
            credential_identity="drata-api-token",
            source_system_id="drata",
        )
        _log.info(
            action=EventAction.COLLECT_STARTED,
            outcome=EventOutcome.UNKNOWN,
            message="Drata collection started",
            evidentia={"run_id": run_id, "collector_id": COLLECTOR_ID},
        )
        findings: list[SecurityFinding] = []
        record = RunRecord()
        record.warn("not read by this collector: control tests, ongoing monitoring events")
        rows: list[Any] = []
        try:
            self._paginate("/public/v2/vendors", record, rows, **{"expand[]": list(_RISK_BLOCK_IDS)})
        except (DrataAuthError, DrataConnectionError, DrataQueryError) as exc:
            # A token that is refused at once is fatal. Later on, an error only
            # ends the list: the vendors read before it stay.
            fatal = isinstance(exc, DrataAuthError) and not rows
            _log.warning(
                action=EventAction.COLLECT_FAILED,
                outcome=EventOutcome.FAILURE,
                message=("Drata authentication failed" if fatal else f"Drata vendor collection failed: {exc!r}"),
                evidentia={"run_id": run_id, "collector_id": COLLECTOR_ID},
                error={"type": type(exc).__name__, "message": str(exc)},
            )
            if fatal:
                raise
            record.error(f"vendors: {exc}")
        vendors = record.objects(rows, "vendors")
        scanned = len(vendors)
        for v in vendors:
            findings.extend(self._vendor_to_findings(v, context))
        warn_about_unread([(self._vendor_name(v), self._ratings(v)) for v in vendors], record)

        manifest = CollectionManifest(
            run_id=run_id,
            collector_id=COLLECTOR_ID,
            collector_version=current_version(),
            collection_started_at=context.collected_at,
            collection_finished_at=utc_now(),
            source_system_ids=["drata"],
            filters_applied={"max_vendors": str(self._max_vendors)},
            coverage_counts=[
                CoverageCount(
                    resource_type="drata-vendor",
                    scanned=scanned,
                    matched_filter=scanned,
                    collected=scanned,
                ),
            ],
            total_findings=len(findings),
            **record.manifest_fields(COLLECTOR_ID),
        )

        # v0.7.12 P3 closure of v0.7.9 M-3: drop over-defensive
        # contextlib.suppress wrapping on the audit logger.
        _log.info(
            action=EventAction.COLLECT_COMPLETED,
            outcome=(EventOutcome.SUCCESS if manifest.is_complete else EventOutcome.UNKNOWN),
            message=(f"Drata collection finished: {len(findings)} finding(s) across {scanned} vendor(s)"),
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
        """Project a Drata vendor JSON dict into one or more findings.

        Always emits an inventory finding (RESOLVED + INFORMATIONAL —
        evidence-of-collection, not a gap). When Drata has flagged the
        vendor as high-risk, emits an additional ACTIVE finding at
        MEDIUM severity calling for operator review.
        """
        vendor_id = str(vendor.get("id") or vendor.get("vendorId") or vendor.get("uuid") or "unknown")
        vendor_name = self._vendor_name(vendor)
        out: list[SecurityFinding] = [
            SecurityFinding(
                title=f"Drata vendor inventoried: {vendor_name}",
                description=(
                    f"Vendor {vendor_name!r} (Drata id: {vendor_id}) "
                    "is present in the operator's Drata vendor "
                    "register. The full Drata payload is preserved "
                    "in this finding's raw_data field for cross-tool "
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
                source_system="drata",
                source_finding_id=f"vendor-inventory:{vendor_id}",
                resource_type="drata-vendor",
                resource_id=vendor_id,
                collection_context=context,
                control_mappings=VENDOR_INVENTORY_MAPPINGS,
                raw_data={"drata_vendor_record": vendor},
            )
        ]
        if self._is_high_risk(vendor):
            out.append(
                SecurityFinding(
                    title=(f"Drata-flagged high-risk vendor: {vendor_name}"),
                    description=(
                        f"Vendor {vendor_name!r} (Drata id: "
                        f"{vendor_id}) carries a HIGH, MAJOR or "
                        "CRITICAL risk level in the operator's Drata "
                        "register. Recommended action: review "
                        "Drata's underlying assessment + confirm "
                        "ongoing-monitoring cadence in the v0.7.9 "
                        "P0.1 evidentia tprm vendor record + "
                        "consider whether contractual remediation "
                        "is warranted per OCC 2013-29 §III.A.4."
                    ),
                    severity=Severity.MEDIUM,
                    status=FindingStatus.ACTIVE,
                    # v0.10.0: a high risk level in Drata
                    # is a failed vendor-risk-tier check pending
                    # operator review per OCC 2013-29 §III.A.4.
                    compliance_status=ComplianceStatus.FAIL,
                    source_system="drata",
                    source_finding_id=(f"vendor-high-risk:{vendor_id}"),
                    resource_type="drata-vendor",
                    resource_id=vendor_id,
                    collection_context=context,
                    control_mappings=VENDOR_HIGH_RISK_MAPPINGS,
                    raw_data={"drata_vendor_record": vendor},
                )
            )
        return out

    @classmethod
    def _is_high_risk(cls, vendor: dict[str, Any]) -> bool:
        """Say whether any risk rating in the record is a high one."""
        return not _HIGH_RISK_LEVELS.isdisjoint(cls._ratings(vendor).values())

    @staticmethod
    def _ratings(vendor: dict[str, Any]) -> Ratings:
        """Return every risk rating in the record.

        ``UNSCORED`` gives no level: Drata sends it when nobody rated the
        vendor. ``NONE`` gives none either, because Drata does not document
        whether it stands for no risk or for no entry.
        """
        # An id without its block says that there is a level, but not which one.
        ids = [level_id for block, level_id in _RISK_BLOCK_IDS.items() if not vendor.get(block)]
        fields = (*_RISK_LEVEL_FIELDS, *_RISK_BLOCKS, *ids, *_RISK_SCORE_FIELDS)
        ratings = read_ratings(vendor, fields, _RISK_BLOCK_FIELDS, _RISK_LEVELS)
        for field in _RISK_SCORE_FIELDS:
            score = vendor.get(field)
            if level := _score_level(score):
                ratings[f"{field}: {score}"] = level
        return ratings


def _score_level(score: object) -> str | None:
    """Read a risk score on a scale from 1 to 5 or from 1 to 25 as HIGH or LOW.

    The record does not say which of the two scales it is.
    """
    if not isinstance(score, int) or isinstance(score, bool) or not 1 <= score <= 25:
        return None
    return "HIGH" if score in (4, 5) or score >= 16 else "LOW"
