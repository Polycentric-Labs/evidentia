"""Okta evidence collector — main module (v0.7.7 C1).

Read-only collector against Okta's Identity Engine REST API. Emits
NIST-mapped SecurityFinding objects covering MFA enforcement,
inactive accounts, privileged-role membership, password policy,
and sign-on policies.

See ``evidentia_collectors.okta.__init__`` for the public-surface
walkthrough + credential handling.
"""

from __future__ import annotations

import contextlib
from collections import Counter
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from email.utils import parsedate_to_datetime
from typing import Any
from urllib.parse import urlparse

import httpx
from evidentia_core.audit import (
    CollectionContext,
    CollectionManifest,
    CoverageCount,
    EventAction,
    EventCategory,
    EventOutcome,
    EventType,
    build_retrying,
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

from evidentia_collectors._mfa_share import judge_share
from evidentia_collectors._run_record import RunRecord
from evidentia_collectors.okta.mapping import (
    INACTIVE_ACCOUNT_MAPPINGS,
    MFA_MAPPINGS,
    PASSWORD_POLICY_MAPPINGS,
    PRIVILEGED_ACCOUNT_MAPPINGS,
    SIGN_ON_POLICY_MAPPINGS,
    USER_INVENTORY_MAPPINGS,
)

_log = get_logger("evidentia.collectors.okta")

COLLECTOR_ID = "okta-scan"

# Inactive-account threshold per AC-2(3): default 90 days. Operators
# can override at construction time.
DEFAULT_INACTIVE_THRESHOLD_DAYS = 90

# Hard cap on user enumeration to keep the collector from running
# unbounded against very large orgs. Operators can override.
DEFAULT_MAX_USERS = 10_000

# A lookup that failed on every attempt has already waited for a rate limit to
# reset. After this many in a row Okta has stopped answering, and asking for
# each remaining user would take hours without an answer.
_MFA_FAILURES_BEFORE_STOPPING = 3

# Factor states in which nobody is asked for the factor. Okta's API description
# says that a pending factor still needs an activation to complete the
# enrollment. It also lists ENROLLED, but not what that means, so a state that
# is neither here nor ACTIVE decides nothing about the user.
_FACTOR_NOT_FINISHED = "PENDING_ACTIVATION"
_FACTOR_NOT_USABLE = frozenset({_FACTOR_NOT_FINISHED, "DISABLED", "EXPIRED", "INACTIVE", "NOT_SETUP"})


# ── Typed exception hierarchy ──────────────────────────────────────


class OktaCollectorError(Exception):
    """Base class for all Okta collector failures."""


class OktaConnectionError(OktaCollectorError):
    """Connection / authentication / TLS handshake failure."""


class OktaQueryError(OktaCollectorError):
    """A specific API call failed (permission denied, missing
    resource, rate-limit). The collector continues with remaining
    queries; the error is recorded in the manifest.

    ``status_code`` carries the HTTP status that produced the error,
    when one exists, so a retry predicate can decide whether to retry
    without re-parsing the message string. ``retry_after`` is the number
    of seconds until a rate limit resets.
    """

    def __init__(self, message: str, *, status_code: int | None = None, retry_after: float | None = None) -> None:
        super().__init__(message)
        self.status_code = status_code
        self.retry_after = retry_after


# HTTP statuses a bounded retry should retry: rate limiting (429) and the
# transient 5xx class. Auth errors and other 4xx never retry.
_RETRYABLE_STATUS_CODES = frozenset({429, 500, 502, 503, 504})


def _is_retryable(exc: BaseException) -> bool:
    """Retry predicate for the bounded-retry wrapper around every request."""
    if isinstance(exc, OktaConnectionError):
        return True
    if isinstance(exc, OktaQueryError):
        return exc.status_code in _RETRYABLE_STATUS_CODES
    return False


def _seconds_until_reset(response: httpx.Response) -> float | None:
    """How long a rate-limited caller has to wait, measured on Okta's own clock."""
    try:
        reset = int(response.headers["x-rate-limit-reset"])
        answered = parsedate_to_datetime(response.headers["date"]).timestamp()
    except (KeyError, ValueError):
        return None
    return max(0.0, reset - answered + 1)


def _next_page(response: httpx.Response, body: Any) -> str | None:
    """Path and query of the next page, from the Link header or from ``_links``.

    The host of the link is dropped, so the token only goes to the org this
    collector was given.
    """
    url = response.links.get("next", {}).get("url")
    if url is None and isinstance(body, dict):
        url = ((body.get("_links") or {}).get("next") or {}).get("href")
    if not url:
        return None
    parsed = urlparse(url)
    return f"{parsed.path}?{parsed.query}" if parsed.query else parsed.path


def _objects(rows: list[Any], what: str) -> list[dict[str, Any]]:
    """The entries of one page. Any that is no object raises, because the others are not the whole list."""
    if lost := sum(not isinstance(row, dict) for row in rows):
        raise OktaQueryError(f"{what}: {lost} of {len(rows)} entries were not JSON objects, so the list was not read")
    return rows


# ── BLIND_SPOTS list ────────────────────────────────────────────────

BLIND_SPOTS: list[dict[str, str]] = [
    {
        "id": "EVIDENTIA-OKTA-WORKFLOWS-COVERAGE",
        "title": ("Okta Workflows + Identity Governance not enumerated"),
        "description": (
            "Okta Workflows (provisioning automations) and Okta "
            "Identity Governance (OIG access certifications, "
            "privileged-access requests) are separately licensed "
            "and have their own API surfaces. The collector does "
            "not enumerate either. Operators using OIG for "
            "AC-2 attestation should provide out-of-band "
            "evidence."
        ),
    },
    {
        "id": "EVIDENTIA-OKTA-RATE-LIMIT-PARTIAL",
        "title": ("API rate limits may produce partial enumeration"),
        "description": (
            "Okta's per-org rate limits (Concurrent Rate, Org Rate) can "
            "throttle large user or group enumerations. Every request "
            "retries a 429 or a transient 5xx with exponential backoff "
            "and jitter, or until the rate limit resets, up to five "
            "attempts. If the org is still rate-limited after that, the "
            "affected sub-check's error is recorded and the run "
            "continues, so the manifest reports the run as incomplete "
            "instead of the whole run failing. The MFA check asks for "
            "the factors of each active user: a user whose lookup fails "
            "counts as unknown, and the check stops asking after three "
            "such failures in a row. It passes or fails only when the "
            "unknown users cannot change the result."
        ),
    },
    {
        "id": "EVIDENTIA-OKTA-USER-MFA-FACTOR-LIFECYCLE",
        "title": ("MFA factor lifecycle (PENDING_ACTIVATION) state"),
        "description": (
            "A factor in PENDING_ACTIVATION cannot be used yet, because "
            "the user has not finished the enrollment. A user who has "
            "nothing else counts as without MFA, and the finding gives "
            "the number of these users apart. The collector cannot judge "
            "how long an activation stays open. Okta also lists a factor "
            "state ENROLLED without saying what it means: a user who has "
            "no active factor but one in that state, or in a state that "
            "Okta does not list, counts as unknown."
        ),
    },
]


# ── Main collector class ────────────────────────────────────────────


@dataclass
class _Enrollment:
    """How many of the asked users have MFA. ``not_finished`` is a part of ``without``."""

    enrolled: int = 0
    without: int = 0
    not_finished: int = 0
    unknown: Counter[str] = field(default_factory=Counter)


class OktaCollector:
    """Read-only Okta evidence collector."""

    def __init__(
        self,
        *,
        org_url: str | None = None,
        api_token: str | None = None,
        client: httpx.Client | None = None,
        inactive_threshold_days: int = DEFAULT_INACTIVE_THRESHOLD_DAYS,
        max_users: int = DEFAULT_MAX_USERS,
        max_mfa_users: int | None = None,
        block_private_ips: bool = True,
    ) -> None:
        for option, value in (("max_users", max_users), ("max_mfa_users", max_mfa_users)):
            if value is not None and value < 1:
                raise OktaCollectorError(f"{option} must be at least 1")
        if not org_url and client is None:
            raise OktaCollectorError(
                "OktaCollector requires either org_url= or client= (an injected httpx.Client for testing)."
            )
        if org_url:
            parsed = urlparse(org_url)
            if parsed.scheme != "https":
                raise OktaCollectorError(
                    "org_url must use https://. Refusing to send API tokens over a non-TLS channel."
                )
            if not parsed.hostname:
                raise OktaCollectorError(f"org_url {org_url!r} has no hostname.")
        self._org_url = org_url.rstrip("/") if org_url else None
        self._api_token = api_token
        self._client = client
        self._owns_client = client is None
        self._inactive_threshold_days = inactive_threshold_days
        self._max_users = max_users
        # The MFA check needs one request per active user, so very large
        # orgs can check fewer users than they list. None checks them all.
        self._max_mfa_users = max_mfa_users
        # SECURE-BY-DEFAULT (threat-model T2): default-on SSRF guard,
        # enforced at the client-factory path (_ensure_client). Operators
        # collecting from an internal Okta-compatible endpoint must opt
        # out via block_private_ips=False (--allow-private-ips on the CLI).
        self._block_private_ips = block_private_ips
        # F-V1010-S1: the host + validated public IPs so the request path
        # can PIN resolution through the connection (httpx re-resolves the
        # hostname when it opens a socket — a DNS-rebind between validation
        # and connection would otherwise bypass the guard). Empty for an
        # injected test client (the caller owns its destination).
        self._pinned_host: str = ""
        self._pinned_ips: list[str] = []
        self._start_run()

    def _start_run(self) -> None:
        """Forget the last run, so a reused collector does not add to it."""
        self._record = RunRecord()
        self._run_users: list[dict[str, Any]] | None = None
        # Coverage counts, filled in by the sub-checks and read by
        # collect_v2 for the manifest.
        self._users_listed = 0
        self._admin_assignments_listed = 0
        self._mfa_users_asked = 0
        self._mfa_users_known = 0
        self._policies_listed = 0

    # ── Lifecycle ───────────────────────────────────────────────────

    def __enter__(self) -> OktaCollector:
        self._ensure_client()
        return self

    def __exit__(self, *_: object) -> None:
        self.close()

    def close(self) -> None:
        if self._owns_client and self._client is not None:
            with contextlib.suppress(Exception):
                self._client.close()
            self._client = None

    def _ensure_client(self) -> httpx.Client:
        if self._client is not None:
            return self._client
        if self._org_url is None:
            raise OktaCollectorError("_ensure_client called without an org_url.")
        if self._api_token is None:
            raise OktaCollectorError("OKTA_API_TOKEN is not set; cannot authenticate against the Okta API.")
        # SECURE-BY-DEFAULT (threat-model T2): refuse an org_url that
        # resolves to a private / loopback / link-local / metadata
        # address before opening the client. A connection-class refusal
        # surfaces as OktaConnectionError per the typed hierarchy.
        from evidentia_core.network_guard import (
            SSRFBlockedError,
            _extract_host,
            enforce_public_host,
        )

        try:
            self._pinned_ips = enforce_public_host(
                self._org_url,
                subsystem=COLLECTOR_ID,
                block_private=self._block_private_ips,
            )
        except SSRFBlockedError as exc:
            raise OktaConnectionError(str(exc)) from exc
        self._pinned_host = _extract_host(self._org_url)
        self._client = httpx.Client(
            base_url=self._org_url,
            headers={
                "Authorization": f"SSWS {self._api_token}",
                "Accept": "application/json",
                "User-Agent": (
                    f"evidentia-collectors/{current_version()} (+https://github.com/polycentric-labs/evidentia)"
                ),
            },
            timeout=30.0,
        )
        return self._client

    def _request_once(self, path: str, params: dict[str, Any] | None = None) -> httpx.Response:
        """One GET attempt: pin the resolution, map connection failures,
        and raise a status-code-carrying OktaQueryError for >= 300.
        The client follows no redirect, because the token would go along.
        Returns the raw response (not parsed JSON) so a caller needing
        response headers, like the paginated user list's Link header,
        can read them.
        """
        from evidentia_core.network_guard import pin_resolved_host
        from evidentia_core.security.egress import describe_status

        client = self._ensure_client()
        # F-V1010-S1: pin the validated resolution across the request so
        # httpx's connection-time re-resolution cannot rebind to a private
        # address. No-op when _pinned_ips is empty (injected client).
        try:
            with pin_resolved_host(self._pinned_host, self._pinned_ips):
                response = client.get(path, params=params)
        except httpx.HTTPError as e:
            raise OktaConnectionError(f"GET {path} failed: {e}") from e
        if response.status_code >= 300:
            raise OktaQueryError(
                f"GET {path} returned {describe_status(response)}",
                status_code=response.status_code,
                retry_after=_seconds_until_reset(response) if response.status_code == 429 else None,
            )
        return response

    def _request(self, path: str, params: dict[str, Any] | None = None) -> httpx.Response:
        """_request_once wrapped in a bounded retry: retries
        OktaConnectionError outright, and OktaQueryError only when its
        carried HTTP status is in _RETRYABLE_STATUS_CODES (429 and the
        transient 5xx class). Auth errors and other 4xx never retry.
        """
        retrying = build_retrying(
            function_name="okta_get",
            retry_predicate=_is_retryable,
            wait_hint=lambda exc: getattr(exc, "retry_after", None),
        )
        for attempt in retrying:
            with attempt:
                return self._request_once(path, params)
        raise RuntimeError("unreachable")  # pragma: no cover

    def _api_get(self, path: str, params: dict[str, Any] | None = None) -> Any:
        return self._request(path, params).json()

    def _list(
        self,
        path: str,
        params: dict[str, Any] | None = None,
        *,
        what: str,
        limit: tuple[str, int] | None = None,
    ) -> list[dict[str, Any]]:
        """Read a list to its last page, or up to ``limit``.

        Stopping at ``limit`` is recorded as a truncation. Anything else that
        leaves entries out raises OktaQueryError, so no check mistakes a part
        of a list for all of it.
        """
        items: list[dict[str, Any]] = []
        followed: set[str] = set()
        page, page_params = path, params
        while True:
            response = self._request(page, page_params)
            try:
                body = response.json()
            except ValueError as e:
                raise OktaQueryError(f"GET {path} answered without valid JSON") from e
            rows = body.get("value") if isinstance(body, dict) else body
            if not isinstance(rows, list):
                raise OktaQueryError(f"GET {path} answered without a list this collector knows")
            items.extend(_objects(rows, what))
            following = _next_page(response, body)
            if limit and self._record.reached(*limit, len(items), more=following is not None, what=what):
                return items[: limit[1]]
            if following is None:
                return items
            if following in followed:
                raise OktaQueryError(f"GET {path}: Okta repeated the link to the next page, so it was not read")
            followed.add(following)
            page, page_params = following, None

    # ── Context + provenance ────────────────────────────────────────

    def _build_context(self, run_id: str) -> CollectionContext:
        host = urlparse(self._org_url).hostname if self._org_url else "unknown"
        return CollectionContext(
            collector_id=COLLECTOR_ID,
            collector_version=current_version(),
            run_id=run_id,
            credential_identity=f"okta-token:{host}",
            source_system_id=f"okta:{host}",
            filter_applied={"org_url": self._org_url or "unknown"},
        )

    def test_connection(self) -> dict[str, Any]:
        # /api/v1/users/me returns the token holder's user record
        # (+ associated org metadata via Set-Cookie? no — fall back
        # to /api/v1/org). Both confirm the credentials work.
        try:
            org = self._api_get("/api/v1/org")
        except OktaQueryError as e:
            raise OktaConnectionError(f"Could not query /api/v1/org: {e}") from e
        return {
            "subdomain": org.get("subdomain"),
            "company_name": org.get("companyName"),
            "status": org.get("status"),
        }

    # ── High-level orchestration ────────────────────────────────────

    def collect(self, *, dry_run: bool = False) -> list[SecurityFinding]:
        if dry_run:
            _log.info(
                action=EventAction.COLLECT_STARTED,
                message="Okta dry-run — no API calls made",
                category=[EventCategory.CONFIGURATION],
                types=[EventType.INFO],
                evidentia={"dry_run": True},
            )
            return []
        findings, _manifest = self.collect_v2()
        return findings

    def collect_v2(
        self,
    ) -> tuple[list[SecurityFinding], CollectionManifest]:
        run_id = new_run_id()
        started_at = utc_now()

        try:
            org_info = self.test_connection()
        except OktaCollectorError:
            raise
        except Exception as e:
            raise OktaConnectionError(f"Could not establish + probe Okta connection: {e}") from e

        context = self._build_context(run_id)
        self._start_run()
        record = self._record
        findings: list[SecurityFinding] = []

        with _log.scope(
            trace_id=run_id,
            user={"id": context.credential_identity},
            evidentia={
                "run_id": run_id,
                "collector": {
                    "id": COLLECTOR_ID,
                    "version": current_version(),
                },
                "org": org_info.get("subdomain"),
            },
        ):
            _log.info(
                action=EventAction.COLLECT_STARTED,
                message=(f"Okta collection starting for {org_info.get('subdomain')}"),
                category=[EventCategory.CONFIGURATION],
                types=[EventType.START],
            )

            for sub_check in (
                self._user_inventory_findings,
                self._privileged_account_findings,
                self._mfa_findings,
                self._password_policy_findings,
                self._sign_on_policy_findings,
            ):
                try:
                    findings.extend(sub_check(context))
                except OktaQueryError as e:
                    record.error(str(e))
                    _log.warning(
                        action=EventAction.COLLECT_FAILED,
                        outcome=EventOutcome.FAILURE,
                        message=f"Sub-check {sub_check.__name__} failed: {e}",
                        error={"type": "OktaQueryError", "message": str(e)},
                    )
                except Exception as e:
                    record.error(f"{sub_check.__name__}: unexpected error: {e}")
                    _log.error(
                        action=EventAction.COLLECT_FAILED,
                        outcome=EventOutcome.FAILURE,
                        message=(f"Sub-check {sub_check.__name__} unexpected error"),
                        error={"type": type(e).__name__, "message": str(e)},
                    )

            _log.info(
                action=EventAction.COLLECT_COMPLETED,
                outcome=(EventOutcome.SUCCESS if record.is_complete else EventOutcome.FAILURE),
                message=(f"Okta collection completed: {len(findings)} findings"),
                category=[EventCategory.CONFIGURATION],
                types=[EventType.END],
                evidentia={
                    "findings_count": len(findings),
                    "errors_count": len(record.errors),
                },
            )

        manifest = CollectionManifest(
            run_id=run_id,
            collector_id=COLLECTOR_ID,
            collector_version=current_version(),
            collection_started_at=started_at,
            collection_finished_at=utc_now(),
            source_system_ids=[f"okta:{org_info.get('subdomain') or 'unknown'}"],
            filters_applied={"org_url": self._org_url or "unknown"},
            coverage_counts=[
                CoverageCount(
                    resource_type="okta-user",
                    scanned=self._users_listed,
                    matched_filter=self._users_listed,
                    collected=self._users_listed,
                ),
                CoverageCount(
                    resource_type="okta-admin-assignment",
                    scanned=self._admin_assignments_listed,
                    matched_filter=self._admin_assignments_listed,
                    collected=self._admin_assignments_listed,
                ),
                CoverageCount(
                    resource_type="okta-mfa-sample",
                    scanned=self._mfa_users_asked,
                    matched_filter=self._mfa_users_asked,
                    collected=self._mfa_users_known,
                ),
                CoverageCount(
                    resource_type="okta-policy",
                    scanned=self._policies_listed,
                    matched_filter=self._policies_listed,
                    collected=self._policies_listed,
                ),
            ],
            total_findings=len(findings),
            **record.manifest_fields(COLLECTOR_ID),
        )
        return findings, manifest

    # ── Sub-checks ──────────────────────────────────────────────────

    def _list_all_users(self) -> list[dict[str, Any]]:
        """List the users, up to ``max_users``."""
        users = self._list("/api/v1/users", {"limit": 200}, what="users", limit=("max_users", self._max_users))
        self._users_listed = len(users)
        return users

    def _users_of_this_run(self) -> list[dict[str, Any]]:
        """The users, listed once and shared by the checks that need them."""
        if self._run_users is None:
            self._run_users = self._list_all_users()
        return self._run_users

    def _user_inventory_findings(self, context: CollectionContext) -> list[SecurityFinding]:
        users = self._users_of_this_run()
        active = [u for u in users if u.get("status") == "ACTIVE"]
        suspended = [u for u in users if u.get("status") == "SUSPENDED"]
        deprovisioned = [u for u in users if u.get("status") == "DEPROVISIONED"]
        if not deprovisioned:
            self._record.warn("users: Okta leaves deprovisioned users out of this list, so they were not read")
        # Full status breakdown: every distinct Okta status seen among
        # the enumerated users (a superset of the three named above:
        # covers STAGED, PROVISIONED, RECOVERY, LOCKED_OUT and
        # PASSWORD_EXPIRED too), sorted keys.
        status_counts: dict[str, int] = {}
        for u in users:
            status = u.get("status")
            if not status:
                continue
            status_counts[status] = status_counts.get(status, 0) + 1
        status_counts = dict(sorted(status_counts.items()))

        threshold = utc_now() - timedelta(days=self._inactive_threshold_days)
        inactive: list[dict[str, Any]] = []
        not_judged = 0
        for u in active:
            last_login = u.get("lastLogin")
            if last_login is None:
                # Active user that has never logged in — surface
                # as inactive
                inactive.append(u)
                continue
            try:
                ll_dt = datetime.fromisoformat(str(last_login).replace("Z", "+00:00"))
                if ll_dt.tzinfo is None:
                    ll_dt = ll_dt.replace(tzinfo=UTC)
                if ll_dt < threshold:
                    inactive.append(u)
            except (ValueError, TypeError):
                not_judged += 1
        if not_judged:
            self._record.error(
                f"inactive accounts: {not_judged} of {len(active)} active users have no readable lastLogin, "
                "so nobody can tell whether they are inactive"
            )

        out: list[SecurityFinding] = []
        out.append(
            SecurityFinding(
                title=(
                    f"Okta user inventory: {len(users)} total, "
                    f"{len(active)} ACTIVE, "
                    f"{len(suspended)} SUSPENDED, "
                    f"{len(deprovisioned)} DEPROVISIONED"
                ),
                description=(
                    f"/api/v1/users returned {len(users)} accounts "
                    f"(capped at {self._max_users}). "
                    f"AC-2 evidence — operators should review "
                    f"the ACTIVE list against the intended "
                    "principals; deprovisioned accounts should "
                    "be checked for retained app assignments."
                ),
                severity=Severity.INFORMATIONAL,
                status=FindingStatus.ACTIVE,
                # v0.10.0: a user inventory is informational evidence,
                # not a pass/fail check.
                compliance_status=ComplianceStatus.UNKNOWN,
                source_system="okta",
                source_finding_id=f"user-inventory:{context.source_system_id}",
                resource_type="Okta::Org",
                resource_id=str(context.source_system_id),
                control_mappings=list(USER_INVENTORY_MAPPINGS),
                collection_context=context,
                raw_data={
                    "total_users": len(users),
                    "active_count": len(active),
                    "suspended_count": len(suspended),
                    "deprovisioned_count": len(deprovisioned),
                    "max_users_cap": self._max_users,
                    "result_capped": "max_users" in self._record.limits,
                    "status_counts": status_counts,
                },
            )
        )

        if inactive:
            sample = [u.get("profile", {}).get("login", "?") for u in inactive[:5]]
            out.append(
                SecurityFinding(
                    title=(
                        f"Okta inactive accounts: {len(inactive)} "
                        f"ACTIVE users with no login in the last "
                        f"{self._inactive_threshold_days} days"
                    ),
                    description=(
                        f"{len(inactive)} accounts have status=ACTIVE "
                        f"but lastLogin > {self._inactive_threshold_days} "
                        f"days ago (or null). Sample: {sample}. "
                        "AC-2(3) Account Management — Disable Inactive "
                        "Accounts requires periodic review + "
                        "deprovisioning of accounts that have not "
                        "been used within the configured threshold."
                    ),
                    severity=(Severity.HIGH if len(inactive) > 50 else Severity.MEDIUM),
                    status=FindingStatus.ACTIVE,
                    # v0.10.0: inactive privileged-eligible accounts
                    # represent degraded posture (rotting credentials)
                    # but not a hard gap — surface as WARNING.
                    compliance_status=ComplianceStatus.WARNING,
                    source_system="okta",
                    source_finding_id=(f"inactive-accounts:{context.source_system_id}"),
                    resource_type="Okta::Org",
                    resource_id=str(context.source_system_id),
                    control_mappings=list(INACTIVE_ACCOUNT_MAPPINGS),
                    collection_context=context,
                    raw_data={
                        "inactive_count": len(inactive),
                        "threshold_days": self._inactive_threshold_days,
                        "sample_logins": sample,
                    },
                )
            )

        return out

    def _privileged_account_findings(self, context: CollectionContext) -> list[SecurityFinding]:
        # /api/v1/iam/assignees/users returns users with admin role
        # assignments. Older API surface: /api/v1/users/{id}/roles
        # — we use the modern aggregate endpoint.
        try:
            assignees = self._list("/api/v1/iam/assignees/users", what="admin assignments")
        except (OktaConnectionError, OktaQueryError) as exc:
            # A failed lookup is an unknown posture, not zero admins.
            self._record.error(str(exc))
            return [
                SecurityFinding(
                    title="Okta admin accounts: role-assignment lookup failed",
                    description=(
                        "/api/v1/iam/assignees/users could not be read, so the number of users "
                        "holding admin-role assignments is unknown. AC-6 Least Privilege and "
                        "AC-2(7) Privileged Accounts cannot be assessed from this run; grant the "
                        "token okta.roles.read (or an admin-read scope) and re-run."
                    ),
                    severity=Severity.MEDIUM,
                    status=FindingStatus.ACTIVE,
                    compliance_status=ComplianceStatus.UNKNOWN,
                    source_system="okta",
                    source_finding_id=(f"admin-accounts:{context.source_system_id}"),
                    resource_type="Okta::Org",
                    resource_id=str(context.source_system_id),
                    control_mappings=list(PRIVILEGED_ACCOUNT_MAPPINGS),
                    collection_context=context,
                    raw_data={"admin_count": None, "lookup_error": type(exc).__name__},
                )
            ]

        admin_count = len(assignees)
        self._admin_assignments_listed = admin_count
        return [
            SecurityFinding(
                title=(f"Okta admin accounts: {admin_count} users with any admin-role assignment"),
                description=(
                    f"/api/v1/iam/assignees/users returned "
                    f"{admin_count} users with admin role "
                    "membership. AC-6 Least Privilege — the count "
                    "should be minimal (1-3 break-glass + "
                    "automation accounts); each admin-assignment "
                    "should be backed by a documented business "
                    "justification per AC-2(7) Privileged Accounts."
                ),
                severity=(
                    Severity.HIGH
                    if admin_count > 10
                    else Severity.MEDIUM
                    if admin_count > 5
                    else Severity.INFORMATIONAL
                ),
                status=(FindingStatus.ACTIVE if admin_count > 5 else FindingStatus.RESOLVED),
                # v0.10.0: excessive admin accounts (>5) represent a
                # degraded least-privilege posture (WARNING); a small
                # admin set passes the AC-6 check.
                compliance_status=ComplianceStatus.WARNING if admin_count > 5 else ComplianceStatus.PASS,
                source_system="okta",
                source_finding_id=(f"admin-accounts:{context.source_system_id}"),
                resource_type="Okta::Org",
                resource_id=str(context.source_system_id),
                control_mappings=list(PRIVILEGED_ACCOUNT_MAPPINGS),
                collection_context=context,
                raw_data={"admin_count": admin_count},
            )
        ]

    def _mfa_enrollment(self, users: list[dict[str, Any]]) -> _Enrollment:
        """Count the users with a usable factor and without one, and why the others are unknown.

        A failed lookup says nothing about the user, so it counts on neither side.
        """
        result = _Enrollment()
        failures = 0
        for number, user in enumerate(users):
            if failures == _MFA_FAILURES_BEFORE_STOPPING:
                result.unknown[f"not asked after {failures} failures in a row"] = len(users) - number
                break
            user_id = user.get("id")
            if not user_id:
                result.unknown["without a user id"] += 1
                continue
            try:
                factors = self._list(f"/api/v1/users/{user_id}/factors", what="MFA factors")
            except (OktaConnectionError, OktaQueryError) as exc:
                failures = failures + 1 if _is_retryable(exc) else 0
                status = getattr(exc, "status_code", None)
                result.unknown[f"HTTP {status}" if status else "without a usable answer"] += 1
                continue
            failures = 0
            states = {str(f.get("status")) for f in factors}
            unexplained = sorted(states - _FACTOR_NOT_USABLE)
            if "ACTIVE" in states:
                result.enrolled += 1
            elif unexplained:
                result.unknown[f"with a factor in state {unexplained[0]}"] += 1
            else:
                result.without += 1
                result.not_finished += _FACTOR_NOT_FINISHED in states
        return result

    def _mfa_findings(self, context: CollectionContext) -> list[SecurityFinding]:
        active = [u for u in self._users_of_this_run() if u.get("status") == "ACTIVE"]
        asked = active[: self._max_mfa_users]
        if self._max_mfa_users is not None:
            self._record.reached(
                "max_mfa_users", self._max_mfa_users, len(asked), more=len(active) > len(asked), what="MFA factors"
            )

        counted = self._mfa_enrollment(asked)
        enrolled, without, not_finished = counted.enrolled, counted.without, counted.not_finished
        known = enrolled + without
        unknown = counted.unknown.total()
        self._mfa_users_asked = len(asked)
        self._mfa_users_known = known
        if unknown:
            listed = ", ".join(f"{count} {cause}" for cause, count in counted.unknown.items())
            self._record.error(f"MFA factors: unknown for {unknown} of {len(asked)} active users ({listed})")

        limits = (("max_users", self._max_users), ("max_mfa_users", self._max_mfa_users))
        reached = " and ".join(f"{name}={value}" for name, value in limits if name in self._record.limits)
        gap = f"cut short at {reached}" if reached else ""
        verdict = judge_share(
            enrolled,
            without,
            unknown + len(active) - len(asked),
            more_users="max_users" in self._record.limits,
        )

        # The rate counts the known users only. With none it does not exist.
        rate = enrolled / known if known else None
        if rate is None:
            summary = f"unknown for {unknown} active users" if unknown else "no active users"
            meaning = "None of them could be checked, so IA-2 cannot be assessed from this run."
        else:
            summary = f"{enrolled}/{known} {'known ' if unknown else ''}active users ({rate * 100:.1f}%)"
            if not_finished:
                summary += f", enrollment not finished for {not_finished}"
            if unknown:
                summary += f", {unknown} unknown"
            meaning = f"The enrollment rate of the known users is {rate * 100:.1f}%. " + (
                "The other users could change the result, so IA-2 cannot be assessed from this run."
                if verdict.is_open
                else "IA-2 requires MFA for privileged and remote access; a rate below 95% indicates "
                "partial coverage and warrants operator follow-up."
            )

        started = f", of whom {not_finished} started an enrollment without finishing it" if not_finished else ""
        return [
            SecurityFinding(
                title=verdict.title("Okta MFA enrollment", summary, gap),
                description=(
                    f"Set out to read the MFA factors of {len(asked)} of {len(active)} active users"
                    f"{f', {gap}' if gap else ''}. "
                    f"With at least one factor in ACTIVE state: {enrolled}. "
                    f"Without one: {without}{started}. Unknown: {unknown}. {meaning}"
                ),
                severity=verdict.severity,
                status=verdict.status,
                compliance_status=verdict.compliance_status,
                source_system="okta",
                source_finding_id=(f"mfa-enrollment:{context.source_system_id}"),
                resource_type="Okta::Org",
                resource_id=str(context.source_system_id),
                control_mappings=list(MFA_MAPPINGS),
                collection_context=context,
                raw_data={
                    "active_users": len(active),
                    "sample_size": len(asked),
                    "users_with_factors": enrolled,
                    "users_without_factors": without,
                    "users_enrollment_not_finished": not_finished,
                    "users_unknown": unknown,
                    "enrollment_rate": None if rate is None else round(rate, 4),
                },
            )
        ]

    def _password_policy_findings(self, context: CollectionContext) -> list[SecurityFinding]:
        try:
            policies = self._list("/api/v1/policies", {"type": "PASSWORD"}, what="password policies")
        except OktaQueryError as e:
            raise OktaQueryError(
                f"Could not query /api/v1/policies?type=PASSWORD: {e}",
                status_code=e.status_code,
            ) from e

        self._policies_listed += len(policies)
        active_policies = [p for p in policies if p.get("status") == "ACTIVE"]
        # Inspect the first ACTIVE policy's settings as the org's
        # default password posture (Okta evaluates by priority).
        first = active_policies[0] if active_policies else None
        complexity: dict[str, Any] = {}
        age: dict[str, Any] = {}
        lockout: dict[str, Any] = {}
        if first:
            settings = first.get("settings") or {}
            password = settings.get("password") or {}
            complexity = password.get("complexity") or {}
            age = password.get("age") or {}
            lockout = password.get("lockout") or {}

        min_length = complexity.get("minLength")
        max_age_days = age.get("maxAgeDays")
        max_attempts = lockout.get("maxAttempts")

        # Composite "strong" judgement
        strong = bool(
            min_length
            and int(min_length) >= 12
            and max_age_days is not None
            and 0 < int(max_age_days) <= 365
            and max_attempts is not None
            and 0 < int(max_attempts) <= 10
        )
        return [
            SecurityFinding(
                title=(
                    f"Okta password policy: "
                    f"{len(active_policies)} active "
                    f"(min_length={min_length}, "
                    f"max_age_days={max_age_days}, "
                    f"max_attempts={max_attempts})"
                ),
                description=(
                    f"/api/v1/policies?type=PASSWORD returned "
                    f"{len(active_policies)} ACTIVE policies. "
                    f"Highest-priority policy: minLength="
                    f"{min_length}, maxAgeDays={max_age_days}, "
                    f"lockout.maxAttempts={max_attempts}. IA-5 "
                    "Authenticator Management — modern guidance "
                    "(NIST SP 800-63B) prefers length + breach "
                    "checks over rotation; the collector reports "
                    "the configured values for operator review."
                ),
                severity=(Severity.INFORMATIONAL if strong else Severity.MEDIUM),
                status=(FindingStatus.RESOLVED if strong else FindingStatus.ACTIVE),
                # v0.10.0: weak password policy fails the IA-5 check;
                # a strong policy passes.
                compliance_status=ComplianceStatus.PASS if strong else ComplianceStatus.FAIL,
                source_system="okta",
                source_finding_id=(f"password-policy:{context.source_system_id}"),
                resource_type="Okta::Policy",
                resource_id=str(first.get("id") if first else "unknown"),
                control_mappings=list(PASSWORD_POLICY_MAPPINGS),
                collection_context=context,
                raw_data={
                    "active_policy_count": len(active_policies),
                    "min_length": min_length,
                    "max_age_days": max_age_days,
                    "max_attempts": max_attempts,
                },
            )
        ]

    def _sign_on_rules(self, policy: dict[str, Any]) -> list[dict[str, Any]]:
        """The rules of one policy. Okta's policy list only links to them."""
        what = "sign-on policy rules"
        rules = policy.get("rules")
        if isinstance(rules, list):
            return _objects(rules, what)
        return self._list(f"/api/v1/policies/{policy['id']}/rules", what=what)

    def _sign_on_policy_findings(self, context: CollectionContext) -> list[SecurityFinding]:
        try:
            policies = self._list("/api/v1/policies", {"type": "OKTA_SIGN_ON"}, what="sign-on policies")
        except OktaQueryError as e:
            raise OktaQueryError(
                f"Could not query /api/v1/policies?type=OKTA_SIGN_ON: {e}",
                status_code=e.status_code,
            ) from e

        self._policies_listed += len(policies)
        active_policies = [p for p in policies if p.get("status") == "ACTIVE"]
        # Count rules with MFA factor requirements
        rules_with_mfa = 0
        total_rules = 0
        for p in active_policies:
            for r in self._sign_on_rules(p):
                actions = r.get("actions") or {}
                signon = actions.get("signon") or {}
                if r.get("status") == "INACTIVE" or signon.get("access") == "DENY":
                    # Nobody signs in through this rule, so it needs no MFA.
                    continue
                total_rules += 1
                # Okta keeps a prompt mode on rules that do not require a factor.
                if signon.get("requireFactor") is not False and signon.get("factorPromptMode") in {
                    "ALWAYS",
                    "DEVICE",
                    "SESSION",
                }:
                    rules_with_mfa += 1

        if not total_rules:
            compliance_status = ComplianceStatus.UNKNOWN
        elif rules_with_mfa < total_rules:
            compliance_status = ComplianceStatus.FAIL
        else:
            compliance_status = ComplianceStatus.PASS

        return [
            SecurityFinding(
                title=(
                    f"Okta sign-on policies: {len(active_policies)} "
                    f"active, {rules_with_mfa}/{total_rules} rules "
                    "enforce MFA"
                ),
                description=(
                    f"/api/v1/policies?type=OKTA_SIGN_ON returned "
                    f"{len(active_policies)} ACTIVE policies with "
                    f"{total_rules} active rules that allow a sign-in; "
                    f"{rules_with_mfa} of them require a factor with "
                    "factorPromptMode = ALWAYS / DEVICE / SESSION. "
                    "AC-3 Access Enforcement: sign-on "
                    "policies are the context-aware access "
                    "enforcement layer (network zone, device "
                    "trust, geo-restriction)."
                ),
                severity=Severity.INFORMATIONAL,
                status=(FindingStatus.RESOLVED if compliance_status is ComplianceStatus.PASS else FindingStatus.ACTIVE),
                # v0.10.0: sign-on rules not enforcing MFA fail the
                # AC-3 access-enforcement check; all rules enforcing
                # MFA passes. Without any rule there is nothing to judge.
                compliance_status=compliance_status,
                source_system="okta",
                source_finding_id=(f"sign-on-policy:{context.source_system_id}"),
                resource_type="Okta::Policy",
                resource_id=str(context.source_system_id),
                control_mappings=list(SIGN_ON_POLICY_MAPPINGS),
                collection_context=context,
                raw_data={
                    "active_policy_count": len(active_policies),
                    "total_rules": total_rules,
                    "rules_with_mfa": rules_with_mfa,
                },
            )
        ]
