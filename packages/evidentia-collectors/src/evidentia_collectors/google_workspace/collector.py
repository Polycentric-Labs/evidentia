"""Google Workspace evidence collector, main module (v0.13 batch 7).

Read-only collector against the Google Workspace Admin SDK: the
Directory API (user inventory, admin roles, 2-Step Verification
status) and the Reports API (login activity). Emits NIST-mapped
SecurityFinding objects covering account inventory, inactive
accounts, admin accounts, super admin 2SV enrollment, tenant-wide
2SV enrollment, and login activity.

Mirrors the Vanta collector's BaseSaaSCollector subclass shape (typed
error hierarchy, manifest, blind spots) and the Okta collector's
finding shapes and sub-check loop. See
``evidentia_collectors.google_workspace.__init__`` for the
public-surface walkthrough and credential handling.
"""

from __future__ import annotations

from collections import Counter
from datetime import UTC, datetime, timedelta
from typing import TYPE_CHECKING, Any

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
from evidentia_core.plugins.collectors import (
    BaseSaaSCollector,
    SaaSAuthError,
    SaaSCollectorError,
    SaaSConnectionError,
    SaaSQueryError,
)

from evidentia_collectors._mfa_share import NOT_DETERMINED, PASSED, failed, judge_share
from evidentia_collectors._run_record import RunRecord
from evidentia_collectors.google_workspace.mapping import (
    ADMIN_2SV_MAPPINGS,
    ADMIN_ACCOUNT_MAPPINGS,
    INACTIVE_ACCOUNT_MAPPINGS,
    LOGIN_ACTIVITY_MAPPINGS,
    TWO_SV_ENROLLMENT_MAPPINGS,
    USER_INVENTORY_MAPPINGS,
)

if TYPE_CHECKING:
    import httpx


_log = get_logger("evidentia.collectors.google_workspace")

COLLECTOR_ID = "google-workspace-scan"
SOURCE_SYSTEM = "google-workspace"

# The token this collector reads is a pre-minted OAuth 2.0 access token
# (about one hour of life); the collector never mints or refreshes one.
TOKEN_ENV_VAR = "GOOGLE_WORKSPACE_ACCESS_TOKEN"

DEFAULT_BASE_URL = "https://admin.googleapis.com"
DEFAULT_CUSTOMER = "my_customer"

# Inactive-account threshold per AC-2(3): default 90 days.
DEFAULT_INACTIVE_THRESHOLD_DAYS = 90

# Hard cap on Directory user enumeration.
DEFAULT_MAX_USERS = 10_000

# Reports API login-activity look-back window, in days. 0 means "do not
# call the Reports API at all" (see the login_window_days constructor arg).
DEFAULT_LOGIN_WINDOW_DAYS = 30

# Hard cap on Reports API login-event enumeration.
DEFAULT_MAX_LOGIN_EVENTS = 10_000

# HTTP statuses a bounded retry should retry: rate limiting (429) and the
# transient 5xx class. Auth errors (401/403) and other 4xx never retry.
RETRYABLE_STATUS_CODES = frozenset({429, 500, 502, 503, 504})

# The Directory API `fields` mask (developers.google.com, fetched
# 2026-09-06): keeps the response to exactly the fields this collector
# reads, which also keeps quota usage down on large tenants. `kind` tells an
# empty page, where Google may leave `users` out, from an answer of another sort.
_DIRECTORY_FIELDS = (
    "kind,nextPageToken,users(id,primaryEmail,suspended,suspensionReason,"
    "archived,isAdmin,isDelegatedAdmin,isEnrolledIn2Sv,isEnforcedIn2Sv,"
    "lastLoginTime,creationTime,orgUnitPath)"
)

# The answers that the findings need: whether an account is in use and its roles
# from every listed user, and 2-Step Verification from the active ones.
_STATE_FLAGS = ("suspended", "archived")
_ROLE_FLAGS = ("isAdmin", "isDelegatedAdmin")
_TWO_SV_FLAGS = ("isEnrolledIn2Sv", "isEnforcedIn2Sv")

_DIRECTORY_PATH = "/admin/directory/v1/users"
_REPORTS_LOGIN_PATH = "/admin/reports/v1/activity/users/all/applications/login"

# What an answer says it is. Google's description of the Reports API gives two forms.
_DIRECTORY_KINDS = ("admin#directory#users",)
_REPORTS_KINDS = ("admin#reports#activities", "reports#activities")

# Reports API login event names the collector treats as suspicious. Every
# event name seen is counted in `by_event`; this subset drives severity.
_SUSPICIOUS_EVENT_NAMES = frozenset(
    {
        "suspicious_login",
        "suspicious_login_less_secure_app",
        "suspicious_programmatic_login",
        "account_disabled_password_leak",
        "account_disabled_hijacked",
        "user_signed_out_due_to_suspicious_session_cookie",
    }
)


# ── Typed exception hierarchy ──────────────────────────────────────


class GoogleWorkspaceCollectorError(SaaSCollectorError):
    """Base class for all Google Workspace collector failures."""


class GoogleWorkspaceAuthError(GoogleWorkspaceCollectorError, SaaSAuthError):
    """Authentication or authorization failure: HTTP 401 or 403 from the API.

    Distinguished from query errors so callers can surface a clear
    'check your GOOGLE_WORKSPACE_ACCESS_TOKEN' message rather than a
    generic 'something went wrong' message.
    """


class GoogleWorkspaceConnectionError(GoogleWorkspaceCollectorError, SaaSConnectionError):
    """Network, TLS or timeout failure reaching admin.googleapis.com."""


class GoogleWorkspaceQueryError(GoogleWorkspaceCollectorError, SaaSQueryError):
    """A specific API call failed (permission denied, rate limit, or a
    malformed response). The Directory pull treats this as fatal (there
    is no run without a user list); the Reports pull treats this as
    non-fatal and records it in the manifest instead.
    """


def _is_retryable(exc: BaseException) -> bool:
    """Retry predicate for the bounded-retry wrapper around every GET.

    Retries a connection failure outright, and a query failure only when
    its carried HTTP status is in :data:`RETRYABLE_STATUS_CODES` (429 and
    the transient 5xx class). Everything else, including auth errors and
    other 4xx responses, is not retried.
    """
    if isinstance(exc, GoogleWorkspaceConnectionError):
        return True
    if isinstance(exc, GoogleWorkspaceQueryError):
        return exc.status_code in RETRYABLE_STATUS_CODES
    return False


# ── BLIND_SPOTS list ────────────────────────────────────────────────

BLIND_SPOTS: list[dict[str, str]] = [
    {
        "id": "EVIDENTIA-GOOGLE-WORKSPACE-TOKEN-LIFETIME",
        "title": "Pre-minted access token has no refresh path",
        "description": (
            "The collector takes a pre-minted OAuth 2.0 access token (about "
            "one hour of life) and does not mint or refresh one itself. A "
            "long enumeration against a very large tenant can outlive the "
            "token's lifetime and end as a partial run; a service-account "
            "domain-wide-delegation flow that mints and refreshes its own "
            "token is a later, optional extra."
        ),
    },
    {
        "id": "EVIDENTIA-GOOGLE-WORKSPACE-2SV-METHOD",
        "title": "2-Step Verification method strength is not enumerated",
        "description": (
            "The Directory API reports 2-Step Verification enrollment and "
            "enforcement as booleans, not the method in use (security key, "
            "prompt, SMS, backup codes). A tenant can show a high enrollment "
            "rate while relying on a weaker method; judging method strength "
            "needs out-of-band evidence."
        ),
    },
    {
        "id": "EVIDENTIA-GOOGLE-WORKSPACE-REPORTS-RETENTION",
        "title": "Login activity is bounded by Google's retention window",
        "description": (
            "The Reports API's login activity feed covers about 180 days. A "
            "requested window longer than the tenant's actual retention, or "
            "a token missing the Reports readonly scope, yields no "
            "login-activity finding and an incomplete manifest rather than "
            "an error: absence of the finding is not evidence of a clean "
            "login history."
        ),
    },
    {
        "id": "EVIDENTIA-GOOGLE-WORKSPACE-ENUMERATION-CAP",
        "title": "Directory and Reports enumeration are capped",
        "description": (
            "max_users and max_login_events truncate very large tenants at "
            "an operator-configured ceiling. The user-inventory, 2-Step "
            "Verification and login-activity findings record `truncated`, "
            "and the run manifest is incomplete and names the limit, so a "
            "reviewer can tell a capped run from a complete one. A 2-Step "
            "Verification check cannot pass on a capped user list, and the "
            "login-activity finding stays open on a capped event list."
        ),
    },
]


def _rows(body: dict[str, Any], key: str, kinds: tuple[str, ...]) -> list[Any] | None:
    """The list of one page, or ``None`` when the answer is no page of this kind.

    Google may leave an empty list out. Only an answer that says what it is
    can mean by this that there is nothing.
    """
    if key not in body and body.get("kind") in kinds:
        return []
    rows = body.get(key)
    return rows if isinstance(rows, list) else None


def _gap(record: RunRecord, what: str, limit: str, value: int) -> str:
    """Word why a list may go on after its last entry."""
    return f"{what} list " + (f"cut short at {limit}={value}" if limit in record.limits else "incomplete")


def _parse_timestamp(value: Any) -> datetime | None:
    """Parse an RFC 3339 Google timestamp.

    Returns ``None`` for a missing, non-string, or unparseable value
    rather than raising. The callers record the accounts that they could
    not judge for that reason.
    """
    if not isinstance(value, str) or not value:
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=UTC)


def _all_true(*answers: Any) -> bool | None:
    """Say whether every answer is a yes. ``None`` means that an unreadable one decides it."""
    if any(answer is False for answer in answers):
        return False
    return True if all(answer is True for answer in answers) else None


def _is_active(user: dict[str, Any]) -> bool | None:
    """Say whether the account is active: not suspended, not archived. ``None``: nobody can tell."""
    states = [user.get(flag) for flag in _STATE_FLAGS]
    return _all_true(*(not state if isinstance(state, bool) else None for state in states))


def _is_active_super_admin(user: dict[str, Any]) -> bool | None:
    return _all_true(user.get("isAdmin"), _is_active(user))


def _never_signed_in(user: dict[str, Any]) -> bool:
    """Return True when the account has never signed in.

    Missing lastLoginTime, or a lastLoginTime year before 1971, both mean
    never signed in: Google's sentinel for the never-signed-in case is
    the 1970-01-01 epoch timestamp. A value that cannot be read means neither.
    """
    if not user.get("lastLoginTime"):
        return True
    last_login = _parse_timestamp(user["lastLoginTime"])
    return last_login is not None and last_login.year < 1971


def _is_inactive(user: dict[str, Any], threshold: datetime) -> bool | None:
    """Return True when an active account is inactive against the threshold.

    ``None`` means that its state or the time which decides it cannot be read.

    Inactive means active, and either (never signed in, with a
    creationTime older than the threshold) or (has signed in before, with
    a lastLoginTime older than the threshold). A user who never signed in
    is judged on creationTime alone, not on their sentinel lastLoginTime,
    so a recently created user who has not yet signed in does not count
    as inactive.
    """
    deciding = _parse_timestamp(user.get("creationTime" if _never_signed_in(user) else "lastLoginTime"))
    return _all_true(_is_active(user), None if deciding is None else deciding < threshold)


def _answers(users: list[dict[str, Any]], flag: str) -> Counter[bool | None]:
    """How many users have a yes, how many a no, and how many ``None``: nothing readable.

    Google sends a false as it sends a true, so a missing flag is not a no.
    """
    return Counter(value if isinstance(value := user.get(flag), bool) else None for user in users)


def _aside(unknown: int) -> str:
    """Word next to a count for how many accounts nobody can tell."""
    return f" ({unknown} unknown)" if unknown else ""


def _counted(answers: Counter[bool | None], what: str) -> str:
    return f"{answers[True]} {what}{_aside(answers[None])}"


def _actor_address(item: dict[str, Any]) -> str | None:
    """Who signed in. Empty when Google names no address, ``None`` when it cannot be read."""
    actor = item.get("actor") or {}
    address = (actor.get("email") or "") if isinstance(actor, dict) else None
    return address if isinstance(address, str) else None


def _event_names(item: dict[str, Any]) -> list[str | None]:
    """The name of each event in one login entry. ``None`` stands for what cannot be read."""
    events = item.get("events")
    if not isinstance(events, list):
        return [None]
    names = [event.get("name") if isinstance(event, dict) else None for event in events]
    return [name if name and isinstance(name, str) else None for name in names]


def _sample_emails(users: list[dict[str, Any]]) -> list[str]:
    """Sorted, capped sample of primaryEmail values for a raw_data sample_* key."""
    emails = sorted(str(email) for u in users if (email := u.get("primaryEmail")))
    return emails[:25]


# ── Collector ────────────────────────────────────────────────────────


class GoogleWorkspaceCollector(BaseSaaSCollector):
    """Google Workspace Directory + Reports evidence collector.

    Args:
        api_token: A pre-minted OAuth 2.0 access token carrying the
            Directory readonly and Reports readonly scopes. Sourced
            from the ``GOOGLE_WORKSPACE_ACCESS_TOKEN`` env var per the
            secret-handling protocol; never accepted as a CLI flag.
        base_url: API base URL. Default ``https://admin.googleapis.com``.
        client: Optional pre-configured ``httpx.Client``. When
            provided, the collector does not close it on exit
            (caller-owned).
        block_private_ips: SSRF guard, default-on.
        customer: The Directory customer id. Default ``my_customer``
            (Google's literal alias for the caller's own tenant).
        inactive_threshold_days: Days since last activity that mark an
            active account inactive. Default 90.
        max_users: Hard cap on Directory user enumeration. Default 10000.
        login_window_days: How many days back the Reports API login
            activity pull covers. 0 skips the Reports API entirely.
            Default 30; valid range [0, 180].
        max_login_events: Hard cap on Reports API login-event
            enumeration. Default 10000.
        now: The single clock for this run (drives the inactivity
            threshold and the Reports API ``startTime``). Defaults to
            the real current time; tests freeze it for determinism.

    Raises:
        GoogleWorkspaceAuthError: missing API token at construction time.
        ValueError: an out-of-range constructor argument.
    """

    COLLECTOR_ID = COLLECTOR_ID
    DEFAULT_BASE_URL = DEFAULT_BASE_URL
    TOKEN_ENV_VAR = TOKEN_ENV_VAR
    AUTH_ERROR_CLASS = GoogleWorkspaceAuthError
    CONNECTION_ERROR_CLASS = GoogleWorkspaceConnectionError
    QUERY_ERROR_CLASS = GoogleWorkspaceQueryError

    def __init__(
        self,
        *,
        api_token: str | None = None,
        base_url: str | None = None,
        client: httpx.Client | None = None,
        block_private_ips: bool = True,
        customer: str = DEFAULT_CUSTOMER,
        inactive_threshold_days: int = DEFAULT_INACTIVE_THRESHOLD_DAYS,
        max_users: int = DEFAULT_MAX_USERS,
        login_window_days: int = DEFAULT_LOGIN_WINDOW_DAYS,
        max_login_events: int = DEFAULT_MAX_LOGIN_EVENTS,
        now: datetime | None = None,
    ) -> None:
        super().__init__(
            api_token=api_token,
            base_url=base_url,
            client=client,
            block_private_ips=block_private_ips,
        )
        customer = customer.strip()
        if not customer:
            raise ValueError("customer must be a non-empty string.")
        if inactive_threshold_days < 1:
            raise ValueError("inactive_threshold_days must be >= 1.")
        if max_users < 1:
            raise ValueError("max_users must be >= 1.")
        if not 0 <= login_window_days <= 180:
            raise ValueError("login_window_days must be in [0, 180].")
        if max_login_events < 1:
            raise ValueError("max_login_events must be >= 1.")
        self._customer = customer
        self._inactive_threshold_days = inactive_threshold_days
        self._max_users = max_users
        self._login_window_days = login_window_days
        self._max_login_events = max_login_events
        self._now = now if now is not None else utc_now()
        # Per-run scan counts, populated by the sub-checks below and read
        # by collect_v2 to build the manifest's coverage_counts.
        self._last_directory_scanned = 0
        self._last_login_scanned = 0

    # ── HTTP ────────────────────────────────────────────────────────

    def _get_retrying(self, path: str, **params: Any) -> dict[str, Any]:
        """A single GET wrapped in the bounded retry (429 and transient 5xx)."""
        retrying = build_retrying(
            function_name="google_workspace_get",
            retry_predicate=_is_retryable,
        )
        for attempt in retrying:
            with attempt:
                return self._get(path, **params)
        raise RuntimeError("unreachable")  # pragma: no cover

    def test_connection(self) -> dict[str, Any]:
        try:
            self._get(
                _DIRECTORY_PATH,
                customer=self._customer,
                maxResults=1,
                fields=_DIRECTORY_FIELDS,
            )
        except GoogleWorkspaceQueryError as e:
            raise GoogleWorkspaceConnectionError(
                f"Could not query the Directory API for customer {self._customer!r}: {e}"
            ) from e
        return {"customer": self._customer, "reachable": True}

    def _fetch_directory_users(self, record: RunRecord) -> tuple[list[dict[str, Any]], bool]:
        """Paginate the Directory API's users.list until exhausted or max_users.

        The second value says whether users may be missing from the list. Why
        goes into ``record``.
        """
        users: list[dict[str, Any]] = []
        lost = False
        page_token: str | None = None
        page_index = 0
        while True:
            params: dict[str, Any] = {
                "customer": self._customer,
                "maxResults": 500,
                "orderBy": "email",
                "fields": _DIRECTORY_FIELDS,
            }
            if page_token:
                params["pageToken"] = page_token
            data = self._get_retrying(_DIRECTORY_PATH, **params)
            page_index += 1
            rows = _rows(data, "users", _DIRECTORY_KINDS)
            if rows is None:
                record.error("users: the Directory API answered without a list of users")
                return users, True
            page_users = record.objects(rows, "users")
            lost = lost or len(page_users) < len(rows)
            _log.info(
                action=EventAction.COLLECT_PAGE_FETCHED,
                message=(f"Google Workspace Directory page {page_index} fetched: {len(page_users)} user(s)"),
                category=[EventCategory.CONFIGURATION],
                types=[EventType.INFO],
                evidentia={
                    "resource": "google-workspace-user",
                    "page": page_index,
                    "count": len(page_users),
                },
            )
            users.extend(page_users)
            next_token = data.get("nextPageToken")
            if record.reached("max_users", self._max_users, len(users), more=bool(next_token), what="users"):
                return users[: self._max_users], True
            if not next_token:
                return users, lost
            if next_token == page_token:
                # Stuck-token guard (the sibling SaaS collectors carry the
                # same defense): a page that hands back the token it was
                # fetched with would loop forever. Stop, and report the
                # enumeration as truncated since completeness is unknown.
                _log.warning(
                    action=EventAction.COLLECT_ABORTED,
                    outcome=EventOutcome.FAILURE,
                    message="Google Workspace Directory pagination returned a repeated pageToken; stopping",
                    evidentia={"resource": "google-workspace-user", "page": page_index},
                )
                record.error("users: Google repeated the token for the next page, so it was not read")
                return users, True
            page_token = next_token

    def _fetch_login_events(self, record: RunRecord) -> tuple[list[dict[str, Any]], int, bool]:
        """Paginate the Reports API's login activity feed, like the directory.

        Next to the entries, returns how many others were no JSON objects, and
        whether the list may go on after the last one.
        """
        start_time = (self._now - timedelta(days=self._login_window_days)).strftime("%Y-%m-%dT%H:%M:%S.000Z")
        events: list[dict[str, Any]] = []
        not_read = 0
        page_token: str | None = None
        page_index = 0
        while True:
            params: dict[str, Any] = {"startTime": start_time, "maxResults": 1000}
            if page_token:
                params["pageToken"] = page_token
            data = self._get_retrying(_REPORTS_LOGIN_PATH, **params)
            page_index += 1
            rows = _rows(data, "items", _REPORTS_KINDS)
            if rows is None:
                record.error("login-activity: the Reports API answered without a list of events")
                return events, not_read, True
            page_items = record.objects(rows, "login-activity")
            not_read += len(rows) - len(page_items)
            _log.info(
                action=EventAction.COLLECT_PAGE_FETCHED,
                message=(f"Google Workspace Reports page {page_index} fetched: {len(page_items)} event(s)"),
                category=[EventCategory.CONFIGURATION],
                types=[EventType.INFO],
                evidentia={
                    "resource": "google-workspace-login-event",
                    "page": page_index,
                    "count": len(page_items),
                },
            )
            events.extend(page_items)
            next_token = data.get("nextPageToken")
            limit = self._max_login_events
            if record.reached("max_login_events", limit, len(events), more=bool(next_token), what="login-activity"):
                return events[:limit], not_read, True
            if not next_token:
                return events, not_read, False
            if next_token == page_token:
                _log.warning(
                    action=EventAction.COLLECT_ABORTED,
                    outcome=EventOutcome.FAILURE,
                    message="Google Workspace Reports pagination returned a repeated pageToken; stopping",
                    evidentia={"resource": "google-workspace-login-event", "page": page_index},
                )
                record.error("login-activity: Google repeated the token for the next page, so it was not read")
                return events, not_read, True
            page_token = next_token

    # ── High-level orchestration ────────────────────────────────────

    def collect(self, *, dry_run: bool = False) -> list[SecurityFinding]:
        if dry_run:
            _log.info(
                action=EventAction.COLLECT_STARTED,
                message="Google Workspace dry-run, no API calls made",
                category=[EventCategory.CONFIGURATION],
                types=[EventType.INFO],
                evidentia={"dry_run": True},
            )
            return []
        findings, _manifest = self.collect_v2()
        return findings

    def collect_v2(self) -> tuple[list[SecurityFinding], CollectionManifest]:
        run_id = new_run_id()
        started_at = utc_now()

        try:
            self.test_connection()
        except GoogleWorkspaceCollectorError:
            raise
        except Exception as e:
            raise GoogleWorkspaceConnectionError(
                f"Could not establish or probe the Google Workspace connection: {e}"
            ) from e

        context = CollectionContext(
            collector_id=COLLECTOR_ID,
            collector_version=current_version(),
            run_id=run_id,
            credential_identity=f"google-workspace-access-token:{self._customer}",
            source_system_id=f"google-workspace:{self._customer}",
            filter_applied={
                "customer": self._customer,
                "login_window_days": str(self._login_window_days),
            },
        )
        record = RunRecord()
        findings: list[SecurityFinding] = []
        reports_ran = False

        with _log.scope(
            trace_id=run_id,
            user={"id": context.credential_identity},
            evidentia={
                "run_id": run_id,
                "collector": {"id": COLLECTOR_ID, "version": current_version()},
                "customer": self._customer,
            },
        ):
            _log.info(
                action=EventAction.COLLECT_STARTED,
                message=(f"Google Workspace collection starting for customer {self._customer}"),
                category=[EventCategory.CONFIGURATION],
                types=[EventType.START],
            )

            try:
                findings.extend(self._directory_findings(context, record))
            except GoogleWorkspaceAuthError:
                _log.warning(
                    action=EventAction.COLLECT_FAILED,
                    outcome=EventOutcome.FAILURE,
                    message="Google Workspace authentication failed",
                    evidentia={"run_id": run_id, "collector_id": COLLECTOR_ID},
                )
                raise
            except GoogleWorkspaceCollectorError as e:
                _log.error(
                    action=EventAction.COLLECT_FAILED,
                    outcome=EventOutcome.FAILURE,
                    message=f"Google Workspace Directory pull failed: {e}",
                    error={"type": type(e).__name__, "message": str(e)},
                )
                raise

            if self._login_window_days > 0:
                try:
                    findings.extend(self._login_activity_findings(context, record))
                    reports_ran = True
                except GoogleWorkspaceCollectorError as e:
                    record.error(f"login-activity: {e}")
                    _log.warning(
                        action=EventAction.COLLECT_FAILED,
                        outcome=EventOutcome.FAILURE,
                        message=f"Google Workspace Reports pull failed: {e}",
                        error={"type": type(e).__name__, "message": str(e)},
                    )
            else:
                record.warn("login events were not read because login_window_days is 0")

            _log.info(
                action=EventAction.COLLECT_COMPLETED,
                outcome=(EventOutcome.SUCCESS if record.is_complete else EventOutcome.FAILURE),
                message=(f"Google Workspace collection completed: {len(findings)} finding(s)"),
                category=[EventCategory.CONFIGURATION],
                types=[EventType.END],
                evidentia={
                    "findings_count": len(findings),
                    "errors_count": len(record.errors),
                },
            )

        coverage_counts = [
            CoverageCount(
                resource_type="google-workspace-user",
                scanned=self._last_directory_scanned,
                matched_filter=self._last_directory_scanned,
                collected=self._last_directory_scanned,
            ),
        ]
        if reports_ran:
            coverage_counts.append(
                CoverageCount(
                    resource_type="google-workspace-login-event",
                    scanned=self._last_login_scanned,
                    matched_filter=self._last_login_scanned,
                    collected=self._last_login_scanned,
                )
            )

        manifest = CollectionManifest(
            run_id=run_id,
            collector_id=COLLECTOR_ID,
            collector_version=current_version(),
            collection_started_at=started_at,
            collection_finished_at=utc_now(),
            source_system_ids=[context.source_system_id],
            filters_applied=dict(context.filter_applied),
            coverage_counts=coverage_counts,
            total_findings=len(findings),
            **record.manifest_fields(COLLECTOR_ID),
        )
        return findings, manifest

    # ── Sub-checks ──────────────────────────────────────────────────

    def _directory_findings(self, context: CollectionContext, record: RunRecord) -> list[SecurityFinding]:
        """Fetch the Directory users once and derive the five Directory findings."""
        users, truncated = self._fetch_directory_users(record)
        self._last_directory_scanned = len(users)
        active = [u for u in users if _is_active(u)]
        needed = (((*_STATE_FLAGS, *_ROLE_FLAGS), users, "listed"), (_TWO_SV_FLAGS, active, "active"))
        for flags, asked, which in needed:
            for flag in flags:
                if count := _answers(asked, flag)[None]:
                    record.error(
                        f"users: {count} of {len(asked)} {which} users have no readable {flag}, "
                        "so nobody can tell whether it is true"
                    )
        gap = ""
        if truncated:
            gap = _gap(record, "user", "max_users", self._max_users)
        elif not any(_is_active_super_admin(u) for u in users):
            if any(_is_active_super_admin(u) is None for u in users):
                # One of these users may be the super admin that every account has.
                gap = "user list may be incomplete"
            else:
                gap = "user list incomplete"
                record.error(
                    f"users: no active super admin among the {len(users)} listed, "
                    "and every account has one, so the token does not see all users"
                )

        findings: list[SecurityFinding] = [
            self._user_inventory_finding(users, bool(gap), context),
        ]
        findings.extend(self._inactive_accounts_finding(users, context, record))
        findings.append(self._admin_accounts_finding(users, context))
        findings.append(self._admin_2sv_finding(users, gap, context))
        findings.append(self._two_sv_enrollment_finding(users, gap, context))
        return findings

    def _login_activity_findings(self, context: CollectionContext, record: RunRecord) -> list[SecurityFinding]:
        """Fetch Reports login events and derive the login-activity finding.

        Only called (by collect_v2) when login_window_days > 0. Any
        GoogleWorkspaceCollectorError raised here (including a 403 from a
        token missing the Reports scope) is caught by the caller and
        treated as non-fatal.
        """
        events, not_read, more = self._fetch_login_events(record)
        self._last_login_scanned = len(events)
        if more and not (events or not_read):
            return []
        no_name = sum(None in _event_names(item) for item in events)
        no_actor = sum(_actor_address(item) is None for item in events)
        if no_name:
            record.error(
                f"login-activity: {no_name} of {len(events)} entries have an event without a readable name, "
                "so nobody can tell whether it was suspicious"
            )
        if no_actor:
            record.error(f"login-activity: {no_actor} of {len(events)} entries have no readable actor")
        return [
            self._login_activity_finding(
                events,
                context,
                unreadable=no_name,
                not_read=not_read,
                actors_unknown=no_actor,
                gap=_gap(record, "event", "max_login_events", self._max_login_events) if more else "",
            )
        ]

    def _user_inventory_finding(
        self,
        users: list[dict[str, Any]],
        truncated: bool,
        context: CollectionContext,
    ) -> SecurityFinding:
        active = Counter(_is_active(u) for u in users)
        suspended, archived = (_answers(users, flag) for flag in _STATE_FLAGS)
        super_admins, delegated_admins = (_answers(users, flag) for flag in _ROLE_FLAGS)
        never_signed_in = [u for u in users if _never_signed_in(u)]
        unjudged = ""
        if active[None]:
            unjudged = (
                f"For {active[None]} account(s) nobody can tell whether they are active, because Google sent "
                "no readable suspended or archived. "
            )

        return SecurityFinding(
            title=(
                f"Google Workspace user inventory: {len(users)} total, "
                f"{_counted(active, 'active')}, {_counted(suspended, 'suspended')}, "
                f"{_counted(archived, 'archived')}"
            ),
            description=(
                f"The Directory API's users.list returned {len(users)} "
                f"account(s) for customer {self._customer} (capped at "
                f"{self._max_users}), including {_counted(super_admins, 'super admin(s)')} "
                f"and {_counted(delegated_admins, 'delegated admin(s)')}. "
                f"{unjudged}AC-2 evidence: review the active list against the "
                "intended principals, and confirm suspended or archived "
                "accounts carry no live application access."
            ),
            severity=Severity.INFORMATIONAL,
            status=FindingStatus.ACTIVE,
            compliance_status=ComplianceStatus.UNKNOWN,
            source_system=SOURCE_SYSTEM,
            source_finding_id=f"user-inventory:{context.source_system_id}",
            resource_type="GoogleWorkspace::Customer",
            resource_id=str(context.source_system_id),
            control_mappings=list(USER_INVENTORY_MAPPINGS),
            collection_context=context,
            raw_data={
                "total": len(users),
                "active": active[True],
                "active_unknown": active[None],
                "suspended": suspended[True],
                "suspended_unknown": suspended[None],
                "archived": archived[True],
                "archived_unknown": archived[None],
                "super_admins": super_admins[True],
                "super_admins_unknown": super_admins[None],
                "delegated_admins": delegated_admins[True],
                "delegated_admins_unknown": delegated_admins[None],
                "never_signed_in": len(never_signed_in),
                "max_users": self._max_users,
                "truncated": truncated,
            },
        )

    def _inactive_accounts_finding(
        self, users: list[dict[str, Any]], context: CollectionContext, record: RunRecord
    ) -> list[SecurityFinding]:
        threshold = self._now - timedelta(days=self._inactive_threshold_days)
        inactive = [u for u in users if _is_inactive(u, threshold)]
        unknown = [u for u in users if _is_inactive(u, threshold) is None]
        if no_time := sum(_is_active(u) is True for u in unknown):
            active = sum(_is_active(u) is True for u in users)
            record.error(
                f"inactive accounts: {no_time} of {active} active users have no readable sign-in or "
                "creation time, so nobody can tell whether they are inactive"
            )
        if no_state := len(unknown) - no_time:
            record.error(
                f"inactive accounts: nobody can tell whether {no_state} of {len(users)} listed users are "
                "inactive, because they have no readable suspended or archived"
            )
        if not inactive:
            return []
        count = len(inactive)
        more = ""
        if unknown:
            more = f"For {len(unknown)} more nobody can tell, because Google sent no readable state or time. "
        return [
            SecurityFinding(
                title=(
                    f"Google Workspace inactive accounts: {count} active "
                    f"account(s) inactive past {self._inactive_threshold_days} "
                    "days" + (f", {len(unknown)} unknown" if unknown else "")
                ),
                description=(
                    f"{count} active account(s) for customer {self._customer} "
                    f"have not signed in, or have never signed in and were "
                    f"created, more than {self._inactive_threshold_days} days "
                    f"ago. {more}AC-2(3) Account Management (disable inactive "
                    "accounts): review each account for continued need and "
                    "disable or remove it if none exists."
                ),
                severity=Severity.HIGH if count > 50 else Severity.MEDIUM,
                status=FindingStatus.ACTIVE,
                compliance_status=ComplianceStatus.WARNING,
                source_system=SOURCE_SYSTEM,
                source_finding_id=f"inactive-accounts:{context.source_system_id}",
                resource_type="GoogleWorkspace::Customer",
                resource_id=str(context.source_system_id),
                control_mappings=list(INACTIVE_ACCOUNT_MAPPINGS),
                collection_context=context,
                raw_data={
                    "count": count,
                    "unknown": len(unknown),
                    "threshold_days": self._inactive_threshold_days,
                    "sample_inactive": _sample_emails(inactive),
                },
            )
        ]

    def _admin_accounts_finding(self, users: list[dict[str, Any]], context: CollectionContext) -> SecurityFinding:
        super_admins, delegated_admins = (_answers(users, flag) for flag in _ROLE_FLAGS)
        n_super = super_admins[True]
        n_delegated = delegated_admins[True]
        more = "".join(
            f"Google sent no readable {flag} for {answers[None]} account(s), so there may be more. "
            for flag, answers in zip(_ROLE_FLAGS, (super_admins, delegated_admins), strict=True)
            if answers[None]
        )
        if n_super > 10:
            severity = Severity.HIGH
        elif n_super > 5:
            severity = Severity.MEDIUM
        else:
            severity = Severity.INFORMATIONAL
        compliance = ComplianceStatus.WARNING if n_super > 5 else ComplianceStatus.UNKNOWN

        return SecurityFinding(
            title=(
                f"Google Workspace admin accounts: {_counted(super_admins, 'super admin(s)')}, "
                f"{_counted(delegated_admins, 'delegated admin(s)')}"
            ),
            description=(
                f"{n_super} account(s) carry isAdmin (super admin) and "
                f"{n_delegated} carry isDelegatedAdmin for customer "
                f"{self._customer}. {more}AC-6 Least Privilege: the super admin "
                "count should stay minimal; AC-2 evidence: each admin "
                "assignment should trace to a documented business need."
            ),
            severity=severity,
            status=FindingStatus.ACTIVE,
            compliance_status=compliance,
            source_system=SOURCE_SYSTEM,
            source_finding_id=f"admin-accounts:{context.source_system_id}",
            resource_type="GoogleWorkspace::Customer",
            resource_id=str(context.source_system_id),
            control_mappings=list(ADMIN_ACCOUNT_MAPPINGS),
            collection_context=context,
            raw_data={
                "super_admins": n_super,
                "super_admins_unknown": super_admins[None],
                "delegated_admins": n_delegated,
                "delegated_admins_unknown": delegated_admins[None],
                "sample_super_admins": _sample_emails([u for u in users if u.get("isAdmin") is True]),
                "sample_delegated_admins": _sample_emails([u for u in users if u.get("isDelegatedAdmin") is True]),
            },
        )

    def _admin_2sv_finding(self, users: list[dict[str, Any]], gap: str, context: CollectionContext) -> SecurityFinding:
        """Judge the active super admins. ``gap`` says why users may be missing from the list."""
        active_super_admins = [u for u in users if _is_active_super_admin(u)]
        without_2sv = [u for u in active_super_admins if u.get("isEnrolledIn2Sv") is False]
        not_enforced = _answers(active_super_admins, "isEnforcedIn2Sv")[False]
        # An account counts here too when nobody can tell whether it is an active super admin.
        perhaps_admins = [u for u in users if _is_active_super_admin(u) is None]
        unknown, enforcement_unknown = (
            _answers(active_super_admins, flag)[None] + sum(u.get(flag) is not True for u in perhaps_admins)
            for flag in _TWO_SV_FLAGS
        )
        if without_2sv:
            verdict = failed(Severity.HIGH)
        elif gap or unknown or not active_super_admins:
            verdict = NOT_DETERMINED
        else:
            verdict = PASSED
        counted = "no active super admin seen"
        if active_super_admins:
            counted = f"{len(without_2sv)} of {len(active_super_admins)} active super admin(s) not enrolled"
        if unknown:
            counted += f", {unknown} unknown"
        more = f"There may be more: {gap}. " if gap else ""
        if unknown:
            more += (
                f"For {unknown} account(s) nobody can tell, because Google sent no "
                "readable isAdmin, isEnrolledIn2Sv, suspended or archived. "
            )

        return SecurityFinding(
            title=verdict.title("Google Workspace super admin 2-Step Verification", counted, gap),
            description=(
                f"{len(without_2sv)} of {len(active_super_admins)} active "
                f"super admin account(s) for customer {self._customer} do "
                f"not have isEnrolledIn2Sv set; {not_enforced} do not "
                f"have isEnforcedIn2Sv set{_aside(enforcement_unknown)}. {more}IA-2 requires multi-factor "
                "authentication for privileged accounts; an unenrolled "
                "super admin is the highest-value target in the tenant and "
                "should be remediated first."
            ),
            severity=verdict.severity,
            status=verdict.status,
            compliance_status=verdict.compliance_status,
            source_system=SOURCE_SYSTEM,
            source_finding_id=f"admin-2sv:{context.source_system_id}",
            resource_type="GoogleWorkspace::Customer",
            resource_id=str(context.source_system_id),
            control_mappings=list(ADMIN_2SV_MAPPINGS),
            collection_context=context,
            raw_data={
                "super_admins": len(active_super_admins),
                "super_admins_without_2sv": len(without_2sv),
                "super_admins_not_enforced": not_enforced,
                "super_admins_enforcement_unknown": enforcement_unknown,
                "super_admins_unknown": unknown,
                "sample_without_2sv": _sample_emails(without_2sv),
                "truncated": bool(gap),
            },
        )

    def _two_sv_enrollment_finding(
        self, users: list[dict[str, Any]], gap: str, context: CollectionContext
    ) -> SecurityFinding:
        """Judge all active users. ``gap`` says why users may be missing from the list."""
        active = [u for u in users if _is_active(u)]
        perhaps_active = [u for u in users if _is_active(u) is None]
        enrollment = _answers(active, "isEnrolledIn2Sv")
        perhaps = _answers(perhaps_active, "isEnrolledIn2Sv")
        enforcement = _answers(active, "isEnforcedIn2Sv")
        enrolled, enforced, unknown = enrollment[True], enforcement[True], enrollment[None]
        # A rate counts the users with an answer only. With none it does not exist.
        known = enrolled + enrollment[False]
        enforcement_known = enforced + enforcement[False]

        verdict = judge_share(
            enrolled,
            enrollment[False],
            unknown + perhaps[None],
            more_users=bool(gap),
            perhaps_enrolled=perhaps[True],
            perhaps_without=perhaps[False],
        )
        enrollment_rate = round(enrolled / known, 4) if known else None
        enforcement_rate = round(enforced / enforcement_known, 4) if enforcement_known else None
        pct = f"{enrollment_rate * 100:.1f}%" if enrollment_rate is not None else "n/a"
        left_out = unknown + len(perhaps_active)
        counted = f"{enrolled}/{known} {'known ' if left_out else ''}active users ({pct})"
        if left_out:
            counted += f", {left_out} unknown"
        more = f"There may be more: {gap}. " if gap else ""
        if unknown:
            more += f"Google sent no readable isEnrolledIn2Sv for {unknown} more. "
        if perhaps_active:
            more += (
                f"For {len(perhaps_active)} more nobody can tell whether they are active, because Google sent "
                "no readable suspended or archived. "
            )

        return SecurityFinding(
            title=verdict.title("Google Workspace 2-Step Verification enrollment", counted, gap),
            description=(
                f"{enrolled} of {known} active account(s) for "
                f"customer {self._customer} have isEnrolledIn2Sv set ({pct}); "
                f"{_counted(enforcement, 'have isEnforcedIn2Sv set')}. {more}IA-2 requires "
                "multi-factor authentication; an enrollment rate below 95% "
                "indicates partial coverage and warrants operator follow-up."
            ),
            severity=verdict.severity,
            status=verdict.status,
            compliance_status=verdict.compliance_status,
            source_system=SOURCE_SYSTEM,
            source_finding_id=f"2sv-enrollment:{context.source_system_id}",
            resource_type="GoogleWorkspace::Customer",
            resource_id=str(context.source_system_id),
            control_mappings=list(TWO_SV_ENROLLMENT_MAPPINGS),
            collection_context=context,
            raw_data={
                "active_users": len(active),
                "active_unknown": len(perhaps_active),
                "enrolled": enrolled,
                "enforced": enforced,
                "enforcement_unknown": enforcement[None],
                "unknown": unknown,
                "enrollment_rate": enrollment_rate,
                "enforcement_rate": enforcement_rate,
                "truncated": bool(gap),
            },
        )

    def _login_activity_finding(
        self,
        events: list[dict[str, Any]],
        context: CollectionContext,
        *,
        unreadable: int,
        not_read: int,
        actors_unknown: int,
        gap: str,
    ) -> SecurityFinding:
        """Count the login entries.

        ``unreadable`` of them have an event without a readable name, and
        ``actors_unknown`` no readable actor. ``not_read`` more were no JSON
        objects, and ``gap`` says why the list may go on.
        """
        by_event: dict[str, int] = {}
        actors: set[str] = set()
        login_failures = 0
        suspicious = 0
        for item in events:
            if address := _actor_address(item):
                actors.add(address)
            for name in filter(None, _event_names(item)):
                by_event[name] = by_event.get(name, 0) + 1
                if name == "login_failure":
                    login_failures += 1
                if name in _SUSPICIOUS_EVENT_NAMES:
                    suspicious += 1

        start_time = (self._now - timedelta(days=self._login_window_days)).strftime("%Y-%m-%dT%H:%M:%S.000Z")
        unjudged = "so nobody can tell whether they were suspicious."
        # What is missing, in short for the title and then as a sentence.
        missing = [
            (short, sentence)
            for there, short, sentence in (
                (unreadable, f"{unreadable} unreadable", f"{unreadable} event(s) have no readable name, {unjudged}"),
                (not_read, f"{not_read} more not read", f"{not_read} more event(s) were not JSON objects, {unjudged}"),
                (
                    actors_unknown,
                    f"{actors_unknown} without a readable actor",
                    f"{actors_unknown} event(s) have no readable actor, so there may be more actors.",
                ),
                (gap, gap, f"There may be more: {gap}."),
            )
            if there
        ]
        severity = Severity.MEDIUM if suspicious > 0 else Severity.INFORMATIONAL
        # Only a feed that was read whole can show that nothing suspicious happened.
        status = FindingStatus.ACTIVE if suspicious or missing else FindingStatus.RESOLVED
        compliance = ComplianceStatus.WARNING if suspicious > 0 else ComplianceStatus.UNKNOWN

        return SecurityFinding(
            title=(
                f"Google Workspace login activity: {len(events)} event(s) "
                f"over {self._login_window_days} days, {suspicious} suspicious"
                + "".join(f", {short}" for short, _ in missing)
            ),
            description=(
                f"The Reports API's login activity feed returned "
                f"{len(events)} event(s) for customer {self._customer} since "
                f"{start_time} (capped at {self._max_login_events}), "
                f"covering {len(actors)} distinct actor(s) and "
                f"{login_failures} failed login(s). AU-6 evidence: "
                f"{suspicious} event(s) matched the suspicious-activity set "
                "and should be reviewed first." + "".join(f" {sentence}" for _, sentence in missing)
            ),
            severity=severity,
            status=status,
            compliance_status=compliance,
            source_system=SOURCE_SYSTEM,
            source_finding_id=f"login-activity:{context.source_system_id}",
            resource_type="GoogleWorkspace::Customer",
            resource_id=str(context.source_system_id),
            control_mappings=list(LOGIN_ACTIVITY_MAPPINGS),
            collection_context=context,
            raw_data={
                "window_days": self._login_window_days,
                "start_time": start_time,
                "events_scanned": len(events),
                "distinct_actors": len(actors),
                "by_event": dict(sorted(by_event.items())),
                "suspicious": suspicious,
                "unreadable": unreadable,
                "not_read": not_read,
                "actors_unknown": actors_unknown,
                "login_failures": login_failures,
                "max_login_events": self._max_login_events,
                "truncated": bool(missing),
            },
        )
