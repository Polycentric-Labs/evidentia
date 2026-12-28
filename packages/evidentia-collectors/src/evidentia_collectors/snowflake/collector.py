"""Snowflake evidence collector — main module (v0.7.8 P0.2).

Read-only collector that surfaces compliance-relevant evidence from a
Snowflake account and emits NIST-mapped SecurityFinding objects for
each observation.

See ``evidentia_collectors.snowflake.__init__`` for the public-surface
walkthrough + credential handling protocol.

Mirrors the v0.7.0 enterprise-grade collector pattern:

- Typed exception hierarchy (``SnowflakeCollectorError`` /
  ``SnowflakeAuthError`` / ``SnowflakePermissionError`` /
  ``SnowflakeQueryError``)
- ``CollectionContext`` threaded through every emitted finding
- ``CollectionManifest`` returned by ``collect_v2()`` for completeness
  attestation
- ECS-structured audit logging via
  ``evidentia_core.audit.get_logger("evidentia.collectors.snowflake")``
- Connection-test probe on first connect
- Explicit ``BLIND_SPOTS`` list documenting coverage gaps
"""

from __future__ import annotations

import contextlib
import re
from collections import Counter
from datetime import UTC, datetime, timedelta
from importlib import metadata
from typing import Any

from evidentia_core._python_support import missing_release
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
    ControlMapping,
    Severity,
    current_version,
    utc_now,
)
from evidentia_core.models.finding import (
    ComplianceStatus,
    FindingStatus,
    SecurityFinding,
)
from evidentia_core.security.egress import snowflake_host

from evidentia_collectors._run_record import RunRecord
from evidentia_collectors.snowflake.mapping import (
    GRANT_ACCOUNTADMIN_MAPPINGS,
    GRANT_INVENTORY_MAPPINGS,
    KEY_ROTATION_OPERATOR_FACT_MAPPINGS,
    LOGIN_FAILED_MAPPINGS,
    LOGIN_INVENTORY_MAPPINGS,
    MASKING_POLICY_INVENTORY_MAPPINGS,
    MFA_DISABLED_MAPPINGS,
    MFA_NOT_DETERMINED_MAPPINGS,
    NETWORK_POLICY_INVENTORY_MAPPINGS,
    NETWORK_POLICY_NONE_ASSIGNED_MAPPINGS,
    ROW_ACCESS_POLICY_INVENTORY_MAPPINGS,
    USER_DISABLED_MAPPINGS,
    USER_INVENTORY_MAPPINGS,
    USER_NEVER_LOGGED_IN_MAPPINGS,
)

_log = get_logger("evidentia.collectors.snowflake")

COLLECTOR_ID = "snowflake-scan"


# ── v0.7.13 P3 v0.7.8-LOW item 4: tz-cast helper ──────────────────


def _to_utc_iso(value: datetime) -> str:
    """Emit a UTC-tz-aware ISO 8601 string for a datetime.

    Snowflake LOGIN_HISTORY rows occasionally surface as naive
    datetimes (no tzinfo) depending on the connector version + the
    account's TIMEZONE parameter. Naive isoformat produces ambiguous
    timestamps that breaks audit-trail correlation across UTC + local-
    tz systems.

    Behavior:
    - Tz-aware datetime → emit unchanged via ``isoformat()``.
    - Naive datetime → assume UTC + emit with ``+00:00`` suffix.

    The naive-assume-UTC convention matches Snowflake's default
    storage convention (TIMESTAMP_NTZ defaults to UTC for
    LOGIN_HISTORY rows in unconfigured accounts) but operators with
    non-UTC account TIMEZONE settings should set TIMEZONE='UTC' on
    the role used by Evidentia.
    """
    if value.tzinfo is None:
        value = value.replace(tzinfo=UTC)
    return value.isoformat()


# ── Typed exception hierarchy ──────────────────────────────────────


class SnowflakeCollectorError(Exception):
    """Base class for all Snowflake collector failures."""


class SnowflakeAuthError(SnowflakeCollectorError):
    """Authentication / SSO / key-pair handshake failure."""


class SnowflakePermissionError(SnowflakeCollectorError):
    """Principal lacks required privileges (e.g. IMPORTED PRIVILEGES
    on SNOWFLAKE database, or MONITOR USAGE on account)."""


class SnowflakeQueryError(SnowflakeCollectorError):
    """A specific SQL query failed (permission denied, missing view,
    malformed). The collector continues with remaining queries; this
    error is recorded in the manifest's ``errors`` list."""


# ── Driver ─────────────────────────────────────────────────────────

# The limits of the [snowflake] extra. Versions before 4.8.1 have published security
# holes. The DNS-rebind pin replaces socket.getaddrinfo. The driver resolves its host
# through that function up to version 4, and in compiled code from version 5 on.
_DRIVER_FLOOR = (4, 8, 1)
_DRIVER_CAP = (5,)


def _import_driver() -> Any:
    """Import the driver, but only a version within the limits of the [snowflake] extra.

    The extra cannot ensure that. Another requirement can install a newer driver,
    on Python 3.15 the extra leaves out the driver and the limits with it, and an
    update of Evidentia without the extra leaves an old driver in place.
    """
    advice = missing_release("snowflake-connector-python")
    try:
        version = metadata.version("snowflake-connector-python")
        numbers = re.match(r"(\d+)(?:\.(\d+))?(?:\.(\d+))?", str(version))
        release = tuple(int(number or 0) for number in numbers.groups()) if numbers else _DRIVER_CAP
        if not _DRIVER_FLOOR <= release < _DRIVER_CAP:
            reason = (
                "Versions before 4.8.1 have published security holes. The gravest one lets "
                "somebody on the network path pass for Snowflake (CVE-2026-15925). "
                if release < _DRIVER_FLOOR
                else "From version 5 on, the driver looks up its host itself, which "
                "bypasses Evidentia's protection against DNS rebinding. "
            )
            raise SnowflakeCollectorError(
                f"Evidentia cannot use snowflake-connector-python {version}. "
                + reason
                + (
                    advice
                    or "Install a supported version via the [snowflake] extra: "
                    'pip install "evidentia-collectors[snowflake]"'
                )
            )
        import snowflake.connector
    except ImportError as e:  # PackageNotFoundError is one too
        raise SnowflakeCollectorError(
            advice
            or "snowflake-connector-python is not installed. "
            "Install via the [snowflake] extra: "
            'pip install "evidentia-collectors[snowflake]"'
        ) from e
    return snowflake.connector


# ── BLIND_SPOTS list ───────────────────────────────────────────────


BLIND_SPOTS: list[dict[str, str]] = [
    {
        "id": "EVIDENTIA-SNOWFLAKE-ACCOUNT-USAGE-LATENCY",
        "title": "account_usage views lag the account by up to 2 hours",
        "description": (
            "Snowflake's `account_usage` views run behind the account "
            "itself. The ones read here (LOGIN_HISTORY, USERS, "
            "GRANTS_TO_USERS, MASKING_POLICIES, ROW_ACCESS_POLICIES) "
            "can be up to 2 hours late, so a change made shortly "
            "before the run may be missing. For incident-response "
            "scenarios requiring real-time data, supplement with "
            "INFORMATION_SCHEMA equivalents (real-time but limited "
            "to last 7 days)."
        ),
    },
    {
        "id": "EVIDENTIA-SNOWFLAKE-PRIVATE-PREVIEW-FEATURES",
        "title": "Private-preview features not surfaced",
        "description": (
            "Snowflake routinely ships private-preview + private-"
            "GA features (early-stage masking-policy variants, new "
            "RBAC mechanisms, account-replication settings) that "
            "are not exposed through `account_usage` until they "
            "reach public GA. The collector inventories the GA "
            "surface only; preview features are operator-attested."
        ),
    },
    {
        "id": "EVIDENTIA-SNOWFLAKE-CROSS-ACCOUNT-REPLICATION",
        "title": "Cross-account replication targets not enumerated",
        "description": (
            "Snowflake account replication (database replication, "
            "secure-data-sharing, listings) can move data across "
            "accounts. The collector inventories the source "
            "account's local objects; downstream replication "
            "targets must be inventoried by running the collector "
            "against each target account separately."
        ),
    },
    {
        "id": "EVIDENTIA-SNOWFLAKE-POLICY-VISIBILITY",
        "title": "Policies are listed only where the role may see them",
        "description": (
            "Snowflake lists masking policies and network policies only "
            "to a role that holds a privilege on them. It leaves the "
            "others out without an error, so an empty list does not "
            "prove that there are none. The run record carries a warning "
            "when such a list comes back empty, and an error when a "
            "network policy is in effect that the role cannot list."
        ),
    },
    {
        "id": "EVIDENTIA-SNOWFLAKE-PASSWORD-AUTH-DEPRECATION",
        "title": "Password authentication is being deprecated",
        "description": (
            "Snowflake announced deprecation of password authentication "
            "for new users (effective late 2025). Existing users with "
            "password auth still work, but production deployments should "
            "migrate to key-pair authentication. The collector supports "
            "password auth for current-state inventory; new audit "
            "principals SHOULD use key-pair (`private_key_path` kwarg) "
            "to future-proof unattended collection."
        ),
    },
    {
        "id": "EVIDENTIA-SNOWFLAKE-ENCRYPTION-PLATFORM-MANAGED",
        "title": "Account-level encryption keys are platform-managed",
        "description": (
            "Snowflake encrypts all data at rest with platform-managed "
            "AES-256 keys; key rotation is automatic and not exposed "
            "via SQL. For Tri-Secret Secure (BYOK) accounts, the "
            "customer-managed key cadence is operator-controlled but "
            "still not queryable from inside Snowflake. The collector "
            "ingests operator-attested rotation cadence as a manifest-"
            "level fact rather than a per-finding observation."
        ),
    },
    {
        "id": "EVIDENTIA-SNOWFLAKE-LEGACY-ACCOUNT-LOGIN-HISTORY",
        "title": "LOGIN_HISTORY reaches back one year",
        "description": (
            "Snowflake keeps login events for one year, so a longer "
            "window returns nothing older, and LAST_SUCCESS_LOGIN is "
            "empty for a user whose last sign-in is older than that. The "
            "collector reads the last 90 days by default and at most "
            "`login_history_max_rows` events (10,000), newest first. A "
            "run that hits that limit is marked truncated."
        ),
    },
]


# ── Constants ──────────────────────────────────────────────────────


# 90 days is the industry-standard window for AC-7 (login history)
# evidence + matches FedRAMP CONMON cadence + matches Snowflake's
# default LOGIN_HISTORY filter widget.
_LOGIN_HISTORY_DEFAULT_WINDOW_DAYS = 90

# Defensive cap for the LOGIN_HISTORY query — a noisy 90-day window on
# a busy Snowflake account can return >10K rows, each of which the
# pre-v0.7.8 collector emitted as a separate SecurityFinding. 10000 is
# a balance between actionable evidence (operators reviewing AC-7
# enforcement want individual-row visibility) and report bloat.
# Operators can shrink the window or raise the cap via the constructor
# argument when their environment warrants it. Closes F-V08-CR-H1.
_LOGIN_HISTORY_DEFAULT_MAX_ROWS = 10000

# "Data retained for 1 year":
# https://docs.snowflake.com/en/sql-reference/account-usage/login_history
_LOGIN_HISTORY_RETENTION_DAYS = 365

# The most rows SHOW NETWORK POLICIES returns:
# https://docs.snowflake.com/en/sql-reference/sql/show-network-policies
_SHOW_MAX_ROWS = 10_000


# Roles that should be inventoried with extra scrutiny — these carry
# privileged-account semantics per AC-2(7).
_PRIVILEGED_ROLES = frozenset(
    {
        "ACCOUNTADMIN",
        "SECURITYADMIN",
        "ORGADMIN",
    }
)


# -- Flag columns ----------------------------------------------------


# The strings Snowflake itself converts to BOOLEAN, matched without
# regard to case; any other string "can't be converted to BOOLEAN
# values": https://docs.snowflake.com/en/sql-reference/data-types-logical
_TRUE_TEXT = frozenset({"true", "t", "yes", "y", "on", "1"})
_FALSE_TEXT = frozenset({"false", "f", "no", "n", "off", "0"})


def _read_flag(value: Any, *, column: str) -> bool:
    """Read one yes/no column value as the connector returns it.

    Not every flag column is BOOLEAN in Snowflake. LOGIN_HISTORY's
    IS_SUCCESS is VARCHAR (``YES`` / ``NO``) and USERS' DISABLED is
    VARIANT, and snowflake-connector-python returns both types as
    ``str``. ``bool()`` is True for every non-empty string, ``"NO"``
    and ``"false"`` included, so it must never be applied to a fetched
    column.

    Accepted: a real ``bool`` (what the connector returns for a BOOLEAN
    column) and the strings in Snowflake's own conversion table above.

    Anything else (NULL, other text, a number) fails closed: this raises
    ``SnowflakeQueryError`` naming the column. The calling sub-check
    then emits no findings for its source and ``collect_v2`` marks the
    manifest incomplete with the reason, which is the path a malformed
    row already takes in this collector. Reading an unknown value as
    either answer would put a false statement into evidence, so the
    collector withholds that evidence and says why instead. The message
    carries the value's type, never the value, in keeping with the
    class-name-only errors the sub-checks raise.
    """
    if isinstance(value, bool):
        return value
    if isinstance(value, str):
        text = value.lower()
        if text in _TRUE_TEXT:
            return True
        if text in _FALSE_TEXT:
            return False
    raise SnowflakeQueryError(
        f"{column} held a value of type {type(value).__name__} that reads as "
        f"neither true nor false; findings from this source were withheld"
    )


# The flag columns of USERS, in the order the query selects them.
_USER_FLAGS = ("DISABLED", "HAS_MFA", "HAS_PASSWORD", "HAS_RSA_PUBLIC_KEY")

# Users of these types "cannot log in using a password" and "cannot enroll in
# MFA": https://docs.snowflake.com/en/user-guide/admin-user-management
_TYPES_WITHOUT_PASSWORD = frozenset({"SERVICE", "SERVICE_AGENT"})


def _user_state(row: Any) -> dict[str, str]:
    """Read the flags of one USERS row as True, False, unknown or not applicable.

    Snowflake documents one meaning for NULL: a column that does not apply to
    a service user (https://docs.snowflake.com/en/sql-reference/account-usage/users).
    For everyone else it leaves NULL unexplained, so here it is unknown.
    """
    no_password = str(row[11]).upper() in _TYPES_WITHOUT_PASSWORD
    state: dict[str, str] = {}
    for column, value in zip(_USER_FLAGS, row[4:8], strict=True):
        if value is not None:
            state[column] = str(_read_flag(value, column=f"USERS.{column}"))
        elif no_password and column in {"HAS_MFA", "HAS_PASSWORD"}:
            state[column] = "not applicable"
        else:
            state[column] = "unknown"
    return state


def _not_determined(
    subject: str,
    description: str,
    *,
    finding_id: str,
    resource_type: str,
    resource_id: str,
    context: CollectionContext,
    control_mappings: list[ControlMapping],
) -> SecurityFinding:
    """A control nobody can judge, because the evidence for it was not read."""
    return SecurityFinding(
        title=f"{subject} not determined",
        description=description,
        severity=Severity.LOW,
        status=FindingStatus.ACTIVE,
        compliance_status=ComplianceStatus.UNKNOWN,
        source_system="snowflake",
        source_finding_id=finding_id,
        resource_type=resource_type,
        resource_id=resource_id,
        collection_context=context,
        control_mappings=control_mappings,
    )


# ── Collector ──────────────────────────────────────────────────────


class SnowflakeCollector:
    """Snowflake evidence collector.

    Connects to a Snowflake account, reads its `account_usage` views
    and network policy settings, and emits SecurityFinding objects
    mapped to NIST 800-53 controls.

    Args:
        account: Snowflake account locator (e.g. ``"acme-prod"`` or
            ``"acme-prod.us-east-1"``). The driver appends
            ``.snowflakecomputing.com`` automatically.
        user: Snowflake username for the audit principal.
        password: Optional plaintext password. NEVER pass this from
            the CLI surface; the CLI sources it from the env var
            named via ``--password-env``. Programmatic callers may
            pass ``password=os.environ["SNOWFLAKE_PASSWORD"]``.
        private_key_path: Optional path to a PEM-encoded RSA private
            key for key-pair auth. Preferred over password for
            production deployments.
        warehouse: Optional warehouse name. If omitted, the driver
            uses the user's default warehouse. Audit principals
            should have a dedicated low-cost warehouse.
        role: Optional role name. If omitted, the driver uses the
            user's default role.
        login_history_window_days: How many days back to scan in
            LOGIN_HISTORY. Defaults to 90.
        login_history_max_rows: Defensive row cap on the LOGIN_HISTORY
            query. Defaults to 10000 — sufficient for AC-7 enforcement
            review on most accounts; raise it if your environment
            routinely exceeds the cap and per-row finding emission is
            still desired. The cap is enforced at the SQL layer
            (``LIMIT``), not in Python, so it bounds memory + report
            size predictably. Closes F-V08-CR-H1. A run that hits the
            cap keeps the newest events and is marked truncated.

    Raises:
        SnowflakeCollectorError: if `snowflake-connector-python` is
            not installed (install via the [snowflake] extra), or if
            its version is 5 or later.
    """

    def __init__(
        self,
        *,
        account: str,
        user: str,
        password: str | None = None,
        private_key_path: str | None = None,
        warehouse: str | None = None,
        role: str | None = None,
        login_history_window_days: int = _LOGIN_HISTORY_DEFAULT_WINDOW_DAYS,
        login_history_max_rows: int = _LOGIN_HISTORY_DEFAULT_MAX_ROWS,
        block_private_ips: bool = True,
    ) -> None:
        self._account = account
        self._user = user
        self._password = password
        self._private_key_path = private_key_path
        self._warehouse = warehouse
        self._role = role
        self._login_history_window_days = login_history_window_days
        self._login_history_max_rows = login_history_max_rows
        # SECURE-BY-DEFAULT (threat-model T2): default-on SSRF guard. The
        # account locator resolves to <account>.snowflakecomputing.com;
        # the guard checks that host before the driver opens a socket.
        # Operators using a private-link / internal Snowflake endpoint
        # opt out via block_private_ips=False (--allow-private-ips CLI).
        self._block_private_ips = block_private_ips
        self._connection: Any | None = None
        self._cached_account_id: str | None = None
        self._cached_role: str | None = None
        self._cached_version: str | None = None
        self._record = RunRecord()

    # ── Lifecycle ───────────────────────────────────────────────────

    def __enter__(self) -> SnowflakeCollector:
        self._ensure_connected()
        return self

    def __exit__(self, *_: object) -> None:
        self.close()

    def close(self) -> None:
        if self._connection is not None:
            with contextlib.suppress(Exception):
                self._connection.close()
            self._connection = None

    def _account_host(self) -> str:
        """Derive the hostname the driver will connect to from the locator.

        The snowflake-connector-python driver appends its domain to the
        account, ``.com`` or for a region in China ``.cn``, unless the
        operator already supplied a fully-qualified hostname. We mirror
        that derivation so the SSRF guard resolves the SAME host the
        driver will dial.
        """
        account = self._account.strip()
        # An operator-supplied full host (rare, but supported by the
        # driver via the `host=` style) is used as it is.
        if account.endswith((".snowflakecomputing.com", ".snowflakecomputing.cn")) or "://" in account:
            return account
        return snowflake_host(account)

    def _ensure_connected(self) -> Any:
        """Lazy-connect on first use. Returns the connection object."""
        if self._connection is not None:
            return self._connection
        # SECURE-BY-DEFAULT (threat-model T2): refuse an account locator
        # that resolves to a private / loopback / link-local / metadata
        # address before the driver opens a socket. The driver appends
        # ".snowflakecomputing.com" to the locator unless it already
        # carries a full hostname, so we mirror that derivation here. A
        # connection-class refusal surfaces as SnowflakeAuthError.
        from evidentia_core.network_guard import (
            SSRFBlockedError,
            enforce_public_host,
            pin_resolved_host,
        )

        account_host = self._account_host()
        try:
            validated_ips = enforce_public_host(
                account_host,
                subsystem=COLLECTOR_ID,
                block_private=self._block_private_ips,
            )
        except SSRFBlockedError as e:
            raise SnowflakeAuthError(str(e)) from e
        driver = _import_driver()

        kwargs: dict[str, Any] = {
            "account": self._account,
            "user": self._user,
        }
        if self._password is not None:
            kwargs["password"] = self._password
        if self._private_key_path is not None:
            kwargs["private_key_file"] = self._private_key_path
        if self._warehouse is not None:
            kwargs["warehouse"] = self._warehouse
        if self._role is not None:
            kwargs["role"] = self._role
        # F-V1010-S1: pin the validated resolution through the connector's
        # connect. The versions that _import_driver admits use
        # requests/urllib3, which resolve via socket.getaddrinfo, so the pin
        # holds across the socket open. The pin is keyed on the SAME derived
        # <account>.snowflakecomputing.com host the guard validated. No-op
        # when validated_ips is empty (opt-out).
        try:
            with pin_resolved_host(account_host, validated_ips):
                self._connection = driver.connect(**kwargs)
        except Exception as e:
            raise SnowflakeAuthError(f"Could not connect to Snowflake (driver: {type(e).__name__})") from e
        return self._connection

    # ── Context + provenance ────────────────────────────────────────

    def test_connection(self) -> dict[str, Any]:
        """Probe the connection + cache account / role / version.

        Returns a dict with ``account``, ``user``, ``role``,
        ``version`` (Snowflake server version), and ``warehouse``.
        """
        conn = self._ensure_connected()
        cur = conn.cursor()
        try:
            cur.execute(
                "SELECT CURRENT_ACCOUNT(), CURRENT_USER(), CURRENT_ROLE(), CURRENT_VERSION(), CURRENT_WAREHOUSE()"
            )
            row = cur.fetchone()
            self._cached_account_id = str(row[0]) if row else None
            self._cached_role = str(row[2]) if row else None
            self._cached_version = str(row[3]) if row else None
            return {
                "account": self._cached_account_id,
                "user": str(row[1]) if row else None,
                "role": self._cached_role,
                "version": self._cached_version,
                "warehouse": str(row[4]) if row and row[4] else None,
            }
        finally:
            cur.close()

    def _build_context(self, run_id: str) -> CollectionContext:
        account = self._cached_account_id or self._account
        role = self._cached_role or self._role or "unknown"
        return CollectionContext(
            collector_id=COLLECTOR_ID,
            collector_version=current_version(),
            run_id=run_id,
            credential_identity=f"snowflake-user:{self._user}",
            source_system_id=f"snowflake:{account}",
            filter_applied={
                "account": account,
                "user": self._user,
                "role": role,
                "login_history_window_days": (self._login_history_window_days),
                "login_history_max_rows": self._login_history_max_rows,
            },
        )

    # ── Sub-checks ──────────────────────────────────────────────────

    def _login_history_findings(self, context: CollectionContext) -> tuple[list[SecurityFinding], CoverageCount]:
        """LOGIN_HISTORY inventory + failed-login surfacing.

        Emits one inventory-summary finding per principal + one
        finding per failed-login row. The inventory finding is
        RESOLVED + INFORMATIONAL (it's evidence-of-collection,
        not a gap); failed-login rows are ACTIVE + LOW (they're
        the substrate for AC-7 enforcement review, not a violation
        on their own).
        """
        conn = self._ensure_connected()
        cur = conn.cursor()
        findings: list[SecurityFinding] = []
        scanned = 0
        try:
            window_start = datetime.now(UTC) - timedelta(days=self._login_history_window_days)
            if self._login_history_window_days > _LOGIN_HISTORY_RETENTION_DAYS:
                self._record.warn(
                    f"login_history: Snowflake keeps login events for one year, so the window of "
                    f"{self._login_history_window_days} days reaches back no further than that"
                )
            # Defensive LIMIT (closes F-V08-CR-H1). The cap is enforced
            # at the SQL layer (not via Python truncation) so it bounds
            # both query memory + the SecurityFinding emission count. One
            # row more than the cap tells "exactly the cap" from "cut".
            cur.execute(
                """
                SELECT
                    USER_NAME,
                    EVENT_TIMESTAMP,
                    CLIENT_IP,
                    REPORTED_CLIENT_TYPE,
                    REPORTED_CLIENT_VERSION,
                    FIRST_AUTHENTICATION_FACTOR,
                    SECOND_AUTHENTICATION_FACTOR,
                    IS_SUCCESS,
                    ERROR_CODE,
                    ERROR_MESSAGE
                FROM SNOWFLAKE.ACCOUNT_USAGE.LOGIN_HISTORY
                WHERE EVENT_TIMESTAMP >= %s
                ORDER BY EVENT_TIMESTAMP DESC
                LIMIT %s
                """,
                (window_start, self._login_history_max_rows + 1),
            )
            rows = cur.fetchall()
            is_cut = self._record.reached(
                "login_history_max_rows", self._login_history_max_rows, len(rows), more=False, what="login_history"
            )
            rows = rows[: self._login_history_max_rows]
            scanned = len(rows)
            cut_note = (
                f"Only the newest {scanned} login events of the account were read, so there may be more. "
                if is_cut
                else ""
            )
            successful_by_user: dict[str, int] = {}
            failures_by_user: dict[str, list[Any]] = {}
            for row in rows:
                user_name = str(row[0]) if row[0] else "unknown"
                is_success = _read_flag(row[7], column="LOGIN_HISTORY.IS_SUCCESS")
                if is_success:
                    successful_by_user[user_name] = successful_by_user.get(user_name, 0) + 1
                else:
                    failures_by_user.setdefault(user_name, []).append(row)

            # One inventory-summary finding per user observed in window.
            seen_users = set(successful_by_user) | set(failures_by_user)
            for user_name in sorted(seen_users):
                successes = successful_by_user.get(user_name, 0)
                failures = len(failures_by_user.get(user_name, []))
                findings.append(
                    SecurityFinding(
                        title=(f"Login activity inventoried for user {user_name}"),
                        description=(
                            f"Observed {successes} successful + "
                            f"{failures} failed login(s) for user "
                            f"{user_name} over the last "
                            f"{self._login_history_window_days} "
                            f"days. {cut_note}AU-2 evidence captured; AC-7 "
                            f"enforcement gating is operator-driven."
                        ),
                        severity=Severity.INFORMATIONAL,
                        status=FindingStatus.RESOLVED,
                        # v0.10.0: login-activity inventory is
                        # informational evidence (AU-2 capture),
                        # not a pass/fail check.
                        compliance_status=ComplianceStatus.UNKNOWN,
                        source_system="snowflake",
                        source_finding_id=(f"login-history-inventory:{user_name}"),
                        resource_type="snowflake-user",
                        resource_id=user_name,
                        collection_context=context,
                        control_mappings=LOGIN_INVENTORY_MAPPINGS,
                    )
                )

            # One finding per failed-login row over the window — bounded
            # by Snowflake's row return + the window param. Operators
            # can shrink the window if the volume is impractical for
            # finding-by-finding emission.
            for user_name, fails in failures_by_user.items():
                for row in fails:
                    event_ts = row[1]
                    client_ip = str(row[2]) if row[2] else "unknown"
                    error_code = str(row[8]) if row[8] else "unknown"
                    error_message = str(row[9]) if row[9] else ""
                    findings.append(
                        SecurityFinding(
                            title=(f"Failed Snowflake login for {user_name} from {client_ip}"),
                            description=(
                                f"User {user_name} failed to "
                                f"authenticate from {client_ip} "
                                f"at {event_ts}. Error code "
                                f"{error_code}: {error_message}. "
                                f"Evidence for AC-7 unsuccessful-"
                                f"logon-attempts review; clusters "
                                f"of failures are an IR-4 incident-"
                                f"handling trigger."
                            ),
                            severity=Severity.LOW,
                            status=FindingStatus.ACTIVE,
                            # v0.10.0: individual failed-login rows
                            # are AC-7 evidence (substrate for review);
                            # gating is operator-driven, so UNKNOWN.
                            compliance_status=ComplianceStatus.UNKNOWN,
                            source_system="snowflake",
                            source_finding_id=(
                                f"login-failed:{user_name}:"
                                # v0.7.13 P3 v0.7.8-LOW item 4 (tz-cast):
                                # Snowflake LOGIN_HISTORY rows emit
                                # event_timestamp as a naive datetime
                                # in some driver versions. isoformat()
                                # on a naive value produces an
                                # ambiguous timestamp (no tz suffix),
                                # which makes audit-trail correlation
                                # across UTC + local-tz systems
                                # error-prone. Force-cast to UTC if
                                # naive; pass through if tz-aware.
                                f"{_to_utc_iso(event_ts) if isinstance(event_ts, datetime) else str(event_ts)}"
                                f":{client_ip}"
                            ),
                            resource_type="snowflake-user",
                            resource_id=user_name,
                            collection_context=context,
                            control_mappings=LOGIN_FAILED_MAPPINGS,
                        )
                    )
        except Exception as e:
            _log.warning(
                action=EventAction.COLLECT_FAILED,
                outcome=EventOutcome.FAILURE,
                message=f"snowflake login_history query failed: {e!r}",
                error={"type": type(e).__name__, "message": str(e)},
            )
            if isinstance(e, SnowflakeQueryError):
                # An unreadable flag column: the reason is already
                # specific and value-free, so keep it for the manifest.
                raise
            raise SnowflakeQueryError(f"LOGIN_HISTORY query failed: {type(e).__name__}") from e
        finally:
            cur.close()

        return findings, CoverageCount(
            resource_type="snowflake-login-history-row",
            scanned=scanned,
            matched_filter=scanned,
            collected=len(findings),
        )

    def _user_inventory_findings(self, context: CollectionContext) -> tuple[list[SecurityFinding], CoverageCount]:
        """USERS inventory + per-user MFA + disabled + never-logged-in.

        Emits one inventory finding per user (RESOLVED + INFORMATIONAL),
        one MFA-disabled finding per user with HAS_MFA = FALSE
        (ACTIVE + MEDIUM), one disabled-account finding per user with
        DISABLED = TRUE (ACTIVE + LOW), and one never-logged-in
        finding per user with no LAST_SUCCESS_LOGIN (ACTIVE + LOW).
        Where Snowflake leaves the MFA or disabled state open, an
        UNKNOWN finding takes the place of the one about that state.
        """
        conn = self._ensure_connected()
        cur = conn.cursor()
        findings: list[SecurityFinding] = []
        scanned = 0
        try:
            cur.execute(
                """
                SELECT
                    NAME,
                    LOGIN_NAME,
                    DISPLAY_NAME,
                    EMAIL,
                    DISABLED,
                    HAS_MFA,
                    HAS_PASSWORD,
                    HAS_RSA_PUBLIC_KEY,
                    DEFAULT_ROLE,
                    LAST_SUCCESS_LOGIN,
                    PASSWORD_LAST_SET_TIME,
                    TYPE
                FROM SNOWFLAKE.ACCOUNT_USAGE.USERS
                WHERE DELETED_ON IS NULL
                """,
            )
            rows = cur.fetchall()
            scanned = len(rows)
            unknown: Counter[str] = Counter()
            for row in rows:
                user_name = str(row[0]) if row[0] else "unknown"
                # DISABLED is VARIANT, so it arrives as the text "true" /
                # "false"; the HAS_* columns are BOOLEAN. All four are
                # read by value.
                state = _user_state(row)
                unknown.update(column for column, value in state.items() if value == "unknown")
                default_role = str(row[8]) if row[8] else None
                last_login = row[9]

                # Inventory finding (always emitted).
                findings.append(
                    SecurityFinding(
                        title=(f"Snowflake user {user_name} inventoried"),
                        description=(
                            f"User {user_name} present in "
                            f"account_usage.USERS. "
                            f"Default role: {default_role or 'none'}. "
                            f"MFA enabled: {state['HAS_MFA']}. "
                            f"Password set: {state['HAS_PASSWORD']}. "
                            f"RSA public key set: {state['HAS_RSA_PUBLIC_KEY']}. "
                            f"Disabled: {state['DISABLED']}. "
                            f"AC-2 inventory evidence."
                        ),
                        severity=Severity.INFORMATIONAL,
                        status=FindingStatus.RESOLVED,
                        # v0.10.0: user inventory is informational
                        # enumeration (AC-2 evidence), not a pass/fail
                        # check.
                        compliance_status=ComplianceStatus.UNKNOWN,
                        source_system="snowflake",
                        source_finding_id=f"user-inventory:{user_name}",
                        resource_type="snowflake-user",
                        resource_id=user_name,
                        collection_context=context,
                        control_mappings=USER_INVENTORY_MAPPINGS,
                    )
                )

                # MFA-disabled finding (ACTIVE + MEDIUM) — but only
                # for users with password auth. Key-pair auth bypasses
                # the IA-2(1) MFA requirement when the key is
                # adequately protected.
                if state["HAS_PASSWORD"] == "True" and state["HAS_MFA"] == "False":
                    findings.append(
                        SecurityFinding(
                            title=(f"Snowflake user {user_name} has no MFA enrolled"),
                            description=(
                                f"User {user_name} has password auth "
                                f"enabled (HAS_PASSWORD=TRUE) but no "
                                f"MFA enrolled (HAS_MFA=FALSE). "
                                f"For FedRAMP Moderate + financial-"
                                f"services environments, MFA is "
                                f"required for all interactive "
                                f"authentication. Remediation: "
                                f"`ALTER USER {user_name} SET "
                                f"MUST_CHANGE_PASSWORD = TRUE` + "
                                f"MFA enrollment workflow, OR "
                                f"migrate the user to key-pair auth "
                                f"and revoke the password."
                            ),
                            severity=Severity.MEDIUM,
                            status=FindingStatus.ACTIVE,
                            # v0.10.0: a password-auth user without
                            # MFA fails the IA-2(1) MFA check.
                            compliance_status=ComplianceStatus.FAIL,
                            source_system="snowflake",
                            source_finding_id=f"mfa-disabled:{user_name}",
                            resource_type="snowflake-user",
                            resource_id=user_name,
                            collection_context=context,
                            control_mappings=MFA_DISABLED_MAPPINGS,
                        )
                    )
                elif state["HAS_PASSWORD"] in {"True", "unknown"} and state["HAS_MFA"] != "True":
                    findings.append(
                        _not_determined(
                            f"MFA of Snowflake user {user_name}",
                            f"account_usage.USERS does not say whether user {user_name} can sign in with "
                            f"a password alone. Password set: {state['HAS_PASSWORD']}. "
                            f"MFA enabled: {state['HAS_MFA']}. "
                            f"Check the user in Snowflake before relying on IA-2(1) or IA-2(2).",
                            finding_id=f"mfa-not-determined:{user_name}",
                            resource_type="snowflake-user",
                            resource_id=user_name,
                            context=context,
                            control_mappings=MFA_NOT_DETERMINED_MAPPINGS,
                        )
                    )

                # Disabled account finding (informational reminder
                # to confirm the disable was authorized + grants
                # cleaned up).
                if state["DISABLED"] == "True":
                    findings.append(
                        SecurityFinding(
                            title=(f"Snowflake user {user_name} is disabled"),
                            description=(
                                f"User {user_name} is marked "
                                f"DISABLED=TRUE in "
                                f"account_usage.USERS. "
                                f"Confirm the disable was authorized "
                                f"+ all grants have been revoked per "
                                f"AC-2(3) Disable Inactive Accounts. "
                                f"Disabled accounts that retain "
                                f"grants are an attack surface if "
                                f"the disable flag can be flipped "
                                f"without re-running the "
                                f"authorization workflow."
                            ),
                            severity=Severity.LOW,
                            status=FindingStatus.ACTIVE,
                            # v0.10.0: a disabled-but-retained account
                            # is a confirmation reminder (verify
                            # authorization + grants cleaned up);
                            # operator-attestable, not a hard gap →
                            # WARNING.
                            compliance_status=ComplianceStatus.WARNING,
                            source_system="snowflake",
                            source_finding_id=(f"user-disabled:{user_name}"),
                            resource_type="snowflake-user",
                            resource_id=user_name,
                            collection_context=context,
                            control_mappings=USER_DISABLED_MAPPINGS,
                        )
                    )
                elif state["DISABLED"] == "unknown":
                    findings.append(
                        _not_determined(
                            f"Disabled state of Snowflake user {user_name}",
                            f"account_usage.USERS does not say whether user {user_name} is disabled. "
                            f"Check the user in Snowflake before relying on AC-2(3).",
                            finding_id=f"user-disabled-not-determined:{user_name}",
                            resource_type="snowflake-user",
                            resource_id=user_name,
                            context=context,
                            control_mappings=USER_INVENTORY_MAPPINGS,
                        )
                    )

                # Never-logged-in finding, unless the user is known to be
                # disabled.
                if last_login is None and state["DISABLED"] != "True":
                    findings.append(
                        SecurityFinding(
                            title=(f"Snowflake user {user_name} has no recorded successful login"),
                            description=(
                                f"User {user_name} has no recorded "
                                f"successful login in "
                                f"account_usage.USERS.LAST_SUCCESS_LOGIN. "
                                f"Snowflake keeps that date for one "
                                f"year, so the last sign-in was longer "
                                f"ago or never happened. "
                                f"May indicate an unused account "
                                f"that should be either documented "
                                f"as a service-only account "
                                f"(programmatic-only, no interactive "
                                f"login expected) or disabled per "
                                f"AC-2(3)."
                            ),
                            severity=Severity.LOW,
                            status=FindingStatus.ACTIVE,
                            # v0.10.0: a never-logged-in account may
                            # be a legit service principal OR a stale
                            # account requiring disable per AC-2(3);
                            # operator-attestable → WARNING.
                            compliance_status=ComplianceStatus.WARNING,
                            source_system="snowflake",
                            source_finding_id=(f"user-never-logged-in:{user_name}"),
                            resource_type="snowflake-user",
                            resource_id=user_name,
                            collection_context=context,
                            control_mappings=(USER_NEVER_LOGGED_IN_MAPPINGS),
                        )
                    )
            for column in _USER_FLAGS:
                if unknown[column]:
                    self._record.error(
                        f"users: USERS.{column} is NULL for {unknown[column]} of {scanned} users, "
                        f"so the value is unknown"
                    )
        except Exception as e:
            _log.warning(
                action=EventAction.COLLECT_FAILED,
                outcome=EventOutcome.FAILURE,
                message=f"snowflake users query failed: {e!r}",
                error={"type": type(e).__name__, "message": str(e)},
            )
            if isinstance(e, SnowflakeQueryError):
                # An unreadable flag column: the reason is already
                # specific and value-free, so keep it for the manifest.
                raise
            raise SnowflakeQueryError(f"USERS query failed: {type(e).__name__}") from e
        finally:
            cur.close()

        return findings, CoverageCount(
            resource_type="snowflake-user",
            scanned=scanned,
            matched_filter=scanned,
            collected=len(findings),
        )

    def _grant_inventory_findings(self, context: CollectionContext) -> tuple[list[SecurityFinding], CoverageCount]:
        """GRANTS inventory — focus on privileged-role grants.

        Emits one inventory-summary finding per grantee and one
        ACTIVE finding per ACCOUNTADMIN/SECURITYADMIN/ORGADMIN grant
        (AC-6(7) review trigger). Other grants are inventoried via
        the summary; the auditor reviews the manifest's
        `coverage_counts` to see total grant volume.
        """
        conn = self._ensure_connected()
        cur = conn.cursor()
        findings: list[SecurityFinding] = []
        scanned = 0
        try:
            cur.execute(
                """
                SELECT
                    GRANTEE_NAME,
                    ROLE,
                    GRANTED_TO,
                    GRANTED_BY,
                    CREATED_ON
                FROM SNOWFLAKE.ACCOUNT_USAGE.GRANTS_TO_USERS
                WHERE DELETED_ON IS NULL
                """,
            )
            rows = cur.fetchall()
            scanned = len(rows)
            grants_by_user: dict[str, list[str]] = {}
            for row in rows:
                grantee = str(row[0]) if row[0] else "unknown"
                role = str(row[1]) if row[1] else "unknown"
                grants_by_user.setdefault(grantee, []).append(role)

            for grantee, role_list in sorted(grants_by_user.items()):
                # Inventory-summary finding.
                privileged = sorted({r for r in role_list if r.upper() in _PRIVILEGED_ROLES})
                privileged_note = f" (privileged roles: {', '.join(privileged)})" if privileged else ""
                findings.append(
                    SecurityFinding(
                        title=(f"Snowflake grants inventoried for {grantee}"),
                        description=(
                            f"User {grantee} has {len(role_list)} "
                            f"role grant(s)"
                            f"{privileged_note}. AC-3 + AC-6 "
                            f"inventory evidence."
                        ),
                        severity=Severity.INFORMATIONAL,
                        status=FindingStatus.RESOLVED,
                        # v0.10.0: grant inventory is informational
                        # enumeration (AC-3 + AC-6 evidence), not a
                        # pass/fail check.
                        compliance_status=ComplianceStatus.UNKNOWN,
                        source_system="snowflake",
                        source_finding_id=(f"grant-inventory:{grantee}"),
                        resource_type="snowflake-user",
                        resource_id=grantee,
                        collection_context=context,
                        control_mappings=GRANT_INVENTORY_MAPPINGS,
                    )
                )

                # One finding per privileged-role grant.
                for role in privileged:
                    findings.append(
                        SecurityFinding(
                            title=(f"Privileged-role grant: {grantee} → {role}"),
                            description=(
                                f"User {grantee} holds the "
                                f"privileged role {role}. "
                                f"This grant should appear on the "
                                f"periodic least-privilege review "
                                f"per AC-6(7). Confirm the grant "
                                f"is appropriate to the user's "
                                f"current role assignment."
                            ),
                            severity=Severity.MEDIUM,
                            status=FindingStatus.ACTIVE,
                            # v0.10.0: a privileged-role grant fails
                            # the AC-6 least-privilege check pending
                            # operator review per AC-6(7).
                            compliance_status=ComplianceStatus.FAIL,
                            source_system="snowflake",
                            source_finding_id=(f"privileged-grant:{grantee}:{role}"),
                            resource_type="snowflake-grant",
                            resource_id=f"{grantee}:{role}",
                            collection_context=context,
                            control_mappings=(GRANT_ACCOUNTADMIN_MAPPINGS),
                        )
                    )
        except Exception as e:
            _log.warning(
                action=EventAction.COLLECT_FAILED,
                outcome=EventOutcome.FAILURE,
                message=f"snowflake grants query failed: {e!r}",
                error={"type": type(e).__name__, "message": str(e)},
            )
            raise SnowflakeQueryError(f"GRANTS_TO_USERS query failed: {type(e).__name__}") from e
        finally:
            cur.close()

        return findings, CoverageCount(
            resource_type="snowflake-grant",
            scanned=scanned,
            matched_filter=scanned,
            collected=len(findings),
        )

    def _read_rows(self, conn: Any, check: str, what: str, statement: str) -> list[Any] | None:
        """Run one statement of a sub-check that has several.

        A failure costs only the evidence this statement would have given. It
        is recorded in the run and returned as None, never as an empty list.
        """
        try:
            with conn.cursor() as cur:
                cur.execute(statement)
                return list(cur.fetchall())
        except Exception as e:
            _log.warning(
                action=EventAction.COLLECT_FAILED,
                outcome=EventOutcome.FAILURE,
                message=f"snowflake {what} failed: {e!r}",
                error={"type": type(e).__name__, "message": str(e)},
            )
            self._record.error(f"{check}: {what} failed: {type(e).__name__}")
            return None

    def _account_network_policy(self, conn: Any) -> str | None:
        """Name of the account-level network policy, empty for none, None if unknown."""
        parameter = "account parameter NETWORK_POLICY"
        rows = self._read_rows(conn, "network_policies", parameter, "SHOW PARAMETERS LIKE 'NETWORK_POLICY' IN ACCOUNT")
        if rows is None:
            return None
        for row in rows:
            # SHOW PARAMETERS columns: key, value, default, level,
            # description, type.
            if len(row) > 1 and row[0] and str(row[0]).upper() == "NETWORK_POLICY":
                return str(row[1] or "")
        # An unset parameter is listed with an empty value, so a missing
        # row is no answer.
        self._record.error(f"network_policies: {parameter} returned no row")
        return None

    def _network_policy_findings(self, context: CollectionContext) -> tuple[list[SecurityFinding], list[CoverageCount]]:
        """Network-policy inventory at the account level.

        Emits one inventory finding per policy the role can list and a
        single ACTIVE finding if no account-level policy is in effect
        (SC-7 baseline gap). The two reads do not depend on each other.
        Whichever fails is reported as not determined.
        """
        conn = self._ensure_connected()
        findings: list[SecurityFinding] = []
        account_id = self._cached_account_id or self._account
        rows = self._read_rows(conn, "network_policies", "SHOW NETWORK POLICIES", "SHOW NETWORK POLICIES")
        account_policy = self._account_network_policy(conn)

        if rows is not None and len(rows) >= _SHOW_MAX_ROWS:
            self._record.truncated(
                "show_network_policies_max_rows",
                f"network_policies: SHOW NETWORK POLICIES returned show_network_policies_max_rows={_SHOW_MAX_ROWS} "
                f"rows, the most Snowflake lists, so there may be more",
            )
        if rows == []:
            if account_policy:
                self._record.error(f"network_policies: {account_policy} is in effect, but the role can list no policy")
                rows = None
            else:
                self._record.warn(
                    "network_policies: the role can list no network policy. Snowflake leaves out those the "
                    "role holds no privilege on, so there may be some."
                )

        for row in rows or []:
            # SHOW NETWORK POLICIES columns: created_on, name, comment,
            # entries_in_allowed_ip_list, entries_in_blocked_ip_list, and
            # the two counts of network rules.
            policy_name = str(row[1]) if len(row) > 1 and row[1] else "unknown"
            allowed_count = int(row[3]) if len(row) > 3 and row[3] is not None else 0
            blocked_count = int(row[4]) if len(row) > 4 and row[4] is not None else 0
            findings.append(
                SecurityFinding(
                    title=(f"Snowflake network policy {policy_name} inventoried"),
                    description=(
                        f"Network policy {policy_name} present "
                        f"in account. "
                        f"Allowed IPs: {allowed_count}. "
                        f"Blocked IPs: {blocked_count}. "
                        f"SC-7 boundary-protection evidence."
                    ),
                    severity=Severity.INFORMATIONAL,
                    status=FindingStatus.RESOLVED,
                    # v0.10.0: network-policy inventory is
                    # informational evidence (SC-7), not a
                    # pass/fail check.
                    compliance_status=ComplianceStatus.UNKNOWN,
                    source_system="snowflake",
                    source_finding_id=(f"network-policy-inventory:{policy_name}"),
                    resource_type="snowflake-network-policy",
                    resource_id=policy_name,
                    collection_context=context,
                    control_mappings=(NETWORK_POLICY_INVENTORY_MAPPINGS),
                )
            )
        if rows is None:
            findings.append(
                _not_determined(
                    "Snowflake network policy inventory",
                    "The network policies of the account could not be listed, so this run says nothing about "
                    "how many there are or what they allow.",
                    finding_id="network-policy-inventory-not-determined",
                    resource_type="snowflake-account",
                    resource_id=account_id,
                    context=context,
                    control_mappings=NETWORK_POLICY_INVENTORY_MAPPINGS,
                )
            )

        if account_policy is None:
            findings.append(
                _not_determined(
                    "Account-level Snowflake network policy",
                    "The NETWORK_POLICY parameter of the account could not be read, so this run does not say "
                    "whether a network policy is in effect at the account level.",
                    finding_id="network-policy-not-determined",
                    resource_type="snowflake-account",
                    resource_id=account_id,
                    context=context,
                    control_mappings=NETWORK_POLICY_INVENTORY_MAPPINGS,
                )
            )
        elif not account_policy:
            findings.append(
                SecurityFinding(
                    title=("No account-level Snowflake network policy in effect"),
                    description=(
                        "The Snowflake account has no "
                        "NETWORK_POLICY parameter set. "
                        "Authentication attempts can "
                        "originate from any IP that can "
                        "reach Snowflake's public "
                        "endpoints. For FedRAMP + "
                        "financial-services environments, "
                        "an account-level policy is the "
                        "baseline expectation. Remediation: "
                        "`ALTER ACCOUNT SET NETWORK_POLICY "
                        "= '<policy_name>'`."
                    ),
                    severity=Severity.MEDIUM,
                    status=FindingStatus.ACTIVE,
                    # v0.10.0: no account-level network policy
                    # fails the SC-7 boundary-protection
                    # baseline.
                    compliance_status=ComplianceStatus.FAIL,
                    source_system="snowflake",
                    source_finding_id=("network-policy-none-assigned"),
                    resource_type="snowflake-account",
                    resource_id=account_id,
                    collection_context=context,
                    control_mappings=(NETWORK_POLICY_NONE_ASSIGNED_MAPPINGS),
                )
            )

        if rows is None:
            return findings, []
        return findings, [
            CoverageCount(
                resource_type="snowflake-network-policy",
                scanned=len(rows),
                matched_filter=len(rows),
                collected=len(rows),
            )
        ]

    def _policies_of_kind(
        self,
        context: CollectionContext,
        conn: Any,
        kind: str,
        view: str,
        *,
        evidence_note: str,
        control_mappings: list[ControlMapping],
    ) -> tuple[list[SecurityFinding], list[CoverageCount]]:
        """Inventory one kind of policy from its account-wide view."""
        slug = kind.lower().replace(" ", "-")
        rows = self._read_rows(
            conn,
            "policies",
            f"{view} query",
            f"SELECT POLICY_CATALOG, POLICY_SCHEMA, POLICY_NAME "
            f"FROM SNOWFLAKE.ACCOUNT_USAGE.{view} WHERE DELETED IS NULL",
        )
        if rows is None:
            undetermined = _not_determined(
                f"Snowflake {kind.lower()} inventory",
                f"SNOWFLAKE.ACCOUNT_USAGE.{view} could not be read, so this run does not say whether the "
                f"account has any {kind.lower()}.",
                finding_id=f"{slug}-not-determined",
                resource_type="snowflake-account",
                resource_id=self._cached_account_id or self._account,
                context=context,
                control_mappings=control_mappings,
            )
            return [undetermined], []

        findings: list[SecurityFinding] = []
        for row in rows:
            db, schema, policy = (str(part) if part else "unknown" for part in row[:3])
            fqn = f"{db}.{schema}.{policy}"
            findings.append(
                SecurityFinding(
                    title=f"{kind} {fqn} inventoried",
                    description=f"{kind} {fqn} present in database {db}. {evidence_note}",
                    severity=Severity.INFORMATIONAL,
                    status=FindingStatus.RESOLVED,
                    # v0.10.0: a policy inventory is informational
                    # evidence, not a pass/fail check.
                    compliance_status=ComplianceStatus.UNKNOWN,
                    source_system="snowflake",
                    source_finding_id=f"{slug}:{fqn}",
                    resource_type=f"snowflake-{slug}",
                    resource_id=fqn,
                    collection_context=context,
                    control_mappings=control_mappings,
                )
            )
        count = CoverageCount(
            resource_type=f"snowflake-{slug}",
            scanned=len(rows),
            matched_filter=len(rows),
            collected=len(findings),
        )
        return findings, [count]

    def _policy_inventory_findings(
        self, context: CollectionContext
    ) -> tuple[list[SecurityFinding], list[CoverageCount]]:
        """Masking + row-access policy inventory across all DBs.

        Reads the two account-wide `account_usage` views: Snowflake has
        no such views in INFORMATION_SCHEMA. Each view is read on its
        own and has its own CoverageCount, so a refused one neither
        hides the other nor passes for an empty inventory.
        """
        conn = self._ensure_connected()
        masking, masking_counts = self._policies_of_kind(
            context,
            conn,
            "Masking policy",
            "MASKING_POLICIES",
            evidence_note=(
                "AC-3 + SC-28 evidence; operator confirms policy logic matches the data-classification regime."
            ),
            control_mappings=MASKING_POLICY_INVENTORY_MAPPINGS,
        )
        if masking_counts and not masking:
            self._record.warn(
                "policies: the role can list no masking policy. Snowflake leaves out those the role holds no "
                "privilege on, so there may be some."
            )
        row_access, row_access_counts = self._policies_of_kind(
            context,
            conn,
            "Row-access policy",
            "ROW_ACCESS_POLICIES",
            evidence_note=("AC-3 + AC-3(7) RBAC enforcement evidence; operator reviews policy logic + role bindings."),
            control_mappings=ROW_ACCESS_POLICY_INVENTORY_MAPPINGS,
        )
        return masking + row_access, masking_counts + row_access_counts

    def _key_rotation_findings(self, context: CollectionContext) -> tuple[list[SecurityFinding], CoverageCount]:
        """Operator-attested key-rotation status (single inventory finding).

        Snowflake's account-level encryption keys are platform-managed
        and not directly queryable. This sub-check emits a single
        RESOLVED finding documenting the platform-managed default
        cadence; Tri-Secret Secure / customer-managed-key cadence is
        operator-attested and lives in the manifest's `warnings` list.
        """
        findings = [
            SecurityFinding(
                title=("Snowflake account encryption keys platform-managed"),
                description=(
                    "Snowflake encrypts all data at rest with "
                    "platform-managed AES-256 keys. Per Snowflake's "
                    "documented behavior, automatic key rotation "
                    "occurs at least every 30 days for account-"
                    "level keys. For Tri-Secret Secure (BYOK) "
                    "accounts, the customer-managed key cadence is "
                    "operator-controlled. SC-12 evidence (platform-"
                    "managed default); operator attestation required "
                    "for BYOK cadence."
                ),
                severity=Severity.INFORMATIONAL,
                status=FindingStatus.RESOLVED,
                # v0.10.0: platform-managed keys are an SC-12 default
                # fact (not queryable from inside Snowflake) —
                # operator-attestable for BYOK, so UNKNOWN.
                compliance_status=ComplianceStatus.UNKNOWN,
                source_system="snowflake",
                source_finding_id="key-rotation-platform-managed",
                resource_type="snowflake-account",
                resource_id=(self._cached_account_id or self._account),
                collection_context=context,
                control_mappings=(KEY_ROTATION_OPERATOR_FACT_MAPPINGS),
            )
        ]
        return findings, CoverageCount(
            resource_type="snowflake-encryption-key",
            scanned=1,
            matched_filter=1,
            collected=len(findings),
        )

    # ── Public collect API ──────────────────────────────────────────

    def collect(self) -> list[SecurityFinding]:
        """Run all sub-checks and return findings only.

        Backward-compat surface for v0.6.x callers; new callers
        should prefer :meth:`collect_v2` to also receive the
        manifest.
        """
        findings, _manifest = self.collect_v2()
        return findings

    def collect_v2(
        self,
    ) -> tuple[list[SecurityFinding], CollectionManifest]:
        """Run all sub-checks and return (findings, manifest).

        The manifest holds the coverage count of every source that was
        read and what this run could not read. A failed sub-check does
        not stop the others; it makes the run incomplete. A failed login
        ends every sub-check that needs one.
        """
        self._record = record = RunRecord()
        run_id = new_run_id()
        started = utc_now()
        # One login for each run. The same password would fail again in every
        # sub-check, and five failed logins in a row lock the user:
        # https://docs.snowflake.com/en/user-guide/admin-user-management
        login_error: SnowflakeCollectorError | None = None
        try:
            self._ensure_connected()
        except SnowflakeCollectorError as e:
            login_error = e
        else:
            # The manifest names the account that Snowflake reports.
            if self._cached_account_id is None:
                self.test_connection()
        context = self._build_context(run_id)

        all_findings: list[SecurityFinding] = []
        all_coverage: list[CoverageCount] = []
        empty_categories: list[str] = []
        record.warn(
            "BLIND_SPOT: account_usage views lag the account by up to 2 hours, "
            "so changes made shortly before the run may be missing."
        )

        sub_checks: list[tuple[str, Any]] = [
            ("login_history", self._login_history_findings),
            ("users", self._user_inventory_findings),
            ("grants", self._grant_inventory_findings),
            ("network_policies", self._network_policy_findings),
            ("policies", self._policy_inventory_findings),
        ]
        if login_error is not None:
            unread = ", ".join(name for name, _ in sub_checks)
            record.error(f"not read: {unread}, because the login failed: {login_error}")
            sub_checks = []
        # This one states what Snowflake documents and asks the account nothing.
        sub_checks.append(("key_rotation", self._key_rotation_findings))
        for name, method in sub_checks:
            try:
                sub_findings, coverage = method(context)
            except SnowflakeQueryError as e:
                record.error(f"{name}: {e}")
                continue
            except Exception as e:
                record.error(f"{name}: unexpected {type(e).__name__}: {e}")
                continue

            all_findings.extend(sub_findings)
            # A sub-check with several sources returns one count for each
            # source it could read.
            counts = coverage if isinstance(coverage, list) else [coverage]
            all_coverage.extend(counts)
            empty_categories.extend(count.resource_type for count in counts if count.collected == 0)

        finished = utc_now()
        account = self._cached_account_id or self._account
        manifest = CollectionManifest(
            run_id=run_id,
            collector_id=COLLECTOR_ID,
            collector_version=current_version(),
            collection_started_at=started,
            collection_finished_at=finished,
            source_system_ids=[f"snowflake:{account}"],
            filters_applied=context.filter_applied,
            coverage_counts=all_coverage,
            total_findings=len(all_findings),
            empty_categories=empty_categories,
            **record.manifest_fields(COLLECTOR_ID),
        )
        return all_findings, manifest
