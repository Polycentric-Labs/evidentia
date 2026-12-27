"""A Snowflake collection says what it could not read.

NULL in ``ACCOUNT_USAGE.USERS``, a login history longer than the row limit, a
refused policy query: each used to end as "no", as a full count or as "none
configured". These tests check that every one of them shows in the run record
and that no control is judged on a value nobody saw.
"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

import pytest
from evidentia_collectors.snowflake import BLIND_SPOTS, SnowflakeCollector
from evidentia_core.audit import CollectionManifest
from evidentia_core.models.finding import ComplianceStatus, FindingStatus, SecurityFinding
from snowflake_driver import FakeSnowflake, install

from . import test_snowflake_collector as snowflake
from .test_collection_limits import assert_complete, assert_lost_the_thread, assert_truncated

USERS = "FROM SNOWFLAKE.ACCOUNT_USAGE.USERS"
LOGINS = "LOGIN_HISTORY"
MASKING = "SNOWFLAKE.ACCOUNT_USAGE.MASKING_POLICIES"
ROW_ACCESS = "SNOWFLAKE.ACCOUNT_USAGE.ROW_ACCESS_POLICIES"
NETWORK_LIST = "SHOW NETWORK POLICIES"
NETWORK_PARAMETER = "SHOW PARAMETERS LIKE 'NETWORK_POLICY'"


class QueryRefused(Exception):
    """What the driver raises for a query the role may not run."""


class Account:
    """A healthy account, with some queries refused or answered differently."""

    def __init__(self, *, refuse: tuple[str, ...] = (), answers: dict[str, Any] | None = None) -> None:
        self.refuse = refuse
        self.responses = {**snowflake._baseline_responses(), **(answers or {})}
        self.executed: list[tuple[str, Any]] = []

    def cursor(self) -> Any:
        real = snowflake._MockCursor(self.responses)
        execute, fetchall = real.execute, real.fetchall
        row_limit: list[int | None] = [None]

        def run(query: str, params: Any = None) -> None:
            self.executed.append((query, params))
            if any(words in query for words in self.refuse):
                raise QueryRefused("SQL access control error")
            row_limit[0] = params[-1] if "LIMIT %s" in query else None
            execute(query, params)

        real.execute, real.fetchall = run, lambda: fetchall()[: row_limit[0]]
        return real

    def close(self) -> None:
        pass

    def collect(self, **options: Any) -> tuple[dict[str, SecurityFinding], CollectionManifest]:
        collector = SnowflakeCollector(account="acme-prod", user="EVIDENTIA_AUDIT_RO", **options)
        collector._connection = self
        findings, manifest = collector.collect_v2()
        by_id = {str(finding.source_finding_id): finding for finding in findings}
        assert len(by_id) == len(findings)
        assert manifest.total_findings == len(findings)
        return by_id, manifest


def _ids(findings: dict[str, SecurityFinding], prefix: str) -> list[str]:
    return [finding_id for finding_id in findings if finding_id.startswith(prefix)]


def _assert_not_determined(finding: SecurityFinding) -> None:
    assert finding.compliance_status == ComplianceStatus.UNKNOWN
    assert finding.status == FindingStatus.ACTIVE
    assert "not determined" in finding.title
    assert finding.control_mappings


def test_a_run_that_read_everything_is_complete() -> None:
    _, manifest = Account().collect()

    assert_complete(manifest)
    assert manifest.empty_categories == []
    assert manifest.validation is not None
    assert manifest.validation.basis == "fixture"


def test_the_delay_of_the_views_is_a_warning() -> None:
    _, manifest = Account().collect()

    (warning,) = manifest.warnings
    assert "account_usage" in warning
    assert "2 hours" in warning


# ── User flags that Snowflake leaves empty ─────────────────────────


@pytest.mark.parametrize(
    ("flags", "columns"),
    [
        ({"has_password": None, "has_mfa": False}, ["HAS_PASSWORD"]),
        ({"has_password": True, "has_mfa": None}, ["HAS_MFA"]),
        ({"has_password": None, "has_mfa": None}, ["HAS_MFA", "HAS_PASSWORD"]),
    ],
    ids=["password-unknown", "mfa-unknown", "both-unknown"],
)
def test_mfa_is_not_judged_when_the_password_or_mfa_state_is_unknown(
    flags: dict[str, bool | None], columns: list[str]
) -> None:
    findings, manifest = Account(answers={USERS: [snowflake._user_row("HEIDI", **flags)]}).collect()

    assert _ids(findings, "mfa-disabled:") == []
    undetermined = findings["mfa-not-determined:HEIDI"]
    _assert_not_determined(undetermined)
    assert undetermined.resource_id == "HEIDI"
    assert {mapping.control_id for mapping in undetermined.control_mappings} == {"IA-2(1)", "IA-2(2)"}
    assert not any("FALSE" in mapping.justification for mapping in undetermined.control_mappings)
    inventory = findings["user-inventory:HEIDI"].description
    for column, label in {"HAS_PASSWORD": "Password set", "HAS_MFA": "MFA enabled"}.items():
        known = flags[column.lower()]
        assert f"{label}: {'unknown' if known is None else known}." in inventory
        assert f"{label}: {'unknown' if known is None else known}." in undetermined.description
    assert [error for error in manifest.errors if error.startswith("users: ")] == [
        f"users: USERS.{column} is NULL for 1 of 1 users, so the value is unknown" for column in columns
    ]
    assert manifest.is_complete is False
    assert manifest.truncated is False


@pytest.mark.parametrize(
    ("flags", "label", "column"),
    [
        ({"has_password": None, "has_mfa": True}, "Password set", "HAS_PASSWORD"),
        ({"has_password": False, "has_mfa": None}, "MFA enabled", "HAS_MFA"),
        ({"has_rsa": None}, "RSA public key set", "HAS_RSA_PUBLIC_KEY"),
    ],
    ids=["password-unknown-with-mfa", "mfa-unknown-without-password", "key-unknown"],
)
def test_an_unknown_flag_is_recorded_even_when_no_control_depends_on_it(
    flags: dict[str, bool | None], label: str, column: str
) -> None:
    rows = [snowflake._user_row("HEIDI", **flags), snowflake._user_row("IVAN")]
    findings, manifest = Account(answers={USERS: rows}).collect()

    assert f"{label}: unknown." in findings["user-inventory:HEIDI"].description
    assert "unknown" not in findings["user-inventory:IVAN"].description
    assert _ids(findings, "mfa-") == []
    assert_lost_the_thread(manifest, f"users: USERS.{column} is NULL for 1 of 2 users")


def test_a_user_whose_disabled_state_is_unknown_is_neither_enabled_nor_disabled() -> None:
    findings, manifest = Account(answers={USERS: [snowflake._user_row("HEIDI", disabled=None)]}).collect()

    assert _ids(findings, "user-disabled:") == []
    _assert_not_determined(findings["user-disabled-not-determined:HEIDI"])
    assert "Disabled: unknown." in findings["user-inventory:HEIDI"].description
    # The account may well be enabled, so the missing sign-in stays visible.
    assert "user-never-logged-in:HEIDI" in findings
    assert_lost_the_thread(manifest, "users: USERS.DISABLED is NULL for 1 of 1 users")


@pytest.mark.parametrize("user_type", ["SERVICE", "SERVICE_AGENT"])
def test_null_means_not_applicable_for_users_that_cannot_have_a_password(user_type: str) -> None:
    """Snowflake: "Columns that are not applicable to service users [...] contain NULL values"."""
    row = snowflake._user_row("LOADER", has_password=None, has_mfa=None, user_type=user_type)
    findings, manifest = Account(answers={USERS: [row]}).collect()

    inventory = findings["user-inventory:LOADER"].description
    assert "Password set: not applicable." in inventory
    assert "MFA enabled: not applicable." in inventory
    assert _ids(findings, "mfa-") == []
    assert_complete(manifest)


@pytest.mark.parametrize("flag", ["disabled", "has_rsa"])
def test_null_stays_unknown_for_a_service_user_where_the_column_does_apply(flag: str) -> None:
    row = snowflake._user_row("LOADER", user_type="SERVICE", **{flag: None})
    findings, manifest = Account(answers={USERS: [row]}).collect()

    assert "unknown." in findings["user-inventory:LOADER"].description
    assert manifest.is_complete is False


@pytest.mark.parametrize("user_type", [None, "PERSON", "LEGACY_SERVICE", "SNOWFLAKE_SERVICE"])
def test_null_stays_unknown_for_every_other_user_type(user_type: str | None) -> None:
    row = snowflake._user_row("MALLORY", has_password=None, has_mfa=False, user_type=user_type)
    findings, manifest = Account(answers={USERS: [row]}).collect()

    _assert_not_determined(findings["mfa-not-determined:MALLORY"])
    assert manifest.is_complete is False


def test_a_reported_value_counts_for_a_service_user_too() -> None:
    row = snowflake._user_row("LOADER", has_password=True, has_mfa=False, user_type="SERVICE")
    findings, manifest = Account(answers={USERS: [row]}).collect()

    assert findings["mfa-disabled:LOADER"].compliance_status == ComplianceStatus.FAIL
    assert_complete(manifest)


def test_a_missing_last_login_is_not_called_never() -> None:
    """Snowflake keeps the date for one year, so NULL also means "not within the last year"."""
    findings, _ = Account(answers={USERS: [snowflake._user_row("NIAJ", last_success_login=None)]}).collect()

    finding = findings["user-never-logged-in:NIAJ"]
    assert "no recorded successful login" in finding.title
    assert "never" not in finding.title
    assert "one year" in finding.description


# ── Login history longer than the row limit ────────────────────────


def _logins(count: int) -> list[tuple[Any, ...]]:
    return [snowflake._login_row(f"USER_{number}", "YES") for number in range(count)]


def test_a_login_history_cut_by_the_limit_is_truncated() -> None:
    account = Account(answers={LOGINS: _logins(4)})
    findings, manifest = account.collect(login_history_max_rows=3)

    assert_truncated(manifest, "login_history_max_rows", 3)
    assert manifest.filters_applied["login_history_max_rows"] == 3
    inventories = _ids(findings, "login-history-inventory:")
    assert inventories == [f"login-history-inventory:USER_{number}" for number in range(3)]
    assert "newest 3 login events" in findings[inventories[0]].description
    (coverage,) = [count for count in manifest.coverage_counts if count.resource_type == "snowflake-login-history-row"]
    assert (coverage.scanned, coverage.matched_filter) == (3, 3)


def test_a_login_history_of_exactly_the_limit_is_complete() -> None:
    findings, manifest = Account(answers={LOGINS: _logins(3)}).collect(login_history_max_rows=3)

    assert len(_ids(findings, "login-history-inventory:")) == 3
    assert "newest" not in findings["login-history-inventory:USER_0"].description
    assert_complete(manifest)


def test_a_window_longer_than_the_retention_is_a_warning() -> None:
    _, manifest = Account().collect(login_history_window_days=400)

    assert any("one year" in warning and "400" in warning for warning in manifest.warnings)
    assert_complete(manifest)


# ── Masking and row access policies ────────────────────────────────


def test_policies_are_read_from_the_account_wide_views() -> None:
    """Snowflake documents no such views in INFORMATION_SCHEMA, where the collector used to look."""
    account = Account()
    findings, _ = account.collect()

    queries = [query for query, _ in account.executed if "_POLICIES" in query]
    assert len(queries) == 2
    assert MASKING in queries[0]
    assert ROW_ACCESS in queries[1]
    # Dropped policies stay in the views for a year.
    assert all("WHERE DELETED IS NULL" in query for query in queries)
    assert not any("INFORMATION_SCHEMA" in query or "SHOW DATABASES" in query for query, _ in account.executed)
    assert _ids(findings, "masking-policy:") == [
        "masking-policy:ANALYTICS_DB.PUBLIC.PII_MASK",
        "masking-policy:RAW_DB.PUBLIC.PII_MASK",
    ]
    assert _ids(findings, "row-access-policy:") == [
        "row-access-policy:ANALYTICS_DB.PUBLIC.REGION_ROW_FILTER",
        "row-access-policy:RAW_DB.PUBLIC.REGION_ROW_FILTER",
    ]


@pytest.mark.parametrize(
    ("view", "kind", "other"),
    [(MASKING, "masking-policy", "row-access-policy"), (ROW_ACCESS, "row-access-policy", "masking-policy")],
)
def test_a_refused_policy_query_is_not_an_empty_inventory(view: str, kind: str, other: str) -> None:
    findings, manifest = Account(refuse=(view,)).collect()

    _assert_not_determined(findings[f"{kind}-not-determined"])
    assert _ids(findings, f"{kind}:") == []
    assert len(_ids(findings, f"{other}:")) == 2
    assert_lost_the_thread(manifest, f"policies: {view.rpartition('.')[2]} query failed: QueryRefused")
    counted = {count.resource_type for count in manifest.coverage_counts}
    assert f"snowflake-{kind}" not in counted
    assert f"snowflake-{other}" in counted
    assert manifest.empty_categories == []


def test_an_empty_policy_inventory_is_marked_empty_with_its_limits() -> None:
    """An empty MASKING_POLICIES view may only mean that the role sees none."""
    findings, manifest = Account(answers={"MASKING_POLICIES": [], "ROW_ACCESS_POLICIES": []}).collect()

    assert _ids(findings, "masking-policy") == []
    assert _ids(findings, "row-access-policy") == []
    assert manifest.empty_categories == ["snowflake-masking-policy", "snowflake-row-access-policy"]
    assert any("masking" in warning and "role" in warning for warning in manifest.warnings)
    assert_complete(manifest)


# ── Network policies ───────────────────────────────────────────────


def _parameter(value: str | None) -> list[tuple[Any, ...]]:
    return [("NETWORK_POLICY", value, "", "", "Network policy assigned for the given target.", "STRING")]


def test_a_refused_network_policy_list_still_leaves_the_account_policy_judged() -> None:
    findings, manifest = Account(refuse=(NETWORK_LIST,), answers={NETWORK_PARAMETER: _parameter("")}).collect()

    _assert_not_determined(findings["network-policy-inventory-not-determined"])
    assert findings["network-policy-none-assigned"].compliance_status == ComplianceStatus.FAIL
    assert_lost_the_thread(manifest, "network_policies: SHOW NETWORK POLICIES failed: QueryRefused")
    assert "snowflake-network-policy" not in {count.resource_type for count in manifest.coverage_counts}
    assert manifest.empty_categories == []


@pytest.mark.parametrize(
    ("account", "reason"),
    [
        (Account(refuse=(NETWORK_PARAMETER,)), "failed: QueryRefused"),
        (Account(answers={NETWORK_PARAMETER: []}), "returned no row"),
    ],
    ids=["refused", "no-row"],
)
def test_an_unread_account_network_policy_is_not_reported_as_none(account: Account, reason: str) -> None:
    findings, manifest = account.collect()

    assert "network-policy-none-assigned" not in findings
    _assert_not_determined(findings["network-policy-not-determined"])
    assert "network-policy-inventory:PROD_ALLOWLIST" in findings
    assert_lost_the_thread(manifest, f"network_policies: account parameter NETWORK_POLICY {reason}")


@pytest.mark.parametrize("value", ["", None])
def test_an_empty_account_network_policy_is_a_gap_and_complete(value: str | None) -> None:
    findings, manifest = Account(answers={NETWORK_PARAMETER: _parameter(value)}).collect()

    assert findings["network-policy-none-assigned"].compliance_status == ComplianceStatus.FAIL
    assert _ids(findings, "network-policy-not-determined") == []
    assert_complete(manifest)


def test_a_policy_in_effect_that_the_role_cannot_list_makes_the_run_incomplete() -> None:
    findings, manifest = Account(answers={NETWORK_LIST: []}).collect()

    _assert_not_determined(findings["network-policy-inventory-not-determined"])
    assert_lost_the_thread(manifest, "network_policies: PROD_ALLOWLIST is in effect, but the role can list no policy")


def test_no_visible_network_policy_carries_a_warning() -> None:
    _, manifest = Account(answers={NETWORK_LIST: [], NETWORK_PARAMETER: _parameter("")}).collect()

    assert any("network" in warning and "role" in warning for warning in manifest.warnings)
    assert manifest.empty_categories == ["snowflake-network-policy"]
    assert_complete(manifest)


def test_a_network_policy_list_at_the_size_snowflake_returns_at_most_is_truncated() -> None:
    created = datetime(2026, 1, 1, tzinfo=UTC)
    rows = [(created, f"POLICY_{number}", None, 1, 0, 0, 0) for number in range(10_000)]
    _, manifest = Account(answers={NETWORK_LIST: rows}).collect()

    assert_truncated(manifest, "show_network_policies_max_rows", 10_000)


# ── One login for each run ─────────────────────────────────────────


def _collector() -> SnowflakeCollector:
    return SnowflakeCollector(account="acme-prod", user="EVIDENTIA_AUDIT_RO", password="not-a-secret")


def test_a_refused_login_is_tried_once_and_the_record_names_what_was_not_read(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Snowflake locks a user after five failed logins in a row, and a run used to make six."""
    account = install(monkeypatch, FakeSnowflake(refuse_login=True))
    findings, manifest = _collector().collect_v2()

    assert len(account.attempts) == 1
    assert_lost_the_thread(manifest, "not read: login_history, users, grants, network_policies, policies")
    assert "Could not connect to Snowflake (driver: DatabaseError)" in manifest.errors[0]
    # What Snowflake documents about its own keys holds without a login.
    assert [finding.source_finding_id for finding in findings] == ["key-rotation-platform-managed"]
    assert [count.resource_type for count in manifest.coverage_counts] == ["snowflake-encryption-key"]
    assert manifest.empty_categories == []


def test_a_password_that_stopped_working_between_two_runs_is_tried_once(monkeypatch: pytest.MonkeyPatch) -> None:
    account = install(monkeypatch, FakeSnowflake())
    collector = _collector()
    with collector:
        assert_complete(collector.collect_v2()[1])
    account.refuse_login = True
    account.attempts.clear()
    _, manifest = collector.collect_v2()

    assert len(account.attempts) == 1
    assert manifest.is_complete is False


def test_the_next_run_may_log_in_again(monkeypatch: pytest.MonkeyPatch) -> None:
    account = install(monkeypatch, FakeSnowflake(refuse_login=True))
    collector = _collector()
    collector.collect_v2()
    account.refuse_login = False
    _, manifest = collector.collect_v2()

    assert len(account.attempts) == 2
    assert_complete(manifest)


# ── The run as a whole ─────────────────────────────────────────────


def test_a_second_run_does_not_inherit_the_losses_of_the_first() -> None:
    account = Account(refuse=(MASKING,))
    collector = SnowflakeCollector(account="acme-prod", user="EVIDENTIA_AUDIT_RO")
    collector._connection = account
    _, first = collector.collect_v2()
    account.refuse = ()
    _, second = collector.collect_v2()

    assert first.is_complete is False
    assert_complete(second)


def test_nothing_read_from_the_account_reaches_a_statement() -> None:
    """The statements are constant text, so no name in the account can change one."""
    name = 'evil"db'
    account = Account(answers={"MASKING_POLICIES": [(name, "PUBLIC", "PII_MASK")]})
    findings, _ = account.collect()

    assert f"masking-policy:{name}.PUBLIC.PII_MASK" in findings
    assert not any("evil" in query or "evil" in str(params) for query, params in account.executed)


def test_the_blind_spots_describe_the_limits_that_are_left() -> None:
    spots = {spot["id"]: spot for spot in BLIND_SPOTS}

    assert "2 hours" in spots["EVIDENTIA-SNOWFLAKE-ACCOUNT-USAGE-LATENCY"]["title"]
    assert "role" in spots["EVIDENTIA-SNOWFLAKE-POLICY-VISIBILITY"]["description"]
    assert "one year" in spots["EVIDENTIA-SNOWFLAKE-LEGACY-ACCOUNT-LOGIN-HISTORY"]["description"]
