"""A SQL collection says what it could not read.

A refused query used to leave an empty value behind, and an empty value read
like a healthy setting. These tests refuse single queries and check that the
run record names the loss and that no control passes on a value nobody saw.
"""

from __future__ import annotations

import re
import sqlite3
from collections.abc import Callable
from contextlib import closing
from pathlib import Path
from typing import Any

import pytest
from evidentia_collectors.sql.mssql import MSSQLCollector
from evidentia_collectors.sql.mysql import MySQLCollector
from evidentia_collectors.sql.oracle import OracleCollector
from evidentia_collectors.sql.postgres import PostgresCollector
from evidentia_collectors.sql.sqlite import SQLiteCollector
from evidentia_core.audit import CollectionManifest
from evidentia_core.models.common import Severity
from evidentia_core.models.finding import ComplianceStatus, FindingStatus, SecurityFinding

from . import test_mssql_collector as mssql
from . import test_mysql_collector as mysql
from . import test_oracle_collector as oracle
from . import test_postgres_collector as postgres
from .test_collection_limits import assert_complete, assert_lost_the_thread

SERVERS: dict[str, tuple[Callable[..., Any], Any]] = {
    "postgres": (PostgresCollector, postgres),
    "mysql": (MySQLCollector, mysql),
    "mssql": (MSSQLCollector, mssql),
    "oracle": (OracleCollector, oracle),
}


class QueryRefused(Exception):
    """What a driver raises for a query the login may not run."""


def _collect(
    server: str,
    *,
    refuse: tuple[str, ...] = (),
    error: Exception | None = None,
    answers: dict[str, Any] | None = None,
) -> tuple[dict[str, SecurityFinding], CollectionManifest]:
    """Collect from a healthy server, with some queries refused or answered differently."""
    collector, source = SERVERS[server]
    connection = source._MockConnection({**source._baseline_responses(), **(answers or {})})
    new_cursor = connection.cursor

    def cursor() -> Any:
        real = new_cursor()
        execute, fetchall = real.execute, real.fetchall

        def run(query: str, *args: Any, **kwargs: Any) -> None:
            if any(words in query for words in refuse):
                raise error or QueryRefused("permission denied")
            execute(query, *args, **kwargs)

        def rows() -> list[Any]:
            limit = re.search(r"\bLIMIT (\d+)", real._last_query)
            return fetchall()[: int(limit[1]) if limit else None]

        real.execute, real.fetchall = run, rows
        return real

    connection.cursor = cursor
    findings, manifest = collector(connection=connection).collect_v2()
    return {str(finding.source_finding_id).split(":")[0]: finding for finding in findings}, manifest


def assert_not_determined(finding: SecurityFinding) -> None:
    assert finding.compliance_status == ComplianceStatus.UNKNOWN
    assert finding.status == FindingStatus.ACTIVE
    assert finding.severity == Severity.LOW
    assert "not determined" in finding.title


def gaps(finding: SecurityFinding) -> list[str]:
    assert finding.raw_data is not None
    found: list[str] = finding.raw_data["gaps"]
    return found


@pytest.mark.parametrize("server", SERVERS)
def test_a_run_that_read_everything_is_complete(server: str) -> None:
    _, manifest = _collect(server)

    assert_complete(manifest)
    assert manifest.validation is not None
    assert manifest.validation.basis == "fixture"


@pytest.mark.parametrize(
    ("server", "query"),
    [("postgres", "information_schema.table_privileges"), ("mysql", "information_schema.TABLE_PRIVILEGES")],
)
def test_every_grantee_is_counted(server: str, query: str) -> None:
    grantees = [(f"role_{number}", 100 - number) for number in range(25)]
    findings, manifest = _collect(server, answers={query: grantees})

    grants = findings["privilege-grants"]
    assert grants.raw_data is not None
    assert grants.raw_data["grantee_count"] == 25
    assert [name for name, _ in grants.raw_data["top_grantees"]] == [name for name, _ in grantees]
    assert "25 grantees" in grants.title
    assert_complete(manifest)


# ── Settings that could not be read ────────────────────────────────

POSTGRES_SETTINGS = ("FROM pg_settings", "current_setting(%s")
MYSQL_VARIABLES = ("SHOW VARIABLES", "SELECT @@global.")


@pytest.mark.parametrize(
    ("server", "refuse", "control", "setting"),
    [
        ("postgres", POSTGRES_SETTINGS, "audit-log", "log_connections"),
        ("postgres", POSTGRES_SETTINGS, "crypto-config", "password_encryption"),
        ("mysql", MYSQL_VARIABLES, "audit-log", "general_log"),
        ("mysql", MYSQL_VARIABLES, "crypto-config", "require_secure_transport"),
        ("mysql", MYSQL_VARIABLES, "encryption-at-rest", "default_table_encryption"),
    ],
)
def test_a_control_does_not_pass_or_fail_on_settings_nobody_read(
    server: str, refuse: tuple[str, ...], control: str, setting: str
) -> None:
    findings, manifest = _collect(server, refuse=refuse)

    finding = findings[control]
    assert finding.compliance_status == ComplianceStatus.UNKNOWN
    assert finding.status == FindingStatus.ACTIVE
    assert "not determined" in finding.title
    assert setting in finding.description
    assert manifest.is_complete is False
    assert manifest.truncated is False
    assert any(setting in error and "permission denied" in error for error in manifest.errors)


@pytest.mark.parametrize("server", ["postgres", "mysql"])
def test_an_unread_connection_limit_is_not_reported_as_zero(server: str) -> None:
    refuse = POSTGRES_SETTINGS if server == "postgres" else MYSQL_VARIABLES
    findings, _ = _collect(server, refuse=refuse)

    limits = findings["connection-limits"]
    assert "max_connections=unknown" in limits.title
    assert limits.raw_data is not None
    assert limits.raw_data["max_connections"] is None


def test_a_proven_gap_still_fails_when_another_setting_is_unread() -> None:
    """MySQL reads one variable at a time once SHOW VARIABLES is refused."""
    findings, manifest = _collect(
        "mysql",
        refuse=("SHOW VARIABLES", "@@global.have_ssl", "@@global.default_authentication_plugin"),
        answers={"@@global.require_secure_transport": ("OFF",)},
    )

    crypto = findings["crypto-config"]
    assert crypto.compliance_status == ComplianceStatus.FAIL
    assert crypto.raw_data is not None
    assert crypto.raw_data["gaps"] == ["require_secure_transport=off"]
    assert "have_ssl" in (manifest.incomplete_reason or "")


def test_a_variable_mysql_does_not_know_is_absent_and_not_unread() -> None:
    """An audit plugin that is not loaded has no variable. That is an answer."""
    findings, manifest = _collect("mysql", refuse=MYSQL_VARIABLES, error=QueryRefused(1193, "Unknown system variable"))

    assert not any("audit_log_policy" in error for error in manifest.errors)
    assert not any("have_ssl" in error for error in manifest.errors)
    assert any("have_ssl" in warning for warning in manifest.warnings)
    for control in ("audit-log", "crypto-config", "encryption-at-rest"):
        assert_not_determined(findings[control])


def _mysql_8_4(**changes: str | None) -> dict[str, Any]:
    """The variables of a MySQL 8.4 server that accepts TLS connections only.

    Release 8.4 removed have_ssl, default_authentication_plugin and the
    keyring_file plugin. innodb_encrypt_tables exists only in MariaDB.
    """
    variables: dict[str, str | None] = {
        "authentication_policy": "*,,",
        "default_table_encryption": "ON",
        "general_log": "ON",
        "log_output": "FILE",
        "max_connections": "151",
        "require_secure_transport": "ON",
        "tls_version": "TLSv1.2,TLSv1.3",
        **changes,
    }
    return {"SHOW VARIABLES": [(name, value) for name, value in variables.items() if value is not None]}


def test_mysql_8_4_is_judged_by_the_variables_it_has() -> None:
    findings, manifest = _collect("mysql", answers=_mysql_8_4())

    assert_complete(manifest)
    crypto = findings["crypto-config"]
    assert crypto.compliance_status == ComplianceStatus.PASS
    assert gaps(crypto) == []
    assert findings["audit-log"].compliance_status == ComplianceStatus.PASS
    warnings = " ".join(manifest.warnings)
    assert "have_ssl" in warnings
    assert "default_authentication_plugin" in warnings


def test_a_healthy_mysql_run_has_no_warning_about_absent_variables() -> None:
    assert not any("no variable" in warning for warning in _collect("mysql")[1].warnings)


@pytest.mark.parametrize(
    ("changes", "gap"),
    [
        ({"require_secure_transport": "OFF"}, "require_secure_transport=off"),
        ({"tls_version": ""}, "tls_version"),
        ({"authentication_policy": "mysql_native_password,,"}, "authentication_policy"),
        ({"authentication_policy": "*:mysql_native_password,,"}, "authentication_policy"),
    ],
)
def test_mysql_8_4_still_fails_on_a_proven_gap(changes: dict[str, str | None], gap: str) -> None:
    findings, manifest = _collect("mysql", answers=_mysql_8_4(**changes))

    assert_complete(manifest)
    crypto = findings["crypto-config"]
    assert crypto.compliance_status == ComplianceStatus.FAIL
    assert crypto.severity == Severity.HIGH
    assert [found.startswith(gap) for found in gaps(crypto)] == [True]


@pytest.mark.parametrize(
    ("control", "changes", "missing"),
    [
        ("crypto-config", {"require_secure_transport": None}, "require_secure_transport"),
        ("crypto-config", {"require_secure_transport": None, "tls_version": None}, "tls_version"),
        ("crypto-config", {"authentication_policy": None}, "authentication_policy"),
        ("audit-log", {"general_log": None}, "general_log"),
        ("encryption-at-rest", {"default_table_encryption": None}, "default_table_encryption"),
        ("encryption-at-rest", {}, "keyring_file_data"),
    ],
)
def test_a_deciding_variable_that_mysql_does_not_have_leaves_the_control_open(
    control: str, changes: dict[str, str | None], missing: str
) -> None:
    """A missing variable is not an error, but it says neither good nor bad."""
    findings, manifest = _collect("mysql", answers=_mysql_8_4(**changes))

    assert_complete(manifest)
    assert_not_determined(findings[control])
    assert missing in findings[control].description
    assert gaps(findings[control]) == []
    assert any(missing in warning for warning in manifest.warnings)


def test_mysql_encryption_that_is_off_fails_without_a_word_about_other_variables() -> None:
    findings, _ = _collect("mysql", answers=_mysql_8_4(default_table_encryption="OFF"))

    encryption = findings["encryption-at-rest"]
    assert encryption.compliance_status == ComplianceStatus.FAIL
    assert gaps(encryption) == ["default_table_encryption=off"]


@pytest.mark.parametrize("value", ["OFF", 0])
def test_a_general_log_that_is_off_fails_however_it_was_read(value: str | int) -> None:
    """SELECT @@global.general_log answers 0 where SHOW VARIABLES says OFF."""
    findings, _ = _collect("mysql", refuse=("SHOW VARIABLES",), answers={"@@global.general_log": (value,)})

    assert findings["audit-log"].compliance_status == ComplianceStatus.FAIL
    assert gaps(findings["audit-log"]) == ["general_log=off"]


# ── PostgreSQL: settings that the server did not list ──────────────


def test_postgres_warns_about_settings_the_server_did_not_list() -> None:
    """pg_settings leaves out what the login may not see, without an error."""
    settings = [row for row in postgres._baseline_responses()["pg_settings"] if row[0] != "ssl_ciphers"]
    _, manifest = _collect("postgres", answers={"pg_settings": settings})

    assert_complete(manifest)
    assert [warning for warning in manifest.warnings if "ssl_ciphers" in warning]
    assert _collect("postgres")[1].warnings == []


@pytest.mark.parametrize(
    ("control", "setting"),
    [
        ("audit-log", "log_connections"),
        ("audit-log", "log_disconnections"),
        ("audit-log", "log_statement"),
        ("crypto-config", "password_encryption"),
        ("crypto-config", "ssl"),
    ],
)
def test_postgres_does_not_judge_a_setting_the_server_did_not_list(control: str, setting: str) -> None:
    settings = [row for row in postgres._baseline_responses()["pg_settings"] if row[0] != setting]
    findings, manifest = _collect("postgres", answers={"pg_settings": settings})

    assert_lost_the_thread(manifest, setting)
    assert "pg_read_all_settings" in manifest.errors[0]
    finding = findings[control]
    assert_not_determined(finding)
    assert setting in finding.description
    assert finding.raw_data is not None
    assert setting not in finding.raw_data["settings"]


def test_postgres_does_not_judge_a_setting_without_a_value() -> None:
    """current_setting answers NULL for a setting the server does not know."""
    findings, manifest = _collect("postgres", refuse=("FROM pg_settings",), answers={"current_setting(%s": (None,)})

    assert manifest.is_complete is False
    assert any("log_connections" in error for error in manifest.errors)
    for control in ("audit-log", "crypto-config"):
        assert_not_determined(findings[control])


def _postgres_with(name: str, value: str) -> dict[str, Any]:
    settings = {**dict(postgres._baseline_responses()["pg_settings"]), name: value}
    return {"pg_settings": list(settings.items())}


@pytest.mark.parametrize("value", ["", "off", "false", "no", "0"])
def test_postgres_connection_logging_that_is_off_is_a_gap(value: str) -> None:
    """Since release 18 log_connections is a list, and its default is empty."""
    findings, manifest = _collect("postgres", answers=_postgres_with("log_connections", value))

    assert_complete(manifest)
    audit = findings["audit-log"]
    assert audit.compliance_status == ComplianceStatus.FAIL
    assert gaps(audit) == ["log_connections=off"]


@pytest.mark.parametrize("value", ["on", "all", "receipt,authentication,authorization"])
def test_postgres_connection_logging_that_is_on_passes(value: str) -> None:
    findings, _ = _collect("postgres", answers=_postgres_with("log_connections", value))

    assert findings["audit-log"].compliance_status == ComplianceStatus.PASS


def test_postgres_says_when_it_could_not_look_for_pgaudit() -> None:
    findings, manifest = _collect("postgres", refuse=("FROM pg_extension",))

    assert_lost_the_thread(manifest, "pgaudit")
    audit = findings["audit-log"]
    assert audit.raw_data is not None
    assert audit.raw_data["pgaudit_installed"] is None
    # pgaudit is reported but does not decide the control.
    assert audit.compliance_status == ComplianceStatus.PASS


def test_oracle_does_not_fail_auditing_it_could_not_read() -> None:
    findings, manifest = _collect(
        "oracle", refuse=("AUDIT_UNIFIED_ENABLED_POLICIES",), answers={"name = 'audit_trail'": ("NONE",)}
    )

    assert_lost_the_thread(manifest, "unified audit policies")
    audit = findings["audit-config"]
    assert audit.compliance_status == ComplianceStatus.UNKNOWN
    assert audit.raw_data is not None
    assert audit.raw_data["unified_policy_count"] is None


def test_oracle_before_release_12_has_no_unified_auditing_to_read() -> None:
    banner = "Oracle Database 11g Enterprise Edition Release 11.2.0.4.0 - 64bit Production"
    findings, manifest = _collect(
        "oracle",
        refuse=("AUDIT_UNIFIED_ENABLED_POLICIES",),
        answers={"SYS_CONTEXT('USERENV','CURRENT_USER')": ("EVIDENTIA_READER", "ORCL", banner)},
    )

    assert_complete(manifest)
    assert findings["audit-config"].compliance_status == ComplianceStatus.PASS


NO_ENCRYPTED_TABLESPACE = {"encrypted = 'YES'": (0,)}


@pytest.mark.parametrize(
    "refusal",
    ["ORA-00942: table or view does not exist", "DPY-4011: the database or network closed the connection"],
)
def test_oracle_does_not_fail_encryption_it_could_not_read(refusal: str) -> None:
    findings, manifest = _collect(
        "oracle", refuse=("v$encryption_wallet",), error=QueryRefused(refusal), answers=NO_ENCRYPTED_TABLESPACE
    )

    assert_lost_the_thread(manifest, "v$encryption_wallet")
    assert refusal in manifest.errors[0]
    assert_not_determined(findings["tde-state"])


@pytest.mark.parametrize("answer", [[], (None,)], ids=["no-row", "no-status"])
def test_oracle_does_not_fail_encryption_without_a_wallet_status(answer: Any) -> None:
    findings, manifest = _collect("oracle", answers={**NO_ENCRYPTED_TABLESPACE, "v$encryption_wallet": answer})

    assert_lost_the_thread(manifest, "v$encryption_wallet")
    assert_not_determined(findings["tde-state"])


def test_an_encrypted_tablespace_decides_the_oracle_check_without_the_wallet() -> None:
    findings, manifest = _collect("oracle", refuse=("v$encryption_wallet",))

    assert_lost_the_thread(manifest, "v$encryption_wallet")
    assert findings["tde-state"].compliance_status == ComplianceStatus.PASS


@pytest.mark.parametrize("wallet", ["CLOSED", "NOT_AVAILABLE"])
def test_oracle_encryption_that_is_off_still_fails(wallet: str) -> None:
    findings, manifest = _collect("oracle", answers={**NO_ENCRYPTED_TABLESPACE, "v$encryption_wallet": (wallet,)})

    assert_complete(manifest)
    assert findings["tde-state"].compliance_status == ComplianceStatus.FAIL
    assert findings["tde-state"].severity == Severity.MEDIUM


# ── SQL Server: rows that the server hides ─────────────────────────

NOTHING_VISIBLE = {
    "sys.server_audits": (0, None),
    "sys.server_role_members": (0,),
    "sys.dm_database_encryption_keys": [],
}


@pytest.mark.parametrize("held", [(0, 0), (None, None), None], ids=["missing", "unknown", "no-answer"])
def test_sql_server_does_not_judge_views_that_it_may_have_emptied(held: tuple[int | None, int | None] | None) -> None:
    """Without the permission SQL Server returns fewer rows, and no error."""
    findings, manifest = _collect("mssql", answers={**NOTHING_VISIBLE, "HAS_PERMS_BY_NAME": held})

    assert manifest.is_complete is False
    assert any("VIEW ANY DEFINITION" in error for error in manifest.errors)
    assert any("VIEW ANY DATABASE" in error for error in manifest.errors)
    for control in ("server-audit", "tde-state", "sysadmin-membership"):
        assert_not_determined(findings[control])
    assert "VIEW ANY DEFINITION" in findings["user-inventory"].description


@pytest.mark.parametrize(
    ("held", "missing", "undetermined", "determined"),
    [
        ((0, 1), "VIEW ANY DEFINITION", "server-audit", "tde-state"),
        ((1, 0), "VIEW ANY DATABASE", "tde-state", "server-audit"),
    ],
)
def test_sql_server_names_the_permission_that_is_missing(
    held: tuple[int, int], missing: str, undetermined: str, determined: str
) -> None:
    answers = {"HAS_PERMS_BY_NAME": held, "sys.server_audits": (1, 0 if held[0] == 0 else 1)}
    findings, manifest = _collect("mssql", answers=answers)

    assert_lost_the_thread(manifest, missing)
    assert_not_determined(findings[undetermined])
    assert findings[determined].compliance_status == ComplianceStatus.PASS


def test_sql_server_says_when_it_could_not_ask_for_its_permissions() -> None:
    findings, manifest = _collect("mssql", refuse=("HAS_PERMS_BY_NAME",), answers={"sys.server_audits": (0, None)})

    assert_lost_the_thread(manifest, "permission denied")
    assert "VIEW ANY DEFINITION" in manifest.errors[0]
    assert_not_determined(findings["server-audit"])
    assert_not_determined(findings["tde-state"])


def test_what_sql_server_does_show_counts_without_the_permission() -> None:
    answers = {"HAS_PERMS_BY_NAME": (0, 0), "sys.dm_database_encryption_keys": [("appdb", 3), ("legacy", 1)]}
    findings, _ = _collect("mssql", answers=answers)

    assert findings["server-audit"].compliance_status == ComplianceStatus.PASS
    assert findings["tde-state"].compliance_status == ComplianceStatus.FAIL


def test_a_sql_server_without_an_audit_still_fails() -> None:
    findings, manifest = _collect("mssql", answers={"sys.server_audits": (0, None)})

    assert_complete(manifest)
    assert findings["server-audit"].compliance_status == ComplianceStatus.FAIL


def test_a_sql_server_without_user_databases_has_no_encryption_to_judge() -> None:
    findings, manifest = _collect("mssql", answers={"sys.dm_database_encryption_keys": []})

    assert_complete(manifest)
    assert_not_determined(findings["tde-state"])


@pytest.mark.parametrize(
    ("state", "words", "verdict"),
    [
        (2, "encryption in progress", ComplianceStatus.FAIL),
        (4, "key change in progress", ComplianceStatus.UNKNOWN),
        (5, "decryption in progress", ComplianceStatus.FAIL),
        (6, "protection change in progress", ComplianceStatus.UNKNOWN),
        (7, "state 7", ComplianceStatus.UNKNOWN),
    ],
)
def test_only_an_encrypted_sql_server_database_passes(state: int, words: str, verdict: ComplianceStatus) -> None:
    databases = [("appdb", 3), ("payroll", state)]
    findings, manifest = _collect("mssql", answers={"sys.dm_database_encryption_keys": databases})

    assert_complete(manifest)
    encryption = findings["tde-state"]
    assert encryption.compliance_status == verdict
    assert encryption.status == FindingStatus.ACTIVE
    assert f"payroll ({words})" in encryption.description
    assert encryption.raw_data is not None
    assert encryption.raw_data["databases_changing_state"] == {"payroll": words}
    assert encryption.raw_data["encrypted_databases"] == ["appdb"]


# ── The probe for write privilege ──────────────────────────────────


@pytest.mark.parametrize(
    ("server", "refuse"),
    [
        ("mysql", ("@@global.read_only", "CREATE TEMPORARY TABLE")),
        ("mssql", ("IS_SRVROLEMEMBER",)),
        ("oracle", ("session_roles", "session_privs")),
        ("oracle", ("session_privs",)),
    ],
)
def test_an_unread_privilege_is_an_error_and_not_a_finding(server: str, refuse: tuple[str, ...]) -> None:
    findings, manifest = _collect(server, refuse=refuse)

    assert manifest.is_complete is False
    assert "write privilege" in (manifest.incomplete_reason or "")
    assert "EVIDENTIA-WRITE-PRIV-DETECTED" not in findings


# ── SQLite ─────────────────────────────────────────────────────────


def _sqlite(path: Path) -> tuple[list[SecurityFinding], CollectionManifest]:
    with closing(sqlite3.connect(":memory:")) as connection:
        return SQLiteCollector(database_path=path, connection=connection, safe_root=path.parent).collect_v2()


def test_sqlite_that_read_everything_is_complete(tmp_path: Path) -> None:
    path = tmp_path / "app.db"
    path.write_bytes(b"")
    _, manifest = _sqlite(path)

    assert_complete(manifest)


def test_sqlite_says_when_it_could_not_read_the_file_permissions(tmp_path: Path) -> None:
    findings, manifest = _sqlite(tmp_path / "gone.db")

    assert_lost_the_thread(manifest, "file permissions")
    assert not any(str(finding.source_finding_id).startswith("file-acl") for finding in findings)
