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
    _, manifest = _collect("mysql", refuse=MYSQL_VARIABLES, error=QueryRefused(1193, "Unknown system variable"))

    assert not any("audit_log_policy" in error for error in manifest.errors)


def test_postgres_warns_about_settings_the_server_did_not_list() -> None:
    """pg_settings leaves out what the login may not see, without an error."""
    settings = [row for row in postgres._baseline_responses()["pg_settings"] if row[0] != "ssl_ciphers"]
    _, manifest = _collect("postgres", answers={"pg_settings": settings})

    assert_complete(manifest)
    assert [warning for warning in manifest.warnings if "ssl_ciphers" in warning]
    assert _collect("postgres")[1].warnings == []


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


def test_oracle_warns_when_the_wallet_status_is_unavailable() -> None:
    _, manifest = _collect("oracle", refuse=("v$encryption_wallet",))

    assert_complete(manifest)
    assert any("v$encryption_wallet" in warning for warning in manifest.warnings)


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
