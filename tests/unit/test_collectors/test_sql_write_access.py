"""What a SQL collector says about the write rights of its own login, and how it finds out.

A default run reads the catalog and changes nothing. The test that creates a
temporary table runs only when the caller asks for it.
"""

from __future__ import annotations

import importlib
from pathlib import Path
from typing import Any

import pytest
from evidentia_collectors.sql.mssql import MSSQLCollector
from evidentia_collectors.sql.mysql import MySQLCollector
from evidentia_collectors.sql.mysql._grants import read_grants
from evidentia_collectors.sql.oracle import OracleCollector
from evidentia_collectors.sql.postgres import PostgresCollector
from evidentia_core.audit import CollectionManifest
from evidentia_core.models.common import Severity
from evidentia_core.models.finding import ComplianceStatus, SecurityFinding

from . import test_mssql_collector as mssql
from . import test_mysql_collector as mysql
from . import test_oracle_collector as oracle
from . import test_postgres_collector as postgres
from .test_collection_limits import assert_complete

COLLECTORS: dict[str, tuple[Any, Any]] = {
    "postgres": (PostgresCollector, postgres),
    "mysql": (MySQLCollector, mysql),
    "mssql": (MSSQLCollector, mssql),
    "oracle": (OracleCollector, oracle),
}

# The questions the PostgreSQL collector asks its catalog, by words that only one of them has.
RELEASE = "server_version_num"
ATTRIBUTES = "rolsuper), bool_or"
DATABASE = "'TEMPORARY'"
SCHEMAS = "FROM pg_namespace"
RELATIONS = "has_sequence_privilege"
PARAMETERS = "FROM pg_parameter_acl"


def attributes(**held: bool) -> tuple[bool, ...]:
    """The answer about role attributes, in the order in which the collector asks for them."""
    asked = ("superuser", "createrole", "createdb", "replication", "server_files", "admin_option")
    assert set(held) <= set(asked)
    return tuple(held.get(name, False) for name in asked)


class ServerError(Exception):
    """What a driver raises, with the code that PostgreSQL or MySQL adds."""

    def __init__(self, code: object, text: str = "refused") -> None:
        super().__init__(code, text)
        self.sqlstate = code if isinstance(code, str) else None


def run(
    server: str, answers: dict[str, Any] | None = None, *, active: bool | None = None
) -> tuple[SecurityFinding | None, CollectionManifest, list[str]]:
    """Collect from a healthy server with some answers replaced; an exception is raised as the answer.

    Returns the finding about write rights if there is one, the run record and every statement sent.
    """
    collector, source = COLLECTORS[server]
    connection = source._MockConnection({**source._baseline_responses(), **(answers or {})})
    new_cursor = connection.cursor
    sent: list[str] = []

    def cursor() -> Any:
        real = new_cursor()
        execute = real.execute

        def record(query: str, *args: Any, **kwargs: Any) -> None:
            sent.append(query)
            for words, answer in (answers or {}).items():
                if words in query and isinstance(answer, Exception):
                    raise answer
            execute(query, *args, **kwargs)

        real.execute = record
        return real

    connection.cursor = cursor
    options = {} if active is None else {"active_write_test": active}
    findings, manifest = collector(connection=connection, **options).collect_v2()
    about = [f for f in findings if str(f.source_finding_id).startswith("EVIDENTIA-WRITE-PRIV-DETECTED")]
    assert len(about) < 2
    return (about[0] if about else None), manifest, sent


def details(finding: SecurityFinding | None) -> dict[str, Any]:
    assert finding is not None
    assert finding.raw_data is not None
    return finding.raw_data


# ── A default run only reads ───────────────────────────────────────


@pytest.mark.parametrize("server", COLLECTORS)
def test_a_default_run_sends_nothing_but_reads(server: str) -> None:
    finding, manifest, sent = run(server)

    assert finding is None
    assert_complete(manifest)
    assert sent
    assert [query for query in sent if not query.lstrip().startswith(("SELECT ", "SHOW "))] == []


@pytest.mark.parametrize(("server", "words"), [("postgres", "CREATE TEMP TABLE"), ("mysql", "CREATE TEMPORARY TABLE")])
def test_the_test_that_writes_runs_only_on_request(server: str, words: str) -> None:
    assert not any(words in query for query in run(server, active=False)[2])
    assert sum(words in query for query in run(server, active=True)[2]) == 1


# ── PostgreSQL: the catalog ────────────────────────────────────────


@pytest.mark.parametrize("setting", ["on", "off"])
def test_postgres_a_login_that_can_only_read_has_no_finding(setting: str) -> None:
    """The session default for transactions is not a right, so it proves nothing in either direction."""
    finding, manifest, _ = run("postgres", {"default_transaction_read_only": (setting,)})

    assert finding is None
    assert_complete(manifest)


@pytest.mark.parametrize("active", [False, True])
def test_postgres_a_superuser_with_read_only_transactions_can_still_write(active: bool) -> None:
    """The login can switch the default off with one SET, and the server refuses the active test until then."""
    finding, manifest, _ = run(
        "postgres",
        {
            "default_transaction_read_only": ("on",),
            ATTRIBUTES: (True,) * 6,
            "CREATE TEMP TABLE": ServerError("25006", "cannot execute CREATE TABLE in a read-only transaction"),
        },
        active=active,
    )

    found = details(finding)
    assert finding is not None
    assert finding.compliance_status == ComplianceStatus.FAIL
    assert finding.severity == Severity.MEDIUM
    assert found["default_transaction_read_only"] is True
    assert found["can_create_temp_table"] is True
    assert found["write_rights"] == ["the SUPERUSER attribute"]
    assert "read from the catalog" in finding.description
    assert "can change" in finding.description
    assert any("read-only" in warning for warning in manifest.warnings) is active
    assert found["active_write_test"] == ("not decided" if active else None)
    assert "able to create" not in finding.description


@pytest.mark.parametrize(
    ("answers", "right"),
    [
        ({ATTRIBUTES: attributes(createrole=True)}, "CREATEROLE"),
        ({ATTRIBUTES: attributes(createdb=True)}, "CREATEDB"),
        ({ATTRIBUTES: attributes(replication=True)}, "REPLICATION"),
        ({ATTRIBUTES: attributes(server_files=True)}, "pg_write_server_files"),
        ({ATTRIBUTES: attributes(admin_option=True)}, "ADMIN OPTION"),
        ({DATABASE: (True, False)}, "CREATE on the database"),
        ({SCHEMAS: (2,)}, "2 schemas"),
        ({RELATIONS: (12, 0, 0)}, "12 tables"),
        ({RELATIONS: (0, 1, 0)}, "1 materialized view"),
        ({RELATIONS: (0, 0, 3)}, "3 sequences"),
        ({PARAMETERS: (2,)}, "ALTER SYSTEM on 2 configuration parameters"),
    ],
)
def test_postgres_each_right_to_write_fails_the_check(answers: dict[str, Any], right: str) -> None:
    finding, manifest, _ = run("postgres", answers)

    assert finding is not None
    assert finding.compliance_status == ComplianceStatus.FAIL
    assert finding.severity == Severity.MEDIUM
    assert [right in found for found in details(finding)["write_rights"]] == [True]
    assert right in finding.description
    assert_complete(manifest)


def test_postgres_the_right_to_temporary_tables_alone_is_a_low_finding() -> None:
    """PostgreSQL grants it to every login. It changes no stored data, but it is a right to write."""
    finding, _, _ = run("postgres", {DATABASE: (False, True)})

    assert finding is not None
    assert finding.compliance_status == ComplianceStatus.FAIL
    assert finding.severity == Severity.LOW
    assert details(finding)["can_create_temp_table"] is True
    assert "PUBLIC" in finding.description


@pytest.mark.parametrize("silent", [RELEASE, ATTRIBUTES, DATABASE, SCHEMAS, RELATIONS, PARAMETERS])
@pytest.mark.parametrize("answer", [ServerError("42501"), (None,) * 6], ids=["refused", "empty"])
def test_postgres_a_catalog_that_does_not_answer_is_not_a_clean_result(silent: str, answer: Any) -> None:
    finding, manifest, _ = run("postgres", {silent: answer})

    assert finding is None
    assert manifest.is_complete is False
    assert "write privilege: not determined" in (manifest.incomplete_reason or "")


def test_postgres_a_proven_right_counts_even_when_another_question_stays_open() -> None:
    finding, manifest, _ = run("postgres", {SCHEMAS: ServerError("42501"), RELATIONS: (1, 0, 0)})

    assert finding is not None
    assert finding.compliance_status == ComplianceStatus.FAIL
    assert manifest.is_complete is False


def test_postgres_the_active_test_counts_even_when_the_release_is_unknown() -> None:
    """The release decides how the catalog is asked, so nothing else can be read."""
    finding, manifest, _ = run("postgres", {RELEASE: ServerError("42704")}, active=True)

    assert details(finding)["write_rights"] == ["TEMPORARY on the database"]
    assert manifest.is_complete is False


def catalog_questions(release: int) -> str:
    """Every statement about write rights that a server of this release gets."""
    finding, manifest, sent = run("postgres", {RELEASE: (release,)})
    assert finding is None
    assert_complete(manifest)
    return " ".join(query for query in sent if "pg_has_role" in query)


@pytest.mark.parametrize("release", [140012, 150008])
def test_postgres_a_membership_gives_the_right_to_switch_before_release_16(release: int) -> None:
    asked = catalog_questions(release)

    assert "pg_has_role(session_user, a.oid, 'MEMBER')" in asked
    # These servers refuse the word.
    assert "'SET'" not in asked


@pytest.mark.parametrize("release", [160002, 170000, 180001])
def test_postgres_a_membership_without_the_right_to_switch_gives_nothing(release: int) -> None:
    """GRANT ... WITH INHERIT FALSE, SET FALSE makes a member that can do nothing with the role."""
    asked = catalog_questions(release)

    assert "pg_has_role(session_user, a.oid, 'SET')" in asked
    assert "'MEMBER'" not in asked


@pytest.mark.parametrize(
    ("release", "word", "is_known"),
    [
        (140012, "pg_parameter_acl", False),
        (150008, "pg_parameter_acl", True),
        (160002, "MAINTAIN", False),
        (170000, "MAINTAIN", True),
    ],
)
def test_postgres_a_server_is_asked_only_for_rights_it_knows(release: int, word: str, is_known: bool) -> None:
    assert (word in catalog_questions(release)) is is_known


def test_postgres_says_what_the_connection_test_found_out() -> None:
    def info(**answers: Any) -> dict[str, Any]:
        connection = postgres._MockConnection({**postgres._baseline_responses(), **answers})
        return PostgresCollector(connection=connection).test_connection()

    clean = info()
    assert (clean["write_access"], clean["write_access_method"]) == ("none found", "catalog")
    assert clean["can_create_temp_table"] is False
    assert info(**{RELATIONS: (1, 0, 0)})["write_access"] == "found"
    unread = info(**{DATABASE: (None, None)})
    assert unread["write_access"] == "not determined"
    assert unread["can_create_temp_table"] is None


# ── PostgreSQL: the active test ────────────────────────────────────


def test_postgres_the_active_test_that_creates_the_table_is_named_in_the_finding() -> None:
    finding, manifest, sent = run("postgres", {DATABASE: (False, True)}, active=True)

    assert finding is not None
    assert details(finding)["write_access_method"] == "catalog and active test"
    assert details(finding)["active_write_test"] == "created a temporary table"
    assert "The active test was able to create a temporary table" in finding.description
    assert "ROLLBACK TO SAVEPOINT evidentia_priv_probe" in sent
    assert_complete(manifest)


def test_postgres_the_active_test_can_prove_a_right_that_the_catalog_did_not_show() -> None:
    finding, manifest, _ = run("postgres", {DATABASE: ServerError("XX000")}, active=True)

    assert finding is not None
    assert details(finding)["can_create_temp_table"] is True
    assert manifest.is_complete is False


def test_postgres_a_missing_right_answers_the_active_test() -> None:
    finding, manifest, _ = run("postgres", {"CREATE TEMP TABLE": ServerError("42501")}, active=True)

    assert finding is None
    assert_complete(manifest)
    assert manifest.warnings == []


@pytest.mark.parametrize("code", ["25006", "53100", None])
def test_postgres_any_other_refusal_leaves_the_active_test_open(code: str | None) -> None:
    """A read-only transaction or a full disk says nothing about the rights of the login."""
    finding, manifest, _ = run("postgres", {"CREATE TEMP TABLE": ServerError(code)}, active=True)

    assert finding is None
    assert_complete(manifest)
    assert any("write privilege" in warning and "active test" in warning for warning in manifest.warnings)


# ── MySQL and MariaDB: the grants ──────────────────────────────────

TO = " TO `evidentia_reader`@`%`"


def _grants(*lines: str) -> dict[str, Any]:
    return {"SHOW GRANTS": [(line,) for line in lines]}


@pytest.mark.parametrize(
    ("line", "right"),
    [
        (f"GRANT ALL PRIVILEGES ON *.*{TO} WITH GRANT OPTION", "ALL PRIVILEGES, GRANT OPTION on *.*"),
        (f"GRANT SELECT, INSERT, UPDATE ON `app`.*{TO}", "INSERT, UPDATE on `app`.*"),
        (f"GRANT SELECT (`a`, `b`), UPDATE (`c`) ON `app`.`t`{TO}", "UPDATE on `app`.`t`"),
        (f"GRANT CREATE TEMPORARY TABLES ON `app`.*{TO}", "CREATE TEMPORARY TABLES on `app`.*"),
        (f"GRANT DELETE ON `odd ON name`.`x, TO y`{TO}", "DELETE on `odd ON name`.`x, TO y`"),
        ("GRANT FILE ON *.* TO 'evidentia_reader'@'%'", "FILE on *.*"),
    ],
)
@pytest.mark.parametrize("read_only", [0, 1])
def test_mysql_a_granted_right_to_write_fails_the_check(line: str, right: str, read_only: int) -> None:
    """A server in read-only mode refuses the write today, and the grant is still there."""
    finding, manifest, _ = run("mysql", {**_grants(line), "@@global.read_only": (read_only, 0)})

    assert finding is not None
    assert finding.compliance_status == ComplianceStatus.FAIL
    assert details(finding)["write_rights"] == [right]
    assert details(finding)["read_only"] is bool(read_only)
    assert details(finding)["write_access_method"] == "catalog"
    assert right in finding.description
    assert "SHOW GRANTS" in finding.description
    assert_complete(manifest)


def test_mysql_a_server_that_accepts_writes_does_not_make_the_login_a_writer() -> None:
    finding, manifest, _ = run("mysql", {"@@global.read_only": (0, 0)})

    assert finding is None
    assert_complete(manifest)


@pytest.mark.parametrize(
    "answer",
    [ServerError(1141), [], [("something new",)], [(None,)]],
    ids=["refused", "empty", "unknown form", "no text"],
)
def test_mysql_grants_that_do_not_answer_are_not_a_clean_result(answer: Any) -> None:
    finding, manifest, _ = run("mysql", {"SHOW GRANTS": answer})

    assert finding is None
    assert manifest.is_complete is False
    assert "write privilege: not determined" in (manifest.incomplete_reason or "")


@pytest.mark.parametrize(
    "right",
    [
        "ROLE_ADMIN",
        "SYSTEM_VARIABLES_ADMIN",
        "PERSIST_RO_VARIABLES_ADMIN",
        "SET_ANY_DEFINER",
        "SET_USER_ID",
        "BINLOG_ADMIN",
        "CLONE_ADMIN",
        "CONNECTION_ADMIN",
        "ENCRYPTION_KEY_ADMIN",
        "FLUSH_PRIVILEGES",
        "FLUSH_TABLES",
        "GROUP_REPLICATION_ADMIN",
        "INNODB_REDO_LOG_ENABLE",
        "RELOAD",
        "REPLICATION_APPLIER",
        "REPLICATION_SLAVE_ADMIN",
        "RESOURCE_GROUP_ADMIN",
        "SHUTDOWN",
        "XA_RECOVER_ADMIN",
        # MariaDB
        "BINLOG ADMIN",
        "BINLOG REPLAY",
        "CONNECTION ADMIN",
        "FEDERATED ADMIN",
        "READ_ONLY ADMIN",
        "REPLICATION MASTER ADMIN",
        "REPLICATION SLAVE ADMIN",
        "SET USER",
    ],
)
def test_mysql_a_right_to_change_the_server_or_its_accounts_fails_the_check(right: str) -> None:
    finding, manifest, _ = run("mysql", _grants(f"GRANT SELECT, {right} ON *.*{TO}"))

    assert finding is not None
    assert finding.compliance_status == ComplianceStatus.FAIL
    assert details(finding)["write_rights"] == [f"{right} on *.*"]
    assert_complete(manifest)


@pytest.mark.parametrize("right", ["EXECUTE", "BACKUP_ADMIN", "PROXY", "A RIGHT OF A LATER VERSION"])
def test_mysql_a_right_whose_effect_is_unknown_leaves_the_question_open(right: str) -> None:
    """A routine can run with the rights of its owner, so EXECUTE is neither clean nor a proven right to write."""
    grants = _grants(f"GRANT {right} ON `app`.*{TO}", f"GRANT SELECT ON *.*{TO}")
    finding, manifest, _ = run("mysql", grants)
    info = MySQLCollector(connection=_first_answer_wins(grants)).test_connection()

    assert finding is None
    assert (info["write_access"], info["write_rights"]) == ("not determined", [])
    assert manifest.is_complete is False
    assert "write privilege: not determined" in (manifest.incomplete_reason or "")
    assert f"{right} on `app`.*" in (manifest.incomplete_reason or "")


def test_mysql_a_proven_right_settles_the_question_next_to_an_unknown_one() -> None:
    finding, manifest, _ = run("mysql", _grants(f"GRANT EXECUTE, INSERT ON `app`.*{TO}"))

    assert details(finding)["write_rights"] == ["INSERT on `app`.*"]
    assert_complete(manifest)
    assert any("EXECUTE on `app`.*" in warning for warning in manifest.warnings)


def test_mysql_a_right_that_changes_nothing_is_a_clean_result() -> None:
    finding, manifest, _ = run("mysql", _grants(f"GRANT SELECT, LOCK TABLES, REFERENCES, SHOW VIEW ON *.*{TO}"))

    assert finding is None
    assert_complete(manifest)
    assert not any("write privilege" in warning for warning in manifest.warnings)


def test_mysql_never_repeats_a_password_hash() -> None:
    """MariaDB prints the hash of the password in SHOW GRANTS."""
    secret = "*" + "A" * 40
    line = f"GRANT INSERT ON *.*{TO} IDENTIFIED BY PASSWORD '{secret}'"
    finding, manifest, _ = run("mysql", {"SHOW GRANTS": [(line,), (f"UNKNOWN {secret}",)]})

    assert finding is not None
    assert details(finding)["write_rights"] == ["INSERT on *.*"]
    assert secret not in finding.model_dump_json()
    assert secret not in manifest.model_dump_json()


ROLE = f"GRANT `app_writer`@`%`,`audit``or`@`%`{TO}"


def test_mysql_reads_the_rights_of_roles_that_are_granted_but_not_active() -> None:
    using = "SHOW GRANTS FOR CURRENT_USER() USING `app_writer`@`%`, `audit``or`@`%`"
    answers = {using: [(f"GRANT INSERT ON `app`.*{TO}",), (ROLE,)], **_grants(f"GRANT USAGE ON *.*{TO}", ROLE)}
    collector = MySQLCollector(connection=_first_answer_wins(answers))
    info = collector.test_connection()

    assert info["write_rights"] == ["INSERT on `app`.*"]
    assert info["write_access"] == "found"


def test_mariadb_reads_each_role_and_the_roles_inside_it() -> None:
    answers = {
        "VERSION()": ("evidentia_reader@%", "appdb", "10.11.8-MariaDB"),
        "SHOW GRANTS FOR `outer`": [("GRANT USAGE ON *.* TO `outer`",), ("GRANT `inner` TO `outer`",)],
        "SHOW GRANTS FOR `inner`": [("GRANT DELETE ON `app`.* TO `inner`",), ("GRANT `outer` TO `inner`",)],
        **_grants(f"GRANT `outer`{TO}", f"GRANT USAGE ON *.*{TO}", f"SET DEFAULT ROLE `outer` FOR{TO[3:]}"),
    }
    info = MySQLCollector(connection=_first_answer_wins(answers)).test_connection()

    assert info["write_rights"] == ["DELETE on `app`.*"]


def test_mariadb_says_how_to_make_a_role_readable() -> None:
    """MariaDB shows an ordinary login the grants of a role only while the role is active."""
    finding, manifest, _ = run(
        "mysql",
        {
            "CURRENT_USER(), DATABASE(), VERSION()": ("evidentia_reader@%", "appdb", "11.4.14-MariaDB"),
            "SHOW GRANTS FOR `app_writer`": ServerError(1044),
            **_grants(f"GRANT `app_writer`{TO}", f"GRANT USAGE ON *.*{TO}"),
        },
    )

    assert finding is None
    reason = manifest.incomplete_reason or ""
    assert "write privilege: not determined, could not read SHOW GRANTS FOR `app_writer`" in reason
    assert "default role" in reason
    assert "SELECT on the database mysql" in reason


def test_mysql_a_role_that_cannot_be_read_leaves_the_question_open() -> None:
    refused = {"USING": ServerError(1142)}
    finding, manifest, _ = run("mysql", {**refused, **_grants(f"GRANT USAGE ON *.*{TO}", ROLE)})

    assert finding is None
    assert "write privilege: not determined" in (manifest.incomplete_reason or "")


def test_a_grant_statement_is_read_by_its_structure() -> None:
    grants = read_grants(
        [
            "GRANT SELECT, SHOW VIEW, PROCESS, REPLICATION CLIENT ON *.* TO `u`@`%`",
            "GRANT SHOW_ROUTINE,CONNECTION_ADMIN,BACKUP_ADMIN ON *.* TO `u`@`%`",
            "GRANT PROXY ON ``@`` TO 'u'@'%' WITH GRANT OPTION",
            "GRANT ALTER ROUTINE ON PROCEDURE `app`.`p` TO `u`@`%`",
            "REVOKE INSERT ON `mysql`.* FROM `u`@`%`",
            'GRANT "INSERT ON x" TO "u"@"%"',
            "GRANT plain_role TO 'u'@'%' WITH ADMIN OPTION",
        ]
    )

    assert grants.write == [
        "CONNECTION_ADMIN on *.*",
        "ALTER ROUTINE on PROCEDURE `app`.`p`",
        "ADMIN OPTION on `plain_role`",
    ]
    assert grants.unjudged == ["BACKUP_ADMIN on *.*", "PROXY on ``@``"]
    assert grants.roles == ["`INSERT ON x`", "`plain_role`"]
    assert grants.unknown == 0


# ── MySQL: the active test ─────────────────────────────────────────


def test_mysql_the_active_test_removes_its_table() -> None:
    """ROLLBACK does not remove a temporary table in MySQL."""
    finding, _, sent = run("mysql", active=True)

    assert finding is not None
    assert details(finding)["write_access_method"] == "catalog and active test"
    assert details(finding)["can_create_temp_table"] is True
    created = sent.index("CREATE TEMPORARY TABLE evidentia_priv_probe_temp (id int)")
    assert "DROP TEMPORARY TABLE IF EXISTS evidentia_priv_probe_temp" in sent[created:]


def test_mysql_a_table_that_could_not_be_removed_is_in_the_run_record() -> None:
    _, manifest, _ = run("mysql", {"DROP TEMPORARY TABLE": ServerError(1792)}, active=True)

    assert any("evidentia_priv_probe_temp" in warning for warning in manifest.warnings)


@pytest.mark.parametrize("code", [1044, 1142, 1227])
def test_mysql_a_missing_right_answers_the_active_test(code: int) -> None:
    finding, manifest, _ = run("mysql", {"CREATE TEMPORARY TABLE": ServerError(code)}, active=True)

    assert finding is None
    assert manifest.warnings == []


@pytest.mark.parametrize("code", [1046, 1290, 1792, None])
def test_mysql_any_other_refusal_leaves_the_active_test_open(code: int | None) -> None:
    """For example a session without a database, or a server that is a read-only replica."""
    finding, manifest, _ = run("mysql", {"CREATE TEMPORARY TABLE": ServerError(code)}, active=True)

    assert finding is None
    assert_complete(manifest)
    assert any("write privilege" in warning and "active test" in warning for warning in manifest.warnings)


# ── SQL Server and Oracle ──────────────────────────────────────────


def test_sql_server_a_role_it_does_not_answer_for_is_not_a_missing_role() -> None:
    """IS_ROLEMEMBER returns NULL when the login may not see the membership."""
    finding, manifest, _ = run("mssql", {"IS_SRVROLEMEMBER('sysadmin')": (0, None, 0)})

    assert finding is None
    assert manifest.is_complete is False
    assert "write privilege: not determined" in (manifest.incomplete_reason or "")
    assert "db_owner" in (manifest.incomplete_reason or "")


def test_sql_server_a_proven_role_counts_even_when_another_is_unknown() -> None:
    finding, manifest, _ = run("mssql", {"IS_SRVROLEMEMBER('sysadmin')": (None, 1, None)})

    assert details(finding)["roles"] == ["db_owner"]
    assert manifest.is_complete is False


@pytest.mark.parametrize(
    ("server", "answers", "source"),
    [
        ("mssql", {"IS_SRVROLEMEMBER('sysadmin')": (0, 1, 0)}, "IS_ROLEMEMBER"),
        ("oracle", {"session_roles WHERE role = 'DBA'": (1,)}, "session_roles"),
    ],
)
def test_the_finding_says_that_nothing_was_written(server: str, answers: dict[str, Any], source: str) -> None:
    finding, _, _ = run(server, answers)

    assert finding is not None
    assert details(finding)["write_access_method"] == "catalog"
    assert "read from the catalog" in finding.description
    assert source in finding.description


@pytest.mark.parametrize("server", COLLECTORS)
def test_every_server_says_which_rights_its_check_leaves_out(server: str) -> None:
    """No finding in a complete run means that none of the rights it asked for was found, and no more."""
    spots = importlib.import_module(f"evidentia_collectors.sql.{server}").BLIND_SPOTS
    (spot,) = [spot for spot in spots if spot["id"] == f"EVIDENTIA-{server.upper()}-WRITE-ACCESS-SCOPE"]
    assert "does not" in spot["description"] or "Neither" in spot["description"]
    page = Path(__file__).parents[3] / "docs" / "sql-collectors.md"
    assert f"`{spot['id']}`" in page.read_text(encoding="utf-8")


def test_oracle_a_count_that_is_missing_is_not_zero() -> None:
    finding, manifest, _ = run("oracle", {"session_roles WHERE role = 'DBA'": (None,)})

    assert finding is None
    assert "write privilege: not determined" in (manifest.incomplete_reason or "")


def _first_answer_wins(answers: dict[str, Any]) -> Any:
    """A MySQL connection that prefers these answers to those of the healthy server."""
    base = {name: value for name, value in mysql._baseline_responses().items() if name not in answers}
    return mysql._MockConnection({**answers, **base})
