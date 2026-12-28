"""What PostgresCollector says about write rights, next to what the login can really do.

Each case grants something to a new login, asks the collector, and then tries a
statement that only a writer can run. The two answers must agree.

Marked ``integration`` and skipped without Docker, like ``test_postgres_real.py``.
The server accepts every login without authentication, so its port is bound to the
loopback address only.
"""

from __future__ import annotations

import subprocess
import time
import uuid
from collections.abc import Iterator
from typing import Any

import pytest
from evidentia_collectors.sql.postgres import PostgresCollector

from .test_postgres_real import _docker_available

pytestmark = pytest.mark.integration


def _docker(*arguments: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(["docker", *arguments], capture_output=True, text=True, timeout=60)


@pytest.fixture(scope="module")
def superuser() -> Iterator[Any]:
    """A session of the superuser on a throwaway postgres:16-alpine."""
    if not _docker_available():
        pytest.skip("Docker not available on PATH")
    psycopg = pytest.importorskip("psycopg")

    name = f"evidentia-pg-rights-{uuid.uuid4().hex[:8]}"
    started = _docker(
        *("run", "-d", "--rm", "--name", name),
        *("-e", "POSTGRES_HOST_AUTH_METHOD=trust", "-p", "127.0.0.1::5432", "postgres:16-alpine"),
    )
    if started.returncode != 0:
        pytest.skip(f"Could not start postgres container: {started.stderr}")
    try:
        address = _docker("port", name, "5432/tcp").stdout.strip()
        deadline = time.monotonic() + 30
        while True:
            try:
                session = psycopg.connect(f"postgres://postgres@{address}/postgres", connect_timeout=2, autocommit=True)
                break
            except psycopg.OperationalError:
                if time.monotonic() > deadline:
                    pytest.skip("Postgres did not become ready in time")
                time.sleep(1)
        with session:
            for statement in (
                "REVOKE TEMPORARY ON DATABASE postgres FROM PUBLIC",
                "CREATE TABLE ledger (id int)",
                "CREATE ROLE writers",
                "GRANT INSERT ON ledger TO writers",
                "CREATE ROLE creator CREATEDB",
            ):
                session.execute(statement)
            yield session
    finally:
        _docker("stop", name)


# What a login is granted, whether it can then write, and the statements that show it.
CASES: dict[str, tuple[str, bool, list[str]]] = {
    "only reads": ("GRANT SELECT ON ledger TO {login}", False, ["INSERT INTO ledger VALUES (1)"]),
    "owns a materialized view": (
        "ALTER MATERIALIZED VIEW report OWNER TO {login}",
        True,
        ["REFRESH MATERIALIZED VIEW report"],
    ),
    "has every right on a materialized view": (
        "GRANT ALL ON report TO {login}",
        False,
        ["INSERT INTO report VALUES (1)"],
    ),
    "may run ALTER SYSTEM for a parameter": (
        "GRANT ALTER SYSTEM ON PARAMETER log_connections TO {login}",
        True,
        ["ALTER SYSTEM RESET log_connections"],
    ),
    "may set a parameter in its session": (
        "GRANT SET ON PARAMETER log_statement TO {login}",
        False,
        ["ALTER SYSTEM RESET log_statement"],
    ),
    "has the REPLICATION attribute": (
        "ALTER ROLE {login} REPLICATION",
        True,
        ["SELECT pg_create_physical_replication_slot('evidentia', true, true)"],
    ),
    "is a member that can neither inherit nor switch": (
        "GRANT writers TO {login} WITH INHERIT FALSE, SET FALSE",
        False,
        ["INSERT INTO ledger VALUES (1)"],
    ),
    "inherits from a role": (
        "GRANT writers TO {login} WITH INHERIT TRUE, SET FALSE",
        True,
        ["INSERT INTO ledger VALUES (1)"],
    ),
    "can switch to a role": (
        "GRANT writers TO {login} WITH INHERIT FALSE, SET TRUE",
        True,
        ["SET ROLE writers", "INSERT INTO ledger VALUES (1)"],
    ),
    "can only grant a role": (
        "GRANT writers TO {login} WITH ADMIN TRUE, INHERIT FALSE, SET FALSE",
        True,
        ["GRANT writers TO {login} WITH INHERIT TRUE", "INSERT INTO ledger VALUES (1)"],
    ),
    "inherits from a role with an attribute": (
        "GRANT creator TO {login} WITH INHERIT TRUE, SET FALSE",
        False,
        ["CREATE DATABASE evidentia_never"],
    ),
}


@pytest.mark.parametrize("case", CASES)
def test_the_collector_agrees_with_what_the_login_can_do(superuser: Any, case: str) -> None:
    from psycopg import errors

    grant, can_write, statements = CASES[case]
    login = f"evidentia_{uuid.uuid4().hex[:8]}"
    superuser.execute("CREATE MATERIALIZED VIEW report AS SELECT 1 AS id")
    superuser.execute(f"CREATE ROLE {login} LOGIN")
    superuser.execute(grant.format(login=login))
    superuser.execute(f"SET SESSION AUTHORIZATION {login}")
    try:
        found = PostgresCollector(connection=superuser).test_connection()
        try:
            for statement in statements:
                superuser.execute(statement.format(login=login))
            wrote = True
        except (errors.InsufficientPrivilege, errors.WrongObjectType):
            wrote = False
    finally:
        superuser.execute("RESET SESSION AUTHORIZATION")
        superuser.execute("DROP MATERIALIZED VIEW report")
        superuser.execute(f"DROP OWNED BY {login}")
        superuser.execute(f"DROP ROLE {login}")

    assert found["user"] == login
    assert (found["write_access"], wrote) == (("found", True) if can_write else ("none found", False))
