"""A Snowflake driver that needs no account, for tests that start at ``driver.connect``.

It takes the place of ``snowflake.connector``, so the collector goes through its own login, the
address check and the version check included. Every login attempt is counted.
"""

from __future__ import annotations

import importlib.metadata
import socket
import sys
import types
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest

ACCOUNT = "acme-prod"
USER = "EVIDENTIA_AUDIT_RO"
# "LIMIT %s" is the last parameter of the one query that has a limit.
_LOGIN_HISTORY = "LOGIN_HISTORY"


class DatabaseError(Exception):
    """Named like the error that the driver raises for a login that Snowflake refuses."""


class FakeSnowflake:
    """An account with a login history of ``logins`` rows, behind the driver's ``connect``."""

    def __init__(self, *, logins: int = 1, refuse_login: bool = False) -> None:
        self.logins = logins
        self.refuse_login = refuse_login
        self.attempts: list[dict[str, Any]] = []

    def connect(self, **options: Any) -> _Connection:
        self.attempts.append(options)
        if self.refuse_login:
            raise DatabaseError("250001 (08001): Incorrect username or password was specified.")
        return _Connection(self)

    def rows(self, query: str, params: Any) -> list[tuple[Any, ...]]:
        """Answer a query the way a small account does, with the row limit applied."""
        now = datetime.now(UTC)
        if "CURRENT_ACCOUNT()" in query:
            return [("ACME-PROD", USER, USER, "9.0.0", None)]
        if _LOGIN_HISTORY in query:
            limit = params[-1]
            return [
                (USER, now - timedelta(minutes=n), "192.0.2.1", "DRIVER", "4", "PASSWORD", "DUO", "YES", None, None)
                for n in range(self.logins)
            ][:limit]
        if "ACCOUNT_USAGE.USERS" in query:
            return [(USER, USER, USER, None, "false", True, True, False, "PUBLIC", now, now, "PERSON")]
        if "GRANTS_TO_USERS" in query:
            return [(USER, "ANALYST", "USER", "SECURITYADMIN", now)]
        if "SHOW NETWORK POLICIES" in query:
            return [(now, "OFFICE", "", 1, 0, "SECURITYADMIN")]
        if "SHOW PARAMETERS LIKE 'NETWORK_POLICY'" in query:
            return [("NETWORK_POLICY", "OFFICE", "", "ACCOUNT", "", "STRING")]
        if "MASKING_POLICIES" in query or "ROW_ACCESS_POLICIES" in query:
            return [("DB", "PUBLIC", "RULE")]
        raise AssertionError(f"the fake driver does not know this query: {query}")


class _Connection:
    def __init__(self, account: FakeSnowflake) -> None:
        self._account = account

    def cursor(self) -> _Cursor:
        return _Cursor(self._account)

    def close(self) -> None:
        return None


class _Cursor:
    def __init__(self, account: FakeSnowflake) -> None:
        self._account = account
        self._rows: list[tuple[Any, ...]] = []

    def __enter__(self) -> _Cursor:
        return self

    def __exit__(self, *exc: object) -> None:
        return None

    def execute(self, query: str, params: Any = None) -> None:
        self._rows = self._account.rows(query, params)

    def fetchone(self) -> tuple[Any, ...] | None:
        return self._rows[0] if self._rows else None

    def fetchall(self) -> list[tuple[Any, ...]]:
        return self._rows

    def close(self) -> None:
        return None


def install(monkeypatch: pytest.MonkeyPatch, account: FakeSnowflake) -> FakeSnowflake:
    """Put ``account`` in the place of the driver, in a release that the collector accepts."""
    installed = importlib.metadata.version
    package = types.ModuleType("snowflake")
    connector = types.ModuleType("snowflake.connector")
    connector.connect = account.connect  # type: ignore[attr-defined]
    package.connector = connector  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "snowflake", package)
    monkeypatch.setitem(sys.modules, "snowflake.connector", connector)
    monkeypatch.setattr(
        importlib.metadata,
        "version",
        lambda name: "4.8.1" if name == "snowflake-connector-python" else installed(name),
    )
    monkeypatch.setattr(
        socket,
        "getaddrinfo",
        lambda *_args, **_kwargs: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("8.8.8.8", 443))],
    )
    return account
