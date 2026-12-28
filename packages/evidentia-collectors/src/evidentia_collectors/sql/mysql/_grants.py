"""Reads the rights to write out of the lines that ``SHOW GRANTS`` returns.

A line can hold the hash of a password (MariaDB prints it), so nothing here
returns a line or quotes one that it does not understand.
"""

from __future__ import annotations

import re
from collections.abc import Iterable
from dataclasses import dataclass, field

# Rights that change data, definitions, accounts or files, or the settings and the
# running state of the server. MySQL writes the administrative ones with an
# underscore, MariaDB with a space. XA_RECOVER_ADMIN lists the transactions that other
# sessions prepared, and a login that knows their ids can commit them or roll them back.
_WRITE = frozenset(
    {
        "ALL",
        "ALL PRIVILEGES",
        "ALTER",
        "ALTER ROUTINE",
        "BINLOG ADMIN",
        "BINLOG REPLAY",
        "BINLOG_ADMIN",
        "CLONE_ADMIN",
        "CONNECTION ADMIN",
        "CONNECTION_ADMIN",
        "CREATE",
        "CREATE ROLE",
        "CREATE ROUTINE",
        "CREATE TABLESPACE",
        "CREATE TEMPORARY TABLES",
        "CREATE USER",
        "CREATE VIEW",
        "DELETE",
        "DELETE HISTORY",
        "DROP",
        "DROP ROLE",
        "ENCRYPTION_KEY_ADMIN",
        "EVENT",
        "FEDERATED ADMIN",
        "FILE",
        "FLUSH_OPTIMIZER_COSTS",
        "FLUSH_PRIVILEGES",
        "FLUSH_STATUS",
        "FLUSH_TABLES",
        "FLUSH_USER_RESOURCES",
        "GRANT OPTION",
        "GROUP_REPLICATION_ADMIN",
        "INDEX",
        "INNODB_REDO_LOG_ARCHIVE",
        "INNODB_REDO_LOG_ENABLE",
        "INSERT",
        "PERSIST_RO_VARIABLES_ADMIN",
        "READ_ONLY ADMIN",
        "RELOAD",
        "REPLICATION MASTER ADMIN",
        "REPLICATION SLAVE ADMIN",
        "REPLICATION_APPLIER",
        "REPLICATION_SLAVE_ADMIN",
        "RESOURCE_GROUP_ADMIN",
        "ROLE_ADMIN",
        "SET USER",
        "SET_ANY_DEFINER",
        "SET_USER_ID",
        "SHUTDOWN",
        "SUPER",
        "SYSTEM_VARIABLES_ADMIN",
        "TRIGGER",
        "UPDATE",
        "XA_RECOVER_ADMIN",
    }
)

# Rights that change nothing by themselves. LOCK TABLES can hold up other sessions,
# and REFERENCES needs the right to create a table as well. Any other right is
# reported by its name and leaves the question open, because its effect depends on
# the server or on the routine or account behind it.
_HARMLESS = frozenset(
    {
        "BINLOG MONITOR",
        "LOCK TABLES",
        "PROCESS",
        "REFERENCES",
        "REPLICA MONITOR",
        "REPLICATION CLIENT",
        "REPLICATION SLAVE",
        "SELECT",
        "SHOW CREATE ROUTINE",
        "SHOW DATABASES",
        "SHOW VIEW",
        "SHOW_ROUTINE",
        "SLAVE MONITOR",
        "USAGE",
    }
)

_QUOTED = r"""`(?:[^`]|``)*`|'(?:[^'\\]|''|\\.)*'|"(?:[^"]|"")*\""""
_NAME = rf"""(?:{_QUOTED}|[^\s,@`'"]+)"""
_ROLE = re.compile(rf"({_NAME})(?:@({_NAME}))?")


@dataclass
class Grants:
    write: list[str] = field(default_factory=list)
    """Rights to write, with their object, for example ``INSERT on `app`.*``."""

    temporary_tables: bool = False
    """Whether one of them allows a temporary table."""

    unjudged: list[str] = field(default_factory=list)
    """Rights whose effect is not known here."""

    roles: list[str] = field(default_factory=list)
    """Granted roles, quoted so that they can go into a statement."""

    unknown: int = 0
    """How many lines had a form that is not known here."""


def read_grants(lines: Iterable[object]) -> Grants:
    grants = Grants()
    for line in lines:
        if not isinstance(line, str) or not _read_line(line, grants):
            grants.unknown += 1
    return grants


def _read_line(line: str, grants: Grants) -> bool:
    # Quoted names and column lists can hold any word, so they are blanked out for
    # the search. The length stays the same, so a position fits the original line.
    plain = re.sub(_QUOTED, lambda name: "x" * len(name[0]), line)
    plain = re.sub(r"\([^()]*\)", lambda columns: " " * len(columns[0]), plain)

    # A partial revoke narrows a right that another line grants, and a default
    # role has a line of its own.
    if plain.startswith(("REVOKE ", "SET DEFAULT ROLE ")):
        return True
    start, to = len("GRANT "), plain.find(" TO ")
    if not plain.startswith("GRANT ") or to < start:
        return False
    on = plain.find(" ON ", start, to)
    if on < 0:
        roles = [_quoted_role(role) for role in _ROLE.finditer(line, start, to)]
        _extend(grants.roles, roles)
        if " WITH ADMIN OPTION" in plain[to:]:
            _extend(grants.write, [f"ADMIN OPTION on {role}" for role in roles])
        return bool(roles)

    names = [name.strip() for name in plain[start:on].split(",")]
    if " WITH GRANT OPTION" in plain[to:] and names != ["PROXY"]:
        names.append("GRANT OPTION")
    target = line[on + len(" ON ") : to].strip()
    write = [name for name in names if name in _WRITE]
    if write:
        _extend(grants.write, [f"{', '.join(write)} on {target}"])
    if {"ALL", "ALL PRIVILEGES", "CREATE TEMPORARY TABLES"} & set(write):
        grants.temporary_tables = True
    unjudged = [name for name in names if name not in _WRITE and name not in _HARMLESS]
    if unjudged:
        _extend(grants.unjudged, [f"{', '.join(unjudged)} on {target}"])
    return True


def _quoted_role(role: re.Match[str]) -> str:
    name, host = role.groups()
    return _backticked(name) + (f"@{_backticked(host)}" if host is not None else "")


def _backticked(name: str) -> str:
    quote = name[0]
    if quote in "`'\"":
        name = name[1:-1].replace(quote * 2, quote)
    return "`" + name.replace("`", "``") + "`"


def _extend(found: list[str], more: Iterable[str]) -> None:
    found.extend(item for item in dict.fromkeys(more) if item not in found)
