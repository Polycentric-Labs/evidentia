"""MySQL / MariaDB evidence collector — main module (v0.7.7 P0.2).

Read-only collector that mirrors the postgres adapter structure
against MySQL 5.7+ / MariaDB 10.x+ via PyMySQL. Same enterprise-
grade patterns: typed exceptions, CollectionContext threaded
through findings, CollectionManifest for completeness attestation,
ECS-structured audit logging, read-only principal probe,
BLIND_SPOTS list.

See ``evidentia_collectors.sql.mysql.__init__`` for the public-
surface walkthrough + credential handling.
"""

from __future__ import annotations

import contextlib
import re
import urllib.parse
from collections.abc import Iterable
from typing import Any

from evidentia_core.audit import (
    CollectionContext,
    CollectionManifest,
    CoverageCount,
    EventAction,
    EventCategory,
    EventOutcome,
    EventType,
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

from evidentia_collectors._run_record import RunRecord
from evidentia_collectors.sql._settings import judge_settings
from evidentia_collectors.sql.mysql.mapping import (
    AUDIT_LOG_MAPPINGS,
    CONNECTION_LIMIT_MAPPINGS,
    CRYPTO_CONFIG_MAPPINGS,
    ENCRYPTION_AT_REST_MAPPINGS,
    PRIVILEGE_GRANT_MAPPINGS,
    USER_ROLE_INVENTORY_MAPPINGS,
    WRITE_PRIV_DETECTED_MAPPINGS,
)

_log = get_logger("evidentia.collectors.sql.mysql")

COLLECTOR_ID = "sql-mysql-scan"

# MySQL's error number for a variable the server does not have, for example
# the variable of an audit plugin that is not loaded.
_UNKNOWN_SYSTEM_VARIABLE = 1193

# The same for a table.
_UNKNOWN_TABLE = 1146

# The keyring is a plugin or a component, and MySQL lists each kind in its own table.
_PLUGINS = "information_schema.PLUGINS"
_KEYRING_COMPONENT = "performance_schema.keyring_component_status"


# ── Typed exception hierarchy ──────────────────────────────────────


class MySQLCollectorError(Exception):
    """Base class for all MySQL collector failures."""


class MySQLConnectionError(MySQLCollectorError):
    """Connection / authentication / TLS handshake failure."""


class MySQLQueryError(MySQLCollectorError):
    """A specific SQL query failed (permission denied, missing
    feature, etc.). The collector continues with remaining queries;
    the error is recorded in the manifest."""


# ── BLIND_SPOTS list ────────────────────────────────────────────────

BLIND_SPOTS: list[dict[str, str]] = [
    {
        "id": "EVIDENTIA-MYSQL-AUDIT-PLUGIN-COMMUNITY",
        "title": "MySQL Community Edition has no built-in audit-log plugin",
        "description": (
            "MySQL Community Edition does not ship the MySQL Enterprise "
            "Audit plugin. general_log captures every statement but "
            "has known performance + retention limitations. Operators "
            "who need full AU-2 + AU-3 audit coverage should run "
            "Percona Server (Audit Log plugin), MariaDB (server_audit "
            "plugin), or upgrade to MySQL Enterprise. The collector "
            "reports general_log + audit_log_* status; cannot make a "
            "judgement about whether audit coverage is sufficient."
        ),
    },
    {
        "id": "EVIDENTIA-MYSQL-MYSQL-CONFIG-FILE-ACCESS",
        "title": "my.cnf configuration requires filesystem read access",
        "description": (
            "Many MySQL security-relevant settings (default_authentication_plugin, "
            "ssl_cert paths, plugin_load_add) are read at server "
            "startup from my.cnf and not exposed via SHOW VARIABLES "
            "after process start. The collector reads what's exposed "
            "via SHOW VARIABLES; the file itself requires out-of-band "
            "collection."
        ),
    },
    {
        "id": "EVIDENTIA-MYSQL-CLOUD-MANAGED",
        "title": "Cloud-managed MySQL exposes a subset of variables",
        "description": (
            "AWS RDS for MySQL, Aurora MySQL, Azure Database for MySQL, "
            "GCP Cloud SQL, and other managed services restrict access "
            "to certain SHOW VARIABLES outputs. The collector handles "
            "missing values gracefully — they're recorded as INDETERMINATE "
            "rather than treated as misconfigurations."
        ),
    },
]


# ── Main collector class ────────────────────────────────────────────


class MySQLCollector:
    """Read-only MySQL / MariaDB evidence collector."""

    def __init__(
        self,
        *,
        connection_uri: str | None = None,
        password: str | None = None,
        connection: Any | None = None,
        block_private_ips: bool = True,
    ) -> None:
        if not connection_uri and connection is None:
            raise MySQLCollectorError(
                "MySQLCollector requires either connection_uri= or "
                "connection= (an injected pymysql.Connection for testing)."
            )
        if connection_uri and "://" in connection_uri:
            authority = connection_uri.split("://", 1)[1].split("/", 1)[0]
            if "@" in authority:
                userinfo = authority.split("@", 1)[0]
                if ":" in userinfo:
                    raise MySQLCollectorError(
                        "connection_uri must NOT embed a password. "
                        "Pass the password via the password= kwarg, "
                        "sourced from EVIDENTIA_MYSQL_PASSWORD env var."
                    )
        self._connection_uri = connection_uri
        self._password = password
        self._connection = connection
        self._owns_connection = connection is None
        # SECURE-BY-DEFAULT (threat-model T2): default-on SSRF guard,
        # enforced at the connect path. Operators auditing a DB on a
        # private / internal host opt out via block_private_ips=False
        # (--allow-private-ips on the CLI).
        self._block_private_ips = block_private_ips
        self._cached_user: str | None = None
        self._record = RunRecord()
        self._cached_db: str | None = None
        self._cached_version: str | None = None

    # ── Lifecycle ───────────────────────────────────────────────────

    def __enter__(self) -> MySQLCollector:
        self._ensure_connected()
        return self

    def __exit__(self, *_: object) -> None:
        self.close()

    def close(self) -> None:
        if self._owns_connection and self._connection is not None:
            with contextlib.suppress(Exception):
                self._connection.close()
            self._connection = None

    def _parse_uri(self, uri: str) -> dict[str, Any]:
        """Parse a mysql:// URI into PyMySQL connect() kwargs.

        PyMySQL doesn't accept URIs natively (unlike psycopg). Pull
        host/port/user/db out + return as a kwargs dict.
        """
        parsed = urllib.parse.urlparse(uri)
        return {
            "host": parsed.hostname or "127.0.0.1",
            "port": parsed.port or 3306,
            "user": parsed.username or "",
            "database": parsed.path.lstrip("/") if parsed.path else None,
        }

    def _ensure_connected(self) -> Any:
        if self._connection is not None:
            return self._connection
        if not self._connection_uri:
            raise MySQLCollectorError("_ensure_connected called without a connection_uri.")
        # SECURE-BY-DEFAULT (threat-model T2): refuse a connection_uri whose
        # host resolves to a private / loopback / link-local / metadata address
        # BEFORE importing the driver or opening a socket. Guard-before-import
        # keeps the security property verifiable even with the driver absent. A
        # connection-class refusal surfaces as MySQLConnectionError.
        from evidentia_core.network_guard import (
            SSRFBlockedError,
            _extract_host,
            enforce_public_host,
            pin_resolved_host,
        )

        try:
            validated_ips = enforce_public_host(
                self._connection_uri,
                subsystem=COLLECTOR_ID,
                block_private=self._block_private_ips,
            )
        except SSRFBlockedError as e:
            raise MySQLConnectionError(str(e)) from e
        host = _extract_host(self._connection_uri)

        try:
            import pymysql
        except ImportError as e:
            raise MySQLCollectorError(
                "PyMySQL is not installed. Install via the "
                "[sql-mysql] extra: "
                'pip install "evidentia-collectors[sql-mysql]"'
            ) from e
        kwargs = self._parse_uri(self._connection_uri)
        if self._password is not None:
            kwargs["password"] = self._password
        kwargs["autocommit"] = True
        # F-V1010-S1: pin the validated resolution through PyMySQL's connect
        # (it re-resolves the host via socket.getaddrinfo when it opens the
        # socket — without the pin a DNS-rebind between validation and
        # connection bypasses the guard). No-op when validated_ips is empty.
        try:
            with pin_resolved_host(host, validated_ips):
                self._connection = pymysql.connect(**kwargs)
        except Exception as e:
            raise MySQLConnectionError(f"Could not connect to MySQL (driver: {type(e).__name__})") from e
        return self._connection

    # ── Context + provenance ────────────────────────────────────────

    def _build_context(self, run_id: str) -> CollectionContext:
        user = self._cached_user or "unknown"
        db = self._cached_db or "unknown"
        return CollectionContext(
            collector_id=COLLECTOR_ID,
            collector_version=current_version(),
            run_id=run_id,
            credential_identity=f"mysql-user:{user}",
            source_system_id=f"mysql:{user}@{db}",
            filter_applied={"user": user, "database": db},
        )

    def test_connection(self) -> dict[str, Any]:
        conn = self._ensure_connected()
        cur = conn.cursor()
        try:
            cur.execute("SELECT CURRENT_USER(), DATABASE(), VERSION()")
            row = cur.fetchone()
            self._cached_user = str(row[0]) if row else None
            self._cached_db = str(row[1] or "") if row else None
            self._cached_version = str(row[2]) if row else None
        finally:
            cur.close()

        read_only, can_create_temp = self._probe_write_privilege(conn)

        return {
            "user": self._cached_user,
            "database": self._cached_db,
            "version": self._cached_version,
            "read_only": read_only,
            "can_create_temp_table": can_create_temp,
        }

    def _probe_write_privilege(self, conn: Any) -> tuple[bool | None, bool]:
        """Phase 1: read @@global.read_only / @@session.transaction_read_only.
        Phase 2: attempt CREATE TEMPORARY TABLE + roll back.

        The first value is ``None`` when the read-only flags could not be read."""
        cur = conn.cursor()
        try:
            try:
                cur.execute("SELECT @@global.read_only, @@session.transaction_read_only")
                row = cur.fetchone()
                # Either flag being TRUE (1) is a read-only signal.
                global_ro = bool(row[0]) if row else False
                session_ro = bool(row[1]) if row else False
                read_only_setting: bool | None = global_ro or session_ro
            except Exception as e:
                self._record.error(f"write privilege: could not read the read_only flags: {e}")
                read_only_setting = None

            create_temp_succeeded = False
            try:
                cur.execute("START TRANSACTION")
                cur.execute("CREATE TEMPORARY TABLE evidentia_priv_probe_temp (id int)")
                create_temp_succeeded = True
                cur.execute("ROLLBACK")
            except Exception:
                with contextlib.suppress(Exception):
                    cur.execute("ROLLBACK")

            return read_only_setting, create_temp_succeeded
        finally:
            cur.close()

    # ── High-level orchestration ────────────────────────────────────

    def collect(self, *, dry_run: bool = False) -> list[SecurityFinding]:
        if dry_run:
            _log.info(
                action=EventAction.COLLECT_STARTED,
                message="MySQL dry-run — no DB calls made",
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
        # The connection probe below records what it could not read.
        record = self._record = RunRecord()

        try:
            probe = self.test_connection()
        except MySQLCollectorError:
            raise
        except Exception as e:
            raise MySQLConnectionError(f"Could not establish + probe MySQL connection: {e}") from e

        context = self._build_context(run_id)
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
                "database": self._cached_db,
            },
        ):
            _log.info(
                action=EventAction.COLLECT_STARTED,
                message=(f"MySQL collection starting for {self._cached_user}@{self._cached_db}"),
                category=[EventCategory.CONFIGURATION],
                types=[EventType.START],
            )

            if probe["read_only"] is False or probe["can_create_temp_table"]:
                findings.append(self._write_priv_detected_finding(probe, context))

            conn = self._connection
            assert conn is not None
            for sub_check in (
                self._user_role_inventory_findings,
                self._privilege_grant_findings,
                self._audit_log_findings,
                self._crypto_config_findings,
                self._encryption_at_rest_findings,
                self._connection_limit_findings,
            ):
                try:
                    findings.extend(sub_check(conn, context))
                except MySQLQueryError as e:
                    record.error(str(e))
                    _log.warning(
                        action=EventAction.COLLECT_FAILED,
                        outcome=EventOutcome.FAILURE,
                        message=f"Sub-check {sub_check.__name__} failed: {e}",
                        error={"type": "MySQLQueryError", "message": str(e)},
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
                message=(f"MySQL collection completed: {len(findings)} findings"),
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
            source_system_ids=[f"mysql:{self._cached_user}@{self._cached_db}"],
            filters_applied={
                "user": self._cached_user or "unknown",
                "database": self._cached_db or "unknown",
            },
            coverage_counts=[
                CoverageCount(
                    resource_type="mysql-database",
                    scanned=1,
                    matched_filter=1,
                    collected=1,
                ),
            ],
            total_findings=len(findings),
            **record.manifest_fields(COLLECTOR_ID),
        )
        return findings, manifest

    # ── Sub-checks ──────────────────────────────────────────────────

    def _write_priv_detected_finding(
        self,
        probe: dict[str, Any],
        context: CollectionContext,
    ) -> SecurityFinding:
        return SecurityFinding(
            title=(f"MySQL principal {self._cached_user!r} has write privilege"),
            description=(
                f"Principal ({self._cached_user}) connected to "
                f"{self._cached_db} with write capability detected via "
                f"the read-only probe (read_only={probe['read_only']!r}, "
                f"can_create_temp_table={probe['can_create_temp_table']!r}). "
                "Production deployments should grant the collector a "
                "read-only DB role; write privilege violates AC-6 "
                "least-privilege and increases blast radius of "
                "credential compromise."
            ),
            severity=Severity.MEDIUM,
            status=FindingStatus.ACTIVE,
            # v0.10.0: write privilege on the audit principal is a
            # failed least-privilege check.
            compliance_status=ComplianceStatus.FAIL,
            source_system="mysql",
            source_finding_id=(f"EVIDENTIA-WRITE-PRIV-DETECTED:{self._cached_user}@{self._cached_db}"),
            resource_type="MySQL::Principal",
            resource_id=str(self._cached_user or "unknown"),
            control_ids=[m.control_id for m in WRITE_PRIV_DETECTED_MAPPINGS],
            collection_context=context,
            raw_data={
                "read_only": probe["read_only"],
                "can_create_temp_table": probe["can_create_temp_table"],
            },
        )

    def _user_role_inventory_findings(self, conn: Any, context: CollectionContext) -> list[SecurityFinding]:
        cur = conn.cursor()
        try:
            try:
                cur.execute("SELECT User, Host, Super_priv, account_locked FROM mysql.user ORDER BY User, Host")
                rows = cur.fetchall()
            except Exception as e:
                raise MySQLQueryError(f"Could not enumerate mysql.user: {e}") from e

            super_users = [f"{r[0]}@{r[1]}" for r in rows if str(r[2] or "").upper() == "Y"]
            locked_count = sum(1 for r in rows if str(r[3] or "").upper() == "Y")
            return [
                SecurityFinding(
                    title=(
                        f"MySQL user inventory: {len(rows)} accounts, "
                        f"{len(super_users)} with SUPER, "
                        f"{locked_count} locked"
                    ),
                    description=(
                        f"mysql.user has {len(rows)} accounts. SUPER "
                        f"privilege holders: {super_users[:5]}"
                        + ("..." if len(super_users) > 5 else "")
                        + f". {locked_count} accounts are administratively "
                        "locked. AC-2 evidence — operators should review "
                        "the SUPER list against the inventory of DBA-tier "
                        "human + automation principals."
                    ),
                    severity=(Severity.MEDIUM if len(super_users) > 3 else Severity.INFORMATIONAL),
                    status=FindingStatus.ACTIVE,
                    # v0.10.0: a user/role inventory is informational
                    # evidence, not a pass/fail check.
                    compliance_status=ComplianceStatus.UNKNOWN,
                    source_system="mysql",
                    source_finding_id=f"user-inventory:{self._cached_db}",
                    resource_type="MySQL::Server",
                    resource_id=str(self._cached_db or "unknown"),
                    control_ids=[m.control_id for m in USER_ROLE_INVENTORY_MAPPINGS],
                    collection_context=context,
                    raw_data={
                        "total_accounts": len(rows),
                        "super_users": super_users,
                        "locked_count": locked_count,
                    },
                )
            ]
        finally:
            cur.close()

    def _privilege_grant_findings(self, conn: Any, context: CollectionContext) -> list[SecurityFinding]:
        cur = conn.cursor()
        try:
            try:
                cur.execute(
                    "SELECT GRANTEE, COUNT(*) AS grant_count "
                    "FROM information_schema.TABLE_PRIVILEGES "
                    "GROUP BY GRANTEE ORDER BY grant_count DESC"
                )
                rows = cur.fetchall()
            except Exception as e:
                raise MySQLQueryError(f"Could not enumerate information_schema.TABLE_PRIVILEGES: {e}") from e

            top_grantees = [(str(r[0]), int(r[1])) for r in rows]
            return [
                SecurityFinding(
                    title=(f"MySQL privilege grants: {len(rows)} grantees with table-level privileges"),
                    description=(
                        f"information_schema.TABLE_PRIVILEGES shows "
                        f"{len(rows)} grantees with table-level privileges. "
                        f"Top: {top_grantees[:5]}. "
                        "AC-3 / AC-6 evidence."
                    ),
                    severity=Severity.INFORMATIONAL,
                    status=FindingStatus.ACTIVE,
                    # v0.10.0: a privilege-grant inventory is
                    # informational evidence, not a pass/fail check.
                    compliance_status=ComplianceStatus.UNKNOWN,
                    source_system="mysql",
                    source_finding_id=f"privilege-grants:{self._cached_db}",
                    resource_type="MySQL::Server",
                    resource_id=str(self._cached_db or "unknown"),
                    control_ids=[m.control_id for m in PRIVILEGE_GRANT_MAPPINGS],
                    collection_context=context,
                    raw_data={
                        "grantee_count": len(rows),
                        "top_grantees": top_grantees,
                    },
                )
            ]
        finally:
            cur.close()

    def _audit_log_findings(self, conn: Any, context: CollectionContext) -> list[SecurityFinding]:
        settings, _unread, absent = self._read_variables(
            conn,
            [
                "general_log",
                "general_log_file",
                "log_output",
                "audit_log_policy",  # MySQL Enterprise / MariaDB Audit
                "server_audit_logging",  # MariaDB
            ],
        )

        gaps: list[str] = []
        if "general_log" in settings and settings["general_log"].lower() not in {"on", "1"}:
            gaps.append("general_log=off")
        # Audit-plugin presence is best-effort; plugin variables only
        # exist if the plugin is loaded
        has_enterprise_audit = "audit_log_policy" in settings and settings["audit_log_policy"]
        has_mariadb_audit = "server_audit_logging" in settings and settings["server_audit_logging"].lower() in {
            "on",
            "1",
        }
        self._note_absent(name for name in absent if name == "general_log")
        undecided = [] if "general_log" in settings else ["general_log"]
        verdict = judge_settings(gaps, undecided, severity=Severity.MEDIUM)

        return [
            SecurityFinding(
                title=f"MySQL audit-log configuration: {verdict.state}",
                description=(
                    "MySQL audit-log evidence per AU-2 + AU-3. "
                    f"Settings: {settings}. "
                    f"Enterprise Audit plugin: {has_enterprise_audit}. "
                    f"MariaDB Audit plugin: {has_mariadb_audit}. "
                    + (verdict.details or "No common gaps detected. ")
                    + "MySQL Community lacks a built-in audit plugin "
                    "(see BLIND_SPOT EVIDENTIA-MYSQL-AUDIT-PLUGIN-COMMUNITY); "
                    "operators on Community should consider Percona "
                    "Audit or running MariaDB instead."
                ),
                severity=verdict.severity,
                status=verdict.status,
                compliance_status=verdict.compliance_status,
                source_system="mysql",
                source_finding_id=f"audit-log:{self._cached_db}",
                resource_type="MySQL::Server",
                resource_id=str(self._cached_db or "unknown"),
                control_ids=[m.control_id for m in AUDIT_LOG_MAPPINGS],
                collection_context=context,
                raw_data={
                    "settings": settings,
                    "has_enterprise_audit": has_enterprise_audit,
                    "has_mariadb_audit": has_mariadb_audit,
                    "gaps": gaps,
                },
            )
        ]

    def _crypto_config_findings(self, conn: Any, context: CollectionContext) -> list[SecurityFinding]:
        settings, unread, absent = self._read_variables(
            conn,
            [
                "have_ssl",
                "require_secure_transport",
                "ssl_cipher",
                "tls_version",
                "default_authentication_plugin",
                "authentication_policy",
            ],
        )

        require_tls = settings.get("require_secure_transport", "").lower() in {
            "on",
            "1",
        }

        gaps: list[str] = []
        undecided: list[str] = []
        if "have_ssl" in absent:
            # Release 8.4 removed it. There an empty tls_version turns TLS
            # off, and a server that requires TLS has it.
            if settings.get("tls_version") == "":
                gaps.append("tls_version='' (TLS is off)")
            elif "tls_version" not in settings and not require_tls:
                undecided += ["have_ssl", "tls_version"]
        elif "have_ssl" in unread:
            undecided.append("have_ssl")
        elif settings["have_ssl"].lower() not in {"yes", "on"}:
            gaps.append("have_ssl=disabled")
        if "require_secure_transport" not in settings:
            undecided.append("require_secure_transport")
        elif not require_tls:
            gaps.append("require_secure_transport=off")
        # mysql_native_password is the legacy weak hash; caching_sha2_password
        # is the modern default in MySQL 8.0+. Release 8.4 removed
        # default_authentication_plugin: the first factor of
        # authentication_policy names the plugin there.
        for name in ("default_authentication_plugin", "authentication_policy"):
            if "native_password" in settings.get(name, "").lower().split(",")[0]:
                gaps.append(f"{name}={settings[name].lower()!r} (legacy)")
        if "default_authentication_plugin" in unread:
            undecided.append("default_authentication_plugin")
        elif "default_authentication_plugin" in absent and "authentication_policy" not in settings:
            undecided += ["default_authentication_plugin", "authentication_policy"]
        self._note_absent(
            name
            for name in absent
            if name in undecided or name in {"have_ssl", "require_secure_transport", "default_authentication_plugin"}
        )
        verdict = judge_settings(gaps, undecided, severity=Severity.HIGH)
        shown = {**settings, **dict.fromkeys(absent, "absent")}

        return [
            SecurityFinding(
                title=f"MySQL crypto configuration: {verdict.state}",
                description=(
                    f"MySQL SC-12 evidence: have_ssl="
                    f"{shown.get('have_ssl', '?')!r}, "
                    "require_secure_transport="
                    f"{shown.get('require_secure_transport', '?')!r}, "
                    f"tls_version={shown.get('tls_version', '?')!r}, "
                    "default_authentication_plugin="
                    f"{shown.get('default_authentication_plugin', '?')!r}, "
                    "authentication_policy="
                    f"{shown.get('authentication_policy', '?')!r}. "
                    + verdict.details
                    + "caching_sha2_password (MySQL 8.0+ default) is the "
                    "modern minimum; mysql_native_password is the legacy "
                    "weak hash. require_secure_transport=on enforces "
                    "TLS at server level."
                ),
                severity=verdict.severity,
                status=verdict.status,
                compliance_status=verdict.compliance_status,
                source_system="mysql",
                source_finding_id=f"crypto-config:{self._cached_db}",
                resource_type="MySQL::Server",
                resource_id=str(self._cached_db or "unknown"),
                control_ids=[m.control_id for m in CRYPTO_CONFIG_MAPPINGS],
                collection_context=context,
                raw_data={"settings": settings, "gaps": gaps},
            )
        ]

    def _encryption_at_rest_findings(self, conn: Any, context: CollectionContext) -> list[SecurityFinding]:
        settings, unread, absent = self._read_variables(
            conn,
            [
                "innodb_encrypt_tables",
                "innodb_encryption_threads",
                "default_table_encryption",  # 8.0.16+
                "keyring_file_data",  # presence indicates keyring plugin
            ],
        )

        encrypt_tables = settings.get("innodb_encrypt_tables", "").lower() in {"on", "1", "force"}
        default_encrypt = settings.get("default_table_encryption", "").lower() in {"on", "1"}

        # Either setting turns encryption on, so one that is on decides it
        # even when the other could not be read. MariaDB has the first one,
        # MySQL the second.
        gaps: list[str] = []
        undecided: list[str] = []
        if not (encrypt_tables or default_encrypt):
            switches = ("innodb_encrypt_tables", "default_table_encryption")
            off = [f"{name}=off" for name in switches if name in settings]
            undecided += [name for name in switches if name in unread or not off]
            if not undecided:
                gaps.append(" and ".join(off))
        has_keyring: bool | None = None
        keyring = "not asked, because table encryption is off"
        if not gaps or "keyring_file_data" in settings:
            has_keyring, answer = self._keyring(conn, settings)
            keyring = "unknown" if has_keyring is None else f"{has_keyring} ({answer})"
            if has_keyring is None:
                undecided.append(answer)
            elif not has_keyring:
                gaps.append(f"no keyring loaded ({answer})")
        self._note_absent(name for name in absent if name in undecided)
        verdict = judge_settings(gaps, undecided, severity=Severity.HIGH)

        return [
            SecurityFinding(
                title=f"MySQL encryption-at-rest: {verdict.state}",
                description=(
                    f"MySQL SC-28 evidence: "
                    f"innodb_encrypt_tables="
                    f"{settings.get('innodb_encrypt_tables', '?')!r}, "
                    f"default_table_encryption="
                    f"{settings.get('default_table_encryption', '?')!r}, "
                    f"keyring loaded: {keyring}. " + verdict.details + "InnoDB tablespace encryption requires both an "
                    "encryption setting AND a loaded keyring to be "
                    "effective."
                ),
                severity=verdict.severity,
                status=verdict.status,
                compliance_status=verdict.compliance_status,
                source_system="mysql",
                source_finding_id=f"encryption-at-rest:{self._cached_db}",
                resource_type="MySQL::Server",
                resource_id=str(self._cached_db or "unknown"),
                control_ids=[m.control_id for m in ENCRYPTION_AT_REST_MAPPINGS],
                collection_context=context,
                raw_data={
                    "settings": settings,
                    "has_keyring": has_keyring,
                    "gaps": gaps,
                },
            )
        ]

    def _connection_limit_findings(self, conn: Any, context: CollectionContext) -> list[SecurityFinding]:
        settings, _unread, _absent = self._read_variables(conn, ["max_connections", "max_user_connections"])
        limit = settings.get("max_connections", "")
        max_conn = int(limit) if limit.isdecimal() else None
        shown = "unknown" if max_conn is None else max_conn

        return [
            SecurityFinding(
                title=(f"MySQL connection limits: max_connections={shown}"),
                description=(
                    f"max_connections={shown}, max_user_connections="
                    f"{settings.get('max_user_connections', '?')!r}. "
                    "AC-3 evidence."
                ),
                severity=Severity.INFORMATIONAL,
                status=FindingStatus.ACTIVE,
                # v0.10.0: connection-limit settings are informational
                # evidence, not a pass/fail check.
                compliance_status=ComplianceStatus.UNKNOWN,
                source_system="mysql",
                source_finding_id=f"connection-limits:{self._cached_db}",
                resource_type="MySQL::Server",
                resource_id=str(self._cached_db or "unknown"),
                control_ids=[m.control_id for m in CONNECTION_LIMIT_MAPPINGS],
                collection_context=context,
                raw_data={"settings": settings, "max_connections": max_conn},
            )
        ]

    # ── Helpers ─────────────────────────────────────────────────────

    def _has_keyring_components(self) -> bool:
        """Keyring components exist from release 8.0.24 on. An unknown release counts as new enough."""
        release = re.match(r"(\d+)\.(\d+)\.(\d+)", self._cached_version or "")
        return release is None or tuple(int(part) for part in release.groups()) >= (8, 0, 24)

    def _keyring(self, conn: Any, settings: dict[str, str]) -> tuple[bool | None, str]:
        """Say whether a keyring is loaded, and which answer of the server says so.

        Without an answer the second value names what was not read. Components
        are asked last: MySQL logs a warning when somebody asks and has none.
        """
        if "keyring_file_data" in settings:
            loaded = bool(settings["keyring_file_data"])
            return loaded, f"keyring_file_data is {'set' if loaded else 'empty'}"
        if "mariadb" in (self._cached_version or "").lower():
            # MariaDB keeps its keys in plugins of another type.
            return None, "keyring_file_data"

        answers: list[str] = []
        unread: list[str] = []
        plugins = self._read_table(conn, _PLUGINS, "PLUGIN_NAME, PLUGIN_TYPE, PLUGIN_STATUS")
        active = [str(name) for name, kind, status in plugins or () if (kind, status) == ("KEYRING", "ACTIVE")]
        if active:
            return True, f"{', '.join(active)} is ACTIVE in {_PLUGINS}"
        if plugins:
            answers.append(f"no active keyring plugin in {_PLUGINS}")
        else:
            unread.append(_PLUGINS)
            if plugins is not None:
                self._record.error(f"keyring: {_PLUGINS} is empty for this login, although every server has plugins")

        if self._has_keyring_components():
            rows = self._read_table(conn, _KEYRING_COMPONENT, "STATUS_KEY, STATUS_VALUE")
            component = dict(rows or ())
            name, status = component.get("Component_name"), component.get("Component_status")
            if status == "Active":
                return True, f"{name} is Active in {_KEYRING_COMPONENT}"
            if status == "Disabled":
                answers.append(f"{name} is Disabled in {_KEYRING_COMPONENT}")
            elif component:
                unread.append(_KEYRING_COMPONENT)
                self._record.warn(
                    f"keyring: {name} has the status {status!r} in {_KEYRING_COMPONENT}, "
                    "which this collector does not know"
                )
            elif rows is None:
                unread.append(_KEYRING_COMPONENT)
            else:
                answers.append(f"no component in {_KEYRING_COMPONENT}")
        return (None, ", ".join(unread)) if unread else (False, ", ".join(answers))

    def _read_table(self, conn: Any, table: str, columns: str) -> list[Any] | None:
        """Read a table about the keyring, or note in the run record why that was not possible."""
        cur = conn.cursor()
        try:
            cur.execute(f"SELECT {columns} FROM {table}")
            return list(cur.fetchall())
        except Exception as e:
            if e.args[:1] == (_UNKNOWN_TABLE,):
                self._record.warn(f"keyring: this server has no table {table}")
            else:
                self._record.error(f"keyring: could not read {table}: {e}")
            return None
        finally:
            cur.close()

    def _note_absent(self, names: Iterable[str]) -> None:
        """Name variables in the run record that a check needs and the server does not have."""
        if listed := ", ".join(names):
            self._record.warn(f"server variables: this server has no variable {listed}")

    def _read_variables(self, conn: Any, names: list[str]) -> tuple[dict[str, str], list[str], list[str]]:
        """Read SHOW VARIABLES values, and name the variables without one.

        Returns the values, the variables that could not be read, which are
        an error in the run record, and the variables that the server does
        not have. SHOW VARIABLES filters client-side rather than via WHERE
        because not every variable is universally queryable.
        """
        cur = conn.cursor()
        result: dict[str, str] = {}
        unread: list[str] = []
        try:
            try:
                cur.execute("SHOW VARIABLES")
                for row in cur.fetchall():
                    name = str(row[0])
                    if name in names:
                        result[name] = str(row[1] or "")
            except Exception:
                # Fall back to per-variable SELECT @@global.<name>
                refusal: Exception | None = None
                for name in names:
                    try:
                        cur.execute(f"SELECT @@global.{name}")
                        row = cur.fetchone()
                        if row:
                            result[name] = "" if row[0] is None else str(row[0])
                    except Exception as e:
                        if e.args[:1] == (_UNKNOWN_SYSTEM_VARIABLE,):
                            continue
                        unread.append(name)
                        refusal = e
                if unread:
                    self._record.error(f"server variables: could not read {', '.join(unread)}: {refusal}")
            return result, unread, [name for name in names if name not in result and name not in unread]
        finally:
            cur.close()
