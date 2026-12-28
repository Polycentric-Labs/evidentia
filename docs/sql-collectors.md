# SQL evidence collectors

> *Status: ships in v0.7.7 — first substantive new-collector release since v0.5.0.*

Five read-only collectors that surface compliance-relevant evidence
from running SQL databases and emit `SecurityFinding` objects mapped
to NIST 800-53 Rev 5 controls. Each adapter is a separate optional
extra so you only install what you need.

| Adapter | Extra | Driver | DB versions targeted |
|---|---|---|---|
| PostgreSQL | `[sql-postgres]` | `psycopg[binary]` | 14, 15, 16 |
| MySQL / MariaDB | `[sql-mysql]` | `PyMySQL` | MySQL 8.0+, MariaDB 10.x+ |
| SQLite | `[sql-sqlite]` (empty) | stdlib `sqlite3` | 3.x (stdlib) |
| MS SQL Server | `[sql-mssql]` | `pyodbc` + ODBC Driver 18 | 2017, 2019, 2022, Azure SQL |
| Oracle | `[sql-oracle]` | `oracledb` (thin) | 19c, 21c, 23c, Database Free |

The queries are written for these versions. The adapters are checked against
recorded or authored responses, not against live servers, and every run record
says so in `validation`
([what the field means](api-stability.md#collection-run-record-v014-provisional)).
The repository also has optional tests that run the PostgreSQL adapter
against a `postgres:16-alpine` container.

Or pull all five at once with the umbrella `[sql]` extra.

## Common design

All five collectors follow the v0.7.0 enterprise-grade collector
pattern:

- Typed exception hierarchy (`<Adapter>CollectorError` /
  `<Adapter>ConnectionError` / `<Adapter>QueryError`)
- `CollectionContext` threaded through every emitted finding
- `CollectionManifest` returned by `collect_v2()` for completeness
  attestation
- ECS-structured audit logging via
  `evidentia_core.audit.get_logger()`
- Check of the login's own write rights on first connect
- Explicit `BLIND_SPOTS` list documenting coverage gaps
- Lazy driver imports — adapters load cleanly without their driver
  installed; the actual connection pulls the driver in

### Read-only principal verification

On first connect every adapter reads whether its login holds one of the
rights in this table, and changes nothing to find out. If it does, the
adapter emits an `EVIDENTIA-WRITE-PRIV-DETECTED` finding mapped to **NIST
AC-6 Least Privilege**. The finding names the rights and says how they were
found:

| Adapter | Read from | Triggers |
|---|---|---|
| Postgres | `pg_roles` and the `has_*_privilege` functions, for the login and every role it inherits from or can switch to | `SUPERUSER`, `CREATEROLE`, `CREATEDB` or `REPLICATION`; membership in `pg_write_server_files` or `pg_execute_server_program`; `ADMIN OPTION` on a role; `CREATE` or `TEMPORARY` on the database; `CREATE` on a schema; ownership of a table, view, materialized view or sequence, or a right to change it; `ALTER SYSTEM` on a parameter |
| MySQL | `SHOW GRANTS`, for the login and every role granted to it ([on MariaDB with a condition](#mysql--mariadb)) | a grant that changes data, definitions, accounts or files, such as `INSERT`, `CREATE TEMPORARY TABLES` or `FILE`; an administrative right that changes the server, such as `ROLE_ADMIN`, `SYSTEM_VARIABLES_ADMIN` or `RELOAD` |
| SQLite | `os.access(W_OK)` against the database file | filesystem permits write (collector still uses `file:?mode=ro` URI) |
| MSSQL | `IS_SRVROLEMEMBER('sysadmin')` + `IS_ROLEMEMBER('db_owner')` + `IS_ROLEMEMBER('db_datawriter')` | sysadmin / db_owner / db_datawriter membership |
| Oracle | `session_roles` for `DBA` + `session_privs` for `SYSDBA` + ANY-table grants | DBA role / SYSDBA / ANY-table grants |

No finding in a complete run means that the adapter found none of these
rights. It is no proof that the login cannot write. PostgreSQL and MySQL are
asked down to the single object. SQL Server and Oracle are asked for the broad
roles and privileges in the table only: a login with `INSERT` on one table gets
no finding there. For each server, the blind spot
`EVIDENTIA-<SERVER>-WRITE-ACCESS-SCOPE` [below](#adapter-specific-notes) names
what stays out.

A detected write privilege does **not** abort collection — the
adapter still emits the read-only evidence findings and lets the
operator decide whether the violation blocks acceptance.

If the catalog does not answer, the run is incomplete and its record says
`write privilege: not determined`. The absence of the finding then proves
nothing. A right that another answer proves is still reported.

The same happens on MySQL when the login holds a right that the collector
does not judge and no right to write. `EXECUTE` is the common one: a stored
routine can run with the rights of its owner, so the grant alone does not say
what the login can change. `PROXY` and a right that the collector does not
know are others. The run record names them. Take the right away, or look at
the routines yourself.

Two settings look like an answer and are none:

- `default_transaction_read_only` in PostgreSQL is the default of a
  session. The login can switch it off, so even a superuser can have it
  on. The finding shows the value and does not decide by it.
- `read_only` in MySQL is the mode of the server. It says nothing about
  the grants of the login.

From PostgreSQL 16 on, a role can be granted `WITH INHERIT FALSE, SET FALSE`.
Such a membership gives the login nothing, so the rights of that role do not
count. A login that has the `ADMIN OPTION` can grant itself the rest, and that
option is reported as a right of its own.

PostgreSQL grants `TEMPORARY` on a database to every login. If that is the
only right found, the finding has the severity `low`. Take the right away
with `REVOKE TEMPORARY ON DATABASE app FROM PUBLIC;`. Up to PostgreSQL 14,
every login may also create objects in the schema `public`:
`REVOKE CREATE ON SCHEMA public FROM PUBLIC;`.

#### The test that writes

`--active-write-test` (REST: `"active_write_test": true`) adds a test for
PostgreSQL and MySQL: the collector creates a temporary table and removes
it again. **This writes to the inspected server.** It is off by default,
and the other adapters refuse the option.

The test adds to what the catalog says and does not replace it. A refusal
because the right is missing is an answer. Any other refusal, for example
in a read-only transaction or on a read-only replica, decides nothing and
becomes a warning in the run record.

### Values the login may not read

A query the server refuses is recorded as an error in the
`CollectionManifest`, and the run is then incomplete. A check that
depends on a value nobody could read is `UNKNOWN`, never a pass or a
fail, unless another setting already proves a gap.

Two servers leave rows out instead of refusing the query:

- PostgreSQL does not list a setting that the login may not see. When a
  check decides by that setting, it counts as unread. For any other
  setting the run record has a warning.
- SQL Server returns fewer rows from its catalog views. The collector
  therefore asks first whether the login has `VIEW ANY DEFINITION` and
  `VIEW ANY DATABASE`. Without them the run is incomplete, and a check
  passes or fails only on what the server did show.

### Secret handling

**Connection passwords MUST NOT pass through CLI flags or request
bodies.** Each adapter sources its password from a per-adapter
environment variable on the server / CLI host:

| Adapter | Env var |
|---|---|
| Postgres | `EVIDENTIA_POSTGRES_PASSWORD` |
| MySQL | `EVIDENTIA_MYSQL_PASSWORD` |
| SQLite | (no password — file ACL is the auth boundary) |
| MSSQL | `EVIDENTIA_MSSQL_PASSWORD` |
| Oracle | `EVIDENTIA_ORACLE_PASSWORD` |

The adapter constructors refuse to start if the connection URI's
userinfo contains a password (`user:secret@host`). Override the env
var name via `--password-env` / `password_env` if your deployment
uses different naming.

### CLI surface

```sh
# Postgres
EVIDENTIA_POSTGRES_PASSWORD=$pg_pwd \
  evidentia collect sql --adapter postgres \
  --connection-uri "postgres://reader@db.example.com/app?sslmode=require"

# MySQL
EVIDENTIA_MYSQL_PASSWORD=$my_pwd \
  evidentia collect sql --adapter mysql \
  --connection-uri "mysql://reader@db.example.com:3306/app"

# SQLite — pass the file path as the connection URI
evidentia collect sql --adapter sqlite \
  --connection-uri /var/lib/app/data.db

# MSSQL — also requires Microsoft ODBC Driver 18 at OS level
EVIDENTIA_MSSQL_PASSWORD=$ms_pwd \
  evidentia collect sql --adapter mssql \
  --connection-uri "mssql://reader@db.example.com:1433/app"

# Oracle — uses oracledb thin mode (no Oracle Client install needed)
EVIDENTIA_ORACLE_PASSWORD=$or_pwd \
  evidentia collect sql --adapter oracle \
  --connection-uri "oracle://reader@db.example.com:1521/orcl"
```

### REST surface

Each adapter has a corresponding POST endpoint:

```
POST /api/collectors/sql/postgres/collect
POST /api/collectors/sql/mysql/collect
POST /api/collectors/sql/sqlite/collect
POST /api/collectors/sql/mssql/collect
POST /api/collectors/sql/oracle/collect
```

The operator of the server has to allow each database host first, because the
server signs in there with its own password. SQLite needs no entry. A
certificate or key file in a PostgreSQL URI has to be in
`EVIDENTIA_COLLECTOR_KEY_DIR`. See
[Which hosts the server may contact](wiki/2-guides/run-collectors.md#which-hosts-the-server-may-contact).

```sh
export EVIDENTIA_COLLECTOR_ALLOWED_HOSTS="postgres=db.example.com,mysql=db.example.com"
```

Status of installed adapters + configured env vars (no secrets):

```
GET /api/collectors/status
```

## NIST 800-53 mapping summary

| Control | Postgres | MySQL | SQLite | MSSQL | Oracle |
|---|---|---|---|---|---|
| **AC-2** Account Management | `pg_roles` / `pg_authid` | `mysql.user` | — | `sys.server_principals` | `dba_users` |
| **AC-3** Access Enforcement | `INFORMATION_SCHEMA` privileges + `max_connections` | `INFORMATION_SCHEMA.USER_PRIVILEGES` + `max_connections` | file ACLs (BLIND_SPOT for distributed FS) | `sys.server_permissions` + user-conn limit | `dba_sys_privs` + sessions/processes |
| **AC-6** Least Privilege | privilege grants + the login's own write rights | privilege grants + the login's own write rights | write-priv probe via `os.access(W_OK)` | sysadmin/db_owner/db_datawriter probe + `sys.server_role_members` | DBA role + SYSDBA + ANY-table probe |
| **AU-2** Event Logging | `pg_settings.log_*` + pgaudit | `general_log` + `audit_log_*` plugin | — (BLIND_SPOT EVIDENTIA-SQLITE-NO-AUDIT-LOG) | `sys.server_audits` | `AUDIT_UNIFIED_ENABLED_POLICIES` (12c+) or `audit_trail` |
| **AU-3** Content of Audit Records | `log_line_prefix` | `audit_log_format` | — | server-audit specifications | unified-audit policy definitions |
| **IA-5** Authenticator Management | — (covered via SC-12) | — | — | — | `dba_profiles` PASSWORD resources |
| **SC-12** Cryptographic Key Establishment | `password_encryption` (must be `scram-sha-256`) + TLS settings | `default_authentication_plugin` + `ssl_*` | — | `CONNECTIONPROPERTY('encrypt_option')` | `sqlnet.encryption_server` |
| **SC-28** Protection of Information at Rest | TLS posture + filesystem-level (BLIND_SPOT) | `innodb_*_encryption` + keyring plugin or component | encryption-extension probe (SEE / SQLCipher / WxSQLite3) | `sys.dm_database_encryption_keys` (TDE) | `v$encryption_wallet` + `dba_tablespaces.encrypted` (Advanced Security Option) |
| **SI-7** Software/Firmware/Information Integrity | — | — | `PRAGMA integrity_check` + `PRAGMA foreign_key_check` | — | — |

Each emitted finding carries the relevant `control_ids` plus an
explicit `ControlMapping` with `framework=nist-800-53-rev5`,
relationship (`SUBSET_OF` / `INTERSECTS_WITH` / `RELATED_TO`), and a
per-rule justification string (the rationale for *why* this evidence
maps to this control).

## Adapter-specific notes

### PostgreSQL

- Required principal privileges: `GRANT pg_read_all_settings TO
  evidentia_reader; GRANT pg_read_all_stats TO evidentia_reader;`
  plus connect privilege on the target database.
- Collected evidence: user + role inventory (`pg_roles`,
  `pg_authid`, `pg_auth_members`), privilege grants
  (`INFORMATION_SCHEMA.TABLE_PRIVILEGES` + `pg_class.relacl`), audit
  log status (`pg_settings.log_*`, pgaudit if loaded), encryption
  posture (`pg_settings.ssl_*` for TLS-on-the-wire), crypto
  config (`password_encryption`).
- The audit-log check needs `log_connections` to log who signed in. From
  PostgreSQL 18 on the setting is a list: `authentication`,
  `authorization`, `all` and the old word `on` do that, `receipt` and
  `setup_durations` alone do not.
- BLIND_SPOTS: SC-28 in-rest encryption is filesystem-level
  (LUKS / dm-crypt / RDS storage encryption) and not directly
  queryable; cloud-managed Postgres restricts visibility on a
  subset of `pg_settings`.
- `EVIDENTIA-POSTGRES-WRITE-ACCESS-SCOPE`: the write check looks at the
  connected database only. It leaves out large objects, the ownership of
  functions, types, foreign servers and other kinds of objects, functions
  that run with the rights of their owner, the right to `SET` a parameter in
  the login's own session, and the roles `pg_signal_backend` and
  `pg_checkpoint`.

### MySQL / MariaDB

- Required privileges: `GRANT SELECT ON mysql.user TO 'reader'@'%';`
  + `GRANT SELECT ON information_schema.* TO 'reader'@'%';` plus
  `GRANT PROCESS ON *.* TO 'reader'@'%';` for `SHOW VARIABLES`. On a
  server with table encryption (MySQL 8.0.24 and later) also
  `GRANT SELECT ON performance_schema.keyring_component_status TO
  'reader'@'%';`, which shows a keyring component.
- A login with roles: MySQL shows a login the grants of all its roles.
  MariaDB does so for the default role only. If the login has another role,
  or one that was granted to its role, the write check ends in `not
  determined` unless the login also has `SELECT` on the database `mysql`.
  `SET DEFAULT ROLE auditor FOR 'reader'@'%';` is enough for a single role.
- BLIND_SPOTS:
  - `EVIDENTIA-MYSQL-AUDIT-PLUGIN-COMMUNITY` — Community Edition has
    no built-in audit-log plugin; operators needing AU-2/AU-3
    coverage should run Percona Server / MariaDB / MySQL Enterprise.
  - `EVIDENTIA-MYSQL-MYSQL-CONFIG-FILE-ACCESS` — many security
    settings (`default_authentication_plugin`, ssl_cert paths,
    `plugin_load_add`) are read at server startup from `my.cnf`
    and not exposed via `SHOW VARIABLES`.
  - `EVIDENTIA-MYSQL-CLOUD-MANAGED` — RDS / Aurora / Cloud SQL
    restrict access to certain `SHOW VARIABLES` outputs.
  - `EVIDENTIA-MYSQL-WRITE-ACCESS-SCOPE`: the write check reads grants. It
    does not look into stored routines, and rights that MariaDB grants to
    `PUBLIC` may be missing from the list.

### SQLite

Smallest surface — SQLite has no built-in user system, so the
collector focuses on file + extension-level evidence:

- File ACL probe (UNIX mode bits + uid/gid) — AC-3 evidence
- Read-only enforcement at the SQLite level via `file:?mode=ro` URI. The
  database file never changes. If it is in WAL mode and the collector may
  write to its folder, SQLite itself leaves a `-shm` and an empty `-wal`
  file beside it, as for every other reader
- `os.access(W_OK)` probe for AC-6 write-privilege detection
- `PRAGMA journal_mode` + `synchronous` — durability evidence (SC-28)
- `PRAGMA integrity_check(1)` + `PRAGMA foreign_key_check` — SI-7
- Encryption-extension probe (`PRAGMA cipher_version` /
  `cipher` / `see_version`) — best-effort detection of SEE /
  SQLCipher / WxSQLite3 (SC-28)
- BLIND_SPOTS:
  - `EVIDENTIA-SQLITE-FILE-ACL-MULTI-HOST` — file ACLs are
    meaningful only on single-host deployments; distributed
    filesystems (CephFS, GlusterFS, NFS) require operator-supplied
    out-of-band evidence
  - `EVIDENTIA-SQLITE-NO-AUDIT-LOG` — no audit-log subsystem
  - `EVIDENTIA-SQLITE-ENCRYPTION-EXTENSION-DETECTION` — negative
    cipher-probe results are INCONCLUSIVE; operators with
    non-standard encryption extensions should provide out-of-band
    evidence

### MS SQL Server

- Driver: `pyodbc` + Microsoft ODBC Driver 18 (OS-level install
  required). On Linux:
  ```sh
  curl https://packages.microsoft.com/keys/microsoft.asc | sudo apt-key add -
  sudo apt-get install -y msodbcsql18
  ```
  On Windows the driver ships with SQL Server tooling or as a
  standalone download from Microsoft.
- Required privileges: `GRANT VIEW SERVER STATE TO evidentia_reader;`
  + `GRANT VIEW ANY DEFINITION TO evidentia_reader;` plus
  `db_datareader` membership on each database in scope. The login also
  needs `VIEW ANY DATABASE`, which SQL Server grants to every login
  unless it was revoked.
- Collected evidence: `sys.server_principals` + `sys.database_principals`
  for AC-2 inventory, `sys.server_role_members` for sysadmin
  count, `sys.server_audits` + `is_state_enabled` for AU-2,
  `sys.dm_database_encryption_keys.encryption_state` for TDE
  (state=3 means encrypted), `CONNECTIONPROPERTY` for connection
  encryption posture. The TDE check passes only when every user
  database is in state 3. A database that is still being encrypted or
  decrypted fails it, and during a change of its key or of the key's
  protection the check is `UNKNOWN`.
- BLIND_SPOTS:
  - `EVIDENTIA-MSSQL-EXTENDED-EVENTS` — XE sessions used for
    audit are not enumerated; out-of-band collection required
  - `EVIDENTIA-MSSQL-AZURE-SQL-FEATURE-MATRIX` — Azure SQL Database
    / Managed Instance have reduced T-SQL surface
  - `EVIDENTIA-MSSQL-ALWAYS-ENCRYPTED-COLUMN-VISIBILITY` — column-
    master-key presence reported; per-column protection requires
    out-of-band review
  - `EVIDENTIA-MSSQL-WRITE-ACCESS-SCOPE`: the write check asks for three
    roles. It does not look at other databases, other roles, rights granted
    on the server, a database, a schema or an object, ownership, or
    procedures that run with the rights of their owner. Review
    `sys.database_permissions` and `sys.server_permissions` for the login.

### Oracle Database

- Driver: `oracledb` in thin mode (no Oracle Client install
  required).
- Required privileges: `GRANT SELECT_CATALOG_ROLE TO
  evidentia_reader; GRANT CREATE SESSION TO evidentia_reader;`
- Collected evidence: `dba_users` (AC-2), `dba_role_privs` for DBA
  membership (AC-6), `dba_profiles` PASSWORD resources (IA-5),
  `AUDIT_UNIFIED_ENABLED_POLICIES` (12c+) or `audit_trail`
  parameter for AU-2, `v$encryption_wallet` +
  `dba_tablespaces.encrypted` for TDE (SC-28), `sqlnet.encryption_server`
  for in-transit (SC-12).
- BLIND_SPOTS:
  - `EVIDENTIA-ORACLE-LICENSE-FEATURE` — TDE / Database Vault /
    Audit Vault require separately-licensed components; absence
    may indicate "unlicensed" rather than "misconfigured"
  - `EVIDENTIA-ORACLE-AUDIT-MIXED-MODE` — Unified + Traditional
    audit coexistence requires out-of-band reconciliation
  - `EVIDENTIA-ORACLE-CDB-PDB-CONTEXT` — Multitenant deployments
    need per-PDB collection runs
  - `EVIDENTIA-ORACLE-NETWORK-ENCRYPTION-CLIENT`: `sqlnet.ora` is
    OS-level configuration, and `V$PARAMETER` normally does not show what
    is set there. The SC-12 check is then `UNKNOWN`, with a warning in the
    run record. Keep the server's `sqlnet.ora` as evidence instead.
  - `EVIDENTIA-ORACLE-WRITE-ACCESS-SCOPE`: the write check asks for `DBA`,
    `SYSDBA` and five ANY-table privileges. It does not look at rights on a
    single object, the login's own schema, other system privileges, or
    procedures that run with the rights of their owner. Review
    `dba_tab_privs` and `dba_sys_privs` for the login and its roles.

## Troubleshooting

### `<Adapter>CollectorError: <Adapter> driver is not installed`

Install the corresponding extra:

```sh
pip install "evidentia-collectors[sql-postgres]"
pip install "evidentia-collectors[sql-mysql]"
pip install "evidentia-collectors[sql-mssql]"   # also: sudo apt-get install msodbcsql18
pip install "evidentia-collectors[sql-oracle]"
```

SQLite uses stdlib `sqlite3` — the `[sql-sqlite]` extra is empty
and exists only so you can declare adapter intent consistently.

### `connection_uri must NOT embed a password`

Strip the password from the URI; place it in the corresponding
env var instead. The adapter will refuse to connect with the URI
form `user:secret@host:port/db`.

### `Environment variable 'EVIDENTIA_<ADAPTER>_PASSWORD' not set`

Set the env var on the host or in your CI/CD secret store and
relaunch. Override the variable name with `--password-env <NAME>`
(CLI) or `password_env` (REST request body) if your deployment
uses a different naming convention.

### Postgres: `FATAL: SSL connection is required`

Append `?sslmode=require` to the connection URI.

### MySQL: cloud-managed missing variables

Some `SHOW VARIABLES` outputs are restricted on RDS / Aurora /
Cloud SQL. When a variable cannot be read, the run is incomplete, its
record names the variable, and the check that needs it is `UNKNOWN`.

A variable the server does not have is no error, but it is no evidence
either. MySQL 8.4, for example, no longer has `have_ssl` and
`default_authentication_plugin`. The run record names such a variable
as a warning, and the check uses the variables that answer the same
question: `tls_version` and `require_secure_transport` for TLS,
`authentication_policy` for the password plugin. If the server has none
of them, the check is `UNKNOWN`. The variables of an audit plugin that
is not loaded decide nothing and are left out.

### MySQL: which keyring the server uses

The encryption-at-rest check passes when table encryption is on and a
keyring is loaded. The variable `keyring_file_data` belongs to the
`keyring_file` plugin, which MySQL 8.4 no longer has. A server without
that variable is asked for an active plugin of type `KEYRING` in
`information_schema.PLUGINS`, and if it has none, for a component in
`performance_schema.keyring_component_status`. The finding names the list
that answered. When neither shows a keyring, the check fails. It also
fails when table encryption is off, and then no list is read.

A list that the login may not read makes the run incomplete, and the check
is `UNKNOWN` unless the other list shows a keyring. MariaDB keeps its keys
in plugins that this check does not know, so with encryption on it is
`UNKNOWN` there as well.

### MSSQL: `[Microsoft][ODBC Driver Manager] Data source name not found`

Microsoft ODBC Driver 18 is not installed at OS level. Install per
the link above. Also confirm the driver version with `odbcinst -j`.

### Oracle: `DPY-3001: Native network encryption disabled`

The Oracle thin driver does not yet support Native Network
Encryption — for environments that mandate NNE, use thick mode
(set `oracledb.init_oracle_client(...)` before instantiating the
collector). Document the deviation in your control evidence.

## See also

- [docs/threat-model.md](threat-model.md) — public threat model
  covering the v0.7.7 collector surface
- [docs/enterprise-grade-accepted-findings.md](enterprise-grade-accepted-findings.md) —
  accepted-findings rationale + Open Questions deferred to v0.8.0+
- [docs/release-checklist.md](release-checklist.md) — per-release runbook
- [docs/positioning-and-value.md](positioning-and-value.md) — why
  Evidentia + how the SQL collectors fit the broader narrative
