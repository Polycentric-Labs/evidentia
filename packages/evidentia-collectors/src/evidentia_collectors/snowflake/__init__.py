"""Snowflake evidence collector for Evidentia (v0.7.8 P0.2).

Read-only collector that surfaces compliance-relevant evidence from a
Snowflake account: login history (AC-7, AU-2), user + grant inventory
(AC-2, AC-3, AC-6), masking + row-access policy inventory
(AC-3, SC-28), MFA enforcement (IA-2), network policies (SC-7), and
operator-attested key-rotation status (SC-12).

Public surface::

    from evidentia_collectors.snowflake import SnowflakeCollector

    collector = SnowflakeCollector(
        account="acme-prod",
        user="EVIDENTIA_AUDIT_RO",
        # Password sourced from SNOWFLAKE_PASSWORD env var; pass
        # ``password=...`` explicitly only when bypassing the CLI's
        # env-var injection layer.
    )
    findings, manifest = collector.collect_v2()

Or via context manager (recommended; releases the connection cleanly)::

    with SnowflakeCollector(account="...", user="...") as c:
        findings, manifest = c.collect_v2()

Credentials per `~/.claude/CLAUDE.md` secret-handling protocol:

- The collector NEVER takes a plaintext password in code at the CLI
  surface. The CLI surface (``evidentia collect snowflake``) reads
  the password from the env var named via ``--password-env`` (default
  ``SNOWFLAKE_PASSWORD``) and forwards it to the constructor.
- Programmatic callers pass ``password=os.environ[...]`` themselves;
  never embed the secret in code.
- Production deployments SHOULD use **key-pair authentication**
  rather than passwords. Snowflake is deprecating password auth.
  The collector accepts a ``private_key_path`` kwarg as a forward-
  compatible alternative — set the public key via
  ``ALTER USER <user> SET RSA_PUBLIC_KEY = '<base64>'``.

Required principal privileges:

- ``USAGE`` on the ``SNOWFLAKE`` shared database (the database
  Snowflake automatically provides for ``account_usage`` +
  ``information_schema`` views — typically all roles have this).
- ``IMPORTED PRIVILEGES`` on ``SNOWFLAKE`` (granted to ACCOUNTADMIN
  by default; consider granting to a dedicated audit role).
- ``MONITOR USAGE`` on the account (or ACCOUNTADMIN role) — required
  for ``account_usage`` views to return data instead of empty
  result sets.
- Snowflake lists masking policies and network policies only to a
  role that holds a privilege on them. The collector cannot see the
  others, and the run record says so when a list comes back empty.

The recommended hardened setup is::

    -- Run as ACCOUNTADMIN once at onboarding:
    USE ROLE ACCOUNTADMIN;
    CREATE ROLE EVIDENTIA_AUDIT_RO;
    GRANT IMPORTED PRIVILEGES ON DATABASE SNOWFLAKE
        TO ROLE EVIDENTIA_AUDIT_RO;
    GRANT MONITOR USAGE ON ACCOUNT TO ROLE EVIDENTIA_AUDIT_RO;
    CREATE USER EVIDENTIA_AUDIT_RO
        PASSWORD = '<env-supplied>'
        DEFAULT_ROLE = EVIDENTIA_AUDIT_RO
        DEFAULT_WAREHOUSE = EVIDENTIA_AUDIT_WH;

Driver: ``snowflake-connector-python>=3.10,<5``, which supports Python
3.14 and earlier. Install via the ``[snowflake]`` extra::

    pip install "evidentia-collectors[snowflake]"

Auth modes supported (per the snowflake-connector-python driver):

- Password (``password=`` kwarg sourced from env var by CLI)
- Key-pair (``private_key_path=`` kwarg; preferred for prod)
- OAuth (``token=`` kwarg with externally-issued OAuth token)
- SSO (``authenticator='externalbrowser'``; interactive only —
  not recommended for unattended collection)

The collector does NOT support MFA-prompt auth (interactive flow)
— it's designed for unattended scheduled collection.

What a run could not read is in the manifest: a query that failed, a
login history cut by ``login_history_max_rows``, a user flag that
Snowflake leaves NULL. ``manifest.is_complete`` is then False and
``manifest.incomplete_reason`` says why, so check it before relying on
the findings.

Note on `account_usage` view latency: the views read here can be up to
2 hours behind the account. For incident-response use, supplement with
`INFORMATION_SCHEMA` equivalents (real-time but only the last 7 days).
"""

from evidentia_collectors.snowflake.collector import (
    BLIND_SPOTS,
    COLLECTOR_ID,
    SnowflakeAuthError,
    SnowflakeCollector,
    SnowflakeCollectorError,
    SnowflakePermissionError,
    SnowflakeQueryError,
)

__all__ = [
    "BLIND_SPOTS",
    "COLLECTOR_ID",
    "SnowflakeAuthError",
    "SnowflakeCollector",
    "SnowflakeCollectorError",
    "SnowflakePermissionError",
    "SnowflakeQueryError",
]
