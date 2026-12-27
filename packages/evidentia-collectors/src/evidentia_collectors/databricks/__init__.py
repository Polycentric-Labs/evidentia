"""Databricks evidence collector for Evidentia (v0.7.8 P0.1).

Read-only collector that surfaces compliance-relevant evidence from a
Databricks workspace: Personal Access Token (PAT) inventory (AC-2 /
IA-5), cluster compliance (CM-2 / CM-3 / SI-2), service-principal usage
(AC-2 / AC-3), and secret-scope inventory (SC-12).

Workspace audit logs, table lineage and network policies are not read.
Every manifest says so in a warning.

Public surface::

    from evidentia_collectors.databricks import DatabricksCollector

    collector = DatabricksCollector(
        host="https://my-workspace.cloud.databricks.com",
        # Token sourced from DATABRICKS_TOKEN env var by the SDK
        # itself; pass token=os.environ[...] explicitly only when
        # bypassing the SDK's unified-auth layer.
    )
    findings, manifest = collector.collect_v2()

Or via context manager (recommended; releases the SDK client cleanly)::

    with DatabricksCollector(host="...") as c:
        findings, manifest = c.collect_v2()

A list that Databricks refuses does not stop the run. The manifest then
says ``is_complete=False`` and ``incomplete_reason`` names the list, so
check it before relying on the findings.

Credentials per `~/.claude/CLAUDE.md` secret-handling protocol:

- The collector NEVER takes a token in code. The Databricks SDK's
  unified-auth resolver reads from the standard Databricks
  environment variables (``DATABRICKS_TOKEN``, ``DATABRICKS_HOST``,
  Azure AD config, AWS IAM credentials, etc.) — operators configure
  auth in the environment, not in code.
- For PAT auth specifically: set ``DATABRICKS_TOKEN`` to a PAT
  scoped to the principal that the collector runs as.

Required principal privileges:

- Workspace API:
  - ``can_use`` on the workspace itself (any user has this)
  - ``token_management`` permission (or workspace admin) to read
    the token inventory; without it Databricks refuses the call, and
    the run is incomplete

Driver: ``databricks-sdk>=0.30``. Install via the ``[databricks]``
extra::

    pip install evidentia-collectors[databricks]

Auth modes supported (per the Databricks SDK's unified-auth resolver):

- Personal Access Token (``DATABRICKS_TOKEN`` env var)
- Azure Active Directory service principal
- AWS IAM (when the workspace is on AWS)
- OAuth machine-to-machine (``DATABRICKS_CLIENT_ID`` +
  ``DATABRICKS_CLIENT_SECRET`` env vars)
- ``.databrickscfg`` profile file (``~/.databrickscfg``, profile
  selected via ``DATABRICKS_CONFIG_PROFILE``)

The collector forwards to the SDK's resolver — no auth code lives
in this module.
"""

from evidentia_collectors.databricks.collector import (
    BLIND_SPOTS,
    COLLECTOR_ID,
    DatabricksAuthError,
    DatabricksCollector,
    DatabricksCollectorError,
    DatabricksPermissionError,
)

__all__ = [
    "BLIND_SPOTS",
    "COLLECTOR_ID",
    "DatabricksAuthError",
    "DatabricksCollector",
    "DatabricksCollectorError",
    "DatabricksPermissionError",
]
