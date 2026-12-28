# Cloud data warehouse collectors

> v0.7.8 P0 — Databricks + Snowflake adapters. Read-only collectors
> mapping cloud-DW-resident compliance evidence to NIST 800-53
> Rev 5 controls. Companion to v0.7.7's relational-database
> evidence layer.

This guide covers two cloud data-warehouse evidence collectors that
ship in `evidentia-collectors` v0.7.8:

- **Databricks** (`evidentia-collectors[databricks]`) — surfaces
  PAT inventory, cluster compliance, service-principal usage, and
  secret-scope inventory from a Databricks workspace.
- **Snowflake** (`evidentia-collectors[snowflake]`) — surfaces
  login history, user + grant inventory, MFA enforcement, network
  policies, masking + row-access policy inventory, and key-rotation
  status from a Snowflake account.

Both are designed to slot into the existing v0.7.0+ collector
contract: typed exception hierarchy, `CollectionContext` threaded
through every emitted finding, `CollectionManifest` with completeness
attestation, ECS-structured audit logging, explicit `BLIND_SPOTS`
list.

---

## Why both Databricks AND Snowflake?

The two platforms have non-overlapping strengths in regulated
environments:

- **Databricks** dominates ML / AI workloads and ships with built-
  in model lineage as first-class data — useful for NIST SR 11-7
  model-risk evidence (the v0.7.9 financial-services overlay).
- **Snowflake** dominates traditional data-warehouse / SOX-
  compliant data controls — useful for SOX 302/404 IT-general-
  controls evidence.

Most regulated enterprises run both. v0.7.8 ships both adapters
with the same surface contract so a single Evidentia run can
collect from both into one OSCAL Assessment Results document.

---

## Databricks

### Install

```bash
pip install "evidentia-collectors[databricks]"
```

This pulls in `databricks-sdk>=0.30`, the official unified-auth
SDK that wraps the Databricks workspace + account REST APIs.

### Auth modes

The collector forwards to the SDK's unified-auth resolver — no
auth code lives in the collector itself. Operators configure auth
in the environment, never in code:

| Mode | Env vars | Recommended for |
|---|---|---|
| Personal Access Token (PAT) | `DATABRICKS_TOKEN` | dev / CI / one-shot collection |
| OAuth machine-to-machine | `DATABRICKS_CLIENT_ID` + `DATABRICKS_CLIENT_SECRET` | **production** |
| Azure AD service principal | (Azure CLI / Managed Identity) | Azure Databricks production |
| AWS IAM | (boto3 default chain) | AWS Databricks production |
| `.databrickscfg` profile | `DATABRICKS_CONFIG_PROFILE` | local development |

### Required principal privileges

The collector is read-only. The audit principal needs:

- **Workspace API**:
  - `can_use` on the workspace (any user has this)
  - `token_management` permission (or workspace admin) for the
    PAT inventory. Without it Databricks refuses the call, and the
    run is incomplete

### Evidence sources (v0.7.8 P0.1)

| Source | NIST controls | Status |
|---|---|---|
| Personal Access Token inventory | AC-2, AC-2(11), IA-5, IA-5(1), AC-3 | DONE |
| Cluster compliance (runtime version, libraries, init scripts) | CM-2, CM-3, CM-8, SI-2 | DONE |
| Service principal inventory + active/inactive | AC-2, AC-2(3), AC-3 | DONE |
| Secret scope inventory (Databricks-backed vs Key-Vault-backed) | SC-12, IA-5 | DONE |
| Workspace audit logs (Unity Catalog `system.access.audit`) | AU-2, AU-3 | DEFERRED — needs SQL Warehouse plumbing |
| Table + column lineage (`system.access.column_lineage`) | SI-7, SR 11-7 | DEFERRED — needs SQL Warehouse plumbing |
| Workspace network policies (Account API) | SC-7 | DEFERRED — different auth scope |

### CLI

```bash
export DATABRICKS_TOKEN='dapi...'  # or configure OAuth M2M

evidentia collect databricks \
    --workspace-url https://my-workspace.cloud.databricks.com \
    --output databricks-findings.json
```

### REST

```bash
curl -X POST http://localhost:8000/api/collectors/databricks/collect \
    -H "Content-Type: application/json" \
    -d '{"workspace_url": "https://my-workspace.cloud.databricks.com"}'
```

The response is a JSON array of `SecurityFinding` objects, identical
to other Evidentia collectors.

The server accepts the workspace hosts that Databricks documents, such as
`*.cloud.databricks.com` and `*.azuredatabricks.net`. For a custom workspace
URL the operator adds an entry like `databricks=data.example.com` to
`EVIDENTIA_COLLECTOR_ALLOWED_HOSTS`. See
[Which hosts the server may contact](wiki/2-guides/run-collectors.md#which-hosts-the-server-may-contact).

### Programmatic use

```python
from evidentia_collectors.databricks import DatabricksCollector

# DATABRICKS_TOKEN env var is read by the SDK's unified-auth resolver.
with DatabricksCollector(
    host="https://my-workspace.cloud.databricks.com",
) as collector:
    findings, manifest = collector.collect_v2()

if not manifest.is_complete:
    print(f"Incomplete: {manifest.incomplete_reason}")
```

### What makes a run incomplete

| What happened | In the findings | In the manifest |
|---|---|---|
| Databricks refused or broke off one of the four lists | Nothing from that list | An error that names it, and no entry for it in `coverage_counts` |
| A cluster reports no runtime version | The inventory entry only, no "outdated" finding | An error with the number of clusters |
| A service principal does not say whether it is active | The inventory entry reads `active=unknown` | An error with the number of service principals |
| A token has an expiry but no creation time | The inventory entry only, because the lifetime is not known | An error with the number of tokens |
| A secret scope reports no backend type that the SDK knows | The inventory entry only | An error with the number of scopes |

Audit logs, table lineage and network policies are never read. Every
manifest names them in `warnings`, and they do not count as empty.

### Which cluster runtimes count as outdated

A cluster on a Databricks Runtime release without vendor support gets the
finding "runtime is outdated" (SI-2, medium). The collector carries two
lists from the Databricks documentation, as they stood in December 2026:

- The [supported releases](https://docs.databricks.com/aws/en/release-notes/runtime/)
  and the last day of their support: 14.3 (February 1, 2027), 15.4 (August
  19, 2027), 16.4 (May 9, 2028), 17.3 (October 22, 2028), 18 LTS (June 10,
  2029) and 19, which has no last day yet. The clusters API takes 18 LTS
  under two names, `18.x` and `18.3.x`.
- The [releases whose support has ended](https://docs.databricks.com/aws/en/release-notes/runtime/eos):
  15.0 to 15.3, 16.0 to 16.3, 17.0 to 17.2, 18.0 to 18.2 and everything
  before 14.3.

A release on neither list, such as 17.4 or one newer than 19, is not
called outdated. The cluster gets the finding "runtime not determined"
(unknown, low), and a warning in the manifest names it. The same goes for a
runtime name without a release, which the clusters of managed pipelines have
(`dlt:17.3.1-delta-pipelines`).

To add supported runtimes, list their names, or how the names start, in
`DATABRICKS_EXTRA_LTS_RUNTIMES`, for example `20.x,17.2.x-photon`.

### BLIND_SPOTS

The collector ships an explicit `BLIND_SPOTS` list documenting
known coverage gaps. No `evidentia` command writes this list into the
OSCAL Assessment Results, so an auditor sees it only when you hand it
over. [Blind spots in the OSCAL document](#blind-spots-in-the-oscal-document)
shows how to put it into the file.

| ID | Title |
|---|---|
| `EVIDENTIA-DATABRICKS-ACCOUNT-API-VS-WORKSPACE` | Account-API evidence requires separate auth path |
| `EVIDENTIA-DATABRICKS-UC-SYSTEM-TABLES-PERMISSION` | Unity Catalog `system.access.*` requires SQL Warehouse |
| `EVIDENTIA-DATABRICKS-PAT-MANAGEMENT-PERMISSION` | No PAT inventory without `token_management` |
| `EVIDENTIA-DATABRICKS-CLUSTER-TERMINATED-30-DAYS` | Databricks leaves out clusters terminated more than 30 days ago |
| `EVIDENTIA-DATABRICKS-CLUSTER-INIT-SCRIPT-CONTENT` | Init script *path* inventoried; content is not collected |
| `EVIDENTIA-DATABRICKS-NOTEBOOK-CONTENT` | Notebook content is not collected |
| `EVIDENTIA-DATABRICKS-DELTA-LIVE-TABLES-INTERNAL` | Delta Live Tables internals not surfaced |
| `EVIDENTIA-DATABRICKS-CLOUD-PROVIDER-IAM` | Cloud-provider IAM is out of scope |

Read each in full via `python -c
"from evidentia_collectors.databricks import BLIND_SPOTS;
import json; print(json.dumps(BLIND_SPOTS, indent=2))"`.

---

## Snowflake

### Install

```bash
pip install "evidentia-collectors[snowflake]"
```

This pulls in `snowflake-connector-python>=4.8.1,<5`, the official
driver. It contains compiled code, so without a compiler pip needs a
wheel that matches your platform and Python version. Version 4.x has
none for Python 3.15: there the extra installs nothing and the
collector stops with a message that says so. Use Python 3.14 or
earlier.

The collector refuses version 5 and later of the driver on every
Python version, also when another package has installed it. From
version 5 on, the driver looks up the Snowflake host itself, so the
connection could go to an address that Evidentia has not checked (DNS
rebinding). It also refuses versions before 4.8.1, because they have
published security holes. The gravest one lets somebody on the network
path pass for Snowflake (CVE-2026-15925).

### Auth modes

Snowflake auth is more involved than Databricks because Snowflake is
deprecating password authentication. The collector supports:

| Mode | How | Recommended |
|---|---|---|
| Password (env var) | `SNOWFLAKE_PASSWORD` env var; pass `--password-env` to override | dev / interim |
| Key-pair | PEM-encoded RSA private key on disk; pass `--private-key-path`. Public key registered via `ALTER USER ... SET RSA_PUBLIC_KEY = '...'` | **production** |
| OAuth | `token=` kwarg on the constructor (programmatic only) | when you have an external IdP issuing OAuth tokens |
| SSO (`externalbrowser`) | not supported by the CLI — interactive only | n/a |

### Required principal privileges

Recommended hardened audit-principal setup (run once as
`ACCOUNTADMIN`):

```sql
USE ROLE ACCOUNTADMIN;

CREATE ROLE EVIDENTIA_AUDIT_RO;
GRANT IMPORTED PRIVILEGES ON DATABASE SNOWFLAKE
    TO ROLE EVIDENTIA_AUDIT_RO;
GRANT MONITOR USAGE ON ACCOUNT TO ROLE EVIDENTIA_AUDIT_RO;

CREATE WAREHOUSE EVIDENTIA_AUDIT_WH
    WAREHOUSE_SIZE = 'X-SMALL'
    AUTO_SUSPEND = 60
    AUTO_RESUME = TRUE
    INITIALLY_SUSPENDED = TRUE;

GRANT USAGE ON WAREHOUSE EVIDENTIA_AUDIT_WH
    TO ROLE EVIDENTIA_AUDIT_RO;

CREATE USER EVIDENTIA_AUDIT_RO
    PASSWORD = '<env-supplied>'
    DEFAULT_ROLE = EVIDENTIA_AUDIT_RO
    DEFAULT_WAREHOUSE = EVIDENTIA_AUDIT_WH
    MUST_CHANGE_PASSWORD = FALSE;

GRANT ROLE EVIDENTIA_AUDIT_RO TO USER EVIDENTIA_AUDIT_RO;
```

The policy inventory needs no grant per database: the masking and
row-access policies of every database are read from the account-wide
`SNOWFLAKE.ACCOUNT_USAGE` views. Snowflake lists masking policies and
network policies only to a role that holds a privilege on them. The
others stay out of the list without an error.

### Evidence sources (v0.7.8 P0.2)

| Source | NIST controls | Status |
|---|---|---|
| LOGIN_HISTORY (per-user inventory + per-failed-login row) | AC-7, AU-2, AU-3, IR-4 | DONE |
| USERS inventory + MFA enforcement | AC-2, AC-2(3), IA-2(1), IA-2(2) | DONE |
| GRANTS_TO_USERS inventory + privileged-role grants | AC-3, AC-6, AC-6(7) | DONE |
| Network policies (account-level + per-policy inventory) | SC-7, SC-7(5) | DONE |
| Masking + row-access policies (all databases) | AC-3, AC-3(7), SC-28 | DONE |
| Operator-attested key-rotation status | SC-12 | DONE |
| ACCESS_HISTORY (data lineage) | SI-7, SR 11-7 | DEFERRED — large rowcount; pagination + sampling design needed |
| Failed-login spike detection (24h sliding window) | AC-7, IR-4 | DEFERRED — alert-rule heuristic, separate from inventory |

### CLI

```bash
# Password auth (interim; Snowflake is deprecating this).
export SNOWFLAKE_PASSWORD='your-snowflake-password'

evidentia collect snowflake \
    --account acme-prod \
    --user EVIDENTIA_AUDIT_RO \
    --password-env SNOWFLAKE_PASSWORD \
    --warehouse EVIDENTIA_AUDIT_WH \
    --role EVIDENTIA_AUDIT_RO \
    --login-history-window-days 90 \
    --output snowflake-findings.json
```

Or with key-pair auth (preferred for production):

```bash
evidentia collect snowflake \
    --account acme-prod \
    --user EVIDENTIA_AUDIT_RO \
    --private-key-path /etc/evidentia/snowflake_audit_rsa_key.p8 \
    --warehouse EVIDENTIA_AUDIT_WH \
    --output snowflake-findings.json
```

When `--private-key-path` is set, `--password-env` is ignored.

### REST

```bash
curl -X POST http://localhost:8000/api/collectors/snowflake/collect \
    -H "Content-Type: application/json" \
    -d '{
        "account": "acme-prod",
        "user": "EVIDENTIA_AUDIT_RO",
        "password_env": "SNOWFLAKE_PASSWORD",
        "warehouse": "EVIDENTIA_AUDIT_WH",
        "login_history_window_days": 90
    }'
```

The password VALUE never flows through the request body, only the
env-var name. The API server reads the password server-side from the
named env var.

For key-pair auth, the operator puts the key file into a folder and names it
with `EVIDENTIA_COLLECTOR_KEY_DIR`. A request can then name a file in that
folder with `private_key_path`, and no other file of the server.

### Programmatic use

```python
import os
from evidentia_collectors.snowflake import SnowflakeCollector

with SnowflakeCollector(
    account="acme-prod",
    user="EVIDENTIA_AUDIT_RO",
    password=os.environ["SNOWFLAKE_PASSWORD"],
    warehouse="EVIDENTIA_AUDIT_WH",
    role="EVIDENTIA_AUDIT_RO",
    login_history_window_days=90,
) as collector:
    findings, manifest = collector.collect_v2()

if not manifest.is_complete:
    print(f"Incomplete: {manifest.incomplete_reason}")
```

### What makes a run incomplete

| What happened | In the findings | In the manifest |
|---|---|---|
| `HAS_PASSWORD`, `HAS_MFA`, `HAS_RSA_PUBLIC_KEY` or `DISABLED` is NULL for a user | The value reads "unknown". If the MFA or disabled state depends on it, an UNKNOWN finding (`mfa-not-determined:USER`, `user-disabled-not-determined:USER`) says so | An error with the number of users |
| The login history holds more events than `login_history_max_rows` (10,000 by default) | The newest events only, and each user's count says that | `truncated`, with `login_history_max_rows` in `truncated_by` |
| A policy query or the account's `NETWORK_POLICY` parameter could not be read | An UNKNOWN finding instead of "none configured" | An error that names the query |
| A network policy is in effect, but the role can list none | An UNKNOWN finding for the inventory | An error that names the policy |

Service users (`TYPE` is `SERVICE` or `SERVICE_AGENT`) cannot have a
password or enroll in MFA, and Snowflake leaves those columns NULL for
them. They read "not applicable" and do not make the run incomplete.

### BLIND_SPOTS

| ID | Title |
|---|---|
| `EVIDENTIA-SNOWFLAKE-ACCOUNT-USAGE-LATENCY` | `account_usage` views lag the account by up to 2 hours |
| `EVIDENTIA-SNOWFLAKE-PRIVATE-PREVIEW-FEATURES` | Private-preview features not surfaced |
| `EVIDENTIA-SNOWFLAKE-CROSS-ACCOUNT-REPLICATION` | Cross-account replication targets not enumerated |
| `EVIDENTIA-SNOWFLAKE-POLICY-VISIBILITY` | Policies are listed only where the role may see them |
| `EVIDENTIA-SNOWFLAKE-PASSWORD-AUTH-DEPRECATION` | Password authentication is being deprecated |
| `EVIDENTIA-SNOWFLAKE-ENCRYPTION-PLATFORM-MANAGED` | Account-level encryption keys are platform-managed; cadence is operator-attested |
| `EVIDENTIA-SNOWFLAKE-LEGACY-ACCOUNT-LOGIN-HISTORY` | LOGIN_HISTORY reaches back one year |

---

## End-to-end pattern: cloud-DW evidence → gap analysis → BI dashboard

The intended workflow connecting v0.7.8's two halves:

1. **Collect**: run `evidentia collect databricks` and/or
   `evidentia collect snowflake` to gather raw findings.
2. **Analyze the gaps**: the gap analysis reads your control inventory,
   not the findings. Bring the status of each control in
   `my-controls.yaml` in line with what the findings show, then run:

   ```bash
   evidentia gap analyze \
       --inventory my-controls.yaml \
       --frameworks nist-800-53-rev5-moderate \
       --output gap-report.json
   ```

   To keep the findings with the result as evidence, write a second
   file in the OSCAL format. It embeds each finding with a SHA-256
   digest and links it from the observations on the same control:

   ```bash
   evidentia gap analyze \
       --inventory my-controls.yaml \
       --frameworks nist-800-53-rev5-moderate \
       --format oscal-ar \
       --findings databricks-findings.json \
       --output assessment-results.json
   ```

3. **Publish to BI**: push the JSON gap report from step 2 (and
   optionally a risk register) to Tableau or Power BI:

   ```bash
   evidentia integrations tableau publish \
       --gaps gap-report.json \
       --server-url https://your-tableau-cloud.online.tableau.com \
       --site-id compliance-team

   evidentia integrations powerbi publish \
       --gaps gap-report.json \
       --workspace-id <uuid> \
       --tenant-id <uuid> \
       --client-id <uuid>
   ```

4. **Dashboard**: open the published data sources in Tableau or
   Power BI and build refreshable compliance dashboards.

See [bi-integrations.md](bi-integrations.md) for the BI side of the
workflow.

---

## Operator notes — running both adapters in one collection run

Both collectors emit findings tagged with `source_system="databricks"`
or `source_system="snowflake"` plus full `CollectionContext`
provenance. To run both in a single audit cycle and produce a
combined OSCAL Assessment Results document:

```python
import os
from evidentia_collectors.databricks import DatabricksCollector
from evidentia_collectors.snowflake import SnowflakeCollector
from evidentia_core.gap_analyzer import GapAnalyzer, export_report, load_inventory

all_findings = []
all_manifests = []

with DatabricksCollector(
    host=os.environ["DATABRICKS_WORKSPACE_URL"],
) as dbx:
    f, m = dbx.collect_v2()
    all_findings.extend(f)
    all_manifests.append(m)

with SnowflakeCollector(
    account=os.environ["SNOWFLAKE_ACCOUNT"],
    user=os.environ["SNOWFLAKE_USER"],
    password=os.environ["SNOWFLAKE_PASSWORD"],
) as sf:
    f, m = sf.collect_v2()
    all_findings.extend(f)
    all_manifests.append(m)

report = GapAnalyzer().analyze(
    load_inventory("my-controls.yaml"),
    ["nist-800-53-rev5-moderate"],
)
export_report(
    report,
    "assessment-results.json",
    format="oscal-ar",
    findings=all_findings,
    collection_manifests=all_manifests,
)
```

The document embeds both manifests next to the findings and says for each
platform whether its run was complete. If one was not, the whole result reads
`incomplete` and names the run and the reason. See
[Whether the evidence is complete](wiki/2-guides/run-gap-analysis.md#whether-the-evidence-is-complete).

### Blind spots in the OSCAL document

Neither the `evidentia` command nor `export_report()` adds the
`BLIND_SPOTS` lists. To put them into the file, build the document with
`gap_report_to_oscal_ar()` in place of the `export_report()` call above:

```python
import json
from pathlib import Path

from evidentia_collectors.databricks import BLIND_SPOTS as DATABRICKS_BLIND_SPOTS
from evidentia_collectors.snowflake import BLIND_SPOTS as SNOWFLAKE_BLIND_SPOTS
from evidentia_core.oscal import gap_report_to_oscal_ar

document = gap_report_to_oscal_ar(
    report,
    findings=all_findings,
    collection_manifests=all_manifests,
    blind_spots=[*DATABRICKS_BLIND_SPOTS, *SNOWFLAKE_BLIND_SPOTS],
)
Path("assessment-results.json").write_text(json.dumps(document, indent=2), encoding="utf-8")
```

Each entry becomes a back-matter resource of its own with a
`blind-spot-id` property. These resources carry no digest, so
`evidentia oscal verify` alone does not notice a change to them. A
signature over the file does: call
`sign_oscal_file("assessment-results.json", key_path=...)`, also from
`evidentia_core.oscal`, and check it with
`evidentia oscal verify assessment-results.json --verify-key PUBLIC_KEY --require-signature`.

---

## Future work (v0.7.9+)

- **Databricks**: SQL-Warehouse plumbing for Unity Catalog system
  tables (audit logs, lineage). Account-API auth path for network
  policies. Notebook content collection (operator-driven).
- **Snowflake**: ACCESS_HISTORY lineage with pagination + sampling.
  Failed-login spike heuristic (24h sliding window). External
  table + sharing inventory.

Both will be additive — they slot into the existing collector
classes without breaking the v0.7.8 surface contract.
