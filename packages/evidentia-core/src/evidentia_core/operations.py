"""Every command and every REST operation, the role each of them needs and its audit events.

This table is the only place where the command line takes its roles from:
``evidentia.cli._operations`` puts the check in front of each command. The REST
routes carry a gate of their own, and the tests compare those with this table,
so a command and its route cannot drift apart.

The rule behind the roles:

- ``admin`` deletes records and changes settings that decide what others may do;
- ``write`` creates or changes a record, sends something to an outside system,
  or spends money at a model provider;
- ``read`` collects, computes and shows. A file that the command writes where the
  caller asked for it changes no record.

Three commands are ``read`` and ask for ``write`` themselves when an option makes
them do more: they store a result, or they publish a signature. The table has a
comment at each of them.

An operation has audit events if it does more than show something: it changes
or deletes a record, sends one to an outside system, writes a signed or
official document, or checks one. :mod:`evidentia_core.audit.operation` makes
sure that one of these events says how each run ended.

A new command or route needs a row here. Until it has one, only an
administrator may run the command, and the tests fail.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Literal

from evidentia_core.audit.events import EventAction as Event

Action = Literal["read", "write", "admin"]


@dataclass(frozen=True, slots=True)
class Operation:
    """One thing that Evidentia does, on the command line, over REST or both."""

    action: Action | None
    """What the role policy is asked, or ``None`` for an operation that is open to everybody."""

    command: str | None = None
    """The full command without the leading ``evidentia``."""

    routes: tuple[str, ...] = ()
    """The REST operations that do the same, each as ``"METHOD /path"``."""

    open_because: str = ""
    """Why the operation asks for no role. Set if and only if ``action`` is ``None``."""

    events: tuple[Event, ...] = ()
    """The audit events that the operation can end with. The first one is the usual one."""

    failure: Event | None = None
    """The event for a run that did not work out, if that is another one than the first of ``events``."""


def _read(command: str | None, *routes: str, events: tuple[Event, ...] = ()) -> Operation:
    return Operation("read", command, routes, events=events)


def _write(
    command: str | None, *routes: str, events: tuple[Event, ...] = (), failure: Event | None = None
) -> Operation:
    return Operation("write", command, routes, events=events, failure=failure)


def _admin(command: str | None, *routes: str, events: tuple[Event, ...] = ()) -> Operation:
    return Operation("admin", command, routes, events=events)


def _open(command: str | None, *routes: str, because: str) -> Operation:
    return Operation(None, command, routes, because)


OPERATIONS: tuple[Operation, ...] = (
    # ── The installation itself ──
    _open("serve", because="The server asks the policy about every request, whoever started it."),
    _open("version", "GET /api/version", because="It shows the version and no data. Probes read it."),
    _open("doctor", because="It examines the installation, which has to work before a policy does."),
    _open("mcp doctor", because="It examines the installation of the MCP server and shows no data."),
    _open(None, "GET /api/health", because="Load balancers and orchestrators probe it without a credential."),
    _read(None, "GET /api/doctor"),
    _read(None, "POST /api/doctor/check-air-gap"),
    _read(None, "GET /api/llm-status"),
    _read(None, "GET /api/metrics"),
    _read(None, "GET /api/config"),
    _admin(None, "PUT /api/config", events=(Event.CONFIG_UPDATED,)),
    _write("init", "POST /api/init/commit", events=(Event.PROJECT_INITIALIZED,)),
    _read(None, "POST /api/init/wizard"),
    # ── MCP ──
    # Its tools read and compute, and none of them stores anything.
    _read("mcp serve"),
    # Rewrites the file that says which client may call which tool.
    _admin("mcp cimd-migrate", events=(Event.AI_MCP_REGISTRY_MIGRATED,)),
    # ── Catalogs ──
    _read("catalog list", "GET /api/frameworks"),
    _read("catalog show", "GET /api/frameworks/{framework_id}"),
    _read(None, "GET /api/frameworks/{framework_id}/controls/{control_id}"),
    _read(None, "GET /api/frameworks/{framework_id}/native-source"),
    _read("catalog crosswalk", "GET /api/catalog/crosswalk"),
    _read("catalog where", "GET /api/catalog/where"),
    _read("catalog license-info", "GET /api/catalog/license-info/{framework_id}"),
    _write(
        "catalog import",
        "POST /api/catalog/import",
        "POST /api/catalog/import-native",
        events=(Event.CATALOG_IMPORTED,),
    ),
    _admin("catalog remove", "DELETE /api/catalog/{framework_id}", events=(Event.CATALOG_REMOVED,)),
    # ── Gap analysis and risk ──
    _write("gap analyze", "POST /api/gap/analyze", events=(Event.GAP_ANALYZED,)),
    _read("gap diff", "POST /api/gap/diff"),
    _read(None, "GET /api/gap/reports"),
    _read(None, "GET /api/gap/reports/{key}"),
    _read(None, "POST /api/gap/export", events=(Event.GAP_REPORT_EXPORTED,)),
    _write("risk generate", "POST /api/risk/generate", events=(Event.AI_RISK_BATCH_COMPLETED,)),
    _read("risk quantify", "POST /api/risk/quantify"),
    _write(
        "explain control",
        "POST /api/explain/{framework}/{control_id:path}",
        events=(Event.AI_EXPLAIN_GENERATED, Event.AI_EXPLAIN_CACHE_HIT),
        failure=Event.AI_EXPLAIN_FAILED,
    ),
    _admin("explain cache clear", events=(Event.AI_EXPLAIN_CACHE_CLEARED,)),
    _read("explain cache where"),
    # Asks for "write" itself when it signs, because the signature goes to Sigstore.
    _read("eval stub-smoke", events=(Event.AI_EVAL_COMPLETED,)),
    # Calls the model provider, like risk generate.
    _write("eval risk-determinism", events=(Event.AI_EVAL_COMPLETED,)),
    _read("eval verify", events=(Event.VERIFY_COMPLETED,)),
    # ── Collectors ──
    _read("collect aws", "POST /api/collectors/aws/collect"),
    _read("collect github", "POST /api/collectors/github/collect"),
    _read("collect okta", "POST /api/collectors/okta/collect"),
    _read("collect google-workspace", "POST /api/collectors/google-workspace/collect"),
    _read("collect entra-m365", "POST /api/collectors/entra-m365/collect"),
    _read(
        "collect sql",
        "POST /api/collectors/sql/mssql/collect",
        "POST /api/collectors/sql/mysql/collect",
        "POST /api/collectors/sql/oracle/collect",
        "POST /api/collectors/sql/postgres/collect",
        "POST /api/collectors/sql/sqlite/collect",
    ),
    _read("collect databricks", "POST /api/collectors/databricks/collect"),
    _read("collect snowflake", "POST /api/collectors/snowflake/collect"),
    _read("collect vanta", "POST /api/collectors/vanta/collect"),
    _read("collect drata", "POST /api/collectors/drata/collect"),
    _read("collect bitsight", "POST /api/collectors/bitsight/collect"),
    _read("collect securityscorecard", "POST /api/collectors/securityscorecard/collect"),
    _read("collect ocsf", "POST /api/collectors/ocsf/collect"),
    _read("collect convert", "POST /api/collectors/convert"),
    # These two can put the scan into the evidence store.
    _write("collect nessus", "POST /api/collectors/nessus/collect", events=(Event.EVIDENCE_VERSION_PERSISTED,)),
    _write("collect greenbone", "POST /api/collectors/greenbone/collect", events=(Event.EVIDENCE_VERSION_PERSISTED,)),
    _read("collect retention", "POST /api/collectors/retention/collect"),
    _read("collect enterprise-retention", "POST /api/collectors/enterprise-retention/collect"),
    _read("collect registry", "POST /api/collectors/registry"),
    _read("collect incident-clock", "POST /api/collectors/incident-clock"),
    _read("collect scap", "POST /api/collectors/scap/collect"),
    # Asks for "write" itself when the caller wants the result stored.
    _read("collect release-cadence", "POST /api/collect/release-cadence", events=(Event.EVIDENCE_VERSION_PERSISTED,)),
    _read(None, "GET /api/collectors/status"),
    # ── Integrations ──
    _read("integrations jira test", "GET /api/integrations/jira/status"),
    _read("integrations jira status-map", "GET /api/integrations/jira/status-map"),
    _write(
        "integrations jira push",
        "POST /api/integrations/jira/push/{report_key}",
        events=(Event.INTEGRATIONS_JIRA_PUSH,),
    ),
    _write(
        "integrations jira sync",
        "POST /api/integrations/jira/sync/{report_key}",
        events=(Event.INTEGRATIONS_JIRA_SYNC,),
    ),
    _read("integrations servicenow test", "GET /api/integrations/servicenow/status"),
    _write(
        "integrations servicenow push",
        "POST /api/integrations/servicenow/push/{report_key}",
        events=(Event.INTEGRATIONS_SERVICENOW_PUSH,),
    ),
    _write(
        "integrations tableau publish",
        "POST /api/integrations/tableau/publish/{report_key}",
        events=(Event.INTEGRATIONS_TABLEAU_PUBLISH,),
    ),
    _write(
        "integrations powerbi publish",
        "POST /api/integrations/powerbi/publish/{report_key}",
        events=(Event.INTEGRATIONS_POWERBI_PUBLISH,),
    ),
    # ── Documents ──
    _read("oscal verify", "POST /api/oscal/verify", events=(Event.VERIFY_COMPLETED,)),
    # Asks for "write" itself with --sign-with-sigstore, which the route does not have.
    _read("traceability emit", "POST /api/traceability/emit", events=(Event.TRACEABILITY_EMITTED,)),
    # ── Vendors ──
    _read("tprm concentration-report", "GET /api/tprm/concentration"),
    _write("tprm vendor add", "POST /api/tprm/vendors", events=(Event.TPRM_VENDOR_CREATED,)),
    _read("tprm vendor list", "GET /api/tprm/vendors"),
    _read("tprm vendor show", "GET /api/tprm/vendors/{vendor_id}"),
    _write("tprm vendor edit", "PUT /api/tprm/vendors/{vendor_id}", events=(Event.TPRM_VENDOR_UPDATED,)),
    _admin("tprm vendor delete", "DELETE /api/tprm/vendors/{vendor_id}", events=(Event.TPRM_VENDOR_DELETED,)),
    _read(None, "GET /api/tprm/vendors/{vendor_id}/next-review-due"),
    _read("tprm dd-questionnaire generate", "POST /api/tprm/vendors/{vendor_id}/dd-questionnaire"),
    _read("tprm dd-questionnaire ingest", "POST /api/tprm/vendors/{vendor_id}/dd-questionnaire/ingest"),
    # ── Models ──
    _write("model-risk model add", "POST /api/model-risk/models", events=(Event.MODEL_RISK_MODEL_CREATED,)),
    _read("model-risk model list", "GET /api/model-risk/models"),
    _read("model-risk model show", "GET /api/model-risk/models/{model_id}"),
    _write("model-risk model edit", "PUT /api/model-risk/models/{model_id}", events=(Event.MODEL_RISK_MODEL_UPDATED,)),
    _admin(
        "model-risk model delete", "DELETE /api/model-risk/models/{model_id}", events=(Event.MODEL_RISK_MODEL_DELETED,)
    ),
    _read(None, "GET /api/model-risk/models/{model_id}/next-validation-due"),
    _read(
        "model-risk doc generate",
        "GET /api/model-risk/models/{model_id}/documentation",
        events=(Event.MODEL_RISK_DOCUMENT_EXPORTED,),
    ),
    _read(
        "model-risk validation-report generate",
        "GET /api/model-risk/models/{model_id}/validation-report",
        events=(Event.MODEL_RISK_DOCUMENT_EXPORTED,),
    ),
    # ── Governance ──
    _read("governance lines-report", "POST /api/governance/lines-report"),
    _write("governance challenge add", "POST /api/governance/challenges", events=(Event.GOVERNANCE_CHALLENGE_CREATED,)),
    _read("governance challenge list", "GET /api/governance/challenges"),
    _read("governance challenge show", "GET /api/governance/challenges/{challenge_id}"),
    _write("governance metrics add", "POST /api/governance/metrics", events=(Event.GOVERNANCE_METRIC_CREATED,)),
    _write(
        "governance metrics observe",
        "POST /api/governance/metrics/{metric_id}/observations",
        events=(Event.GOVERNANCE_METRIC_OBSERVED,),
    ),
    _read("governance metrics list", "GET /api/governance/metrics"),
    _read("governance metrics show", "GET /api/governance/metrics/{metric_id}"),
    _read("governance metrics report", "GET /api/governance/metrics/report"),
    _admin(
        "governance metrics delete",
        "DELETE /api/governance/metrics/{metric_id}",
        events=(Event.GOVERNANCE_METRIC_DELETED,),
    ),
    _write("governance workflow run", "POST /api/governance/workflows", events=(Event.GOVERNANCE_WORKFLOW_RUN,)),
    _write(
        "governance workflow advance",
        "POST /api/governance/workflows/{workflow_id}/advance",
        events=(Event.GOVERNANCE_WORKFLOW_ADVANCED,),
    ),
    _read("governance workflow status", "GET /api/governance/workflows/{workflow_id}"),
    _read("governance workflow list", "GET /api/governance/workflows"),
    _read("governance workflow log", "GET /api/governance/workflows/{workflow_id}/log"),
    _admin(
        "governance workflow delete",
        "DELETE /api/governance/workflows/{workflow_id}",
        events=(Event.GOVERNANCE_WORKFLOW_DELETED,),
    ),
    # ── Retention ──
    _write("retention set", "POST /api/retention", events=(Event.RETENTION_RECORD_PUT,)),
    _read("retention list", "GET /api/retention"),
    _read("retention show", "GET /api/retention/{retention_id}"),
    _read("retention report", "GET /api/retention/report"),
    _write("retention extend", "POST /api/retention/{retention_id}/extend", events=(Event.RETENTION_RECORD_EXTENDED,)),
    _write(
        "retention transition",
        "POST /api/retention/{retention_id}/transition",
        events=(Event.RETENTION_LIFECYCLE_TRANSITIONED,),
    ),
    _admin("retention delete", "DELETE /api/retention/{retention_id}", events=(Event.RETENTION_METADATA_DELETED,)),
    # ── POA&M ──
    _write("poam create", "POST /api/poam/items", events=(Event.POAM_CREATED, Event.POAM_UPDATED)),
    _read("poam list", "GET /api/poam/items"),
    _read("poam show", "GET /api/poam/items/{poam_id}"),
    _write("poam update", "PUT /api/poam/items/{poam_id}", events=(Event.POAM_UPDATED,)),
    _admin("poam delete", "DELETE /api/poam/items/{poam_id}", events=(Event.POAM_DELETED,)),
    _read("poam calendar", "GET /api/poam/calendar"),
    _write("poam milestone add", "POST /api/poam/items/{poam_id}/milestones", events=(Event.POAM_UPDATED,)),
    _write(
        "poam milestone update",
        "PATCH /api/poam/items/{poam_id}/milestones/{milestone_id}",
        events=(Event.POAM_UPDATED, Event.POAM_MILESTONE_REACHED, Event.POAM_VERIFIED, Event.POAM_OVERDUE),
    ),
    # ── Continuous monitoring ──
    _read("conmon list", "GET /api/conmon/cadences"),
    _read(None, "GET /api/conmon/cadences/{slug}"),
    _read("conmon next", "POST /api/conmon/next"),
    _read("conmon check", "POST /api/conmon/check"),
    _read("conmon health", "POST /api/conmon/health"),
    # Sends alerts to outside systems.
    _write("conmon watch", events=(Event.CONMON_DAEMON_STOPPED,)),
    _read(None, "GET /api/conmon/daemon-status"),
    _read(None, "GET /api/conmon/daemon-history"),
    _read("conmon dedup-list", "GET /api/conmon/dedup-list"),
    _write("conmon mark-completed", "POST /api/conmon/mark-completed", events=(Event.CONMON_CYCLE_MARKED_COMPLETED,)),
    _read("conmon ksi", events=(Event.CONMON_KSI_EMITTED,)),
    _read("conmon series", "POST /api/conmon/series", events=(Event.CONMON_SERIES_EVALUATED,)),
    _read("conmon release-series", "POST /api/conmon/release-series", events=(Event.CONMON_RELEASE_SERIES_EVALUATED,)),
    # ── AI governance ──
    _read("ai-gov classify", "POST /api/ai-gov/classify"),
    _write("ai-gov register", "POST /api/ai-gov/register", events=(Event.AI_SYSTEM_REGISTERED,)),
    _read("ai-gov list", "GET /api/ai-gov/systems"),
    _read("ai-gov show", "GET /api/ai-gov/systems/{system_id}"),
    _write("ai-gov update", "PUT /api/ai-gov/systems/{system_id}", events=(Event.AI_SYSTEM_UPDATED,)),
    _write("ai-gov retire", "POST /api/ai-gov/systems/{system_id}/retire", events=(Event.AI_SYSTEM_RETIRED,)),
    _admin(None, "DELETE /api/ai-gov/systems/{system_id}", events=(Event.AI_SYSTEM_DELETED,)),
    _write(
        "ai-gov categorize-fips",
        "POST /api/ai-gov/systems/{system_id}/categorize-fips",
        events=(Event.AI_SYSTEM_FIPS_CATEGORIZED,),
    ),
    _write(
        "ai-gov set-omb-impact",
        "POST /api/ai-gov/systems/{system_id}/set-omb-impact",
        events=(Event.AI_SYSTEM_OMB_CLASSIFIED,),
    ),
    _write(
        "ai-gov set-high-impact",
        "POST /api/ai-gov/systems/{system_id}/set-high-impact",
        events=(Event.AI_SYSTEM_HIGH_IMPACT_CLASSIFIED,),
    ),
    _write(
        "ai-gov set-practice",
        "POST /api/ai-gov/systems/{system_id}/set-practice",
        events=(Event.AI_SYSTEM_PRACTICE_RECORDED,),
    ),
    _write("ai-gov acquisition register", "POST /api/ai-gov/acquisitions", events=(Event.AI_ACQUISITION_REGISTERED,)),
    _read("ai-gov acquisition list", "GET /api/ai-gov/acquisitions"),
    _read("ai-gov acquisition show", "GET /api/ai-gov/acquisitions/{acquisition_id}"),
    _write(
        "ai-gov acquisition set-phase",
        "POST /api/ai-gov/acquisitions/{acquisition_id}/set-phase",
        events=(Event.AI_ACQUISITION_PHASE_RECORDED,),
    ),
    # ── Evidence ──
    _write(
        "evidence save",
        "POST /api/evidence",
        events=(Event.EVIDENCE_VERSION_PERSISTED, Event.EVIDENCE_WORM_VIOLATION_BLOCKED),
    ),
    _read("evidence history", "GET /api/evidence/{lineage_id}/history"),
    _read("evidence show", "GET /api/evidence/{lineage_id}/versions/{version}"),
)

COMMANDS: dict[str, Operation] = {row.command: row for row in OPERATIONS if row.command is not None}
"""The rows by full command name, such as ``"poam milestone add"``."""

ROUTES: dict[str, Operation] = {route: row for row in OPERATIONS for route in row.routes}
"""The rows by REST operation, such as ``"DELETE /api/poam/items/{poam_id}"``."""
