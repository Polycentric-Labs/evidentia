# Evidentia structured log schema (v0.7.0+)

Evidentia emits machine-readable audit logs conforming to three
authorities:

- **Elastic Common Schema (ECS) 8.11** — the de-facto SIEM interchange
  format. Splunk, Elastic, Datadog, Sumo Logic, and Microsoft Sentinel
  ingest ECS without custom parsers.
- **NIST SP 800-53 Rev 5 AU-3** (Content of Audit Records) — the
  federal audit-content requirement: *what, when, where, source,
  outcome, identity*.
- **OpenTelemetry Logs Data Model v1.31** — correlation fields
  (`trace.id`, `span.id`) for cross-referencing logs, metrics, and
  traces.

## Two output modes

| Mode | Trigger | Use case |
|---|---|---|
| **Text** (default) | No flag | Interactive CLI runs |
| **ECS JSON** | `--json-logs` CLI flag, also for `serve`, or `evidentia_core.audit.enable_json_logs()` | SIEM ingestion, CI, long-term log storage |

Both modes emit the same events, but only the JSON has all fields. A text
line of the CLI is the message alone. The server adds the action, the
outcome and the fields `user`, `error` and `evidentia` at the end of the
line, so that the caller is in both. [The log of the server](#the-log-of-the-server)
has an example.

## Example record

```json
{
  "@timestamp": "2026-04-24T14:28:36.123Z",
  "ecs": {"version": "8.11"},
  "log": {
    "level": "info",
    "logger": "evidentia.collectors.aws.access_analyzer"
  },
  "message": "Retrieved 42 Access Analyzer findings from us-east-1",

  "event": {
    "kind": "event",
    "category": ["configuration", "iam"],
    "type": ["info"],
    "action": "evidentia.collect.completed",
    "outcome": "success",
    "id": "01HXYZ7K8N2M3P4Q5R6S7T8U9V",
    "start": "2026-04-24T14:28:36.123Z",
    "end": "2026-04-24T14:28:36.265Z",
    "duration": 142000000,
    "dataset": "evidentia.audit"
  },

  "service": {
    "name": "evidentia",
    "version": "0.7.2",
    "type": "grc"
  },

  "host": {
    "hostname": "collector-01.example.com"
  },

  "trace": {"id": "01KPXRYJVQ0BNNHTC8TC3GXC2V"},
  "span": {"id": "5f6e7d8c9b0a1b2c"},

  "user": {
    "id": "arn:aws:iam::123456789012:role/grc-read-only-collector",
    "domain": "aws"
  },

  "cloud": {
    "provider": "aws",
    "account": {"id": "123456789012"},
    "region": "us-east-1"
  },

  "evidentia": {
    "run_id": "01KPXRYJVQ0BNNHTC8TC3GXC2V",
    "collector": {"id": "aws-access-analyzer", "version": "0.7.1"},
    "analyzer_arn": "arn:aws:access-analyzer:us-east-1:…:analyzer/grc",
    "findings_count": 42
  }
}
```

## NIST AU-3 field mapping

| AU-3 requirement | Evidentia fields |
|---|---|
| **What** | `event.action` + `event.category` |
| **When** | `@timestamp` + `event.start` + `event.end` |
| **Where** | `host.*` + `cloud.*` |
| **Source** | `service.name` + `log.logger` |
| **Outcome** | `event.outcome` (success / failure / unknown) |
| **Identity** | `user.id` + `user.domain` |

### Who did it

Every event of a command or an API request names its caller, and so does
`evidentia.config.invalid`, which can come before a command starts:

| Field | Meaning |
|---|---|
| `evidentia.caller.kind` | `authenticated`: signed in to the API under a name of their own. `shared_token`: sent the API token, which several people may have. `local`: a program on the server's machine, without a credential. `command_line`: ran a command. `unauthenticated`: refused by the API with a 401. |
| `evidentia.caller.identity` | The identity of the caller, or `null`: who signed in, `local-operator` for the API token, or the value of `--rbac-identity` or `EVIDENTIA_RBAC_IDENTITY`. Nobody checks the last one. A tenant follows after `@@`, also if it comes from `--rbac-tenant` or `EVIDENTIA_RBAC_TENANT`. |
| `user.id` | The same identity. It is missing if there is none. A collector puts the account there that it read the source with. |
| `evidentia.actor` | The person that a governance record names, in `evidentia.governance.workflow_run`, `workflow_advanced` and `challenge_created`. |
| `evidentia.actor_claimed` | `true` if the actor is only what the caller wrote, `false` if it is the identity above. |

### One record for the outcome of each operation

A command or an API request leaves an event about its outcome if it changes
or deletes a record, sends one to an outside system, writes a signed or
official document, or checks one. That includes the runs that fail and those
that the caller may not do. Which commands and routes these are, and with
which event each of them can end, is in one table: `evidentia_core.operations`.
A test runs every row and looks for its record.

As a rule there is one such event. A second one follows if the run ended
worse than the first one says. An example is `eval stub-smoke` with an
`--output` that cannot be written: `evidentia.ai.eval_completed` has the
outcome `success`, because the checks passed, and the next event with the same
`evidentia.operation` has the outcome `failure`. So a rule that looks for
failed runs has to look at every event of the run.

| Field | Meaning |
|---|---|
| `evidentia.operation` | The command, such as `poam delete`, or the route, such as `DELETE /api/poam/items/{poam_id}`. Every other event of the same run has it, too. |
| `evidentia.result` | How the operation ended, see the next table. It is missing if the event has details of its own, such as `evidentia.ai.risk_batch_completed`. `event.outcome` is always there. |
| `evidentia.status_code` | The status of the answer. Only for the API. |
| `error.type` | The class of the exception behind a failure. Its text is left out, because it can quote a credential. |
| IDs, names and counts | What was changed: `evidentia.poam_id`, `evidentia.framework_id`, `evidentia.errored` and so on. A text is cut after 200 characters. |

| `evidentia.result` | `event.outcome` | Command | API request |
|---|---|---|---|
| `done` | `success` | Exit code 0 | Status below 400 |
| `incomplete` | `unknown` | Exit code 4, or 0 with `--allow-incomplete`. Three commands also exit 0: `risk generate` if some of the statements failed, `poam create` if it left out a gap whose ID is malformed, and `gap analyze` if it wrote the report but could not keep a copy in the gap store (`evidentia.stored` is then `false`). | The result lacks some of the evidence |
| `not_verified` | `unknown` | Exit code 5 | There was nothing to verify |
| `gate_failed` | `failure` | Exit code 3 | The answer to the check is no |
| `cancelled` | `failure` | The user answered no, or pressed Ctrl+C | The client left before the end of a stream |
| `refused` | `failure` | Exit code 77 | Status 401, 403 or 429 |
| `failed` | `failure` | Any other exit code. `risk generate` exits 0 even if no statement worked. | Any other status from 400 on, or an error in a stream |

A verification or a series over the API answers with 200 whatever the
verdict is, so its record takes the result from the verdict.

Some runs leave no such record or more than one:

- A command whose arguments the parser refuses has not started, and neither
  has one whose `evidentia.yaml` cannot be read. It leaves no record. The
  file has the event `evidentia.config.invalid`, which names the caller and
  no operation.
- A run that is asked to change nothing leaves a record only if it fails:
  `mcp cimd-migrate --dry-run`, `collect nessus --no-save-evidence` and
  `collect release-cadence` without `--persist`, for example.
- `poam create --from-gap-report` writes one `evidentia.poam.created` for
  each item. It leaves no record if there was nothing to create, for example
  because every item is in the store already.
- `evidentia.poam.closed` comes in addition to the `evidentia.poam.updated` of
  the change that set the item to `remediated`.
- `--quiet` keeps every event below the level `error` out of the log, and
  that includes these records.

The tools of the MCP server only read and compute. Their calls have the
events under `evidentia.mcp.*`.

## Event catalog

Every `event.action` value is drawn from a curated enum
(`evidentia_core.audit.events.EventAction`). Unknown actions are
accepted but tagged with a warning, so the vocabulary can grow
without breaking consumers.

### `evidentia.collect.*` — collection lifecycle

| Action | When emitted |
|---|---|
| `evidentia.collect.started` | Collector begins a run |
| `evidentia.collect.finding_retrieved` | Reserved, see [Reserved](#reserved) |
| `evidentia.collect.finding_skipped` | Reserved, see [Reserved](#reserved) |
| `evidentia.collect.page_fetched` | Pagination page loaded |
| `evidentia.collect.retry` | Retry attempt after transient failure |
| `evidentia.collect.completed` | Run finished cleanly |
| `evidentia.collect.failed` | Run finished with unrecoverable error |
| `evidentia.collect.aborted` | Operator or safety-cap terminated run |
| `evidentia.collect.ocsf_emitted` | Findings were written as OCSF |

### `evidentia.auth.*` — credential events

| Action | When emitted |
|---|---|
| `evidentia.auth.credential_resolved` | The AWS collector knows which principal it reads as |
| `evidentia.auth.credential_refresh` | Reserved, see [Reserved](#reserved) |
| `evidentia.auth.credential_failed` | Auth lookup failed (falls back to placeholder) |

### `evidentia.config.*` — configuration events

| Action | When emitted |
|---|---|
| `evidentia.config.loaded` | `evidentia.yaml` was read. Later reads of the same file in the same process come from memory and emit nothing. Level `debug`, so it takes `--verbose` to see it. |
| `evidentia.config.resolved` | A stored file of an earlier format was converted |
| `evidentia.config.override_applied` | An option or an environment variable took the place of a value in `evidentia.yaml`. The event has the name of the setting and no value. Level `debug`. |
| `evidentia.config.invalid` | `evidentia.yaml` could not be read or is not valid. The event has the class of the error and nothing from the file. |
| `evidentia.config.updated` | The configuration was changed over the API |

### `evidentia.sign.*` / `evidentia.verify.*` — signing lifecycle

| Action | When emitted |
|---|---|
| `evidentia.sign.gpg_signed` | GPG signature produced |
| `evidentia.sign.key_signed` | DSSE envelope produced via cryptography-native Ed25519/RSA-PSS path (`--sign-with-key`) |
| `evidentia.sign.sigstore_signed` | Sigstore bundle produced |
| `evidentia.sign.sigstore_skipped_airgap` | A document was to be signed with Sigstore in offline mode, so there is no signature |
| `evidentia.sign.signing_failed` | Signing raised an error, or an MCP answer went out unsigned although signing is on |
| `evidentia.verify.started` | Verification run begins |
| `evidentia.verify.digest_passed` / `digest_failed` | The digests of the embedded evidence were checked: one event for each document, with the number of digests and the resources that failed |
| `evidentia.verify.signature_passed` / `signature_failed` | Signature check |
| `evidentia.verify.completed` | `oscal verify`, its route or `eval verify` ended. `evidentia.result` is the verdict, and `evidentia.document_sha256` names the document. |

### `evidentia.manifest.*` — completeness attestation

| Action | When emitted |
|---|---|
| `evidentia.manifest.generated` | The run record of a complete collection was written next to the findings |
| `evidentia.manifest.empty_set_attested` | Scanned category returned zero findings (explicit empty-set claim per B5) |
| `evidentia.manifest.incomplete` | The same for a run that missed evidence. It comes in the place of `generated`. |

### `evidentia.ai.*` — AI generation events (v0.7.1)

Emitted by `evidentia-ai` when an LLM produces a risk statement or
plain-English control explanation. The namespace is distinct from
`evidentia.collect.*` because these outputs are **generated** rather
than **collected** — an auditor querying provenance needs to tell the
two paths apart.

| Action | When emitted |
|---|---|
| `evidentia.ai.risk_generated` | Risk statement returned successfully (one event per gap, also for each item in a batch) |
| `evidentia.ai.risk_failed` | Risk-statement generation raised an unrecoverable exception after all retries. The event has the class of the error, `evidentia.failure_kind` and, if it is known, `evidentia.attempts`. It leaves out the text of the error, because that can quote what the model wrote. |
| `evidentia.ai.risk_retry` | The LLM endpoint was not reachable, was too slow or refused for its rate limit, and is asked again. It has the class of the error without the text. |
| `evidentia.ai.risk_batch_completed` | Risk-statement batch finished. `outcome=success` when `succeeded==total`, `outcome=unknown` when partial. `evidentia.succeeded` / `total` / `failed` are integer counts. |
| `evidentia.ai.explain_generated` | Plain-English explanation returned successfully on a cache miss |
| `evidentia.ai.explain_failed` | Explanation generation raised an unrecoverable exception after all retries. It has the same fields as `risk_failed`. |
| `evidentia.ai.explain_retry` | The same as `risk_retry`, for an explanation |
| `evidentia.ai.explain_cache_hit` | Cached explanation returned without invoking the LLM (no `GenerationContext` is minted; the cached one is preserved) |
| `evidentia.ai.explain_batch_completed` | Reserved, see [Reserved](#reserved) |
| `evidentia.ai.explain_cache_cleared` | The cached explanations were deleted |
| `evidentia.ai.risk_trace_emitted` | The reasoning behind a risk statement was stored with it |
| `evidentia.ai.eval_started` / `eval_completed` | An evaluation of the generators begins or ends. The outcome of the second is the verdict: `success` if `evidentia.overall_determinism_rate` reaches `evidentia.determinism_threshold` and no other check found a violation. |
| `evidentia.ai.eval_determinism_violation` / `eval_faithfulness_violation` | An evaluation found a statement that changed between runs, or a claim that its source does not support |
| `evidentia.ai.eval_faithfulness_checked` | The claims of a statement were compared with their source |
| `evidentia.ai.eval_output_signed` | The result of an evaluation was signed |

`evidentia.failure_kind` of a failed generation says what to look at:

| Value | Meaning | `error.type` |
|---|---|---|
| `transient_after_retries` | The provider was asked three times and failed each time | Class from LiteLLM, such as `RateLimitError`, `Timeout` or `APIConnectionError` |
| `validation_exhausted` | The model answered, but no answer had the required form | `InstructorRetryException` |
| `unexpected` | Anything else. It is not tried again. | Its class, such as `AuthenticationError` for a wrong key |

Every successful `evidentia.ai.*_generated` event corresponds to an
output object carrying a `GenerationContext` provenance block — see
the next section.

### `evidentia.mcp.*` — MCP tool authorization (v0.8.6 P1)

Fired by `evidentia_mcp.scope.enforce_cimd_scope` once per tool
call routed through the CIMD-enforcement gate. AUTHORIZED + DENIED
are mutually exclusive per call; both carry the calling
`client_id` + the requested `tool_name` + the registered scope
allowlist so an auditor can reconstruct the gate's decision
without re-running the request.

| Action | When emitted |
|---|---|
| `evidentia.mcp.tool_authorized` | Tool dispatch passed the CIMD gate (registered `client_id` + scope contains tool); call delegated to FastMCP `call_tool` |
| `evidentia.mcp.registry_migrated` | `mcp cimd-migrate` changed which tools the clients may call |
| `evidentia.mcp.tool_denied` | Tool dispatch failed the CIMD gate (ambiguous client_id, unregistered client_id, or scope does not contain tool); MCP client receives `McpError` code -32602 |

The two events about a tool carry the following evidentia-extension fields:

| Field | Type | Purpose |
|---|---|---|
| `evidentia.run_id` | `str` (32-char hex) | Per-call UUID4; distinct from DFAH `run_id`. Lets auditors correlate the authorize/deny decision with downstream tool-execution events when AUTHORIZED proceeds. |
| `evidentia.client_id` | `str \| null` | Resolved client_id (precedence: `Context.client_id` → `default_client_id` → `null`). When `null`, the call denied with ambiguous-caller policy. |
| `evidentia.tool_name` | `str` | The MCP tool name the client requested (e.g., `gap_analyze`, `list_frameworks`). |
| `evidentia.scope_allowlist` | `str \| null` | Space-separated tool allowlist from the matched CIMDDocument (or `null` if client_id was unresolved/unregistered). |

When the MCP server is built without a CIMDRegistry attached
(the v0.8.5 default), the gate passes all calls through and these
events do NOT fire — absence of the events is itself an audit
signal that the operator did not opt into per-tool gating.

**Threat model**: CIMD is NOT authentication. The audit-trail
records what `client_id` the gate observed; transport-level
authentication (reverse-proxy mTLS, bearer tokens, UID-based
trust for stdio) is the prerequisite for using CIMD as an AuthZ
control. See `evidentia_mcp.scope` module docstring +
`docs/threat-model.md` for the full posture.

### `evidentia.poam.*` — Plan-of-Action-and-Milestones lifecycle (v0.9.0 P1)

Fired by the POA&M store + CLI/REST/OSCAL surfaces (P2) on every
state transition that an auditor would expect to see in the audit
trail. The vocabulary matches the FedRAMP POA&M Template Completion
Guide v3.0 + NIST SP 800-53A Rev 5 Appendix F lifecycle states.

| Action | When emitted |
|---|---|
| `evidentia.poam.created` | A POA&M item lands in the store for the first time (typically via `evidentia poam create --from-gap-report <path>` in v0.9.0 P2). |
| `evidentia.poam.updated` | A persisted edit to a POA&M item that ISN'T a state transition (description fix, evidence_ref edit, tag addition). |
| `evidentia.poam.milestone_reached` | A single milestone's status transitions to COMPLETED. Distinct from `closed` because a multi-milestone POA&M can have several milestones reach completion before the overall POA&M is verified. |
| `evidentia.poam.overdue` | Fired on operator-set status=OVERDUE transitions only (e.g., `milestone update --status overdue`). Derived overdue (target_date < today + status in {PLANNED, IN_PROGRESS}) surfaces in `poam calendar` output + dashboard widgets but does NOT emit per-cycle audit events — operators who need an audit record per surfaced derived-overdue must explicitly transition status via the milestone-update verb. Keeps the audit log low-noise. |
| `evidentia.poam.closed` | The status of the item changes to `remediated`. Completing its last milestone does not close an item. |
| `evidentia.poam.verified` | An auditor (or operator on auditor's behalf with provenance) confirms a closed POA&M. Terminal — no further events on the same POA&M unless a NEW gap is filed referencing it. |
| `evidentia.poam.deleted` | A POA&M item is deleted from the store. |

Common evidentia-extension fields across the family:

| Field | Type | Purpose |
|---|---|---|
| `evidentia.poam_id` | `str` (UUID) | `ControlGap.id` of the POA&M item being acted on. |
| `evidentia.control_id` | `str` | The framework + control_id pair (e.g., `nist-800-53-rev5:AC-2`) for cross-reference to the underlying gap. |
| `evidentia.milestone_id` | `str` (UUID) \| absent | Present on `milestone_reached`; identifies the specific milestone whose state changed. |
| `evidentia.prior_state` | `POAMState` value \| absent | Present on `updated` + `closed` + `verified` + `milestone_reached`; the state BEFORE the transition. |
| `evidentia.new_state` | `POAMState` value \| absent | Present alongside `prior_state`; the state AFTER the transition. |
| `evidentia.removed_milestones` | list of objects \| absent | Present on `updated` when the new content of an item leaves out milestones. Each object has the `milestone_id` and the last `state`, which is never `completed` or `verified`. |

State-transition validity is enforced by
`evidentia_core.poam.state.is_valid_transition` — backward
transitions (e.g., `COMPLETED → IN_PROGRESS`) are programmatically
forbidden. An operator who needs to re-open work files a NEW
milestone with a fresh `target_date`; the audit trail captures the
re-open as a NEW `created` event, never an `updated` rewind.

`overdue` events fire ONLY on operator-set status=OVERDUE
transitions (via the `milestone update --status overdue` verb).
Derived overdue (target_date < today + status in {PLANNED,
IN_PROGRESS}) is surfaced in `poam calendar` CLI / `GET
/api/poam/calendar` output + dashboard widgets but does NOT emit
per-cycle audit records. This keeps the audit log low-noise:
operators who need a per-surfaced-overdue record must explicitly
transition the milestone state. The CONMON cycle calendar (below)
takes the OPPOSITE choice — `evidentia.conmon.cycle_overdue` fires
per surfaced cycle from the `conmon check` query path because the
CONMON cadences represent organization-wide assessment events
rather than per-record state.

### `evidentia.conmon.*` — Continuous Monitoring cycle calendar (v0.9.0 P3)

Fired by the CONMON CLI query path (REST surface deferred to
v0.9.1 if walk-through identifies operator demand) when an
operator query identifies a due or overdue cycle. The cadence library
(`evidentia_core.conmon.calendar`) is pure-function; audit emit
happens at the query layer, not in the library, so a given cycle
can be "due" multiple times in a row without multiplying audit
records — operators only emit when they actively query the
calendar.

| Action | When emitted |
|---|---|
| `evidentia.conmon.cycle_due` | A CONMON cycle is within the operator-configured due-soon window (default 14 days). |
| `evidentia.conmon.cycle_overdue` | A CONMON cycle's next-due date is in the past relative to the query date. Auditor-visible signal that the organization is behind on its monitoring obligations. |
| `evidentia.conmon.cycle_marked_completed` | Somebody recorded that a cycle is done. |
| `evidentia.conmon.ksi_emitted` | The FedRAMP document on the key security indicators was written. |
| `evidentia.conmon.series_evaluated` / `release_series_evaluated` | The evidence for a cadence, or for the releases of a project, was checked for gaps. `evidentia.verdict` has the answer. |
| `evidentia.conmon.daemon_started` / `daemon_stopped` / `daemon_poll_failed` | `conmon watch` starts, ends, or could not read its state. |
| `evidentia.conmon.alert_dispatched` / `alert_suppressed` | An alert went out, or was held back because the same one went out before. |
| `evidentia.conmon.health_report_generated` / `daemon_status_queried` | Somebody asked for the state of the cycles or of the daemon. |

The first two events carry the following evidentia-extension fields:

| Field | Type | Purpose |
|---|---|---|
| `evidentia.cadence_slug` | `str` | The `ConmonCadence.slug` identifying the cycle (e.g., `nist-800-53-rev5-ca7`, `fedramp-conmon-annual`). Stable across releases. |
| `evidentia.framework` | `str` | The framework identifier (e.g., `nist-800-53-rev5`, `fedramp-rev5-mod`, `cmmc-v2`). |
| `evidentia.activity` | `str` | The activity within the framework (e.g., `continuous-monitoring`, `poam-update`, `security-assessment`). |
| `evidentia.last_completed` | `str` (ISO-8601 date) | The anchor date the next-due was computed from. |
| `evidentia.next_due` | `str` (ISO-8601 date) | The computed next-due date. |
| `evidentia.days_until_due` | `int` | Days from query date to next-due; negative for overdue. |

**Current cycles** (`next_due > today + window_days`) do NOT emit
events. The absence of an event is itself an auditor signal: no
attention needed for that cycle this query.

Cadence-slug stability is the audit-trail integrity property — an
auditor reviewing six months of CONMON events can rely on the slug
to consistently identify the cycle even as the bundled cadence
catalog grows. Slug changes require a new entry alongside the old
(append-only), never a rename.

### `evidentia.evidence.*`: the evidence store

| Action | When emitted |
|---|---|
| `evidentia.evidence.version_persisted` | A new version of an evidence artifact is stored: `evidence save`, a scan from `collect nessus` or `collect greenbone`, or a poll with `collect release-cadence --persist` |
| `evidentia.evidence.worm_violation_blocked` | A save was refused, because it would have replaced a stored version |
| `evidentia.evidence.lineage_queried` | Somebody read the history of an artifact |

### `evidentia.retention.*`: retention records and WORM storage

| Action | When emitted |
|---|---|
| `evidentia.retention.record_put` | Evidentia starts to track the retention of a record, or a WORM backend stored one |
| `evidentia.retention.record_extended` | The end of the lock moves to a later date |
| `evidentia.retention.lifecycle_transitioned` | The record moves to another lifecycle stage |
| `evidentia.retention.metadata_deleted` | The tracking entry is deleted. The record itself stays where it is. |
| `evidentia.retention.legal_hold_applied` / `legal_hold_released` | A WORM backend for S3, Azure or Google Cloud set or lifted a legal hold |
| `evidentia.retention.record_purged` | A WORM backend, the one on disk included, deleted a record |
| `evidentia.retention.gdpr_purge` | A record went early under Article 17 of the GDPR. It follows the `record_purged` of the same record. |

### `evidentia.governance.*`: three lines, metrics and workflows

| Action | When emitted |
|---|---|
| `evidentia.governance.challenge_created` | An effective challenge is recorded |
| `evidentia.governance.metric_created` / `metric_observed` / `metric_deleted` | A metric is defined, gets a value or is deleted |
| `evidentia.governance.workflow_run` / `workflow_advanced` / `workflow_deleted` | A workflow starts, one of its steps gets a new status, or it is deleted |

### `evidentia.ai_governance.*`: registered AI systems

| Action | When emitted |
|---|---|
| `evidentia.ai_governance.system_classified` | A descriptor is classified, without a change to the registry |
| `evidentia.ai_governance.system_registered` / `system_updated` / `system_retired` / `system_deleted` | An entry of the registry changes |
| `evidentia.ai_governance.system_fips_categorized` | The FIPS 199 impact levels are set |
| `evidentia.ai_governance.system_omb_classified` | The OMB impact category is set |
| `evidentia.ai_governance.system_high_impact_classified` | The high-impact determination under OMB M-25-21 is set |
| `evidentia.ai_governance.system_practice_recorded` | The status of a minimum practice is set |
| `evidentia.ai_governance.system_scr_emitted` | A significant change request was written |
| `evidentia.ai_governance.acquisition_registered` / `acquisition_phase_recorded` | An acquisition is registered, or one of its phases gets a status |

### `evidentia.tprm.*` and `evidentia.model_risk.*`: vendors and models

| Action | When emitted |
|---|---|
| `evidentia.tprm.vendor_created` / `vendor_updated` / `vendor_deleted` | A vendor record changes |
| `evidentia.model_risk.model_created` / `model_updated` / `model_deleted` | A model record changes |
| `evidentia.model_risk.document_exported` | The documentation or the validation report of a model was generated |

### Everything else that changes, leaves or enters the installation

| Action | When emitted |
|---|---|
| `evidentia.project.initialized` | `evidentia init` or the setup wizard wrote the starter files |
| `evidentia.gap.analyzed` | A gap analysis was stored |
| `evidentia.gap.report_exported` | A report was exported over the API |
| `evidentia.catalog.imported` / `removed` | A catalog of the user is added, replaced or removed |
| `evidentia.traceability.emitted` | The traceability matrix was written as an OSCAL profile |
| `evidentia.integrations.jira_push` / `jira_sync` | Gaps went to Jira, or their status came back |
| `evidentia.integrations.servicenow_push` | Gaps went to ServiceNow |
| `evidentia.integrations.tableau_publish` / `powerbi_publish` | A report was published to Tableau or Power BI |
| `evidentia.rbac.tenant_boundary_crossed` | The policy of the tenant denied a call while `cross_tenant_admin_role` is `admin`. That setting grants nothing yet, so the call was refused |

### Reserved

These names are in the vocabulary, and nothing emits them today. A query
for one of them finds nothing.

| Action | Why |
|---|---|
| `evidentia.collect.finding_retrieved` / `finding_skipped` | One event for each finding would drown the others. `evidentia.collect.completed` counts them. |
| `evidentia.auth.credential_refresh` | The libraries of the cloud providers renew a credential without telling. |
| `evidentia.ai.explain_batch_completed` | Explanations are generated one at a time. |

## `GenerationContext` — AI output provenance

Every artifact emitted by `evidentia-ai` (currently `RiskStatement`
and `PlainEnglishExplanation`) carries an optional
`GenerationContext` block with the same role that
`CollectionContext` plays for collected findings.

| Field | Type | Purpose |
|---|---|---|
| `model` | `str` | LiteLLM model identifier exactly as passed to the LLM call (e.g., `claude-sonnet-4`, `openrouter/anthropic/claude-sonnet-4`). |
| `temperature` | `float` (0.0–2.0) | Sampling temperature pinned for reproduction. |
| `prompt_hash` | `str` (64-char SHA-256 hex) | Hash of `system_prompt + "\n---\n" + user_prompt` via `evidentia_core.audit.compute_prompt_hash`. Lets an auditor prove byte-equivalence of prompts across runs. |
| `run_id` | `str` (26-char ULID) | Defaults to a fresh ULID per call. Batch callers mint one via `new_run_id()` and thread it through every output to enable batch reconstruction. |
| `generated_at` | ISO 8601 datetime | UTC microsecond timestamp of the validated LLM response. |
| `attempts` | `int` (≥1) | Total network-layer attempts before success (1 = first try; >1 = `@with_retry` fired N-1 retries). |
| `instructor_max_retries` | `int` (≥0) | The configured Instructor validation-retry cap (independent of `attempts`; counts JSON-shape retries, not network retries). |
| `credential_identity` | `str \| null` | Best-effort operator/principal label that authorized the LLM call. Mirrors `CollectionContext.credential_identity`; satisfies NIST AU-3 "Identity". Populated from `$EVIDENTIA_AI_OPERATOR` if set, else `user@hostname`. NEVER the API key itself. |
| `evidentia_version` | `str` | Version of evidentia-core orchestrating the generation. |

## Secret scrubbing

Before emission, `message` strings pass through a regex-based scrubber
that redacts:

- AWS access key IDs (`AKIA*`, `ASIA*`, 20 chars total)
- GitHub tokens (`ghp_*`, `gho_*`, `ghu_*`, `ghs_*`, `ghr_*` + 36 chars)
- Generic `password=`, `token=`, `api_key=`, `secret=`, `credential=` shapes ≥8 chars
- JWTs (three base64url segments separated by dots)

Matched strings are replaced with `[REDACTED]`.

### Filesystem path disclosure caveat (v0.9.4 P1.4 F-V93-S9)

The scrubber redacts secret-like strings but does NOT scrub
operator-supplied filesystem paths. Several lifecycle events emit
absolute paths as structured-field values, which can leak deployment-
environment topology to a SIEM operator (or an attacker who exfiltrates
SIEM data).

Audit events carrying paths:

- `evidentia.conmon.daemon_started` / `daemon_stopped` — payload
  includes `state_file=<absolute path>` (operator-supplied via
  `--state-file`).
- `evidentia.conmon.cycle_marked_completed` — message text references
  the state-file path.
- `evidentia.config.loaded` — emits the resolved config-file path.
- `evidentia.collect.*` — collectors that write evidence to disk emit
  the output path in event payloads.

On typical Linux daemon deployments, paths like
`/etc/evidentia/state.yaml` are benign topology disclosure. For
environments where the path itself is sensitive (operator username in
`/home/<sensitive-username>/evidentia/`, customer-tenant ID in
`/var/lib/evidentia/<tenant-id>/`), operators SHOULD scrub paths
before SIEM ingestion:

- Logstash / Vector / fluent-bit: add a path-redaction transform
  using a regex like `s|/home/[^/]+/|/home/[REDACTED]/|g`
- ECS log shipper: configure `path_pattern` redaction in the indexer

This is intentional design — auditors investigating a specific event
often need the exact path. The opt-in scrub belongs at the SIEM
ingestion layer where operators control the trust boundary, not in
the daemon's emission layer.

The base scrubber stays at the message-string layer:
collectors are responsible for keeping secrets out of
structured field values (not logged as strings).

## Length of a text

A text in a record has at most 1,000 characters, and the rest is cut off.
That holds for `message` as well as for every field, because callers choose
names, topics and identities. The scrubber runs first, so half of a
credential does not get through.

## Trace correlation

A collection run begins with `new_run_id()` (26-char ULID). That
run_id flows into every emitted event's `trace.id` via
`log.scope(trace_id=run_id)`. Operators querying SIEM by `trace.id`
retrieve every event from that run, across retries and sub-collectors,
in chronological order (ULID's 48-bit timestamp prefix makes them
sortable even when `@timestamp` resolution collides).

## Configuration

```bash
# CLI flag (one-shot)
evidentia --json-logs collect aws

# Python API
from evidentia_core.audit import enable_json_logs
enable_json_logs(stream=sys.stderr)
```

JSON logs emit to `stderr` by default so they don't contaminate stdout
(which CLI commands use for primary output).

### The log of the server

The server sets up its log when it starts, however it is started:
`evidentia serve`, the container image, or `uvicorn evidentia_api.app:app`.
It writes to `stderr`, by default as text and from `info` on. A request that
was refused looks like this, on one line:

```text
2026-12-28 00:30:35,309 [WARNING] evidentia.api: DELETE /api/tprm/vendors/{vendor_id}: refused {"event": {"action": "evidentia.tprm.vendor_deleted", "outcome": "failure"}, "evidentia": {"operation": "DELETE /api/tprm/vendors/{vendor_id}", "caller": {"kind": "local", "identity": null}, "vendor_id": "00000000-0000-4000-8000-000000000000", "status_code": 403, "result": "refused"}}
```

| Option of `evidentia` | Variable | Effect |
|---|---|---|
| `--json-logs` | `EVIDENTIA_API_JSON_LOGS=1` | Each audit record is one line of ECS JSON |
| `--verbose`, `--quiet` | `EVIDENTIA_API_LOG_LEVEL` | The lowest level that is written: `debug`, `info`, `warning`, `error` or `critical`. `--verbose` stands for `debug` and `--quiet` for `error`. |

An option goes before the command, as in `evidentia --json-logs serve`, and
wins over its variable. A level above `info` leaves out the record of
everything that succeeded. Only the audit records become JSON. The lines of
uvicorn, such as its access log, those of other libraries and the lines
about a failed generation below stay text in both modes, so a program that
reads the stream has to skip what is not JSON.

When a risk statement or an explanation fails, the server adds a line that
the answer to the caller points to, by gap ID or request ID. An error of the
provider is there in full, with its traceback. For an answer of the model
that did not have the required form it is only the class of the error, so
what the model wrote is not in the log.

An application that mounts `create_app()` and has a handler of its own on the
root logger or on `evidentia` keeps it. The events then go there.

## Test mode

Set `EVIDENTIA_TEST_MODE=1` to zero out retry backoff — used by the
test suite to keep `@with_retry` tests fast. Production should never
set this.
