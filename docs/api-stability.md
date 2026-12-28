# API stability commitments — NORMATIVE

> **Status**: NORMATIVE as of v0.9.7 (2026-05-19). Promoted from
> DRAFT during the v0.9.7 P2.1 v1.0-prep cycle per the
> `docs/v1.0-transition.md` Candidate B framing. Promoted ahead of
> v1.0 so the v0.9.x → v1.0.0 transition does not require any
> additional API-contract changes — the contract is set and
> tested over the remaining v0.9.x line.
>
> **Scope**: defines which surfaces carry semantic-versioning
> guarantees, and which surfaces remain free to change without
> a major-version bump. Operators MAY rely on the frozen surfaces;
> integrators MAY build against them with confidence that
> Evidentia will not break them without a deprecation cycle.
>
> **Pre-v1.0 vs post-v1.0 semantics**: this NORMATIVE document is
> already binding — Evidentia will not knowingly break a frozen
> surface listed below in any v0.9.x release. The v1.0.0 release
> itself does not add new constraints; it ratifies the contract
> already in force.
>
> **Canonical location**: `docs/api-stability.md`
> **Cross-references**: [v1.0-transition.md](v1.0-transition.md),
> [enterprise-grade.md](enterprise-grade.md),
> [release-checklist.md](release-checklist.md),
> [deprecation-calendar.md](deprecation-calendar.md)

---

## Versioning semantics (post-v1.0)

Evidentia follows [Semantic Versioning 2.0.0](https://semver.org/)
with the following interpretation:

| Bump | Meaning | Example |
|------|---------|---------|
| **Major** (X.0.0) | Breaking change to a frozen surface | Remove a Pydantic field, rename a CLI flag |
| **Minor** (1.X.0) | New functionality, additive-only changes to frozen surfaces | New EventAction, new CLI command, new optional model field |
| **Patch** (1.0.X) | Bug fixes, security patches, doc updates, catalog content refreshes | CVE fix, threshold default adjustment, typo |

**Pre-v1.0 (v0.9.7 onward — this document NORMATIVE)**: the
contract listed in this document is binding. Breaking changes to
frozen surfaces require a deprecation cycle per the policy in §
"Deprecation policy" below. The v1.0.0 release ratifies (does not
expand) the contract already in force.

**Earlier pre-v1.0 (v0.9.0 – v0.9.6)**: minor bumps may have
contained breaking changes to any surface. The v0.9.x line was
the "stabilization window" where the public contract was
identified and documented in DRAFT form.

**PROVISIONAL surfaces** are public and documented, but outside the
freeze: a minor release can change them. The word means this
everywhere in the contract, and the definition replaces the wording of
older entries in the revision history. A separate remark at each
surface says when its freeze will be decided.

---

## Frozen surfaces

These surfaces carry full semver guarantees at v1.0+. Breaking
changes require a major-version bump with a deprecation cycle.

### 1. Pydantic model fields

**Packages**: every module of `evidentia_core.models`, plus the
model modules of `evidentia_core.ai_governance`, `evidentia_core.rbac`
and `evidentia_core.retention` listed below.

All exported model classes have stable field names and types.
Adding optional fields (with defaults) is a minor-bump change.
Renaming, removing, or changing the type of an existing field
is a major-bump trigger.

The table below enumerates the frozen modules; `scripts/check_public_surface.py`
verifies every row (the module file is present, every listed symbol is
defined) and that every `evidentia_core/models/*.py` module has a row.

| Module | Key models |
|--------|-----------|
| `models/common.py` | `EvidentiaModel`, `ControlMapping`, `Severity`, `OLIRRelationship`, `NAMESPACE_EVIDENTIA_FINDING`. The callables `deterministic_finding_id()`, `new_id()`, `utc_now()` and `current_version()` are also frozen. |
| `models/control.py` | `ControlImplementation`, `ControlInventory`, `ControlStatus` |
| `models/evidence.py` | `EvidenceArtifact`, `EvidenceBundle`, `EvidenceType`, `EvidenceSufficiency`. v0.9.5+ adds `EvidenceArtifact.version` / `lineage_id` / `predecessor_id` optional fields plus the `new_version()` factory helper; these are now frozen. |
| `models/finding.py` (v0.10.0+) | `SecurityFinding`, `Finding` (v0.10.1 alias: both names refer to the same class), `FindingStatus`, `ComplianceStatus`. Frozen following the v0.10.0 OCSF-alignment evolution. Field changes are additive-only. v0.10.0 added the `compliance_status` and `remediation` optional fields. v0.10.1 introduces `Finding` as the canonical name alongside `SecurityFinding`; the `SecurityFinding` name keeps working through the 1.x line and starts to warn before v1.0. Its target removal is v2.0.0 (the earliest major). See [deprecation-calendar.md](deprecation-calendar.md). v0.10.5 Phase 10 adds the **deterministic-`id` derivation contract**: when a `SecurityFinding` is constructed with both `source_system` and `source_finding_id` present and no explicit `id=`, the `id` field derives as uuid5(NAMESPACE_EVIDENTIA_FINDING, f"{source_system}\x00{source_finding_id}") via `deterministic_finding_id()` in `models/common.py`. The NAMESPACE_EVIDENTIA_FINDING UUID (`c81bcb44-9b41-5b18-9f10-72b3b9b4d3d6`) is pinned forever. Two collect() calls against an unchanged source produce findings with byte-identical `id` values. Per-collector verdicts in [collector-idempotency-audit.md](collector-idempotency-audit.md). |
| `models/gap.py` | `GapStatus`, `GapSeverity`, `GapAnalysisReport`, `ControlGap`, `Milestone`, `POAMState`, `ImplementationEffort`, `EfficiencyOpportunity`. v0.9.5 adds `Milestone.owner` / `Milestone.reviewer` optional fields; these are now frozen. |
| `models/catalog.py` | `CatalogControl`, `CatalogSourceRow`, `ControlCatalog`, `CatalogAuditContext`, `CatalogPublicationNotice`, `CatalogStatus`, `FrameworkMapping`, `CrosswalkDefinition`, `RelationshipType`, `TextDepth`, `StatementRow`, `has_statement()`, `derive_text_depth()`. v0.10.6 added the `CrosswalkDefinition.provenance` / `verification` / `verification_note` optional fields (additive-only and backward-compatible: the eight pre-v0.10.6 crosswalks load unchanged). v0.13 adds the optional `withdrawn` field, set from the OSCAL `status` prop. |
| `models/open_corpora.py` (v0.13+) | `ValueRef`, `FieldRef`, `FieldSelection`, `SourceBinding`, `SourceDocument`, `SemanticSelection`, `Occurrence`, `ControlSourceRef`, `Diagnostic`, `ControlBinding` |
| `models/open_corpora.py` (v0.13+) | `NativeData`, `NativeBundle`, `PackageRef`, `SourceChunk` |
| `models/open_corpora.py` (v0.13+) | `SourceUpload`, `ExternalImportRequest`, `ImportResult`, `NativeReadRequest`, `NativeReadError`, `CatalogPublicationObservation`, `CatalogStorageErrorEnvelope` |
| `models/open_corpora.py` (v0.13+) | `StoredFile`, `StoredChunk`, `StoredChunks`, `SourceIndexEntry`, `PackagedIndex`, `ExternalStoredFile`, `ExternalEntry`, `ExternalIndex` |
| `models/tprm.py` | `Vendor`, `VendorType`, `CriticalityTier`, `RegulatoryClassification`, `FourthParty`, `EvidenceRef` |
| `models/fedramp_ksi.py` | `KsiEvidenceItem`, `KsiPersistenceCycle`, `KsiIndicatorEntry`, `FrrRequirementEntry`, `KsiStatusDocument` |
| `models/gap_diff.py` | `GapDiffEntry`, `GapDiffSummary`, `GapDiff` |
| `models/model_risk.py` | `Methodology`, `Provenance`, `Tier`, `ValidationStatus`, `ValidationSeverity`, `ModelInput`, `ModelOutput`, `ValidationFinding`, `ModelInventory` |
| `models/obligation.py` | `PrivacyObligation`, `PrivacyRegime`, `ObligationCatalog` |
| `models/risk.py` | `RiskLevel`, `LikelihoodRating`, `ImpactRating`, `RiskTreatment`, `TraceClaim`, `ReasoningTrace`, `RiskStatement`, `RiskRegister` |
| `models/threat.py` | `AttackTechnique`, `TechniqueCatalog`, `Vulnerability`, `VulnerabilityCatalog` |
| `models/traceability.py` | `ControlThreatMapping`, `TraceabilityMatrix` |
| `ai_governance/classification.py` (v0.9.3+) | `AISystemDescriptor`, `AISystemClassification`, `EUAIActTier`, `NISTAIRMFFunction`, `AnnexIIIDomain` |
| `ai_governance/registry.py` (v0.9.3+; v0.9.6 federal expansion) | `AISystemRegistryEntry`, `DeploymentStatus`, `ATOReference` (v0.9.6) |
| `ai_governance/fips199.py` (v0.9.6+) | `FIPS199Categorization`, `FIPS199Impact` |
| `ai_governance/omb_m_24_10.py` (v0.9.6+; **DEPRECATED v0.10.12**: OMB M-24-10 was rescinded 2025-04-03 by M-25-21) | `OMBImpactCategory`. Retained and still loads (no behavior change, no runtime warning) per the deprecation policy; superseded by `omb_m_25_21`. |
| `ai_governance/omb_m_25_21.py` (v0.10.12+) | `HighImpactDetermination`, `HighImpactBasis`, `OMBHighImpactAssessment`, `triggers_minimum_practices()`, `crosswalk_from_legacy()`. Models OMB M-25-21's single "high-impact AI" category (replaces the legacy rights-/safety-impacting split). |
| `ai_governance/scr.py` (v0.9.6+) | `SCRForm`, `SCRCategory` |
| `rbac/policy.py` (v0.9.5+) | `Role`, `RBACPolicy`. `check_permission()` and `load_policy_from_file()` callables also frozen. |
| `retention/metadata.py` (v0.7.11+) | `RetentionMetadata`, `RetentionClassification`, `RetentionLifecycleStage` |

**How this table is checked**: a backticked CapWords or UPPER_SNAKE
name (for example `EvidentiaModel` or `NAMESPACE_EVIDENTIA_FINDING`)
is a class, enum, type alias or constant that must exist in the
row's module. A backticked name followed by parentheses, such as
`check_permission()`, is a callable that must exist in the module
or on one of the classes the row lists. A backticked lowercase
name with no parentheses is a field or a module reference, and is
not checked.

**Serialization guarantee**: JSON-serialized output of any frozen
model at version N must be deserializable by version N+1 within
the same major. Field ordering in JSON output is not guaranteed.

### 2. EventAction enum

**Package**: `evidentia_core.audit.events`

The `EventAction` enum is an append-only contract. Existing
values are never removed or renamed post-v1.0. New values may
be added in any minor release.

Current namespaces (as of v0.14.0). Example values below
are real members of `evidentia_core.audit.events.EventAction`. The
enum module is the authoritative source, and the
[log schema](log-schema.md) says when each value is emitted. Four are
reserved, which means that nothing emits them today:

| Prefix | Domain | Example values |
|--------|--------|----------------|
| `COLLECT_*` | Evidence collection | `COLLECT_STARTED`, `COLLECT_COMPLETED`, `COLLECT_FAILED` |
| `AUTH_*` | Authentication | `AUTH_CREDENTIAL_RESOLVED`, `AUTH_CREDENTIAL_FAILED` |
| `CONFIG_*` | Configuration | `CONFIG_LOADED`, `CONFIG_RESOLVED`, `CONFIG_INVALID`, `CONFIG_UPDATED` (v0.14.0) |
| `SIGN_*` | Cryptographic signing | `SIGN_GPG_SIGNED`, `SIGN_SIGSTORE_SIGNED`, `SIGN_FAILED` |
| `VERIFY_*` | Verification | `VERIFY_DIGEST_PASSED`, `VERIFY_SIGNATURE_PASSED`, `VERIFY_COMPLETED` |
| `MANIFEST_*` | Manifest operations | `MANIFEST_GENERATED`, `MANIFEST_EMPTY_SET_ATTESTED`, `MANIFEST_INCOMPLETE` |
| `AI_*` | AI/LLM operations | `AI_RISK_GENERATED`, `AI_EVAL_FAITHFULNESS_CHECKED` |
| `AI_SYSTEM_*` (v0.9.3+) | AI system inventory | `AI_SYSTEM_CLASSIFIED`, `AI_SYSTEM_REGISTERED`, `AI_SYSTEM_UPDATED`, `AI_SYSTEM_RETIRED`, `AI_SYSTEM_DELETED`, `AI_SYSTEM_FIPS_CATEGORIZED` (v0.9.6), `AI_SYSTEM_OMB_CLASSIFIED` (v0.9.6; **deprecated-but-retained** v0.10.12 — legacy M-24-10 path, append-only so it is never removed), `AI_SYSTEM_HIGH_IMPACT_CLASSIFIED` (v0.10.12 — OMB M-25-21 high-impact determination), `AI_SYSTEM_SCR_EMITTED` (v0.9.6) |
| `AI_MCP_*` | MCP server operations | `AI_MCP_TOOL_AUTHORIZED`, `AI_MCP_TOOL_DENIED`, `AI_MCP_REGISTRY_MIGRATED` (v0.14.0) |
| `POAM_*` | POA&M lifecycle | `POAM_CREATED`, `POAM_MILESTONE_REACHED`, `POAM_VERIFIED` |
| `CONMON_*` | Continuous monitoring | `CONMON_DAEMON_STARTED`, `CONMON_ALERT_DISPATCHED`, `CONMON_CYCLE_DUE`, `CONMON_CYCLE_OVERDUE`, `CONMON_CYCLE_MARKED_COMPLETED`, `CONMON_KSI_EMITTED` (v0.14.0), `CONMON_SERIES_EVALUATED` (v0.14.0), `CONMON_RELEASE_SERIES_EVALUATED` (v0.14.0) |
| `EVIDENCE_*` (v0.9.6+) | Evidence WORM lineage | `EVIDENCE_VERSION_PERSISTED`, `EVIDENCE_WORM_VIOLATION_BLOCKED`, `EVIDENCE_LINEAGE_QUERIED` |
| `RBAC_*` (v0.9.8+) | Multi-tenant RBAC | `RBAC_TENANT_BOUNDARY_CROSSED` |
| `RETENTION_*` | Data retention | `RETENTION_RECORD_PUT`, `RETENTION_RECORD_EXTENDED`, `RETENTION_LEGAL_HOLD_APPLIED`, `RETENTION_LEGAL_HOLD_RELEASED`, `RETENTION_LIFECYCLE_TRANSITIONED`, `RETENTION_RECORD_PURGED`, `RETENTION_GDPR_PURGE` |
| `GOVERNANCE_*` (v0.10.12) | Governance metrics / workflows | `GOVERNANCE_CHALLENGE_CREATED`, `GOVERNANCE_METRIC_CREATED`, `GOVERNANCE_METRIC_OBSERVED`, `GOVERNANCE_METRIC_DELETED`, `GOVERNANCE_WORKFLOW_RUN`, `GOVERNANCE_WORKFLOW_ADVANCED`, `GOVERNANCE_WORKFLOW_DELETED` |
| `CATALOG_*` (v0.10.12) | Catalog management | `CATALOG_IMPORTED`, `CATALOG_REMOVED` |
| `TRACEABILITY_*` (v0.10.12) | Control↔threat traceability | `TRACEABILITY_EMITTED` |
| `INTEGRATIONS_*` (v0.10.12) | Output integrations | `INTEGRATIONS_SERVICENOW_PUSH`, `INTEGRATIONS_JIRA_PUSH` (v0.14.0), `INTEGRATIONS_JIRA_SYNC` (v0.14.0), `INTEGRATIONS_TABLEAU_PUBLISH` (v0.14.0), `INTEGRATIONS_POWERBI_PUBLISH` (v0.14.0) |
| `GAP_*` (v0.14.0) | Gap analyses | `GAP_ANALYZED`, `GAP_REPORT_EXPORTED` |
| `TPRM_*` (v0.14.0) | Vendor records | `TPRM_VENDOR_CREATED`, `TPRM_VENDOR_UPDATED`, `TPRM_VENDOR_DELETED` |
| `MODEL_RISK_*` (v0.14.0) | Model records | `MODEL_RISK_MODEL_CREATED`, `MODEL_RISK_MODEL_UPDATED`, `MODEL_RISK_MODEL_DELETED`, `MODEL_RISK_DOCUMENT_EXPORTED` |
| `PROJECT_*` (v0.14.0) | Setup of a project | `PROJECT_INITIALIZED` |

Operators building alerting / SIEM integrations on top of the
audit log can depend on these values being stable.

### 3. CLI flag names and semantics

**Package**: `evidentia` (the CLI entry point)

Top-level commands and command groups (22 as of v0.14.0):

```
evidentia gap          evidentia catalog      evidentia risk
evidentia explain      evidentia integrations evidentia collect
evidentia oscal        evidentia tprm         evidentia model-risk
evidentia governance   evidentia retention    evidentia poam
evidentia conmon       evidentia ai-gov       evidentia eval
evidentia mcp          evidentia serve        evidentia evidence (v0.9.6)
evidentia init         evidentia doctor       evidentia version
evidentia traceability (v0.10.11)
```

**Global flags (frozen across all commands)**:

- `--verbose` / `-v`: DEBUG-level logging
- `--quiet` / `-q`: ERROR-level only
- `--config <path>`: explicit `evidentia.yaml` override
- `--offline`: air-gap guard (v0.4.0)
- `--json-logs`: ECS 8.11 JSON output (v0.7.0)
- `--rbac-identity <id>`: per-invocation RBAC identity override (v0.9.6)
- `--rbac-tenant <tenant>`: per-invocation tenant for a role policy with
  tenants (v0.9.8)

**Stability contract**:

- Command names are frozen (rename = major bump)
- Flag names (`--flag-name`) are frozen within each command
- Flag semantics (what a flag does) are frozen
- Flag default values may change in minor releases (documented
  in CHANGELOG)
- Adding new flags is non-breaking (minor bump)
- Adding new commands or subcommands is non-breaking (minor bump)
- [Exit codes](exit-codes.md) keep their meaning, and a number is never reused

**Deprecation for CLI**: a deprecated flag keeps working and emits a
warning that names its replacement for the whole notice period of the
[deprecation policy](#deprecation-policy).

### 4. Plugin contracts

**Package**: `evidentia_core.plugins.*`

Five ABC/Protocol contracts that third-party code may implement:

| Contract | Location | Stability |
|----------|----------|-----------|
| `AuthProvider` | `plugins.auth._base` | Method signatures frozen |
| `StorageBackend[T]` | `plugins.storage._base` | Generic ABC; method signatures frozen |
| `MarketplaceProvider` | `plugins.marketplace._base` | Method signatures frozen |
| `BaseSaaSCollector` | `plugins.collectors._base` | Method signatures frozen; `_auth_header()` hook stable |
| `ContinuousEvidenceSource` | `plugins.continuous` | Protocol; `poll()` + `health_check()` + attributes frozen |

**What "method signatures frozen" means**:

- Parameter names, types, and ordering are stable
- Return types are stable
- Adding optional parameters (with defaults) is non-breaking
- Adding new abstract methods to an ABC is a major-bump trigger
  (breaks existing implementations)

**Supporting dataclasses** used in plugin signatures are also
frozen: `AuthResult`, `CatalogManifest`, `EvidenceRecord`.

### 5. Library entry points

Public importable paths that operators and integrators use:

```python
# Core analysis + data models
from evidentia_core.gap_analyzer import GapAnalyzer
from evidentia_core.models import ControlGap, GapAnalysisReport, GapSeverity, GapStatus
from evidentia_core.audit.events import EventAction
from evidentia_core.catalogs.registry import FrameworkRegistry
from evidentia_core.conmon import derive_status, BUNDLED_CADENCES
from evidentia_core.models.gap import POAMState, Milestone
from evidentia_core.poam_store import save_poam, load_poam_by_id
from evidentia_core.plugins import AuthProvider, StorageBackend, ...

# v0.9.5+ RBAC + collaboration primitives
from evidentia_core.rbac import (
    Role, RBACPolicy, check_permission, load_policy_from_file,
)

# v0.9.6+ evidence WORM store + cloud mirror
from evidentia_core.evidence_store import (
    save_evidence, list_lineage, load_evidence_version,
    list_lineages, get_evidence_store_dir,
    EvidenceWORMViolation, InvalidEvidenceIdError,
    EVIDENCE_STORE_ENV_VAR,
)
from evidentia_core.evidence_store_worm import (
    mirror_to_worm, fetch_from_worm,
)

# v0.9.6+ AI-gov federal expansion
from evidentia_core.ai_governance import (
    FIPS199Categorization, FIPS199Impact,
    OMBImpactCategory, triggers_minimum_practices,
    ATOReference, AISystemRegistryEntry, DeploymentStatus,
)

# v0.10.12+ OMB M-25-21 high-impact AI (M-24-10 rescinded 2025-04-03;
# the legacy OMBImpactCategory symbol above stays on the stable surface,
# DEPRECATED but importable)
from evidentia_core.ai_governance.omb_m_25_21 import (
    HighImpactDetermination, HighImpactBasis, OMBHighImpactAssessment,
    triggers_minimum_practices, crosswalk_from_legacy,
)
from evidentia_core.ai_governance.scr import (
    SCRForm, SCRCategory, emit_scr_form, classify_change,
)

# v0.9.6+ OSCAL schema version constant
from evidentia_core.oscal import OSCAL_SCHEMA_VERSION

# v0.10.0+ OCSF Compliance Finding interchange (needs the [ocsf] extra)
from evidentia_core.ocsf import (
    finding_to_ocsf, finding_from_ocsf, OCSFMappingError,
)

# v0.10.4+ Gap-report OCSF Compliance Finding array emit (needs [ocsf] extra)
from evidentia_core.gap_analyzer.ocsf import gap_report_to_ocsf_array

# v0.10.5+ Gap-report OCSF Detection Finding array emit (needs [ocsf] extra)
from evidentia_core.gap_analyzer.ocsf_detection import (
    gap_report_to_ocsf_detection_array,
)

# v0.10.5+ Gap-report CycloneDX 1.6 VEX emit (no extra required)
from evidentia_core.gap_analyzer.vex import gap_report_to_cyclonedx_vex

# v0.12.0+ Explicit-root gap-report store handle. PROVISIONAL, as defined
# under "Versioning semantics". The register of public surfaces planned for
# v0.15 decides whether v1.0 freezes it, see
# docs/v1.0-freeze-candidates.md §4.
from evidentia_core.gap_store import (
    GapReportRepository, GapStoreRootChangedError,
)

# AI features (production runtime)
from evidentia_ai.risk_statements import RiskStatementGenerator

# v0.10.5+ DFAH determinism + faithfulness harness (dev-time;
# extracted from evidentia_ai.eval to a dedicated workspace
# package so air-gap installs of the production runtime no
# longer pull the dev-time eval stack). This is now the ONLY
# import path: the evidentia_ai.eval.* re-export shims were
# removed in v0.12.0 as announced, along with the unconditional
# evidentia-eval dependency on evidentia-ai. See
# docs/deprecation-calendar.md § Recently removed.
from evidentia_eval import DFAHarness, faithfulness_score

# Collectors + integrations
from evidentia_collectors.bitsight import BitSightCollector
from evidentia_collectors.securityscorecard import (
    SecurityScorecardCollector,
)
from evidentia_integrations.alerting import (
    SMTPAlertChannel, SMTPConfig, WebhookAlertChannel, WebhookConfig,
)

# API + MCP entry points
from evidentia_api.app import create_app
from evidentia_api.rbac_dependency import require_role
from evidentia_mcp.server import build_server  # v0.8.0+ name
```

**Stability contract**: these import paths are frozen, except the
ones marked PROVISIONAL. Moving a class to a different module
internally is allowed as long as the original import path continues
to work (via re-export).

### Collection run record (v0.14, PROVISIONAL)

`evidentia_core.audit.CollectionManifest` is the run record: one per collection
run, stating what the run read and whether that was everything. The CLI writes
it to `PATH.manifest.json`, next to the findings in `--output PATH`. A later
`collect` command that replaces `PATH` replaces or removes it, except when
`collect convert` converts the file in place. The REST routes that return a
findings list add it on request (section 6). For operators,
[When a run is incomplete](wiki/2-guides/run-collectors.md#when-a-run-is-incomplete)
explains the record, exit code 4, the flag `--allow-incomplete` and the headers.

The run record is **PROVISIONAL**: public and documented, but outside the freeze,
so a minor release can change it. The register of public surfaces planned for
v0.15 decides whether v1.0 freezes it. A manifest stored by an earlier version
still loads.

| Field | Meaning |
|---|---|
| `run_id` | Joins the manifest to `collection_context.run_id` on every finding of the run |
| `is_complete`, `incomplete_reason` | Whether the run read everything it set out to read, and why not |
| `truncated`, `truncated_by` | Whether a limit stopped the run while the source had more, and which limits. `null` means the run did not record it, which is not the same as `false` |
| `errors`, `warnings` | What failed, and what else a reader should know, such as text that was shortened. A warning does not make the run incomplete |
| `validation` | How the collector itself has been checked: `basis` is `fixture` or `live`, and a live basis carries `live_run_date` and `live_run_scope` |

`evidentia_collectors.validation.COLLECTOR_VALIDATION` holds that last status for
every collector. Every entry is `fixture` today, because this repository records
no dated run against a live service.

The storage retention, incident clock and public registry results keep the
manifest keys they published in v0.13, without `truncated`, `truncated_by` and
`validation`: their models and the console's parsers refuse unknown keys.
Enterprise retention and SCAP have manifest shapes of their own.

An OSCAL Assessment Result that embeds findings also embeds their run records. It
says in the property `collection-completeness` whether the evidence is `complete`,
`incomplete` or `not-recorded`. A record that leaves `truncated` open counts as
`not-recorded`. The exceptions are the storage retention, incident clock, public
registry and SCAP records: a limit makes those runs incomplete or stops them, so
their silence hides nothing. `collection-run-id` joins a finding to its record,
and `collector-id` names the collector on the record. These three properties are
PROVISIONAL, like the record itself. `evidentia oscal verify` works the value out
again from the embedded records and fails when the document says something else.
Its report has the result in `collection_completeness`, also over REST and MCP:
`value`, `remarks` and `problems`, or `null` when the document embeds no collector
evidence or a digest does not fit. `evidentia gap analyze` takes records with
`--collection-manifest` and exits 4 when the embedded evidence is incomplete, or 0
with `--allow-incomplete`. `POST /api/gap/export` takes the optional fields
`findings` and `collection_manifests`, for `oscal-ar` only.

The resource of an embedded finding has the id of the finding as its uuid. When
findings share an id, each of them gets a uuid made from its content, and the
property `finding-id` (PROVISIONAL) holds the id that they share.

### Entra/M365 collection contract (v0.13)

The `evidentia_collectors.entra_m365` exports `EntraM365Collector`,
`EntraM365CollectRequest`, `EntraM365CollectResult`,
`EntraM365CapabilityResult`, `EntraM365Diagnostic` and `EntraM365InputError`
are public. Their names and documented request/result fields follow this
stability policy. `collect_v2(request)` returns the full result;
`collect(request)` is the findings-only convenience method. New integrations
should use `collect_v2` so they retain coverage and provenance.

The `entra-m365-collection/v1` result contains exactly nine capability records
in canonical order, including unrequested capabilities. `status` describes the
requested subset; `full_surface_complete` separately describes all nine.
Declared tenant labels and credential modes do not verify authenticated identity.
Bounds, source field distinctions and exported DLP formats are documented in the
[collector design](designs/entra-m365-collector-design.md).

The `collect entra-m365` CLI leaf exposes `--tenant-label`, repeatable
`--capability`, `--lookback-days`, `--max-items`, `--max-pages`, `--dlp-export`,
`--dlp-format`, `--output`/`-o` and `--allow-incomplete`. A valid
partial/unavailable result is written before exit 4, which `--allow-incomplete`
turns into 0. Complete is 0, invalid input 2 and read-role denial 77. Operational
and output failures are 1. Stdout remains JSON-only when no output file is used.

`POST /api/collectors/entra-m365/collect` accepts the authoritative request model
with inline DLP text, never a credential or server path. Its cumulative 8 MiB
body limit is independent of Content-Length. Completed attempts return the
validated full result with HTTP 200, including partial/unavailable evidence.
Input errors are sanitized 400, body overflow 413 and unsupported media 415.
Existing authentication and read RBAC apply; a Graph request without an
AuthProvider returns 403. A missing optional feature returns 503 and advertises
no success schema. Internal failure without a safe result returns sanitized 500.
`GET /api/collectors/status` includes `entra-m365` installation and configuration
booleans, with live validation and identity verification explicitly false.

The fixed credential references are `ENTRA_M365_ACCESS_TOKEN`,
`ENTRA_M365_RETENTION_ACCESS_TOKEN` and `ENTRA_M365_AUTH_MODE`. The primary mode
is `application` or `delegated`, defaulting to `application`; retention is
separately delegated. There is no token refresh, environment-name override or
retention fallback. These names and meanings form the documented collector
configuration contract. DLP-only ingestion resolves neither token.

### Storage retention collection contract (v0.13)

The `evidentia_collectors.retention` public exports are
`StorageRetentionCollector`, `StorageRetentionCollectRequest`,
`StorageRetentionCollectResult`, `StorageRetentionResourceResult`,
`StorageRetentionComponentResult`, `StorageRetentionDiagnostic` and
`StorageRetentionInputError`. `collect_v2(request)` returns full evidence;
`collect(request)` returns findings only. The strict request selects one
provider, a scope label and 1 through 20 validated targets in order.

The `storage-retention-collection/v1` result retains all selected resources,
component states, native JSON projections, diagnostics, findings and a manifest.
Its observation scope is configuration and its coverage is the selected
resources. Object enforcement, recordset completeness and authenticated cloud
identity are explicitly unassessed. A complete read leaves compliance unknown.
Source timestamp strings and native numeric units are preserved. The canonical
projection hash binds the selected logical fields, not a full provider recording.

`evidentia collect retention --request-file PATH [--output PATH] [--allow-incomplete]`
reads a regular JSON file of at most 65536 bytes. Read-role checks precede
input/output access. Output uses a reserved sibling and atomic replacement after
full-result validation and comparison with the original selection. A complete
result exits 0. Partial/unavailable evidence exits 4, or 0 with
`--allow-incomplete`. Collection or output failure exits 1, invalid input exits 2,
and read-role denial exits 77. Without `--output`, stdout contains full JSON only.

`POST /api/collectors/retention/collect` authenticates the actor and applies read
RBAC before streaming its cumulative 65536-byte body. It accepts JSON only.
Complete, partial and unavailable results return HTTP 200 with the full schema;
invalid input returns 400, oversized input 413, unsupported media 415, and actor
denial 401/403. Exact absence of the selected optional package returns 503;
broken transitive imports or invalid internal results return sanitized 500.
Results and optional-error classification remain bound to the original request
even if a faulty worker mutates its argument.

The fixed credential references are `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`
and optional `AWS_SESSION_TOKEN`, `STORAGE_RETENTION_AZURE_ACCESS_TOKEN`, and
`STORAGE_RETENTION_GCS_ACCESS_TOKEN`. There is no discovery, refresh or request
override. `GET /api/collectors/status` adds `retention` with installation and
per-provider reference-presence booleans; live validation and identity
verification remain false. The [design](designs/storage-retention-collector-design.md)
defines field selection, routes, limits and evidence semantics.

### Enterprise retention collection contract (v0.13)

The `evidentia_collectors.enterprise_retention` public exports are
`EnterpriseRetentionCollector`, `EnterpriseRetentionCollectRequest`,
`EnterpriseRetentionCollectResult`, `EnterpriseRetentionResourceResult`,
`EnterpriseRetentionReadResult`, `EnterpriseRetentionObservation`,
`EnterpriseRetentionDiagnostic`, `EnterpriseRetentionManifest` and
`EnterpriseRetentionInputError`. Collector construction requires an authorized trusted
profile. `collect_v2(request)` returns full evidence; `collect(request)` returns findings.
Internal profile, transport and correspondence helpers remain non-frozen internals.

The strict request selects `google-vault`, `splunk-enterprise` or `elastic-ilm`, a
`profile_alias`, a `scope_label`, and 1 through 20 ordered unique targets. It contains no
credential, origin, header, trust policy or raised-limit field. The
`enterprise-retention-collection/v1` result retains all selected resources and unique reads,
native observations, coverage, diagnostics, findings and a cross-checked manifest. Compliance,
record completeness, effective enforcement and authenticated provider identity remain unassessed.
Vault retention rules are explicitly unassessed. Native types and source timestamp text remain
literal; logical projection digests do not attest to an unretained full response recording.

`collect enterprise-retention --request-file PATH [--output PATH] [--allow-incomplete]` reads
at most 65536 bytes after the CLI read-role guard. Profile authorization requires
`allow_local_cli=true`. Output is reserved before collection and replaced atomically only after
full-result and original selection validation. Complete exits 0; partial/unavailable evidence
exits 4, or 0 with `--allow-incomplete`; operational failure exits 1; invalid input exits 2;
read-role or profile denial exits 77. Stdout output contains full JSON.

`POST /api/collectors/enterprise-retention/collect` requires configured authentication and read
RBAC before input streaming, then exact profile-principal authorization. Every valid full result
uses HTTP 200, including partial and unavailable evidence. Invalid input returns 400, authentication
or access denial 401/403, excess cumulative bytes 413, unsupported media 415, and optional-feature
absence 503. Unexpected execution or invalid results return fixed 500 errors. Only exact absence
of the collectors package or enterprise feature counts as optional absence; internal/transitive
import failures remain installation failures.

`EVIDENTIA_ENTERPRISE_RETENTION_PROFILES_FILE` identifies the trusted startup registry.
API-injected registries take precedence and are detached; malformed configuration fails startup.
The absent-feature route does not consume a registry or body. Unknown, wrong-provider and
unauthorized profiles share `profile_unavailable`. API grants and local CLI grants are separate.
`GET /api/collectors/status` adds `enterprise_retention` with installation availability and
false live-validation/identity-verification flags, without credential or profile enumeration.
The [design](designs/enterprise-retention-collector-design.md) defines the exact field selection,
limits and source semantics; the console preserves the full result and exact native text.

### 6. REST API URIs

**Package**: `evidentia_api.routers.*`

All REST endpoints follow the pattern `/api/<resource>` and are
versioned implicitly (no `/v1/` prefix until a breaking REST
change necessitates it).

Frozen URI prefixes:

| Prefix | Router module | Purpose |
|--------|--------------|---------|
| `/api/health` | `health.py` | Liveness + readiness |
| `/api/version` | `health.py` | Installed versions of Evidentia and Python |
| `/api/config` | `config.py` | Configuration state |
| `/api/doctor` | `doctor.py` | Environment diagnostics |
| `/api/explain` | `explain.py` | Control explanations |
| `/api/llm-status` | `llm_status.py` | LLM provider health |
| `/api/frameworks` | `frameworks.py` | Framework catalog |
| `/api/init` | `init_wizard.py` | First-run wizard (preview + commit) |
| `/api/risk` | `risks.py` | Risk statements + FAIR risk quantification |
| `/api/gap` | `gaps.py` | Gap analysis |
| `/api/integrations` | `integrations.py` | Integration status (Jira / ServiceNow / BI) |
| `/api/tprm` | `tprm.py` | Third-party risk |
| `/api/model-risk` | `model_risk.py` | AI model risk |
| `/api/collectors` | `collectors.py`, `scap.py` | Evidence collection, file imports, collector status |
| `/api/collect` | `release_cadence.py` | Release cadence collection |
| `/api/metrics` | `metrics.py` | Prometheus metrics |
| `/api/poam` | `poam.py` | POA&M management |
| `/api/conmon` | `conmon.py` | Continuous monitoring |
| `/api/ai-gov` | `ai_gov.py` | AI governance |
| `/api/governance` | `governance.py` | Governance challenges, metrics, workflows |
| `/api/retention` | `retention.py` | Records retention + legal hold |
| `/api/evidence` | `evidence.py` | WORM evidence store |
| `/api/catalog` | `catalog.py` | Catalog management — import / crosswalk / license |
| `/api/oscal` | `oscal.py` | OSCAL Verify (verify a signed Assessment Result; read-only) |
| `/api/traceability` | `traceability.py` | Control ↔ threat traceability matrix |

**Stability contract**:

- URI paths are frozen (rename = major bump)
- Response JSON field names are frozen (additions only)
- HTTP methods per endpoint are frozen
- Query parameter names are frozen
- Adding new endpoints is non-breaking (minor bump)
- Adding new optional query parameters is non-breaking

**Collections (v0.14)**: 15 routes under `/api/collectors` read a source
system and return a list of findings, and that list stays the default.
The optional query parameter `include_manifest=true` changes the answer to
`{"findings": [...], "manifest": {...}}`, where `manifest` is the run
record. With or without it, the status is 200 and the header
`X-Evidentia-Collection-Complete` is `true` or `false`. When it is
`false`, `X-Evidentia-Collection-Reason` gives the reason in at most 512
printable ASCII characters and ends with `... (shortened)` if text was
cut. The two headers are PROVISIONAL, like the run record itself. The
OCSF import has no run record and sends neither header.

**Records that cannot be read (v0.14)**: a list leaves out a stored record
that is damaged, and still answers 200 with the others. The field
`unreadable_records` says how many are missing. The history of a piece of
evidence is such a list too. If a version is missing there, the last one in
the answer may not be the current one. An answer without room for a
field has the number in the header `X-Evidentia-Unreadable-Records`: the
list of AI systems, which is a plain array, and the two text reports. The
log of the server names each file. On the command line the warning is on
stderr, and the output on stdout and the exit code stay the same. Only the
JSON of `tprm concentration-report` gains the field, because it is the
report that the API returns. The MCP tools `tprm_vendor_list` and
`poam_list` are exceptions. Their result is a plain list and has no room
for the number, so only the log of the MCP server names the files.

**Error responses (2026-07-06 error-shape convergence)**: every
deliberate 4xx/5xx raised by a handler carries the structured
machine-readable payload

```json
{"detail": {"error": "<snake_case_key>", ..., "message": "<human text>"}}
```

generalizing the v0.9.5 ``rbac_denied`` 403. The ``error`` keys are a
stable, additions-only vocabulary (registry:
``evidentia_api.errors``); clients MAY dispatch on them. ``message``
texts and site-specific context fields are informative — not frozen.
FastAPI/Pydantic request-validation 422s keep their array-shape
``detail`` (unchanged). Each operation's deliberately-raised 4xx/5xx
statuses are documented in its OpenAPI ``responses``, and so are five
answers that the server gives in place of a handler:

- 401 with ``error: authentication_required`` and 403 with
  ``error: rbac_denied``. Every operation documents both, except
  ``GET /api/health`` and ``GET /api/version``, which are open to
  everybody. The 401 has the same payload as the others. If a token is
  configured, ``reason`` and ``provider`` stand beside ``detail``.
- 409 with ``error: newer_schema_version``, when a later version of
  Evidentia wrote the stored data that the request needs, see
  [Persisted data](#persisted-data). All operations of an area that
  keeps such data document it. That includes the lists, which leave the
  data out and answer 200.
- 503 with ``error: store_locked``, when the lock of the store that the
  request wants to change cannot be taken, because another program has
  held it for five seconds or the lock file cannot be opened. Nothing in
  the store was changed. Every operation that takes such a lock documents
  it. A client can send the request again.
- 503 with ``error: feature_unavailable``, when evidence cannot be saved
  with the access that `EVIDENTIA_EVIDENCE_STORE_MODE` asks for. Nothing
  was saved, and only the log of the server has the reason. The three
  operations that save evidence document it: `POST /api/evidence` and the
  collection from a Nessus or a Greenbone report. Sending the request again
  helps only after the operator has corrected the setup.

An operation with an answer of its own for one of these statuses
describes that answer.

---

## Non-frozen surfaces

These surfaces may change in any release (minor or patch)
without constituting a breaking change. Operators should not
depend on their stability.

### Internal helpers

Any function, class, or module prefixed with underscore (`_`) is
private. This includes:

- `evidentia_core._internal.*`
- Any `_helper`, `_utils`, `_compat` modules
- Private methods on public classes (`def _compute_score(...)`)

### Test fixtures and utilities

Everything under `tests/` is non-frozen:

- Test data files (`tests/data/dfah-calibration/corpus*.jsonl`)
- Fixture factories (`tests/conftest.py`)
- Test helper modules (`tests/helpers/`)

### Bundled catalog content

The compliance catalogs shipped with Evidentia evolve as
authoritative sources publish updates (NIST revisions, ISO
amendments, EU regulation enforcement dates). Catalog content
changes are patch-level — they don't constitute API breaks.

No `catalog pin` command exists or is scheduled. To hold an
assessment to a fixed catalog version, import the copy you assessed
against with `evidentia catalog import`: a user-imported catalog
shadows the bundled one under the same framework id, and
`evidentia catalog where <framework>` shows which copy resolves.

### Threshold defaults

Default values for scoring thresholds (faithfulness, risk
determinism) may be tuned between releases based on empirical
calibration results. These changes are documented in CHANGELOG but
are non-breaking because operators can always override via CLI
flags:

- `--faithfulness-threshold`
- `--faithfulness-threshold-mode {framework-aware,fixed}`
- `--fail-on-determinism-rate-below`

### Scripts

Everything under `scripts/` is operational tooling, not public
API. Scripts may be added, removed, or refactored freely.

### Docker image internals

The container's internal layout (file paths, installed packages,
base image) is non-frozen. Only the CLI interface exposed by
the container is stable (same guarantees as CLI flags above).

### MCP tool descriptions and metadata

While MCP tool *names* are frozen (they're part of the tool
contract with AI clients), tool *descriptions* and *parameter
descriptions* may be refined for clarity without constituting
a breaking change.

---

## Deprecation policy

When a frozen surface must change:

1. **Announce.** A minor release begins to tell users: the command or the
   library emits a warning, or the REST response carries a `Deprecation`
   header. The same release adds an entry under "Deprecated" to the
   CHANGELOG and a row to the
   [deprecation calendar](deprecation-calendar.md).

2. **Maintain.** The deprecated surface keeps working unchanged, and keeps
   warning, for the whole notice period.

3. **Remove.** The surface goes in a major version, with an entry under
   "Removed" in the CHANGELOG.

**Notice period.** For a deprecation announced from v0.14.0 on, it is two
minor releases and at least 180 days, whichever is later. It is counted
from the first release that emitted the warning or the header.
Deprecations announced before v0.14.0 follow the rule of their time, at
least one full minor release cycle, and their target in the calendar.

**Release candidates.** A removal targeted at vX.0.0 may land in that
version's release candidates.

**Example timeline**:

```
v1.2.0: --old-flag starts to warn; --new-flag is added
v1.3.0: --old-flag still works and still warns
v1.4.0: --old-flag still works and still warns
v2.0.0: --old-flag is removed, at least 180 days after v1.2.0
```

A deprecated REST operation carries these response headers:
- `Deprecation: true`
- `Sunset: <date>`, when the removal date is known

**Security exception**: when a default exposes data or control to an
unauthenticated caller, the fix takes effect in the release that
announces it, without the deprecation window. The changelog entry
carries the migration recipe.

**Data loss exception**: when an operation replaces or removes a stored
record, or a part of its history, without telling the caller, the fix
takes effect in the release that announces it, without the deprecation
window. The changelog entry carries the migration recipe.

---

## Compatibility testing

The release pipeline validates API stability via:

1. **Type checking** (mypy strict): catches signature changes
   that would break callers
2. **Test suite** (4,900+ tests): exercises public interfaces
   against expected behavior
3. **Import smoke test**: `scripts/check_imports.py` (reserved
   for v1.0) will validate that all documented entry points
   resolve
4. **Schema regression**: Pydantic model `.model_json_schema()`
   output compared between releases (reserved for v1.0)

---

## Persisted data

The promise covers the files that Evidentia keeps for a later run, such as
the POA&M, evidence, vendor, model and governance stores, the ConMon files,
imported catalogs, `evidentia.yaml` and the role policy. It also covers the
files that you write for a command, such as a control inventory or a KSI
status file. The full list, with the files of each store, is
[`inventory.json`](../tests/fixtures/persisted_data/inventory.json). Its
`not_covered` entries are outside this section.

- **An upgrade keeps them readable.** Data written by an earlier release of
  the same major version loads in a later one. The unit tests load stores
  recorded with released packages from 0.11 on.
- **1.0.0 will read data from 0.11 and later as well.** A former name in a
  file, such as the old id of a framework, works until the release that the
  deprecation calendar gives for its removal. Replace it before that upgrade,
  as described under
  [Former names in stored files](deprecation-calendar.md#former-names-in-stored-files).
- **Going back is not supported.** After a newer release has written to a
  store, an older one may refuse those records or leave them out of a list.
  Copy your stores before an upgrade, and restore that copy if you go back.
  Their default folder is `~/.local/share/evidentia` on Linux,
  `~/Library/Application Support/evidentia` on macOS and
  `%LOCALAPPDATA%\Evidentia` on Windows. An `EVIDENTIA_*_DIR` variable can
  move a store, and files such as `evidentia.yaml` and the ConMon state file
  are where you put them.
- **A newer format is not read in part.** A file whose `schema_version` is a
  higher number than the reader knows is refused or left out with a warning.
  A command that needs the file ends with an error. The REST API answers with
  the key `newer_schema_version`: 409 for stored data, 400 for data in the
  request. An operation whose answer has a fixed list of codes, such as
  catalog import, keeps its code and logs the reason. `GET /api/metrics`
  also goes on. It leaves out the values from the status file of the ConMon
  daemon and logs the reason.
- **The exit code for a newer file is 1.** It is 2 if the command also ends with
  2 for a damaged file in its place, as `evidence save` does for its file and
  `conmon ksi` for its status file. There are two exceptions to the descriptions
  on this page. `collect entra-m365` ends with 1, not 2, for a DLP export of a
  later version. `collect incident-clock` ends with 1, not 77, for a profile
  file of a later version.
- **`schema_version: 1` stands for the first format** in a file that needs no
  number, and `1.0` means the same. Another value there, such as `v1` or a
  date, does not come from Evidentia and counts as an unknown field. A control
  inventory, a vendor questionnaire and `evidentia.yaml` are read without it.
  A file that may not have unknown fields is refused.
- **A newer file is not overwritten** unless you ask for it, for example with
  `--force`. The explanation cache and the status file of the ConMon daemon
  are different: Evidentia can produce them again, so it replaces them.
- **A record stays in its file.** A store names a new file after the ID of the
  record, in lower case with hyphens. Some earlier versions used the ID as it was
  typed, for example with braces or in upper case. Such a file is found under
  every spelling of the ID, listed once and updated where it is. If a record is in
  two files because of this, the one that was saved last counts, and deleting the
  record removes both.
- **`.evidentia.lock` is not data.** A store that is changed keeps this empty file
  in its folder. The operating system holds the lock and ends it with the program,
  so a leftover file blocks nothing, and a backup can leave it out.
- **Some readers ignore the number.** They are the ones for imported catalogs
  of controls and for formats that other projects define: OCSF, OSCAL and CISO
  Assistant. An imported catalog of techniques, vulnerabilities or obligations
  is refused if its number is higher.

## Scope of this document

This document covers the **library, CLI, REST, and plugin**
surfaces of Evidentia. It does NOT cover:

- **The web UI** (`packages/evidentia-ui/`): frontend component
  APIs are not part of the public contract
- **GitHub Actions workflows**: CI/CD implementation details
- **Development tooling**: ruff config, mypy config, test
  infrastructure
- **Documentation format**: doc structure may reorganize freely

---

## MCP tool contract

**Package**: `evidentia_mcp.server`

MCP tool names are frozen — they are part of the contract with AI
clients (Claude Desktop, Claude Code, custom MCP clients). Renaming
a tool is a major-bump trigger; adding new tools is non-breaking.

Frozen tool surface (as of v0.9.7):

| Tool | Since | Purpose |
|---|---|---|
| `list_frameworks` | v0.8.0 | Enumerate bundled catalogs |
| `get_control` | v0.8.0 | Single-control lookup |
| `gap_analyze` | v0.8.0 | Run gap analysis |
| `gap_diff` | v0.8.0 | Compare two gap reports |
| `conmon_list_cadences` | v0.9.6 | List CONMON cadences |
| `conmon_next_due` | v0.9.6 | Compute next-due date |
| `conmon_check_state` | v0.9.6 | Read state file → attention buckets |
| `conmon_health` | v0.9.6 | Health report wrapper |
| `gap_analyze_sarif` | v0.10.2 | Gap analysis + SARIF 2.1.0 output (CI-gate use) |
| `collect_ocsf` | v0.10.2 | OCSF ingestion (file mode only — URL ingest deliberately omitted to harden out the F-V101-L1 SSRF surface) |
| `tprm_vendor_list` | v0.10.2 | List vendors from the local TPRM store (read-only) |
| `poam_list` | v0.10.2 | List POA&Ms from the local store (read-only) |
| `verify_signed_artifact` | v0.10.4 | Verify an Evidentia signed-artifact bundle (`*.ar`); wraps `verify_ar_file` with `validate_within(--allow-root)` path-gating and the standard SignedToolOutput envelope. Returns the OSCAL-bound verification report. |
| `conmon_series` | v0.13 | Cadence evidence series over the evidence store |
| `get_catalog_native` | v0.13 | Exact-generation native catalog source bundle, with a required explicit CIMD grant |

Tool *parameter names* are frozen. Tool *descriptions* may be
refined for clarity without constituting a breaking change.

CIMD scope-grant semantics (v0.8.5+) are NOT frozen: operators
adding new tools through CIMD registry updates (via
`evidentia mcp cimd-migrate` in v0.9.7+) is a deployment-time
concern, not an API contract.

The promise covers tool names and input schemas, and both only grow. No tool is
renamed or removed. An input schema may gain an optional parameter; it does not
lose a parameter, and no optional one becomes required. A change that breaks this
takes a major version. The promise holds whatever version of the MCP SDK the
server runs on; `evidentia-mcp` requires `mcp>=2.2.0,<3.0` today. Result types are
not part of it yet, apart from the models that section 1 freezes. The
[v0.15 plan](releases/plans/v0.15-plan.md) gives `verify_signed_artifact` a typed
result (item V15-02). The results of the other tools stay outside the contract until
the register of public surfaces (item V15-07) marks each of them. Python SDK
attributes use snake case; protocol fields retain their wire aliases.

With a CIMD registry, request metadata `client_id` takes precedence over the
configured fallback. Missing, null or empty-string metadata uses the fallback;
other non-string values are denied. Missing, unknown and out-of-scope identities
return protocol error `-32602` with no error data, before handler or signer
execution. Ordinary handler failures, invalid arguments and unknown tools use
tool-error results. Explicit MCP exceptions retain their protocol error code.
Out-of-root paths remain tool errors, with the SDK's generic error text.

Opt-in signatures authenticate the envelope's `payload`: the delivered JSON
object from `structuredContent`, or the established content-only `result` list
with standard optional fields restored. They do not authenticate `tool_name`,
`signed_at`, the outer error flag, unrelated metadata, or display content when
the structured object is signed. Clients must check for a signature and verify
it before trusting the payload. The text form of a structured result (`content`)
is not covered by the signature. A client that needs signed data must read the
`payload` of the envelope, not the text. Signer invocation failures retain the existing
`signature=null` / `signing_error` envelope and write the audit event
`evidentia.sign.signing_failed`. Invalid enabled signer factories
produce an error instead of unsigned success. That error has no envelope. It gives
the reason in its text and writes the same audit event, and the answer of the tool
is withheld. The signing wrapper leaves unsigned: non-object structured results,
SDK input-request control flow, and the tool-error result of a call that raised.

While signing is on, the metadata of every result has the key
`evidentia/signature-status`: `signed`, `failed` (the envelope says why, or the
error text when the signer factory failed) or `not_covered` (a tool-error result
of a call that raised, or a kind of result that the envelope cannot carry; both
have no envelope). The key is absent when signing is off. It is a notice for the
reader and not signed itself, so it does not replace the check of the signature. A
call that ends in a protocol error, such as one that the CIMD registry denies, has
no result and therefore no status.

The modern SDK path can carry the shapes that stay unsigned; legacy
schema validation rejects them. None of the original fourteen tools declares such an
output.

---

## Env-var public contract (v0.9.7 NEW)

Operators rely on certain env vars to configure Evidentia at
runtime. The names + semantics of these vars are frozen with the
same guarantees as CLI flags. Removal requires a deprecation
cycle.

| Env var | Since | Purpose |
|---|---|---|
| `EVIDENTIA_API_AUTH_TOKEN_FILE` | v0.8.1 | File with the bearer token of the API, like `evidentia serve --auth-token-file`. With it, every request for data needs the token |
| `EVIDENTIA_POAM_STORE_DIR` | v0.9.0 | POA&M JSON store directory |
| `EVIDENTIA_AI_REGISTRY_DIR` | v0.9.3 | AI-gov registry directory |
| `EVIDENTIA_TRUST_PROXY_HEADERS` | v0.9.5 | `1` lets a proxy name the address of the caller with `X-Forwarded-For`; any other value turns that off. Without `EVIDENTIA_TRUSTED_PROXIES` only a proxy on the same machine counts |
| `EVIDENTIA_RBAC_POLICY_FILE` | v0.9.5 (FastAPI), v0.9.6 (CLI) | RBAC policy YAML path |
| `EVIDENTIA_RBAC_IDENTITY` | v0.9.6 | CLI RBAC identity |
| `EVIDENTIA_EVIDENCE_STORE_DIR` | v0.9.6 | Evidence store root directory |
| `EVIDENTIA_EVIDENCE_AUTO_MIRROR_WORM` | v0.9.7 | Gate auto-mirror to cloud WORM |
| `EVIDENTIA_EVIDENCE_WORM_BACKEND_FACTORY` | v0.9.7 | Dotted-path factory for auto-mirror backend |
| `EVIDENTIA_EVIDENCE_STORE_MODE` | v0.14.0 | Who can read new evidence on Linux and macOS: `owner` (the default), only the account that saved it, or `group`, also the group of the store folder. See [Share a store between accounts](wiki/2-guides/track-evidence-lineage.md#share-a-store-between-accounts) |
| `EVIDENTIA_API_LOOPBACK_ROLE` | v0.14.0 | Role of a caller on the server's own machine while neither a token nor a policy file is configured: `deny`, `reader`, `editor` (the default) or `admin` |
| `EVIDENTIA_COLLECTOR_ALLOWED_HOSTS` | v0.14.0 | Hosts that the REST API may contact for a collector or an integration, besides the documented hosts of each vendor: `integration=host[:port]`, separated by commas. `*.example.com` stands for one or more labels. [Defaults and one example per integration](wiki/2-guides/run-collectors.md#which-hosts-the-server-may-contact) |
| `EVIDENTIA_COLLECTOR_KEY_DIR` | v0.14.0 | The folder with the key and certificate files that a request may name. Without it a request can name none |
| `EVIDENTIA_COLLECTOR_ALLOWED_AWS_PROFILES` | v0.14.0 | The AWS profiles that a request may choose, separated by commas. Without it a request can choose none |
| `EVIDENTIA_TRUSTED_PROXIES` | v0.14.0 | The proxies whose `X-Forwarded-For` counts: IP addresses and networks, separated by commas. The list alone is enough to turn that on |

`EVIDENTIA_RBAC_TENANT` (v0.9.8) names the tenant of a CLI call, and
`--rbac-tenant` overrides it. The variable is PROVISIONAL. The register of
public surfaces planned for v0.15 decides whether v1.0 freezes it.

[`v1.0-freeze-candidates.md`](v1.0-freeze-candidates.md) lists all other
variables, with the status proposed for each of them in v1.0.

---

## Revision history

| Version | Date | Change |
|---------|------|--------|
| DRAFT | 2026-05-16 | Initial authoring during v0.9.3 P5 |
| DRAFT | 2026-05-18 | v0.9.4 – v0.9.5 surfaces inventoried (no doc edits yet) |
| **NORMATIVE** | **2026-05-19** | **Promoted from DRAFT during v0.9.7 P2.1. v0.9.4 – v0.9.6 surfaces backfilled: evidence WORM store, AI-gov federal fields, FIPS 199 + OMB + SCR models, CONMON MCP tools, OSCAL_SCHEMA_VERSION constant, RBAC primitives, evidence_store env vars. MCP tool contract section + env-var public-contract section added. Pre-v1.0 binding semantics in force.** |
| **NORMATIVE** | **2026-05-22** | **v0.10.0: `models/finding.py` joins the frozen-models table (`SecurityFinding`, `FindingStatus`, `ComplianceStatus`) following its additive OCSF-alignment evolution. New `evidentia_core.ocsf` library entry point (`finding_to_ocsf` / `finding_from_ocsf` / `OCSFMappingError`) added to §5. SARIF is a new `evidentia gap` output format — non-breaking per §3. See [ocsf-mapping.md](ocsf-mapping.md).** |
| **NORMATIVE** | **2026-05-23** | **v0.10.1: `finding_from_ocsf` gains an additive `trust_unmapped: bool = True` keyword-only parameter (closes F-V100-L1 from the v0.10.0 review). Non-breaking under §1 — additive optional parameter with default. See [ocsf-mapping.md §5.1](ocsf-mapping.md).** |
| **NORMATIVE** | **2026-05-23** | **v0.10.2: 4 new MCP tools added (`gap_analyze_sarif`, `collect_ocsf`, `tprm_vendor_list`, `poam_list`) per the MCP-as-backend theme. Append-only per the §MCP tool contract — non-breaking for existing AI clients; the 8 prior tools stay frozen.** |
| **NORMATIVE** | **2026-05-24** | **v0.10.4: (a) `OutputFormat` Literal extended with `"ocsf"` (additive-optional per §3) — `evidentia gap analyze --format ocsf` emits OCSF Compliance Findings (class_uid 2003), the symmetric counterpart to v0.10.0 SARIF emit + v0.10.1 OCSF ingest; (b) 13th MCP tool `verify_signed_artifact` added (append-only per §MCP tool contract); (c) `evidentia_core.gap_analyzer.ocsf.gap_report_to_ocsf_array` new public helper. No removals, no renames, no breaking changes. Reviewed under `/pre-release-review` skill v5.1 (first ship under v5.1).** |
| **NORMATIVE** | **2026-05-25** | **v0.10.5 Phases 7+8: `OutputFormat` Literal further extended with `"ocsf-detection"` + `"cyclonedx-vex"` (additive-optional per §3). `evidentia gap analyze --format ocsf-detection` emits OCSF Detection Findings (class_uid 2004) — SIEM-target counterpart to v0.10.4 Compliance Finding emit (Splunk / Elastic / Sentinel / Datadog ingest 2004 natively). `evidentia gap analyze --format cyclonedx-vex` emits CycloneDX 1.6 VEX — the supply-chain VEX surface complementing the release-time CycloneDX SBOM emit. Two new library entry points: `evidentia_core.gap_analyzer.ocsf_detection.gap_report_to_ocsf_detection_array` + `evidentia_core.gap_analyzer.vex.gap_report_to_cyclonedx_vex`. No removals, no renames, no breaking changes.** |
| **NORMATIVE** | **2026-05-25** | **v0.10.5 Phase 9: DFAH harness extracted from `evidentia_ai.eval.*` to a dedicated `evidentia-eval` workspace package (8th package). Public API moves from `evidentia_ai.eval` to `evidentia_eval` (same symbols, same signatures). The `evidentia_ai.eval.*` path is preserved as a deprecation shim through v0.11.x with a `DeprecationWarning` at import time; removal scheduled for v0.12.0 (a documented breaking change with a 2-minor-version migration window per §1). The `evidentia-ai[eval-faithfulness]` extra now proxies to `evidentia-eval[faithfulness-semantic]` — same packages, new home. Rationale: air-gap installs of the production risk-statement runtime no longer transitively pull the dev-time eval stack.** |
| **NORMATIVE** | **2026-05-25** | **v0.10.5 Phase 10: Collector idempotency hardening. New `evidentia_core.models.common.deterministic_finding_id(source_system, source_finding_id)` helper computes a UUID v5 from natural keys under the pinned `NAMESPACE_EVIDENTIA_FINDING` namespace. A new `@model_validator(mode="before")` on `SecurityFinding` runs the derivation when no explicit `id=` is supplied AND both `source_system` + `source_finding_id` are present at construction. Effect: two `collect()` calls against an unchanged source produce findings with byte-identical `id` values across runs. Additive-only; explicit `id=` always wins, OCSF round-trip via `unmapped["evidentia"]` unchanged, pre-v0.10.5 OSCAL AR documents continue to load. See [docs/collector-idempotency-audit.md](collector-idempotency-audit.md).** |
| **NORMATIVE** | **2026-05-26** | **v0.10.6 Phase 1 (commit C1): catalogs. Three new bundled YAML catalogs (`osps-baseline-m1.yaml`, `osps-baseline-m2.yaml`, `osps-baseline-m3.yaml`) bundling the OpenSSF OSPS Baseline at upstream commit `ac6bbec` (Apache-2.0, Tier-A verbatim). Catalog entries are OSPS assessment-requirements (per-maturity-level applicability filter): M1=25, M2=42, M3=63 (counts verified against upstream tarball; the v0.10.6 plan §Phase 1 expected 21/38/58 — upstream actual is used). Companion OSCAL Catalog 1.2.1 serialization shipped at `osps-baseline.oscal.json` (8 groups / 41 top-level OSPS controls, mirroring upstream top-level granularity per OSCAL Catalog convention; validated against Trestle 4.0.3 pydantic models). Additive-only per frozen-surface contract — existing 89 catalogs unchanged. `scripts/catalogs/regenerate_manifest.py` extended with `*.oscal.json` / `*.oscal.yaml` skip-filter so OSCAL sidecar artifacts don't register as manifest entries. Manifest count: 89 → 92 frameworks.** |
| **NORMATIVE** | **2026-05-27** | **v0.10.6 Phase 5 (commit C5): CrosswalkDefinition extended with 3 optional fields — `provenance: str \| None`, `verification: Literal["self-attested-via-upstream", "hand-checked"] \| None`, `verification_note: str \| None`. Additive-only per frozen-surface contract; the existing 8 in-tree crosswalks load unchanged (new fields default to `None`). 5 new OSPS-Baseline crosswalks land alongside in `catalogs/data/mappings/`: `osps-baseline_to_nist-ssdf-800-218.json`, `osps-baseline_to_nist-csf-2.0.json`, `osps-baseline_to_eu-cra.json`, `osps-baseline_to_pci-dss-4.0.json`, `osps-baseline_to_nist-800-161.json`. Mappings auto-extracted from the OpenSSF OSPS Baseline `guidelines[]` array at upstream commit `ac6bbec`; carry `provenance="upstream-osps-guidelines"` + `verification="self-attested-via-upstream"`. Consumers requiring independent verification should plan a hand-check pass. See `docs/v0.10.6-plan.md` §Phase 5 + §12.1 for the brainstorm-vs-codebase pre-correction rationale.** |
| **NORMATIVE** | **2026-05-27** | **v0.10.6 Phase 6 (commit C6): new `evidentia_collectors.github.osps` module with 16 `populate_osps_*(client, owner, repo) -> SecurityFinding` helpers covering OSPS-AC/BR/DO/GV/LE/QA/VM family controls via GitHub REST API. Each helper sets `compliance_status` (PASS/FAIL/WARNING/NOT_APPLICABLE/UNKNOWN) + an `osps-baseline` `ControlMapping` plus optional NIST SP 800-53 Rev 5 cross-walk mappings; `source_finding_id` follows the deterministic `osps-<id>:<owner>/<repo>[:<scope>]` pattern that feeds the v0.10.5 P10 idempotent-id derivation. Coverage registry exposed as `evidentia_collectors.github.osps.OSPS_COVERAGE: dict[str, str]`. Additive-only per frozen-surface contract — existing `GitHubCollector` + `DependabotCollector` entry points unchanged. `GitHubClient` extended additively with 4 small probe methods: `list_releases`, `are_vulnerability_alerts_enabled`, `is_code_scanning_enabled`, `list_security_advisories`. OSPS-VM-05.03 helper is intentionally complementary to the existing `DependabotCollector` (posture-finding vs per-CVE evidence chain); both emit findings, neither subsumes the other. The 16 OSPS ids covered: OSPS-AC-03.01/03.02, OSPS-BR-06.01, OSPS-DO-02.01, OSPS-GV-03.01, OSPS-LE-02.01/03.01, OSPS-QA-01.01/01.02/02.01/03.01, OSPS-VM-02.01/03.01/04.01/05.03/06.02.** |
| **NORMATIVE** | **2026-07-06** | **Error-shape convergence: deliberate 4xx/5xx REST error responses now carry the structured `{"detail": {"error": <snake_case key>, ..., "message": <human text>}}` payload across all 19 error-raising routers + the rate-limit 429, generalizing the v0.9.5 `rbac_denied` shape and retiring the bare-string majority + the evidence `{detail, next_version}` 409 (the `next_version` hint keeps its key beside `error: worm_violation`). `error` keys are a stable additions-only vocabulary (registry: `evidentia_api.errors`); `message` texts + context fields are informative, not frozen. Pydantic 422 arrays unchanged; the F-V08-DAST-3 status normalization (manual body errors → 400 in most routers, except the documented F-V1012-S4-1 manual-422 convention on model_risk/tprm/poam/governance) unchanged. Every operation now documents its deliberately-raised 4xx/5xx in OpenAPI `responses` — 422 responses that can occur both ways document the union of the manual `ErrorEnvelope` and FastAPI's auto `HTTPValidationError` shapes. Human-readable texts preserved verbatim in `message`.** |
| **NORMATIVE** | **2026-08-20** | **v0.12.0: FIRST SCHEDULED REMOVAL under this contract. The `evidentia_ai.eval` deprecation shim package (`evidentia_ai.eval` + `claim_extraction`, `faithfulness`, `faithfulness_semantic`, `harness`, `metrics`, `seeds`, `signing`) is deleted, executing the removal announced in the v0.10.5 Phase 9 row above. `evidentia_eval` — unchanged since v0.10.5 — is the sole supported import path; §5's frozen-import list already named it. The unconditional `evidentia-eval` base dependency on `evidentia-ai` is dropped with the shims, so a production `evidentia-ai` install no longer resolves the dev-time eval stack at all. The `evidentia-ai[eval-faithfulness]` install extra is deliberately RETAINED (packaging alias, not an import path). Breaking under §1 for any caller still on the shim, with a 3-minor-cycle migration window (v0.10.5 announce → v0.11.x maintain → v0.12.0 remove) exceeding the 1-cycle minimum. See [deprecation-calendar.md](deprecation-calendar.md) § Recently removed.** |
| **NORMATIVE** | **2026-08-20** | **v0.12.0 freeze-prep: §5 CORRECTED against the code, and the new `scripts/check_public_surface.py` gate wired in so it cannot drift again.** This document has been NORMATIVE since v0.9.7, but nothing had ever executed §5's frozen import list — and four of its entries had never resolved at all. Corrected: `GapFinding` → `GapStatus` (no `GapFinding` symbol has ever existed in the codebase; the same phantom is fixed in §1's `gap.py` row); `from evidentia_core.poam import POAMState, Milestone` → `from evidentia_core.models.gap import …` (the `poam` package exports state *helpers*, not the models); `evidentia_collectors.vendor_risk` → the real per-vendor modules `evidentia_collectors.bitsight` / `evidentia_collectors.securityscorecard` (no `vendor_risk` module has ever existed), **dropping `RiskReconCollector` and `UpGuardCollector`, which were never built** (they appear as v0.10.1-plan scope that did not land; the only other mentions in the docs are of RiskRecon/UpGuard as third-party vendors, which is accurate); `SmtpChannel` / `WebhookChannel` → the real `SMTPAlertChannel` / `WebhookAlertChannel` (plus their `SMTPConfig` / `WebhookConfig`). **This is not a breaking change**: every corrected path raised `ImportError`/`ModuleNotFoundError` on every release that shipped it, so no operator could have depended on one. It was a false promise in a NORMATIVE document, and the correction retires it. `scripts/check_public_surface.py` now (a) executes every §5 import, (b) compares the frozen MCP tool table against the live server's registrations, and (c) asserts every frozen env var still appears in `packages/*/src`; it runs in the `consistency` gate scope and the pre-push hook. |
| **NORMATIVE** | **2026-08-20** | **v0.12.0: `evidentia_core.gap_store.GapReportRepository` + `GapStoreRootChangedError` join §5 as PUBLIC, PROVISIONAL.** An explicit-root handle on the gap-report store (frozen-slots dataclass; mandatory `root` resolved once via `get_gap_store_dir(root)`; `save` / `load_latest` / `list` / `load_by_key` delegate under that bound root), plus `evidentia_api.routers.gaps.create_stored_report_read_router(repository)`, a narrow read-only router that `create_app()` does **not** mount — an embedding seam, so no route or OpenAPI surface changed. Additive under §1: three new public symbols, nothing renamed or removed. "Provisional" is deliberate and narrower than the rest of §5: these paths are documented so integrators may build on them, but the freeze decision is deferred to the v1.0 candidate review, where the optional `root_revalidator` hook is a removal candidate if it still has no in-tree caller. See [v1.0-freeze-candidates.md](v1.0-freeze-candidates.md) §4. |
| **NORMATIVE** | **2026-09-06** | **v0.13 batch 4 (V13-01): the cadence evidence series.** New `evidentia conmon series <slug>` CLI leaf, `POST /api/conmon/series`, and 14th MCP tool `conmon_series` (append-only per §MCP tool contract) all wrap `evidentia_core.conmon.series.assert_series`: a dated series read from the append-only evidence store (artifacts link to a cadence via `metadata.cadence_slug`) instead of the operator-maintained state file `conmon check`/`conmon health` read. `evidentia_mcp.cli.V0_13_NEW_TOOLS` extends the `cimd-migrate` default grant set alongside `V0_9_6_NEW_TOOLS`. No removals, no renames, no breaking changes. See [conmon-runbook.md](conmon-runbook.md) § Cadence evidence series and [designs/cadence-assertion-layer-design.md](designs/cadence-assertion-layer-design.md).** |
| **NORMATIVE** | **2026-09-06** | **v0.13 batch 5: the evidence store behind `conmon check` and `conmon health`.** Additive request fields `use_evidence_store` (default false) on `POST /api/conmon/check` and `POST /api/conmon/health`; `CheckRequest.entries` may be empty when the store is used (`minItems` 1 to 0); `CheckCycleRow.series` (nullable) carries the series verdict. The server reads its own configured store, never a client path. CLI: `--evidence-store` on both leaves, `--state-file` optional when it is given. Existing clients are unaffected. |
| **NORMATIVE** | **2026-09-06** | **v0.13 batch 7 (V13-03): the Google Workspace collector and the Okta extension.** New `evidentia collect google-workspace` CLI leaf and `POST /api/collectors/google-workspace/collect` mirror the Vanta route's shape (base_url and customer normalization, per-field integer range validation, a token_env-named credentials_missing 503); `collectors_status()` gains a `google-workspace` entry. The collector's `GOOGLE_WORKSPACE_ACCESS_TOKEN` credential env var follows the same non-frozen convention as every other collector's token env var (`GITHUB_TOKEN`, `OKTA_API_TOKEN`, `VANTA_API_TOKEN`, etc.), none of which sit in the `EVIDENTIA_*`-scoped env-var public contract above. The Okta collector's findings now carry authored `control_mappings` instead of the discarding `control_ids` shim, gain a bounded retry on 429 and the transient 5xx class, real per-resource-type coverage counts, and a full status breakdown on the inventory finding; no Okta CLI, API or console surface changed. No removals, no renames, no breaking changes. See [designs/google-workspace-collector-design.md](designs/google-workspace-collector-design.md). |
| **NORMATIVE** | **2026-09-07** | **v0.13 batch 8 (V13-14, V13-17).** §"Bundled catalog content" corrected: no `catalog pin` command exists or is scheduled; the documented escape hatch is `catalog import` (a user-imported catalog shadows the bundled one under the same id, `catalog where` shows which copy resolves). `SCRForm` (§1, `ai_governance/scr.py`) gains two optional fields (`certification_package_overview_uri`, `change_type_explanation`) and a `to_scn_document()` writer for the FedRAMP SCN-CSO-INF shape, validated by the new library helper `evidentia_core.fedramp.validate_scn_document` beside `validate_sdr_document`. Additive under §1: nothing renamed or removed; `to_oscal_scr_notification()` is unchanged. |
| **NORMATIVE** | **2026-10-18** | **v0.13.0 pre-tag review tightenings.** Every mutating REST operation carries a role gate (decision D8; inert under the default policy). Body-named credential env vars must match `^[A-Z][A-Z0-9_]{0,63}$` and the integration's prefix (D9). `GET`/`PUT /api/config` return the file as written (D10). `CadenceSeries` gains `excluded_observations` (additive); `CheckEntry.slug` is non-blank and at most 128 characters, `window_days` is capped at 3660, `MarkCompletedRequest.when` may not be in the future, `inventory_content` is capped at 8 MB, and `POST /api/oscal/verify` refuses Sigstore pins without a bundle. The OpenAPI document declares `bearerAuth`. No removals, no renames. |
| **NORMATIVE** | **2026-12-25** | **Notice period, `SecurityFinding` and the MCP promise (v0.14.0).** A deprecation announced from v0.14.0 on gets two minor releases and at least 180 days of notice, whichever is later, counted from the first release that emitted the warning or the header. Earlier deprecations keep the rule of their time. A removal targeted at vX.0.0 may land in that version's release candidates. The target for removing the name `SecurityFinding` moves from v1.0.0 to v2.0.0, and the name starts to warn before v1.0. The MCP tool contract no longer names an SDK version. It covers tool names and input schemas, both only grow, and a change that breaks this takes a major version. Result types stay outside it, apart from the models that section 1 freezes. No surface is removed or renamed. |
| **NORMATIVE** | **2026-09-07** | **v0.13 batch 9 (V13-11, V13-13): section 1 corrected against the code and gated.** Seven section 1 rows named module files that do not exist anywhere under `packages/*/src` (`vendor.py`, `vendor_finding.py`, `vendor_manifest.py`, `assessment.py`, `claim.py`, `oscal_profile.py`, `governance.py`), sixteen listed class names had no definition (`FrameworkMetadata`, `Control`, `ControlFamily`, `CatalogEntry`, `TPRMAssessment`, `TPRMFinding`, `VendorProfile`, `VendorRiskTier`, `VendorFinding`, `VendorManifest`, `Assessment`, `AssessmentStatus`, `OSCALProfile`, `AISystem`, `AIRiskClassification`, `GovernanceRecord`), and seven real modules of `evidentia_core.models` had no row (`fedramp_ksi`, `gap_diff`, `model_risk`, `obligation`, `risk`, `threat`, `traceability`). The table now lists the real modules with paths relative to `evidentia_core/` and their public classes; callables are written with parentheses; `scripts/check_public_surface.py` imports every listed module, checks every listed symbol and callable, and requires a row for every `evidentia_core/models/*.py` module. **Not a breaking change**: no operator could have depended on a class that was never defined. Additive under section 1 in the same batch: `CatalogControl.withdrawn` (optional, default false, set from the OSCAL `status` prop), `TextDepth`, `StatementRow`, `has_statement()` and `derive_text_depth()` in `models/catalog.py`, the `text_depth` property on the four catalog models, and `FrameworkManifestEntry.text_depth` / `crosswalk_family`; `CrosswalkEngine` gains an optional `families` argument and consults a catalog's family on every lookup. Nothing renamed or removed. The bundled catalog content stays non-frozen; its truth is now gated by `scripts/check_catalog_truth.py`. CLI `catalog import` now validates direct JSON through the category-aware loader before registering it; malformed catalogs that previously passed import are rejected with exit 1. Validation completes before a `--force` replacement, preserving the existing catalog on rejection. |
| **NORMATIVE** | **2026-09-08** | **v0.13 batch 9 import correction.** `evidentia_core.oscal.profile.resolve_profile()` adds the optional keyword-only `source_catalog_path` parameter; existing positional arguments retain their meaning. CLI `catalog import --profile ... --catalog ...` now uses the explicit local source instead of the profile href. An explicit override requires exactly one import; ambiguous multi-import overrides raise `ProfileResolutionError`. Relative override paths resolve from the caller working directory; hrefs still resolve from the profile directory. Profile resolution now includes top-level controls and recursively nested groups. API catalog imports validate a staged file before replacement; rejected invalid `force=true` imports preserve the installed catalog and manifest. No flags, payload fields, status codes or symbols were removed. |
| **NORMATIVE** | **2026-09-08** | **Catalog API identifier validation.** Framework IDs must match the complete documented identifier pattern. Trailing newlines and Windows device basenames, including names followed by an extension, are rejected with 400 `invalid_id` on all platforms before filesystem use. All bundled framework IDs remain valid. Import destinations are resolved and checked against the user catalog directory; temporary cleanup failures do not hide an import result. Catalog and manifest publication remain separate filesystem writes. |
| **NORMATIVE** | **2026-09-09** | **v0.13 catalog currency (V13-09, first batch).** Additive optional `CatalogControl.properties`, `ControlCatalog.status` / `notes` / `verified_on` / `superseded_by` / `audit_contexts` / `publication_notices`, `CatalogStatus`, `CatalogAuditContext` and `CatalogPublicationNotice`. Manifest and registry discovery carry lifecycle metadata, and CLI/API imports preserve validated currency and licensing fields. Native loading also preserves the already declared family hierarchy, EU risk categories and legacy note. Publication notices never enter control indexes, text-depth calculations or assessment denominators. Existing metadata defaults remain unknown or empty; dates do not activate requirements. Existing endpoints and CLI leaves expose these fields without removals or renames. API YAML dates serialize as ISO strings; unsupported non-JSON values return the documented 400 invalid_body before replacement. Imported license/source strings render literally in the CLI. Catalog IDs and statement content remain the non-frozen data surface; the CMMC and CISA content migrations imply no automatic equivalence. |
| **NORMATIVE** | **2026-09-09** | **Catalog source evidence and nested gap requirements.** Additive `CatalogSourceRow` and optional `CatalogControl.source_rows` (default empty). Rows preserve source hash claims, sheet/row locators, parsed scalar values and whitespace, separate raw and interpreted identifiers, and explicit merge-anchor projections with provenance. Dates become ISO text; finite JSON scalars are required. Parsed mappings do not preserve duplicate input keys. API YAML imports reject non-string mapping keys before JSON conversion can coerce or collapse them. Rows and mappings detach input and resist ordinary mutation; deep copies work and invalid copied evidence is rejected before model serialization. Hash syntax is checked without authenticating the source. Native JSON/YAML imports, saved reloads and framework/control responses retain rows at every enhancement depth. Source rows do not add indexed controls, statements or gap requirements. Gap traversal now includes active descendants at every depth and excludes a withdrawn node's entire subtree, preserving upstream order and existing raw requirement keys. Inventory matching searches IDs and titles at every depth while retaining the existing shallow candidate order, exact-ID priority and fuzzy thresholds. |
| **NORMATIVE** | **2026-09-09** | **CMS/CJIS source browsing.** CLI catalog control details expose retained source rows as literal JSON values; control and family text render literally in both detail and list views. Console source evidence is read-only and keeps raw cells separate from reviewed merge-anchor projections. No CLI flags, endpoint paths or existing model fields were removed. The new CMS ARS 5.2 and CJIS 6.1 companion IDs are catalog data additions; their historical predecessors remain available without implied control equivalence or assessment migration. |
| **NORMATIVE** | **2026-09-09** | **CI verification controls.** Repository workflow policy and local admission tooling strengthen development checks without changing runtime models, CLI leaves, API routes, MCP tools or environment-variable contracts. The existing strict docs build is required before merge. |
| **NORMATIVE** | **2026-09-09** | **MCP SDK 2.2 migration (V13-16).** The fourteen tool names, descriptions and input/output schemas retain their SDK 1.29.1 baseline. Typed dispatch corrects the demonstrated protocol scope/signing bypass. Request metadata overrides fallback; malformed identities deny before execution. Scope denials use protocol -32602 with no error data, ordinary failures remain tool errors, and explicit MCP exceptions retain their protocol code. Signing binds the delivered JSON payload under the existing payload-only envelope; invalid enabled factories fail. Transport selectors and bind defaults are unchanged. |
| **NORMATIVE** | **2026-09-10** | **MCP description comparison clarification (V13-16).** [Python 3.13 and later strip common docstring indentation during compilation](https://docs.python.org/3.13/whatsnew/3.13.html#other-language-changes). The SDK 1.29.1 fixture was captured on Python 3.12 and remains unchanged. Tests compare descriptions using `inspect.cleandoc`, preserving wording, internal line breaks and relative indentation while normalizing docstring margins and outer blank lines. Tool names and input/output schemas are compared exactly. This clarifies the preceding migration row; it does not change tool source descriptions or runtime dispatch. |
| **NORMATIVE** | **2026-09-10** | **Entra/M365 evidence (V13-02).** Add the six public collector exports, bounded request and full result contract, `collect entra-m365`, `POST /api/collectors/entra-m365/collect` and the `entra-m365` status entry. Nine capability records preserve source coverage, declared identity and precise event windows. Partial/unavailable attempts retain the full response; CLI input/output refusal and read RBAC are explicit. The three fixed `ENTRA_M365_*` references are documented configuration contracts. Existing collector endpoints and result models retain their shapes. |
| **NORMATIVE** | **2026-09-10** | **Storage retention evidence (V13-04, storage milestone).** Add seven public exports, the provider-discriminated request and full result contract, `collect retention`, `POST /api/collectors/retention/collect`, and the `retention` status entry. Six fixed S3/Azure/GCS reads preserve native configuration fields and every requested resource/component state. CLI read RBAC precedes path metadata access; API authentication and read RBAC precede streamed input. Detached selection checks bind returned provider, scope and ordered targets. Exact browser JSON export preserves native numbers without rounding. Fixed credential references, bounded input/output, safe error classification and unknown compliance are part of the contract. M365/Vault/Splunk/Elastic retention remains subsequent work. |
| **NORMATIVE** | **2026-09-11** | **Enterprise retention evidence (V13-04, enterprise milestone).** Add nine public exports, the bounded profile-selected request and full result contract, `collect enterprise-retention`, `POST /api/collectors/enterprise-retention/collect`, and the `enterprise_retention` status entry. Google Vault, Splunk Enterprise and Elastic ILM reads preserve native selected fields and per-resource coverage. Authentication and read RBAC precede API streaming; exact API-principal grants and local CLI grants remain separate. The trusted startup registry is named by `EVIDENTIA_ENTERPRISE_RETENTION_PROFILES_FILE`. Partial and unavailable results retain full evidence. Selection validation, atomic CLI output and exact browser JSON export are enforced. Live tenant acceptance, provider identity, effective enforcement, record completeness and Vault retention rules remain unassessed. |
| **NORMATIVE** | **2026-12-25** | **Collection run record (v0.14, PROVISIONAL).** `CollectionManifest` gains the optional fields `truncated`, `truncated_by` and `validation`, and `CollectorValidation` joins `evidentia_core.audit`. Stored manifests still load; a run that did not record truncation says so instead of claiming there was none. The storage retention, incident clock and public registry results keep their published manifest keys. The run record is public and documented, but outside the freeze, so a minor release can change it. The register of public surfaces planned for v0.15 decides whether v1.0 freezes it. The contract now defines PROVISIONAL once, and the definition covers the gap store handle of v0.12.0 (section 5) too. |
| **NORMATIVE** | **2026-12-25** | **Exit code 4 for missing evidence (v0.14).** A `collect` command that wrote its result but missed some of the requested evidence exits 4. The new flag `--allow-incomplete` turns that into 0. Six commands from v0.13 (`entra-m365`, `retention`, `enterprise-retention`, `incident-clock`, `registry`, `release-cadence`) exited 1 in that case, and the others exited 0. Exit 1 now means that the command itself failed. `collect scap` exits 4 when the selected assessment holds no evaluated outcome. With `--output PATH`, every command that writes a findings list, except `collect ocsf`, also writes the run record to `PATH.manifest.json`. New options raise the limits of three collectors: `collect aws --max-findings`, `collect okta --max-mfa-users` and `collect snowflake --login-history-max-rows`. No flag was removed or renamed. |
| **NORMATIVE** | **2026-12-25** | **Completeness of a collection over REST (v0.14).** The 15 routes that read a source system and return a findings list take the optional query parameter `include_manifest`; with `true` they answer `{"findings": [...], "manifest": {...}}`. The default list is unchanged. Their answers carry the header `X-Evidentia-Collection-Complete` and, for an incomplete run, `X-Evidentia-Collection-Reason`. Three request bodies take a new optional limit from 1 to 100000: `max_findings` (`aws`), `max_mfa_users` (`okta`) and `login_history_max_rows` (`snowflake`). A value outside that range gives 400 `invalid_field`. No route, field or status code was removed. |
| **NORMATIVE** | **2026-12-25** | **Completeness in the Assessment Result (v0.14).** `gap analyze` takes `--collection-manifest PATH` (repeatable) and `--allow-incomplete`, reads `FINDINGS.json.manifest.json` next to the findings, and exits 4 when the embedded evidence is incomplete. `POST /api/gap/export` takes the optional fields `findings` and `collection_manifests`. `gap_report_to_oscal_ar()` and `export_report()` take the optional parameter `collection_manifests`. The document states completeness in the properties `collection-completeness`, `collection-run-id` and `collector-id`, which are PROVISIONAL like the run record. Nothing was removed or renamed. |
| **NORMATIVE** | **2026-12-25** | **Access to the API (v0.14.0).** The deprecation policy gains a security exception, and this release uses it. Without a token, only a caller on the server's own machine is let in, with the role from the new `--loopback-role`, `EVIDENTIA_API_LOOPBACK_ROLE` or `create_app(loopback_role=...)`, or with the `default_role` of a configured policy file. Everybody else gets a 401, whose `detail` is now the structured object and no longer a string. An RBAC policy file that omits `default_role` denies whoever it does not list: in the API on every path that is not open to everybody, and in the CLI for every command that is not. `GET /api/health` gains the nullable `loopback_role`. |
| **NORMATIVE** | **2026-12-25** | **v0.14: new "Persisted data" section.** Data that an earlier release of the same major version wrote stays readable. 1.0.0 will read data from 0.11 and later as well. A former name in a file works until the release that the deprecation calendar gives for its removal. Going back after a newer release wrote is not supported. A file whose `schema_version` is a higher number than the reader knows is refused or left out with a warning, and it is not overwritten. For such a file `collect entra-m365` ends with 1 instead of 2, and `collect incident-clock` with 1 instead of 77. The REST API has the new error key `newer_schema_version` (409 for stored data, 400 for data in the request). New module `evidentia_core.schema_version`. No removals, no renames. |
| **NORMATIVE** | **2026-12-25** | **Additions of v0.14.0.** This row names them in one place, and what joined the release later has a row of its own below. The rows above explain the run record, exit code 4, completeness, access and persisted data. No model field, command, option, route, tool or variable was removed or renamed. Models (section 1): `GapDiff.frameworks_missing_from_head`. CLI (section 3): the options `--allow-incomplete`, `--collection-manifest`, `--max-findings`, `--max-mfa-users`, `--login-history-max-rows` and `--loopback-role`. Exit code 3 means that a check ran and its answer is no, 4 that evidence is missing and 5 that nothing was checked. [exit-codes.md](exit-codes.md) lists the commands, and which of them [used another number before](exit-codes.md#moving-from-a-version-before-v0140). The JSON of `conmon check` and `conmon health` has `left_out_slugs`, `unreadable_records` and `unreadable_files`, that of `conmon series` has `unreadable_records` and `unreadable_files`, and `newer_version_unreadable` for each observation, that of `poam calendar` has `unreadable_records`, and that of `oscal verify` has `status`, `skipped_checks` and `collection_completeness`. `oscal verify` accepts the signing predicate on [both domains](verification.md#two-sets-of-identifiers). Library (section 5): the parameter `create_app(loopback_role=...)`. No new name is in section 5, so none is frozen. The ones that a package exports include `CollectorValidation` in `evidentia_core.audit`; `CadenceEvidence`, `read_cadence_evidence`, `SeriesEvidence`, `read_series_evidence` and `resolve_slug_alias` in `evidentia_core.conmon`; `UnusableFrameworkError` in `evidentia_core.gap_analyzer`; `REMOVED_FRR_IDS` and `removed_requirements` in `evidentia_core.fedramp`; and `CollectionManifestError` and `CompletenessCheck` in `evidentia_core.oscal`. New modules, such as `evidentia_core.exit_codes` with `ExitCode` and `evidentia_core.schema_version`, hold more. REST (section 6): the query parameter `include_manifest` with two response headers, a limit in the body of three collector routes, `findings` and `collection_manifests` in `POST /api/gap/export`, `loopback_role` in `GET /api/health`, the error keys `authentication_required` and `newer_schema_version`, and the report fields named above in the answers of `/api/gap/diff`, `/api/conmon/check`, `/api/conmon/health`, `/api/conmon/series` and `/api/oscal/verify`. MCP: no new tool or parameter; the results of `gap_diff` and `verify_signed_artifact` have the new report fields. Variables: `EVIDENTIA_API_LOOPBACK_ROLE`. |
| **NORMATIVE** | **2026-12-25** | **Lists compared with the code (v0.14.0).** The commands `init`, `doctor`, `version` and `traceability` and the global option `--rbac-tenant` were missing from section 3. `EVIDENTIA_API_AUTH_TOKEN_FILE`, which the API has read since v0.8.1, joins the table of variables. `EVIDENTIA_RBAC_TENANT` is named as PROVISIONAL. The options for threshold defaults no longer include `--health-score-weights`, which no release had. The prefixes `/api/version` and `/api/collect` were missing from section 6. |
| **NORMATIVE** | **2026-12-25** | **Description of `verify_signed_artifact` (v0.14.0).** The description of this MCP tool now names the field `collection_completeness` of its report. The captured contract in the test suite records the new text. The names, parameters and schemas of all tools are unchanged. |
| **NORMATIVE** | **2026-12-25** | **Two fields of the gap report (v0.14.0).** `GapAnalysisReport` gains the optional fields `system_name` and `inventory_sha256`. The reader of Evidentia inventories fills the first from the `system_name` key of the file, and the rows of `GET /api/gap/reports` carry it as well. The second is the SHA-256 of the text of an inventory in the body of `POST /api/gap/analyze`. Such a report has `inventory_source: null`, no longer the path of a temporary file on the server, and the gap store keeps it under its text, organization, system name and frameworks. The next run with the same four replaces it, and its links to tickets go with it. Stored reports keep their keys. |
| **NORMATIVE** | **2026-12-26** | **Answers of the server in the OpenAPI document (v0.14.0).** Every operation except `GET /api/health` and `GET /api/version` documents the 401 `authentication_required` and the 403 `rbac_denied`. The operations of the areas that keep data document the 409 `newer_schema_version`, which this page had named as an exception. Only the document changed: the API gives the same answers as before. |
| **NORMATIVE** | **2026-12-27** | **Write rights of a SQL login (v0.14.0).** A default changes: `collect sql` no longer creates a temporary table on a PostgreSQL or MySQL server to learn whether its login can write. It reads the rights of the login from the catalog. The new option `--active-write-test`, off by default, and the new body field `active_write_test` of `POST /api/collectors/sql/postgres/collect` and `POST /api/collectors/sql/mysql/collect` add the old test. A value that is no boolean gives 400 `invalid_field`, and so does `true` for the other three SQL routes; their command exits 2. The finding `EVIDENTIA-WRITE-PRIV-DETECTED` keeps its id and status and now depends on the rights that the login holds, no longer on `default_transaction_read_only` or `read_only`. A login that holds none has no finding even when the server accepts writes, and a superuser has one even when its transactions are read-only by default. Rights that the old test could not see count as well, such as ownership of a materialized view, the `REPLICATION` attribute and `ALTER SYSTEM` on a parameter in PostgreSQL, or `ROLE_ADMIN` in MySQL. SQL Server and Oracle are asked for the same broad roles and privileges as before, and a right on a single object gives no finding there. When `TEMPORARY` on the database is the only right, the severity is `low`. Its `raw_data` gains `write_rights`, `write_access_method` and `active_write_test`, and `can_create_temp_table` can be `null`. When the catalog does not answer, the run is incomplete with the reason `write privilege: not determined`. For MySQL that includes a login without a proven right to write that holds a right the collector does not judge, such as `EXECUTE` or `PROXY`; for SQL Server it includes a role membership that the server returns as `NULL`, and `is_sysadmin`, `is_db_owner` and `is_db_datawriter` are then `null`. |
| **NORMATIVE** | **2026-12-27** | **Several SAM records of one firm (v0.14.0).** A registry lookup by UEI (`sam-exclusions` and `sam-entity`) that returns more than one record has the `lookup_outcome` `found`, no longer `ambiguous`, when every record carries that UEI. A complete `sam-exclusions` lookup of this kind therefore exits 0 instead of 4. `ambiguous` stays for a lookup by name and for records of different firms. The four values, the models and the schemas are unchanged, and a result that an earlier version wrote with `ambiguous` still loads. |
| **NORMATIVE** | **2026-12-27** | **Default window of a cadence series (v0.14.0).** A default changes: without a start date and a look-back, `conmon series`, `POST /api/conmon/series` and the MCP tool `conmon_series` no longer always take 365 days. The window is long enough for two intervals of the cadence with tolerance, and never shorter than 365 days, so the default changes for semiannual and longer cadences only. An explicit look-back or date still wins. With an end date and neither a start date nor a look-back, the default changes for every cadence: its length counts back from the end date and no longer from today, so a past period can be judged. An end date in the future does not move the start. A look-back still counts from today. `lookback_days` accepts `null` in the REST body and in the MCP tool, and that is the new default. The `series` verdict of `conmon check` uses the same window. `CadenceSeries` gains `window_basis` (`dates`, `lookback_days`, `cadence`, `twelve_months`, or null in a series that an earlier version wrote) and `two_intervals_days`. The description says which window was used and why. |
| **NORMATIVE** | **2026-12-27** | **Unsigned MCP answers (v0.14.0).** Additions: with signing on, every result has the metadata key `evidentia/signature-status` (`signed`, `failed`, `not_covered`), also a result without an envelope and the tool-error result of a call that raised, and a failed signature writes `evidentia.sign.signing_failed`. A signer factory that fails still gives an error; that error now has the status `failed` and writes the same event. The Sigstore signer resolves a new identity token when the one it holds has expired. A token that the operator passed explicitly is not replaced. A signer that returns nothing or an empty value has failed: `signature` is null and `signing_error` is set. The envelope has no new field. |
| **NORMATIVE** | **2026-12-27** | **Where a credential of the server may go (v0.14.0).** This release uses the security exception of the deprecation policy. Up to v0.13.3 a REST request named the host, and the server sent its own credential there. The `read` role was enough for the collectors, and a server without a token and a policy file gave that role to everybody. Now the operator decides. Each integration accepts the documented hosts of its vendor, and `EVIDENTIA_COLLECTOR_ALLOWED_HOSTS` adds others; databases, Tableau Server and GitHub Enterprise always need an entry, and so does an `org_url` of Okta with a path. `block_private_ips: false` works only for a host with an entry. A key or certificate file has to be in `EVIDENTIA_COLLECTOR_KEY_DIR`, and `profile` of the AWS route has to be in `EVIDENTIA_COLLECTOR_ALLOWED_AWS_PROFILES`. `model` of `POST /api/explain/...` and `POST /api/risk/generate` has to be a plain name, because LiteLLM reads an address out of some names; the operator sets any other model with `EVIDENTIA_LLM_MODEL` or `llm.model` in `evidentia.yaml`. A refusal is a 403 with the new error key `not_allowed_by_operator` and the fields `field`, `setting` and `example`; an address without a single reading, or with `http://` for Okta or Tableau, is a 400 `invalid_field`. These routes answer that way before they look for the credential, so a 503 `credentials_missing` can turn into one of them. No credential follows a redirect or a link to another origin, on the command line either; only the Snowflake driver still handles redirects by itself. [The recipe](wiki/2-guides/run-collectors.md#moving-from-a-version-before-v0140) has one example per integration. |
| **NORMATIVE** | **2026-12-27** | **Proxies, other sites and alerts (v0.14.0).** The same exception covers the first two of these changes. `EVIDENTIA_TRUST_PROXY_HEADERS=1` believed `X-Forwarded-For` from everybody, and now only from a proxy on the same machine or in the new `EVIDENTIA_TRUSTED_PROXIES`. A request that carries a credential and changes something gets a 403 with the new error key `cross_origin_refused` if the browser says that it comes from another site; an origin in `create_app(cors_origins=...)` is allowed, and a program that sends neither `Origin` nor `Sec-Fetch-Site` is not affected. The third repairs the guard for webhook addresses: an alert no longer follows a redirect, its address is checked at every delivery, it goes to the receiver directly and no longer through the proxy of `http_proxy` or `https_proxy`, and offline mode refuses alerts by webhook or mail to a host outside [its list](air-gapped.md#what---offline-guards). |
| **NORMATIVE** | **2026-12-28** | **Readers that name what they cannot read (v0.14.0).** Additions: the MCP tool `conmon_check_state` returns `unknown_slugs` and `left_out_slugs`, and the REST API has the error key `catalog_manifest_invalid` (503), for a manifest of imported catalogs that cannot be read. `GET /api/frameworks/{framework_id}`, `GET /api/frameworks/{framework_id}/controls/{control_id}`, `GET /api/catalog/where`, `GET /api/catalog/license-info/{framework_id}` and `POST /api/explain/{framework}/{control_id}` document it. The two `catalog` routes accept a former framework ID and answer with the current one. The `explain` route does so too, and the report of a new gap analysis has the current one as well. In the gap store, it replaces the report on the same inventory that an earlier release stored under the former ID, and that key is gone. A command that looks up a former name prints a line on standard error. The descriptions of the MCP tools `conmon_check_state`, `gap_analyze` and `gap_analyze_sarif` name the new fields and refusals. Refused now: an OSCAL requirement without a `control-id`, and a completed questionnaire with an unknown `format`. No names were removed. |
| **NORMATIVE** | **2026-12-27** | **Stores that keep every change (v0.14.0).** The deprecation policy gains a data loss exception, and this release uses it for POA&M items. `POST /api/poam/items` with the ID of a stored item no longer replaces it. The answer is a 409 `already_exists`, or a 201 with the stored item if the request repeats it. `PUT /api/poam/items/{id}`, the `POST` of a milestone, `poam create --overwrite`, `poam update` and `poam milestone add` now follow the rules that the milestone `PATCH` had: a status does not go back, a completed or verified milestone cannot be left out, and one that is finished when it first appears needs an `evidence_ref`. The rules, for the `PATCH` as well, also keep the `evidence_ref` of a finished milestone from being cleared, and two milestones of an item from having the same `id`. They keep the stored `created_at` of the item and of its milestones. A change against the rules gets a 400 `invalid_body`, or a 422 for the `POST` of an item, and exit code 1. `poam create` exits 1 if it had to refuse an item or could not read a stored one. A change holds the lock of its store from the read to the write. If the lock cannot be taken, the answer is a 503 `store_locked` or exit code 1, and nothing is changed. The answers of these lists gain the field `unreadable_records`: `/api/poam/items`, `/api/poam/calendar`, `/api/tprm/vendors`, `/api/tprm/concentration`, `/api/model-risk/models`, `/api/governance/challenges`, `/api/governance/metrics`, `/api/governance/workflows`, `/api/retention`, `/api/ai-gov/acquisitions`, `/api/gap/reports` and `/api/evidence/{lineage_id}/history`. `GET /api/ai-gov/systems` and the two text reports send the number in the header `X-Evidentia-Unreadable-Records`. `ConcentrationReport` gains the field too. The alerts of `conmon watch` are remembered for each channel. The entries of `conmon dedup-list --json` and `GET /api/conmon/dedup-list` gain `channel`, the answer of the API also `unreadable_records` and `file_unreadable`, and `AlertDeduper.should_suppress()` and `mark_dispatched()` the optional parameter `channel`. New variable: `EVIDENTIA_EVIDENCE_STORE_MODE`. A server does not start if its value is unknown, and answers 503 `feature_unavailable` if evidence cannot be saved with that access. No model field, command, option, route or variable was removed or renamed. |
| **NORMATIVE** | **2026-12-27** | **Roles on the command line (v0.14.0).** With a policy file, every command asks for the role of its REST counterpart before it runs, and a denied one exits 77. `serve`, `version`, `doctor` and `mcp doctor` stay open. `eval stub-smoke` and `traceability emit` are for a `reader`, but a signature that goes to Sigstore needs an `editor`. Until v0.13.3 only 13 commands asked. This uses the security exception of the deprecation policy, because a file that names a `reader` promised a limit that most commands did not keep. A policy file that cannot be read stops a command with exit code 1. A blank `--rbac-identity` or `--rbac-tenant`, or an identity such as `@@acme` that has only a tenant, is a usage error (exit code 2), also without a policy file. Nothing else changes without one. [If you had a policy file before v0.14.0](wiki/3-concepts/rbac-and-multi-tenancy.md#if-you-had-a-policy-file-before-v0140) says what to add to it. |
| **NORMATIVE** | **2026-12-27** | **Who a governance record names (v0.14.0).** `Workflow`, `WorkflowStepEvent` and `EffectiveChallenge` gain the optional field `attribution`: the kind of caller, its identity, and whether the name in the record is only claimed. Stored records load without it. Whoever signed in to the API under a name of their own is the initiator, actor or challenger. A request that names somebody else gets a 403 with the new key `actor_mismatch`, and a command with a configured identity exits 2. `actor` in the body of `POST /api/governance/workflows/{workflow_id}/advance`, `--actor` and `--challenger-email` are optional for a caller with an identity. A name has to be one line of at most 320 characters (400 `invalid_field`, or exit code 2). A new workflow or challenge gets its status, history and times from Evidentia, whatever the request says, and it no longer replaces a stored one with the same ID (409 `already_exists`). `AuthResult` gains the optional field `shared` for a credential that proves no person, and the provider for the API token sets it. |
| **NORMATIVE** | **2026-12-27** | **One audit record for each outcome (v0.14.0).** Every command and API request that changes, sends, signs or checks something leaves an event about its outcome, also if it fails or is refused. A second one follows if the run ended worse than the first one says. That event and all others of the same run have the new field `evidentia.operation`. A record without details of its own has `evidentia.result`, too. `EventAction` gains 20 values: the prefixes `TPRM_*`, `MODEL_RISK_*`, `PROJECT_*` and `GAP_*`, and new ones under `CONFIG_*`, `AI_*`, `INTEGRATIONS_*` and `CONMON_*`. Fourteen values that nothing emitted before are emitted now, and four are documented as reserved. `evidentia.verify.digest_passed` and `digest_failed` come once for each document. No value was removed or renamed. The [log schema](log-schema.md) has the fields and every event. The server writes them to its log however it is started, and `--json-logs`, `--verbose` and `--quiet` hold for it as well. The new variables `EVIDENTIA_API_JSON_LOGS` and `EVIDENTIA_API_LOG_LEVEL` do the same. The [table of variables](#env-var-public-contract-v097-new) does not list them, so neither is frozen. |


### Public registry collection contract (v0.13)

The public exports in `evidentia_collectors.registries` are `RegistryCollector`,
`RegistryLookupRequest`, `RegistryLookupResult`, `RegistryObservation`,
`SourceRead`, `RegistryDiagnostic`, `RegistryManifest`, `RegistryContext` and
`RegistryInputError`. The collector class is imported lazily. Model and schema
imports do not require the optional XML verifier. `collect_v2(request)` returns
the authoritative complete result; `collect(request)` returns findings only.
Underscore modules, source adapters and trusted test capabilities remain internal.

A request selects one of eleven finite registries, its exact typed target and an
optional scope label. It has no credential, URL, path, trust override or activation
field. Results preserve lookup outcome, traversal status and freshness separately,
with literal native observations, complete finding copies, source reads and a
cross-checked manifest. Source evidence carries no inferred compliance decision.

`collect registry --registry SELECTOR --request-file PATH [--output PATH] [--allow-incomplete]`
applies read authorization before file access, limits input to 65536 bytes and
reserves a safe output before collection. It emits complete JSON, bounded to
4 MiB. Exit 0 requires complete found/not_found evidence with current_observation
or non-stale dated_snapshot freshness. A result that is ambiguous, partial,
unavailable, stale or of unknown freshness exits 4, or 0 with
`--allow-incomplete`. Operational failure exits 1, invalid input exits 2 and read
denial exits 77. Output identity is bound to the original detached request.

`POST /api/collectors/registry` uses operation ID `collect_registry`. Real API
authentication and read RBAC precede actual-byte streaming and collection in one
worker. Valid full results, including partial/unavailable results and explicit
verifier dependency failures, return 200. Invalid input returns 422, auth denial
401/403, exact collector-package absence 503, and internal/result failures 500
with fixed messages. A missing XML root produces missing_extra before I/O; a
broken dependency produces dependency_failure, never a false uninstalled claim.

The console uses the same finite request and full response contract. Authentication
is revalidated before each actual API call. SSL Labs live selection makes no
network call. Candidate pages show at most twenty observations, each visible
field at most 16 KiB, and the full validated JSON download preserves the original
UTF-8 bytes. Native integer/float tokens and source timestamp precision are
rendered from their original JSON spans. The [registry design](designs/registry-collector-design.md)
defines source scope, dated snapshots, signature policy and the exact approved
FedRAMP publisher-data exception.

### Incident clock collection contract (v0.13)

The public exports in `evidentia_collectors.incident_clock` are
`IncidentClockCollector`, `IncidentClockRequest`, `IncidentClockResult` and
`IncidentInputError`. The collector requires an issued authorization for the
selected request. `collect_v2(request)` returns the complete result;
`collect(request)` returns its informational finding view. Underscore modules,
provider adapters, profile bootstrap helpers and in-process authority objects
remain internal.

One request selects a provider, profile alias, exact record ID and clock alias.
Jira and PagerDuty permit explicit native occurrences; PagerDuty requires a
nonempty, timezone-aware interval of at most 366 days. Requests cannot supply
credentials, origins, headers, source queries, workflow definitions or trust
overrides. Trusted profiles grant exact records and clocks to named API
principals; `allow_local_cli` separately grants local command use.

Full results retain source state, clock state, native timestamp cells, exact
decimal seconds, admitted events, read receipts, definition and profile-binding
hashes, diagnostics, a summary finding and a manifest. Source completeness applies
only to the selected visible scope. A missing or ambiguous event, invalid
instant, reversed order or incomplete traversal cannot produce an elapsed value.
Workflow labels do not establish human determinations or legal deadlines.

`collect incident-clock --provider SELECTOR --request-file PATH [--profiles-file PATH] [--output PATH] [--allow-incomplete]`
applies read authorization before file metadata access. Input is at most 16 KiB;
the trusted profile file is at most 64 KiB. Output is reserved before collection
and published atomically with original input/output identity checks. Full JSON
is at most 16 MiB. Complete sources exit 0, including unresolved or reversed
clocks. Incomplete/unavailable sources publish the full result and exit 4, or 0
with `--allow-incomplete`. Invalid input exits 2; authorization/profile refusal
exits 77; operational and broken-feature failures exit 1. Failed output never
replaces an existing file with a partial result.

`POST /api/collectors/incident-clock` has operation ID `collect_incident_clock`.
Real API authentication and read RBAC precede actual-byte streaming, then profile
authorization, then credential resolution. `EVIDENTIA_INCIDENT_CLOCK_PROFILES_FILE`
is loaded lazily per admitted request unless an immutable store was injected.
Bad requests return 400, bodies above 16384 bytes 413, wrong media types 415,
profile refusal 403 and internal/publication failure 500. Valid source results
return 200 regardless of source or clock state. Messages do not expose profile,
credential, source-body or internal exception details.

Only genuine collectors-root or incident-feature absence makes this operation
unavailable with 503 before body/profile I/O. Failed existence probes, missing
transitive dependencies, broken modules and missing/non-callable provider exports
refuse API startup or the CLI before request/profile/provider work. Thus a
missing enterprise-retention parser dependency can leave the registry router
unavailable while the installed incident feature refuses full application
startup. This preserves each feature's dependency contract.

The console refreshes read authentication immediately before POST, binds results
to the original request, discards stale completions and validates native source
and exact clock correspondence. It reads at most 16 MiB of actual UTF-8 response
bytes, independently of Content-Length. Twenty events are shown per page, with
4 KiB field previews. Full downloads preserve the original validated JSON. Hash
fields retain their evidence identity; the browser does not independently verify
raw publisher bodies that are not included in its response.

All observed providers use owned verified transport with fixed templates and
finite traversal/publication bounds. Tests and demo cases are synthetic. Live
provider access, entitlement and workflow correctness remain unverified. See the
[incident clock design](designs/incident-clock-collector-design.md) and
[operator guide](wiki/2-guides/run-collectors.md#incident-workflow-clocks).

### SCAP import contract (v0.13)

The public exports in `evidentia_collectors.scap` are `collect_scap_bytes`,
`collect_scap_file`, `ScapCollectionResult`, `ScapCompletionAssertion`,
`ScapSourceProfile` and `ScapError`. Underscore modules, prepared import objects,
clock seams and adapter helpers are internal. Existing collector APIs and
response schemas retain their contracts.

An import requires an explicit source profile and zero-based assessment index.
Supported profiles are `xccdf-1.2-results`, `oval-5.8-core-results`,
`oval-5.11.2-core-results` and `oval-5.12.3-core-results`. The result carries exact
source byte/hash binding, the complete decoded native graph, the selected
assessment, a summary finding, manifest, completion provenance, nullable
evidence artifact, availability reasons, cadence association and diagnostics.
Native outcomes do not establish compliance. Source references and instructions
remain inert. Source authenticity and full XSD/platform validation are outside
this contract.

`collect scap --file PATH --source-profile PROFILE --assessment-index INDEX`
returns the full result by default. `--output-view artifact` selects artifact
JSON; an unavailable artifact exits 2 without opening its destination.
`--output PATH` uses bounded, checked file publication; otherwise output uses
stdout with fixed failures and no delivery retry. Read-role refusal precedes
adapter access. Optional `--completion-assertion PATH` requires `--asserted-by`
for caller-declared provenance. `--cadence-slug` associates an existing cadence
definition without scheduling collection. A result whose assessment holds no
evaluated outcome is published before exit 4, which `--allow-incomplete` turns
into 0.

`POST /api/collectors/scap/collect` accepts raw `application/xml` with identity
encoding after configured-provider authentication and read authorization. Query
fields are the required `source_profile` and `assessment_index`, plus optional
`cadence_slug`. The optional `X-Evidentia-SCAP-Completion-Assertion` header is
strict ASCII JSON, at most 2,048 bytes. Its six fields bind schema version, source
hash, profile, selection, completion timestamp and reference. The API supplies
the actor from the authenticated provider and principal; the caller cannot
choose it. OVAL assertions do not turn generator timestamps into assessment
completion, and XCCDF rejects caller completion assertions.

The source limit is 8 MiB and the full result limit is 16 MiB. Independent
structural and decoded-size bounds apply even below the raw limit. CLI
preparation, optional sidecar I/O, source processing and publication share the
original 60-second deadline and UTC anchor, with a 10-second publication reserve.
The API starts that clock after media, query, assertion-header and
actor-provenance admission, before consuming the body.
Unsupported, malformed, unsafe or over-limit input cannot return a partial
success. Genuine missing optional support is distinguished from broken installed
support. Fixed error messages keep source values and internal exceptions out of
error responses.

The console validates the complete response and cross-copy correspondence before
replacing the last good result. Result downloads preserve the full JSON; artifact
downloads preserve the validated artifact. Saving remains a separate authorized
action through the evidence store. Stable artifact identity does not advance its
version, and duplicate version-1 saves retain append-only refusal. See the
[SCAP operator guide](scap-collectors.md) for exact limits and error behavior.

### Native catalog source contract (v0.13)

`ControlCatalog.native_source` and `CatalogControl.native_source_ref` are additive
optional fields. A bundle retains ordered source documents, occurrences, fields,
context, references and digest bindings. Explicit native null and absent values
remain distinct. Projection references do not duplicate documents or add
assessment controls. Loading verifies the native bundle and its projection; a
syntactically valid hash alone does not establish publisher authenticity.

`GET /api/frameworks/{framework_id}/native-source` requires the exact
`bundle_sha256` of the selected generation. The admitted frameworks are `au-ism`,
`cisa-scuba` and externally imported `bsi-grundschutz-plus-plus`. A changed
generation returns 409; unavailable or invalid native source and processing
deadline errors retain fixed codes. CLI `catalog show --native-source` prints
the complete bundle; with `--control`, it prints the bound occurrence and its
context. No existing CLI leaf is removed or renamed.

`POST /api/catalog/import-native` accepts only the pinned BSI profile and exactly
three inline UTF-8 documents. It rejects extra fields, duplicate keys, invalid
Unicode, unsupported media/encoding and nonmatching source bytes. Authentication
and write authorization run before request-body consumption. Raw body admission
is 16 MiB, with an 8 MiB aggregate source limit. CLI native import requires both
`--native-profile` and `--source-dir`, and refuses legacy overrides. Neither
surface downloads source files or accepts their license terms.

Both ordinary and native CLI/API writers use the same local manifest transaction.
Imports publish immutable payload generations. Removal updates registration and
retains prior files. CLI imports require `write` and removals require `admin`
before source-path access, matching the HTTP roles. Without a policy file
the CLI lets its user do both, while over HTTP a caller on the server's own
machine has the loopback role. Unsupported storage fails closed; the
supported local filesystem boundaries and older-writer limits are documented
in the [catalog guide](wiki/2-guides/manage-catalogs.md#publication-and-storage-limits).

Write errors carry a bounded publication observation with an error code that
matches the envelope. The observation distinguishes unchanged, committed and
indeterminate outcomes. A failed response must not be treated as proof of
rollback. Process interruption is not converted into an ordinary HTTP result.

The fifteenth MCP tool, `get_catalog_native`, has a closed framework/digest input
and complete validated native output. It requires a configured CIMD registry
and a literal grant for this tool, even where the older tools allow no-registry
operation. Authorization precedes argument processing, loading, cache use and
signing. Default migration adds no grant; paths, imports and remote fetching
are not part of this read-only tool. The original fourteen schemas and the
existing payload-signature envelope remain unchanged.
