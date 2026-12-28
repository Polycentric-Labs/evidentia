# Evidentia threat model

> Public threat model for Evidentia, capturing the external input
> surfaces, the sanitization layers that protect them, and the
> currently-acknowledged gaps. Reviewed each release per
> [`docs/release-checklist.md`](release-checklist.md) Step 5;
> tracked alongside [`docs/enterprise-grade-accepted-findings.md`](enterprise-grade-accepted-findings.md)
> (the per-finding rationale appendix for static-analysis accepts).

## Offline AI boundary

Offline AI generation supports Ollama and local OpenAI-compatible servers, including vLLM. These calls use a dedicated HTTP transport with environment proxies disabled and redirects refused. The setting is not a process-wide network sandbox; enforce host or container network isolation as well.
The dedicated completion path bypasses LiteLLM provider dispatch, model
discovery, tokenizer downloads, callbacks and shared client caches. It
validates the effective local/private endpoint and rejects unsupported
per-call routing options before dispatch. It supports text messages,
function schemas and sync or async streaming.

In-process vLLM loading is deferred for v0.13. Use a separately running
local OpenAI-compatible server; the [roadmap](ROADMAP.md#offline-in-process-inference-follow-up)
records the qualification needed before an in-process adapter can return.

Keep routing configuration stable and restrict the server's own network
access. These controls cannot constrain arbitrary in-process code, all
dependency import-time activity or forwarding by a local server. Doctor
and status reports are diagnostics, not completion probes or isolation
proof. Earlier review entries below describe historical guards; use
[Air-gapped deployments](air-gapped.md) for current configuration rules.

**Last full deep-pass**: 2026-05-01 (v0.7.6 P1 Q2). 54 surfaces
walked across 5 tiers. **0 HIGH, 0 MEDIUM, 3 LOW** — all
design-choice or pre-existing intentional patterns. v0.7.5
sanitization patterns confirmed at every callsite.

**Targeted updates since the last deep-pass** (per
[`docs/release-checklist.md`](release-checklist.md) Step 5): **v0.10.12** added
the multi-console web REST surface (the SSRF / anti-DNS-rebind network-guard
chokepoint now also covers the Tableau publish endpoint — a credential-exfil
sink found and fixed this cycle, see the network-egress section) and the
OMB M-25-21 high-impact AI-governance surface (additive; the legacy M-24-10
path is retained-deprecated). No new open HIGH/MEDIUM findings.

---

## Why this doc exists

- Auditors + integrators get a single canonical place to map
  "what does Evidentia do with my data?" to "what stops it from
  doing the wrong thing?"
- Pre-release-review v4's G5 gate (CISA Secure by Design Pledge
  alignment) refuses to advance past Step 1 on a minor release
  if `docs/threat-model.md` is missing or > 180 days stale. This
  doc satisfies G5 ahead of the v0.8.0 minor.
- Future deep-pass reviews diff against this doc rather than
  starting from scratch — coverage decay shows up as new
  un-sanitized surfaces vs. the prior version.

---

## Trust boundaries

Evidentia runs on the operator's machine + their controlled
infrastructure. Trust boundaries cross at:

1. **CLI flags + arguments** (operator-controlled; trusted)
2. **Environment variables** (operator-controlled; trusted for
   config, gated for secrets — see "Secret handling" below)
3. **File system reads** (operator-controlled paths; resolved
   through `validate_within` for any user-controlled path)
4. **REST API request bodies** (browser / consumer / CI;
   semi-trusted — Pydantic-validated with `extra="forbid"`)
5. **OSCAL / YAML / JSON deserialization** (semi-trusted — safe
   parsers + strict Pydantic models; never `pickle`, never
   `yaml.unsafe_load`, never `eval`)
6. **Network egress** (LLM providers, Sigstore/Rekor, GitHub,
   PyPI; HTTPS-only with cert validation; air-gap mode refuses
   non-loopback)
7. **Subprocess execution** (only `gpg` for AR signature
   verification; always `shell=False`)

Trust ranks: CLI flags + env > file system > REST body > OSCAL
input > LLM response (treated as untrusted by contract — see
v0.8.0-plan §DFAH for the determinism harness).

---

## Surface coverage by tier

54 external input surfaces grouped into 5 tiers.

### Tier A — REST API request handlers (16 surfaces)

**Status**: clean. The core analysis handlers are Pydantic-protected
with `extra="forbid"`; the later collectors + integrations routers
(`/api/collectors`, `/api/integrations`) accept `dict[str, Any]` bodies
validated explicitly per-field with `HTTPException(400)` on malformed
input (the F-V08-DAST-3 invariant; since the 2026-07-06 error-shape
convergence every deliberate 4xx/5xx carries the structured
machine-readable `detail` — `{error, ..., message}`, see
`evidentia_api.errors`), and the SSRF private-IP guard is
applied to every body-controlled outbound host — including the Tableau
publish `server_url` (closed v0.10.12).

- 16 REST endpoints under `/api/*` (POST `/api/gap/analyze`,
  POST `/api/risk/generate`, POST `/api/gap/diff`, etc.)
- Pydantic validation on every request body
- Path validation via `validate_within` for any file path or
  gap-store key flowing through the request
- Network guards on LLM `model` + `api_base` request fields via
  `evidentia_core.network_guard.check_llm_model()`
- CORS origin allowlist on the FastAPI app
- `/api/oscal/verify` answers `status: not_verified` for a
  metadata-only AR. Nothing was checked, so it is neither a pass
  nor a failure

### Tier B — CLI + file deserialization (18 surfaces)

**Status**: clean. All using `safe_load` + Pydantic models.

- `evidentia gap analyze` (inventory path, findings, output,
  frameworks, organization, system_name, optional GPG signing)
- `evidentia risk generate` (gap report path, gap-id filter, model)
- `evidentia catalog` (import, list, show)
- `evidentia.yaml` parsing — `yaml.safe_load` + `EvidentiaConfig.model_validate`
- Bundled + user-imported catalogs via `resolve_catalog_path` with
  allowlist
- OSCAL Assessment Result deserialization via Pydantic models

### Tier C — Network egress + collector integration (10 surfaces)

**Status**: clean except for 1 LOW finding (informational; see
"Accepted findings" below).

- Collector credential env vars (`COLLECTOR_*`) — trusted import
  paths; per-variable character-set allowlist optional for v0.8.0
- LLM provider requests — fixed HTTPS endpoint per provider;
  model + api_base validated against network_guard
- Sigstore / Rekor verification — hardcoded HTTPS; offline-mode
  blocks
- GitHub releases API — hardcoded endpoint; offline-mode blocks
- Config `llm_api_base` validation via `network_guard.check_llm_model()`
- HTTP proxy configuration via standard Python env vars
- TLS certificate validation: `verify=True` default everywhere
- DNS resolution pre-flight via `is_loopback_or_private()` —
  enforces RFC-1918 / loopback-only when `--offline` is set

### Tier D — OSCAL deserialization + verification (7 surfaces)

**Status**: clean except for 1 LOW finding (legacy compatibility;
see "Accepted findings" below).

- OSCAL Catalog parsing (groups → controls → enhancements)
- OSCAL control prose extraction (recursive parts concatenation)
- OSCAL component-definition import
- CISO Assistant JSON export parsing
- Gap report (Assessment Result) loading + verification
- Per-resource SHA-256 digest verification
- GPG signature verification — `shell=False` subprocess to `gpg`

### Tier E — Internal data flow + context injection (3 surfaces)

**Status**: clean except for 1 LOW finding (deferred; see
"Accepted findings" below).

- Risk-context file path (`context_path` parameter)
- LLM prompt generation — structured data only; no free-text
  user prompts that could template-inject
- Evidence reference resolution — metadata annotations only; no
  external URL dereferencing

---

## v0.7.5 sanitization checklist (validated at every release)

- [x] Path-traversal protection via `validate_within()` at 14+
      callsites (added v0.7.5 S1; landed in
      `evidentia_core.security.paths`)
- [x] Request validation: Pydantic `extra="forbid"` on all REST
      schemas
- [x] Safe deserialization: `yaml.safe_load`, `json.load` +
      `model_validate` (never `pickle`, `eval`, `yaml.unsafe_load`)
- [x] Subprocess safety: `shell=False` on all calls (only `gpg`
      for AR signature verification)
- [x] LLM provider gating: `check_llm_model()` whitelist +
      `api_base` validation
- [x] Environment-variable interpolation: ReDoS-safe regex
      (bounded character class, not polynomial alternation; v0.7.5
      S2 fix in `evidentia_core/models/catalog.py`)
- [x] Gap-store key validation: 16-hex-character format enforced
      (no path injection)
- [x] Offline-mode enforcement: `network_guard.set_offline(True)`
      flips a process-wide flag that refuses non-loopback targets
- [x] Stack-trace redaction: API errors logged internally via
      `evidentia_core.audit.logger`, returned externally as generic
      500s correlated by `request_id` (v0.7.5 S3 fix in
      `routers/integrations.py`)

---

## Accepted findings

### LOW — informational / design-choice

The 3 LOW findings from the v0.7.6 deep-pass don't block release.
Each is documented for transparency:

#### C1 — Collector credential env scope (LOW)

- **Issue**: `COLLECTOR_*` environment variables lack a
  per-variable character-set allowlist. A malformed env value
  could pass through to the collector untouched.
- **Mitigation in place**: Collectors are trusted code paths.
  Users only run collectors against systems they own.
- **Action**: Document expected character set in collector docs;
  defer regex enforcement to v0.8.0 once the collector framework
  stabilizes around the v0.7.7 SQL-family additions.

#### D1 — Legacy gap-report `inventory_source` optional (LOW)

- **Issue**: Pre-v0.7.0 gap reports may lack the
  `inventory_source` field; the loader falls back to
  `organization`.
- **Mitigation in place**: Acceptable legacy support boundary.
  New reports (v0.7.0+) populate `inventory_source`, except those
  of an inventory in the body of a request, which has no file. They
  are stored under the SHA-256 of its text, the organization and the
  system name (v0.14.0).
- **Action**: Keep the fallback path. An inventory without a file
  needs it.

#### E1 — `context_path` validation deferred (LOW)

- **Issue**: The `context_path` parameter passed to
  `RiskStatementGenerator` is validated by Typer at the CLI
  boundary but not by `validate_within` at the REST API
  boundary.
- **Mitigation in place**: The REST `/api/risk/generate` handler
  has Pydantic schema validation; the path itself goes to a
  read-only generator. CLI usage is fully validated.
- **Action**: Add `validate_within(STATIC_DIR)` to the REST
  handler in v0.8.0 alongside the AI-moat hardening work
  ([`v0.8.0-plan.md`](releases/plans/v0.8.0-plan.md) §P0).

### Static-analysis accepts (Scorecard + CodeQL)

See [`docs/enterprise-grade-accepted-findings.md`](enterprise-grade-accepted-findings.md)
for the per-alert rationale on:
- The CodeQL `py/path-injection` false positives behind the
  `validate_within` sanitizer. v0.14.0 closed them by giving the
  function a form that the query knows.
- 2 OpenSSF Scorecard accepts: `contents: write` for release-
  notes append (#75 + pre-existing #29/#30) +
  `Pinned-Dependencies` `==X.Y.Z` PyPI pin (#74).

---

## Out of scope

These categories are **not** addressed by this threat model:

- **Supply-chain attacks**: covered separately by the SLSA provenance +
  PEP 740 + cosign + CycloneDX SBOM chain documented in
  [`enterprise-grade.md`](enterprise-grade.md) §HIGH and the
  [`sigstore-quickstart.md`](sigstore-quickstart.md) walkthrough.
- **LLM injection / AI-moat threats**: AI features are designed
  by-contract to treat LLM output as untrusted. Determinism +
  policy-reasoning-trace work for v0.8.0 (DFAH + PRT per
  [`v0.8.0-plan.md`](releases/plans/v0.8.0-plan.md)) hardens this surface.
- **Social engineering** on individual operators
- **Physical security** of operator workstations
- **Denial of service** under sustained load — covered separately
  by [`benchmarks.md`](benchmarks.md) (perf budget) + future
  rate-limiting work in v0.8.0
- **Side-channel attacks** on cryptographic primitives — relies
  on the standard-library + `cryptography` package guarantees
- **Cryptographic key rotation cadence** — covered by the
  release-checklist secret-rotation row + Sigstore short-lived
  cert model

---

## v0.7.9 attack-surface delta (SHIPPED 2026-05-04 at tag `v0.7.9`)

The v0.7.9 ship adds **12 new public surfaces** across the TPRM
module + the vendor-risk-collector quartet + OSCAL TPRM emit.
All inherit the established defense baseline (Pydantic
`extra="forbid"`; `validate_within` for path inputs; UUID-shape
validation for IDs; manual `HTTPException(400, ...)` for runtime
body errors per the v0.7.8 F-V08-DAST-3 invariant; never accept
secrets via CLI args or REST request bodies; credentials come only
from environment variables).
Specific new surfaces + their hardening:

### P0.1 — TPRM vendor inventory (CLI + REST + storage)

5 new CLI verbs (`evidentia tprm vendor add/list/show/edit/
delete`), 5 new REST endpoints (`/api/tprm/vendors` CRUD + cadence
preview), and JSON-file persistence under platformdirs-backed
user-dir. Surfaces inherit `validate_within` + UUID-shape
validation; manual `HTTPException` preserves F-V08-DAST-3 invariant.
REST `create_vendor`/`replace_vendor` operate on
`model_copy(update=...)` of the request DTO rather than mutating
it directly (closes Continuous-review H-3). `save_vendor` writes
atomically via tmp-file + `os.replace` (M-1 fix). `EvidenceRef`
enforces its two-mode contract (artifact_id OR file_path+sha256)
via `@model_validator` (H-1 fix).

### P0.2 — Due-diligence questionnaire generator + ingest

`evidentia tprm dd-questionnaire generate/ingest` CLI + 1 REST
endpoint. 5 input formats (evidentia-generic / caiq-lite /
caiq-full all packaged + sig / sig-lite via `--from-template`
BYO XLSX). 3 output formats (JSON / CSV / XLSX behind new
`[xlsx]` extra). Hardening:

- **CSV-injection defense** (CWE-1236) on every operator-supplied
  user-content cell (vendor name, fourth-party names, region,
  relationship_owner, regulatory_classification, question_text,
  notes) via `_csv_safe()` OWASP single-quote prefix. Same
  defense applied to XLSX render path as defense-in-depth even
  though XLSX doesn't auto-evaluate formulas the way CSV
  spreadsheet importers do.
- **Format-string foot-gun** closed: `title_template.replace(
  "{vendor_name}", vendor.name)` instead of
  `title_template.format(vendor_name=...)` so a vendor name
  containing `{}` / `{0}` / `{secret}` cannot raise KeyError or
  walk format args (P0.3+P0.2-first Continuous H-3 fix).
- **Ingest deserialization safety**: `json.loads` (CWE-502-safe;
  never `pickle.loads` / `yaml.unsafe_load`); `csv.reader` (safe);
  `openpyxl.load_workbook(data_only=True)` (no formula evaluation;
  no VBA macro execution per openpyxl's documented behavior).
- **SIG BYO XLSX template path**: CLI-only (no REST exposure).
  Operator-supplied path validated via Typer's `exists=True`;
  uses `Path` typing; openpyxl's read does not auto-execute
  macros.

### P0.3 — Concentration-risk reporting

`evidentia tprm concentration-report` CLI + 1 REST endpoint;
6 dimensions; HTML/JSON/CSV outputs. Hardening:

- **HTML XSS-safe** via `html.escape` on every operator-supplied
  vendor + value name (Continuous H-1 fix). Single-file output
  (no JS deps; sortable tables via inline click-to-sort JS that
  doesn't execute user content).
- **CSV-injection defense** (`_csv_safe`) on user-content cells.
- **Cloud-provider direct-vs-4P collision** resolved with
  `(direct)`/`(4th-party)` source suffix so two vendors with the
  same name (one `vendor.type==cloud_provider` + one disclosed
  as a 4th-party of another vendor) don't silently overwrite each
  other in the aggregate (Continuous H-2 fix).

### P0.4 — Vendor-risk SaaS collectors (Vanta + Drata + BitSight + SecurityScorecard)

4 new CLI commands (`evidentia collect {vanta,drata,bitsight,
securityscorecard}`) + 4 new REST endpoints + 4 status-endpoint
extensions. All read-only against the upstream vendor APIs.
Hardening:

- **Token sourcing**: env-var only (`VANTA_API_TOKEN` /
  `DRATA_API_TOKEN` / `BITSIGHT_API_TOKEN` /
  `SECURITYSCORECARD_API_TOKEN`); never accepted via CLI args or
  REST request bodies; never echoed in log messages or error
  responses.
- **Auth header diversity**: Vanta + Drata use `Authorization:
  Bearer <token>`; BitSight uses HTTP Basic with token-as-username
  + empty password (wrapped internally; never in URLs); SSC uses
  `Authorization: Token <value>`. Each collector's `_ensure_client`
  builds the header in code, not via URL params.
- **Cross-host pagination guards** (Vanta + Drata + BitSight + SSC):
  `_paginate` refuses to follow `next` URLs pointing off-host
  (CWE-319 cross-host info-leak defense). BitSight additionally
  refuses scheme-downgrade (HTTPS→HTTP) `next` URLs to prevent a
  malicious upstream from leaking the HTTP Basic auth header
  over cleartext HTTP (Continuous F-V09-S1 fix per CWE-319
  cleartext transmission).
- **Stuck-cursor guards** (Vanta + Drata + SSC): if upstream API
  returns the same cursor twice or fails the
  monotonic-output-grew check, loop terminates instead of
  running to the `max_vendors`/`max_companies` cap (Continuous
  H-1 / H-3 fixes).
- **Explicit-key payload-priority** (Drata + SSC): rejects
  fall-through `data.get("data") or data.get("results") or []`
  patterns that mishandle legitimate `{"data": []}` empty pages
  (Continuous H-2 fix per CWE-697).
- **Defensive field-shape detection**: each collector's
  `_is_high_risk` / low-rating detector covers 4-6 documented +
  de-facto API field-shape variants. `BLIND_SPOTS` documents
  the field-shape uncertainty for auditor-grade transparency.

### P0.5 — OSCAL TPRM emit

Extends `evidentia_core.oscal.exporter.gap_report_to_oscal_ar()`
+ adds `--vendor-inventory` flag on `evidentia gap analyze`.
Hardening:

- **Tamper-evident vendor records**: each Vendor lands in
  `back-matter.resources[]` with canonical-JSON `base64.value` +
  SHA-256 `rlinks[].hashes[]`. Same integrity model as the v0.7.0
  finding-resource embedding — tampering with vendor record
  changes hash + fails `evidentia oscal verify`.
- **Deterministic canonical JSON**: `json.dumps(sort_keys=True,
  separators=(",", ":"))` so verifier-side recompute is
  bit-for-bit reproducible.
- **Cross-reference resolution**: vendor's party UUID +
  back-matter resource UUID both equal `Vendor.id` so
  `href: "#<vendor-id>"` references resolve intra-document.

### Defense-in-depth: security-headers middleware

A response-headers middleware
(`evidentia_api.security_headers.SecurityHeadersMiddleware`)
landed in this cycle, closing the v0.7.8 Step 5.A deferred
F-V08-DAST-2 LOW finding (CWE-693). When enabled, every response
carries Content-Security-Policy (locks loads to same-origin;
`frame-ancestors 'none'`), X-Frame-Options DENY, X-Content-Type-
Options nosniff, Referrer-Policy strict-origin-when-cross-origin,
Strict-Transport-Security one year + subdomains, and Permissions-
Policy denying camera/microphone/geolocation/payment/USB/FLoC.
The new `--security-headers / --no-security-headers` flag on
`evidentia serve` defaults to auto — ON for non-loopback binds,
OFF for localhost (dev-loop parity). Operators behind a TLS-
terminating reverse proxy that already injects these headers can
suppress duplicates via `--no-security-headers`.

**Since v0.14.0** the headers are on for every bind, except that a
loopback bind leaves out Strict-Transport-Security. The bind says
nothing about who opens the console: a proxy on the same machine is
the recommended setup for several people, and its server is bound to
loopback. HSTS stays out there because it would bind every subdomain
of the proxy's name to https for a year. The CSP no longer allows
inline scripts. `/api/docs` and `/api/redoc` have a policy of their
own, which allows their viewer from its CDN and, by its hash, the one
script that starts it. Inline styles are still allowed. The refusals
of the server (401, 403 and 429) carry the headers too. Only the bare
500 for an unhandled error does not.

### v0.7.8 carry-over hardening

- **Snowflake quoted-identifier escape** via `_quote_snowflake_
  identifier()` static helper (Snowflake's documented double-up
  convention; defensive against operator-controlled inputs in
  third-party-managed Snowflake accounts). v0.14 removed the helper
  with the only query that needed it: the policy inventory now reads
  the account-wide views with constant statements.
- **Snowflake masking-policy + row-access-policy count separation**:
  manifest reflects distinct CoverageCount per evidence source.
- **Databricks PermissionDenied typed catch** replaces v0.7.8
  message-string heuristic with `databricks.sdk.errors.
  PermissionDenied` + `Unauthenticated`. ImportError-safe
  fallback to v0.7.8 heuristic on older SDK.
- **Power BI 1MB byte-cap guard**: `push_rows()` bisects batches
  exceeding 950 KB headroom (Power BI's documented 1 MB body
  limit). Single-row exceedance raises clear `PowerBIPublishError`.

## Hardening backlog

### v0.7.7 (shipped)

- **CF3** — CodeQL path-injection barrier (superseded outcome).
  The original `.qll` `BarrierGuard` sanitizer pack was built but
  **never loaded** (the `packs:` config key takes only published
  registry specs, and an external library pack cannot inject a
  barrier into a stock query); it was removed in v0.10.17 and
  replaced with a Models-as-Data `barrierModel` extension
  (`.github/codeql/path-injection-barriers.model.yml`). The stock
  `py/path-injection` query does not consume MaD `barrierModel`,
  so the alerts were dismissed one by one until v0.14.0. There,
  `validate_within` itself got the form that the query knows, and
  the model was removed.
- **CF4** (this doc) — public threat model elevation. ✅
- **C1 partial** — character-set regex allowlist for `COLLECTOR_*`
  env vars (optional; depends on cycle headroom alongside the
  5 SQL adapters).

### v0.7.9 (in motion)

- **F-V08-DAST-2** — defense-in-depth response headers via
  `SecurityHeadersMiddleware`. ✅ (this doc + CHANGELOG entry).
- **TPRM data-layer hardening** — atomic write semantics in
  `vendor_store.save_vendor`; UUID-shape ID validation +
  `validate_within` belt-and-suspenders; FastAPI `model_copy`
  semantic in REST handlers; `@model_validator` enforcement on
  `EvidenceRef` two-mode reference contract. ✅ (P0.1 first
  slice + Continuous-review fixes).
- **F-V08-CR-MEDIUM Snowflake quoted-identifier hardening** —
  carry-over from v0.7.8 deferred list; theoretical
  (Snowflake doesn't allow `"` in db names by convention) but
  defensive. Lands alongside any P1 Snowflake catalog work.
- **F-V08-CR-MEDIUM Power BI 1MB-per-batch byte guard** —
  carry-over from v0.7.8 deferred list. Lands during P3 docs.

### v0.8.0 (queued)

- **E1** — `validate_within(STATIC_DIR)` on REST
  `/api/risk/generate` handler.
- Rate-limit enforcement on REST endpoints.
- Telemetry opt-out mechanism.
- AI-moat hardening: DFAH determinism harness + PRT policy
  reasoning traces + plugin contract for out-of-tree extensions.

### v0.9.0+ (open)

- WORM evidence retention backends (S3 Object Lock / Azure
  Immutable Blob / GCS Bucket Lock) per
  [`v0.7.9-plan.md`](releases/plans/v0.7.9-plan.md) P2.
- Continuous Monitoring (CONMON) capability surface for federal
  compliance per the domain-expert input log.

---

## v0.7.12 attack-surface delta (PLANNED — concrete WORM + Monte Carlo + GDPR purge)

The v0.7.12 ship adds **5 new public surfaces** plus 1
fundamental contract refinement:

### Cloud-WORM backends — `S3ObjectLockWORM` / `AzureImmutableBlobWORM` / `GCSBucketLockWORM`

Three new WORMBackend subclasses providing regulator-grade
hardware-WORM enforcement on top of the v0.7.11
`LocalFilesystemWORM` reference impl. The cloud SDKs (boto3,
azure-storage-blob, google-cloud-storage) are gated behind
`evidentia[worm-s3]` / `[worm-azure]` / `[worm-gcs]` extras.

**STRIDE coverage** (vs the existing `WORMBackend` ABC threat
model):

- **Spoofing**: cloud SDK auth chains (boto3 default chain,
  Azure DefaultAzureCredential, GCS Application Default
  Credentials) — operator's responsibility per the runbook
  in `docs/worm-backends.md`. No new attack surface
  introduced; reuses existing cloud-IAM trust chains.
- **Tampering**: payload writes use cloud-WORM primitives (S3
  Object Lock RetainUntilDate, Azure Immutable Blob
  ImmutabilityPolicy.Locked, GCS Bucket Lock); cloud-side
  enforcement is the second line of defense. Sidecar
  metadata is intentionally mutable (operator-managed
  lifecycle tracking) and is NOT subject to retention.
- **Repudiation**: every put / delete / extend_retention /
  legal_hold operation flows through the audit logger
  (RETENTION_RECORD_PUT / RETENTION_RECORD_PURGED /
  RETENTION_LEGAL_HOLD_APPLIED / etc.) for non-repudiable
  operator-action provenance.
- **Information disclosure**: cloud auth tokens are never
  logged, displayed, or persisted; standard secret-scrubbing
  applies to all cloud-side error messages surfaced via
  WORMBackendError.
- **Denial of service**: cloud SDK retries via tenacity bounded-
  exponential-backoff (already in `evidentia-core`); cloud
  rate-limits surface as `HttpResponseError` / `ClientError`
  / `GoogleAPIError` and propagate as WORMBackendError.
- **Elevation of privilege**: 3-layer delete defense
  (legal_hold → is_locked → lifecycle != EXPIRED) at the
  application layer, plus cloud-side enforcement (S3
  Compliance mode: even AWS root cannot bypass; Azure
  Locked: even account owner cannot reduce; GCS Bucket
  Lock: even project owner cannot reduce post-lock).

### GDPR Article 17 `purge_immediately` operator workflow

New `WORMBackend.purge_immediately(record_id, *,
gdpr_request_ref, operator_id)` method handles
right-to-erasure with full audit-trail provenance.
Pre-conditions: GDPR-shaped record (retention_period_days=0,
no legal hold), non-empty operator_id + gdpr_request_ref.
The operator override is scoped: it does NOT permit purge of
non-GDPR records (those follow standard retention path) and
does NOT bypass legal_hold (which trumps GDPR per most legal
frameworks). Audit-trail snapshot returned even after delete
— legal-counsel-defensible artifact persists in the audit
log independent of the record itself.

### FAIR Monte Carlo simulation — `evidentia risk quantify --method fair-mc`

Stdlib-only Beta-PERT sampling (no numpy dep added) over the
existing `OpenFAIRScenario` schema. New surface = a CLI flag +
a `SimulationResult` Pydantic model + an optional CSV export
of per-iteration ALE samples. Threat model unchanged from
v0.7.11 deterministic-PERT path; same input validation, same
output sanitization. CSV export uses `csv.writer` (no
injection surface).

### CodeQL CRITICAL #92 closure — `securityscorecard` portfolio_id allow-list

Pre-v0.7.12: REST request body `payload` (dict[str, Any], no
Pydantic validation) flowed `portfolio_id` into
`f"/portfolios/{portfolio_id}/companies"` at
`_paginate_portfolio` line 330; httpx then resolved the
URL against the SSC base URL — letting a path-traversing
portfolio_id rewrite the request path (CVE class: partial
SSRF, CWE-918, CVSS 7.6).

v0.7.12 adds `_validate_portfolio_id_shape` regex
allow-list (`^[A-Za-z0-9_-]{1,128}$`) applied at 3 layers:
REST router (early-fail with 400), collector __init__
(pre-construction reject), and `_resolve_portfolio_id`
(defense-in-depth against malicious SSC API responses).
29 new validation tests cover the allow-list edge cases.

### Codecov path-resolution fix

Not strictly an attack-surface change; the `[tool.coverage.run]
relative_files = true` + codecov.yml `fixes:` removal closes
the v0.7.10/v0.7.11 0%-badge bug. No threat model impact.

### `bump_version.py` inter-package pin tightening

Defensive hardening rather than a new attack surface.
Closes the v0.7.11 PyPI propagation foot-gun where
`pip install evidentia==X.Y.Z` could resolve a cached
`evidentia-core==X.Y.Z-1` against loose `>=0.7.0,<0.8.0`
range pins. v0.7.12 ship has all inter-package pin lower
bounds tightened to the current release version.

---

## v0.7.13 attack-surface delta

v0.7.13 is a wrap-up release for the v0.7.x cycle: dependency
modernization (Dependabot #18 GH Actions major bumps + Dependabot
#21 frontend major bumps), Codecov coverage-upload fix, P3
carry-over closures (M-9 OSCAL UUID test + L-2 high-risk field
shapes + L-4 SIG BYO debug logging + 5 of 9 v0.7.8 LOWs), and
release-notes hygiene (9 stub bodies backfilled + workflow
auto-population from CHANGELOG).

### No new attack surface

v0.7.13 adds zero new public surfaces. The work is entirely:

- **Dependency upgrades** (supply-chain version bumps) — these
  reduce attack surface (newer pinned versions of GitHub Actions
  + npm-dev tooling) without introducing new entry points.
- **Internal hygiene** (Codecov fix, P3 closures, release-notes
  workflow) — these touch test/CI/release tooling, not runtime
  surfaces accessible to external attackers.
- **Documentation** (Dockerfile pinning policy, M-4 deferral
  doc, release-notes audit log) — pure markdown.

### Carry-forward state

All v0.7.12 trust boundaries + STRIDE entries carry forward
unchanged. The 6 retention/WORM stores, the 3 cloud-WORM
backends, the GDPR purge-flow, and the FAIR Monte Carlo
simulator all stay as documented in §v0.7.12.

### `_is_high_risk` extended field shapes (L-2 closure)

The Vanta + Drata vendor-risk collectors gained 7 additional
field-name probes (top-level `severity` / `tier` / `risk` /
`riskRating` / `risk_rating` / `riskClass` / `risk_class`) +
expanded the `riskAssessment` block probe to also cover
`assessment` / `risk_summary` / `riskSummary` blocks. Plus a
3rd matched value (`SEVERE`) alongside the existing `HIGH` /
`CRITICAL`.

This widens the high-risk DETECTION surface but not the
EXPLOITATION surface — the helpers still return `bool` and
the caller still emits the same `vendor-high-risk:<id>` finding
shape. The defensive return-False-on-unknown semantics
preserved.

### `_to_utc_iso` audit-trail tz-cast (v0.7.8 LOW item 4)

The Snowflake collector's `login-failed:<user>:<ts>:<ip>`
finding ID now force-casts naive datetimes to UTC before
emitting the ISO 8601 timestamp (was: ambiguous bare iso
without tz suffix when the connector emitted naive
`event_timestamp`). This tightens audit-trail correlation
across operator infrastructure that mixes UTC + local-tz
timestamps; no new attack surface.

### Pydantic `.value` duck-typing tightening (LOW items 5/7/8)

The PowerBI `_row_value` and Tableau `_serialize` helpers
previously used `hasattr(value, "value")` to detect Pydantic
Enums. This was duck-typing too permissive — any Pydantic model
with a `.value` field would match. Tightened to
`isinstance(value, Enum)` so only true Enum instances take
the value-extraction branch. Plus list/tuple branch now skips
Nones before joining (was: `[None, "x", None]` → `"None;x;None"`).

The previous behavior produced harmless garbage strings in
output rows; the tightening produces correct strings. No
attack-surface change.

### Codecov `source_pkgs` (v0.7.13 P0.3)

The Codecov coverage-upload fix switches `[tool.coverage.run]`
from `source = [<6 directories>]` to `source_pkgs = [<6
package names>]`. The Cobertura XML output now emits full
repo-relative file paths, which Codecov's path-resolver maps
directly to GitHub's tree.

Coverage data is **read-only metadata** about the test suite
— it doesn't expose any code-execution path or sensitive
content. Codecov's processor receives paths + line-coverage
counts; no source code or vendor data flows through the
upload. No trust-boundary change; closes the
`test_statement_coverage80` Silver-tier OpenSSF criterion.

### `release.yml` CHANGELOG auto-population (v0.7.13 P2.2.1)

The `release.yml` workflow gains a CHANGELOG-extraction step
that pulls the `[X.Y.Z]` block from `CHANGELOG.md` and writes
it to the GitHub Release body via `body_path`. The release
content was already public (CHANGELOG is in the public OSS
repo + GitHub Release bodies are public artifacts); this
just reduces manual `gh release edit` overhead. Trust boundary
unchanged.

The extraction runs entirely within the build runner using
shell + python; no external network calls; no new dependencies.

### Standing-rule sweep posture (carries forward)

All 21 forbidden tokens unchanged. The maintainer's private audit
log of the release notes stays out of the repository throughout.

---

## v0.7.14 attack-surface delta

v0.7.14 is a wrap-up release for the v0.7.x cycle: frontend
toolchain modernization (TypeScript 5→6, ESLint 9→10, eslint
plugin bumps, jsdom + postcss + @types/node minors), Codecov
P2.1 deeper diagnosis (config-only change), container-build.yml
Wait extension (workflow-only change), 3 v0.7.8 LOW carry-over
closures (defensive code), hash-pinned `docker/requirements.txt`
preview (v0.8.0 G4 foundation; Dockerfile install line
unchanged), and a v0.7.13 in-repo retrospective doc.

### No new attack surface

v0.7.14 adds zero new public surfaces. All work is:

- **Dependency upgrades** (frontend dev-dep bumps + new
  typescript-eslint dep) — tooling-side; no runtime reach
  through the production wheels published to PyPI.
- **Internal hygiene** (3 v0.7.8 LOW closures: Tableau Windows
  tempfile cleanup, Databricks LTS env-var, test-coverage
  gaps) — defensive narrowing + diagnostic debug logging only.
- **CI/observability fixes** (Codecov flag_management removal,
  container-build Wait extension) — workflow-side; no runtime
  attack surface.
- **Documentation** (v0.7.13 retrospective, dockerfile-pinning
  preview-state section, CHANGELOG) — pure markdown.
- **Release-tooling** (`bump_version.py
  --regenerate-requirements`, hash-pinned
  `docker/requirements.txt`) — dev-side; not run inside the
  Dockerfile install path.

### Carry-forward state

All v0.7.13 trust boundaries + STRIDE entries carry forward
unchanged. The 3 cloud-WORM backends, 6 retention stores, GDPR
purge-flow, FAIR Monte Carlo simulator, and TPRM module all stay
as documented in §v0.7.12.

### `DATABRICKS_EXTRA_LTS_RUNTIMES` env var (P1.3 closure)

Operators can supply additional LTS runtime version prefixes
(comma-separated) via this env var. The values are read at call
time, and `_is_supported()` compares them with the runtime name of
each cluster, next to the in-package `_SUPPORTED_RUNTIMES`. Trust
posture: env vars are operator-trusted by convention; the values
flow only into that answer and don't reach any sensitive operation.
No new attack surface.

### Tableau `TemporaryDirectory()` refactor (P1.2 closure)

The `publish_csv_datasource` method now uses
`tempfile.TemporaryDirectory()` context manager instead of
`NamedTemporaryFile(delete=False) + try/finally unlink`. The
previous implementation silently leaked .csv tempfiles on
Windows (`shutil.rmtree` retries on the new code). Trust
posture: tempdir cleanup is local file IO; no new exposure.

### `eslint.config.js` flat-config (P0.3 closure)

ESLint 10 requires the flat-config format. Pre-v0.7.14 there
was no ESLint config in evidentia-ui (the lint step was
effectively a no-op); v0.7.14 adds a minimal config with
typescript-eslint + react-hooks + react-refresh rules. The
config file is dev-side tooling; not bundled into the
production wheel.

### `vite-env.d.ts` (P0.2 ancillary)

New triple-slash reference to `vite/client` types so TypeScript
6's stricter side-effect-import resolution finds the `*.css`
module declaration. Pure type declarations; no runtime code.

### Codecov `flag_management` removal (P2.1 attempt 1)

`codecov.yml` `flag_management` block removed entirely.
Coverage flagging by `python` still works via the upload-time
`flags: python` arg in tests.yml. The removal is a config-only
change to Codecov processing semantics; no runtime reach.

### container-build.yml Wait extension (P2.2)

The Wait-for-PyPI step now polls all 6 inter-package deps
instead of just the umbrella. Workflow-only change; no runtime
reach.

### `docker/requirements.txt` preview (P1.5)

Hash-pinned requirements file generated via
`pip-compile --generate-hashes`. The Dockerfile install line is
unchanged in v0.7.14 (still `RUN pip install --no-cache-dir
--user "evidentia[gui]==X.Y.Z"`); the file ships as v0.8.0 G4
foundation. The full switch to `--require-hashes` lands in
v0.8.0 G4 alongside reproducible-build verification.

In v0.7.14 the file is read-only documentation of the
transitive closure at version-bump time. No runtime reach into
the production wheels.

### Standing-rule sweep posture (carries forward)

All 21 forbidden tokens unchanged. The `.local/` private file
tree stays gitignored throughout.

---

## v0.7.15 attack-surface delta

v0.7.15 closes the remaining frontend deferral from v0.7.13 +
v0.7.14 (Tailwind 3→4 migration), refactors `SettingsPage.tsx`
to eliminate the `react-hooks/set-state-in-effect` lint rule
violation, and adds the standing-rule sweep as a pre-commit
hook to close the gap that produced the v0.7.13 cycle 9613e62
commit-message leak.

### No new attack surface

v0.7.15 adds zero new public surfaces. All work is:

- **Frontend dev-tooling rewrite** (Tailwind 3→4) —
  devDependency change; the PostCSS chain becomes a Vite
  plugin; theme config moves from JS to CSS-first `@theme`
  blocks. Production wheel embeds the same compiled CSS
  (35 KB / 6.4 KB gzipped, vs v3's 22 KB / 5 KB gzipped — the
  delta is Tailwind 4's broader default emit, not new
  application code).
- **SettingsPage refactor** — internal pattern fix
  (useEffect+setState seed → key-based remount of inner
  sub-component). Same form fields, same backend interaction,
  same auth model. No new endpoints; no new state escape.
- **Pre-commit hook** — a contributor-side script that runs
  before `git commit` lands locally. Doesn't ship in the
  production wheel; doesn't run on operators' machines;
  exists only to catch leaks before they reach CI/origin.

### Carry-forward state

All v0.7.14 trust boundaries + STRIDE entries carry forward
unchanged. The 3 cloud-WORM backends, 6 retention stores, GDPR
purge-flow, FAIR Monte Carlo simulator, TPRM module, model risk
overlay, and audit chain-of-custody all stay as documented in
prior version sub-sections.

### Tailwind 3→4 migration (P0.1)

The migration replaces:

- `tailwind.config.ts` (deleted) → `@theme {}` blocks in
  `src/index.css`
- `postcss.config.js` (deleted) → `@tailwindcss/vite` plugin
  in `vite.config.ts`
- `tailwindcss-animate@1.0.7` (last v3-era) → `tw-animate-css`
  (v4-compatible community fork)
- `autoprefixer` (removed; Tailwind 4 handles vendor prefixing
  internally)

**Trust posture**: the build pipeline is contributor-side
tooling. Production wheel embeds the compiled output from
`vite build`; no change to the bundle delivery model. Operators
running `evidentia serve` see the same `index.html` + bundled
JS/CSS pattern. No new attack surface.

The new `@tailwindcss/vite` plugin is a first-class Tailwind 4
release artifact (signed npm package; SLSA-built per upstream
release process). Same trust boundary as the v3 PostCSS chain
which used `tailwindcss` + `autoprefixer` — the dependency
count is similar, just consolidated under one package.

### `<SettingsForm/>` refactor (P0.2)

Internal pattern fix; no surface change. The form fields, the
PUT `/api/config` payload shape, and the backend validation
all remain identical. Only the React component composition
changes (parent owns query; child owns form state, mounted
with `key={config.source_path}` for clean remount on data
load).

**Trust posture**: same as before. The settings page is
already authenticated (gated by the v0.4.0 token-auth
foundation); v0.7.15 doesn't change that.

### Pre-commit hook (P0.3)

`scripts/standing_rule_sweep.sh` runs the 21-pattern keyword
guard on staged files. The hook exists to catch
secrecy-vocabulary leaks BEFORE they hit origin/main —
upgrading the v0.7.x sweep from pre-push (publishing-authority
gate) to pre-commit (commit-time gate).

**Trust posture**: contributor-side enforcement. The hook
doesn't ship in any artifact (wheel, container, etc.); it's a
local-machine guard. Bypass via `git commit --no-verify` is
possible but documented as Allen-approval-only in the script
output. No change to operator/runtime trust boundary.

### Standing-rule sweep posture (carries forward)

All 21 forbidden tokens unchanged. The pre-commit hook
extends the sweep's coverage (now runs at commit-time as well
as push-time) but the pattern set + disposition rules are
identical.

---

## v0.7.16 attack-surface delta

v0.7.16 is the FINAL v0.7.x cycle release. Closes the
remaining loose ends (python-dotenv security CVE bump via
PR #23 + commit-msg pre-commit hook variant + in-repo
retrospective + post-ship release.yml hardening) before
v0.8.0 design opens.

### No new attack surface

v0.7.16 adds zero new public surfaces. All work is:

- **Dependency upgrade** (python-dotenv 1.0.1 → 1.2.2 via
  PR #23) — closes 2 Dependabot medium-severity alerts; the
  upgrade itself is a well-known security CVE fix
- **Pre-commit hook variant** (commit-msg stage) —
  contributor-side enforcement; doesn't ship in any artifact
- **Documentation** (v0.7.15-shipped retrospective + CHANGELOG
  + threat-model + ROADMAP + README + answer-sheet refresh)
- **CI/release-pipeline hardening** (release.yml Wait
  extension; commit `fd36e78` landed post-v0.7.15 ship)

### python-dotenv 1.0.1 → 1.2.2 (PR #23 / Dependabot #7 + #8)

The python-dotenv vulnerability (`set_key` symlink-following
allows arbitrary file overwrite via cross-device rename
fallback; CVE applies to < 1.2.2) is a runtime concern only
in code paths that:
1. Use python-dotenv's `set_key()` function to write to a
   .env file
2. Run with the .env file path resolvable to a symlink
3. Run on a system where the symlink target lives on a
   different filesystem than the staging path

Evidentia uses python-dotenv as a transitive dep through
some collector packages; doesn't directly call `set_key()`.
The blast radius if exploited would be limited to whatever
process is running with python-dotenv loaded and writes to
.env files. The fix is a clean version bump; no API
changes; no behavior change for read-only use.

The bump came in via Dependabot's auto-PR generation against
the hash-pinned `docker/requirements.txt` (v0.7.14 P1.5
foundation). This is the FIRST auto-bump from the new
hash-pinned file — validates the workflow. The hash file
self-updated to the new pin + new SHA256 hashes.

### Commit-msg pre-commit hook variant

`standing-rule-sweep-msg` hook stage scans the commit-msg
body. Same `scripts/standing_rule_sweep.sh` is invoked at
both stages (file-content + commit-msg) via different hook
declarations in `.pre-commit-config.yaml`. The script doesn't
distinguish between staged-file-paths and COMMIT_EDITMSG —
both are positional file args from its perspective.

**Trust posture**: contributor-side enforcement. The hook
doesn't ship in any artifact (wheel, container, etc.);
exists only to catch leaks before they reach origin/main.

### release.yml Wait extension (commit fd36e78; post-v0.7.15)

CI/release-pipeline hardening. Workflow-only change; no
runtime reach. Closes the LAST PyPI propagation race surface
in the release pipeline (was: only umbrella package polled;
now: all 6 inter-package deps polled before docker build).

### Standing-rule sweep posture (carries forward)

All 21 forbidden tokens unchanged. v0.7.16 ADDS the
commit-msg variant of the sweep but doesn't change the
pattern set or disposition rules. `.pre-commit-config.yaml`
doc comment paraphrased to remove the literal v0.7.13-cycle
leaked phrase; removed from script's SKIP_FILES list.

---

## v0.8.0 attack-surface delta — "the OSS-native AI moat"

v0.8.0 introduces four new public surfaces. Each is added
with adversaries + mitigations enumerated for the threat-
model audit trail.

### Surface 1: Plugin entry-point discovery (P0.4)

`evidentia_core.plugins.discover_plugins()` walks
`importlib.metadata.entry_points(group='evidentia.plugins')`
returning a dict of registered plugin classes. Operators
wire plugins via setup.py / pyproject.toml entry-point
declarations.

- **Adversary**: malicious package on PyPI registers an
  entry point claiming to be an `AuthProvider` /
  `StorageBackend` / `MarketplaceProvider`. Operator
  pip-installs the package; their Evidentia deployment
  loads the malicious plugin without explicit operator
  opt-in.
- **Mitigation**: `discover_plugins` is OPT-IN — operators
  explicitly invoke it; no auto-load on import. Operators
  control which packages they install (per Evidentia's
  pinned-deps + `uv.lock` hashed-transitive posture).
  Plugin code runs with the operator's UID; no privilege
  escalation. Auditors verifying a deployment inspect
  installed entry points via `pip show -f`.
- **Residual risk**: an operator who blindly installs
  unvetted plugins inherits the plugin's authority.
  Evidentia's posture: vetted plugins only; in-tree
  reference impls (`evidentia_core.plugins.auth.local_token`
  etc.) carry the same audit + signing as core code.

### Surface 2: MCP stdio transport (P0.3)

`evidentia mcp serve` exposes 4 read-only tools
(`list_frameworks`, `get_control`, `gap_analyze`, `gap_diff`)
to MCP-aware AI clients (Claude Desktop, Claude Code,
ChatGPT Desktop) over stdio.

- **Adversary**: malicious MCP client (e.g., compromised
  Claude Desktop config) sends `gap_analyze` / `gap_diff`
  calls with paths outside the operator's intended
  evidence directory.
- **Mitigation**: stdio transport runs in the operator's
  shell context with the operator's UID — no privilege
  escalation possible; the client process already has
  the same filesystem access. The tools accept any path
  the operator's UID can read because that matches the
  trust boundary. Documented inline in
  `SERVER_INSTRUCTIONS` + `evidentia-mcp/README.md`.
- **Residual risk**: future v0.8.1 HTTP/SSE transports
  open the surface to non-local clients. v0.8.1 MUST
  gate file-path tool inputs against an operator-
  configured allow-root via `validate_within`. Tracked
  as v0.8.1 structural requirement.

### Surface 3: `/api/metrics` Prometheus endpoint (P1 G3)

`GET /api/metrics` returns Prometheus exposition format
output covering app version, uptime, per-EventAction
counts, and failure counts.

- **Adversary**: anonymous attacker scraping the endpoint
  on a non-loopback-bound deployment. Endpoint reveals
  server version (fingerprint), audit-event volume
  (operational telemetry), and failure rates (signal an
  attacker can use to time auth-spray attacks).
- **Mitigation**: v0.8.0 default (`uvicorn --host
  127.0.0.1`) shares the same trust boundary as
  `/api/docs` + `/api/health`. `evidentia serve
  --security-headers` (or the auto-on-bind-host=0.0.0.0
  variant) attaches CSP + X-Frame-Options +
  Strict-Transport-Security. Operators binding to
  `0.0.0.0` MUST front the endpoint with reverse-proxy
  basic auth, mTLS, or a network-segregated scrape
  network (documented in `docs/evidence-integrity.md`).
- **Residual risk**: v0.8.1 wires the `AuthProvider`
  plugin contract into the FastAPI dependency stack so
  `/api/metrics` inherits the same auth requirement as
  `/api/risks`. v0.8.0 review F-V08-S3 documents this
  scope.
- **Since v0.14.0** the server refuses such a scraper itself.
  Without a token only a scraper on the same machine gets an
  answer, and with one every scraper has to send it. See
  [Serve posture](#serve-posture-who-gets-in-t3).

### Surface 4: DFAH eval harness output (P0.1)

`evidentia eval stub-smoke` (and the future v0.8.1
`risk-determinism` verb) emits per-prompt sample-hash JSON
to stdout/file. The output IS audit evidence — a 3PAO
reviewing the eval can reconstruct exactly which samples
passed determinism + which violated.

- **Adversary**: an attacker who can modify the eval
  output post-emit could fabricate determinism passes
  for non-deterministic LLM output, masking real
  AI-quality regressions.
- **Mitigation**: eval output is SHA-256-hashable
  canonical JSON via Pydantic's `model_dump_json`. CI
  pipelines should pipe `evidentia eval` output through
  Sigstore signing (the existing `evidentia gap analyze
  --sign-with-sigstore` pattern is reusable post-v0.8.1
  when the eval-result signing surface lands). The
  `EvalResult.run_id` is a
  ULID; same-run-id replay attacks are detectable via
  the audit log.
- **Residual risk**: v0.8.0 doesn't auto-sign eval output.
  Operators wanting end-to-end signing today pipe the
  output through `cosign sign-blob` manually. v0.8.1
  adds first-class Sigstore signing for eval results.

### v0.8.0 PRT (P0.2) attack-surface notes

PRT is a model field on RiskStatement, not a new public
surface. Adversaries can:

- Forge a reasoning trace claiming citations the LLM
  didn't actually produce. Mitigation: SHA-256-hashed
  back-matter resource binds the canonical JSON;
  tampering fails `evidentia oscal verify`. The Sigstore
  signature on the AR transitively binds the trace.
- Submit a low-quality stub trace and have it accepted
  as "AI-derived." Mitigation: stub traces carry
  `trace_kind=v0.8.0-stub` in the audit log; auditors
  filter on the kind field. Per F9 disclosure in v0.8.0
  review.

### Inherited mitigations (carry-forward from v0.7.x)

All v0.7.x mitigations remain in force:

- Read-only collectors + BLIND_SPOTS disclosures
- Sigstore-signed OSCAL AR + per-resource SHA-256 hashes
- Retention metadata + cloud-WORM backends (S3/Azure/GCS)
- GDPR Article 17 purge flow
- Pinned dependencies + uv.lock hashed transitives
- SLSA build provenance + cosign-signed container
- Standing-rule keyword sweep (file content + commit msg)

---

## v0.8.1 attack-surface delta — review-deferral close-out + LLM richness + network surfaces

v0.8.1 closes ALL 12 v0.8.0-bucketed review findings + adds
three new public surfaces (DFAH risk-determinism CLI, MCP
HTTP/SSE transport, FastAPI AuthProvider middleware). The
threat-model delta:

### Surface 5: MCP HTTP/SSE transport (P3.1)

`evidentia mcp serve --transport <sse|http>` exposes the
v0.8.0 4-tool surface to non-local MCP clients. v0.8.0's
stdio-only trust model (operator-trusted client; same UID;
same filesystem) doesn't apply.

- **Adversary**: anonymous attacker on the same network as
  a non-loopback-bound `evidentia mcp serve --host 0.0.0.0`
  invocation. Calls `gap_analyze` / `gap_diff` with paths
  outside the operator's intended evidence directory; reads
  any file the operator's UID can read.
- **Mitigation (v0.8.1 ship)**: bind defaults to `127.0.0.1`
  (loopback-only). Non-loopback bind warns at startup
  pointing at the reverse-proxy auth requirement.
  `SERVER_INSTRUCTIONS` carries the trust-model paragraph
  visible in MCP-client tool-pickers.
- **Residual risk**: file-path tool inputs not gated against
  an operator-configured allow-root. Bucketed as v0.8.2
  finding F-V81-S1 — v0.8.2 adds `validate_within(path,
  allow_root)` gating with `--allow-root` operator flag.

### Surface 6: FastAPI AuthProvider middleware (P3.3)

`create_app(auth_provider=...)` + `evidentia serve
--auth-token-file <path>` gate every `/api/*` route on a
valid Bearer token. Closes the v0.8.0 F-V08-S3 MEDIUM
finding (`/api/metrics` not auth-gated).

- **Adversary**: same as v0.8.0 — anonymous attacker
  scraping `/api/metrics` on a non-loopback-bound
  deployment. v0.8.1 wires the AuthProvider middleware as
  the canonical gating mechanism.
- **Mitigation**: when `auth_provider` is non-None, every
  `/api/*` request requires `Authorization: Bearer <token>`.
  `LocalTokenAuthProvider` reads the token from a file at
  construction time; `hmac.compare_digest` for constant-
  time comparison. UNAUTHENTICATED_PATHS allowlist for
  liveness probes (Kubernetes / load-balancer readiness).
- **Residual risk**: module-load AuthProvider construction
  (F-V81-S2 LOW) — race window narrow; v0.8.2 switches to
  FastAPI `lifespan` event for cleaner wiring.
- **Since v0.14.0** a server without an AuthProvider is closed
  to other machines too. See
  [Serve posture](#serve-posture-who-gets-in-t3).

### Surface 7: DFAH risk-determinism CLI (P2.1)

`evidentia eval risk-determinism` runs the v0.8.0 DFAHarness
against the live `RiskStatementGenerator`. Emits per-prompt
sample-hash JSON suitable for Sigstore signing.

- **Adversary**: same as v0.8.0 — an attacker who can
  modify the eval output post-emit could fabricate
  determinism passes. v0.8.1 doesn't change the threat
  model; CI pipelines should pipe `evidentia eval` output
  through Sigstore signing.
- **Mitigation**: canonical-JSON `model_dump_json` of
  `EvalResult` is SHA-256 hashable. `run_id` is a ULID;
  same-run-id replay attacks are detectable via the audit
  log. The new CLI verb inherits the v0.8.0 audit-event
  posture (`AI_EVAL_STARTED` / `_DETERMINISM_VIOLATION` /
  `_COMPLETED`).
- **Residual risk**: same as v0.8.0 — operators wanting
  end-to-end signing today pipe the output through `cosign
  sign-blob` manually. v0.8.x adds first-class Sigstore
  signing for eval results.

### PRT LLM-driven (P2.2) attack-surface notes

PRT trace authoring shifts from v0.8.0 stub (single
foundational claim, hard-coded confidence=0.5) to LLM-driven
per-claim decomposition. New observability:

- `evidentia.trace_kind` audit-log field distinguishes
  `v0.8.1-llm` (LLM-derived; meaningful confidence values)
  from `v0.8.0-stub` (fallback; ignore for confidence
  filtering).
- Auditors filter on `trace_kind` to scope reviews to LLM-
  derived traces with operator-trusted confidence values.

Inherited mitigations from v0.8.0: SHA-256-hashed back-
matter resource binds canonical JSON; tampering fails
`evidentia oscal verify`.

### v0.8.0 mitigation reinforcements (review-deferral close-out)

All 12 v0.8.0 review findings closed in v0.8.1 strengthen
the existing posture:

- F-V08-CR-1 + F-V08-CR-2: counter-aggregator integrity +
  outcome-contract enforcement.
- F-V08-CR-3: collector observability for non-conformant
  upstream API responses.
- F-V08-CR-4: FastMCP public-API switch (robustness against
  SDK minor-version internal renames).
- F-V08-S2: LocalTokenAuthProvider symlink-rejection (TOCTOU
  hardening).
- F-V08-CR-8: PYTHONOPTIMIZE-resistant invariant checks.
- F-V08-S5: LocalDirectoryMarketplace observability for
  manifest-parse failures.

---

## Review cadence

This doc is reviewed at every release per
[`release-checklist.md`](release-checklist.md) Step 5 (and the
new Step 5.5 doc-consistency sweep introduced in v0.7.12). A
full deep-pass walk (re-walk of every external input surface,
not just diff scope) runs at every minor release per pre-
release-review v4 §G5 + on a quarterly cadence regardless of
release activity per Step 11.

## v0.8.2 attack-surface delta — review-deferral closure + supply-chain hardening + test-quality + DFAH faithfulness

> Status: 2026-05-06. v0.8.2 SHIPPED. Closes 8 reservations
> carried out of v0.8.1 (F-V81-S1 + F-V81-S2 + G4 + G1 + G2 +
> faithfulness + Sigstore eval signing); CIMD richness deferred
> further to v0.8.3.

### F-V81-S1 closure: MCP file-path tool input gating

**Surface change**: `evidentia mcp serve --allow-root <path>`
gates the file-path tool inputs (`gap_analyze.inventory_path`,
`gap_diff.{base,head}_report_path`) via
`evidentia_core.security.paths.validate_within`. Out-of-root
paths surface as `PathTraversalError` (a `ValueError` subclass);
the FastMCP runtime converts them to MCP tool errors rather than
crashing the server.

**Threat coverage**: closes the v0.8.1 trust-model gap where
HTTP/SSE-bound MCP servers could read any path the server's UID
had access to. The default (no `--allow-root`) preserves the
v0.8.1 stdio behavior — appropriate for stdio + loopback HTTP/SSE
where the client process runs as the operator's UID. Non-loopback
HTTP/SSE bindings without `--allow-root` now emit an additional
startup warning recommending the flag.

**Residual risk**: operators who deploy non-loopback HTTP/SSE
without setting `--allow-root` get the warning but the server
still starts. Defensive choice — Evidentia doesn't refuse a
deployment shape that may be acceptable behind a properly-
configured reverse proxy. v0.8.3 may revisit + escalate to a
hard refusal pending operator feedback.

### F-V81-S2 closure: AuthProvider construction at FastAPI lifespan

**Surface change**: `EVIDENTIA_API_AUTH_TOKEN_FILE` env var is
now read at FastAPI app STARTUP (lifespan event) instead of
module import time. Importing `evidentia_api.app` is side-
effect-free (no filesystem I/O); explicit injection via
`create_app(auth_provider=...)` continues to take precedence.

**Threat coverage**: closes the v0.8.1 trust-model gap where
tooling that imports `evidentia_api.app` for OpenAPI generation
or mypy plugin discovery would trigger token-file reads + raise
on missing/empty files. Now imports are clean; only actual app
startup (uvicorn, TestClient context-manager) reads the env var.

**Residual risk**: none new. Fail-loud contract preserved (broken
token file → lifespan startup raises → uvicorn fails to start
with a clear error). This assessment missed servers that run no startup
code. They ignored the variable without a word until v0.14.0; see
[What the server decides](#what-the-server-decides).

### G4 closure: Dockerfile `--require-hashes`

**Surface change**: Dockerfile install line flips from
`pip install evidentia[gui]==X.Y.Z` (exact-version, partially
pinned) to `pip install --require-hashes -r /tmp/requirements.txt`
(every transitive dep pinned to a SHA256 hash from a pip-compile-
generated file).

**Threat coverage**: closes the supply-chain gap where a
compromised PyPI mirror could serve a tampered transitive
dependency without the build catching it. Hash verification
enforces byte-for-byte integrity at install time. Closes the
recurring Scorecard PinnedDependencies false-positive cycle
(alerts #100 / #101 / #102 / #103 / #107 / #108 across v0.7.12 →
v0.8.1) structurally — the alert pattern's regex no longer
matches the install line.

**Residual risk**: regeneration tooling (`pip-compile` via
`scripts/bump_version.py --regenerate-requirements`) must run
inside the Linux base image (uvloop is Linux-only; pip-compile
on Windows hosts misses it). Documented in `docs/dockerfile-
pinning.md`. Bucketed as F-V82-S1 LOW for v0.8.3+ enhancement.

### Test-quality hardening (G1 + G2)

**Surface change**: not a runtime surface — internal CI hardening:

- `[tool.mutmut]` config + `.github/workflows/mutmut.yml`
  (weekly + workflow_dispatch) for mutation testing of the
  `gap_analyzer` + `risk_statements` modules. *Correction of
  2026-12-28: until that day the run tested nothing, because mutmut
  crashed while it loaded its settings and the workflow hid it. The
  job now fails on a crash and when no mutant was tested. It compares
  no run with a baseline and enforces no score.*
- 8 new hypothesis property-based tests in `tests/property/`
  cover canonical invariants on the normalizer + crosswalk
  engine (idempotence, case-folding, prefix-stripping, type-
  stability).

**Threat coverage**: complement existing statement-coverage
gating (Codecov ≥ 80% MUST per OpenSSF Silver). Mutation testing
catches gaps in test ASSERTIONS (not just LINE coverage);
property-based tests catch input-shape regressions hand-written
test corpora miss.

**Residual risk**: no new attack surface. A falling mutation score
fails no check, so somebody has to read the weekly result
(`docs/mutation-testing.md`). Future work: extend the mutated code to
the OSCAL exporter + plugin contracts.

### DFAH faithfulness scoring (P3.1)

**Surface change**: new `evidentia_ai.eval.faithfulness` module
+ `FaithfulnessResult` Pydantic model + `faithfulness_score()`
function. Stdlib Jaccard token-overlap baseline; default
threshold 0.3.

**Threat coverage**: addresses the v0.7.0 §11.3 risk register
risk #3 ("AI hallucination incident in Evidentia's risk-statement
output") via a third audit metric alongside determinism + replay
equivalence. Operators can now measure how grounded each
generated claim is in the input policy clauses.

**Residual risk**: stdlib Jaccard is conservative — catches gross
hallucinations, misses paraphrases. Bucketed as F-V82-S2 LOW for
v0.8.3 sentence-transformers semantic-similarity enhancement.
Operators wanting paraphrase-tolerant scoring can wire their own
similarity function in the meantime.

### First-class Sigstore signing for `evidentia eval` output (P3.2)

**Surface change**: new `evidentia_ai.eval.signing` module +
CLI flags (`--sign / --no-sign` on stub-smoke + risk-determinism;
new `evidentia eval verify` subcommand). Eval output JSON +
sibling `.sigstore.json` bundle; tri-state default auto-detects
via `GITHUB_ACTIONS` env var.

**Threat coverage**: closes the v0.8.0 §24.4 acceptance criterion
("Sigstore-signed eval output (audit-grade evidence)"). Eval
output is now provenance-bound to a specific OIDC identity at a
specific time via Fulcio cert + Rekor log inclusion proof.

**Residual risk**: requires network to Fulcio + Rekor (no air-gap
support — operators in air-gap deployments use GPG signing
instead). The `verify` CLI surface catches `Exception` broadly;
bucketed as F-V82-S3 LOW for v0.8.3 except-clause tightening.

## v0.8.3 attack-surface delta — supply-chain G4 activation + AI-quality completion

> Status: 2026-05-06. v0.8.3 SHIPPED. Closes 6 of 8
> reservations carried out of v0.8.2 (G4 + 3 LOWs + P1.1 +
> P1.2 + P1.3); MCP CIMD richness deferred 4th time to v0.8.4
> (gated on empirical operator demand); DFAHarness
> `check_faithfulness=True` wiring deferred to v0.8.4 polish.

### G4 Dockerfile `--require-hashes` ACTIVATED

**Surface change**: Dockerfile install line flips from
`pip install evidentia[gui]==X.Y.Z` (exact-version) to
`pip install --require-hashes -r /tmp/requirements.txt` (every
transitive pinned to a SHA256 hash). `release.yml` exports
`SOURCE_DATE_EPOCH=$(git log -1 --format=%ct HEAD)` before
`uv build` → byte-identical wheels across hosts → SHA256
hashes match between local pre-tag pip-compile + PyPI uploads.
New `release.yml` build-twice verification step asserts
`sha256sum` matches before publish.

**Threat coverage**: closes the supply-chain gap structurally +
permanently. A compromised PyPI mirror cannot serve a tampered
transitive without the build catching it (hash verification at
install time). Closes the recurring Scorecard PinnedDependencies
false-positive cycle (alerts #100 → #115 across v0.7.12 →
v0.8.2) — the install line no longer matches the alert
pattern's regex.

**Residual risk**: build determinism depends on uv's
SOURCE_DATE_EPOCH support remaining stable. Locally verified
end-to-end; release.yml first-fire happens at v0.8.3 ship-time.
If uv ever stops honoring SOURCE_DATE_EPOCH, the build-twice
verification step fails fast + blocks the ship, surfacing the
issue immediately rather than letting silent drift propagate.

### F-V82-S1 LOW: bump_version.py platform auto-detect

**Surface change**: `--regenerate-requirements` auto-detects host
platform; on non-Linux hosts auto-invokes pip-compile inside
the pinned `python:3.14-slim` base image so Linux-only
transitives (uvloop) resolve correctly.

**Threat coverage**: removes the v0.8.2 Windows-host caveat
that operators had to manually invoke Docker. Reduces operator
friction; eliminates a foot-gun where a Windows-host
regeneration would silently miss uvloop and produce a Dockerfile
build failure later.

**Residual risk**: requires Docker installed + running on
non-Linux hosts. Documented in `docs/dockerfile-pinning.md`.

### F-V82-S2 LOW: `evidentia eval verify` exception filtering

**Surface change**: replaces broad `except Exception` with
specific `SigstoreError` subclass catches mapped to distinct
exit codes (2 = infrastructure missing; 1 = cryptographic
failure). The current codes are in [exit-codes.md](exit-codes.md).

**Threat coverage**: reduces info-disclosure surface (broad
except echoed unfiltered exception messages including
potentially-sensitive paths). Lets CI gates distinguish
"install extra + retry" from "real verification failure".

**Residual risk**: none new. The specific catches remain on
documented public exception hierarchy; future SigstoreError
subclasses inherit the broad-failure path until explicitly
added.

### Sentence-transformers semantic faithfulness (P1.1)

**Surface change**: new `evidentia_ai.eval.faithfulness_semantic`
module + `faithfulness_score_semantic()` function. Opt-in via
`pip install evidentia-ai[eval-faithfulness]` carrying
sentence-transformers + numpy. Default model
`all-MiniLM-L6-v2` (~90 MB on first use; cached at
`~/.cache/huggingface/`). Default threshold 0.7.

**Threat coverage**: addresses the v0.7.0 §11.3 risk register
risk #3 ("AI hallucination incident in Evidentia's risk-
statement output") more precisely than the v0.8.2 stdlib
Jaccard baseline. Catches paraphrases (different vocabulary,
same meaning) that token-overlap scoring misses.

**Residual risk**: model download from huggingface.co happens
on first use; air-gap deployments must pre-cache the model in
their build pipeline. Documented in `docs/dfah-faithfulness.md`.

### LLM atomic-claim extraction (P1.2)

**Surface change**: new `evidentia_ai.eval.claim_extraction`
module + `extract_claims()` function decomposes any AI-generated
artifact into atomic verifiable claims via LiteLLM-driven LLM
call. Empty input returns `[]` cost-aware (no LLM call fires).

**Threat coverage**: provides the missing piece between the
generation harness (DFAH) + the faithfulness scorer — operators
can now decompose generated text into atomic claims AND score
each claim independently. Wires the full DFAH pipeline.

**Residual risk**: LLM atomic-claim extraction is non-
deterministic across runs (different LLM responses → different
claim splits). Tests use mocked completion; real-LLM
integration tests gated by `EVIDENTIA_LLM_INTEGRATION=1` env
var. Per the secret-handling protocol, the function never
accepts credentials in arguments — LLM provider creds are
read from LiteLLM env vars by `_guarded_completion`.

### DFAH calibration corpus + threshold tuning (P1.3)

**Surface change**: new `tests/data/dfah-calibration/corpus.jsonl`
(51 entries in 4 categories) + `scripts/tune_faithfulness_threshold.py`
(threshold sweep + Youden's J recommendation).

**Threat coverage**: not a runtime surface — internal
calibration tooling. Empirically demonstrates the v0.8.2 R3
mitigation: the bundled corpus's optimal Jaccard threshold is
0.85 (vs default 0.3). Operators have data-driven guidance for
threshold-tuning.

**Residual risk**: no new attack surface. The corpus is
hand-crafted (single-rater = Allen) for v0.8.3; v0.8.4
multi-rater expansion improves label quality.

---

## v0.8.4 attack-surface delta — G4 Path 2 + DFAHarness wiring

> Status: 2026-05-06. v0.8.4 SHIPPED. Closes the v0.8.3
> ship-failure root cause (G4 Path 1 cross-platform
> reproducibility limitation) via Path 2 (post-PyPI
> regeneration) + the v0.8.3 P1.2 deferred wiring
> (`check_faithfulness=True` first-class on `DFAHarness`).
> CLI flags + corpus expansion + real-LLM integration tests
> deferred to v0.8.5; MCP CIMD richness deferred 5th time to
> v0.8.5 (re-evaluate or formally retire).

### Historical context — v0.8.3.1 hot-fix (G4 Path 1 reverted)

**Surface change**: v0.8.3 attempted G4 via Path 1
(SOURCE_DATE_EPOCH-driven `uv build` → byte-identical wheels
across hosts → matching SHA256 hashes between local pre-tag
pip-compile + PyPI uploads). v0.8.3 release.yml first-fire
revealed `uv build` is NOT byte-identical between Windows local
+ Linux CI runner even with same SOURCE_DATE_EPOCH (file-
ordering / timestamp-precision drift). PyPI publish succeeded
but container build's `pip install --require-hashes` failed:
local-computed hashes ≠ Linux-CI-built wheel hashes. Hot-fix
v0.8.3.1 reverted Dockerfile to exact-version pinning
(`pip install evidentia[gui]==X.Y.Z`) — same v0.8.2 surface,
no regression; container ship recovered same-day.

**Threat coverage**: zero net new surface vs v0.8.2 baseline
during the v0.8.3.1 → v0.8.4 window. Recurring Scorecard
PinnedDependencies false-positive cycle continued (alerts #100
through #116) but is operationally benign per the dismissal
runbook in `docs/dockerfile-pinning.md`.

### G4 Path 2 ACTIVATED — release.yml post-PyPI regeneration

**Surface change**: `release.yml`'s publish-container job adds
a NEW step BETWEEN the existing Wait-for-PyPI step + the docker
build step. The new step writes `docker/requirements.in`
containing `evidentia[gui]==<tag-version>`, then runs
`pip-compile --generate-hashes --no-emit-find-links` against
PyPI's just-published wheels → ephemeral `docker/requirements.txt`
overwrite → docker build picks it up. The Dockerfile install
line re-flips to `pip install --no-cache-dir --user
--require-hashes -r /tmp/requirements.txt`. Cross-platform
reproducibility no longer required because the SHA256 hashes
are computed FROM PyPI's bytes (downloaded by pip-compile in
the Linux CI runner), not from independent local + CI builds.
The committed `docker/requirements.txt` is preview state for
operators reading the repo; release-time regeneration overwrites
it ephemerally before the docker build picks it up. Built-in
3-attempt retry loop with 30s sleeps absorbs PyPI propagation
lag through the CDN.

**Threat coverage**: closes the recurring Scorecard
PinnedDependencies false-positive cycle structurally + permanently
(alerts #100 → #116 across v0.7.12 → v0.8.3.1 all dismissed as
recurring FPs; v0.8.4 expects 0 new related alerts). Closes the
v0.8.3 ship-failure root cause; the G4 supply-chain gap is now
shippable end-to-end. A compromised PyPI mirror cannot serve a
tampered transitive into the v0.8.4+ container — pip-compile
catches the hash mismatch at regeneration time + the container
build's `pip install --require-hashes` catches it again at
install time (defense-in-depth: the hash check fires at two
distinct points in the supply chain).

**Residual risk**: `release.yml` regeneration step is NEW + has
not yet first-fired in production at planning time. Mitigation:
pre-tag workflow_dispatch test against throwaway pre-release
tag recommended per the v3-prototyped pattern — not enforced
this cycle (operator-discretion). PyPI propagation lag through
the CDN is absorbed by the 3-attempt retry; if propagation
exceeds 90 seconds (3 × 30s), the step fails fast + blocks the
ship, surfacing the issue immediately rather than letting silent
drift propagate. Hot-fix tag pattern (v0.8.4.1 mirroring
v0.7.4 / v0.7.7.1 / v0.8.3.1 precedent) available as last
resort.

### DFAHarness `check_faithfulness=True` wiring (P1)

**Surface change**: `EvalSample` schema gains optional
`source_clauses: list[str] | None = None` field; `EvalResult`
schema gains `faithfulness_results: list[PromptFaithfulnessResult]`
list (default empty). `DFAHarness.run()` gains 5 new kwargs:
`check_faithfulness: bool = False`,
`faithfulness_threshold: float = DEFAULT_FAITHFULNESS_THRESHOLD`,
`faithfulness_method: Literal["jaccard", "semantic"] = "jaccard"`,
`claim_extraction_fn: Callable[[str], list[str]] | None = None`,
`faithfulness_score_fn: Callable[..., FaithfulnessResult] | None = None`.
When `check_faithfulness=True`, the harness — for each sample
whose `source_clauses` is set — extracts atomic claims from the
post-determinism modal output (matches v0.8.0 P0.1 review fix F7
canonical replay logic), scores each claim against the
sample's source_clauses via the chosen method, fires
`EventAction.AI_EVAL_FAITHFULNESS_CHECKED` per-prompt
(reserved-but-inactive in v0.8.0; ACTIVATED in v0.8.4) +
`EventAction.AI_EVAL_FAITHFULNESS_VIOLATION` per below-threshold
claim (reserved-but-inactive in v0.8.0; ACTIVATED in v0.8.4),
appends `PromptFaithfulnessResult` to `EvalResult.faithfulness_results`.
The mock-callable injection points (`claim_extraction_fn` +
`faithfulness_score_fn`) keep harness tests cost-zero (no LLM
or sentence-transformers token burn in CI) while exercising
real production code paths. Default callable resolution falls
back to v0.8.3-shipped `extract_claims` + v0.8.2-shipped
`faithfulness_score` / v0.8.3-shipped `faithfulness_score_semantic`
when callers don't inject mocks.

**Threat coverage**: closes the v0.8.3 P1.2 deferral. The DFAH
harness loop now first-class supports the second arXiv
2601.15322 metric (faithfulness scoring) alongside the v0.8.0-
shipped first metric (decision determinism) + replay
equivalence. Operators can now run a single CLI invocation
that produces auditor-defensible artifacts proving (a) the
risk-statement generator is deterministic AND (b) generated
claims trace back to the input control + system context. The
audit-event activation (`AI_EVAL_FAITHFULNESS_CHECKED` +
`AI_EVAL_FAITHFULNESS_VIOLATION`) gives auditors the same
audit-trail granularity for faithfulness violations that the
v0.8.0 baseline gave for determinism violations.

**Residual risk**: per-sample latency multiplier when
`check_faithfulness=True` — extracting claims is an extra LLM
call per sample + per-claim scoring is N additional Jaccard /
semantic-embedding computations. Documented operator guidance
in `docs/dfah-faithfulness.md`; recommend running determinism
+ faithfulness checks separately for cost-sensitive deployments.
Source-clauses-file CLI plumbing deferred to v0.8.5 (operator-
facing CLI flag `--check-faithfulness --source-clauses-file
<yaml>` not yet wired); v0.8.4 ships the library + harness
integration to allow programmatic callers to exercise the path
immediately. v0.8.5 closes the CLI surface.

### MCP CIMD richness — 5th deferral

**Surface change**: none. The Client ID Metadata Document
(CIMD) richness for multi-tenant MCP deployments was reserved
in v0.8.0, deferred to v0.8.1, deferred again to v0.8.2,
deferred again to v0.8.3, deferred again to v0.8.4, and
deferred again to v0.8.5 — pattern consistent across 5 cycles.
Per §24.6 R6 ("infra primitives best explored against real
operator deployments vs guessed at"), v0.8.5 cycle-open
re-evaluates with potential "formally retire" decision if no
demand signal materializes from external operators of v0.8.1+
HTTP/SSE adoption.

**Threat coverage**: not applicable — surface unchanged.

**Residual risk**: not applicable.

---

## v0.8.5 attack-surface delta — DFAH CLI flags + corpus expansion + real-LLM integration tests + MCP CIMD richness

> Status: 2026-05-06. v0.8.5 SHIPPED. Closes ALL 4 v0.8.4
> carry-overs in a single focused session per Allen's
> Comprehensive scope + Implement-CIMD-now lock-in
> (§28). 12th consecutive PROCEED-CLEAN of v0.7.x →
> v0.8.x line.

### DFAH `evidentia eval risk-determinism` faithfulness CLI flags (P1)

**Surface change**: 4 new CLI flags surface the v0.8.4-shipped
DFAHarness `check_faithfulness=True` path to operators.
`--check-faithfulness` enables the path; `--faithfulness-threshold N`
sets the per-claim score threshold; `--faithfulness-method
{jaccard,semantic}` selects the scorer; `--source-clauses-file
<yaml>` loads a YAML mapping `prompt_id → list[str]` of
source clauses. Pre-condition validation rejects malformed
YAML, non-list entries, and `--check-faithfulness` without a
source-clauses file BEFORE any LLM call fires. Stdout summary
on completion adds a faithfulness section (method + threshold
+ total claims scored + violations + per-prompt violation
count). Output JSON includes `faithfulness_results` array per
the v0.8.4-shipped `EvalResult` schema.

**Threat coverage**: closes the v0.8.4 P1.2 CLI-surface
deferral. Operators no longer need to write Python to
exercise the DFAH faithfulness path — `evidentia eval
risk-determinism --check-faithfulness ...` is a single CLI
invocation that produces auditor-defensible faithfulness
artifacts. Pre-condition validation cost-aware: malformed
inputs surface BEFORE LLM calls fire, avoiding wasted token
spend.

**Residual risk**: per-sample latency multiplier when
`--check-faithfulness` is set (extracting claims is an extra
LLM call per sample + per-claim scoring is N additional
Jaccard / semantic-embedding computations). Documented
operator guidance in `docs/dfah-faithfulness.md` recommends
running determinism + faithfulness checks separately for
cost-sensitive deployments. Source-clauses-file format is
human-editable YAML; threats from a malicious source-clauses
file are bounded — worst case is a misleading faithfulness
report, not RCE or data exfiltration (the YAML is parsed via
`yaml.safe_load` + Pydantic-validated as `dict[str, list[str]]`).

### DFAH calibration corpus expansion (P2)

**Surface change**: corpus growth 51 → 123 entries via 3 new
JSONL files (`corpus_nist.jsonl` + `corpus_ffiec.jsonl` +
`corpus_iso27001.jsonl`) with 24 entries each across 4
categories (verbatim faithful / paraphrase faithful /
semi-related unfaithful / hallucination). Each new entry
carries a `framework` field for downstream filtering.
`scripts/tune_faithfulness_threshold.py` extended with
`--corpus-pattern <glob>` flag for per-framework sweep —
operators tune thresholds per framework family.
Multi-rater methodology section added to corpus README:
single-rater (Allen) baseline + LLM-assisted generation +
manual spot-check on ~20% of new entries.

**Threat coverage**: closes the v0.8.4 P1.3-extension
reservation. Empirically demonstrates per-framework threshold
divergence (NIST 0.60 vs ISO27001 0.30 vs FFIEC 0.35 with
jaccard scorer) — operators avoid one-size-fits-all
threshold-tuning mistakes.

**Residual risk**: corpus is hand-crafted (single-rater =
Allen) for v0.8.5; v0.8.6 expansion brings in a second rater
+ Cohen's Kappa agreement metric. Single-rater corpus should
not be used to judge edge cases without a second opinion —
documented in the corpus README.

### Real-LLM integration tests (P3)

**Surface change**: new test suite at
`tests/integration/test_eval/test_real_llm_extraction.py`
with 4 tests (3 LLM-burning + 1 ungated empty-input edge
case). LLM-burning tests gated by `EVIDENTIA_LLM_INTEGRATION=1`
env var; CI never runs them automatically. The empty-input
edge case runs always (verifies the cost-aware short-circuit
without consuming credits). Tests assert STRUCTURAL properties
(claim count, per-claim token count, score distribution
trend) rather than exact-match strings — different LLM models
produce different splits.

**Threat coverage**: catches behavioral drift between mocked
LLMs (used in unit tests) + actual LLM responses. The
score-distribution trend test is the canonical "scorer works"
sanity check — if faithful entries score BELOW unfaithful
entries, something is fundamentally broken. Operators who
opt in get an early-warning system for LLM-provider regressions.

**Residual risk**: real-LLM tests depend on the LiteLLM
provider stack + the operator's API credentials being
correctly configured. Per the secret-handling protocol, tests
NEVER accept credentials in arguments — provider env vars
are read by `_guarded_completion`. Cost expectation
documented: ~5-10 LLM calls × ~$0.001/call ≈ $0.005-$0.05
per full integration run with gpt-4o-mini.

### MCP CIMD richness (P4)

**Surface change**: new `evidentia_mcp.cimd` module ships
`CIMDDocument` (one client's metadata per RFC 7591 + MCP
conventions) + `CIMDRegistry` (version-tagged registry
loaded from JSON via `CIMDRegistry.from_file()`). MCP
server's `build_server()` + `run_*()` accept optional
`cimd_registry=` kwarg; attached as `server.evidentia_cimd`
for tool implementations. CLI: `evidentia mcp serve
--cimd-registry <path>` flag. Loader errors surface as
exit 2 with explicit messages.

**Threat coverage**: enables multi-tenant MCP deployments
where different clients have different scope allowlists.
`CIMDDocument.has_scope(tool_name)` implements
deny-by-default semantics — empty scope = deny-all.
Per-client audit trails distinguish "Client A invoked
gap_analyze" from "Client B invoked the same tool" once
v0.8.6 wires the FastMCP middleware hook.

**Residual risk**: **CIMD is NOT authentication** —
documented prominently in the `cimd.py` docstring + this
threat-model section. CIMD is a metadata + scope layer
running ON TOP of whatever authentication the transport
provides (reverse-proxy auth for HTTP/SSE; UID-based trust
for stdio). A malicious client that bypasses transport auth
can claim any `client_id` it wants. Operators deploying
CIMD MUST also wire transport auth (reverse-proxy mTLS or
bearer tokens) so clients cannot impersonate each other's
CIMD entries. v0.8.5 ships the metadata registry; per-tool
scope enforcement at the MCP-protocol level (rejecting tool
calls when client_id lacks scope) is a v0.8.6 polish.
Cryptographic CIMD signatures (per the Webscale OIDC profile)
are reserved for future cycles.

---

## v0.8.6 attack-surface delta — CIMD scope enforcement at MCP-protocol level + Cohen's Kappa probe + per-claim confidence

> Status: 2026-05-07. v0.8.6 SHIPPED. Closes ALL 3 v0.8.5
> carry-overs (CIMD enforcement + multi-rater corpus probe +
> per-claim confidence/framework-aware thresholds) + 3 cycle-
> additions (v0.7.x retrospective + v1.0 transition narrative
> DRAFT + per-tool scope enforcement audit-trail layer) per
> Allen's Comprehensive scope + CIMD-first sequencing lock-in
> (§29). 13th consecutive PROCEED-CLEAN of v0.7.x → v0.8.x line.

### CIMD scope enforcement at MCP-protocol level (P1)

**Surface change**: NEW `evidentia_mcp.scope` module (~250
LOC) ships `enforce_cimd_scope(server, default_client_id)`
that monkey-binds a wrapper to `FastMCP.call_tool` (mcp Python
SDK 1.27 has no public middleware hook). Every tool dispatch
routes through one authorization choke-point.

`build_server()` + `run_*()` accept `default_client_id=`
kwarg threaded to `enforce_cimd_scope` AFTER `_register_tools`.
New `--default-client-id <slug>` CLI flag wired through stdio +
SSE + HTTP transports. Validation warnings: when set without
`--cimd-registry` (no scope to enforce); when `--cimd-registry`
set without `--default-client-id` on stdio (every call denies
per ambiguous-caller policy).

Per-call audit trail: `EventAction.AI_MCP_TOOL_AUTHORIZED` +
`AI_MCP_TOOL_DENIED` (NEW); both carry `evidentia.run_id`
(per-call UUID4) + `evidentia.client_id` +
`evidentia.tool_name` + `evidentia.scope_allowlist`. Pass-
through path (when `evidentia_cimd is None`) emits no audit
event — preserves v0.8.5 default no-gating behavior; absence
of events is itself an audit signal.

Denial paths: ambiguous-caller (no client_id resolvable) +
unregistered client_id + out-of-scope tool → emit DENY +
raise `McpError` code -32602 (Invalid Params per JSON-RPC 2.0).

Operator-friendly examples: `examples/mcp/cimd-registry-readonly.json`
+ `cimd-registry-power.json`.

**Threat coverage**: closes the v0.8.5 P4 deferral. Per-tool
scope enforcement at the MCP protocol level — unauthorized
tool calls are rejected back to the MCP client. Auditors get
per-call structured evidence of authorize / deny decisions.

**Residual risk**: **CIMD is NOT authentication** — re-asserted
prominently. Documented in both `cimd.py` (v0.8.5 P4) +
`scope.py` (v0.8.6 P1) docstrings. CIMD is a metadata + scope
layer running ON TOP of whatever authentication the transport
provides. A malicious client that bypasses transport auth can
claim any `client_id` it wants. Operators deploying CIMD MUST
wire transport-level authentication (reverse-proxy mTLS or
bearer tokens). Per-transport client_id resolution: stdio =
`--default-client-id` IS the client_id (documented as
INFORMATIONAL audit-trail granularity, NOT a security boundary
on stdio); HTTP/SSE = `Context.client_id` from request meta
with `--default-client-id` fallback. Cryptographic CIMD
signatures (per the Webscale OIDC profile) deferred to v1.0
per `v1.0-transition.md`.

### Cohen's Kappa rater agreement script (P2)

**Surface change**: NEW `scripts/compute_inter_rater_kappa.py`
ships Cohen's Kappa formula κ = (po - pe) / (1 - pe) +
Landis-Koch 1977 verbal interpretation + CI-gateable exit
codes. Two operating modes: two-rater file mode + rule-based-
rater mode (deterministic; no LLM tokens / human time).
Internal tooling — not a runtime surface.

NEW `tests/data/dfah-calibration/inter-rater-agreement.md`
documents the v0.8.6 P2 κ probe: best κ = 0.4848 (moderate)
at jaccard threshold 0.85 — below the ≥ 0.80 acceptance
target. Per §29 R3 mitigation, the corpus ships as "single-
rater + κ probe inconclusive" with documented rationale that
the substantial moderate-to-poor agreement empirically
demonstrates the v0.8.3 sentence-transformers semantic path's
necessity.

**Threat coverage**: not a runtime attack surface; pure label-
quality probe + reproducibility infrastructure.

**Residual risk**: rule-based rater 2 is NOT a human rater.
High κ would mean "the rule mostly agrees with Allen", NOT
"Allen's labels are correct". Low κ surfaces the known +
intended gap on paraphrase + semi-related entries. Real
LLM-assisted second rater + human second rater both reserved
for v0.9.0 walk-through cycle.

### Per-claim bootstrap-resampled confidence + framework-aware threshold defaults (P3)

**Surface change**: 2 new optional Pydantic fields on
`FaithfulnessResult`:
- `confidence: float | None = None` — bootstrap-resampled
  stddev (default-off cost-aware ~100ms/claim; opt-in via
  `compute_confidence=True` kwarg).
- `framework: str | None = None` — persisted on result for
  audit-trail re-derivation.

NEW constants + helper:
- `DEFAULT_THRESHOLDS_BY_FRAMEWORK_JACCARD: dict[str, float]`
  (NIST 0.60 / FFIEC 0.35 / ISO27001 0.30 per v0.8.5 P2 sweep)
- `DEFAULT_CONFIDENCE_RESAMPLES: int = 100`
- `resolve_threshold(framework, method)` — framework-aware
  default lookup with fallback to
  `DEFAULT_FAITHFULNESS_THRESHOLD` (0.30) for unknown
  frameworks / non-jaccard methods

`faithfulness_score()` extended with 4 backward-compatible
kwargs: `framework=`, `compute_confidence=`, `n_resamples=`,
`confidence_seed=`. Backward compatible: all 4 default such
that existing callers behave identically to v0.8.5 (no
confidence computed, no framework persisted, confidence field
is None on the result).

**Threat coverage**: surfaces model confidence on each
FaithfulnessResult so operators can filter low-confidence
below-threshold claims separately from high-confidence ones.
Improves auditor triage for borderline edge cases.

**Residual risk**: bootstrap confidence uses Python stdlib
`random.Random` with optional seed (test-only; production
callers leave None). The `_bootstrap_confidence` helper does
not use cryptographic randomness — that's appropriate for
this use case (statistical stability estimation, not security
purposes). Per-framework threshold map references the v0.8.5
empirical sweep; if the corpus expands materially, operators
should re-run `tune_faithfulness_threshold.py` to verify the
defaults haven't drifted.

### v0.7.x retrospective + v1.0 transition narrative DRAFT (P4 + P5)

**Surface change**: 2 new public docs at `docs/v0.7.x-
retrospective.md` + `docs/v1.0-transition.md`. No code; no
runtime surface.

**Threat coverage**: not applicable — narrative docs.

**Residual risk**: standing-rule keyword sweep ran clean on
both docs; no commercialization vocabulary or personal names
leaked.

---

## v0.8.7 attack-surface delta — final v0.8.x wrap-up

> Status: 2026-05-08. v0.8.7 SHIPPED. **FINAL v0.8.x patch.**
> Backfills v0.8.6 cycle-close artifacts deferred during
> single-session compression (Phase 1; docs only) + closes
> the v0.8.6 P3 CLI deferral via `--faithfulness-threshold-
> mode {framework-aware,fixed}` flag (Phase 2). 14th
> consecutive PROCEED-CLEAN of v0.7.x → v0.8.x line.

### `--faithfulness-threshold-mode` CLI flag (P2)

**Surface change**: NEW `--faithfulness-threshold-mode
{framework-aware,fixed}` flag on the CLI surface of
`evidentia eval risk-determinism` (default `framework-aware`).
Validation: invalid value → exit 2 with error message naming
both valid options.

`--faithfulness-threshold` default changed from `0.3` → `None`
(sentinel for "user did not pass"). Backward compatible:
callers who explicitly pass `--faithfulness-threshold 0.3`
see identical behavior; callers who relied on the implicit
default now get framework-aware resolution.

Resolution precedence:
1. Explicit `--faithfulness-threshold` value always wins.
2. `framework-aware` mode + `check_faithfulness=True` +
   samples non-empty → extract framework from first sample's
   `prompt_id` (canonical `<framework>:<control_id>` format)
   + `resolve_threshold(framework, method)`.
3. `fixed` mode → `DEFAULT_FAITHFULNESS_THRESHOLD` (0.30)
   framework-agnostic.

Stdout summary adds `faithfulness threshold: X.XX (<source>)`
line where source is `explicit` / `framework-aware
(framework=...)` / `fixed (framework-agnostic default)`.

**Threat coverage**: closes the v0.8.6 P3 CLI deferral.
Operators can now opt into framework-aware threshold defaults
via the CLI surface (no Python required). Improves auditor
triage by surfacing the resolved threshold + its source in
the eval output.

**Residual risk**: pure operator-facing input validation; no
runtime reach beyond threshold resolution at harness
invocation. Allowlist-validated mode parameter rejects
unexpected values at parse time. Framework extraction from
`prompt_id` is robust to unrecognized formats — falls back
gracefully to framework-agnostic threshold without disrupting
the LLM call. Bare framework identifier `"nist-800-53"` maps
to 0.60 in `DEFAULT_THRESHOLDS_BY_FRAMEWORK_JACCARD`; Rev5
prefix `"nist-800-53-rev5"` falls back to 0.30 (documented in
test_framework_aware_mode_uses_nist_0_60). Operators using
Rev5-prefix gap files can pass `--faithfulness-threshold`
explicitly OR use `--faithfulness-threshold-mode fixed`.

### Phase 1 v0.8.6 cycle-close artifact backfill (docs only)

**Surface change**: 6 docs-only changes per §30 P1 — no
runtime surface; pure narrative/documentation backfill. New
files: `docs/security-review-v0.8.6.md` +
`docs/v0.8.6-plan.md`. Modified: `docs/threat-model.md` (this
delta) + `docs/capability-matrix.md` v0.8.6 snapshot +
`README.md` v0.8.6 entry + `docs/ROADMAP.md` v0.8.6 PLANNED
→ SHIPPED transition.

**Threat coverage**: not applicable — narrative + audit-trail
infrastructure.

**Residual risk**: standing-rule keyword sweep ran clean
across all 8 modified files; no commercialization vocabulary
or personal names leaked.

---

## v0.9.0 attack-surface delta — Federal compliance (POA&M + CONMON)

> Status: 2026-05-08. v0.9.0 SHIPPED. First minor of the v0.9.x
> line. Opens the federal-compliance theme reserved at v0.8.7
> cycle-close. Plan-of-Action-and-Milestones tracking +
> Continuous Monitoring cycle calendar are auditor-expected
> surfaces in any regulated-industry GRC tool; v0.9.0 lands both.

### POA&M data layer + state model (P1)

**Surface change**: NEW `evidentia_core.models.gap.POAMState`
enum + `Milestone` Pydantic record + optional
`ControlGap.poam_milestones` list field (default-empty for
backward-compat with v0.7.x + v0.8.x serialized reports). NEW
`evidentia_core.poam` package with `state.py` (transition rules
+ derived-overdue predicate) + `milestone.py` (cycle helpers).
NEW `evidentia_core.poam_store` JSON file-store mirroring
v0.7.9 P0.1.2 vendor_store pattern (atomic-write +
UUID-shape-validation + `EVIDENTIA_POAM_STORE_DIR` env override
+ platformdirs default). NEW 6 EventActions
(`POAM_CREATED` / `_UPDATED` / `_MILESTONE_REACHED` /
`_OVERDUE` / `_CLOSED` / `_VERIFIED`).

**Threat coverage**:

- *State-machine integrity*: backward state transitions (e.g.,
  `COMPLETED → IN_PROGRESS`) are programmatically blocked by
  `is_valid_transition`. An auditor reading the lifecycle expects
  monotonic forward progress; backward rewinds would corrupt the
  audit-trail interpretation. The CLI + REST surfaces (v0.9.0 P2)
  consult the predicate before persisting any state change. To
  re-open work, operators file a NEW milestone with a fresh
  `target_date` — captured as a fresh `POAM_UPDATED` event, never
  an in-place rewind.
- *Path-traversal defense on the store*: belt-and-suspenders. The
  UUID-shape ID gate rejects anything that isn't canonical UUID
  hex form (including the v0.7.x canonical `../etc/passwd`
  attack); the `validate_within` check provides defense-in-depth
  if the shape gate is ever bypassed via refactor. Mirrors the
  v0.7.9 vendor_store + v0.7.10 model_risk_store pattern.
- *Optional-field backward-compat*: `ControlGap.poam_milestones`
  defaults to `[]` via Pydantic `default_factory=list`. v0.7.x +
  v0.8.x serialized gap reports re-parse cleanly under v0.9.0
  without migration steps — Pydantic adds the empty list on
  parse. No silent data loss on backward-compat reads.

**Residual risk**: minimal. Pure data-layer + state-machine work
with no new I/O surfaces beyond the JSON file-store (which
inherits the well-validated v0.7.9 vendor_store posture). The
6 new EventActions are additive; no existing audit-event shapes
change.

### POA&M CLI + REST + OSCAL emit (P2)

**Surface change**: NEW `evidentia poam` Typer subcommand group
(7 verbs: `create` / `list` / `show` / `update` / `milestone
add|update` / `delete` / `calendar`). NEW `/api/poam/*` FastAPI
router (8 endpoints). NEW
`evidentia_core.oscal.poam_exporter.gap_report_to_oscal_poam()`
emitting OSCAL 1.1.2 plan-of-action-and-milestones JSON with
back-matter SHA-256 integrity protection. (Version as recorded at
v0.9.0; the emitter has tracked `OSCAL_SCHEMA_VERSION` since —
1.2.1 as of v0.9.6.)

**Threat coverage**:

- *Auto-generation severity-filter default*: `evidentia poam
  create --from-gap-report` materializes only CRITICAL + HIGH
  severity gaps by default per FedRAMP POA&M Template
  Completion Guide v3.0 §3.1. Auditor-defensible: POA&M items
  track material findings; lower-severity gaps are documented
  in the SSP risk register without ceremony. Operators opt into
  the full set via `--all`. The filter is a deliberate
  attack-surface bound — over-materialization (every LOW gap
  becomes a POA&M) would inflate operator workload and dilute
  auditor attention on actual material findings.
- *Idempotency on POST*: `POST /api/poam/items` overwrites an
  existing record with the same `id`. Documented as idempotent
  (re-POST safe). PUT is the explicit-replace verb with `id` +
  `created_at` server-pinned. The path-parameter authority
  matches the v0.7.9 TPRM convention. Since v0.14.0 a POST does
  not overwrite: the same item again returns the stored one, and
  a different one gets a 409. One function,
  `evidentia_core.poam.rules.check_poam_change`, checks POST, PUT,
  PATCH and the CLI, so no route rewinds a status or drops a
  finished milestone.
- *Error normalization*: 400 for runtime body-content
  validation (per v0.7.8 F-V08-DAST-3 normalization); 404 for
  shape-violation + not-found IDs (per v0.7.9 P0.1 H-3
  widening). Backward-state-transition violations on milestone
  PATCH surface as 400 with a clear "file a NEW milestone"
  remediation hint — operators can't silently corrupt the
  audit-trail interpretation via a malformed PATCH.
- *OSCAL back-matter integrity*: each POA&M record's canonical
  JSON is base64-encoded in
  `back-matter.resources[].base64.value` with SHA-256 in
  `rlinks[].hashes[]`. Mirrors the v0.7.0 finding-resource
  embedding pattern — tampering with an embedded record
  changes the hash and fails the v0.7.0
  `verify_ar_file` chain-of-custody check when the artifact
  reaches the auditor. The
  Evidentia-namespaced extension props
  (`ns=https://evidentia.dev/oscal`) preserve milestone status
  + target-date + evidence-ref through trestle-conformance
  round-trips as opaque extensions (preserved but not
  interpreted by upstream tools).
- *OSCAL emit determinism*: same input → same back-matter hash
  across emits. The top-level POA&M document UUID + per-element
  UUIDs are freshly generated each emit (per OSCAL convention),
  but the back-matter resource hash is integrity-bound to the
  record content only.

**Residual risk**:

- *POA&M item over-disclosure via REST*: through v0.13.3 the
  endpoints answered everybody unless the operator configured a
  token file. Since v0.14.0 a request from another machine needs
  the token, and a local one gets the loopback role. See
  [Serve posture](#serve-posture-who-gets-in-t3).
- *OSCAL POA&M loader (v0.9.0 not in scope)*: the v0.9.0 emit
  is one-way (gap report → OSCAL JSON). The reverse loader
  (OSCAL → ControlGap reconstruction) lands in v0.9.1 if
  operator demand surfaces. Until then, operators producing
  OSCAL outside Evidentia cannot re-import; the trestle-
  conformance round-trip property is the import path.

### CONMON cycle calendar (P3)

**Surface change**: NEW `evidentia_core.conmon` pure-function
read-only library with 7 bundled cadences (NIST 800-53 CA-7
monthly + 3 FedRAMP ConMon + CMMC L2 triennial + DoD RMF annual
+ OCC 2026-13a model-risk annual). NEW `evidentia conmon` CLI
(3 verbs: `list` / `next` / `check`). NEW 2 EventActions
(`CONMON_CYCLE_DUE` + `CONMON_CYCLE_OVERDUE`).

**Threat coverage**:

- *No daemon → no long-running process surface*: operators poll
  via the `check` verb. The CONMON live-trigger daemon
  (`evidentia conmon watch`) is reserved for v1.0 — a daemon
  surface introduces a long-running process + state-file watch
  surface that v0.9.0 explicitly out-of-scopes per the §31.C
  read-only-library-only decision. v0.9.0 ships the math + the
  query CLI; v1.0 ships the daemon when the design has had
  more time to bake.
- *Cadence-slug stability*: slugs are append-only across
  releases — never renamed, never repurposed. Audit-trail
  integrity property: an auditor reviewing six months of CONMON
  events can rely on the slug to consistently identify the
  cycle even as the bundled catalog grows. Slug changes
  require a new entry alongside the old.
- *Absence-of-events invariant*: current cycles (next_due >
  today + window_days) do NOT emit events. The absence IS the
  auditor signal (no attention needed). This avoids audit-log
  inflation — operators querying daily don't multiply event
  records for cycles that aren't actually due.
- *State-file YAML parse hardening*: the `check` verb's YAML
  loader uses `yaml.safe_load` (no arbitrary Python object
  instantiation). Date-format validation surfaces parse errors
  at file-load time with clear messages. An unknown cadence slug
  gives a warning and exit code 4, not a parse error. The check
  still covers every other entry, so operators can keep
  deprecated ones during transitions.
- *Calendar arithmetic correctness*: month-add uses the same
  calendar-aware + last-day-clamping pattern as
  `Vendor.compute_next_review_due` (`2026-01-31 + 1 month →
  2026-02-28`, never an invalid date). Leap-year regressions
  covered by unit tests.

**Residual risk**:

- *Runtime-extension shadowing*: `register_cadence()` is
  process-local. A bundled slug can be shadowed by a runtime
  registration with conflicting frequency. Documented as a
  feature (operators tailor org-specific cycles); audit-trail
  records the shadowed cadence's actual frequency at query
  time, so reconstruction is unambiguous. Durable extensions
  via the v0.8.0 P0.4 plugin-contract surface defer to v0.9.1
  if walk-through identifies demand.

### Phase 4 (walk-through-as-validation) — operator-driven

Walk-through scheduling is operator-driven; not Claude-blocking.
If it runs before ship, the capability-matrix snapshot
materializes 3-5 federal-SI scenario rows + the DFAH
calibration corpus gets a Cohen's Kappa recompute with a domain-
expert second rater (closes the v0.8.6 §29 P2 R3 mitigation
acceptance). If deferred, v0.9.0 ships with the v0.8.6 "single-
rater κ probe inconclusive" carry-forward acknowledged; the
walk-through becomes a v0.9.1 reservation per §31.A.

No new attack surface from Phase 4 either way (the walk-through
produces docs + data-corpus entries, not code).

---

## v0.9.3 attack-surface delta — CONMON daemon + AI governance (SHIPPED 2026-05-17 at tag `v0.9.3`)

### Theme A — CONMON daemon (Phase 1)

**New trust boundaries**:

- *Daemon state file* (operator-supplied YAML; CLI `--state-file`):
  read on every poll cycle; written atomically on `mark-completed`.
  Single-writer contract documented (per v0.9.3 F-V93-Q3 review
  note); operators wanting multi-writer semantics defer to v0.9.4
  file-locking helper. `safe_load` enforced.
- *Alert-dedup state file* (`alerting.AlertDeduper.state_file`):
  per-(slug, state) timestamp store. JSON; same atomic-replace
  pattern. v0.9.3 F-V93-Q10 review fix: corrupted state backs up
  to `.json.corrupt-<utc-iso>` with WARNING audit event before
  reset (was silent reset previously). Since v0.14.0 the key
  includes the channel, so a delivery on one channel cannot hide
  a failure on another, and `dedup-list` leaves a corrupted file
  where it is.
- *SMTP relay* (outbound network): operator-supplied host + port.
  STARTTLS-only enforced via `SMTPConfig.__post_init__` reject of
  `use_starttls=False` AND runtime `has_extn("STARTTLS")` check
  before sending credentials (v0.9.3 F-V93-S1 fix; was silent
  plaintext fallback risk under MITM strip). Explicit
  `ssl.create_default_context()` passed to `starttls()`.
- *Webhook endpoint* (outbound network): operator-supplied URL.
  Both `http://` + `https://` accepted in v0.9.3 (F-V93-S2 SSRF
  mitigation deferred to v0.9.4 — needs opt-in flag for legitimate
  internal-network deployments; current operator guidance in
  `docs/conmon-daemon-deployment.md` recommends HTTPS + public
  URLs). HMAC-SHA256 signature over `f"{timestamp}.{body}"`
  (v0.9.3 F-V93-S3 fix added timestamp for capture-replay
  defense per Slack/Stripe webhook convention). Receivers MUST
  enforce a 5-minute staleness window via the new
  `X-Evidentia-Timestamp` header.

**Sanitization layers**:

- *Credential resolution*: centralized `resolve_secret(file_arg,
  env_var, purpose)` enforces file > env > error precedence. CLI
  `--smtp-password` / `--webhook-secret` VALUE flags are explicitly
  REJECTED (not just discouraged — Typer parser raises "no such
  option"; test `test_no_password_value_flag` locks the behavior).
  Secrets never transit through argv, env-dump, or audit-event
  payload.
- *Poll-interval floor*: `MIN_POLL_INTERVAL_SECONDS = 60` enforced
  in both `DaemonConfig.__post_init__` and the Typer
  `--poll-interval min=60` constraint (double-enforced).
- *Audit-event vocabulary*: 6 new EventActions
  (CONMON_DAEMON_STARTED / STOPPED / POLL_FAILED /
  CYCLE_MARKED_COMPLETED / ALERT_DISPATCHED / SUPPRESSED /
  HEALTH_REPORT_GENERATED). POLL_FAILED is distinct from
  CYCLE_OVERDUE so SIEMs separate daemon-health from
  control-attention signals (v0.9.3 F-V93-Q5 fix).

**Residual risk (deferred to v0.9.4)**:

- Webhook SSRF + cloud-metadata-service exfiltration (F-V93-S2
  MEDIUM CWE-918): operators must currently self-enforce HTTPS-
  only + public-internet URLs.
- Multi-writer state-file races (F-V93-Q3 HIGH CWE-362):
  documented single-writer contract; file-locking helper reserved.
- Register endpoint rate-limit (F-V93-S10 LOW CWE-770): defer to
  middleware rate-limiter design in v0.9.4 P1.3.

### Theme B — AI governance (Phase 2)

**New trust boundaries**:

- *AI system registry store* (`AIRegistryStore`; JSON file-store
  at `EVIDENTIA_AI_REGISTRY_DIR` or platformdirs default): mirrors
  v0.9.0 `poam_store` + v0.7.9 `vendor_store` pattern. UUID
  validation gate (`InvalidAISystemIdError`) on every load/delete.
  `validate_within(candidate, root)` path-traversal guard. Atomic
  `os.replace()` write. Operator-set env var is a trust boundary
  (per the same posture as the predecessor stores; F-V93-S5 LOW
  acknowledged).
- *AI gov REST router* (`/api/ai-gov/classify`, `/register`,
  `/systems`, `/systems/{id}` GET/DELETE): inherits the v0.8.1
  AuthProviderMiddleware gate at the app layer. v0.9.3 F-V93-Q2
  fix wires audit events on all mutating endpoints
  (AI_SYSTEM_CLASSIFIED / REGISTERED / RETIRED) at parity with
  CLI surface.

**Sanitization layers**:

- *EU AI Act tier classifier* (`classify()`): pure rule-based
  function on `AISystemDescriptor` attributes; no external network
  calls; no LLM inference. Deterministic per-input.
- *Pydantic validation*: `AISystemDescriptor` rejects unknown
  fields (`extra="forbid"`); `EUAIActTier` + `AnnexIIIDomain` +
  `DeploymentStatus` are str-enums with constrained value sets.
  Enum-tier comparison robust to model-config changes (v0.9.3
  F-V93-Q7 fix drops brittle `str()` wrappers).
- *CLI deployment-status validation*: upfront `DeploymentStatus(
  deployment_status)` matching `--tier` pattern (v0.9.3 F-V93-Q8
  fix; was Pydantic mid-construction error).

**Residual risk (deferred to v0.9.4)**:

- AI gov register endpoint rate-limit + duplicate-name handling
  (F-V93-S10 LOW): same mitigation as the CONMON register surface.
- AI gov REST integration test failure-path coverage (F-V93-Q17
  INFO): 3-4 negative tests in v0.9.4.

### Phase-cross sanitization additions

- *Health-score dead code removal* (F-V93-Q1 MEDIUM): the
  `per_fw_unknown` dict + `FrameworkHealth.unknown` field were
  dead code (always 0); removal eliminates silent-false-OK
  regression vector if a future refactor revived them.
- *Catalog model additive Optional fields* (v0.9.3 P2.1/P2.2):
  `CatalogControl.risk_tier` + `applies_to_annex_iii`,
  `ControlCatalog.annex_iii_risk_categories`,
  `CrosswalkDefinition.confidence_rubric`,
  `FrameworkMapping.confidence`. All Optional with default=None;
  v0.9.2 catalogs deserialize cleanly. `extra="forbid"` posture
  preserved.

### v0.9.3 review-cycle summary

| Bucket | Count | Status |
|---|---|---|
| CRITICAL | 0 | — |
| HIGH | 1 | Closed via doc (F-V93-Q3 single-writer contract) |
| MEDIUM | 10 | 8 fixed inline + 1 deferred (S2 SSRF) + 1 doc (Q6) |
| LOW | 11 | Accepted with rationale |
| INFO | 6 | Documented |

18th consecutive PROCEED-CLEAN of v0.7.x → v0.8.x → v0.9.x line.

---

## v0.9.4 attack-surface delta — Daemon hardening + operator polish (SHIPPED 2026-05-17 at tag `v0.9.4`)

### Phase 1 — Daemon hardening (closes v0.9.3 deferred items)

**Closures**:

- **F-V93-Q3 HIGH** (CWE-362 race-condition): closed via opt-in
  `FileLock` (POSIX `fcntl.flock` / Windows `msvcrt.locking`)
  wrapping `mark_completed` + `AlertDeduper.mark_dispatched`
  read-modify-write. Cross-process 4-writer test confirms no
  last-writer-wins clobbering. Default off (`--state-lock` opt-in)
  preserves v0.9.3 single-writer perf path.
- **F-V93-S2 MEDIUM** (CWE-918 SSRF): closed via default-deny in
  `WebhookConfig.__post_init__`. `http://` rejected without
  `allow_plaintext=True`; loopback/RFC1918/link-local/reserved
  IPs rejected without `allow_private_network=True`. Blocks the
  cloud-metadata-service IAM-credential exfiltration vector
  (POST to 169.254.169.254). DNS resolution at config-construction
  time; DNS-rebinding caveat documented for adversarial-DNS
  environments. Up to v0.13.3 the channel then followed redirects, also
  to a private address and to plain HTTP, and resolved the name again
  when it sent. Since v0.14.0 each delivery checks the address, connects
  to the one that it checked without a proxy and follows no redirect.
- **F-V93-S10 LOW** (CWE-770 resource allocation): closed via
  per-client-IP token-bucket rate-limit middleware on POST
  /api/ai-gov/register + /classify. Default 60/min + burst 10.
  Plus `X-Idempotency-Key` header support — replay returns prior
  system_id (no duplicate); conflict returns 409.

**New trust boundaries** (all gracefully degrade):

- *Status sidecar JSON file* (`--status-file` operator-supplied):
  daemon writes after each poll cycle; REST endpoint reads via
  `EVIDENTIA_CONMON_DAEMON_STATUS_FILE` env var (server-side).
  Default off. Corrupt-file reads return 404 not 500.
- *Idempotency-store JSON file* (`_idempotency.json` in
  `EVIDENTIA_AI_REGISTRY_DIR`): FileLock-serialized
  read-modify-write; SHA-256 of canonical request-body for collision
  detection; same posture as registry-store atomic-write pattern.

### Phase 2 — Operator polish

**New endpoint surface**: `GET /api/conmon/daemon-status` — read-
only; inherits AuthProviderMiddleware gate at the app layer;
emits `CONMON_DAEMON_STATUS_QUERIED` audit event per query.

**New CLI verbs**:
- `evidentia conmon dedup-list` — read-only inspection of dedup
  state. No new attack surface; reuses existing AlertDeduper
  load path.
- `evidentia ai-gov update` + `retire` — wire previously-reserved
  AI_SYSTEM_UPDATED + AI_SYSTEM_RETIRED EventActions to the CLI
  surface. Retire preserves the registry entry (no hard delete)
  so historical audits retain ownership + classification.

### Phase 3 — Federal-SI walk-through

No new attack surface. Synthetic test data + recipe doc + smoke
test only. P3.2 surfaced 3 fixture/test refinements (invalid
cadence slugs, terminal-truncate-fragile assertions, invalid
enum value); all fixed pre-ship.

### Residual risks (deferred to v0.9.5)

- F-V93-S4 LOW (CWE-295 implicit cert verify) — Python 3.12
  stdlib defaults verify; explicit context is polish.
- F-V93-S5 LOW (CWE-22 env-var trust boundary) — matches
  v0.7.9/v0.9.0 store posture.
- F-V93-S6 LOW (CWE-362 dedup SIGINT race) — orphan .tmp is
  fail-safe.
- F-V93-S7 LOW (CWE-400 unbounded state file) — operator-
  controlled trust boundary.
- F-V93-S8 LOW (CWE-93 RFC 5321 recipient validation edge) —
  EmailMessage policy enforces CRLF guard.
- F-V93-S11 INFO (CWE-209 exception URL host disclosure) —
  non-credential.

### v0.9.4 review-cycle summary

| Bucket | Count | Status |
|---|---|---|
| CRITICAL | 0 | — |
| HIGH | 0 | (F-V93-Q3 closed) |
| MEDIUM | 0 | (F-V93-S2 closed) |
| LOW | 0 NEW | (F-V93-S10 + 4 polish closed; 7 deferred to v0.9.5) |
| INFO | 0 NEW | (F-V93-S9 closed; 4 deferred to v0.9.5) |

**Zero new findings in v0.9.4 source code.** 19th consecutive
PROCEED-CLEAN of v0.7.x → v0.8.x → v0.9.x line.

---

## v0.9.5 attack-surface delta — Walk-through refinement + collaboration primitives (SHIPPED 2026-05-18 at tag `v0.9.5`)

**Theme**: walk-through-driven refinement + collaboration
primitives + 18 deferred review-finding closures.

### Net delta: 4 NEW security improvements; 0 NEW HIGH+ findings

**1. `evidentia_core.security.atomic_write_text` helper (P1.5)**

Lifts the v0.9.4 inline `write-tmp → os.replace → cleanup-on-
OSError` pattern into a shared helper. Threat model impact:
**zero new attack surface**; previously-4-copies of the pattern
are now 1 + maintained centrally. Future atomic-write sites
inherit the cleanup behavior for free. Cleans up `.tmp` sidecars
on failure paths preventing artifact accumulation that an
attacker could exploit for disk-fill DoS amplification.

**2. RBAC primitives (P3.3, `evidentia_core.rbac` package)**

The permissive defaults in this entry are those of v0.9.5. Since
v0.14.0 the REST API treats only authenticated callers as admins by
default. Whoever holds the API token is one, unless a policy file
gives the token a lower role. Without a token, a caller on the same
machine gets the loopback role and anybody else a 401. A policy file
without a `default_role` denies every caller that it does not list,
the holder of the token included. See
[What the server decides](#what-the-server-decides).

NEW trust boundary surface:

- Default permissive policy (everyone-is-admin) preserves
  v0.9.4 single-tenant deployments unchanged.
- Operators opt in via `EVIDENTIA_RBAC_POLICY_FILE=<YAML>` env
  var loaded at `create_app()`. Policy file load happens ONCE
  per process; reloading requires restart.
- FastAPI `require_role(action)` dependency factory enforces
  per-route. Action taxonomy: `read` / `write` / `admin`.
- Identity resolution feeds from the v0.8.1 AuthProvider layer
  (`request.state.identity`); anonymous requests resolve to
  the policy's `default_role` (default `admin` for backward-
  compat; operators choose `deny` for hard deny-by-default).

Threat-model assumptions:

- RBAC is NOT authentication. Identity arrives from the
  AuthProvider; RBAC consumes it. Missing AuthProvider →
  anonymous requests → permissive default policy → v0.9.4
  behavior preserved.
- Policy file is a TRUSTED input. Operators MUST deploy with
  `chmod 0600` on the policy file + a dedicated service user.
- v0.9.5 ships data-model + REST dependency only. CLI-side
  enforcement deferred to v0.9.6 with mirrored
  `EVIDENTIA_RBAC_IDENTITY` env var.

**3. Append-only evidence versioning (P3.2 data-model)**

NEW EvidenceArtifact fields (`version`, `lineage_id`,
`predecessor_id`) + `new_version()` helper. Threat model:

- Data-model only at v0.9.5; the STORE-SIDE append-only
  enforcement (refusing to overwrite a persisted artifact) is
  deferred to v0.9.6 where it integrates with the v0.7.11 WORM
  retention foundation.
- v0.9.5 → v0.9.6 transition risk: operators who start using
  `new_version()` chains expecting WORM enforcement get the
  data-model lineage tracking but NOT the store-side refuse-
  overwrite guarantee. Operators wanting append-only TODAY
  should use the existing WORM backends directly + treat
  `new_version()` as descriptive metadata.

**4. Proxy-headers auto-wire (P1.6)**

`EVIDENTIA_TRUST_PROXY_HEADERS=1` or
`create_app(trust_proxy_headers=True)` auto-wires uvicorn's
`ProxyHeadersMiddleware`. Threat model impact:

- **Default off** because honoring `X-Forwarded-For` without a
  proxy in front lets clients spoof source IP for rate-limit
  bypass + audit-log evasion (CWE-345 source-validation
  weakness). Operators MUST only enable behind a proxy that
  strips + re-adds the headers.
- **Up to v0.13.3 the switch trusted everybody**, so a caller could
  write a new address into each request. The rate limit then never
  applied, and the access log named the wrong address. Since v0.14.0
  only the proxies in `EVIDENTIA_TRUSTED_PROXIES` count, or one on the
  same machine if that list is empty.
- When enabled, `ProxyHeadersMiddleware` runs as the OUTER
  ring (Starlette middleware reverse-add order), replacing
  `scope["client"]` BEFORE rate-limit + audit-log middleware
  read it. Identity-spoof attack surface is now the
  reverse-proxy configuration, not Evidentia itself.
- Documentation in `rate_limit.py` module docstring (formerly
  TODO-deferred from v0.9.4).

### Closures of v0.9.3 + v0.9.4 deferred findings

7 v0.9.3 LOW residuals + 8 v0.9.4 LOWs + 2 INFOs + 1
rebucketed Q closed. Notable security-relevant closures:

- **F-V94-S1 CWE-404 FileLock fd leak**: closed by try/except
  BaseException wrapping the acquire loop. Previously leaked
  on signal-EINTR / KeyboardInterrupt paths.
- **F-V94-S3 CWE-400 rate-limit LRU spray**: closed by idle-
  aware eviction predicate. IPv6 spray attacker can no longer
  evict legitimate active clients from the bucket cap.
- **F-V94-S2 CWE-662 fcntl per-fd semantics doc**: clarified
  intra-process protection scope of FileLock.
- **F-V93-S4 explicit SSL context on webhook urlopen**:
  verify behavior is now documented + auditable + identical
  across Python versions.
- **F-V93-S7 state-file size cap (1 MiB default)**: refuses
  to parse attacker-crafted or operator-misconfigured huge
  state files; defends against `yaml.safe_load` memory DoS.
- **F-V93-S8 RFC 5321 recipient validation**: SMTP recipient
  injection vector closed at config-construction time.
- **F-V93-S5 trust boundary doc on `EVIDENTIA_AI_REGISTRY_DIR`**:
  operators reminded the directory is a TRUSTED input;
  promiscuous ACLs would allow registry-entry forgery.

### Documentation-only deltas

- `docs/walkthrough-validation-v0.9.5.md` (new canonical doc)
  captures the AI-persona federal-SI procurement-officer
  validation that drove the P2.1 + P2.2 refinements. Includes
  honest scope statement that AI-persona validation is NOT a
  substitute for real-operator review (the latter is a v0.9.6
  follow-up).
- CISA Secure by Design + NIST SP 800-218 SSDF PS.3.1
  verification recipe added at the top of
  `docs/walkthrough-federal-si.md` so federal-SI buyers can
  self-attest before installing Evidentia.

### Static + adversarial probing

Trivy (container scan), osv-scanner (Python deps),
pip-audit, ruff lint scope on the full repo, mypy strict —
all clean. pytest-randomly random-seed sweep clean (no
test-isolation bugs surfaced by the v0.9.5 P1.1 audit).

**SAR-style v0.9.5 review-finding bucket**:

| Severity | Count | Notes |
|---|---|---|
| CRITICAL | 0 | |
| HIGH | 0 | (8 v0.9.4 HIGHs all closed in v0.9.4 + v0.9.5) |
| MEDIUM | 0 NEW | (all v0.9.4 MEDIUMs closed; 0 new in v0.9.5 source) |
| LOW | 0 NEW | (8 v0.9.4 LOWs + 7 v0.9.3 LOWs all closed) |
| INFO | 0 NEW | (2 v0.9.4 INFOs closed via release-checklist + CLI re-validate) |

**Zero new findings in v0.9.5 source code.** 20th consecutive
PROCEED-CLEAN of v0.7.x → v0.8.x → v0.9.x line.

## v0.9.6 attack-surface delta — Federal expansion + WORM + CLI RBAC + CONMON MCP first-mover (SHIPPED 2026-05-18 at tag `v0.9.6`)

v0.9.6 expands four attack surfaces + closes one v0.9.5 deferral
batch + claims one new external position (CONMON MCP first-mover).
Net change: **3 NEW LOW/INFO findings** (all operator-visible +
documented in module docstrings), **zero NEW HIGH or MEDIUM**.

### Surface 1: CLI RBAC mirror (NEW v0.9.6 P1)

Closes the v0.9.5 P3.3 deferral. The CLI now mirrors the FastAPI
`require_role()` enforcement at the Typer-decorator layer via
`evidentia.cli._rbac.require_role_cli(action)`. Identity sourced
from `EVIDENTIA_RBAC_IDENTITY` env var (or the new
`--rbac-identity` global flag); policy from
`EVIDENTIA_RBAC_POLICY_FILE` loaded once per process. Denial
exits with code 77 (BSD `EX_NOPERM`) so CI jobs can distinguish
RBAC denial from generic failure.

**F-V96-rbac-cli-trust** (INFO, NEW): CLI identity arrives via env
var or flag with NO authentication step. RBAC at the CLI layer is
an **authorization** model that assumes the surrounding environment
(OS user, sudo policy, file permissions on the policy file)
authenticates the operator. Operators MUST `chmod 0600` the policy
file + own it with a dedicated service user. Documented in
`evidentia.cli._rbac_lifecycle` module docstring.

### Surface 2: WORM evidence store (NEW v0.9.6 P2)

Closes the v0.9.5 P3.2 deferral. `evidentia_core.evidence_store`
enforces append-only at the store layer: `save_evidence()` refuses
to overwrite `<lineage>/v<N>.json`, raising `EvidenceWORMViolation`
with the canonical recovery suggestion (call
`EvidenceArtifact.new_version()`). Storage layout is one directory
per lineage chain, one file per version. UUID canonicalization +
`validate_within` path-traversal protection mirror the v0.9.0
poam_store pattern.

On POSIX only the account that saved a version can read it (mode
0600). `EVIDENTIA_EVIDENCE_STORE_MODE=group`, new in v0.14.0, opens
new files to the group of the store folder (0640, folders 0750) and
to nobody else. If the group cannot be set, nothing is saved.

`evidentia_core.evidence_store_worm` adds an optional cloud-WORM
mirror composing with the existing `WORMBackend` ABC (S3 Object
Lock / Azure Immutable Blob / GCS Bucket Lock). Each version
becomes one immutable record with caller-supplied
`RetentionMetadata`.

**F-V96-worm-app-layer** (LOW, accepted): application-layer WORM
does NOT prevent a privileged operator from deleting JSON files via
OS tools. For regulator-grade WORM, operators wire the cloud-WORM
mirror. Documented in module docstring + accepted as the explicit
upgrade path for FedRAMP AU-9 / SOX §404 / HIPAA §164.312(b).

### Surface 3: AI-gov federal fields (NEW v0.9.6 P3)

`AISystemRegistryEntry` extended with 4 Optional fields:
`fips_199_categorization` (high-water-mark validator per FIPS PUB
199 §3), `ato_reference` (new `ATOReference` submodel — system
name + AO + ATO date + expiry + letter URI), `ssp_reference`
(URI / handle), `omb_high_impact` (OMB M-25-21 high-impact-AI
determination + consequence bases — the operator's classification
of whether an AI system's output is a principal basis for a
high-consequence decision), and the deprecated legacy
`omb_impact` (OMB M-24-10 §5(b) category, kept for back-compat
after M-25-21 rescinded M-24-10; still loads with no behaviour
change). All Optional → backward-compat with v0.9.3-v0.9.5 entries.
As with the other fields here, these are operator-supplied
inventory metadata, NOT a control surface: misclassification is an
operator risk — Evidentia records the determination but does not
validate it.

`evidentia_core.ai_governance.scr.SCRForm` ships the FedRAMP
Significant Change Form Template field set. `emit_scr_form(prior,
new)` diffs two registry entries + auto-classifies the change as
Routine Recurring / Adaptive / Transformative per NIST SP 800-37
Rev 2 §3.7 + FedRAMP Significant Change Policies §4.1. JSON + MD
writers for AO submission packages.

3 new EventActions: `AI_SYSTEM_FIPS_CATEGORIZED`,
`AI_SYSTEM_OMB_CLASSIFIED`, `AI_SYSTEM_SCR_EMITTED`
(`AI_SYSTEM_HIGH_IMPACT_CLASSIFIED` joins these for the OMB M-25-21
high-impact-AI determination). Every
federal-tier categorization change fires the corresponding audit
event so the SSP / ATO / continuous-monitoring reviewer can trace
inventory metadata provenance.

### Surface 4: CONMON MCP first-mover (NEW v0.9.6 P4.1)

4 new MCP tools on `evidentia_mcp.server` wrapping the v0.9.3
in-process CONMON daemon's read-only library surface:
`conmon_list_cadences`, `conmon_next_due`, `conmon_check_state`,
`conmon_health`. All routed through the existing v0.8.6 CIMD
scope-enforcement gate by virtue of the FastMCP tool-dispatch
path.

**F-V96-conmon-mcp-cimd-migration** (INFO, NEW): operators
updating from v0.9.5 CIMD registries see the new `conmon_*` tools
default-rejected until per-tool scope is granted. Documented in
CHANGELOG migration note; regression-protected by the existing
v0.8.6 CIMD scope-enforcement test surface.

### Findings ledger summary

| Severity | Count | Notes |
|---|---|---|
| CRITICAL | 0 | (no v0.9.6 source changes raised this severity) |
| HIGH | 0 | (no v0.9.6 source changes raised this severity) |
| MEDIUM | 0 NEW | (all v0.9.5 MEDIUMs already closed; 0 new in v0.9.6 source) |
| LOW | 1 NEW | F-V96-worm-app-layer (accepted; cloud-WORM mirror is the documented upgrade path) |
| INFO | 2 NEW | F-V96-rbac-cli-trust + F-V96-conmon-mcp-cimd-migration |

**Zero new MEDIUM/HIGH/CRITICAL in v0.9.6 source code.** 21st
consecutive PROCEED-CLEAN of v0.7.x → v0.8.x → v0.9.x line.

### Cross-references

- `docs/security-review-v0.9.6.md` — formal review artifact.
- `docs/v0.9.6-plan.md` — phase-by-phase scope.
- `docs/positioning-and-value.md` §6.1.A + §6.1.B + §11.2 —
  v0.9.6 positioning sharpening (moat trinity + counter-positioning).
- `docs/ROADMAP.md` — v0.9.6 SHIPPED + v0.9.7 PLANNED transitions.

## v0.9.7 attack-surface delta — Comprehensive close-out + v1.0 prep (SHIPPED 2026-05-19 at tag `v0.9.7`)

v0.9.7 closes the v0.9.6 INFO/LOW deferrals, promotes
`docs/api-stability.md` from DRAFT to NORMATIVE, and ships
partial primitives for two v1.0-reserved surfaces (multi-tenant
RBAC + cryptographic CIMD signatures). Net change: **2 NEW INFO
findings** (operator-visible trust-boundary docs); **zero NEW
LOW / MEDIUM / HIGH / CRITICAL**.

### Surface 1: WORM auto-mirror env var (NEW v0.9.7 P1.1)

Closes the v0.9.6 F-V96-worm-app-layer LOW. The
`save_evidence()` path now calls `mirror_to_worm()` after the
local-store write succeeds, when both
`EVIDENTIA_EVIDENCE_AUTO_MIRROR_WORM` (gate) +
`EVIDENTIA_EVIDENCE_WORM_BACKEND_FACTORY` (dotted-path factory)
env vars are set. Mirror failure is non-fatal (logged warning);
the local-store write is the source-of-truth.

### Surface 2: CIMD scope-migration CLI verb (NEW v0.9.7 P1.2)

Closes the v0.9.6 F-V96-conmon-mcp-cimd-migration INFO. NEW
`evidentia mcp cimd-migrate <registry-path>` verb adds the
v0.9.6 `conmon_*` MCP tools to each client's `scope` field.
Idempotent + atomic-write (`.tmp` + `os.replace`) + `--dry-run`
preview + `--client-id` filter.

### Surface 3: Multi-tenant RBAC primitives (NEW v0.9.7 P2.3)

NEW `evidentia_core.rbac.multi_tenant` module — `TenantRBACPolicy`
Pydantic model, `resolve_tenant_from_identity()` parser (the
`@@<tenant>` claim convention), `check_permission_multi_tenant()`
decision helper, `load_multi_tenant_policy_from_file()` YAML
loader. Single-tenant v0.9.5 surface untouched (frozen per
api-stability.md NORMATIVE).

**F-V97-multi-tenant-claim-spoofing** (INFO, NEW): The `@@<tenant>`
claim in the identity string is operator-asserted. v0.9.7 PARTIAL:
data model + decision function are ready; CLI integration (v1.0)
MUST enforce tenant-claim provenance from the authenticated
AuthProvider, NOT from arbitrary env-var input. Documented in
`evidentia_core.rbac.multi_tenant` module docstring.

### Surface 4: Cryptographic CIMD signatures groundwork (NEW v0.9.7 P2.4)

NEW `evidentia_mcp.signatures` module — `SignedToolOutput`
Pydantic envelope, `sign_tool_output()` / `verify_tool_output()`
helpers, env-var-driven signer factory
(`EVIDENTIA_MCP_SIGN_OUTPUTS` + `EVIDENTIA_MCP_SIGNER_FACTORY`).
Signing failure is non-fatal (envelope carries `signing_error`
populated).

**F-V97-mcp-signer-trust** (INFO, NEW): The signer factory is an
operator-supplied dotted-path callable. The signer is in the
operator's trust boundary. Sigstore-keyless reference backend
(v1.0) reduces this exposure by removing operator-managed key
material entirely. Documented in `evidentia_mcp.signatures`
module docstring.

### Surface 5: RFC-0007 SCR notification alignment (NEW v0.9.7 P3)

`SCRForm` extended with 8 Optional RFC-0007 universal /
conditional fields. NEW `SCRForm.to_oscal_scr_notification()`
method emits the canonical RFC-0007 wire format with
per-category structural extras. Required-field validation
raises `ValueError` listing every missing field so operators
can populate in one fix cycle. Aligns Evidentia ahead of CR26
mandatory adoption Jan 1 2027.

### Surface 6: api-stability.md NORMATIVE (NEW v0.9.7 P2.1)

Status flipped from DRAFT. The api-stability contract is now
binding through the remaining v0.9.x line — Evidentia will not
knowingly break a frozen surface listed in the doc without a
deprecation cycle. Threat-model implication: operators relying
on the listed surfaces (45+ Pydantic models, 60+ EventActions,
18+ CLI commands, 8 MCP tools, 8 env vars) have semver
guarantees from v0.9.7 forward — Evidentia's surface attack
surface is now contractually frozen (additions only) until
v1.0 ratification.

### Findings ledger summary

| Severity | Count | Notes |
|---|---|---|
| CRITICAL | 0 | (no v0.9.7 source changes raised this severity) |
| HIGH | 0 | (no v0.9.7 source changes raised this severity) |
| MEDIUM | 0 NEW | (all v0.9.6 MEDIUMs already closed; 0 new in v0.9.7 source) |
| LOW | 0 NEW | (F-V96-worm-app-layer CLOSED via P1.1; no new LOWs) |
| INFO | 2 NEW | F-V97-mcp-signer-trust + F-V97-multi-tenant-claim-spoofing (both operator-trust-boundary docs) |

**Zero new MEDIUM / HIGH / CRITICAL in v0.9.7 source code.** 22nd
consecutive PROCEED-CLEAN of v0.7.x → v0.8.x → v0.9.x line.

### Cross-references

- `docs/security-review-v0.9.7.md` — formal review artifact.
- `docs/v0.9.7-plan.md` — phase-by-phase scope.
- `docs/api-stability.md` — NORMATIVE as of v0.9.7.
- `docs/deprecation-calendar.md` — NEW v0.9.7.
- `docs/hf-eval-suite-scaffolding.md` — NEW v0.9.7.
- `docs/positioning-and-value.md` §11.2.A + §11.2.B — Q3
  quarterly-resync academic positioning sharpening.
- `docs/ROADMAP.md` — v0.9.7 SHIPPED + v0.9.8 PLANNED transitions.

## v0.9.8 attack-surface delta — v0.9.7 deferral closure + v1.0-prep integration wiring (SHIPPED 2026-05-21 at tag `v0.9.8`)

v0.9.8 wires v0.9.7's multi-tenant-RBAC and CIMD-signature
primitives into live CLI / REST / MCP-dispatch surfaces,
and clears a supply-chain + type-safety delta. Net change: **0 NEW
unfixed findings**; both v0.9.7 INFO findings CLOSED; 1 in-cycle
CRITICAL + 1 HIGH caught and fixed before tag.

### Surface 1: Multi-tenant RBAC integration (NEW v0.9.8 P1.3-P1.6)

The CLI and the API now decide with the v0.9.7
`evidentia_core.rbac.multi_tenant` primitives. The CLI has a
`--rbac-tenant` flag and tenant-aware policy auto-detection. The
FastAPI `require_role` dependency derives the tenant claim from the
authenticated principal. A new `RBAC_TENANT_BOUNDARY_CROSSED` audit
event records a call that the tenant's own policy denies while
`cross_tenant_admin_role` is `admin`.

**The data is not separated.** The functions that resolve the POA&M
and evidence stores accept a tenant and check it with
`validate_tenant_id`, but no command, route or MCP tool passes one.
All tenants share the same stores, so whoever may read in one tenant
reads the records of all of them. Only release cadence, added in
v0.13.0, keeps its evidence under `tenants/<tenant>/`. Operators who
have to separate the data run one server per tenant, each with
[stores of its own](wiki/3-concepts/rbac-and-multi-tenancy.md#whats-wired-multi-tenant-and-what-is-not).

**Closes F-V97-multi-tenant-claim-spoofing for the API**: there the
tenant claim is now bound to the authenticated principal and no longer
comes from operator-asserted env-var input. On the CLI it still does,
like the identity. The CLI works with the file permissions of whoever
starts it, and those protect the stores. `cross_tenant_admin_role`
accepts only admin and deny. With a lower role, everybody who holds it
in a tenant could do there what only an admin may.

### Surface 2: MCP dispatch-layer output signing (NEW v0.9.8 P1.1)

`SignedToolOutput` is wired at the FastMCP tool-dispatch layer. The
signature rides in the `CallToolResult._meta` block as additive
provenance — tool content + structured output are returned
unchanged, so the low-level server's output-schema validation still
passes. A FastMCP-1.27 tuple-return contract mismatch (F-V98-01,
CRITICAL) was caught + fixed in-cycle with real-FastMCP integration
tests.

The signature covers the structured content only. The text form of the
same result can be changed in transit without breaking it. Since v0.14.0
a result also says in `_meta` whether it was signed, and a failed
signature is an audit event. The status itself is not signed.

### Surface 3: In-tree Sigstore-keyless MCP signer (NEW v0.9.8 P1.2)

NEW `evidentia_mcp.sigstore_signer` — `make_sigstore_signer()` /
`make_sigstore_verifier()` factories backed by short-lived Fulcio
certificates tied to an OIDC identity.

**Closes F-V97-mcp-signer-trust** — operator-managed key material is
removed from the trust path. Air-gap mode is refused (Sigstore
needs Fulcio + Rekor network access); the OIDC identity remains in
the operator's trust boundary, documented in the module.

### Surface 4: Supply-chain + type-safety delta

- idna 3.11 → 3.15 closes CVE-2026-45409 (`uv.lock` +
  `docker/requirements.txt`).
- Three `SigningContext.production()` runtime breaks (sigstore 4.2.0
  removed the classmethod) fixed in `oscal/sigstore.py` and
  `evidentia_mcp/sigstore_signer.py` — pure API migration to
  `from_trust_config(ClientTrustConfig.production())`, no
  trust-model change.
- The CI `mypy` gate now syncs `--all-extras`, closing the gap that
  let type errors in optional-extra code paths (sigstore, psycopg)
  go unverified.

### Findings ledger summary

| Severity | Count | Notes |
|---|---|---|
| CRITICAL | 1 caught / 0 unfixed | F-V98-01 (FastMCP tuple-return mismatch) — fixed in-cycle |
| HIGH | 1 caught / 0 unfixed | F-V98-02 (multi-tenant policy not constructed) — fixed in-cycle |
| MEDIUM | 0 unfixed | 3 MEDIUM/LOW batch fixed in-cycle |
| LOW | 1 carry-forward | paramiko CVE-2026-44405 → v0.9.9 (documented fix path) |
| INFO | 0 new; 2 CLOSED | F-V97-mcp-signer-trust + F-V97-multi-tenant-claim-spoofing |

**Zero unfixed CRITICAL / HIGH / MEDIUM at v0.9.8 ship.**

### Cross-references

- `docs/security-review-v0.9.8.md` — formal review artifact.
- `docs/v0.9.8-plan.md` — phase-by-phase scope.
- `docs/capability-matrix.md` — v0.9.8 SHIPPED snapshot.
- `docs/ROADMAP.md` — v0.9.8 SHIPPED transition.

## v0.9.9 attack-surface delta — supply-chain hygiene + pre-push gate fidelity (SHIPPED 2026-05-21 at tag `v0.9.9`)

v0.9.9 is a focused supply-chain patch. **No new product attack
surface** — no source or test code changed. Net change: **0 NEW
findings; 1 LOW carry-forward CLOSED.**

### No new attack surface

The cycle merged five grouped Dependabot version-update PRs, closed
three orphaned PRs, added an `osv-scanner --sbom` CI / pre-tag gate,
and bumped `compliance-trestle` to 4.0.3. The `osv-scan` job and
`scripts/run_osv_scan.py` are build-time supply-chain tooling — they
run in CI and pre-tag, never inside a deployed Evidentia process, and
add no runtime surface, no network egress path, and no
deserialization sink.

### Surface-reducing changes

- **paramiko CVE-2026-44405 (LOW) CLOSED** — `compliance-trestle`
  4.0.2 → 4.0.3 pulls `paramiko` 4.0.0 → 5.0.0, past the `<= 4.0.0`
  vulnerable range. `paramiko` is a dev-only transitive dependency
  (via `compliance-trestle`, used for OSCAL round-trip tests); no
  Evidentia code imports it, so the SHA-1 `rsakey.py` allowance was
  never on a reachable path. Closed for completeness + supply-chain
  hygiene.
- **`osv-scanner --sbom` pre-push gate** — transitive and DISPUTED
  advisories (which the Dependabot alert feed suppresses) now surface
  before a release tag. This hardens the *release process*, not the
  product: it shrinks the window in which a known-vulnerable
  transitive dependency could ship undetected.

### Accepted finding

- **pyjwt PYSEC-2025-183 / CVE-2025-45768** — DISPUTED, no fix
  exists; allowlisted in `osv-scanner.toml` with an `ignoreUntil`
  re-validation date (2026-11-21). pyjwt is transitive-only and
  Evidentia exposes no operator-chosen-key JWT-minting surface.
  Carried unchanged from the v0.9.8 disposition.

### Findings ledger summary

| Severity | Count | Notes |
|---|---|---|
| CRITICAL / HIGH / MEDIUM | 0 | No new surface; no source code changed. |
| LOW | 1 CLOSED | paramiko CVE-2026-44405 — closed via `compliance-trestle` 4.0.3. |
| INFO | 0 | — |

**Zero unfixed CRITICAL / HIGH / MEDIUM / LOW at v0.9.9 ship.**

### Cross-references

- `docs/security-review-v0.9.9.md` — formal review artifact.
- `docs/v0.9.9-plan.md` — phase-by-phase scope.
- `docs/capability-matrix.md` — v0.9.9 SHIPPED snapshot.
- `docs/ROADMAP.md` — v0.9.9 SHIPPED transition.

## v0.10.0 attack-surface delta — OCSF-aligned findings schema + SARIF CI-gate (PRE-TAG 2026-05-22)

v0.10.0 opens the v0.10.x research-driven integration line. **Three
new public surfaces**, all additive-only at the existing trust
boundaries; one new optional supply-chain dependency. Net change:
**0 new CRITICAL / HIGH / MEDIUM findings; 1 NEW LOW** (trust-
boundary note documented for v0.10.1 ingestion-collector design).

### New attack surface

- **`evidentia_core.ocsf` mapping layer** (library; new) — pure
  functions converting `SecurityFinding` to / from the OCSF
  Compliance Finding class (`class_uid` 2003). Lazy-imports
  `py-ocsf-models` from a new optional `[ocsf]` extra. Lossless
  round-trip for Evidentia-produced findings via the OCSF-standard
  `unmapped["evidentia"]` block. v0.10.0 only round-trips Evidentia
  output — no third-party OCSF *ingestion* in this release (deferred
  to v0.10.1).
- **`evidentia gap analyze --format sarif`** + the
  `gap_report_to_sarif` library function (CLI + library; new) —
  SARIF 2.1.0 serializer. Pure transform; sha256 used for stable
  `partialFingerprints` (de-dup keying, not crypto identity).
  Output consumed by trusted CI / IDE / SARIF viewers.
- **`SecurityFinding.compliance_status` + `remediation`** + the
  `ComplianceStatus` enum (library; additive Optional fields with
  safe defaults) — mirror OCSF `compliance.status` and
  `remediation.desc`. Re-parsing pre-v0.10.0 serialized findings
  works cleanly (Pydantic fills defaults).
- **`[ocsf]` extra** (packaging; new optional dependency on
  `py-ocsf-models>=0.9.0,<0.10.0`) — Apache-2.0, Prowler-team-
  maintained, narrow pre-1.0 pin. Isolated to the mapping module;
  the core `SecurityFinding` model never imports it, so the default
  install stays slim and the core is insulated from OCSF schema
  churn.

### Modified attack surface

- **3 pilot collectors** (AWS Config + Security Hub + IAM Access
  Analyzer; GitHub branch protection + Dependabot; SQL/Postgres) —
  each `SecurityFinding(...)` site now sets `compliance_status`
  explicitly and populates `remediation` where the source system
  supplies it. **No new collector — no new outbound network egress,
  no new credential handling, no new auth surface.** The trust
  boundary between Evidentia and the collected system is unchanged.

### New LOW finding

- **F-V100-L1 — trust-boundary note on `unmapped["evidentia"]`** —
  `finding_from_ocsf` reconstructs the original `SecurityFinding`
  from the `unmapped["evidentia"]` block when present, trusting it
  as authoritative. v0.10.0 only round-trips Evidentia-produced
  findings, so the trust boundary is internal — not exploitable.
  The deferred v0.10.1 OCSF-ingestion collector will accept
  third-party input; at that point the design must either verify
  the OCSF doc's origin (signature / digest) before honoring the
  block, or strip the block on untrusted input. Pydantic
  re-validates the reconstructed model either way, so corrupted
  blocks fail safely; the residual risk is identity / attribution
  forging by a *valid* but malicious OCSF producer. Tracked in
  `docs/v0.10.1-plan.md`. CWE-345 (Insufficient Verification of
  Data Authenticity, proxy).

### Supply-chain note

`py-ocsf-models` is loaded only when `finding_to_ocsf` /
`finding_from_ocsf` is called. Operators who do not enable the OCSF
extra never load it. The lazy-import surface raises a typed
`OCSFMappingError` with an actionable install hint when called
without the extra installed.

### Fixed-in-cycle transitive CVE

- **starlette 1.0.0 → 1.0.1** — closes PYSEC-2026-161 /
  GHSA-86qp-5c8j-p5mr (missing Host header validation poisons
  `request.url.path` → bypasses path-based security checks).
  Starlette is a transitive dependency via `fastapi` (which Evidentia's
  REST surface uses for `/api/*`) and `sse-starlette`. Surfaced by the
  v4 Row 14 `osv-scanner --sbom` pre-push gate; fixed in-cycle by
  `uv lock --upgrade-package starlette`. No Evidentia pin range
  required to move (fastapi's pin already allows 1.0.1). Filed as
  F-V100-S1 in `docs/security-review-v0.10.0.md`.

### Findings ledger summary

| Severity | Count | Notes |
|---|---|---|
| CRITICAL / HIGH / MEDIUM | 0 | All new surfaces are pure transforms with no I/O / auth / crypto / secret handling. |
| LOW | 1 NEW | F-V100-L1 — trust-boundary note; accepted for v0.10.0, design tracked for v0.10.1. |
| INFO | 0 | — |

**Zero unfixed CRITICAL / HIGH / MEDIUM at v0.10.0 pre-tag.**

### Cross-references

- `docs/security-review-v0.10.0.md` — formal review artifact.
- `docs/v0.10.0-plan.md` — phase-by-phase scope.
- `docs/v0.10.1-plan.md` — forward-looking next-release scope incl.
  F-V100-L1 design follow-up.
- `docs/ocsf-mapping.md` — NORMATIVE OCSF Compliance Finding field
  map.
- `docs/capability-matrix.md` — v0.10.0 PRE-TAG snapshot.
- `docs/integration-survey.md` — competitive/integration research
  that recommended the OCSF + SARIF moves.

## v0.10.1 attack-surface delta — OCSF ingestion consolidation (PRE-TAG 2026-05-23)

v0.10.1 closes both v0.10.0 findings and ships the deferred
third-party OCSF *ingestion* collector. Net change: **0 new CRITICAL
/ HIGH / MEDIUM findings; 1 NEW LOW (F-V101-L1 SSRF surface on URL
ingest; operator-driven, not attacker-controlled); 2 v0.10.0
findings CLOSED**.

### New attack surface

- **`evidentia_collectors.ocsf` package** (library; new) — file +
  URL ingestion of OCSF JSON. The collector passes
  `trust_unmapped=False` to both mapping functions, so a malicious
  OCSF producer cannot impersonate Evidentia-native fields via the
  `unmapped["evidentia"]` block (this is the v0.10.1 close-out of
  F-V100-L1).
- **URL ingest** (`collect_ocsf_url`) — HTTPS-only, no redirects,
  10s timeout, 50 MB body cap. **NEW LOW finding**: no private-IP
  block (F-V101-L1, CWE-918). Risk: an operator typos an internal
  URL (e.g. `https://169.254.169.254/...` AWS metadata, or
  `https://127.0.0.1:8080/...`) and gets back data they shouldn't.
  NOT exploitable by a remote attacker — there is no untrusted URL
  input path in the CLI surface. Hardening tracked in
  `docs/v0.10.2-plan.md` as an optional `--block-private-ips` flag.
- **`finding_from_ocsf_detection`** (library; new) — OCSF Detection
  Finding (`class_uid` 2004) ingestion path. Default `trust_unmapped=
  False`. Synthesizes `compliance_status` from `severity_id` via a
  documented heuristic.
- **`evidentia collect ocsf`** + **`evidentia collect convert`** CLI
  verbs (new) — both surface their respective error types
  (`OCSFIngestError` / `OCSFMappingError`) as non-zero exit + clear
  message.

### Surface-closing changes (v0.10.0 findings closed)

- **F-V100-L1 (LOW, trust-boundary)** — CLOSED. `finding_from_ocsf`
  gained an additive `trust_unmapped: bool = True` keyword-only
  parameter (non-breaking under api-stability §1). Default `True`
  preserves the lossless Evidentia round-trip; `False` (used by the
  new ingestion collector + recommended for any third-party
  ingestion pipeline) ignores the block and rebuilds from native
  OCSF fields only.
- **F-V100-M1 (MEDIUM, release tooling)** — CLOSED. `scripts/
  bump_version.py` now reads `[tool.uv.sources]` from the root
  `pyproject.toml` as the workspace allowlist; the inter-package
  pin substitution regex requires a workspace package name to
  precede the version range, so third-party pins with the same
  range shape (`py-ocsf-models>=0.9.0,<0.10.0`) are left untouched
  on the next minor bump.

### Modified attack surface — additive only

- 11 collectors (okta + 4 SQL adapters + databricks + snowflake + 4
  vendor-risk SaaS) — each `SecurityFinding(...)` site now sets
  `compliance_status` explicitly. No new outbound network egress,
  no new credential handling, no new auth surface. The trust
  boundary between Evidentia and each collected system is unchanged.
- `SecurityFinding` → `Finding` rename — `Finding = SecurityFinding`
  alias. Both names refer to the same class object; no runtime or
  trust-model difference. Target removal of the `SecurityFinding`
  alias: v1.0.0 at the time; the
  [deprecation calendar](deprecation-calendar.md) moved it to v2.0.0 in
  December 2026.

### Findings ledger summary

| Severity | Count | Notes |
|---|---|---|
| CRITICAL / HIGH | 0 | — |
| MEDIUM | 0 | Both v0.10.0 MEDIUMs (F-V100-M1 + F-V100-S1) closed pre-ship; no new MEDIUM. |
| LOW | 1 NEW | F-V101-L1 SSRF surface on URL ingest; accepted operator-driven; v0.10.2 hardening optional. |
| INFO | 0 | — |

**Zero unfixed CRITICAL / HIGH / MEDIUM at v0.10.1 pre-tag.**

### Cross-references

- `docs/security-review-v0.10.1.md` — formal review artifact.
- `docs/v0.10.1-plan.md` — phase-by-phase scope.
- `docs/v0.10.2-plan.md` — F-V101-L1 SSRF hardening (optional) +
  MCP-as-backend + GRC Engineering Club marketplace plugin.
- `docs/ocsf-mapping.md` §5.1 + §7.A — trust_unmapped semantics +
  Detection Finding mapping.
- `docs/capability-matrix.md` — v0.10.1 PRE-TAG snapshot.

## v0.10.2 attack-surface delta — MCP-as-backend + close F-V101-L1 (PRE-TAG 2026-05-23)

v0.10.2 expands the MCP tool surface (8 → 12) so AI clients can
drive the v0.10.x integration line end-to-end without leaving the
chat, stages the GRC Engineering Club marketplace plugin (not yet
upstream-submitted), and closes the v0.10.1 F-V101-L1 SSRF surface.
Net change: **0 new CRITICAL / HIGH / MEDIUM / LOW findings; 1
prior LOW (F-V101-L1) CLOSED**.

### New attack surface

- **4 new MCP tools** in `evidentia_mcp.server`:
  - `gap_analyze_sarif` — wraps `gap_report_to_sarif`; SARIF output
    consumed by trusted CI surfaces (GitHub code scanning, etc.).
  - `collect_ocsf` — **file mode only**. The URL ingest mode is
    intentionally NOT exposed at the MCP layer, hardening out the
    F-V101-L1 SSRF surface by construction at the AI-client
    boundary.
  - `tprm_vendor_list` + `poam_list` — read-only enumeration of
    local TPRM / POA&M stores. Reads from
    `EVIDENTIA_VENDOR_STORE_DIR` / `EVIDENTIA_POAM_STORE_DIR`
    respectively.
  - All 4 tools inherit the v0.8.2 `--allow-root` path-validation
    closure when set (path-traversal-safe). Default behavior
    unchanged from the existing 8 tools.

### Surface-closing change (F-V101-L1)

- **F-V101-L1 (LOW, SSRF) CLOSED**. `evidentia collect ocsf` URL
  mode gains a `--block-private-ips` flag (default True) +
  `collect_ocsf_url(..., block_private_ips=True)` library kwarg.
  Pre-resolves the URL's host via `socket.getaddrinfo` and rejects
  RFC1918 (10/8, 172.16/12, 192.168/16), link-local (169.254/16 —
  covers AWS / GCP / Azure metadata endpoints), loopback (127/8 +
  ::1), multicast, reserved, and unspecified ranges before any
  socket opens. Resolves ALL addresses (v4 + v6) and rejects if
  ANY is non-public (prevents the multi-address "first is public,
  second is private" trick). Operators with trusted internal
  endpoints flip to `--allow-private-ips` explicitly.

### Staged-not-published attack surface

- **GRC Engineering Club marketplace plugin**
  (`marketplace/grc-engineering-suite/plugins/evidentia/`) — staged
  in our repo. **Not yet submitted upstream** (separate publishing
  action). When submitted + merged, the attack surface = the same
  MCP server (`evidentia mcp serve`) operators already register —
  no new attack surface introduced by the marketplace entry itself;
  the manifest just points at the MCP server.

### Known limitation (NOT a finding)

- **DNS rebinding** on the `--block-private-ips` check is out of
  scope of v0.10.2's threat model. The check is single-resolve at
  pre-fetch time; the actual `urlopen()` re-resolves. An attacker
  controlling both the DNS server AND the URL the operator types
  could in principle rebind between checks. Mitigation would
  require IP-pinning + a Host header; deferred to v0.11.0+ if the
  threat model expands.

### Findings ledger summary

| Severity | Count | Notes |
|---|---|---|
| CRITICAL / HIGH / MEDIUM / LOW | 0 NEW | F-V101-L1 CLOSED inline. |
| INFO | 0 | — |

**Zero unfixed CRITICAL / HIGH / MEDIUM / LOW at v0.10.2 pre-tag.**

### Cross-references

- `docs/security-review-v0.10.2.md` — formal review artifact.
- `docs/v0.10.2-plan.md` — phase-by-phase scope.
- `docs/v0.10.2-marketplace.md` — marketplace plugin staging + the
  upstream PR plan.
- `docs/v0.10.3-plan.md` — forward-looking next-release scope.
- `docs/capability-matrix.md` — v0.10.2 PRE-TAG snapshot.

## v0.10.6 attack-surface delta — OSPS Baseline conformance + CI gate (PRE-TAG 2026-05-27)

v0.10.6 Phase 3 (commit C3) introduces a new CI-Actions surface:
`.github/workflows/verify-osps-conformance.yml`. The workflow parses
`OSPS-CONFORMANCE.md` on every push to `main`, every pull-request
targeting `main`, and weekly on a Monday 03:00 UTC cron; it extracts
every claimed-PASS evidence URL, translates each to the corresponding
GitHub REST API endpoint (contents API for blob/tree URLs, releases
API for release-tag URLs, branches API for `/commits/<ref>` URLs),
and probes via `gh api` for HTTP 200. Translation to REST endpoints
is mandatory rather than probing the HTML-render URL directly: the
HTML renderer can return HTTP 200 with a "Page Not Found" body for
missing paths under a public repo depending on auth state and caching
layer behavior, while the REST API endpoints return a clean 404 on
missing resources. If any evidence link 404s, the workflow fails and
the doc must be updated (fix the link, restore the missing file, or
downgrade the verdict to HONEST_GAP) before the next release.

This subsection documents the threat model + mitigations for that
new surface.

### Guards: verify-osps-conformance.yml workflow

The CI workflow that re-validates `OSPS-CONFORMANCE.md` evidence
links introduces a new `gh api`-via-Actions surface (added v0.10.6).
Mitigations:

- **Token scope**: workflow declares `permissions: contents: read,
  actions: read` at the workflow level — no write surface. The
  default `GITHUB_TOKEN` is short-lived (~60 min) and scoped to this
  repo only. The job-level `permissions:` block is absent (inherits
  the workflow-level read-only default). No `id-token: write` /
  `contents: write` / `security-events: write` / `pull-requests:
  write` elevations anywhere.
- **Rate-limit DoS exposure**: a malicious PR could theoretically
  pad `OSPS-CONFORMANCE.md` with thousands of evidence URLs to
  exhaust the `GITHUB_TOKEN`'s 5000/hr `gh api` rate limit.
  Mitigated by (a) the PR review gate — branch protection on `main`
  requires 6 status checks + a maintainer approval before merge;
  (b) the workflow timeout (`timeout-minutes: 10`) — at ~50ms/call
  for `gh api`, the workflow would self-terminate before hitting
  rate limit; (c) the current attestation has 41 controls × ~1.4
  evidence URLs = ~57 calls per run, well under cap; even a 100x
  pad would still complete within the 10-minute timeout.
- **Workflow injection**: the parsed evidence URLs are NEVER passed
  through `eval`, `bash -c`, or any shell interpolation. After
  translation to a REST API endpoint via the `translate_url()`
  function (which uses pre-compiled `re.match()` against fixed
  patterns — no `eval`, no shell), the endpoint goes only to
  `subprocess.run(["gh", "api", "-i", "-H", "Accept: ...",
  api_endpoint])` as a positional argument. There is no `${{
  github.event.* }}` expansion of doc content. Even a maliciously-
  crafted URL like `` `rm -rf /` `` would either (a) fail to match
  any translation regex and fall through with a `::warning::Unmapped
  URL shape` annotation + best-effort direct probe, or (b) match
  and produce an `api_endpoint` of the form
  `repos/Polycentric-Labs/evidentia/contents/<arbitrary-path>?ref=main`
  which `gh api` passes as a single positional arg; either way the
  embedded shell metacharacters never reach a shell interpreter.
- **CodeQL coverage**: the workflow's embedded Python script is
  Python code; `.github/workflows/codeql.yml` runs CodeQL `python`
  analysis on every push, so any future workflow-injection or
  taint-flow regression in this script would surface as a CodeQL
  alert before merging.
- **Branch-protection alignment**: this workflow is NOT yet added
  to the `required_status_checks` list on `main` (verified via
  `gh api repos/Polycentric-Labs/evidentia/branches/main/protection`
  2026-05-27 — the 6 required contexts are pytest×3 + ruff + mypy
  + frontend; verify-osps-conformance is informational at v0.10.6).
  v0.10.7 plan: promote `verify-osps-conformance` to a required
  status check after the workflow has a successful track record of
  3+ runs without false-positive 404s.

### Honest-gap visibility surface

The `OSPS-CONFORMANCE.md` "Honest gaps" table makes the project's
known-shortfalls visible to any attacker reading the doc. This is a
deliberate trade-off: transparency + machine-readable resolution
paths > security-through-obscurity. The 4 structurally-unreachable-solo
honest-gaps (OSPS-AC-04.01/02 + OSPS-GV-04.01 + OSPS-QA-07.01) are
also documented in `docs/v1.0-transition.md` — they're not new
information to an attacker who has read the existing public docs.
The 3 v0.10.x-resolvable honest-gaps (OSPS-LE-01.01 + OSPS-VM-04.02
+ OSPS-VM-05.03) have CI-gate / CLI-verb resolution paths scoped for
v0.10.7 / v0.11.x; the work to close them is itself a tracked
backlog item, not a hidden delivery commitment.

### Findings ledger summary

| Severity | Count | Notes |
|---|---|---|
| CRITICAL / HIGH / MEDIUM / LOW | 0 NEW | — |
| INFO | 0 | — |

**Zero unfixed CRITICAL / HIGH / MEDIUM / LOW at v0.10.6 Phase 3 (commit C3).**

### Cross-references

- `OSPS-CONFORMANCE.md` — the self-attestation walked + claimed.
- `.github/workflows/verify-osps-conformance.yml` — the CI gate.
- `scripts/validate_osps_conformance_yaml.py` — schema validator for
  the gitignored YAML companion.
- `tests/integration/test_osps_conformance.py` — pytest coverage for
  the validator + doc-presence invariants.
- `docs/v0.10.6-implementation-plan.md` §Task 3 — the per-step plan
  this commit closes.
- `docs/v0.10.6-plan.md` §2.E + §11 — the v0.10.7 backlog items for
  closing OSPS-AC-04.01/02 + OSPS-VM-05.03.

---

## Serve posture: who gets in (T3)

> **What changed in v0.14.0.** Before this release the container
> answered everybody who could reach its port, and every caller was an
> admin. Now an API request from the network needs the token, and only
> authenticated callers are admins by default. The token makes its holder
> one, so guard it like an administrator's password, or give it a lower
> role in a policy file. This section tells operators what the server
> checks, what it cannot see, and how to set it up. It is re-checked each
> cycle together with the version-delta sections.

### What the server decides

The server judges each request and never the address it is bound to.
The answer is therefore the same under `evidentia serve`, plain
uvicorn, gunicorn and in the container.

| Caller | How the server recognizes it | What it may do |
|---|---|---|
| Authenticated | The configured provider accepted its bearer token. Or none is configured, and [a login of the operator's own](wiki/3-concepts/rbac-and-multi-tenancy.md#a-login-of-your-own) in front of the API named the caller | Act as admin, or in the role that a policy file gives its principal. The principal of the token is `local-operator` |
| Local | No token is configured, and nothing about the request says that it came from outside this machine | Act in the loopback role: `editor`, unless `--loopback-role` names another. With a policy file, act in its `default_role` |
| Unauthenticated | Everything else | Nothing. The API answers 401 |

A few paths are open to everybody, because health checks and clients
need them and they hold none of the operator's data: `/api/health`,
`/api/version`, `/api/openapi.json`, `/api/docs`, `/api/redoc` and the
static files of the console.

For a request to count as local, all of this has to be true:

- The TCP peer is a loopback address.
- There is no forwarding header, such as `Forwarded`,
  `X-Forwarded-*`, `X-Real-IP`, `Via` or `CF-Connecting-IP`.
- The HTTP version is newer than 1.0. Older proxies speak 1.0, and
  current clients do not.
- The `Host` header names `localhost`, an address in `127.0.0.0/8`,
  or `::1`.
- The `Origin` header, if there is one, names such a host too, and
  the browser did not mark the request as cross-site.

The `Host` rule stops a web page that points its own name at 127.0.0.1
(DNS rebinding). The last rule stops a page that sends requests through
the browser of somebody who runs Evidentia on the same machine.
A proxy that the operator trusts opens no gap here. The server takes the
address for the rate limit and the access log from its `X-Forwarded-For`,
but these rules look at the peer of the connection, and a request with
that header is never local.
uvicorn has a setting of its own for this, `FORWARDED_ALLOW_IPS`, which
trusts this machine by default. Do not set it to `*`: uvicorn would then
believe every caller before the rate limit sees the address.

A caller with a credential passes one more check if the request changes
something. A proxy or a login adds the credential to whatever a signed-in
browser sends, and a page of another site can make a browser send a
request. So the server refuses a request that the browser marks as
cross-site, and one whose `Origin` names another host than its `Host`
header, unless the operator allows that origin with CORS. A program that
is no browser sends neither header.

A token file counts however the server was started. The startup code of
the application reads it, and a server that runs this code, like
`evidentia serve` and uvicorn by default, does not start if it cannot use
the file. `uvicorn --lifespan off` does not run it, and neither does an
application that mounts this one. There the server reads the file at the
first request for data. Until it can, it refuses every such request and
writes the reason to its log.

### The container

The image still listens on every interface, because a published port
would lead nowhere otherwise. A request from outside the container has
an address of the Docker network as its peer, so it needs the token,
even if the port is published on `127.0.0.1` alone. Without a token the
container serves only the open paths above.

```bash
(umask 077 && openssl rand -base64 32 > evidentia-token)

docker run --rm -p 127.0.0.1:8000:8000 \
    -v "$PWD/evidentia-token:/run/evidentia/token:ro" \
    -e EVIDENTIA_API_AUTH_TOKEN_FILE=/run/evidentia/token \
    -e EVIDENTIA_API_OFFLINE=1 \
    ghcr.io/polycentric-labs/evidentia:latest
```

On Linux the image's user, uid and gid 65532, has to be able to read
the file. Give it to that group with `sudo chgrp 65532 evidentia-token`
and `chmod 640 evidentia-token`. The server does not start if it cannot
read the file, or if the file is a symbolic link. Leave out
`EVIDENTIA_API_OFFLINE=1` if you run collectors.

On Kubernetes, the files of a mounted Secret volume are symbolic links.
Mount the token as a single file with `subPath`, as the
[Deployment on the installation page](wiki/1-getting-started/installation.md#kubernetes)
does.

### STRIDE summary

- **Spoofing**: the token is one shared secret, compared in constant
  time. Whoever holds it is `local-operator`, and the server cannot
  tell two holders apart.
- **Repudiation**: a workflow, a step event and a challenge name a
  person, and `attribution` says how the server knows the name. Only
  somebody who signed in under a name of their own is recorded without
  `claimed: true`, and they cannot act under another name. The name
  that comes with the shared token, from a local caller or from a
  command without an identity stays a claim. The configured identity
  of a command is not marked as a claim either, but its `caller` is
  `command_line`, and nobody checked it. The server sets the status,
  the history and the times of a new workflow, so a request cannot
  bring in approvals that did not happen.
- **Elevation of privilege**: by default only the holder of the token
  is an admin. A local caller can read and write, but deleting records
  and writing the configuration file need `admin`. A policy file that
  omits `default_role` denies whoever it does not list. The API then
  refuses that caller on every path that is not open to everybody,
  reads included, and the CLI in every command except
  [a few that show no data](wiki/3-concepts/rbac-and-multi-tenancy.md#what-a-policy-covers).
  The name of a CLI caller is not authenticated: it comes from
  `--rbac-identity` or `EVIDENTIA_RBAC_IDENTITY`. Whoever may write
  the stores can also change them without Evidentia, so file
  permissions decide who that is.
- **Information disclosure**: a stranger learns the version, the API
  description and whether a token is configured. The 401 names the fix.
  While no token is configured, it does not say which check failed; the
  server log does. With a token, it says what is wrong with the
  credential, for example `invalid bearer token`, and the log has the
  same reason. `/api/metrics` (version, audit-event volume, failure
  rates) and all gap, risk and vendor data need a credential.
- **Information disclosure, token**: whoever signs in to the console
  has the token in the browser, see
  [below](#the-token-in-a-browser).
- **SSRF**: a stranger can no longer start a collector and use the
  network position of the server. For callers who can, the default-on
  **private-IP guard** limits where the server connects. Since
  **v0.10.10** it covers all outbound collectors and the
  `/api/collectors` router, and since v0.10.12 the Tableau publish
  endpoint, the one `/api/integrations` route whose outbound host comes
  from the request body (Jira and ServiceNow base URLs come from the
  environment; Power BI targets the fixed `api.powerbi.com`). It
  rejects RFC-1918, loopback, link-local, CGNAT (RFC 6598), multicast
  and reserved targets before the fetch, and it pins the validated IP
  through the connection, so a DNS rebind between check and use cannot
  bypass it (getaddrinfo pin for the HTTP and thin-driver collectors,
  libpq `hostaddr` for Postgres, ODBC IP dial for MSSQL). See
  [§v0.10.2, F-V101-L1](#v0102-attack-surface-delta--mcp-as-backend--close-f-v101-l1-pre-tag-2026-05-23).
  The guard is defense in depth. The token is the primary control.

### Remaining risk

**A proxy on the same machine can look like a local program.** nginx
does with a bare `proxy_pass http://127.0.0.1:8000;`, which adds no
forwarding header and sets `Host` to the loopback address. Before
version 1.29.7 its HTTP/1.0 gave it away. Since then nothing does, and
the server cannot tell its requests from those of a program on the
machine. A proxy that passes on the client's `Host` and a plain TCP
forwarder have the same effect, because the client can write
`Host: localhost`. Everybody who reaches such a server has the loopback
role. A deployment like this must configure a token or start with
`--loopback-role deny`. A policy file overrides that flag: with one,
its `default_role` has to be `deny`.

Three smaller limits:

- Every account and every program on the machine is a local caller. On
  a shared computer, configure a token.
- The server speaks plain HTTP. Beyond the loopback interface, put a
  proxy with TLS in front of it, or the token travels in clear text.
- A proxy that adds the token takes over the access control. Whoever
  passes its login is `local-operator`. A page on another site cannot
  change anything through that login, because the server refuses the
  request. It can still make the browser read, but not see the answer.
  The [tested nginx configuration](air-gapped.md#several-people-behind-nginx)
  refuses that as well.

### The token in a browser

If a token is configured and nothing in front of the server adds it, the
console asks for it. Before v0.14.0 it could not send one, so a browser
needed a proxy. The form is for one operator or a small team that shares
the token. This is the only secret that the console ever handles, and
whoever has it is an admin unless a policy file says otherwise.

How the token is protected:

- It is in a variable of one module and nowhere else: no cookie, no
  browser storage, no address, no message on the page. A reload forgets
  it. One function sends every request. It adds the token only for
  `/api/` of the server the page came from, and refuses to follow a
  redirect with it. A lint rule keeps other code from sending requests of
  its own.
- The token is not a cookie, so a page on another site cannot use it.
- The Content-Security-Policy lets the console load scripts only from its
  own server and send requests only there. `frame-ancestors 'none'` keeps
  another page from framing the form.
- The console forgets the token when the server refuses it, when the user
  signs out, and when the browser puts the page aside for its back button.
  The data it had loaded goes too.

What remains:

- **Code that runs in the page can take the token.** Memory is no
  protection against a flaw in the console, a manipulated dependency in
  its bundle, or a browser extension that may read the page. The policy
  stops a script that was injected into the page or comes from elsewhere.
  It does not stop a dependency, which is part of the bundle, or an
  extension.
- **The token travels in clear text without TLS**, and so does all data.
  The form says so when the page did not come over https from another
  machine. It does not refuse, and a page that somebody on the way has
  changed can say anything.
- **A session has no end of its own.** It lasts until somebody signs out,
  reloads or closes the tab, or the operator changes the token file and
  restarts the server. An unlocked computer with an open tab is signed in.
- **Nobody can be shut out alone.** All holders share one token and one
  name in the log. To shut one out, change the token for all.
- **Attempts are not limited.** A random token as in the command above
  cannot be guessed. A word that somebody made up can.
- **The browser may save the token** in its password manager if the user
  agrees. The console cannot see or delete that copy.

With a proxy that signs people in and adds the token, the token never
reaches a browser. Code in the page can then use the session but not
carry the token away. The proxy decides how long a login lasts, can shut
out one person, and names each in its log. The way to it needs TLS too.

### Recommended posture

1. **One person on one machine**: run `evidentia serve` as it is. Add
   `--loopback-role reader` if other programs on the machine should not
   write. With a policy file, set its `default_role` instead.
2. **Anything that a network can reach**: configure a token with
   `--auth-token-file` or `EVIDENTIA_API_AUTH_TOKEN_FILE`. Mount the
   file into a container. Never build the token into an image or pass it
   on the command line.
3. **Browsers on a network**: put an authenticating TLS proxy in front
   that adds the token. See
   [Air-gapped deployments](air-gapped.md#several-people-behind-nginx).
   One operator, or a small team that shares the token, can enter it in
   the console instead. That needs TLS as well.
4. **Local-only work**: use `evidentia --offline serve` or
   `EVIDENTIA_API_OFFLINE=1` when the deployment does gap and risk
   analysis without live collection, and isolate the host or container
   network as well. The flag does not establish a process-wide egress
   boundary or eliminate every SSRF path.
5. **Security headers**: they are on by default. Strict-Transport-Security
   is the exception: it needs `--security-headers` or a `--host` that is
   not a loopback address, as in the container. See
   [§v0.7.9 security-headers middleware](#defense-in-depth-security-headers-middleware).
   Use `--no-security-headers` only if a TLS-terminating proxy already
   adds them.

### How this is checked

`scripts/check_container_access.py` starts an image with its defaults
and asks from outside the container. A data route has to answer 401 and
`/api/health` 200. Then it starts the image with a token file: the data
route has to answer 200 with the token and 401 without it. The
container build workflow runs it, and so does the release workflow,
before anything is published.

### Cross-references

- [`api-stability.md`](api-stability.md#deprecation-policy): the
  security exception that let this change take effect without a
  deprecation window, `EVIDENTIA_API_LOOPBACK_ROLE` and the payload of
  the 401.
- [`air-gapped.md`](air-gapped.md): the proxy configuration, and the
  `--offline` posture for the web UI.
- [Web console security](wiki/3-concepts/web-console-security.md): the
  controls of the server and a hardening checklist.
- [§v0.8.1 Surface 6](#surface-6-fastapi-authprovider-middleware-p33):
  the AuthProvider middleware.
- [§v0.8.0 Surface 3](#surface-3-apimetrics-prometheus-endpoint-p1-g3):
  the `/api/metrics` endpoint.
- `Dockerfile` `CMD`: the `--host 0.0.0.0` bind of the container.

---

## v0.11.0 attack-surface delta — the federal wave (PRE-TAG 2026-07-18)

v0.11.0 adds three surface families; none opens a new network listener
or credential path.

### Surface 1 — `evidentia conmon ksi` (CR26 SDR emission)

File-in/file-out CLI verb: an operator-authored YAML status file
(`KsiStatusDocument`, Pydantic-validated) plus an optional CONMON state
file in, an SDR JSON document out. No network egress — validation runs
against the **vendored** FedRAMP schemas (offline / air-gap-consistent).
Threats + guards:

- **Untrusted YAML input** — parsed with `yaml.safe_load` semantics via
  the established loader path and validated against a strict Pydantic
  model (unknown indicator IDs are a hard error against the bundled
  `fedramp-ksi-2026` catalog; enum-constrained statuses/evidence types).
- **Vendored-schema supply chain** — the schemas are upstream content
  committed in-tree; provenance is pinned in `UPSTREAM.json` (commit +
  blob SHA + sha256 per file, one documented local delta) and
  drift-watched weekly by `fedramp-schema-watch`, whose blind window is
  compensated by a fresh drift probe at every release gate.
- **Output integrity** — deterministic snapshots via the explicit
  `--last-updated` flag (SDR-CSO-MTD metadata); no secrets transit the
  document.

### Surface 2 — `ai-gov set-practice` (M-25-21) + `ai-gov acquisition` (M-25-22)

New file-backed store (`AIAcquisitionStore`) cloned from the hardened
registry-store pattern: UUID filenames, path-traversal guard,
atomic writes, trusted-directory boundary via
`EVIDENTIA_AI_ACQUISITION_DIR`. The API mirrors
(`POST /api/ai-gov/systems/{id}/set-practice`,
`/api/ai-gov/acquisitions*`) inherit the existing ai-gov router
posture: localhost-bound default, RBAC write-gating (deny-by-default
403 tests), Pydantic validation with enum-constrained
practices/phases/statuses (every operator-supplied string field is
`max_length`-bounded), and structured-error responses. Unlike the
`register` / `classify` endpoints, the v0.11 mutating routes do not
carry the `X-Idempotency-Key` body-hash dedup mechanism — a retried
`register` acquisition creates a second record; retry-dedup for these
routes is a tracked v0.12 item. New audit events
(`AI_SYSTEM_PRACTICE_RECORDED`, `AI_ACQUISITION_REGISTERED`,
`AI_ACQUISITION_PHASE_RECORDED`) ride the ECS/AU-3 audit stream.

### Surface 3 — `fedramp-schema-watch.yml` (weekly CI sentinel)

Read-only upstream probe (stdlib + `gh` CLI on the runner token) with
`contents: read` and job-scoped `issues: write` for the tracking-issue
path; zizmor/least-privilege gated like the sibling sentinels. No
repository write access.

---

## v0.13 MCP dispatch and transport delta (2026-09-09)

Real protocol probes against the prior locked MCP SDK 1.29.1 showed that calls
could bypass scope and signing wrappers installed after server construction.
The SDK 2.2 integration routes calls through one typed dispatch path, with
scope enforcement before handler and signer execution. With a CIMD registry,
missing, unknown, malformed and out-of-scope identities are denied with protocol
code `-32602`;
each registry decision records one audit event. Concurrent requests retain
their own identity context.

`client_id` metadata is a caller claim. A valid request value overrides the
configured fallback, including over stdio. CIMD does not authenticate it.
Network deployments still require transport authentication that binds each
caller to its permitted identity and an explicit file allow-root. Local stdio
trust follows the process owner and the host's launch configuration.

Opt-in output signing uses the JSON payload delivered under the negotiated
protocol. The frozen signature authenticates `payload` only. Envelope tool
names and timestamps, the outer error flag and unrelated metadata are outside
that signature; display content is also outside it when a structured object is
signed. Clients must verify a present signature and consume the authenticated
payload. A signer invocation failure still returns the existing unsigned error
envelope. An invalid enabled factory is a configuration error. Non-object
structured outputs and SDK input-request control flow remain unsigned in the
signing wrapper. The modern SDK path can carry them; legacy schema validation
rejects them. They are outside the fourteen declared object-output tool contracts.

SSE and Streamable HTTP retain SDK Host/Origin checks for loopback binds and a
4 MiB request-body limit. Legacy Streamable HTTP sessions are stateful, with a
1,800-second idle timeout and a 10,000-session limit. Non-loopback binding does
not establish authentication or a trusted identity boundary. These settings do
not replace reverse-proxy access control or rate limiting.

Protocol regressions use synthetic signers, temporary catalogs and stores, and
isolated child environments with an explicit empty configuration. They do not
contact an operator's signing service or use live evidence. In-process ASGI
checks cover valid requests as well as denied origins, hosts and oversized
bodies. Product OS/Python CI remains separate from these local checks.

## v0.13.0 attack-surface delta (PRE-TAG 2026-10-18)

The shared-spine cycle adds nine collectors and importers, a second catalog
import path, the cadence evidence series and the SDK 2.2 MCP dispatch. The
pre-tag review (eight reviewers, three probers) changed the boundaries below;
everything else in this document stands.

### Authorization on the REST surface (decision D8)

Every mutating REST operation now carries a role gate. Hard deletes (ai-gov
system, model-risk model, POA&M item, TPRM vendor) and `PUT /api/config`
require `admin`; creates, updates, the five outbound pushes, the Nessus and
Greenbone store writes, gap analysis, risk generation and explanations require
`write`; compute-only operations and every other collect route require `read`.
The default policy maps every identity to admin, so the gates are inert until
an operator installs a policy file, and an unloadable policy file now stops
the server instead of falling back to that default.

The CLI asks the same policy before every command since v0.14.0, with the role
of the REST operation that does the same. `evidentia_core.operations` holds the
role of each command and each operation, and tests compare it with both. A
command that is missing from that table needs `admin`.

The same table names the audit events of every command and operation that
changes, sends, signs or checks something. Since v0.14.0 one of them says how
the run ended, also after a failure or a refusal. A run that breaks after it
wrote its event leaves a second one
([log schema](log-schema.md#one-record-for-the-outcome-of-each-operation)).
The records go to the log of the process, that of the server included
([log of the server](log-schema.md#the-log-of-the-server)). Whoever controls
that machine can drop or change them, so a deployment that has to prove what
happened sends the log to another system as it is written. `--quiet` leaves
them out, and so does a server log level of `error`.

Since v0.14.0 the REST gates hold without a policy file too. A caller on the
server's own machine then has the loopback role. That is `editor` by default,
which can neither delete those records nor write the configuration. Only
authenticated callers, such as the holder of the API token, still pass every
gate by default. See [What the server decides](#what-the-server-decides).

### Credential names in request bodies (decision D9)

Routes that let the body name the env var holding a credential accept only a
name matching `^[A-Z][A-Z0-9_]{0,63}$` that starts with the integration's own
prefix (`TABLEAU_`, `POWERBI_`, `GOOGLE_WORKSPACE_`, `VANTA_`,
`EVIDENTIA_POSTGRES_` and so on). A body can no longer point a route at an
unrelated variable and have its value sent to a host the same body chose. One
gap stayed open: an integration's own credential still went to a host that the
caller supplied, and the `read` role was enough for that. v0.14.0 closes it, see
[The host in a request](#the-host-in-a-request-v0140).

### The host in a request (v0.14.0)

**What was wrong.** A REST request can name the system to collect from, and the
server signs in there with its own credential. Up to v0.13.3 nothing limited
that host to the integration. A caller with the `read` role could name a host
of its own and obtain the server's API token for that integration. On a server
without a token and a policy file, every caller had that role. Before v0.13.0
these routes asked for no role at all. The guard for private addresses did not
help, because the host of such a caller is a public one, and the same request
could switch the guard off.

| Versions | Field of the request | What went to the host |
|---|---|---|
| v0.7.7 to v0.13.3 | Okta `org_url` | The API token |
| v0.7.7 to v0.13.3 | `connection_uri` of PostgreSQL, MySQL, SQL Server and Oracle | A login with the password of the server |
| v0.7.8 to v0.13.3 | Databricks `workspace_url` | The token, or the login that the SDK finds |
| v0.7.8 to v0.13.3 | Tableau `server_url` | The access token. Since v0.13.0 this route needs the `write` role; before that it asked for none |
| v0.7.9 to v0.13.3 | Vanta, Drata, BitSight and SecurityScorecard `base_url` | The API token |
| v0.10.10 to v0.13.3 | GitHub `base_url` | The API token |
| v0.13.0 to v0.13.3 | Google Workspace `base_url` | The access token |
| v0.4.0-alpha.1 to v0.13.3 | `model` of `POST /api/explain/...` and `POST /api/risk/generate` | The key for Hugging Face, if the server has one |

Before v0.13.0 a request could also name the environment variable that holds
the credential, so the value of any variable could go to that host.
Snowflake takes an account name and connects below Snowflake's own domain, but
from v0.7.8 on a request could name any key file that the server can read.

The last row is less plain than the others. LiteLLM, which calls the providers
of the models, takes a URL in the name of a Hugging Face model for the address
of the service. It looks the model up first, but the same name could lead that
lookup to a file that anybody can publish on huggingface.co. Some other names
with a URL made the server connect to that address without a key. Since v0.13.0
both routes ask for the `write` role. Before that they asked for no role.

**What the server does now.** The operator decides, in the environment of the
server, and no request can change it:

- Each integration has a list of hosts: the documented ones of the vendor, and
  the entries of `EVIDENTIA_COLLECTOR_ALLOWED_HOSTS`. A database, Tableau
  Server and GitHub Enterprise have no default. The check comes before the
  server looks for the credential.
- The server connects to the address that it checked, rebuilt from its parts.
  An address that two programs could read differently is refused.
- A request can lift the guard for private addresses only for a host with an
  entry of the operator.
- A key file has to be in `EVIDENTIA_COLLECTOR_KEY_DIR`, and an AWS profile in
  `EVIDENTIA_COLLECTOR_ALLOWED_AWS_PROFILES`.
- A request can choose a model only by a plain name. The operator sets any
  other one with `EVIDENTIA_LLM_MODEL` or in the configuration file, which
  only an `admin` can change through the API.
- No client takes a credential to another origin after a redirect or for the
  next page, except the Snowflake driver (see below). One function decides that
  for all others.

The collector routes stay at `read`. With the host fixed by the operator, a
reader can start a collection and see its findings, but not choose where the
credential goes. That still spends the credential and the rate limit of the
vendor.

**What remains.** An entry with `*.` trusts every name below that domain, so
use it only for a domain where strangers cannot get a name. A default such as
`*.okta.com` covers the tenants of other customers too, and a caller can still
name one of those. The token then goes to the vendor, not to that customer. For
Okta this holds because the server refuses a path below a default host: a flow of
Okta Workflows has an address with a path, and it can read the headers of a
request. The Snowflake driver follows redirects by itself and has no
documented way to check them. On the command line nothing is limited, because
the person who types the host also owns the credential.

[The guide](wiki/2-guides/run-collectors.md#which-hosts-the-server-may-contact)
has the defaults, one example per integration and the steps for an upgrade.

### Configuration (decision D10)

`GET` and `PUT /api/config` return the file as written. The library keeps
expanding `${VAR}` at load time; the API no longer discloses the expansion.

Since v0.14.0 the server also takes the model of its own LLM calls from that
file, again as written. Expanding it there would let whoever may save the
configuration read any variable of the server in `GET /api/llm-status`, or
have its value sent to a host that `llm.model` names. An operator who wants
the model from the environment sets `EVIDENTIA_LLM_MODEL`.

### Evidence provenance (decision D11)

The cadence series counts one observation per lineage and excludes artifacts
an importer marked incomplete or collection-time dated, so a re-imported
stale export cannot manufacture cadence evidence. The Nessus and Greenbone
importers record `collection_complete` and `timestamp_source`; an artifact
saved through `POST /api/evidence` carries neither and counts as before, which
is why that route requires `write`.

### New egress and parsers

The incident clock resolves through a bounded worker process and connects to
a numeric address with hostname verification; the registry collector pins its
answers with a thread-id check and never lets SAM reach httpx; the storage
and enterprise retention collectors run on one captured session with a run
budget. The Nessus, Greenbone and SCAP importers parse with defusedxml, refuse
entity constructs, cap input at 50 MB (scan exports) or 8 MiB (SCAP raw), and
refuse Windows device names before opening anything. The DNS-rebinding pin now
keys on the IDNA form of the host, so internationalised hostnames are pinned
like ASCII ones.

### Console boundary

The console gates its credentialed flows on `auth_configured` and sends no
bearer token itself. An authenticated deployment therefore needs a reverse
proxy that authenticates the user and injects `Authorization: Bearer` for the
API; without one the console's write and collector flows cannot complete.
This fails closed. The serve guide documents the pattern; a token field is a
v0.13.1 item.

**Since v0.14.0** the console can send the token itself: it asks for the token
when the server wants one and nothing in front adds it. A proxy that signs
people in stays the recommended setup for several people. The flows named above
are still gated on `auth_configured`. [The token in a
browser](#the-token-in-a-browser) says how the token is protected and what
remains.

### Sigstore signing in MCP servers

Each signed tool result costs one Fulcio issuance and one public Rekor entry,
so the signing identity, the time and the SHA-256 of the output become public.
Until v0.13.3 a long-running server kept the identity token it started with, and
results arrived unsigned with `signature=None` once that expired. Since v0.14.0
the signer gets a new token from the environment. A token passed as
`identity_token=` is never replaced. Each answer says whether it is signed, in
the metadata key `evidentia/signature-status`.

## v0.14.0 attack-surface delta (PRE-TAG 2026-12-28)

This release adds no parser and no new kind of outgoing connection. It narrows the boundaries that
v0.13.0 left open, and the text above describes them as they are now. This table says where.

| Boundary | Up to v0.13.3 | Since v0.14.0 | Section |
|---|---|---|---|
| Who may call the API | everybody who reaches the port | callers with a token; local ones by their role | [Serve posture](#serve-posture-who-gets-in-t3) |
| The host in a request | any public host gets the server's credential | hosts of the vendor and of the operator's list | [The host in a request](#the-host-in-a-request-v0140) |
| The name of a model | can hold an address | a plain name | [The host in a request](#the-host-in-a-request-v0140) |
| Commands | 13 of them ask the role policy | each one does | [Authorization](#authorization-on-the-rest-surface-decision-d8) |
| Outcome of an operation | no event after most failures | one event for each outcome | [Authorization](#authorization-on-the-rest-surface-decision-d8) |
| The token in a browser | cannot be sent | in the memory of the page, no inline scripts | [The token in a browser](#the-token-in-a-browser) |

New input to trust: `EVIDENTIA_COLLECTOR_ALLOWED_HOSTS`, `EVIDENTIA_COLLECTOR_KEY_DIR`,
`EVIDENTIA_COLLECTOR_ALLOWED_AWS_PROFILES`, `EVIDENTIA_TRUSTED_PROXIES`, `EVIDENTIA_API_CONFIG_FILE`
and `EVIDENTIA_EVIDENCE_STORE_MODE`. All six come from the environment of the server, so whoever can
set them already controls it.

---

*First published v0.7.7 (2026-05). Origin: promoted from a
project-internal deep-pass note to a public-surface doc to
satisfy pre-release-review v4 G5 (threat-model existence gate)
ahead of the v0.8.0 minor release. This page is the canonical
reference for auditors + integrators.*
