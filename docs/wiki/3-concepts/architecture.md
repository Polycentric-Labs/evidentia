# Architecture

Evidentia is a 9-package workspace organized as a layered compliance engine. The diagram below shows how a gap analysis and the evidence for it come together; the table after it says what each package is responsible for.

## Data flow

**The gap analysis** compares two documents. A *control inventory* (YAML, CSV or JSON) says what your organization does, and a *framework catalog* says what is required. For each required control that the inventory lacks, or holds with a status other than implemented or not applicable, the gap analyzer writes a `ControlGap`. The crosswalks then show which other frameworks the same work would serve. The report comes out as JSON, CSV, Markdown, SARIF, OCSF Compliance or Detection Findings, CycloneDX VEX, or OSCAL Assessment Results.

**The evidence** takes its own path. A collector reads one source system (AWS, GitHub, PostgreSQL and so on) and returns `SecurityFinding` records, each with the `CollectionContext` that says where it came from, and a record of the run that says whether the run was complete. Findings do not add or remove gaps. They join the analysis in the OSCAL output: `evidentia gap analyze --format oscal-ar --findings FILE` embeds each finding with a SHA-256 digest and links it from the observations on the same control. `evidentia collect convert --format ocsf` hands the findings to a SIEM instead.

**Later steps** work from the JSON report: `evidentia risk generate` drafts risk statements with a language model (optional), and `evidentia poam create --from-gap-report` opens POA&M items.

```
  Control inventory ─────────┐
  (YAML, CSV or JSON)        ▼
                      ┌──────────────┐    ┌───────────────────────┐    ┌───────────────────────┐
  Bundled framework   │ Gap analyzer │───▶│ Gap report            │───▶│ Risk statements       │
  catalogs (107)  ───▶│              │    │ JSON, CSV, Markdown,  │    │ (language model,      │
  + crosswalks        └──────────────┘    │ SARIF, OCSF, VEX      │    │ optional)             │
                                          ├───────────────────────┤    │ POA&M items           │
                                          │ OSCAL Assessment      │    └───────────────────────┘
                                          │ Results               │
                                          └───────────────────────┘
                                                      ▲
                                                      │ findings and run record,
                                                      │ embedded with SHA-256 digests
                      ┌─────────────────┐             │
  Source systems  ───▶│ Evidence        │─────────────┤
  (AWS, GitHub,       │ collectors (19) │             │
  databases, SaaS)    └─────────────────┘             ▼
                                              OCSF for a SIEM
```

Every step writes structured audit events (ECS 8.11 fields, NIST AU-3 content) through `evidentia_core.audit`. The MCP server offers an AI client part of this: catalog lookups, gap analysis and comparison, OCSF import, signature checks, and the state of vendors, POA&Ms and monitoring cycles. It can wrap each tool output in a `SignedToolOutput` envelope (Sigstore keyless OIDC), so that the receiver can verify it.

## Package responsibilities

| Package | Layer | Responsibility |
|---|---|---|
| `evidentia` | CLI orchestration | Top-level Typer CLI; routes verbs to per-domain modules. Entry-point package on PyPI. |
| `evidentia-core` | Foundation | `SecurityFinding` + `ControlGap` + `CrosswalkDefinition` Pydantic models; catalog engine; crosswalk engine; OCSF mapping (`evidentia_core.ocsf`); audit event emitter; GPG-detached OSCAL signing (`evidentia_core.oscal.signing`); WORM evidence store. The single import other packages depend on. |
| `evidentia-collectors` | Adapters | 19 evidence collectors (AWS, GitHub + GitHub OSPS extension, Postgres, MySQL, Oracle, SQLite, MS-SQL, Snowflake, Databricks, Okta, Google Workspace, Entra ID / Microsoft 365, storage retention, enterprise retention, incident clocks, Vanta, Drata, BitSight, SecurityScorecard). All emit `SecurityFinding` with full `CollectionContext`. The v0.10.0+ `compliance_status` is set explicitly. |
| `evidentia-ai` | LLM features (opt-in) | Risk-statement generator + control explainer via LiteLLM (Claude / OpenAI / Anthropic / Bedrock / etc.). DFAH (Determinism-Faithfulness Assurance Harness) calibration applies. |
| `evidentia-eval` | Evaluation harness | DFAH calibration corpus + benchmark runner. Extracted to its own package v0.10.5 P9 so the air-gap install posture is preserved (lazy-import contract). |
| `evidentia-api` | REST + frontend | FastAPI REST endpoints + `evidentia-ui` (TS/JS Vite frontend bundled at wheel-assembly time). |
| `evidentia-mcp` | MCP server | 15 MCP tools (append-only per `docs/api-stability.md`). Drives Evidentia from any MCP host (Claude Desktop, Claude Code, Copilot CLI). Tool outputs can be wrapped in a `SignedToolOutput` envelope (Sigstore keyless); CIMD client-scope gating (RFC 7591) also lives here. |
| `evidentia-integrations` | Third-party plugins | Pushes open gaps to Jira and ServiceNow, reads the status back from Jira, and publishes gap and risk data to Tableau and Power BI. |
| `evidentia-ui` | Frontend | Vite + TypeScript SPA bundled into `evidentia-api`'s wheel. NOT published to PyPI separately. |

## Extension points

- **New framework catalog**: drop a YAML in `packages/evidentia-core/src/evidentia_core/catalogs/data/<region>/`; run `scripts/catalogs/regenerate_manifest.py`. See [contributing-a-catalog.md](../5-compliance/contributing-a-catalog.md).
- **New crosswalk**: drop a JSON in `packages/evidentia-core/src/evidentia_core/catalogs/data/mappings/`. Schema is `CrosswalkDefinition` with optional v0.10.6 `provenance`/`verification`/`verification_note` fields for upstream-attested crosswalks.
- **New collector**: add a package under `packages/evidentia-collectors/src/evidentia_collectors/`. The collectors have no base class in common; what they share is the shape of the result. `collect_v2()` returns the findings together with a `CollectionManifest`, the record of what was read and of what was refused or cut short. Every `SecurityFinding` carries a full `CollectionContext` and an explicit `compliance_status`. For a source with an HTTP API there is a base class: `BaseSaaSCollector` in `evidentia_core.plugins.collectors` brings the token check, a client that only sends GET requests, the guard against private addresses, and typed errors. Vanta, Drata, BitSight, SecurityScorecard and Google Workspace build on it. The command goes into `evidentia/cli/collect.py`, its API route into `evidentia_api/routers/collectors.py`, and both into `docs/cli-gui-parity.yaml`. The [testing playbook](https://github.com/Polycentric-Labs/evidentia/blob/main/docs/testing-playbook.md) walks through a collector and its tests.
- **New MCP tool**: add to `packages/evidentia-mcp/src/evidentia_mcp/server.py` using the append-only contract: until a major version, existing tools are not removed or renamed, and their input schemas only grow.
- **New output format**: implement an emitter in `evidentia_core.gap_analyzer` following the SARIF/OCSF/CycloneDX VEX patterns; expose via `--format`.

## Design invariants

- **Frozen public surfaces** — `SecurityFinding`, `ControlGap`, `CrosswalkDefinition`, `EventAction` enum, MCP tool signatures, and CLI verb names are frozen per `docs/api-stability.md` NORMATIVE. Additions are allowed (optional fields, new enum values, new tools); removals are deprecation-cycle-only.
- **Provenance always set** — every `SecurityFinding` carries a real `CollectionContext` (not the v0.7.0 synthetic-legacy placeholder). The v0.10.5 P10 idempotency hardening makes finding IDs deterministic via UUID v5 + pinned namespace.
- **Deterministic outputs** — same evidence + same catalog version + same code = bit-stable output on identity axis (timestamps still vary). The DFAH harness in `evidentia-eval` verifies this.
- **Cryptographic chain** — evidence → signed `SignedToolOutput` envelope (Sigstore keyless) → GPG-signed OSCAL Assessment Results → cosign-signed container → PEP 740-attested wheel → CycloneDX SBOM → SLSA Provenance v1 attestation. Each layer's signing is verifiable independently.

## Threat model

See [`docs/threat-model.md`](https://github.com/Polycentric-Labs/evidentia/blob/main/docs/threat-model.md). High-level: Evidentia trusts its evidence sources (operators are responsible for collector credential scope); does NOT trust input file paths (`evidentia_core.security.paths.validate_within` sanitizer); does NOT trust URLs in `evidentia collect ocsf` URL mode (the v0.10.2 `--block-private-ips` SSRF mitigation).

## Related reading

- [Data model](data-model.md) — every Pydantic schema, frozen + extension fields
- [Catalog engine](catalog-engine.md) — how catalogs load + index + serve
- [Crosswalk engine](crosswalk-engine.md) — how crosswalks load + map + emit OSCAL back-matter
- [Evidence integrity](evidence-integrity.md) — the `SignedToolOutput` / GPG / WORM integrity chain in depth (and what "CIMD" actually means)
- [Frozen surfaces](frozen-surfaces-and-stability.md) — public API contract
- [`api-stability.md`](../6-project/api-stability.md) — NORMATIVE table of frozen + revision history
