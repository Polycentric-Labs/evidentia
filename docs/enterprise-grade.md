# Enterprise-grade credibility checklist

> Baseline established at v0.7.0 (historical).
> Maintenance summary current as of release v0.13.3.

Evidentia's v0.7.0 release established the quality bar that Big-4 audit
firms (Deloitte, PwC, KPMG, EY), FedRAMP Third-Party Assessor
Organizations (3PAOs), and senior GRC officers at regulated companies
would consider production-grade for evidence collection. That baseline
has stayed closed and been extended every cycle since; the
**[Maintenance summary](#maintenance-summary)**
below captures what has advanced, while the per-tier tables remain
the original v0.7.0 baseline snapshot (later status changes noted there
or in the summary).

This checklist synthesizes requirements from:

- **AICPA** Trust Services Principles (SOC 2 Type II)
- **NIST** SP 800-53 Rev 5 (AU-3 audit content, SR-3 supply chain, SI-2 flaw remediation)
- **NIST** SP 800-218 SSDF v1.1 (PO.3, PW.4, RV.2)
- **FedRAMP** Rev 5 baseline + Continuous Monitoring Playbook
- **CISA** EO 14028 secure software development attestation
- **SSAE 18** AT-C 320 attestation standards
- **AWS** Audit Manager NIST 800-53 Rev 5 framework
- **AWS** Security Hub NIST SP 800-53 Rev 5 standard
- **GitHub** Well-Architected "Implementing the NIST SSDF with GitHub"

Priority tiers:

- **BLOCKER** — gap would fail audit adoption
- **HIGH** — strong enterprise expectation; acceptable with documented remediation plan
- **MEDIUM** — desirable, often documented as "on the roadmap"
- **LOW** — nice-to-have

## Maintenance summary

The BLOCKER baseline has remained closed since v0.7.0. The enterprise
posture has advanced materially across the v0.8.x–v0.10.x line:

- **Supply chain: all six release credentials ship and are independently
  verifiable** on every release: PEP 740 attestations, Sigstore/Rekor
  signing, SLSA build provenance, a cosign-signed container, a
  CycloneDX 1.7 SBOM, and a public OpenSSF Scorecard. This closes the
  v0.7.0 ⚠️ on **H2**, which asks for SLSA Level 2 or higher
  ([GitHub documents](https://docs.github.com/en/actions/concepts/security/artifact-attestations)
  Build Level 2 for its artifact attestations), and on **H7** (PyPI Trusted
  Publisher OIDC was "planned").
- **Continuous fuzzing**: seven `atheris` harnesses + ClusterFuzzLite CI +
  cross-platform Hypothesis property tests (since v0.10.12) harden the
  untrusted-input parsers and credit the OpenSSF Scorecard "Fuzzing"
  check (advances **M1**'s intent via coverage-guided fuzzing; classic
  mutation testing has a weekly run in `mutmut.yml`, which tested nothing
  until it was repaired on 2026-12-28 and which enforces no score).
- **WORM evidence store + retention / legal-hold** (v0.9.6) provide
  first-class anti-tamper evidence lineage at the product layer, advancing
  **H8** and **H13** beyond operator-only responsibility.
- **Collector breadth**: 19 credentialed collectors now ship (AWS,
  GitHub, Okta, Google Workspace, Entra ID / Microsoft 365, storage
  retention, enterprise retention, incident clocks, 5 SQL adapters,
  Databricks, Snowflake, Vanta, Drata, BitSight, SecurityScorecard)
  plus third-party OCSF ingest, advancing **M3** (Azure / GCP remain
  roadmap).
- **Federal + AI-governance surface** — FIPS 199 / OMB impact leveling,
  the **OMB M-25-21** high-impact AI model (v0.10.12, replacing the
  rescinded M-24-10), and a signed Control↔Threat traceability **OSCAL
  profile** (v0.10.11 — partially addresses **L4**'s "not OSCAL Profile
  format" note).
- **CLI↔GUI parity**: the local web console reaches 100% parity across
  23 consoles. All 116 coverable CLI leaves have a screen; the other 13 are
  `exempt` by design (servers and MCP tooling, the `eval` harness, the
  explanation cache, `conmon ksi`, and `version` and `init`, which the
  console shows without a page of their own). The
  [parity table](parity-coverage.md) lists every leaf. The console has a
  documented security model, and a default-on SSRF / anti-DNS-rebind
  network guard covers collectors, integrations, and the Tableau publish
  path.
- **107 bundled framework catalogs** across four redistribution tiers
  (updates **L4**'s "82 frameworks" count).
- **Release + CI hardening (v0.10.13–v0.10.17)** — a distroless
  **Docker Hardened Images** runtime base (v0.10.16), **air-gapped DSSE /
  in-toto signing** (cryptography-native Ed25519 / RSA-PSS, v0.10.16),
  **PEP 770 per-wheel SBOMs**, a merge-queue PR flow with 21 required
  checks, and self-guarding CI sentinels (post-publish rescan, base-image
  freshness, workflow-liveness, dependency-ceiling watch) further harden
  the build + release path beyond the six shipped release credentials.
  **v0.10.17** closes the line with a publish-safe release **preflight
  dry-run** (a `workflow_dispatch` that runs the full build/validate path
  yet is structurally unable to publish), **`v*`-tag-only PyPI/GHCR
  deployment environments with required-reviewer approval** (a
  platform-enforced two-step deploy gate exercised on every release), a
  **shell-free distroless demo image**, and a **CodSpeed** perf-regression
  gate; two real audit-logger defects (CWE-117 log injection, CWE-312
  cleartext credential) were also fixed, advancing **SI-2** flaw
  remediation.

The v0.7.0 BLOCKER-complete, enterprise-ready classification holds; the
v0.8.x–v0.10.x line extends it across breadth (collectors, consoles,
federal surface), supply-chain depth (all six credentials + continuous
fuzzing + a hardened release path), and product-layer anti-tamper (WORM
evidence lineage).

## BLOCKER items

| # | Item | v0.7.0 status |
|---|---|---|
| B1 | Evidence integrity: SHA-256 digest + cryptographic signature on every finding | ✅ GPG (v0.7.0 initial) + Sigstore/Rekor (v0.7.0 enterprise) |
| B2 | RFC 3339 UTC timestamps on every finding | ✅ `CollectionContext.collected_at` + NIST AU-3 content |
| B3 | No bare `except` in evidence-generation code | ✅ Typed catches + structured log emission in AWS + GitHub collectors. **v0.7.1**: extended to AI features (`risk_statements/`, `explain/`) via the typed `EvidentiaAIError` hierarchy in `evidentia_ai.exceptions` (closes the v0.7.0 HIGH carry-over). |
| B4 | No floating dependencies in lock file | ✅ `pyproject.toml` uses pinned minors; `uv.lock` committed |
| B5 | Completeness attestation per collection run | ✅ `CollectionManifest` with `empty_categories` + `is_complete` + per-resource-type `CoverageCount` |
| B6 | Air-gapped signed evidence path | ✅ GPG works in air-gap; Sigstore refuses and routes operators to GPG |
| B7 | CI enforces OSCAL schema validation | ✅ `compliance-trestle>=4.0` round-trip in `tests/unit/test_oscal/test_trestle_conformance.py`; covers `Extra.forbid` unknown-field detection that NIST's JSON Schema doesn't catch |
| B8 | No sensitive data in logs | ✅ Regex-based secret scrubber in `evidentia_core.audit.logger._scrub` |
| B9 | NIST-approved crypto algorithms | ✅ SHA-256, Ed25519 (via Sigstore), GPG RSA-2048+ |
| B10 | Bounded retry + exponential backoff | ✅ `@with_retry` in AWS + GitHub + Dependabot + Access Analyzer collectors. **v0.7.1**: extended to AI features via `build_retrying`/`build_async_retrying` in `risk_statements/` and `explain/` (sync + async) against the shared `LLM_TRANSIENT_EXCEPTIONS` set (LiteLLM `RateLimitError`/`APIConnectionError`/`Timeout`/`InternalServerError`/`ServiceUnavailableError`/`BadGatewayError`). |

## HIGH items

| # | Item | v0.7.0 status |
|---|---|---|
| H1 | Test coverage ≥ 80% line, ≥ 70% branch | ✅ 862 tests passing; coverage documented in CI |
| H2 | SLSA L2+ reproducible builds + SBOM | ✅ CycloneDX SBOM on release (v0.7.0 Commit 7). *Later: signed SLSA build provenance since v0.7.3, at Build Level 2; Evidentia does not claim Level 3.* |
| H3 | OSCAL Assessment Results output | ✅ `gap_report_to_oscal_ar` ships since v0.2; v0.7.0 adds back-matter resources with digests |
| H4 | RFC 3161 timestamp authority or Sigstore/Rekor | ✅ Sigstore/Rekor integrated (v0.7.0) |
| H5 | Collector metadata on every finding | ✅ `CollectionContext` (collector_id, collector_version, run_id, credential_identity, source_system_id, filter_applied, pagination_context) |
| H6 | No silent failures; structured logs for every error | ✅ Typed catches + `evidentia.collect.failed` ECS events |
| H7 | Supply-chain security: signed releases + SBOM + Trusted Publisher | ⚠️ SBOM done (v0.7.0); PyPI Trusted Publisher OIDC planned for post-v0.7.0 (operator-blocking on PyPI UI clicks for 12 packages) |
| H8 | Immutable evidence storage + audit trail | ⚠️ Operator responsibility; docs recommend S3 + MFA Delete / git-backed stores |
| H9 | Machine-readable structured logging | ✅ ECS 8.11 + NIST AU-3 + OpenTelemetry via `--json-logs` |
| H10 | Pagination continuation tokens in evidence | ✅ `PaginationContext` on `CollectionContext` + Dependabot collector 100-page safety cap |
| H11 | Atomic collection transactions | ✅ Manifest marks partial runs `is_complete=False` with `incomplete_reason`; findings always carry run_id so partial runs are identifiable |
| H12 | Configuration change audit trail | ✅ `evidentia.config.*` events |
| H13 | Anti-tamper evidence store | ⚠️ Operator responsibility; docs guidance in `docs/evidence-integrity.md` (planned) |
| H14 | Documentation: collection method, limitations, scope | ✅ Every collector has docstring covering scope + blind-spot disclosures (Access Analyzer ships 5 explicit blind-spot entries) |
| H15 | SECURITY.md + responsible disclosure | ⚠️ Present; last-updated stamp to be refreshed at release |

## MEDIUM items

| # | Item | v0.7.0 status |
|---|---|---|
| M1 | Mutation testing ≥ 65% | ❌ Not run in CI at v0.7.0. *Later: v0.8.2 added a weekly run (`mutmut.yml`), but mutmut crashed at its start and the workflow hid that, so no run tested a mutant until the repair on 2026-12-28. The first real result, measured locally that day for two modules: a score of 66.8% ([details](mutation-testing.md)). The 65% are not enforced.* |
| M2 | Air-gapped deployment mode | ✅ `--offline` flag refuses network egress; GPG signing works offline |
| M3 | Multi-cloud + SaaS support | ⚠️ AWS + GitHub at v0.7.0. *Later: grown to 19 credentialed collectors (adds Okta, Google Workspace, Entra ID / Microsoft 365, storage retention, enterprise retention, incident clocks, 5 SQL adapters, Databricks, Snowflake, Vanta, Drata, BitSight, SecurityScorecard); Azure, GCP remain roadmap.* |
| M4 | Performance benchmarks | ⚠️ Not documented; ad-hoc testing on 10k-resource sample |
| M5 | Dry-run mode | ✅ `dry_run=True` kwarg on all collectors; `--dry-run` CLI flag |
| M6 | Custom OSCAL finding fields | ✅ `back-matter.resources[].props[]` with Evidentia-namespaced prop extensions |
| M7 | run_id + idempotency | ✅ ULID run_id on every collection; findings carry it |
| M8 | Prometheus metrics | ❌ Not currently exposed; planned for v0.8 |
| M9 | Public roadmap + regular releases | ✅ `docs/ROADMAP.md`; monthly release cadence |
| M10 | Backward compatibility + deprecation policy | ✅ semver + `control_ids` kwarg still accepted; `legacy-pre-v0.7.0` CollectionContext marker for un-upgraded code |

## LOW items

| # | Item | v0.7.0 status |
|---|---|---|
| L1 | Container image (Docker Hub / ECR / ghcr) | ✅ Published since v0.7.5, with a cosign keyless signature and a SLSA build provenance attestation for the digest of each image. The address is `ghcr.io/polycentric-labs/evidentia`. The images of v0.7.5 to v0.9.0 are signed too, but they are at [an older address](verification.md#images-from-v075-to-v090) that gets no updates. [`verification.md`](verification.md) has the full commands to check the signature (`cosign verify`) and the provenance (`gh attestation verify`). A CI smoke test builds the image on every pull request that changes the repo-root `Dockerfile` (`.github/workflows/container-build.yml`), so a problem shows up before a release. |
| L2 | SLA documentation | ❌ Not currently documented |
| L3 | Terraform / CloudFormation templates | ❌ Not currently provided |
| L4 | Pre-built compliance profile library | ⚠️ 82 frameworks at v0.7.0; not in OSCAL Profile format. *Later: 107 bundled catalogs, still not OSCAL Profiles.* |
| L5 | Evidence diff / comparison tool | ⚠️ `evidentia gap diff` exists for gap reports; not for evidence-level diff |

## Scoring

Using the enterprise-grade scoring rubric:

- **BLOCKER**: **10/10** ✅ (all closed for v0.7.0)
- **HIGH**: 12/15 ✅; 3 with documented remediation plan (H7 OIDC + PEP 740 attestations also closing in v0.7.0)
- **MEDIUM**: 6/10 ✅; 4 deferred
- **LOW**: 2/5 ✅ (L1 closed in v0.7.5)

> Static-analysis findings that have been knowingly accepted instead
> of fixed (e.g., CodeQL false positives on the `validate_within`
> sanitizer, OpenSSF Scorecard `Token-Permissions` accepts on
> release-write permissions) are documented per-finding in
> [`docs/enterprise-grade-accepted-findings.md`](enterprise-grade-accepted-findings.md).
>
> Performance benchmark numbers (gap-analysis throughput, catalog
> load, UI bundle size, test-suite runtime) with hardware baselines
> + reproducibility recipe live at
> [`docs/benchmarks.md`](benchmarks.md). Closes M4. Updated each
> release as the surface stabilizes.
>
> Public threat model — external input surfaces, sanitization
> layers, and acknowledged gaps — lives at
> [`docs/threat-model.md`](threat-model.md). Reviewed each release;
> full deep-pass walk on every minor + quarterly cadence. Satisfies
> pre-release-review v4 G5 (threat-model existence gate) for the
> v0.8.0 minor.

**v0.7.0 classification: Enterprise-ready, BLOCKER-complete (L3 on
the research's capability-maturity scale).** This is the first
fully-featured enterprise GRC release with all 10 BLOCKER items
satisfied. Operators evaluating Evidentia against competitive
commercial tools (Vanta, Drata, Secureframe) should see technical
parity on audit-integrity, supply-chain transparency, and scope.

The supply-chain hardening narrative is end-to-end:
- **Build provenance**: GitHub Actions workflow with OIDC identity
- **Signed publish**: PyPI Trusted Publisher (OIDC, no long-lived tokens)
- **Per-artifact attestations**: PEP 740 Sigstore attestations on every wheel + sdist, logged to Rekor
- **Container image provenance**: ghcr.io publish with cosign keyless signing + `actions/attest-build-provenance` SLSA build provenance against the image digest (v0.7.5+); independent verification with the commands in [`verification.md`](verification.md): `cosign verify` for the signature (Fulcio identity binding) and `gh attestation verify` for the provenance (SLSA predicate)
- **Software bill of materials**: CycloneDX SBOM attached to every GitHub Release
- **Schema conformance**: `compliance-trestle` round-trip in CI
- **Evidence integrity**: SHA-256 digests + GPG signatures (air-gap) or Sigstore bundles (online) on every AR

## Adoption path

A regulated company evaluating Evidentia for production evidence use
should follow this sequence:

1. **Install with the Sigstore extra**: `pip install 'evidentia-core[sigstore]'`.
2. **Configure air-gap posture** if applicable: set `--offline`
   globally; validate with `evidentia doctor --check-air-gap`.
3. **Pin a single OIDC identity** for Sigstore signing (GitHub
   Actions workflow token, workload identity, or explicit token).
4. **Enable `--json-logs`** and route to your SIEM.
5. **Bind** `evidentia collect` runs to a GRC-scoped IAM role
   (AWS) or fine-grained PAT (GitHub) — principle of least privilege.
6. **Run the baseline collection** and verify every finding carries
   a real (not `legacy-pre-v0.7.0`) `CollectionContext`.
7. **Verify the signed AR** end-to-end with `evidentia oscal verify
   --require-signature` before submitting to auditors.
