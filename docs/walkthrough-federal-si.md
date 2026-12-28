# Federal-SI walk-through

> Operator persona: federal Systems Integrator (SI) procurement
> officer at a CSP candidate. Walks the operator through a realistic
> compliance + AI-governance workflow against synthetic fixtures in
> `tests/data/walkthrough-federal-si/`.
>
> Deferred since v0.9.0 §31.A. v0.9.4 P3.1 shipped the synthetic data
> + the initial recipe. v0.9.5 P2.1 added AI-persona validation +
> v0.9.5 P2.2 added the POA&M → OSCAL emit step; refreshed for the
> v0.11 federal wave (M-25-21 practice tracking, M-25-22 acquisition
> lifecycle, CR26 SDR/KSI emission — see "What's new at v0.11" below).
> Smoke-tested by `tests/integration/test_walkthrough_federal_si.py`.

## Trustworthiness of Evidentia itself (read first)

Before sliding Evidentia into a federal authorization boundary,
verify the tool meets software-supply-chain expectations under EO
14028 (as amended by OMB M-26-05, January 2026, which rescinded the
M-22-18 / M-23-16 self-attestation-form regime in favor of
risk-based agency discretion) + the CISA Secure by Design Pledge +
NIST SP 800-218 SSDF practice PS.3.1 (cryptographic verification of
integrity):

```bash
# 1. PyPI PEP 740 attestations (signed by GitHub Actions OIDC
#    identity `https://github.com/Polycentric-Labs/evidentia`).
#    Substitute the release you are authorizing for X.Y.Z:
pypi-attestations verify pypi \
  --repository https://github.com/Polycentric-Labs/evidentia \
  "pypi:evidentia-X.Y.Z-py3-none-any.whl"

# 2. Container image signature (cosign keyless OIDC; cosign 3.1.6 or
#    newer). The JSON must contain
#    "type":"cosign container image signature":
cosign verify ghcr.io/polycentric-labs/evidentia:vX.Y.Z \
  --new-bundle-format=false \
  --certificate-identity 'https://github.com/Polycentric-Labs/evidentia/.github/workflows/release.yml@refs/tags/vX.Y.Z' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com

#    SLSA Provenance v1 for the same image, a separate check:
gh attestation verify oci://ghcr.io/polycentric-labs/evidentia:vX.Y.Z \
  -R Polycentric-Labs/evidentia

# 3. CycloneDX SBOM attached to the GitHub Release (ingestible by
#    your SBOM aggregator: Dependency-Track / Trivy / etc.).
```

If cosign prints the type `https://slsa.dev/provenance/v1`, it checked the
provenance and not the signature. The [verification guide](verification.md)
explains why.

All three artifacts serve the FedRAMP machine-readable direction
(NTC-0009, published March 25 2026: comprehensive machine-readable
authorization packages by **Nov 1 2027** for Class D / High-impact
CSPs — the original RFC-0024 Sept 30 2026 deadline was superseded +
scope was narrowed; agencies may still request SBOMs under
M-26-05's risk-based posture). The companion **FedRAMP CR26** consolidated
rules (public preview May 4 2026; launched June 25 2026 with the
SDR rules in force for 20x since July 4 2026; mandatory Jan 1 2027) replace the patchwork of post-FedRAMP-
Authorization-Act memos with a declarative-rule format published
in GitHub/FedRAMP/rules. Classes A/B/C only need "semi-structured
text-based" data; Class D needs comprehensive machine-readable.
If the verify steps fail, file a supply-chain incident
ticket against the repo — that's a stop-ship.

## Why this walk-through exists

The federal-SI buyer persona is a compliance-engineering manager
responsible for the **monthly POA&M heartbeat** of one or more
authorization packages. Three downstream consumers depend on the
artifacts this persona produces:

1. **3PAO assessor** (Coalfire / Schellman / A-LIGN / etc.) — ingests
   OSCAL POA&M + assessment-result deltas at annual assessment.
2. **Agency AO (authorizing official)** — reviews POA&M status +
   residual-risk justifications before re-authorization signature.
3. **FedRAMP PMO / DoD CCSP** — ingests machine-readable
   authorization packages per RFC-0024 (Class D / High-impact:
   Nov 1 2027 comprehensive machine-readable deadline per NOTICE-0009 March 25
   2026; superseded the original Sept 30 2026 program-wide
   deadline); grades against the FedRAMP POA&M Template Completion
   Guide v3.0.

The persona has TWO surfaces that overlap heavily for an SI
shipping AI-powered systems into regulated environments:

1. **Continuous compliance** for the SI's own SaaS / cloud
   infrastructure under FedRAMP Continuous Monitoring (CA-7 policy
   + RA-5 / CA-7(4) operational scans + IR-5 incident tracking).
   The FedRAMP PMO grades on weighted-CVSS open-POA&M-line counts
   against remediation SLAs: 30 days HIGH / 90 days MODERATE / 180
   days LOW. *Internal* health dashboards aside, this is the
   metric that matters at the AO desk.
2. **AI-governance attestation** for AI/ML systems the SI deploys
   to support federal contracts. The PRIMARY federal lens is
   **OMB M-25-21** (the single "high-impact AI" determination that
   replaced M-24-10's Rights-Impacting / Safety-Impacting / Neither
   categorization on 2025-04-03) plus **NIST AI RMF 1.0** (Govern /
   Map / Measure / Manage functions). EU AI Act tier classification
   is SECONDARY — useful when the same AI system also serves EU
   customers, but not the headline lens at a federal AO desk.

Both surfaces have hard deadlines (monthly POA&M attestation;
NIST AI RMF / AI Executive Order obligations on federal AI use
cases; **FedRAMP CR26 live since June 25 2026 / mandatory Jan 1
2027** — the most consequential FedRAMP structural change in a
decade; **FedRAMP RFC-0024 machine-readable Class D / High-impact
authorization packages: Nov 1 2027** per NOTICE-0009 March 25
2026 — the original Sept 30 2026 deadline was superseded + scope
narrowed; **CMMC Phase 2** (planned Nov 10 2026) suspended since
July 13 2026 by DoD CIO memo, Phase 1 self-assessments still
required in DoD solicitations;
**EU AI Act Article 50** transparency Aug 2 2026 + watermarking
Dec 2 2026 + Annex III high-risk **deferred to Dec 2 2027** per
the May 7 2026 Omnibus political agreement, NOT Aug 2 2026; **PCAOB
QC 1000 / AS 2901** Dec 15 2026).

The walk-through demonstrates Evidentia's end-to-end coverage of
the SI's typical day-to-day in 8 steps. Each step has expected
output documented so an operator can spot a regression without
needing to know the internal data model. The persona's perspective
is captured at the end ("What this walks-through validates" +
"Known limitations" sections).

## Pre-requisites

```bash
pip install evidentia
# Optional: containerized for FedRAMP-High air-gap compatibility
# (substitute the release you are authorizing for vX.Y.Z)
docker pull ghcr.io/polycentric-labs/evidentia:vX.Y.Z
```

## Step 1 — Confirm catalogs

```bash
evidentia catalog list | grep -E "(nist|fedramp|nist-ai-rmf|eu-ai-act)"
```

**Expected**: at minimum the bundled NIST 800-53 Rev 5 catalog with
its Low, Moderate and High baselines, the FedRAMP Rev 5 baselines
(156, 323 and 410 controls for Low, Moderate and High), the CR26
`fedramp-ksi-2026` KSI catalog, NIST AI RMF 1.0, and the EU AI Act
article summaries. Evidentia ships 107 framework catalogs by
default; this filter narrows to the ones the SI workflow
exercises.

NIST 800-53 **Rev 5** is current as of mid-2026; **Rev 6** is
still in NIST's IPD/FPD pipeline (not bundled). FedRAMP Rev 5
baselines are the operative target for new authorizations and
the **Nov 1 2027 RFC-0024 machine-readable deadline for Class D /
High-impact CSPs** per NOTICE-0009 March 25 2026 (the original
Sept 30 2026 program-wide deadline was superseded + scope was
narrowed; Classes A/B/C only need semi-structured text-based data).

## Step 2 — Run CONMON cycle check

```bash
evidentia conmon check \
  --state-file tests/data/walkthrough-federal-si/state.yaml \
  --today 2026-05-18
```

**Expected**: 1 OVERDUE cadence, 1 DUE_SOON cadence, 5 CURRENT
cadences against the mixed-state fixture. Because one cadence is
overdue, the command exits with code 3.

Federal-SI persona note: NIST 800-53 **CA-7** is the policy
umbrella ("the Continuous Monitoring strategy document exists and
is reviewed"), not a monthly operational task. What's actually
scanned monthly is the family of operational controls (RA-5
vulnerability scanning, CA-7(4) authenticated scans, IR-5
incident tracking). The walk-through state file treats CA-7 as a
cadence for demo simplicity; production deployments track
operational-scan dates against POA&M remediation windows, not
against the policy-control review cadence.

If you have a daemon running, run instead:

```bash
evidentia conmon watch \
  --state-file tests/data/walkthrough-federal-si/state.yaml \
  --poll-interval 60 \
  --window-days 14 \
  --status-file /tmp/conmon-daemon.status.json \
  --history-file /tmp/conmon-daemon.history.jsonl \
  --state-lock
```

— with the v0.9.4 `--state-lock` flag for safe concurrent
`mark-completed` invocations, `--status-file` for the v0.9.4 P2.1
companion `GET /api/conmon/daemon-status` health-check endpoint,
and the v0.9.5 P2.3 `--history-file` for the
`GET /api/conmon/daemon-history` flap-detection endpoint.

> **CLI flag naming note**: `conmon check` historically used
> `--last-completed-file`; v0.9.6 normalized every conmon verb to
> `--state-file`. The legacy flag still works but is deprecated
> (removal targeted at v1.0.0 per
> [`deprecation-calendar.md`](deprecation-calendar.md)).

## Step 3 — Compute framework health

```bash
evidentia conmon health \
  --state-file tests/data/walkthrough-federal-si/state.yaml \
  --today 2026-05-18 \
  --window-days 14 \
  --json
```

**Expected JSON shape**: per-framework attention-bucket counts +
overall health score. With the fixture, expect ~`0.857` overall
(6 of 7 not-overdue / 7 total) and exit code 3, for the same overdue
cadence.

Federal-SI persona note: the `overall_health_score: 0.857` is an
**internal operator dashboard metric** suitable for a SIEM /
Grafana view of the SI's own ConMon program. It is **NOT** the
metric submitted to the FedRAMP PMO at monthly POA&M cadence.
PMO submissions are graded on weighted-CVSS open-POA&M-line
counts against remediation SLA (30 / 90 / 180 days for HIGH /
MODERATE / LOW). Operators wanting the PMO-grade view emit OSCAL
POA&M (Step 8 below) rather than reading the health score.

## Step 4 — Classify AI systems

**Primary lens (federal)**: under **OMB M-25-21** (April 3, 2025 —
which rescinded and replaced OMB M-24-10), an AI use case is either
**high-impact AI** or not. The old M-24-10 Rights-Impacting /
Safety-Impacting / Neither split is collapsed into the single
high-impact category. NIST AI RMF 1.0 provides the Govern / Map /
Measure / Manage functions structure. Evidentia surfaces the
high-impact determination as a first-class field (set via
`ai-gov set-high-impact` in Step 5), and carries the EU AI Act tier
classifier as a *secondary* lens — useful for SIs whose AI systems
also serve EU customers, and as a proxy for the "how risky is this
AI?" question that NIST AI RMF asks via its Map function. (The
legacy M-24-10 `set-omb-impact` verb is retained for inventories
that pre-date the migration.)

```bash
# High-risk system (employment domain, Annex III — proxy for
# OMB M-25-21 high-impact AI, since employment decisions affect
# access to an essential service for natural persons)
evidentia ai-gov classify \
  --descriptor tests/data/walkthrough-federal-si/ai-systems.yaml \
  --json

# Compare against minimal-risk system
evidentia ai-gov classify \
  --descriptor tests/data/walkthrough-federal-si/ai-systems-low-risk.yaml \
  --json
```

**Expected**: first call returns `eu_ai_act_tier: "high"` (Annex
III employment domain + advisory decision role); second returns
`eu_ai_act_tier: "minimal"` (no Annex III; no natural-person
impact).

This is the classification call SIs make at procurement-evaluation
time when deciding which AI components a candidate vendor can
deploy into a federal environment. Federal procurement teams
typically pair this with the **OMB M-25-21 high-impact
determination** (recorded in Evidentia via `ai-gov set-high-impact`)
+ an **NIST AI RMF Profile** for the relevant agency mission.

## Step 5 — Register AI systems

```bash
EVIDENTIA_AI_REGISTRY_DIR=/tmp/walkthrough-federal-si-registry \
evidentia ai-gov register \
  --descriptor tests/data/walkthrough-federal-si/ai-systems.yaml \
  --provider acme-ai \
  --owner federal-si-hr-team \
  --deployment-status pilot
```

**Expected**: `Registered AI system: federal-si-resume-screener`
+ a UUID `system_id`. The registry-store sidecar `_idempotency.json`
also tracks any `X-Idempotency-Key` headers if the same call is
re-issued via the REST surface (v0.9.4 P1.3).

The classifier sets the EU AI Act tier. The M-25-21 determination
is yours to make, so record it on the new entry:

```bash
EVIDENTIA_AI_REGISTRY_DIR=/tmp/walkthrough-federal-si-registry \
evidentia ai-gov set-high-impact <system_id> \
  --determination high_impact \
  --basis essential_services_access \
  --rationale "Its scores influence who is hired"
```

**Expected**: `OMB M-25-21 high-impact classified
federal-si-resume-screener → high_impact (bases:
essential_services_access)`. The minimum practices under "What's new
at v0.11" below can only be recorded on an entry that has this
determination.

Federal-SI persona note: federal AI Use Case Inventory entries
(the M-25-21 inventory requirement carried forward from the
rescinded M-24-10 §5(a)) also carry **FIPS 199** impact tags
(Confidentiality / Integrity / Availability — Low / Moderate /
High), an **authorizing-official assignment**, an **ATO status
field**, and a link to the **System Security Plan (SSP)** the AI
system lives inside. Evidentia carries all of these as first-class
registry fields: the high-impact determination (`set-high-impact`),
FIPS 199 (`categorize-fips`), and the SSP / ATO references
(`update --ssp-reference`, plus the `ato_reference` model). Provider
/ owner / deployment-status round out the entry.

## Step 6 — List registered AI systems

```bash
EVIDENTIA_AI_REGISTRY_DIR=/tmp/walkthrough-federal-si-registry \
evidentia ai-gov list --tier high --json
```

**Expected**: array with one entry (the high-risk system just
registered) — confirms the tier filter works and the registry
persisted correctly.

## Step 7 — Lifecycle transitions

```bash
# Promote pilot → production after stakeholder review
EVIDENTIA_AI_REGISTRY_DIR=/tmp/walkthrough-federal-si-registry \
evidentia ai-gov update <system_id> --deployment-status production

# Retire after contract end (preserves history)
EVIDENTIA_AI_REGISTRY_DIR=/tmp/walkthrough-federal-si-registry \
evidentia ai-gov retire <system_id>
```

**Expected**: `Updated` then `Retired` messages. The entry stays
in the registry — `evidentia ai-gov show <system_id>` still
resolves with `deployment_status: "retired"`. Auditors
investigating a historical AI deployment can still trace
ownership + classification.

Federal-SI persona note: promoting a federal-AI system from
pilot → production *within* an authorization boundary typically
triggers a **FedRAMP Significant Change Request (SCR)** plus an
**AI Use Case Inventory update** (the inventory obligation carried
forward under OMB M-25-21). Evidentia's
`ai-gov update` fires the `AI_SYSTEM_UPDATED` lifecycle audit
event for downstream automation, but does **NOT** auto-emit the
SCR Form (the FedRAMP-PMO-required template). Operators produce
the SCR Form out-of-band and submit through their existing
authorization-package workflow.

## Step 8 — POA&M emit + OSCAL machine-readable (v0.9.5 P2.2)

For the federal-SI workflow, the **OSCAL POA&M** is the headline
artifact. The persona's monthly heartbeat is: run gap analysis →
emit POA&M items → format as OSCAL 1.2.1 plan-of-action-and-
milestones → submit to FedRAMP PMO via the RFC-0024-compliant
machine-readable channel.

> **Step 8 is operator-driven, not smoke-tested.** Steps 2-7 run in
> CI against the bundled fixtures; Step 8 needs the operator's own
> control-inventory export, so there is no `inventory.yaml` fixture
> in `tests/data/walkthrough-federal-si/`. Point `--inventory` at
> your real inventory (YAML / CSV / JSON) when you run it.

```bash
# 1. Gap-analyze the SI's inventory against the FedRAMP Moderate
#    baseline (substitute your own control-inventory export for the
#    illustrative path below — there is no bundled inventory fixture):
evidentia gap analyze \
  --inventory ./my-controls.yaml \
  --frameworks nist-800-53-rev5-moderate \
  --output /tmp/walkthrough-gap-report.json

# 2. Materialize POA&M items from the gap report (one POA&M line per
#    finding; CRITICAL + HIGH only by default, the FedRAMP POA&M
#    Template Completion Guide v3.0 auditor-default — pass --all to
#    materialize every severity). POA&M items persist to the
#    file-backed POA&M store:
evidentia poam create --from-gap-report /tmp/walkthrough-gap-report.json

# 3. Emit OSCAL 1.2.1 plan-of-action-and-milestones. This is a
#    LIBRARY function — gap_report_to_oscal_poam() in
#    evidentia_core.oscal.poam_exporter — with no dedicated CLI verb
#    in v0.10.6. It consumes the gap report directly:
python - <<'PY'
import json
from evidentia_core.models import GapAnalysisReport
from evidentia_core.oscal.poam_exporter import gap_report_to_oscal_poam

report = GapAnalysisReport.model_validate_json(
    open("/tmp/walkthrough-gap-report.json").read()
)
# Default severity_filter materializes CRITICAL + HIGH; pass your own
# predicate to widen. embed_back_matter=True adds SHA-256 integrity.
oscal = gap_report_to_oscal_poam(report)
with open("/tmp/walkthrough-poam.oscal.json", "w") as fh:
    json.dump(oscal, fh, indent=2)
PY

# 4. Verify the OSCAL document's digests (and any detached GPG /
#    Sigstore signatures) with the integrity verifier:
evidentia oscal verify /tmp/walkthrough-poam.oscal.json
```

**Expected**: a valid OSCAL plan-of-action-and-milestones JSON
document with SHA-256 back-matter integrity references to every
embedded POA&M record. This document is what the SI submits to the
3PAO at annual assessment and to the FedRAMP PMO at the monthly
POA&M cadence (OSCAL POA&M is the established Rev 5 machine-readable
package rail; NTC-0009's 2027-11-01 comprehensive machine-readable
requirement is format-agnostic).

Federal-SI persona note: the FedRAMP POA&M Template Completion
Guide v3.0 prescribes specific column semantics (Severity,
Detection Source, POA&M Items Open, Original Detection Date,
Risk Adjustment, Deviation Request, etc.) that Evidentia's
OSCAL emit preserves via OSCAL's prop+annotation mechanism. The
v3.0 template's MS Excel form remains the FedRAMP PMO ingest
channel; FedRAMP CR26 + NTC-0009 (Class D / High-impact: Nov 1
2027 comprehensive machine-readable) transitions the
PMO to machine-readable JSON. OSCAL 1.2.1 emit interoperates with
both. (Evidentia has emitted OSCAL 1.2.1 since v0.9.6, aligned with
the upstream compliance-trestle library.)

## What's new at v0.11 — the federal wave

Three v0.11 surfaces extend the workflow above; they are additive
(steps 1–8 are unchanged) and map directly onto this persona:

1. **M-25-21 minimum-practice tracking** (extends Steps 4 and 5). Once a
   system carries a high-impact determination (Step 5), record
   per-practice status for the memo's seven §4(b) minimum practices,
   including CAIO waiver objects with the annual re-certification and
   30-day OMB-report clocks:

   ```bash
   EVIDENTIA_AI_REGISTRY_DIR=/tmp/walkthrough-federal-si-registry \
   evidentia ai-gov set-practice <system_id> \
     --practice pre_deployment_testing --status implemented
   ```

2. **M-25-22 acquisition lifecycle** (extends Step 7 — this persona
   IS the procurement officer M-25-22 addresses). Track an AI
   acquisition through the memo's six §4 lifecycle phases
   (`identification_of_requirements` → `contract_closeout`), tied to
   the §4(a) initial high-impact determination:

   ```bash
   EVIDENTIA_AI_ACQUISITION_DIR=/tmp/walkthrough-federal-si-acq \
   evidentia ai-gov acquisition register "Resume-screener SaaS" \
     --solicitation-ref RFP-2026-001 \
     --likely-high-impact high_impact \
     --link-system <system_id>
   EVIDENTIA_AI_ACQUISITION_DIR=/tmp/walkthrough-federal-si-acq \
   evidentia ai-gov acquisition set-phase <acquisition_id> \
     --phase market_research_and_planning --status in_progress
   ```

3. **FedRAMP CR26 SDR / KSI emission** (extends Steps 2–3 for the
   20x path). Emit the Security Decision Record
   `keySecurityIndicators` block (10 families / 46 KSIs) conformant
   to the official 2026-06-24 schemas — the machine-readable
   companion to the OSCAL POA&M heartbeat in Step 8. Like Step 8,
   this is operator-driven: `--status-file` takes your own
   per-KSI status YAML (`KsiStatusDocument` schema):

   ```bash
   evidentia conmon ksi \
     --status-file ./my-ksi-status.yaml \
     --state-file tests/data/walkthrough-federal-si/state.yaml \
     --out /tmp/walkthrough-sdr-skeleton.json
   ```

   See [`fedramp-ksi.md`](fedramp-ksi.md) for the status-file
   schema, schema provenance, vendored-pin policy, and the weekly
   drift sentinel.

## What this walk-through validates

| Phase | Capability tested | Federal-SI consumer |
|---|---|---|
| 0 | Supply-chain trustworthiness (PEP 740 + cosign + SBOM) | Procurement officer self-attestation |
| 1 | Catalog discovery: 107 bundled frameworks load | All |
| 2 | CONMON cycle classification — overdue/due_soon bucketing | SI compliance ops; internal SIEM |
| 3 | Framework health scoring — JSON output for SIEM ingest | SI compliance ops only (NOT PMO-grade) |
| 4 | EU AI Act tier classification — Annex III + risk attributes | Procurement evaluation; pairs with OMB M-25-21 high-impact |
| 5 | AI registry persistence — file-backed atomic write | OMB M-25-21 AI Use Case Inventory |
| 6 | Registry query with tier filter | Inventory roll-ups |
| 7 | Lifecycle CLI verbs (v0.9.4 P2.3) — update + retire firing audit events | SI compliance ops; pairs with SCR Form out-of-band |
| 8 | POA&M emit + OSCAL 1.2.1 plan-of-action-and-milestones | 3PAO annual assessment; FedRAMP PMO monthly POA&M; RFC-0024 |

If any step diverges from "expected", file a bug ticket
with the actual output. The integration test
`tests/integration/test_walkthrough_federal_si.py` runs steps 2-7
in CI to catch regressions in the smoke surface. It also reads every
`ai-gov` command from this page and runs them in order. The full
end-to-end (including REST endpoints, daemon, and Step 8 OSCAL
emit) is operator-driven.

## Known limitations (be honest with your AO)

The walk-through was AI-persona-reviewed for v0.9.5 by a
simulated senior federal-SI procurement officer (see
`docs/walkthrough-validation-v0.9.5.md` for the validation
artifact). Limitations the persona surfaced and the v0.9.5 cycle
addressed:

- **EU AI Act-first framing**: the v0.9.4 doc led with EU AI Act
  tier classification, which is the wrong primary lens for a
  federal-SI persona. v0.9.5 reframed with OMB M-24-10 +
  NIST AI RMF as primary, EU AI Act as secondary (the primary lens
  subsequently migrated to M-25-21 at v0.10.12, reflected above).
- **CLI flag bug in Step 2**: v0.9.4 doc referenced
  `--state-file` for `conmon check` (which actually uses
  `--last-completed-file`). Fixed in v0.9.5.
- **No FedRAMP 20x / RFC-0024 framing**: the v0.9.4 doc didn't
  acknowledge the machine-readable deadline. v0.9.5 added Step 8
  (OSCAL POA&M emit) + RFC-0024 context. (Note: the RFC-0024
  deadline moved from Sept 30 2026 to Nov 1 2027 + scope narrowed
  to Class D / High-impact per NOTICE-0009 March 25 2026 —
  v0.9.5 Step 5.A refresh corrected the date references.)
- **CA-7-as-monthly-task framing**: clarified CA-7 is the policy
  umbrella, not an operational monthly check.
- **Health score conflation**: the 0.857 metric is internal
  dashboard, not PMO-grade. v0.9.5 added the explicit caveat.

Limitations still open (resolved items pruned — FIPS 199 became a
first-class registry field at v0.9.6 via `categorize-fips`; the
conmon flag naming was normalized to `--state-file` at v0.9.6):

- **SCR Form auto-emit**: Evidentia fires the lifecycle audit
  event but does not generate the FedRAMP-PMO SCR template.
  Operator produces SCR out-of-band.
- **Real federal-SI operator review**: the v0.9.5 validation was
  AI-persona-driven; a real domain-expert review remains the
  highest-value follow-up.

## See also

- `tests/data/walkthrough-federal-si/README.md` — fixture provenance
- `docs/walkthrough-validation-v0.9.5.md` — AI-persona validation report
- `docs/conmon-runbook.md` — CONMON operator workflows
- `docs/poam-runbook.md` — POA&M operator workflows
- `docs/conmon-daemon-deployment.md` — daemon deployment guide
- FedRAMP RFC-0024 — Machine-readable authorization packages
- OMB M-25-21 — Accelerating Federal Use of AI through Innovation,
  Governance, and Public Trust (2025-04-03; rescinded + replaced
  OMB M-24-10's rights/safety-impacting model with a single
  "high-impact AI" category)
- OMB M-25-22 — Driving Efficient Acquisition of Artificial
  Intelligence in Government (2025-04-03; replaced M-24-18; the six
  §4 lifecycle phases Evidentia's acquisition surface models)
- `docs/fedramp-ksi.md` — the CR26 SDR / KSI emitter (schema
  provenance + drift sentinel)
- NIST AI RMF 1.0 — AI risk management framework
- NIST SP 800-218 SSDF — Secure Software Development Framework
- CISA Secure by Design Pledge — voluntary commitment to
  software supply-chain hardening
