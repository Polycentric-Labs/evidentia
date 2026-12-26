# FedRAMP CR26 KSI Emission (`evidentia conmon ksi`)

> Status: **v0.11 Wave 2; `fedRampRequirements` block added in v0.12**.
> Emits a FedRAMP CR26 **Security Decision Record (SDR)** as a
> schema-validated JSON document — the `keySecurityIndicators` block
> (v0.11) and the `fedRampRequirements` block (v0.12) — as the third
> `conmon` output mode alongside the rich tables and `--json`.

Under the FedRAMP Consolidated Rules for 2026 (CR26), the Security
Decision Record replaces the traditional System Security Plan, and
providers MUST supply it in both human-readable and JSON forms
(rule `SDR-CSO-FRR`), including per-KSI summaries of measures,
persistence cycles, verification, and validation (`SDR-CSX-KSI`) and
version/date/source metadata (`SDR-CSO-MTD`). This is in force for 20x
certifications since 2026-07-04.

Your certification class decides how many of the 46 Key Security
Indicators you have to address:

| Class | Required (MUST) | Optional (MAY) |
|---|---|---|
| A | 3 (`KSI-CMT-LMC`, `KSI-CNA-RNT`, `KSI-SVC-SIN`) | 43, of which any five are required too (`FRC-CLA-KSI`) |
| B | 40 | 6 (`KSI-CNA-EIS`, `KSI-MLA-ALA`, `KSI-MLA-EVC`, `KSI-SVC-PRR`, `KSI-SVC-RUD`, `KSI-SVC-VCM`) |
| C | 46 | 0 |
| D | 46 | 0 |

In the KSI catalog, the guidance for each indicator starts with its force
for each class. `FRC-CSX-MAS` is a separate recommendation (SHOULD) for
Classes B, C and D: apply all of the indicators to every part of the
offering that is inside the Minimum Assessment Scope. It does not change
the counts above.

Evidentia assembles, validates, and reports — the compliance statements
are the operator's own. It never invents prose.

> **v0.12 note on rule-completeness.** `SDR-CSO-FRR` is a MUST: the SDR
> has to carry an explanation *for each applicable FedRAMP rule* and, for
> Classes B, C and D, verification and validation too. Through v0.11.x
> the emitter wrote `fedRampRequirements: []`, which satisfies the
> *schema* (the array is required, its contents are not) but not the
> *rule*. v0.12 adds the `requirements` block below so the SDR can carry
> them, with IDs checked against a new `fedramp-frr-2026` catalog and
> coverage reported. Older status files still load and emit `[]`; the
> coverage line is what tells you the document is not yet complete.

## Quick start

```bash
evidentia conmon ksi \
  --status-file ksi-status.yaml \
  --state-file conmon-state.yaml \
  --out sdr.json
```

Output: a Security Decision Record JSON document, validated offline
against the vendored
`fedramp-security-decision-record-schema-2026-06-24.json` before it is
written (invalid output is a hard failure, never a file), plus two
coverage summaries on the console: KSI (against `fedramp-ksi-2026`; the
table above says which indicators your class requires) and FRR (against
`fedramp-frr-2026`, `SDR-CSO-FRR` MUST).

## The status file

`--status-file` is operator-authored YAML
(`evidentia_core.models.fedramp_ksi.KsiStatusDocument`):

```yaml
certification_package_overview_uri: "https://provider.example/fedramp/cpo.json"
document_version: "1.0.0"          # SDR-CSO-MTD
source: "GRC team"                 # SDR-CSO-MTD
indicators:
  KSI-CED-RAT:
    status: Implemented            # optional; Implemented / Partially Implemented / Not Implemented
    implementation:                # >= 1 required; Markdown allowed
      - "Quarterly all-hands security training; role-specific tracks for engineering."
    validation:
      - "Completion dashboards reviewed monthly."
    assessment:
      - "Independent assessor sampled Q2 completion records."
    tests:
      - "test-training-coverage"
    evidence:
      - evidence_type: Report      # Log / Report / Screenshot / Configuration / Policy / Procedure / Audit Record
        description: "Q2 training completion report"
        location: "https://provider.example/evidence/q2-training.pdf"
        last_updated: 2026-07-01
    persistence_cycles:            # SDR-CSX-KSI persistence-cycle statements
      - cadence_slug: nist-800-53-rev5-ca7
requirements:                      # v0.12 — SDR-CSO-FRR (MUST); optional key, but an SDR
  SDR-CSO-FRR:                     #   without it is schema-valid and rule-incomplete
    status: Implemented            # optional; same vocabulary as KSI status
    # implementation, >= 1 required: how the rule is implemented or, if it is not,
    # the reason and the resulting risk to customers.
    # A partial implementation needs both.
    implementation:
      - "SDR emitted via `evidentia conmon ksi`; human-readable rendering via the console."
    validation:
      - "Schema round-trip on every emit."
    assessment:
      - "3PAO reviewed the emit pipeline 2026-08."
```

- **Indicator IDs** are checked against the bundled `fedramp-ksi-2026`
  catalog (10 families / 46 indicators, generated verbatim from
  FedRAMP's consolidated-rules dataset). Unknown IDs are hard errors
  (exit 2). Indicators you have not addressed yet are reported as
  coverage, not errors.
- **Requirement IDs** (`requirements:` keys) are checked against the
  bundled `fedramp-frr-2026` catalog: the 177 CR26 rules whose upstream
  `affects` names Providers, across 15 families, generated verbatim from
  the same consolidated-rules dataset. Rules addressed to FedRAMP itself,
  assessors, or agencies are deliberately excluded — an SDR is the
  provider's record. Each entry's guidance gives the rule's force (MUST /
  SHOULD / MAY) and the certification types, paths and classes it applies
  to, for example "Applies to FedRAMP 20x authorizations: Program path,
  Class A." Upstream's notes and warnings are there too. Run
  `evidentia catalog show fedramp-frr-2026 --control <ID>` to read one.
  Other upstream fields are left out, mainly control lists, impact ratings,
  deadlines, examples and the artifacts a rule asks for; read those in the
  dataset itself. Unknown IDs are hard errors (exit 2); unaddressed rules
  are reported as coverage.
- **Coverage counts the whole catalog**, for KSIs and requirements alike.
  It does not know your certification class, so a rule that does not apply
  to you, or an indicator that is optional for your class, still shows as
  not yet addressed.
- **`persistence_cycles`** references the same CONMON cadence calendar
  as the rest of `evidentia conmon` (see the
  [CONMON runbook](conmon-runbook.md)). With `--state-file` (the same
  YAML `conmon check` reads), the rendered cycle statements include
  last-completed and next-due dates.
- **`--last-updated`** pins the SDR metadata timestamp for
  deterministic snapshots; it defaults to now (UTC).
- **Status files from an earlier release** keep loading. If FedRAMP has
  removed a rule that your file addresses, the command names it in a
  warning. Your statements still go into the SDR, and the coverage count
  ignores them. A renamed `cadence_slug` works until the release that the
  [deprecation calendar](deprecation-calendar.md) gives for its removal.

## Where the schemas and catalog come from (provenance)

| Artifact | Source | Pin |
|---|---|---|
| SDR + common-definitions schemas | [`FedRAMP/schemas`](https://github.com/FedRAMP/schemas) (CR26, draft) | vendored under `evidentia_core/fedramp/schemas/` |
| Significant Change Notification schema (validates `SCRForm.to_scn_document()` output) | [`FedRAMP/schemas`](https://github.com/FedRAMP/schemas) (CR26, draft) | vendored under `evidentia_core/fedramp/schemas/`; `evidentia_core.fedramp.validate_scn_document` |
| `fedramp-ksi-2026` catalog + KSI→800-53 crosswalk | [`FedRAMP/rules`](https://github.com/FedRAMP/rules) `fedramp-consolidated-rules.json` | generated by `scripts/catalogs/gen_fedramp_ksi.py` |
| `fedramp-frr-2026` catalog (provider-facing rules) | same dataset, `FRR` section | generated by `scripts/catalogs/gen_fedramp_frr.py` (reuses the KSI generator's fetch + sha256 check) |
| `fedramp-rev5-{low,moderate,high,li-saas}` baseline membership | [`OSCAL-Foundation/fedramp-resources`](https://github.com/OSCAL-Foundation/fedramp-resources) `baselines/rev5/json` (the FedRAMP PMO OSCAL profiles) | `scripts/catalogs/upstream/fedramp-rev5-baselines.json`, produced and checked by `scripts/catalogs/build_fedramp_baselines.py` |

Exact commits, blob SHAs, and sha256 hashes live in
`evidentia_core/fedramp/schemas/UPSTREAM.json`; the baseline profiles'
sha256 and blob SHAs sit in the membership file's `provenance.files`.
All three vendored schemas are byte-identical to upstream (verifiable by `git hash-object` against
the recorded `blob_sha`): the cross-document `$ref` fragment fix that
Evidentia carried as a local delta from 2026-07-18 was merged upstream
on 2026-08-11 (FedRAMP/schemas issue #11 → PR #15) and the v0.12
re-vendor retired the delta. Validation is fully offline — air-gapped
installs validate identically.

Both upstream repos are **2026 Public Preview drafts** that change
frequently. The weekly `fedramp-schema-watch` sentinel
(Wednesdays 09:17 UTC) compares live upstream against the pins: minor
drift opens/updates a tracking issue; a KSI content change, a MAJOR
`$schemaVersion` bump, or a new dated ruleset (CR27) also turns the
sentinel run red until the pins are deliberately re-verified. The same
run probes the four Rev 5 baseline profiles at the republisher: a
profile that disappears, or whose extracted membership no longer matches
the vendored file, is MAJOR; metadata-only churn is a NOTICE that asks
for a re-run of the extractor at the next deliberate re-sync.

## Exit codes

| Code | Meaning |
|---|---|
| 0 | Document written, schema-valid |
| 1 | Bad `--last-updated`, or (defensive) emitted document failed schema validation |
| 2 | Invalid status file, unknown KSI ID, or unknown cadence slug |

## Not OSCAL — deliberately

Nothing in the active CR26 stack pins an OSCAL version; KSI submission
is plain JSON per the CR26 schemas. Evidentia's OSCAL surfaces (POA&M,
assessment results, traceability, catalogs) are unaffected and remain
on OSCAL 1.2.1 per the v0.11 Wave 1 verdict
([plan](releases/plans/v0.11-plan.md)).
