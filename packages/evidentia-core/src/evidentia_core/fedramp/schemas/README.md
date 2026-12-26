# Vendored FedRAMP CR26 JSON Schemas

These are the JSON Schemas (draft 2020-12) that `evidentia conmon ksi` validates
its emitted **Security Decision Record (SDR)** documents against, vendored from
[`FedRAMP/schemas`](https://github.com/FedRAMP/schemas) so validation works
offline / air-gapped. Exact upstream pins (commit, blob SHAs, sha256 hashes,
the `$schemaVersion` baseline for all 11 CR26 schemas) live in
[`UPSTREAM.json`](UPSTREAM.json) — that file is the single source of truth for
the `fedramp-schema-watch` drift sentinel and both catalog generators
(`scripts/catalogs/gen_fedramp_ksi.py` for the KSI catalog,
`scripts/catalogs/gen_fedramp_frr.py` for the provider-facing
Requirements catalog; the FRR generator reuses the KSI generator's fetch
and sha256 check so the two cannot disagree about the dataset). This
directory also holds the schema that `SCRForm.to_scn_document` (in
`evidentia_core.ai_governance.scr`) emits Significant Change Notification
(SCN-CSO-INF) documents against.

## Files

| File | Upstream fidelity |
|------|-------------------|
| `fedramp-security-decision-record-schema-2026-06-24.json` | Byte-identical to upstream (re-vendored 2026-12-25 at schema 1.1.2) |
| `fedramp-common-definitions-schema-2026-06-24.json` | Byte-identical to upstream (re-vendored 2026-11-30 at schema 0.4.2) |
| `fedramp-significant-change-notifications-schema-2026-06-24.json` | Byte-identical to upstream (re-vendored 2026-10-18 at schema 0.1.3) |

All three copies are verifiable against upstream by git blob SHA: `git
hash-object <file>` must equal the `blob_sha` recorded in `UPSTREAM.json`.

## History: the `$ref` local delta (2026-07-18 → 2026-08-21, now retired)

As published, every cross-document `$ref` in the CR26 schema set placed the
JSON Pointer in the URI **path** (`...json/$defs/x`) instead of the **fragment**
(`...json#/$defs/x`), so no conforming JSON Schema 2020-12 validator could
resolve them. Evidentia carried a single documented rewrite of that ref in the
vendored SDR schema from the 2026-07-18 re-vendor onward, so `conmon ksi`
could validate offline while the defect stood upstream.

Upstream fixed it on 2026-08-11 ([issue
#11](https://github.com/FedRAMP/schemas/issues/11) → [PR
#15](https://github.com/FedRAMP/schemas/pull/15), "Fix unresolvable
cross-schema $refs (path form → URI fragment)"). The 2026-08-21 re-vendor
picked up that commit, confirmed the upstream ref is now byte-for-byte what
the local delta had been, and retired the delta: the vendored SDR schema is
byte-identical to upstream again and `UPSTREAM.json` records `local_delta:
null` for both files. The `fedramp-schema-watch` sentinel surfaced the merge
exactly as designed.

## History: the 2026-09-06 re-vendor (SDR metadata modelled upstream)

Upstream issue #20 ("Add metadata fields to the SDR schema", per SDR-CSO-MTD)
landed on 2026-09-01 as SDR schema 1.1.0: an optional top-level `metadata`
object with required `version`, `lastUpdated` and `updateSource`. Evidentia's
emitter had carried a rule-required `metadata` block since v0.11 as a
schema-permitted additional property, with the third key spelled `source`. The
re-vendor renamed the emitted key to `updateSource` in the same change, so the
block validates under the new shape; the operator-facing status-file field is
still `source`. Common-definitions 0.3.0 (optional `painReductionEvents`, a
`Remediated` final disposition, a citation fix) does not touch the one `$ref`
the SDR schema takes from it. `FedRAMP/rules` did not move.

## Re-sync procedure

1. Fetch the current files from `FedRAMP/schemas@main` and the dataset from
   `FedRAMP/rules`, taking a release tag when one covers `main`. Note both
   commit SHAs.
2. Diff against these copies; review both changelogs and the
   `$schemaVersion` bumps.
3. Re-apply (or drop, per above) the `$ref` fragment fix; update the schemas
   and the `UPSTREAM.json` pins.
4. If the rules pin moved, run these in order, even when no KSI changed:
   `scripts/catalogs/gen_fedramp_ksi.py`,
   `scripts/catalogs/gen_fedramp_frr.py`, then
   `scripts/catalogs/regenerate_manifest.py`. Both catalogs come from the
   same dataset, and the sentinel hashes only its KSI section, so a change to
   the requirements alone shows up there as nothing more than a new dataset
   version.
5. If an indicator's force changed, update the class table in
   `docs/fedramp-ksi.md`. No script generates that page, but the tests in
   step 6 compare the table with the catalog. Add the changelog entry, then
   run `scripts/wiki/sync_reference.py` and `scripts/wiki/sync_mirrors.py`.
   They regenerate the wiki pages that show the catalog versions and the
   changelog.
6. Run the emitter round-trip tests (`tests/unit/test_fedramp/`) and the
   catalog tests (`tests/unit/test_catalogs/`), then
   `scripts/check_fedramp_upstream_drift.py`, which must report no drift.

The `2026-06-24` date in the filenames identifies the CR26 ruleset; upstream
policy (their README) is that a future ruleset (CR27) cuts NEW dated files and
leaves these frozen, so a new dated set appearing upstream is a MAJOR drift
signal, not an in-place edit.

When upstream removes a rule that a released `fedramp-frr-2026` had, add its
id to `REMOVED_FRR_IDS` in `evidentia_core/fedramp/ksi.py`. A status file that
still uses the id then loads with a warning instead of failing.

## History: the 2026-09-18 rules refresh

The rule dataset is pinned to `2026.09.13.02` at commit
`58487bda77d76d9ce334304ec2e779ece7cc7d54`. Regeneration retains all
46 KSI indicators and 180 provider requirements. The source removes generic
actor terms from cross-references, clarifies when reporting information applies
in `CCM-OCR-AVL`, and corrects repeated words in `IEC-CSO-OIR`. The FRR
generator continues to preserve its documented provider-facing projection.

A fresh upstream probe found no remaining rules, tracked-schema or baseline
drift. The three vendored schema files remain byte-identical to their pinned
upstream copies; this refresh changes the rules pin and generated catalogs.

## History: the 2026-10-18 re-sync (rules 2026.10.13.01, schemas at 0e836c0d)

The weekly sentinel reported MAJOR drift from 2026-09-30 (issue #375). This
re-sync re-verified every pin together, per the procedure above:

- `FedRAMP/rules` moved to dataset `2026.10.13.01` at commit
  `a89d78477ddea98dc57eca24f5007794c2b4eeb6`. The KSI section still carries
  10 families and 46 indicators; its `controls` cross-references widened, so
  the regenerated 800-53 crosswalk grows from 286 to 393 rows and the one
  indicator that previously declared `controls: []` now maps (`cp-2.5`,
  `sc-12.1`). The provider-facing requirements dataset no longer contains
  `FRC-CSX-MOT` (its upstream note now appears under the SDR metrics rule), so
  `fedramp-frr-2026` carries
  179 rules across the same 15 families; several rule texts gained upstream
  notes or wording corrections, preserved verbatim.
- `FedRAMP/schemas` moved to commit `0e836c0dabfa4b59a47504892f9b94512abf5fdc`.
  Two vendored files were re-vendored byte-identical to upstream:
  common-definitions `0.3.0` to `0.4.1` (adds an optional `contactInformation`
  definition and the value `0` to the `nRating` enum; the one `$ref` the SDR
  schema takes is untouched) and significant-change-notifications `0.1.2` to `0.1.3` (the
  `$schemaVersion` string only). The SDR schema is unchanged at `1.1.1`. The
  advisor and assessor information schemas took MAJOR bumps to `2.0.0`;
  neither is vendored or emitted, so only their tracked versions moved.

## History: the 2026-11-30 re-sync (rules 2026.11.02.01, schemas at c233f2ac)

The weekly sentinel opened issue #426 on 2026-10-28 for the common-definitions
patch and has reported MAJOR drift since 2026-11-04, after the rules release.
Every pin was re-verified against live upstream on 2026-11-30:

- `FedRAMP/rules` moved to dataset `2026.11.02.01` at commit
  `64fa769510416fa75fd00a4689466094265b8083`, which upstream tagged as
  release `2026.11.02.01`. The previous pin (`a89d7847`) is no longer an
  ancestor of upstream `main`: the same file content (blob `4ed99953`) was
  recommitted there as `0735135d` on 2026-11-01. The old SHA still resolves.
- The KSI section keeps 10 families and 46 indicators, with no id added or
  removed. One indicator moved the section hash: `KSI-SCR-MIT` now reads
  "Potential supply chain risks are persistently identified, reviewed, and
  mitigated." Upstream records this as a change of word order with no
  material impact, and added an entry to the indicator's update history. The
  800-53 crosswalk keeps its 393 rows; only its dataset version, date and
  source commit changed.
- `fedramp-frr-2026` keeps 179 rules across 15 families, with no id added or
  removed. Regeneration carried five upstream edits into the catalog.
  `FRC-CCL-UCC` now says the requirements to obtain the new FedRAMP
  Certification must be met in advance. `MKT-CSO-PML` names the "Provider
  Listing Request Form" correctly. `FRC-CLA-MFR` lists `SDR-CSX-KSI` among
  the mandatory Class A rules. `FRC-CLA-RFR` no longer lists `CPO-CSF-CPM`.
  Six rules gained the related term "Minimum Assessment Scope", which
  upstream now defines as `FRD-MAS`.
- Other upstream edits sit in fields the FRR generator does not project, so
  the catalog does not show them: the plural `notes` list (a corrected note
  on `FRC-CCL-DCC`, a new note on `FRC-CCL-UCC`), the notification metadata
  (`IEC-CSO-IIR`, `IEC-CSO-OIR` and `IEC-CSO-FIR` now mark the Trust Center
  update as `optional`), the `related` list, and the update history, whose
  entries can now carry an `issue` URL.
- The dataset's own JSON Schema added `g` and `G` to its certification class
  enums, along with the optional `notification[].optional` and
  `updated[].issue` fields. No rule or indicator carries a class `g` variant
  at this revision, and both generators iterate over whichever class keys are
  present, so no code changed.
- `FedRAMP/schemas` moved to commit `c233f2ac7403b6ae88ac1b33c9795859b0c1bd73`.
  Common-definitions went from `0.4.1` to `0.4.2` and was re-vendored
  byte-identical: apart from the `$schemaVersion` string, only the `nRating`
  description changed, and it now cites ratings N0 to N5 (the enum already
  allowed `0`). The SDR schema (`1.1.1`) and the
  significant-change-notifications schema (`0.1.3`) did not move. The
  certification-package-overview schema went from `0.2.0` to `0.5.0` on
  2026-11-30, adding optional `certificationPath` and `certificationClass`
  fields to `serviceIdentification`. It is neither vendored nor emitted, so
  only its tracked version moved.

A fresh probe after the re-sync found no rules, tracked-schema or baseline
drift.

## History: the 2026-12-25 re-sync (rules CR26.v33, schemas at 5ab5b8a9)

The weekly sentinel opened issue #496 on 2026-12-02 for the SDR schema patch
and has reported MAJOR drift since 2026-12-09, after the rules release. Every
pin was re-verified against live upstream on 2026-12-25:

- `FedRAMP/rules` moved to commit `43e916b3ad2c2a82b1bc682df894ec10de25f195`,
  which upstream tagged as release `CR26.v33`. It is the one commit after the
  previous pin. Upstream now numbers its releases: the dataset's
  `info.version` is `33`, and the release name joins it to
  `info.meta.baseline`. `UPSTREAM.json` records `33`, because the sentinel
  compares that field literally; the catalogs and the crosswalk carry the
  release name.
- The KSI section keeps 10 families and 46 indicators. No id, name or
  `controls` list changed, and no statement was reworded. The hash moved
  because every indicator now records its force. Three are MUST for every
  class (`KSI-CMT-LMC`, `KSI-CNA-RNT`, `KSI-SVC-SIN`). The other 43 are MAY
  for Class A, and six of those are MAY for Class B as well: the five whose
  Class B text used to open with "**Optional:**", plus `KSI-MLA-EVC`, which
  is newly optional there. The 800-53 crosswalk keeps its 393 rows; only its
  version, date and source changed. `KSI-PIY-RES` still declares
  `controls: []`, so it remains the one indicator without a published 800-53
  mapping.
- `fedramp-frr-2026` goes from 179 to 177 rules across the same 15 families.
  Upstream added `CDS-TRC-NAA` and `CDS-TRC-NDA` (trust centers should not
  make agencies, and must not make FedRAMP, accept an agreement to see
  certification data) and `FRC-CLA-KSI` (Class A addresses the three required
  indicators plus any five others). It removed `CDS-UTC-AAD`, so providers no
  longer report a denied agency access request, and four Class A rules: the
  mandatory, recommended and optional lists (`FRC-CLA-MFR`, `FRC-CLA-RFR`,
  `FRC-CLA-OFR`) and the rule on optional independent verification
  (`FRC-CLA-IVV`). A status file that still uses a removed id loads with a
  warning.
- Those lists used to say which rules apply to Class A. Each rule's own
  applicability says it now. Class A is declared on 71 provider rules; before,
  20 declared it and the three lists named 31 more. Of the 174 provider rules
  present in both releases, 60 changed the classes, types or paths they apply
  to. Statements no longer repeat the class, so "Providers seeking a FedRAMP
  Class A Certification MUST" became "Providers MUST".
- Several rules changed in substance. `SDR-CSO-FRR` asks Class A only for the
  explanation and direct links to supporting documents, and asks every class
  to explain both sides of a partial implementation. Class A also gets
  shorter lists in `CCM-OCR-AVL`, `CDS-CSO-PUB` and `CPO-CSO-OVR`.
  `CDS-CSO-HAD` and `CDS-CSO-UTC` are now MAY for Class A and MUST for the
  other classes. `MKT-IIP-DLA` wants an application or a scheduled
  assessment within two years of listing.
- The generators had to change with the data. A `varies_by_class` entry is now
  a set of field overrides: it replaces only the fields it contains, and the
  rest come from the common content. Both generators expected a statement in
  every entry and stopped with a `KeyError`. They now resolve each class's
  text, state the force by class, and print the types, paths and classes a
  rule applies to, where the FRR catalog used to say only all, 20x or Rev 5.
- They also print the lists and notes that upstream records only by class.
  The FRR catalog had been dropping those before this release: `IEC-CSO-IIR`
  and `IEC-CSO-OIR` ended in "for each item:" with nothing after it,
  `SDR-CSX-KMT` lacked its Class B and Class C lists, and `CDS-CSO-AVR`
  lacked its notes.
- Both generators now read `notes` and `danger` too. Upstream's schema has
  `note` for a single note and `notes` for two or more. Only `note` was read
  before, so the notes of 25 rules were missing. In this release a second
  note moved `CDS-CSO-HAD` from one field to the other, which would have
  removed the sentence that older snapshots do not need to be reconstructed.
  The catalog now shows the notes of all 28 rules that have several, and the
  warnings on `AFC-CSO-INB`, `IEC-CSO-AIR` and `VDR-CSO-DET`. No indicator
  has either field.
- Still not projected: `examples`, `corrective_actions`, `controls`,
  `related`, `reference`, `updated`, artifacts, notification metadata,
  timeframes, Rev 5 control lists and
  `following_information_bullets`. Upstream edited several of these in this
  release, and the catalog does not show it. Four statements introduce one of
  the last three, so they still end in a colon: `FRC-CSF-BSL`, `IVV-CSF-AIA`,
  `VDR-TFR-PVR` and `VER-EVA-EPA`.
- `FedRAMP/schemas` moved to commit
  `5ab5b8a9ba00dcf0b630d2414ffd33b83c78251a`, also the one commit after its
  previous pin. The SDR schema went from `1.1.1` to `1.1.2` and was
  re-vendored byte-identical. One enum changed, `controlImplementationStatus`
  under `securityControls`: it gains `Planned`, `Alternative Implementation`
  and `Not Applicable`, and loses `Not Implemented`. `evidentia conmon ksi`
  never writes `securityControls`, and the status enums it does use did not
  change, so neither did the emitter. The other ten tracked schemas did not
  move.

A fresh probe after the re-sync found no rules, tracked-schema or baseline
drift.
