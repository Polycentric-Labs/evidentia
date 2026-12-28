# Run a gap analysis

The core Evidentia workflow: compare a control inventory against one or more
framework catalogs and produce a prioritized list of gaps. This guide covers
catalog selection, inventory conventions, every output format, and how partial
coverage is scored.

`evidentia gap analyze` is inventory-driven — you point it at a file describing
the controls your organization *has* (`--inventory`) and the frameworks you want
to be measured *against* (`--frameworks`). It does not crawl an evidence
directory; evidence collection is a separate step that produces a findings JSON
you can optionally fold in (see [below](#folding-in-collector-findings)).

## Prerequisites

- Evidentia installed (`pip install evidentia`; verify with `evidentia version`).
- A control inventory file (YAML, CSV, or JSON). If you do not have one yet,
  `evidentia init --preset soc2-starter` scaffolds an `evidentia.yaml` plus a
  starter `my-controls.yaml` you can edit.

## Step 1 — Pick your frameworks

List what is available and filter by redistribution tier:

```bash
evidentia catalog list --tier=A
```

Tier-A catalogs are production-grade and verbatim-licensed. Note the framework
IDs you care about (for example `nist-800-53-rev5-moderate`, `soc2-tsc`). You can
analyze against several at once — Evidentia will also surface cross-framework
efficiency opportunities (one control that closes gaps in 3+ frameworks).

A gap analysis compares controls, so every framework has to be a catalog of the
category `control`. `evidentia catalog list --category=control` lists them. The
command refuses the others, which hold obligations (`eu-gdpr`), techniques
(`mitre-attack-enterprise`) or vulnerabilities (`cisa-kev`).

To inspect a single framework before committing:

```bash
evidentia catalog show nist-800-53-rev5-low
```

## Step 2 — Run the analysis

The minimal invocation needs an inventory, a framework list, and an output path:

**Bash / Linux / macOS**

```bash
evidentia gap analyze \
  --inventory=my-controls.yaml \
  --frameworks=nist-800-53-rev5-moderate,soc2-tsc \
  --output=gap-report.json
```

**PowerShell (Windows)**

```powershell
evidentia gap analyze `
  --inventory=my-controls.yaml `
  --frameworks=nist-800-53-rev5-moderate,soc2-tsc `
  --output=gap-report.json
```

`--frameworks` (`-f`) is a comma-separated list. If you omit it, Evidentia falls
back to the `frameworks:` list in your `evidentia.yaml`; if neither is present it
exits with an error. `--inventory` (`-i`) and `--output` (`-o`) are required.

You will see a summary table plus the top 5 priority gaps printed to the
console, and the full report written to `--output`:

```
                 Gap Analysis Summary
┏━━━━━━━━━━━━━━━━━━━━━━━━━━━━┳━━━━━━━━━━━┓
┃ Metric                     ┃     Value ┃
┡━━━━━━━━━━━━━━━━━━━━━━━━━━━━╇━━━━━━━━━━━┩
│ Total controls required    │       421 │
│ Total gaps                 │        63 │
│ Critical                   │         4 │
│ High                       │        18 │
│ Medium                     │        29 │
│ Low                        │        12 │
│ Coverage                   │     78.4% │
│ Efficiency opportunities   │         7 │
└────────────────────────────┴───────────┘
```

(Counts above are illustrative.) The report is also snapshotted to a per-user
gap store so `evidentia gap diff` and `evidentia risk generate --gap-id` can
find it without you re-specifying `--gaps`.

## Step 3 — Choose an output format

`--format` controls the shape of the `--output` file. The accepted values are:

| `--format` | What it produces | Typical use |
| --- | --- | --- |
| `json` (default) | The full `GapAnalysisReport` model | Programmatic post-processing, the gap store |
| `csv` | One row per gap | Spreadsheets, quick triage |
| `markdown` | A human-readable report | PR comments, tickets, email |
| `oscal-ar` | NIST OSCAL Assessment Results 1.2.x | Auditor handoff, FedRAMP packages |
| `sarif` | SARIF 2.1.0 log | CI gates, GitHub Code Scanning ([guide](emit-sarif.md)) |
| `ocsf` | OCSF Compliance Finding (class_uid 2003) | OCSF-aware GRC tooling, data lakes |
| `ocsf-detection` | OCSF Detection Finding (class_uid 2004) | SIEM ingest ([guide](emit-ocsf-detection.md)) |
| `cyclonedx-vex` | CycloneDX 1.6 VEX | Supply-chain workflows ([guide](emit-cyclonedx-vex.md)) |

For example, to hand an auditor an OSCAL Assessment Results document:

**Bash / Linux / macOS**

```bash
evidentia gap analyze \
  --inventory=my-controls.yaml \
  --frameworks=nist-800-53-rev5-moderate \
  --format=oscal-ar \
  --output=assessment-results.json
```

**PowerShell (Windows)**

```powershell
evidentia gap analyze `
  --inventory=my-controls.yaml `
  --frameworks=nist-800-53-rev5-moderate `
  --format=oscal-ar `
  --output=assessment-results.json
```

The `ocsf` and `ocsf-detection` formats require the optional `[ocsf]` extra
(`pip install 'evidentia-core[ocsf]'`).

## Understanding partial coverage

Each gap carries an `implementation_status` (`missing`, `partial`, `planned`,
or `not_applicable`) and a `gap_severity`. A control your inventory addresses
only partially still surfaces as a gap — at a lower severity than a fully
missing one — so partial credit is visible rather than silently rounded up.
The summary's coverage percentage counts only *fully* implemented controls; a
partially covered control does not count toward it. See
[Concepts → Data model](../3-concepts/data-model.md) for the exact
`ControlGap` field semantics.

## Folding in collector findings

If you have run an evidence collector (for example `evidentia collect aws
--output findings.json`), you can embed those findings as tamper-evident OSCAL
back-matter resources — but only with `--format oscal-ar`:

**Bash / Linux / macOS**

```bash
evidentia gap analyze \
  --inventory=my-controls.yaml \
  --frameworks=nist-800-53-rev5-moderate \
  --findings=findings.json \
  --format=oscal-ar \
  --output=assessment-results.json
```

**PowerShell (Windows)**

```powershell
evidentia gap analyze `
  --inventory=my-controls.yaml `
  --frameworks=nist-800-53-rev5-moderate `
  --findings=findings.json `
  --format=oscal-ar `
  --output=assessment-results.json
```

Each finding is hashed (SHA-256) and cross-referenced from observations that
share a control ID. Passing `--findings` with any other format prints a note and
ignores the file. (To convert collector findings to OCSF directly, see
[Ingest OCSF](ingest-ocsf.md) and `evidentia collect convert`.)

### Whether the evidence is complete

Findings cannot show what their collection missed. A list that the source refused
looks like an empty one. The run record can show it. `evidentia collect` writes
that record next to the findings, as `findings.json.manifest.json`, and
`gap analyze` reads it from there.
[When a run is incomplete](run-collectors.md#when-a-run-is-incomplete) describes
the record and how to close a gap.

The Assessment Result holds the record with its own SHA-256 digest, like a
finding, and answers the question in the property `collection-completeness`:

| Value | Meaning | Exit code |
|---|---|---|
| `complete` | Every run behind the evidence read everything it set out to read. | 0 |
| `incomplete` | A run failed in part or was cut short, or the file holds another number of findings than the run reported. An exact copy of a finding does not count. | 4 |
| `not-recorded` | The document cannot tell, because some findings came without a run record or because a record does not say whether a limit stopped its run. Do not read this as complete. | 0, with a note |

You find the property on every embedded finding, on every run record, and once in
`results[0].props` for the whole result. There its `remarks` name the runs and the
reasons. If one run is incomplete and another has no record, the whole result is
`incomplete`. `evidentia oscal verify` works the answer out again from the records
and fails when a property says something else
([a complete verification recipe](sign-and-verify-evidence.md#a-complete-verification-recipe)).

Records written by v0.13 or earlier say nothing about limits, and such a run could
stop at one and still call itself complete. Collect again to settle the question.

Exit code 4 does not hold back the report. It is written, and the output says
what is missing:

```text
Loaded 5 finding(s) from all-findings.json for AR evidence embedding.
github-repo-scan run 01KDAGQ4T9V0M3S1Y7Z8XWNR5B: complete, 3 finding(s).
okta-scan run 01KDAH2C6E8GJKM0N2P4Q6R8SA: incomplete. MFA factors: stopped at max_mfa_users=500, the source has more
Report exported: assessment-results.json (oscal-ar)
The report is written, but some of its evidence is missing. Exiting 4. Use --allow-incomplete to exit 0 instead.
```

Use `--allow-incomplete` for a gap that you know and accept. It changes the exit
code and nothing in the document.

The findings in this example come from two runs and sit in one file. In that case
name the run records yourself, one option for each run:

**Bash / Linux / macOS**

```bash
evidentia gap analyze \
  --inventory=my-controls.yaml \
  --frameworks=nist-800-53-rev5-moderate \
  --findings=all-findings.json \
  --collection-manifest=records/github.json \
  --collection-manifest=records/okta.json \
  --format=oscal-ar \
  --output=assessment-results.json
```

**PowerShell (Windows)**

```powershell
evidentia gap analyze `
  --inventory=my-controls.yaml `
  --frameworks=nist-800-53-rev5-moderate `
  --findings=all-findings.json `
  --collection-manifest=records/github.json `
  --collection-manifest=records/okta.json `
  --format=oscal-ar `
  --output=assessment-results.json
```

Pass the record of a run without findings too. If that run was complete, its record
shows that the source was read and there was nothing to report. If the source refused
everything, the record is the only trace of it, and it makes the whole result
`incomplete`. A report without that record reads as if the source had never been in
scope.

If a record cannot be used, the command writes no report and exits 1, with or
without `--allow-incomplete`. That happens when:

- the record next to the findings file is left over from another run
- a record from `--collection-manifest` fits none of the findings, although its
  run found something
- two different records describe the same run
- a file is not a run record

`--collection-manifest` with any format other than `oscal-ar` is a usage error (2).

Over REST, `POST /api/gap/export` with the format `oscal-ar` takes the same
evidence: the findings in `findings` and their run records in
`collection_manifests`. The collector routes return both with
`?include_manifest=true`. An incomplete run still gives status 200, so read
`collection-completeness` in the document. A record that cannot be used gives 400.

Only the Assessment Result embeds findings. The OSCAL POA&M and the traceability
profile hold none, so they take no run records.

The run record and these properties are provisional. They are public and
documented, but outside the freeze, so a minor release can change them.

## Signing the OSCAL output

For an auditor-defensible chain of custody, sign the `oscal-ar` export. GPG
produces a detached `.asc` signature; Sigstore produces a keyless Rekor bundle:

**Bash / Linux / macOS**

```bash
evidentia gap analyze \
  --inventory=my-controls.yaml \
  --frameworks=nist-800-53-rev5-moderate \
  --format=oscal-ar \
  --output=assessment-results.json \
  --sign-with-gpg=YOUR_KEY_ID
```

**PowerShell (Windows)**

```powershell
evidentia gap analyze `
  --inventory=my-controls.yaml `
  --frameworks=nist-800-53-rev5-moderate `
  --format=oscal-ar `
  --output=assessment-results.json `
  --sign-with-gpg=YOUR_KEY_ID
```

Verify later with `evidentia oscal verify assessment-results.json
--require-signature`. Sigstore signing (`--sign-with-sigstore`) requires the
`[sigstore]` extra of `evidentia-core` and is refused in `--offline` mode (use
GPG in air-gapped environments).

## What's next

- **Track gaps as a remediation plan**: turn the report into POA&M items
  ([Manage POA&M](manage-poam.md)).
- **Gate a pull request**: emit SARIF and upload it to Code Scanning
  ([Emit SARIF](emit-sarif.md)).
- **Compare two runs**: `evidentia gap diff --fail-on-regression` blocks a PR
  that opens new gaps (see the [CLI reference](../4-reference/cli.md)).
- **Browse the full framework set**: [Compliance → Catalog inventory](../5-compliance/catalog-inventory.md).

## Got stuck?

- Full flag reference: [CLI reference → `evidentia gap analyze`](../4-reference/cli.md).
- "No frameworks specified": pass `--frameworks` or add a `frameworks:` list to
  `evidentia.yaml`.
- Catalog ID not found: run `evidentia catalog list` to confirm the exact ID, or
  `evidentia catalog where <id>` to see where it resolves from.
