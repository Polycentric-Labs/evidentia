# CONMON Cycle Calendar Operator Runbook

> Status: **shipped v0.9.0 P3** (read-only cycle-calendar library +
> CLI). The live-trigger daemon (`evidentia conmon watch`) followed in
> v0.9.3.

Continuous Monitoring (CONMON) is the federal-compliance discipline
of recurring assessment + reporting cycles per the framework's
prescribed cadence. Evidentia ships a read-only library that knows
the canonical cadences and lets operators query "what's due next?"
+ "what's overdue?" without operating a daemon.

## Quick reference

| Verb | Use case |
|---|---|
| `evidentia conmon list` | Browse bundled + registered cadences |
| `evidentia conmon list --framework <fw>` | Filter to one framework |
| `evidentia conmon next <slug> --last-completed <date>` | Compute the next-due date |
| `evidentia conmon check --state-file state.yaml` | Report due-soon + overdue cycles from tracked state |
| `evidentia conmon series <slug> --evidence-store <dir>` | Assert a cadence evidence series from evidence-store artifacts ([below](#cadence-evidence-series)) |
| `evidentia conmon ksi --status-file ksi.yaml --out sdr.json` | Emit a FedRAMP CR26 SDR with the KSI block ([runbook](fedramp-ksi.md)) |

## Conceptual model

A **ConmonCadence** is a unique combination of:

- **Framework** — `nist-800-53-rev5`, `fedramp-rev5-mod`, `cmmc-v2`,
  `dod-rmf`, `occ-2026-13`, etc.
- **Activity** — `continuous-monitoring`, `poam-update`,
  `security-assessment`, `model-risk-review`, etc.
- **Frequency** — `monthly` / `quarterly` / `annual` / `biennial` /
  `triennial`

Each cadence has a stable slug (`framework-activity` form,
kebab-case) used as the lookup key + audit-trail prop value. Slugs
are append-only across releases; semantic changes get a new slug.

## Bundled cadences

The bundled catalog ships 12 cadences as of v0.13 (run `evidentia conmon
list --json` for the current catalog): the v0.9.0 P3 baseline of 7, plus
5 sub-monthly and semiannual/annual additions that back the [cadence
evidence series](#cadence-evidence-series):

| Slug | Framework | Activity | Frequency |
|---|---|---|---|
| `nist-800-53-rev5-ca7` | nist-800-53-rev5 | continuous-monitoring | monthly |
| `fedramp-conmon-poam` | fedramp-rev5-mod | poam-update | monthly |
| `fedramp-conmon-scans` | fedramp-rev5-mod | vulnerability-scans | monthly |
| `fedramp-conmon-annual` | fedramp-rev5-mod | security-assessment | annual |
| `cmmc-l2-triennial` | cmmc-v2 | reassessment | triennial |
| `dod-rmf-annual` | dod-rmf | control-assessment | annual |
| `occ-2026-13-model-risk` | occ-2026-13 | model-risk-review | annual |
| `pci-dss-11-6-1-weekly` | pci-dss-v4 | change-and-tamper-detection | weekly |
| `nerc-cip-007-r2-patch-evaluation` | nerc-cip | security-patch-evaluation | custom (35 days) |
| `irs-pub-1345-weekly-asv-scan` | irs-pub-1345 | external-vulnerability-scan | weekly |
| `glba-314-4-d-semiannual-vulnerability-assessment` | glba-safeguards | vulnerability-assessment | semiannual |
| `glba-314-4-d-annual-penetration-test` | glba-safeguards | penetration-test | annual |

Each carries a citation to the regulatory or policy authority that
establishes it.

## Workflow 1 — Discover what's available

```
$ evidentia conmon list
                    CONMON cadences (12 total)
┌──────────────────────────────┬─────────────────────┬──────────...
│ Slug                         │ Framework           │ ...
...
```

Or filter to one framework:

```
$ evidentia conmon list --framework fedramp-rev5-mod
```

## Workflow 2 — Compute a single next-due

Given a known anchor (the last-completed cycle's date):

```
$ evidentia conmon next nist-800-53-rev5-ca7 --last-completed 2026-04-15
nist-800-53-rev5-ca7 (monthly)
  Framework:       nist-800-53-rev5
  Activity:        continuous-monitoring
  Last completed:  2026-04-15
  Next due:        2026-05-15
  Citation:        NIST SP 800-53 Rev 5 CA-7 (Continuous Monitoring)
```

Month arithmetic is calendar-aware: `2026-01-31 + 1 month →
2026-02-28` (clamps to last valid day; never produces invalid
dates).

## Workflow 3 — Operator state file

Maintain a YAML file with the last-completed date per cycle you
care about:

```yaml
# state.yaml
nist-800-53-rev5-ca7: 2026-04-01
fedramp-conmon-poam: 2026-04-15
fedramp-conmon-scans: 2026-04-15
fedramp-conmon-annual: 2025-09-30
dod-rmf-annual: 2025-11-15
```

Then run the check verb:

```
$ evidentia conmon check --state-file state.yaml
OVERDUE cycles (2) as of 2026-05-08
...

Due within 14 day(s) (1) as of 2026-05-08
...
```

`--window-days N` adjusts the due-soon lookahead (default 14).
`--today YYYY-MM-DD` overrides the system clock for deterministic
CI assertions.

The exit code carries the outcome of `conmon check` and
`conmon health`, with and without `--json`:

| Exit code | Meaning |
|---|---|
| 0 | No tracked cycle is overdue. A cycle that is only due soon still counts as fine. |
| 1 | The state file could not be read. |
| 2 | An argument is wrong, for example a mistyped `--today`. |
| 3 | At least one cycle is overdue. |
| 4 | No checked cycle is overdue, but something was not checked: a slug that is not a known cadence, or [stored evidence that cannot be used](#evidence-that-the-checks-cannot-use). The output names it. |
| 5 | Nothing was checked, because no cycle is tracked. The file is empty, for example. |

The [exit code page](exit-codes.md) shows how to branch on these.

## Workflow 4 — CI integration

The `--json` flag emits machine-readable output for ingestion by a
dashboard, ticket-system bridge, or paging integration:

```
$ evidentia conmon check \
    --state-file state.yaml \
    --today 2026-05-08 \
    --json > conmon-state.json
```

```json
{
  "today": "2026-05-08",
  "window_days": 14,
  "overdue": [
    {
      "slug": "nist-800-53-rev5-ca7",
      "framework": "nist-800-53-rev5",
      "activity": "continuous-monitoring",
      "frequency": "monthly",
      "last_completed": "2026-04-01",
      "next_due": "2026-05-01",
      "days_until_due": "-7"
    }
  ],
  "due_soon": [...],
  "unknown_slugs": [],
  "left_out_slugs": [],
  "unreadable_records": 0,
  "unreadable_files": []
}
```

`unknown_slugs[]` lists entries in your state file whose cadence
slug isn't in the registered set. The check still covers every other
entry, and it exits 4 so that a mistyped slug cannot pass for a cycle
that is on time. The three fields after it name
[stored evidence that cannot be used](#evidence-that-the-checks-cannot-use).
They stay empty without `--evidence-store`.

An overdue cycle exits 3, which ends a CI step that stops at the first
failing command. To publish the JSON first and decide afterwards, keep
the code:

```bash
status=0
evidentia conmon check --state-file state.yaml --json > conmon-state.json || status=$?
# publish conmon-state.json here
exit "$status"
```

## Workflow 5 — Operator-extensible cadences

Organizations with custom internal cycles can register cadences at
runtime via the Python API:

```python
from evidentia_core.conmon import (
    CadenceFrequency,
    ConmonCadence,
    register_cadence,
)

custom = ConmonCadence(
    slug="acme-internal-policy-review",
    framework="acme-internal",
    activity="policy-review",
    frequency=CadenceFrequency.QUARTERLY,
    description="Acme Corp internal information-security policy review.",
)
register_cadence(custom)
```

Registration is process-local — a new `evidentia` invocation starts
with only the bundled set. Operators who need durable extensions
ship a plugin entry point in the v0.8.0 P0.4 plugin-contract surface
(deferred extensible-cadence wiring to v0.9.1 if walk-through
identifies demand).

## Audit trail

The check verb fires audit events for each due-soon or overdue
cycle it surfaces:

| Action | When emitted |
|---|---|
| `evidentia.conmon.cycle_due` | A cycle is within the configured due-soon window |
| `evidentia.conmon.cycle_overdue` | A cycle's next-due date is in the past |

See [`docs/log-schema.md`](log-schema.md) §`evidentia.conmon.*` for
the full field shape. Both events carry `cadence_slug`,
`framework`, `activity`, `last_completed`, `next_due`, and
`days_until_due`.

**Current cycles (next_due > today + window_days) do NOT emit
events.** The absence of an event is itself an auditor signal —
no attention needed for that cycle this query.

## Relationship to POA&M

The POA&M tracking (v0.9.0 P2) handles **per-gap remediation
schedules** — milestones with target dates per individual control
gap. The CONMON cycle calendar handles **organization-wide
assessment + reporting cadences** — monthly POA&M-update
submissions, annual SARs, triennial CMMC reassessments.

The two surfaces compose naturally: an operator monitors POA&M
calendar (per-milestone attention) AND CONMON calendar (per-cycle
attention), often in the same dashboard view via the shared
attention-state vocabulary (`overdue` / `due_soon` / `current`).

## Cadence evidence series

The workflows above read an operator-maintained state file: one
last-completed date per cadence, set by hand or by `conmon
mark-completed`. v0.13 (V13-01) adds a second way to ask "is this
cadence on track". `evidentia conmon series` reads the append-only
evidence store directly and asserts a dated series against a window,
with no operator-recorded date involved.

**How artifacts link to a cadence.** A saved `EvidenceArtifact` declares
the cadence it satisfies through `metadata.cadence_slug` (the same
convention `KsiPersistenceCycle.cadence_slug` uses for KSI evidence).
`conmon series <slug>` reads every artifact whose `metadata.cadence_slug`
equals `slug` and whose `collected_at` falls inside the window
(`evidentia_core.conmon.evidence.read_series_evidence`), then asserts the
series (`evidentia_core.conmon.series.assert_series`).

**Verdict vocabulary.** The assertion reports exactly one of:

| Verdict | Meaning |
|---|---|
| `continuous` | Every interval in the window holds an observation, within tolerance. |
| `gapped` | At least one spacing between observations exceeds the cadence's interval plus tolerance. |
| `insufficient` | Fewer than two observations in the window, so there is no spacing to assess. |
| `unknown` | The slug is not a registered cadence. |

A gap-free dated series is evidence of cadence and nothing more: the
counts reported are what the evidence store holds, not what was
performed. Completeness of the record set is a scoping judgement the
operator makes; the tool never asserts it, and the rendered
description repeats this every time.

**What counts as one observation.** Each evidence lineage counts once,
at its current version, so a corrected or re-saved artifact is the same
observation and not a second one. The Nessus and Greenbone importers
record two provenance keys on the artifact: `metadata.collection_complete`
(false when the export shows no completed scan: a zero-host Nessus export,
one whose hosts never reached `HOST_END`, or a Greenbone report without
`scan_end`, with a run status other than `Done`, or without a scanned
host) and `metadata.timestamp_source`
(`record` when `collected_at` came from the scan file, `collection_time`
when the importer had to use its own clock). An artifact marked incomplete
or collection-time dated stays in the store but is left out of the series
and counted in `excluded_observations`, so re-importing a stale or partial
export never manufactures cadence evidence. Artifacts saved without the
keys (for example through `POST /api/evidence`) count as before. The same
rule governs the evidence-store anchor that `conmon check --evidence-store`
and `conmon health --evidence-store` use, which also ignores artifacts
dated after `--today`. Those two commands
[name a cadence](#evidence-that-the-checks-cannot-use) that has no other
evidence.

**The default window.** It is 365 days, or longer if two intervals of the
cadence, tolerance included, need more: 379 days for a semiannual cadence, 743
for an annual one and 2,203 for a triennial one. A shorter window could hold
fewer than two observations of a cadence that was kept. To judge a past period,
give its last day as `--until`: the default length then counts back from that day.
`--since` sets another start, and `--lookback-days` starts the window that many days
before today, also with `--until`. The output says which of these
decided, in the text and as `window_basis` in the JSON: `cadence`,
`twelve_months`, `lookback_days` or `dates`. If a window that you chose is
shorter than two intervals and the verdict is `insufficient`, the text says that
too, and `two_intervals_days` has the number of days.

An annual cadence whose first evidence is recent can now read `gapped`, because
the window also covers the time before that evidence. That is the same rule as for a
weekly cadence. Give the date on which the cadence started as `--since`.

**Example.** A weekly PCI DSS 11.6.1 series with one missed week:

```
$ evidentia conmon series pci-dss-11-6-1-weekly \
    --evidence-store /var/evidentia/evidence \
    --since 2026-06-01 --until 2026-07-20
pci-dss-11-6-1-weekly  window 2026-06-01 .. 2026-07-20  verdict: gapped
                                       Observations (5)
┌───────────────────────────┬──────────────────────────────────────┬─────────┬───────────────┐
│ Collected at              │ Lineage ID                           │ Version │ Source system │
├───────────────────────────┼──────────────────────────────────────┼─────────┼───────────────┤
│ 2026-06-01T09:00:00+00:00 │ ef2450dd-019e-474c-860a-090266d38d95 │       1 │ nessus        │
│ ...                       │ ...                                   │       1 │ nessus        │
└───────────────────────────┴──────────────────────────────────────┴─────────┴───────────────┘
                                          Gaps (2)
┌───────────────────────────┬──────────────────────────────────┬──────┬─────────┬──────────┐
│ After                     │ Before                           │ Days │ Allowed │ Boundary │
├───────────────────────────┼──────────────────────────────────┼──────┼─────────┼──────────┤
│ 2026-06-15T09:00:00+00:00 │ 2026-06-29T09:00:00+00:00        │   14 │       9 │ no       │
│ 2026-07-06T09:00:00+00:00 │ 2026-07-20T23:59:59.999999+00:00 │   14 │       9 │ yes      │
└───────────────────────────┴──────────────────────────────────┴──────┴─────────┴──────────┘
Cadence evidence for pci-dss-11-6-1-weekly: 5 observations between 2026-06-01 and 2026-07-20.
The start of the window was given. 2 gaps; the widest is 14 days after 2026-06-15 against an
allowed 9. Verdict: gapped. A gap-free dated series is evidence of cadence and nothing more; the
counts are what the evidence store holds, not what was performed.
```

`--json` emits the same series alongside its rendered description:

```json
{
  "series": {
    "slug": "pci-dss-11-6-1-weekly",
    "frequency": "weekly",
    "interval_days": 7,
    "window_start": "2026-06-01T00:00:00Z",
    "window_end": "2026-07-20T23:59:59.999999Z",
    "tolerance_days": 2,
    "observations": [
      {"collected_at": "2026-06-01T09:00:00Z", "lineage_id": "ef2450dd-...", "version": 1, "source_system": "nessus", "newer_version_unreadable": false}
    ],
    "gaps": [
      {"after": "2026-06-15T09:00:00Z", "before": "2026-06-29T09:00:00Z", "days": 14, "allowed_days": 9, "boundary": false}
    ],
    "verdict": "gapped",
    "excluded_observations": 0,
    "unreadable_files": [],
    "window_basis": "dates",
    "two_intervals_days": 19
  },
  "description": "Cadence evidence for pci-dss-11-6-1-weekly: 5 observations between 2026-06-01 and 2026-07-20. The start of the window was given. 2 gaps; the widest is 14 days after 2026-06-15 against an allowed 9. Verdict: gapped. A gap-free dated series is evidence of cadence and nothing more; the counts are what the evidence store holds, not what was performed.",
  "unreadable_records": 0,
  "unreadable_files": []
}
```

`--evidence-store` defaults to `EVIDENTIA_EVIDENCE_STORE_DIR`, else the
platform user-data directory. `--until` defaults to today and `--since` to
`--lookback-days` before today. Without that option the length depends on the
cadence, counts back from `--until`, and is never below 365 days, the twelve
months HITECH §13412 asks for. An `--until` in the future does not move the
start. The exit code follows
the verdict: 0 for `continuous`, 3 for `gapped`, 4 for `insufficient`.
`continuous` exits 4 as well when a record that may belong to the series
[could not be read](#evidence-that-the-checks-cannot-use). An
unknown cadence slug, a malformed date and a window with `--until` before
`--since` exit 2.
`--emit-findings <path>` writes a JSON array holding the
`SecurityFinding` a `gapped` or `insufficient` verdict produces, ready for
the same exporters (OCSF, SARIF, gap-report embedding) every other Evidentia
finding uses. The array is empty for `continuous`, unless a record could not
be read. Then it holds a finding that says so, with the severity (low) and
the compliance status (unknown) of an `insufficient` series.

REST parity: `POST /api/conmon/series` takes the same slug/window/
tolerance fields in its JSON body and returns
`{"series": ..., "description": ..., "unreadable_records": ...,
"unreadable_files": ...}`; the server resolves its own
evidence store from `EVIDENTIA_EVIDENCE_STORE_DIR` (the request never
carries a filesystem path). MCP parity: the `conmon_series` tool
returns the identical shape.

**Where the evidence comes from.** `evidentia collect nessus` and
`evidentia collect greenbone` (v0.13 V13-05) are the first collectors that
write an `EvidenceArtifact` a series can read. See
[vuln-scan-collectors.md](vuln-scan-collectors.md) for both ingests'
mapping tables, blind spots, and security notes.

### Filling the state file from the evidence store

`evidentia conmon check` and `evidentia conmon health` accept `--evidence-store`.
A cadence missing from the state file takes the date of its latest evidence
artifact (matched by `metadata.cadence_slug`), the state file always wins where
it has a date, and `check` rows gain a `series` verdict over the default window
of the cadence (a `Series` column in the tables, a `series` key in `--json`). That verdict is
information only: `check` exits 3 for an overdue cycle, `conmon series` for a
gap. With the store, `--state-file` becomes optional; without either the command
exits 2. The API
equivalents are `use_evidence_store: true` on `POST /api/conmon/check` (entries
may then be empty; every row carries `series`) and on `POST /api/conmon/health`;
the server reads its own configured store and the request never carries a path.

```bash
evidentia conmon check --evidence-store ~/.local/share/evidentia/evidence_store --json
```

#### Evidence that the checks cannot use

Evidence that cannot be used must not make a cadence look fine. `conmon check`
and `conmon health` then exit 4, or 3 if another cycle is overdue, and the text
names what was left out. So do three fields, in `--json` and in the answers of
both API endpoints:

- `left_out_slugs` lists every cadence that has no date in the state file and no
  evidence that counts. Each of its records is incomplete, was dated by the
  importer's own clock, carries a date after the day of the check, cannot be
  read, or names no cadence any more in its newest version. Import a completed
  scan, or record the date with `conmon mark-completed`. A record whose newest
  version names another cadence counts for that one only. The cadence that it
  named before is not listed, so check a cadence yourself after you move its only
  record.
- `unreadable_files` lists the records that could not be read, as
  `<lineage>/v<N>.json` inside the store, and `unreadable_records` is their
  number. The file is damaged, this account is not allowed to open it, or a later
  release of Evidentia wrote a field that this one does not know. Restore the file
  from a backup, give the account read access, or upgrade. Only the current version
  of a record matters here. An unreadable record gives 4 even if the state file has
  a date for its cadence, because its content is unknown.

Evidence is dated in UTC, so without `--today` everything up to the current day
in UTC counts.

The MCP tool `conmon_check_state` reads a state file and no evidence. It checks the
other entries when it cannot use one: `unknown_slugs` lists the names that are not
a cadence, and `left_out_slugs` the cadences whose date cannot be used: it is
missing, it does not exist, or it is so late that the next cycle is after the
year 9999.

`conmon series`, its API endpoint and its MCP tool have `unreadable_files` and
`unreadable_records` as well. The verdict stays what the readable records show. A
gap still exits 3, but a `continuous` series with an unreadable record exits 4,
because the missing record may be a correction that takes an observation back.
These records count for the series of a cadence:

- one with an older version that is linked to the cadence, even if that version
  cannot be read either. If it can, and its date is in the window, it stays in the
  series. The table marks it with `*`, and in JSON its `newer_version_unreadable` is
  true.
- one whose file still names the cadence, for example because a later release only
  added a field.
- one that does not say where it belongs: the file is damaged, and no older version
  names a cadence.

Other records do not count: those that name only other cadences, and intact files
that name none. The window makes no difference, because the date in a file that
cannot be read proves nothing.

The text output of all three commands stops after 20 file names.

## The daemon

Since v0.9.3, `evidentia conmon watch` runs continuously, re-reads the
state file at an interval that you set, and emits due/overdue events
without operator polling. The
[deployment guide](conmon-daemon-deployment.md) covers systemd, launchd
and Windows.
