# Manage a Plan of Action and Milestones (POA&M)

A POA&M is the auditor-facing record of *how and when* you will close your gaps.
Evidentia builds POA&M items from a gap-analysis report, lets you attach a
milestone timeline to each, and enforces a forward-only lifecycle so the record
shows genuine progress. This guide walks the full lifecycle with the
`evidentia poam` commands.

## Prerequisites

- A gap-analysis report JSON (see [Run a gap analysis](run-gap-analysis.md)) —
  `evidentia poam create` materializes POA&M items from it.

## The POA&M lifecycle

Each milestone carries a `POAMState`, a five-member lifecycle enum aligned to the
FedRAMP POA&M Template Completion Guide v3.0 and NIST SP 800-53A Rev 5 Appendix F:

```
PLANNED ──> IN_PROGRESS ──> COMPLETED ──> VERIFIED
   │             │              ▲
   └──> OVERDUE <─┘             (auditor sign-off; terminal)
```

- **`planned`** — scheduled, not started.
- **`in_progress`** — actively being worked.
- **`completed`** — operator-claimed done, pending auditor verification.
- **`verified`** — auditor confirmed; **terminal**.
- **`overdue`** — the off-axis attention state: a planned/in-progress milestone
  whose `target_date` is in the past. It is also derived automatically at query
  time against the current date.

Transitions are **forward-only** and enforced by the state machine. You cannot
rewind a `completed` milestone back to `in_progress`, and `verified` is terminal.
To re-open work, you file a *new* milestone with a fresh target date rather than
mutating the verified record — this preserves audit-trail integrity. The
authoritative description lives in
[Concepts → Data model](../3-concepts/data-model.md#poam-milestones).

### The rules for every change

The command line and the REST API apply the same rules, whether you change one
milestone or send a whole item:

- The status of a milestone follows the diagram above.
- The status of an item goes forward only: `open`, `in_progress`, `accepted`, then
  `remediated` or `not_applicable`. Steps can be left out. The last two are final, so
  file a new item to take the work up again.
- A completed or verified milestone cannot be removed from its item. Only
  `poam delete` removes it, together with the item. Its `evidence_ref` can be
  replaced but not cleared.
- A milestone that is not finished can be removed, an overdue one as well. The audit
  event `evidentia.poam.updated` names it in `removed_milestones`, with the status it
  had. If it comes back later, it counts as a new one, even with the same ID.
- A milestone that is already completed or verified when you add it needs an
  `evidence_ref`. Work that was finished in another tool can come in this way, and
  the item says what proves it.
- Two milestones of an item cannot have the same ID. An item that was stored with such
  a pair before can still be changed, and a finished one of the two stays protected.
- An item that exists is not replaced by a new one with the same ID. Sending the same
  item to the API again is a retry and returns the stored one.

## Step 1 — Materialize POA&M items from a gap report

```bash
evidentia poam create --from-gap-report=gap-report.json
```

By default this materializes only **critical and high** severity gaps — the
auditor-defensible default per FedRAMP POA&M guidance (POA&M items track material
findings; lower-severity gaps are documented in the SSP risk register). Pass
`--all` to materialize every severity. Existing items are skipped, and the output
says how many of them differ from the report. `--overwrite` updates them:

```bash
# Materialize every gap, and update the items that exist.
evidentia poam create --from-gap-report=gap-report.json --all --overwrite
```

An update follows the [rules](#the-rules-for-every-change) above. An item that
would lose its history is named, stays as it is, and makes the command exit 1. So does
an item whose stored file cannot be read, with and without `--overwrite`. The other
items are saved. An updated item keeps its date of creation, but milestones that are
not finished yet and that the report does not have are gone. The audit event names
them.

## Step 2 — List and inspect

```bash
evidentia poam list
```

By default `list` shows only POA&Ms whose underlying gap is `open` or
`in_progress`. Add `--all` to include `remediated` / `accepted` items. Filter
with `--severity` (comma-separated), and — once milestones have owners or
reviewers — with `--owner` / `--reviewer`. Add `--json` for machine-readable
output:

```bash
evidentia poam list --severity=critical,high --json
```

Show one item in full, including its milestone timeline:

```bash
evidentia poam show <poam-id>
```

(`<poam-id>` is the POA&M's UUID, shown in the first column of `poam list`.)

## Step 3 — Add a milestone

**Bash / Linux / macOS**

```bash
evidentia poam milestone add <poam-id> \
  --target-date=2026-09-30 \
  --description="Enable MFA on all admin accounts"
```

**PowerShell (Windows)**

```powershell
evidentia poam milestone add <poam-id> `
  --target-date=2026-09-30 `
  --description="Enable MFA on all admin accounts"
```

`--target-date` (ISO-8601 `YYYY-MM-DD`) and `--description` (`-d`) are required.
A new milestone starts at `planned` unless you pass `--status`; attach an
evidence pointer with `--evidence-ref` (a URL, Sigstore bundle path, Jira key,
ServiceNow record, etc.):

**Bash / Linux / macOS**

```bash
evidentia poam milestone add <poam-id> \
  --target-date=2026-10-15 \
  --description="Verify MFA enforcement via Okta export" \
  --status=in_progress \
  --evidence-ref="https://jira.example.com/browse/SEC-1234"
```

**PowerShell (Windows)**

```powershell
evidentia poam milestone add <poam-id> `
  --target-date=2026-10-15 `
  --description="Verify MFA enforcement via Okta export" `
  --status=in_progress `
  --evidence-ref="https://jira.example.com/browse/SEC-1234"
```

## Step 4 — Advance milestones through the lifecycle

```bash
evidentia poam milestone update <poam-id> <milestone-id> --status=completed
```

The state machine blocks a step that goes back or skips ahead, and names the steps
that are possible:

```
Error: invalid state transition completed → in_progress of milestone
3f70eae3-5b1c-4d8e-9a26-7c4f0e1d2b3a. The next status after completed can be
verified. To re-open work, file a new milestone with a fresh target_date.
```

You can also revise a milestone's `--target-date`, `--description`, or
`--evidence-ref` in the same command. (`<milestone-id>` is the short UUID shown in
`poam show`.)

## Step 5 — Update the POA&M item itself

Top-level fields (the gap-level status, owner, remediation text, tags) are edited
on the item rather than a milestone:

**Bash / Linux / macOS**

```bash
evidentia poam update <poam-id> \
  --status=remediated \
  --assigned-to=alice@example.com \
  --add-tag=q3-priority
```

**PowerShell (Windows)**

```powershell
evidentia poam update <poam-id> `
  --status=remediated `
  --assigned-to=alice@example.com `
  --add-tag=q3-priority
```

Setting `--status=remediated` stamps a `remediated_at` timestamp and fires the
POA&M-closed audit event. Auditors generally prefer transitioning status over
deleting; `evidentia poam delete <poam-id>` exists for records that should never
have existed (a mis-imported gap or a test fixture) and prompts for confirmation
unless you pass `-y`.

## Step 6 — Watch the calendar

A read-only attention view across *all* POA&Ms surfaces overdue and due-soon
milestones:

```bash
evidentia poam calendar --window-days=14
```

Overdue milestones always appear regardless of the window; `--window-days`
(default 7) controls the "due soon" look-ahead. Use `--today=YYYY-MM-DD` for
deterministic snapshots in CI, and `--json` for machine-readable output.

A CI step can branch on the exit code: 0 when no milestone is overdue, 3 when one
is, 4 when a record in the store could not be read, and 5 when the store holds no
milestone, so there was nothing to check.

For recurring assessment and reporting cadences, see the
[CONMON deployment](conmon-deployment.md) guide.

## Managing POA&M in the web console

Everything above also works from the browser. Start the server with
`evidentia serve` and open the **POA&M** screen from the sidebar. The screen is
a read-and-advance surface: it lists the items materialized by `poam create`
and lets you walk a milestone through its lifecycle, but item creation,
milestone *addition*, and deletion stay on the CLI (the auditor-defensible
authoring path).

![The POA&M screen](../images/screen-poam.png)

1. **List.** The screen loads your POA&M items as cards, each showing the
   underlying control (`framework` + `control_id` + title), the gap severity,
   the gap's current status, and how many milestones the item carries. The
   subheading reports how many of the total items are currently shown.
2. **Filter.** Two chip rows narrow the list without a page reload: one filters
   by **gap severity** (critical … informational) and one by the underlying
   **gap status** (open, in progress, remediated, accepted, not applicable) —
   the same two axes the `poam list --severity` / `--all` flags control. Click a
   chip to apply it; click *All …* to clear that axis.
3. **Select.** Click an item card to open its detail panel in place. The panel
   repeats the item header and lists the milestone timeline — each milestone's
   description, target date, owner/reviewer (when set), evidence reference, and
   current `POAMState`.
4. **Advance a milestone.** Each milestone offers buttons only for its **legal
   forward transitions** — the screen mirrors the same forward-only state
   machine the CLI enforces, so a `planned` milestone offers *In progress*,
   *Overdue*, and *Completed*; a `completed` one offers only *Verified*; and a
   `verified` one offers nothing (it is terminal). Clicking a transition issues
   the same state change as `poam milestone update` and refreshes the list. If
   the backend rejects the change, the panel surfaces the error inline rather
   than silently dropping it.

To re-open closed work, file a *new* milestone from the CLI with a fresh target
date — the console never offers a backward transition, by design.

## Emitting an OSCAL POA&M

> **Note (verified against the CLI at this release):** there is no `evidentia
> poam`/`gap` subcommand and no REST endpoint that emits an OSCAL POA&M document.
> The OSCAL POA&M exporter is a **programmatic API**:
> `evidentia_core.oscal.poam_exporter.gap_report_to_oscal_poam(report, *,
> severity_filter=None, embed_back_matter=True)`. It takes a `GapAnalysisReport`
> and returns an OSCAL `plan-of-action-and-milestones` document (defaulting to
> critical+high gaps, with each item's record embedded as a SHA-256-hashed
> back-matter resource for chain-of-custody integrity).

```python
import json
from evidentia_core.models.gap import GapAnalysisReport
from evidentia_core.oscal.poam_exporter import gap_report_to_oscal_poam

report = GapAnalysisReport.model_validate_json(open("gap-report.json", encoding="utf-8").read())
oscal_poam = gap_report_to_oscal_poam(report)
with open("poam.oscal.json", "w", encoding="utf-8") as fh:
    json.dump(oscal_poam, fh, indent=2, default=str)
```

For an OSCAL *Assessment Results* document (which the CLI does emit directly),
use `evidentia gap analyze --format oscal-ar`
([Run a gap analysis](run-gap-analysis.md)).

## What's next

- **The data model behind POA&M**: [Concepts → Data model](../3-concepts/data-model.md#poam-milestones).
- **Recurring cadences**: [CONMON deployment](conmon-deployment.md).
- **Push gaps to a tracker**: the `evidentia integrations jira` and
  `evidentia integrations servicenow` verbs in the [CLI reference](../4-reference/cli.md).

## Got stuck?

- "No POA&M with ID … found": confirm the UUID with `evidentia poam list` (the
  first column shows a truncated ID; pass the full UUID).
- "invalid state transition": the lifecycle is forward-only, and the message names
  the steps that are possible. File a new milestone instead of rewinding a closed
  one, or a new item instead of reopening a remediated one.
- "Not readable … its file cannot be read": the file of a stored item is damaged, or
  your account cannot open it. `poam create` leaves it as it is. Restore
  `<poam-id>.json` in the store from a backup, then run the command again.
- "The store … is busy": another program was changing the same store for more
  than five seconds. Nothing was saved, so run the command again. The empty file
  `.evidentia.lock` in the folder of the store is part of this. You do not have to
  delete it.
- `poam create` materialized fewer items than expected: by default only
  critical+high gaps become items; add `--all`.
