# Exit codes

A script or a CI job can branch on the exit code of an `evidentia` command. The
codes separate two cases that a plain "it failed" mixes up: the command broke,
or it ran and the answer is no.

## The codes

| Code | Name | Meaning |
|---|---|---|
| 0 | `OK` | The command finished and the answer is yes: no regression, nothing overdue, complete evidence, a valid signature. |
| 1 | `ERROR` | The command could not do its job: a file it cannot read, a connection that failed, an unexpected condition. This says nothing about compliance. |
| 2 | `USAGE` | An argument is wrong or missing. Nothing was attempted. |
| 3 | `GATE_FAILED` | The command did its job and the answer is no: a regression, an overdue cycle, a signature that does not verify. |
| 4 | `INCOMPLETE` | Part of the evidence is missing, so the result does not cover everything. The output says what. |
| 5 | `NOT_VERIFIED` | There was nothing to check, or every check was skipped. This is never a pass. |
| 77 | `PERMISSION_DENIED` | The [role policy](wiki/3-concepts/rbac-and-multi-tenancy.md) refused the operation. |

In Python the same numbers are `evidentia_core.exit_codes.ExitCode`.

When more than one code applies, the command exits with the first of these that
does: 77, 2, 1, 3, 4, 5. A run that broke halfway therefore never looks like a
finished check, and a failed check is not hidden by one that was skipped.
`oscal verify` is the one exception. It puts 3 before 1, because a signature
that does not verify makes the document bad whatever the other checks would
have said.

`--json` and `--format` change what is printed, never how the command ends.

## Commands that answer with their exit code

Every command in this table also exits 1 or 2 as described above. An empty cell
means that the command never exits with that code.

| Command | 0 | 3 | 4 | 5 |
|---|---|---|---|---|
| `gap diff` | The two reports were compared. | Only with `--fail-on-regression`: a gap opened, or an existing one became more severe. | Only with `--fail-on-regression`: the head report leaves out a framework of the base report, so its gaps were not compared. | |
| `gap analyze` | The report is written, and no evidence in it is known to be missing. | | With `--format oscal-ar`: a collection run behind the embedded evidence is incomplete. The report is written and says what is missing. `--allow-incomplete` turns this into 0. | |
| `oscal verify` | At least one check ran, and all of them passed. | A digest or a signature does not verify, the document says something about the completeness of its evidence that the evidence does not show, an envelope came without `--verify-key`, or `--require-signature` is set and no signature was checked. | | There was nothing to check, or every check was skipped. |
| `eval verify` | The signature is valid. | The signature is not valid. | | Offline mode skipped the check. |
| `eval stub-smoke` | The determinism rate reaches the threshold. | The rate is below the threshold, or a replay gave a different output. | | |
| `eval risk-determinism` | Every check that was asked for passed. | The determinism rate is below the threshold, a replay gave a different output, or a claim is not supported by its source clauses. | `--check-faithfulness` could not score a claim for every gap. | The report has no gaps, or there was one sample per gap and nothing else to check. |
| `conmon check`, `conmon health` | Nothing is overdue. A cycle that is due soon still counts as on time. | A cycle is overdue. | Something was not checked: a cadence that Evidentia does not know, a record in the evidence store that cannot be read, or a cadence whose [stored evidence does not count](conmon-runbook.md#evidence-that-the-checks-cannot-use). | No cycle is tracked. |
| `conmon series` | The series is continuous. | The series has a gap. | There are too few observations to tell, or the series is continuous but a record that may belong to it [could not be read](conmon-runbook.md#evidence-that-the-checks-cannot-use). | |
| `conmon release-series` | The series is continuous. | The series has a gap. | There are too few observations to tell. | |
| `conmon watch` | The daemon was stopped. It reports an overdue cycle as an alert and keeps running. | | | |
| `poam calendar` | No milestone is overdue. One that is due soon still counts as on time. | A milestone is overdue. | A record in the store could not be read. | The store holds no milestone. |
| `doctor --check-air-gap` | No row says `REVIEW CONFIG`. | At least one row does. | | |
| `mcp doctor` | The MCP server is ready to start. | One of its tools is missing, or no framework is installed. | | |
| `collect`, except `collect ocsf` and `collect convert` | The collection is complete. | | Some of the requested evidence is missing. `--allow-incomplete` turns this into 0. [When a run is incomplete](wiki/2-guides/run-collectors.md#when-a-run-is-incomplete) lists the reasons. | |

All other commands exit 0 when they finished, and 1 or 2 when they did not. That
includes `collect ocsf` and `collect convert`, which change the format of
existing findings and collect nothing themselves, and the commands that show
dates without judging them, such as `conmon next` and `retention report`.

An ID that is not a UUID is a wrong argument (2). An ID that no record has is
an answer that the command had to look for (1).

### Commands that can exit 77

Every command asks the role policy before it starts, except `serve`, `version`,
`doctor` and `mcp doctor`. The server that the first one starts asks it about
each request instead. This is the lowest role that each of the others needs:

| Role | Commands |
|---|---|
| `reader` | `mcp serve`, `catalog list`, `catalog show`, `catalog crosswalk`, `catalog where`, `catalog license-info`, `gap diff`, `risk quantify`, `explain cache where`, `eval stub-smoke`, `eval verify`, `collect aws`, `collect github`, `collect okta`, `collect google-workspace`, `collect entra-m365`, `collect sql`, `collect databricks`, `collect snowflake`, `collect vanta`, `collect drata`, `collect bitsight`, `collect securityscorecard`, `collect ocsf`, `collect convert`, `collect retention`, `collect enterprise-retention`, `collect registry`, `collect incident-clock`, `collect scap`, `collect release-cadence`, `integrations jira test`, `integrations jira status-map`, `integrations servicenow test`, `oscal verify`, `traceability emit`, `tprm concentration-report`, `tprm vendor list`, `tprm vendor show`, `tprm dd-questionnaire generate`, `tprm dd-questionnaire ingest`, `model-risk model list`, `model-risk model show`, `model-risk doc generate`, `model-risk validation-report generate`, `governance lines-report`, `governance challenge list`, `governance challenge show`, `governance metrics list`, `governance metrics show`, `governance metrics report`, `governance workflow status`, `governance workflow list`, `governance workflow log`, `retention list`, `retention show`, `retention report`, `poam list`, `poam show`, `poam calendar`, `conmon list`, `conmon next`, `conmon check`, `conmon health`, `conmon dedup-list`, `conmon ksi`, `conmon series`, `conmon release-series`, `ai-gov classify`, `ai-gov list`, `ai-gov show`, `ai-gov acquisition list`, `ai-gov acquisition show`, `evidence history`, `evidence show` |
| `editor` | `init`, `catalog import`, `gap analyze`, `risk generate`, `explain control`, `eval risk-determinism`, `collect nessus`, `collect greenbone`, `integrations jira push`, `integrations jira sync`, `integrations servicenow push`, `integrations tableau publish`, `integrations powerbi publish`, `tprm vendor add`, `tprm vendor edit`, `model-risk model add`, `model-risk model edit`, `governance challenge add`, `governance metrics add`, `governance metrics observe`, `governance workflow run`, `governance workflow advance`, `retention set`, `retention extend`, `retention transition`, `poam create`, `poam update`, `poam milestone add`, `poam milestone update`, `conmon watch`, `conmon mark-completed`, `ai-gov register`, `ai-gov update`, `ai-gov retire`, `ai-gov categorize-fips`, `ai-gov set-omb-impact`, `ai-gov set-high-impact`, `ai-gov set-practice`, `ai-gov acquisition register`, `ai-gov acquisition set-phase`, `evidence save` |
| `admin` | `mcp cimd-migrate`, `catalog remove`, `explain cache clear`, `tprm vendor delete`, `model-risk model delete`, `governance metrics delete`, `governance workflow delete`, `retention delete`, `poam delete` |

Three of the commands for a reader have an option that needs an editor:

- `collect release-cadence --persist` stores the result.
- `eval stub-smoke` publishes a signature in the public log of Sigstore when it
  signs its output. That is so with `--sign`, and in a GitHub Actions job with
  `id-token: write` unless you pass `--no-sign`.
- `traceability emit --sign-with-sigstore` publishes one, too.

Without a policy file every command runs.

### Files that do not exist

For most options a missing file is a usage error (2), because it is noticed
while the arguments are read. `gap diff` opens its reports itself, and
`oscal verify` its document, so there the answer is 1. A script is best off
treating 1 and 2 alike: there is no answer.

## Branch on the code in bash

`|| status=$?` stores the code. It also keeps a script that runs with `set -e`
from stopping at the command.

```bash
status=0
evidentia gap diff --base base.json --head head.json --fail-on-regression || status=$?

case "$status" in
  0) echo "No regression." ;;
  3) echo "This change makes compliance worse." ;;
  *) echo "No answer: gap diff ended with code $status." ;;
esac
exit "$status"
```

Some jobs only want the report, and an overdue cycle should not stop them. Accept
3 and let every other code fail:

```bash
evidentia conmon check --state-file cycles.yaml || [ $? -eq 3 ]
```

A pipe hides the code, because the shell returns the one of the last program in
it. Run `set -o pipefail` before a line such as
`evidentia gap diff --fail-on-regression | tee diff.txt`.

In PowerShell the code is in `$LASTEXITCODE`:

```powershell
evidentia gap diff --base base.json --head head.json --fail-on-regression
switch ($LASTEXITCODE) {
  0 { 'No regression.' }
  3 { 'This change makes compliance worse.' }
  default { "No answer: gap diff ended with code $LASTEXITCODE." }
}
exit $LASTEXITCODE
```

## Branch on the code in GitHub Actions

A step fails on every code except 0, so a gate needs nothing extra. To say why it
failed, store the code, print an annotation and pass the code on:

```yaml
- name: Compliance regression gate
  run: |
    status=0
    evidentia gap diff --base base.json --head head.json \
      --fail-on-regression --format github || status=$?
    case "$status" in
      0) ;;
      3) echo "::error title=Compliance regression::This change opens a gap or makes one worse." ;;
      *) echo "::error title=No answer::gap diff ended with code $status." ;;
    esac
    exit "$status"
```

A later step can act on the answer if the code is an output. This step passes
for 0 and 3 and fails for the rest:

```yaml
- name: Check the monitoring cycles
  id: cycles
  run: |
    status=0
    evidentia conmon check --state-file cycles.yaml || status=$?
    echo "status=$status" >> "$GITHUB_OUTPUT"
    [ "$status" -eq 0 ] || [ "$status" -eq 3 ]

- name: Tell the owners
  if: steps.cycles.outputs.status == '3'
  run: ./notify-owners.sh  # your own script
```

If you pipe the output of a command, add `shell: bash` to the step. The default
shell does not set `pipefail`, and that one does.

The [GitHub Action guide](github-action/README.md) has complete workflows.

## Moving from a version before v0.14.0

Before v0.14.0, 1 meant both "the command broke" and "the answer is no", and
several commands exited 0 whatever they found.

| Command | Outcome | Before | Now |
|---|---|---|---|
| Every command in the [table of roles](#commands-that-can-exit-77) except the 13 that asked before | A role policy that gives the caller too low a role | The command ran | 77 |
| `gap diff --fail-on-regression` | A regression | 1 | 3 |
| `gap diff --fail-on-regression` | A head report that leaves out a framework of the base report | 0 | 4 |
| `gap diff` | A report that does not exist | 2 | 1 |
| `gap analyze` | A framework whose catalog has no controls in force | 0 | 1 |
| `gap analyze` | Only blank framework names, such as `--frameworks ,` | 0 | 2 |
| `gap analyze` | An inventory whose `controls` is empty but not a list, such as `{}` | 0 | 1 |
| `gap analyze` | An OSCAL component definition or a CISO Assistant export with `{}` or an empty text where a list belongs | 0 | 1 |
| `gap analyze` | An OSCAL component definition with a requirement that has no `control-id` | 0 | 1 |
| `gap analyze` | A CSV inventory with a line that ends before the control ID, such as a total | 1 | 0 |
| `tprm dd-questionnaire ingest` | A questionnaire whose `format` is not known | 0 | 1 |
| `oscal verify` | A failed check | 1 | 3 |
| `oscal verify` | Nothing to check, or every check skipped | 0 | 5 |
| `oscal verify` | Embedded evidence that cannot be read or was taken out | 0 | 3 |
| `oscal verify` | A Sigstore bundle in offline mode, where that check is skipped | 1 | 0, 3 or 5, as the other checks decide |
| `oscal verify` | JSON that is not an OSCAL document | 0 | 1 |
| `oscal verify` | A document with two OSCAL models, or with a name that occurs twice in one object | 0 | 1 |
| `oscal verify` | A document that does not exist | 2 | 1 |
| `oscal verify` | `--expected-identity` without `--expected-issuer`, or the reverse | 0 or 1 | 2 |
| `eval verify` | A signature that is not valid | 1 | 3 |
| `eval verify` | Offline mode | 2 | 5 |
| `eval verify` | No Sigstore library installed | 2 | 1 |
| `eval stub-smoke`, `eval risk-determinism` | A failed check | 1 | 3 |
| `eval stub-smoke`, `eval risk-determinism` | A threshold that is not a number from 0 to 1 | 0 or 1 | 2 |
| `eval stub-smoke`, `eval risk-determinism` | Fewer than one sample | 1 | 2 |
| `eval risk-determinism` | A negative `--limit` | 0 or 1 | 2 |
| `eval risk-determinism` | One sample per gap and no other check | 0 | 5 |
| `eval risk-determinism` | A report without gaps | 2 | 5 |
| `eval risk-determinism` | `--check-faithfulness` and a gap without a claim to score | 0 | 4 |
| `eval risk-determinism` | An input file it cannot read, or a model client it cannot set up | 2 | 1 |
| `conmon check`, `conmon health`, `poam calendar` | Something is overdue | 0 | 3 |
| `conmon check`, `conmon health` | An unknown cadence in the state file | 0 | 4 |
| `conmon check`, `conmon health` | With `--evidence-store`, a record that cannot be read or a cadence whose evidence does not count | 0 | 4 |
| `poam calendar` | A record it cannot read | 0 | 4 |
| `conmon check`, `conmon health`, `poam calendar` | Nothing to check | 0 | 5 |
| `poam create` | With `--overwrite`, an item that would lose its history | 0 | 1 |
| `poam create`, `poam milestone add` | A milestone that is finished from the start and names no evidence | 0 | 1 |
| `poam create` | An item with two milestones that have the same ID | 0 | 1 |
| `poam update` | A status that goes back | 0 | 1 |
| `conmon series`, `conmon release-series` | A gap in the series | 0 | 3 |
| `conmon series`, `conmon release-series` | Too few observations | 0 | 4 |
| `conmon series` | No gap, but a record that may belong to the series cannot be read | 0 | 4 |
| `conmon watch` | Alerts without `--alert-dedup-file` | 1 | 2 |
| `doctor --check-air-gap` | A row to review | 0 | 3 |
| `doctor --check-air-gap` | `--config FILE`, and the model in FILE needs a review, but not the one in the `evidentia.yaml` of the working directory | 0 | 3 |
| `doctor --check-air-gap` | `--config FILE`, and only the model in the `evidentia.yaml` of the working directory needs a review | 3 | 0 |
| `mcp doctor` | A missing tool, or no framework | 1 | 3 |
| `collect` | An incomplete result | 1, or 0 without a word | 4 |
| `gap analyze --format oscal-ar` | A run record that says the embedded evidence is incomplete | 0 | 4 |
| `collect github` | A `--repo` that is not in the form `owner/repo` | 1 | 2 |
| `collect github`, `collect google-workspace` | A `--base-url` without `https://` or `http://`, or without a host | 1 | 2 |
| `collect bitsight`, `collect drata`, `collect securityscorecard`, `collect vanta` | A `--base-url` without `https://` or `http://`, or without a host | 0 or 1 | 2 |
| `collect okta`, `integrations tableau publish` | An `--org-url` or a `--server-url` without `https://`, or without a host | 1 | 2 |
| `collect databricks` | A `--workspace-url` without a host, such as `https://`. A host name without `https://` is still accepted. | 1 | 2 |
| `collect ocsf` | An `http://` address as `--input`, or one without a host | 1 | 2 |
| `collect google-workspace` | A blank `--customer` | 1 | 2 |
| `collect securityscorecard` | A malformed `--portfolio-id` | 1 | 2 |
| `collect sql` | An unknown `--adapter`, or a `--connection-uri` that the adapter refuses | 1 | 2 |
| `collect greenbone`, `collect nessus` | An unknown `--cadence-slug` | 1 | 2 |
| `ai-gov`, `governance`, `model-risk`, `poam`, `retention`, `tprm` | A value the option does not know, a malformed date, an ID that is not a UUID, or a missing option | 1 | 2 |
| `model-risk model list` | An unknown `--tier` or `--methodology`, which listed no models | 0 | 2 |
| `conmon next`, `conmon mark-completed` | An unknown cadence or a malformed date | 1 | 2 |
| `conmon ksi` | A malformed `--last-updated` | 1 | 2 |
| `conmon ksi` | A `--status-file` that is not UTF-8, or that has a date that does not exist, a value that does not fit its YAML tag, or a list where a name belongs | 1 | 2 |
| `catalog import` | No source, an unknown `--tier`, or `--native-profile` together with an option that it does not take | 1 | 2 |
| `explain control` | An unknown `--format`, or no `--framework` where `evidentia.yaml` does not name exactly one | 1 | 2 |
| `gap analyze` | An unknown `--format`, or no framework from `--frameworks` or `evidentia.yaml` | 1 | 2 |
| `init` | An unknown `--preset` | 1 | 2 |
| `risk generate` | Neither `--gaps` nor `--gap-id` | 1 | 2 |
| `risk quantify` | An unknown `--method`, or `--iterations` below 1 | 1 | 2 |
| `integrations jira push` | A `--severity` that holds an unknown name, which was passed over, or no name, such as `,` | 0 | 2 |
| `integrations jira status-map` | An unknown `--format`, which printed the tables | 0 | 2 |

Three things follow from that:

- A script that tests for 1 to find a regression or a bad signature has to test
  for 3. One that tests for any code other than 0 keeps working there.
- A job that runs a command which used to exit 0 can fail now. If it only wants
  the report, accept 3 as shown above.
- A script that tests for 1 to notice a wrong argument has to test for 2. That
  includes a malformed `--today` and an unknown `--format` of `gap diff`. Most of
  these messages moved to standard error, in the form
  `Invalid value for --option: reason`. Some commands ignored a wrong value and
  exited 0. They exit 2 now, and the table has 0 in its `Before` column.
