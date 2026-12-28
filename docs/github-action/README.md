# Compliance checks on pull requests with GitHub Actions

Evidentia can check every pull request the way a test suite does. It analyzes your
control inventory before and after the change, and the check fails when a gap opens
or an existing one becomes more severe.

The [gap analysis action](../../.github/actions/gap-analysis/README.md) does this in
one step. If you prefer to write the steps yourself, start
[further down](#without-the-action).

> **Use v0.14.0 or a newer release of the action.** Older ones stop with an error on
> a clean runner.

## Minimal setup

You need a control inventory in your repository. `evidentia init` writes a first
`my-controls.yaml`, and [Run a gap analysis](../wiki/2-guides/run-gap-analysis.md)
says how to find the IDs of your frameworks.

1. Copy [`workflow-example.yml`](workflow-example.yml) to
   `.github/workflows/compliance.yml`. Put in your inventory, your frameworks and the
   [newest release](https://github.com/Polycentric-Labs/evidentia/releases/latest).
2. Open a pull request. The check appears on it, and nothing has to run on `main`
   first.
3. Add the job `compliance` to the required status checks of `main`. Without that,
   GitHub lets people merge a pull request with a red check.

```yaml
name: Compliance check

on:
  pull_request:
    branches: [main]
  push:
    branches: [main]  # keeps a report of every state of the main branch

permissions:
  contents: read
  pull-requests: write  # for the comment on the pull request

jobs:
  compliance:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7
        with:
          fetch-depth: 2  # the pull request and the commit that it starts from

      - uses: polycentric-labs/evidentia/.github/actions/gap-analysis@v0.14.0
        with:
          inventory: my-controls.yaml
          frameworks: nist-800-53-rev5-moderate,soc2-tsc
          github-token: ${{ secrets.GITHUB_TOKEN }}
```

## What it does

For every pull request the action

1. installs Evidentia for itself and leaves the Python of your job alone,
2. analyzes the inventory as the pull request would leave it, and as it is in the
   commit that the pull request starts from,
3. writes the difference into a comment, which later runs update, and into the job
   summary,
4. keeps the reports as an artifact of the run for 90 days,
5. fails the check if a gap opened or became more severe, if a framework is no longer
   analyzed, or if there was nothing to compare with.

A pull request from a fork gets no comment, because GitHub gives it a token that can
only read. Everything else works there as well.

The [reference](../../.github/actions/gap-analysis/README.md) has all inputs and
outputs, the form with a commit SHA for audited pipelines, signed OSCAL documents,
the permissions, and a list of messages with what helps.

## Add or drop a framework

This is about frameworks that are listed in `evidentia.yaml`. Each side of the
comparison reads its own copy of that file, so a change to the list shows up as a
difference:

- A new framework opens all of its gaps at once. The result is `regression`.
- A framework that is dropped cannot be compared any more. The result is `incomplete`.

If you want the change:

1. Add `fail-on-regression: 'false'` to the action in that pull request. It is still
   compared, and the comment names the framework, but the check passes with a warning.
2. Take the input out again in the next pull request. That one is compared with the
   new list, so there is nothing to clean up.

If your branch rules let you merge with a failed check, you can do that instead.

Frameworks in the `frameworks` input of the action are used for both sides. The check
does not notice when one of them is added or dropped there, so look at changes to the
workflow file yourself.

## Without the action

These steps use the command directly. They write the difference to the job summary and
not into a comment, so they need no permission to write.

```yaml
name: Compliance check

on:
  pull_request:
    branches: [main]

permissions:
  contents: read

jobs:
  compliance:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7
        with:
          fetch-depth: 2  # HEAD is the merged pull request, HEAD^1 the commit that it starts from

      - uses: actions/setup-python@v7
        with:
          python-version: '3.12'

      - name: Install Evidentia
        run: pip install evidentia

      - name: Analyze the base commit
        run: |
          git worktree add --detach "$RUNNER_TEMP/base" HEAD^1
          cd "$RUNNER_TEMP/base"
          evidentia gap analyze \
            --inventory my-controls.yaml \
            --frameworks nist-800-53-rev5-moderate,soc2-tsc \
            --format json \
            --output "$RUNNER_TEMP/base.json"

      - name: Analyze the pull request
        run: |
          evidentia gap analyze \
            --inventory my-controls.yaml \
            --frameworks nist-800-53-rev5-moderate,soc2-tsc \
            --format json \
            --output "$RUNNER_TEMP/head.json"

      - name: Write the difference to the job summary
        run: |
          evidentia gap diff \
            --base "$RUNNER_TEMP/base.json" \
            --head "$RUNNER_TEMP/head.json" \
            --format markdown >> "$GITHUB_STEP_SUMMARY"

      - name: Stop a change that makes compliance worse
        run: |
          evidentia gap diff \
            --base "$RUNNER_TEMP/base.json" \
            --head "$RUNNER_TEMP/head.json" \
            --format github \
            --fail-on-regression
```

Analyze both commits in the same run, as this workflow does. A report of `main` that
was stored earlier can be older than the commit that the pull request starts from.

Merge your inventory before you add this workflow. A pull request that adds the
inventory fails in the step "Analyze the base commit", because that commit does not
have the file yet.

### If you copied an older workflow from this page

Before v0.14.0 this page showed a workflow that kept the report of `main` in the cache
under one fixed key. GitHub never changes a cache entry, so that report was stored once
and then stayed the same. Pull requests were compared with an old state of `main`, and
a gap that had been closed since could open again unnoticed. Replace that workflow with
one from this page. Its cache entry, `evidentia-baseline-main`, is of no use any more.

## How the exit code works

`evidentia gap diff --fail-on-regression` ends with one of these codes:

| Exit code | Meaning |
|---|---|
| 0 | The two reports were compared and nothing got worse. |
| 1 | The reports could not be compared: one is missing or is not a gap report, or the gap store holds fewer than two. |
| 2 | An argument is wrong, for example an unknown `--format`. |
| 3 | A regression. |
| 4 | Nothing got worse, but the head report leaves out a framework of the base report. The gaps of that framework were not compared. |

The action uses the same codes, and 5 when there was nothing to compare with. The
[exit code page](../exit-codes.md) covers the other commands.

A regression means that at least one of the following is true:

- **Opened** count > 0 (a new gap appeared in head that wasn't in base)
- **Severity increased** count > 0 (an existing gap got worse)

Severity decreases and gap closures do **not** fail the build. Those are good things.

Without `--fail-on-regression`, a regression is reported and the command still exits 0.
That is useful for reporting-only runs.

Any non-zero code fails the step, so the workflows on this page need no special
handling. Versions before v0.14.0 exited 1 for a regression too, and counted the gaps of
a framework that head left out as closed. The action knows the difference and judges by
the written comparison.

## Alternative output formats

| `--format` | Use |
|---|---|
| `github` | Annotations on the page of the run and in the pull request. Each opened gap is an error, each severity increase and each framework that was not compared a warning, and each closed gap a notice. GitHub shows at most ten of a kind for one step. |
| `markdown` | A comment, or the job summary as above. |
| `json` | Your own scripts. Write it to a file with `--output`: versions before v0.14.0 print a sentence after the JSON when `--fail-on-regression` finds something. |
| `console` | A table for people. This is the default. |
