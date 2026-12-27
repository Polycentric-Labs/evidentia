# Evidentia GitHub Action — compliance-as-code for PRs

v0.7.0 ships a **composite action** at
[`.github/actions/gap-analysis/`](../../.github/actions/gap-analysis/)
that turns every pull request into a compliance check. The standalone
`allenfbyrd/evidentia-action` repo is archived in favor of this
consolidated subpath action.

```yaml
- uses: polycentric-labs/evidentia/.github/actions/gap-analysis@v0
  with:
    inventory: inventory.yaml
    frameworks: nist-800-53-rev5-moderate,soc2-tsc
    github-token: ${{ secrets.GITHUB_TOKEN }}
```

See the [composite-action README](../../.github/actions/gap-analysis/README.md)
for the full input/output surface, OSCAL AR + Sigstore signing options,
SHA-pinned variants for audit pipelines, and a migration guide from
`evidentia-action@v1`.

---

The rest of this document keeps the v0.3.0 hand-rolled-workflow pattern
for users who prefer a copy-paste workflow over the action wrapper.

v0.3.0 introduced `evidentia gap diff`, which turns every pull
request into a compliance check. This guide shows how to wire it into
GitHub Actions so your PRs block on compliance regressions the same way
they block on failing tests.

## What it does

On every PR:

1. Runs `evidentia gap analyze` against the committed inventory.
2. Compares the result against the `main`-branch baseline.
3. Posts the diff as a PR comment.
4. Fails the check (red ✗) if any new gaps were opened or severities
   increased — so the branch-protection rule "require compliance check
   to pass" actually stops regressions.

No commercial GRC tool does this at the PR level. Hyperproof has
"continuous control monitoring" but it's API-polling, not PR-diff-based.

## Minimal setup

Copy [`workflow-example.yml`](workflow-example.yml) into
`.github/workflows/evidentia.yml` in your repo, commit, and open a
PR.

```yaml
name: Compliance check
on:
  pull_request:
    branches: [main]
  push:
    branches: [main]  # so main-branch pushes refresh the baseline

permissions:
  contents: read
  pull-requests: write  # needed for PR-comment posting

jobs:
  compliance:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 2  # need HEAD~1 for the 'base' snapshot

      - uses: astral-sh/setup-uv@v3
        with:
          python-version: "3.12"

      - name: Install Evidentia
        run: uv tool install evidentia

      # --- Head (current PR state) ---
      - name: Analyze head (PR branch)
        run: |
          evidentia gap analyze \
            --inventory inventory.yaml \
            --frameworks nist-800-53-rev5-moderate,soc2-tsc \
            --output /tmp/head.json \
            --format json

      # --- Base (main branch state, cached across runs) ---
      - name: Check for main-branch baseline artifact
        id: baseline
        uses: actions/cache@v4
        with:
          path: /tmp/base.json
          key: evidentia-baseline-${{ github.base_ref || github.ref_name }}
          restore-keys: |
            evidentia-baseline-main

      - name: Regenerate baseline if missing
        if: steps.baseline.outputs.cache-hit != 'true' && github.event_name == 'push'
        run: |
          evidentia gap analyze \
            --inventory inventory.yaml \
            --frameworks nist-800-53-rev5-moderate,soc2-tsc \
            --output /tmp/base.json \
            --format json

      - name: Gap diff (PR-comment markdown)
        if: github.event_name == 'pull_request'
        id: diff
        run: |
          evidentia gap diff \
            --base /tmp/base.json \
            --head /tmp/head.json \
            --format markdown \
            --output /tmp/diff.md \
            --fail-on-regression

      - name: Post PR comment
        if: always() && github.event_name == 'pull_request'
        uses: actions/github-script@v7
        with:
          script: |
            const fs = require('fs');
            const body = fs.readFileSync('/tmp/diff.md', 'utf8');
            await github.rest.issues.createComment({
              issue_number: context.issue.number,
              owner: context.repo.owner,
              repo: context.repo.repo,
              body,
            });
```

## How the exit code works

`evidentia gap diff --fail-on-regression` ends with one of these codes:

| Exit code | Meaning |
|---|---|
| 0 | The two reports were compared and nothing got worse. |
| 1 | The reports could not be compared: one is missing or is not a gap report, or the gap store holds fewer than two. |
| 2 | An argument is wrong, for example an unknown `--format`. |
| 3 | A regression. |
| 4 | Nothing got worse, but the head report leaves out a framework of the base report. The gaps of that framework were not compared. |

The [exit code page](../exit-codes.md) covers the other commands.

A regression means that at least one of the following is true:

- **Opened** count > 0 (a new gap appeared in head that wasn't in base)
- **Severity increased** count > 0 (an existing gap got worse)

Severity decreases and gap closures do **not** fail the build — those
are good things.

Without `--fail-on-regression`, a regression is reported and the command
still exits 0. Useful for reporting-only runs.

Any non-zero code fails the step, so the workflows on this page need no
special handling. Versions before v0.14.0 exited 1 for a regression too,
and counted the gaps of a framework that head left out as closed.

## Required permissions

- `contents: read` — to check out the repo
- `pull-requests: write` — only needed if you want the PR-comment step
  to post the diff back

## Alternative output formats

If you'd rather surface the diff as GitHub Actions annotations (inline
on the Checks page) instead of a PR comment:

```yaml
      - name: Gap diff (GitHub annotations)
        run: |
          evidentia gap diff \
            --base /tmp/base.json \
            --head /tmp/head.json \
            --format github \
            --fail-on-regression
```

Each opened gap becomes a `::error::` line; each severity increase and
each framework that was not compared becomes a `::warning::`; each
closure becomes a `::notice::`. GitHub surfaces all three inline on the
workflow summary page.

## Reusable composite action (v0.7.0+)

v0.7.0 ships the consolidated composite action at
[`.github/actions/gap-analysis/`](../../.github/actions/gap-analysis/).
The full ~80-line workflow above collapses to:

```yaml
      - uses: polycentric-labs/evidentia/.github/actions/gap-analysis@v0
        with:
          inventory: inventory.yaml
          frameworks: nist-800-53-rev5-moderate,soc2-tsc
          github-token: ${{ secrets.GITHUB_TOKEN }}
```

The composite action handles cache restore, the sticky PR comment via
`marocchino/sticky-pull-request-comment@v2`, regression gating, and
optional OSCAL AR + Sigstore signing.

**Migrating from `allenfbyrd/evidentia-action@v1`**: that standalone repo
is archived as of v0.7.0. See the
[composite-action README's migration guide](../../.github/actions/gap-analysis/README.md#migrating-from-allenfbyrdevidentia-actionv1)
for the diff.

## Troubleshooting

**"cannot read the gap report /tmp/base.json"**: the cache didn't restore a
baseline and the current run isn't a push to `main`. Either run the workflow
manually on `main` once to seed the cache, or commit a pre-generated
`/tmp/base.json` to the repo (not recommended — keeps drift-prone
baseline in version control).

**Exit code 4 after a framework was removed**: the cached baseline still
covers that framework, so the pull request that removes it cannot pass the
gate. Deleting the caches first does not help: the gate then has no baseline
and exits 1. If you removed the framework on purpose:

1. Take `--fail-on-regression` out of the workflow in that pull request. The
   reports are still compared, and the comment names the framework that was
   left out.
2. After the merge, delete the `evidentia-baseline-*` caches of the
   repository (Actions, then Caches) and re-run the latest run of the
   workflow on `main`. It stores a baseline for the new list.
3. Put `--fail-on-regression` back in the next pull request.

If your branch rules let you merge with a failed check, step 2 is enough.

**PR comment has no content** — check that `pull-requests: write` is
granted in the workflow's `permissions:` block. GitHub 2023-03 tightened
defaults; without the explicit grant, the comment step silently no-ops.

**Stale baseline after a main merge** — `actions/cache` uses the cache
key, not invalidation semantics. After a main-branch push that changes
the baseline, the cached file is stale until `restore-keys` fails
(happens on the next unique branch). Workaround: add a `cache-key`
input that includes `${{ github.sha }}` for push events.
