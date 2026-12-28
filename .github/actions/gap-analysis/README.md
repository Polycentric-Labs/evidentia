# Evidentia gap analysis for GitHub Actions

This action checks your control inventory in every pull request. It analyzes the
inventory before and after the change, writes the difference into a comment, and
fails the check when a gap opens or an existing one becomes more severe. It can
also write an OSCAL Assessment Results document and sign it.

This page is the reference. The [guide](../../../docs/github-action/README.md)
goes through the setup.

> **Use v0.14.0 or a newer release.** In older releases the action installs a
> package without the `evidentia` command and stops with an error, unless an
> earlier step of the job has installed Evidentia already.

## Usage

```yaml
name: Compliance check

on:
  pull_request:
    branches: [main]
  push:
    branches: [main]

permissions:
  contents: read
  pull-requests: write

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

Replace `v0.14.0` with the
[newest release](https://github.com/Polycentric-Labs/evidentia/releases/latest).
A red check stops a merge only if it is one of the required status checks of the
branch, so add the job there.

### Which reference to use

| Reference | For whom |
|---|---|
| A release tag, `@vX.Y.Z` | Everybody. The rules of this repository block deleting a release tag and forcing it to another commit. |
| A commit SHA with the version in a comment | Audited pipelines. A SHA stays the same whatever happens to our repository, and the Pinned-Dependencies check of OpenSSF Scorecard asks for it. [Fix the other packages](#fix-the-other-packages) as well. |

Both forms fix the action and the Evidentia release, and Dependabot proposes new
releases for both. There is no floating tag such as `@v0`. The packages that
Evidentia needs are not fixed: in every run, pip installs the newest versions that
fit. The same reference can run other code next week than today.

The second form looks like this:

```yaml
- uses: polycentric-labs/evidentia/.github/actions/gap-analysis@<commit SHA>  # v0.14.0
  with:
    inventory: my-controls.yaml
    frameworks: nist-800-53-rev5-moderate,soc2-tsc
    github-token: ${{ secrets.GITHUB_TOKEN }}
```

This command prints the commit SHA of a release:

```bash
git ls-remote https://github.com/polycentric-labs/evidentia 'refs/tags/v0.14.0^{}'
```

### Fix the other packages

Put a constraints file into your repository, and name it in a step between the
checkout and the action:

```yaml
- name: Fix the packages that Evidentia needs
  shell: bash
  run: echo "PIP_CONSTRAINT=$GITHUB_WORKSPACE/.github/evidentia-constraints.txt" >> "$GITHUB_ENV"
```

The path has to be absolute. A runner that does not have the Python version yet, for
example a self-hosted one, installs it first. That starts pip in another folder, where
it does not find a relative path, and the job stops. pip splits the variable at spaces,
so the path of the workspace cannot have one.

Make the file with the operating system and the Python version of the job. The
action uses Python 3.12 unless you set `python-version`:

```bash
python3.12 -m venv evidentia-env
evidentia-env/bin/python -m pip install 'evidentia==0.14.0'
evidentia-env/bin/python -m pip freeze > .github/evidentia-constraints.txt
```

If the action [signs the document](#sign-the-document), add
`'evidentia-core[sigstore]==0.14.0'` to the second command.

- The file fixes versions. It has no hashes.
- Make it again for every new release of the action. With an old file you get the
  old Evidentia, and the warning "Evidentia X instead of Y".
- Security fixes of these packages also reach you only with a new file.
- The variable is for every pip in the later steps of the job, not only for the one of
  the action.

## What a pull request is compared with

The action analyzes the commit that the pull request starts from, in the same
run, with the same release of Evidentia and the same `frameworks` input. A
difference therefore comes from the change and not from an old report, and
nothing has to run on the main branch first. If the frameworks are listed in
`evidentia.yaml` instead, each side reads its own copy of that file.

`fetch-depth: 2` in the checkout step brings that commit along. Without it the
action fetches the commit itself. In a private repository that fails if the
checkout step has `persist-credentials: false`. With `sparse-checkout` or
`filter`, Git fetches the files of the commit later, so the same limit applies.

The workspace has to hold the pull request. If the checkout step has a `ref` that
leads somewhere else, the action stops with an error, because a comparison would
say nothing about the change. With `ref: ${{ github.head_ref }}` that depends on
the names of branches: a fork can call its branch like one of yours, and the step
then checks out yours. So leave `ref` out. An inventory in a checkout of an
unrelated repository is refused too, because a pull request here cannot change it.

The author of a pull request does not choose what it is compared with. The action
finds that commit through the one in which GitHub has merged the pull request for
this run. It never asks a branch of the checkout, because with
`repository: ${{ github.event.pull_request.head.repo.full_name }}` those are the
branches of the fork. If a `ref` names the head commit, the job has to fetch GitHub's
commit from your repository, and the check is red if it cannot. The result then says
what the branch changes, and not what the merge leads to.

Sometimes no commit has the inventory, because a step of the job writes it. Such
a pull request is compared with a recorded report. Every run on the base branch
that was started by `push`, `schedule`, `workflow_dispatch` or
`repository_dispatch` records one in the cache of the repository. The action
takes the report of the commit that the pull request starts from. If there is
none, it takes the newest one of the branch and says so in a notice. GitHub
deletes a cache entry that nobody has used for seven days, so give the workflow
of a quiet repository a `schedule`.

A recorded report is easier to fake than a commit. One commit of a pull request can
change the workflow so that it stores a report of its own, the next commit can undo
that, and GitHub's cache gives this report to the later runs of the same pull request.
The runs of a merge queue do not get it. The job summary says when a recorded report
was used.

For an inventory in the repository, the action analyzes the base commit and does not
ask for a recorded report. Sometimes that is not possible, for example because the job
cannot fetch the commit, or because a step writes the inventory before the action
reads it, be it in its own place, behind a link or in a submodule. A recorded report is
used then if there is one, and the warning "Compared with a recorded report" gives the
reason. So if you take pull requests from people that you do not know, keep the inventory
in the repository, and do not rely on a green check that has this warning. A generated
inventory has it too if the job cannot fetch the base commit, because nothing shows then
that the commit does not have the file.

When there is nothing to compare with, the action never calls that "no
regression". The result is `not-compared`, and the check fails. The one exception
is a pull request that adds the inventory. It passes with a warning, unless the
base branch has a recorded report of that inventory.

A pull request that moves the inventory is compared with the file in its old
place, even if a link or a note stays there. Git does not record a move. The action
looks for a file that the change removes or replaces and that is like the new one,
first among those with the same end of the path, such as `payroll.yaml` or
`payroll/my-controls.yaml`. That can lead to the inventory of another system, above all
if the file gets a new name as well. So the warning "The inventory was moved" names the
old place. Check that both files are for the same system. If the base commit already
has a file in the new place, for example because two inventories swap their names, the
action compares with that file, and there is no warning.

The action takes the inventory for a new one if the old and the new file have too little
in common: less than half of the larger one, because the change also rewrites or adds a
lot. It does the same if a note stays in the old place, and neither the old file nor the
note has 400 bytes. So move an inventory in one pull request, and rewrite or extend it in
the next. A copy of an inventory that stays in its place is a new one too, so look closely
at a pull request that changes the `inventory` input.

If you use a merge queue, add `merge_group:` to the triggers. The group is
compared with the commit that it starts from. Runs that a review starts, with
`pull_request_review` or `pull_request_review_comment`, compare the pull request
like any other run for it.

## Results

| `result` | The check | Meaning |
|---|---|---|
| `no-regression` | passes | Both sides were compared, and nothing got worse. |
| `regression` | fails with exit code 3 | A gap opened, or one became more severe. |
| `incomplete` | fails with exit code 4 | Nothing got worse, but a framework of the base branch is no longer analyzed. Its gaps were not compared. |
| `not-compared` | fails with exit code 5 | There was nothing to compare with. |

`fail-on-regression: 'false'` turns the last three into warnings. If Evidentia
itself fails, for example because of an error in the inventory, the check is red
in any case and the message has the title "Evidentia failed". Closed gaps and
lower severities never fail the check.

A run that is not for a pull request or a merge queue compares nothing, says
`not-compared`, and passes.

The result is in the job summary, in a comment that every later run of the pull
request updates, in annotations, and in a workflow artifact with all the files.
The [exit code page](../../../docs/exit-codes.md) explains the codes.

## Inputs

| Name | Required | Default | Description |
|---|---|---|---|
| `inventory` | yes | | Path to the control inventory (YAML, CSV or JSON). |
| `frameworks` | no | the list in `evidentia.yaml` | Comma-separated framework IDs. |
| `evidentia-version` | no | the release of the action | The Evidentia release to install: `0.14.0`, a range such as `>=0.14,<0.15`, or `latest`. With the default, the reference of the action also fixes the Evidentia release, but [not the packages that it needs](#fix-the-other-packages). |
| `python-version` | no | `3.12` | The Python version that Evidentia runs on. The other steps of the job keep the Python that they have. |
| `github-token` | yes | | `secrets.GITHUB_TOKEN`. Only the step that writes the comment gets it. |
| `fail-on-regression` | no | `true` | Whether the check fails, see [Results](#results). |
| `emit-oscal-ar` | no | `false` | Also write an OSCAL Assessment Results document. |
| `emit-sigstore-bundle` | no | `false` | Sign that document, see [Sign the document](#sign-the-document). |
| `output-dir` | no | `.evidentia-out` | Folder for the reports. A relative path starts in the workspace. |
| `wheel-dir` | no | | For testing the action itself: install the wheels in this folder and ignore `evidentia-version`. |

## Outputs

| Name | Description |
|---|---|
| `result` | `no-regression`, `regression`, `incomplete` or `not-compared`. |
| `gap-report-path` | `gap-report.json`, the analysis of this checkout. |
| `baseline-path` | `baseline-gap-report.json`, the report that this one was compared with. |
| `diff-markdown-path` | `diff.md`, the comparison as markdown. |
| `diff-json-path` | `diff.json`, the comparison as data. |
| `oscal-ar-path` | `oscal-ar.json`, the OSCAL document. |
| `sigstore-bundle-path` | `oscal-ar.sigstore.json`, the signature of that document. |
| `artifact-name` | The workflow artifact that keeps these files for 90 days. |
| `evidentia-version` | The Evidentia release that was installed. |

The paths are absolute, and a path is empty when its file was not written. The
outputs are there after a failed check too. A later step that reads them then
needs `if: ${{ !cancelled() }}`, because GitHub skips it otherwise.

## Required permissions

```yaml
permissions:
  contents: read         # check out the repository
  pull-requests: write   # comment on the pull request
  id-token: write        # only with emit-sigstore-bundle: 'true'
```

Without `pull-requests: write` the check still works, and a warning says that the
comment is missing.

## Pull requests from forks

GitHub gives the pull request of a fork a token that can only read, and no
identity to sign with. The check works all the same. Only the comment and the
signature are left out, and the job summary has the result.

Do not switch to `pull_request_target` to get the comment. A workflow with that
trigger has a token that can write, and its workspace holds the base branch, so
the change would never be analyzed. The action refuses to run there.

A pull request brings its own copy of the workflow file, so a change can also
turn the check off. Have a code owner review changes to `.github/workflows/`.

Keep `branches` in the trigger. The author can open a pull request for another branch
of yours, where the same gap is already open, and change its base branch later. That
starts no new run, and a green check stays green.

## More than one inventory

Use the action once for each inventory, and give each use its own `output-dir`.
Every use writes its own comment and its own artifact. GitHub skips a step after
a failed one, so the later uses need `if: ${{ !cancelled() }}`. A matrix with one
job for each inventory and `fail-fast: false` avoids that.

## Sign the document

Add `id-token: write` to the permissions of the workflow, and two inputs to the
step:

```yaml
- uses: polycentric-labs/evidentia/.github/actions/gap-analysis@v0.14.0
  with:
    inventory: my-controls.yaml
    frameworks: nist-800-53-rev5-moderate,soc2-tsc
    github-token: ${{ secrets.GITHUB_TOKEN }}
    emit-oscal-ar: 'true'
    emit-sigstore-bundle: 'true'
```

Sigstore signs with the identity of your workflow, so there is no key to look
after. The certificate names your repository, the workflow and the commit, and
Sigstore publishes it in a log that everybody can read. That also happens for a
private repository.

`evidentia oscal verify` looks for the signature under another name than the
action uses, so name the file. The identity below belongs to a run on the main
branch. In a pull request it ends with `@refs/pull/<number>/merge`.

```bash
evidentia oscal verify oscal-ar.json \
  --sigstore-bundle oscal-ar.sigstore.json \
  --require-signature \
  --expected-identity 'https://github.com/YOUR-ORG/YOUR-REPO/.github/workflows/compliance.yml@refs/heads/main' \
  --expected-issuer 'https://token.actions.githubusercontent.com'
```

The [Sigstore quickstart](../../../docs/sigstore-quickstart.md) has more about
signing and verifying.

## Requirements

- The runners that GitHub hosts work as they are, with Linux, macOS and Windows.
- A self-hosted runner needs version 2.327.1 or newer, Bash, Git and access to
  PyPI. pip reads its own variables, so a mirror can be set with `PIP_INDEX_URL`.
- The image of a job container needs Bash and Git 2.38 or newer. Without Git nothing
  is compared, and the check of a pull request stays red.
- Both need a system for which `actions/setup-python` has a Python. On Linux that
  is Ubuntu or Red Hat Enterprise Linux.
- GitHub's cache gives a recorded report only to a runner like the one that stored
  it: Windows is separate from the other systems, and so is a runner without `zstd`
  from one that has it. If a step writes your inventory, use the same kind of runner
  for pushes and for pull requests.
- GitHub Enterprise Server is not supported, because the action that uploads the
  reports does not run there.
- If your organization allows only listed actions, add `actions/setup-python`,
  `actions/cache`, `actions/upload-artifact` and
  `marocchino/sticky-pull-request-comment`. This action pins each of them to a
  commit SHA.

## Troubleshooting

The messages are on the page of the run, under Annotations.

| Message | What it means, and what helps |
|---|---|
| Compliance regression | The change opens a gap or makes one more severe. If that is intended, for example because the inventory now says what is really there, set `fail-on-regression: 'false'` in this pull request and take it out again in the next one. |
| Comparison incomplete | The change drops a framework from `evidentia.yaml`. The guide has [the steps](../../../docs/github-action/README.md#add-or-drop-a-framework) for a framework that is dropped or added on purpose. |
| Nothing was compared | The message gives the reason. The usual one is a base commit that the job cannot fetch: add `fetch-depth: 2` to the checkout step, and leave out `ref`. |
| The inventory was moved | The commit that the pull request starts from does not have the file in this place. The message names the one that it was compared with. If that is the inventory of another system, the result says nothing about the change: move or add this inventory in a pull request of its own. |
| Compared with a recorded report | A commit has the inventory or can have it, and the action could not analyze it there. The message says why. The author of a pull request can fake a recorded report, so look at the change to the inventory yourself. |
| Compared with an older report | The commit that the pull request starts from could not be analyzed and has no recorded report. The newest one of the branch was used, so a difference can come from something that happened in between. |
| The workspace does not hold the change | The checkout step has a `ref` that leads to another commit than the one that the run is for. Leave it out. If the branch has got a newer commit in the meantime, the run for that one has the result. In a run for a review, the pull request can also have a conflict with its base branch. |
| The workspace has more than the pull request | A step of the job has made a commit, or the branch has got a newer one since the run started. The message names the commit that was compared. |
| The start of the branch is unknown | The checkout step has a `ref`. Leave it out, and the job gets the commit in which GitHub has merged the pull request into its base branch. |
| No comment on the pull request | The job lacks the permission `pull-requests: write`. |
| No identity to sign with | The job lacks the permission `id-token: write`. |
| Evidentia could not be installed | pip's own message is in the log above. Often the release in `evidentia-version` does not exist or does not support the Python version. |
| Evidentia X instead of Y | The action belongs to release Y, and pip did not find it. If Y is brand new, PyPI does not have it yet: run the job again later, or use the action of the release before. If the job sets `PIP_CONSTRAINT`, [make that file again](#fix-the-other-packages). Otherwise Y does not support the version in `python-version`. |

## Migrating from `allenfbyrd/evidentia-action@v1`

The standalone `allenfbyrd/evidentia-action` repository is archived. GitHub still
resolves `uses:` lines that name it, but it gets no updates.

Before:

```yaml
- uses: allenfbyrd/evidentia-action@v1
  with:
    inventory: inventory.yaml
    frameworks: soc2-tsc
```

After:

```yaml
- uses: polycentric-labs/evidentia/.github/actions/gap-analysis@v0.14.0
  with:
    inventory: inventory.yaml
    frameworks: soc2-tsc
    github-token: ${{ secrets.GITHUB_TOKEN }}
```

What is different:

- `github-token` is required.
- `evidentia-version` chooses the release, and `emit-oscal-ar` and
  `emit-sigstore-bundle` are new.
- `base-ref` and `comment-tag` are gone. A pull request is compared with the
  commit that it starts from, and each inventory has its own comment.
- `result` takes the place of the output `is-regression`. The numbers of opened
  and closed gaps are under `summary` in the file that `diff-json-path` names.

## See also

- [Guide: compliance checks on pull requests](../../../docs/github-action/README.md)
- [Exit codes](../../../docs/exit-codes.md)
- [Sigstore quickstart](../../../docs/sigstore-quickstart.md)
- [Evidentia main README](../../../README.md)
