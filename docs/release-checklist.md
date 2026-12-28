# Evidentia release checklist

> Step-6 deliverable from the v0.7.0 comprehensive pre-tag review
> (compiled 2026-04-25). Comprehensive per-release update list to
> ensure future consistency and uniformity in accordance with best
> GRC and DevSecOps practice. Run this checklist for every release -
> patch, minor, or major.
>
> **This checklist is self-referential** - Step 0 below is "review
> and update this checklist itself" so it stays current as the
> project evolves.
>
> Cross-link to: [testing-playbook.md](testing-playbook.md) (the
> operational test loop), [enterprise-grade.md](enterprise-grade.md)
> (the quality bar), [capability-matrix.md](capability-matrix.md)
> (last release's test snapshot), [ROADMAP.md](ROADMAP.md) (the
> current dev cycle and its scope; the top PLANNED entry links the
> active `docs/releases/plans/v<x>-plan.md` when one exists for the cycle).

---

## Step 0 - Review this checklist

Before doing anything else: **scan this document end-to-end** and
update any item that is now stale (new package added, new doc
created, new workflow added, etc.). A stale checklist gives you
false confidence; an honest checklist catches real bugs.

If the project has changed materially since the last release (new
package, new collector, new top-level config, new workflow), add
the corresponding new checklist items here.

**Last self-update**: 2026-12-26. Steps 2 to 4 describe what the version command does now.
Step 2.B adds release candidates and patches of an older version, and Step 9.7 has the one list of
checks after a candidate is published. Step 5 builds the packages with the locked build backend of
`release.yml`. Since 2026-10-18, it runs mypy once per package root
with `--strict-optional`. A container base refresh repeats the DHI publisher verification
recorded in [dockerfile-pinning.md](dockerfile-pinning.md) for the new digest. The
V13-05 file-import scope and V13-18 correspondence amendments of 2026-09-21 remain in
force.

---

## Step 1 - Pre-release scope confirmation

Before writing any code for a release:

- [ ] Read `docs/releases/plans/v<X.Y>-plan.md` (or `docs/ROADMAP.md` if no plan
      doc exists for this release). Confirm scope is locked.
- [ ] For v0.13, apply the
      [V13-05 owner amendment](releases/plans/v0.13-plan.md#v13-05-owner-scope-amendment-2026-09-21):
      the v0.13 scope is Nessus v2 and Greenbone GMP file imports.
      Record Tenable.io, Qualys VMDR, Rapid7 InsightVM and AWS Inspector
      API pollers as deferred, with the priority, design, credential,
      entitlement and verification decisions in the
      [roadmap follow-up](ROADMAP.md#deferred--rejected-items).
      Importer evidence does not establish live-provider acceptance.
- [ ] Verify any required design decisions for this release are
      decided (e.g., v0.7.1 had 4 design decisions D1-D4).
- [ ] Confirm any deferred items from the prior release's
      `capability-matrix.md` HIGH bucket are scheduled or explicitly
      re-deferred.
- [ ] For v0.13, record the [V13-18 owner-approved sending deferral](releases/plans/v0.13-plan.md#v13-18-owner-correspondence-amendment-2026-09-21).
      Sending licensing letters is not a prerequisite for this tag. Confirm
      all existing content and use permission gates remain in force, including
      FINOS CCC's separate exclusion, and retain the
      [roadmap follow-up](ROADMAP.md#deferred--rejected-items). No send or
      permission receipt is implied by this scope decision.
- [ ] Prepare a release tracking issue if needed; create it only with publication authority.

---

## Step 2 - Version bumps + dependency pins

A version is `X.Y.Z`, or `X.Y.ZrcN` for a release candidate, where N starts at 1. The tag is the
version with a `v` in front. The scripts accept no other spelling. To publish a candidate, read
Step 2.B as well.

For every release (patch / minor / major):

- [ ] Write the release notes first and commit them (Step 3). The version command needs a clean
      tree.
- [ ] Run the version command as a dry run and read its list of edits, then run it for real:

  ```bash
  uv run --no-sync python scripts/bump_version.py --to X.Y.Z --dry-run
  uv run --no-sync python scripts/bump_version.py --to X.Y.Z
  uv lock --check
  ```

  It works out every edit before it writes the first file. When something is missing, or the
  version does not come next, it changes nothing and says what to do.
- [ ] Inspect the complete diff. The next items say what has to be in it.
- [ ] `version = "X.Y.Z"` in **all 9** pyproject.toml files (the workspace root and eight packages):
  - `pyproject.toml` (workspace root)
  - `packages/evidentia/pyproject.toml`
  - `packages/evidentia-core/pyproject.toml`
  - `packages/evidentia-ai/pyproject.toml`
  - `packages/evidentia-collectors/pyproject.toml`
  - `packages/evidentia-integrations/pyproject.toml`
  - `packages/evidentia-api/pyproject.toml`
  - `packages/evidentia-mcp/pyproject.toml`
  - `packages/evidentia-eval/pyproject.toml`
- [ ] `"version": "X.Y.Z"` in `packages/evidentia-ui/package.json` and `openapi.json`, and in the
      two places where `package-lock.json` names the console itself: at the top and in
      `packages[""]`. No other line of that lock changes.
- [ ] **Inter-package dependency constraints**, `>=X.Y.Z,<X.(Y+1).0`. Inspect every
      Evidentia dependency in package manifests, including extras, and preserve the
      intended compatibility upper bounds.
      Verify that a clean install resolves the release packages together.
- [ ] **Why this matters**: Step 3 of the v0.7.0 review caught a real
      bug where `version = "..."` was bumped but inter-package pins
      were not, producing a within-release version mismatch for raw
      pip users (commit `25ccca8`).
- [ ] The version of the nine workspace members in `uv.lock`. The command leaves every
      other package in the lock as it is.
- [ ] For a final release, every line that names the current release for a reader. The canonical
      version manifest, `scripts/version_tracked_files.yaml`, lists them.
- [ ] The release list in `README.md`, the release block in `CHANGELOG.md` (Step 3), the cycle
      headings in `docs/ROADMAP.md` (Step 4) and the wiki mirrors of the changed files.
- [ ] Regenerate and review the npm lock in an isolated checkout. Reuse qualified
      dependencies only within their recorded scope.
- [ ] Run `scripts/check_version_consistency.py`.
- [ ] Run `scripts/check_version_limits.py --enforce-dates`. The tag-time `gate` job
      runs the same command and stops the release when a review date in
      `scripts/version_limits.yaml` has passed. Read its warnings too: a date up to 14
      days away can pass before the tag.
- [ ] **At Pydantic major-version upgrades** (v0.9.5 F-V94-S11 INFO):
      audit the AI-gov idempotency body-hash. The hash is computed
      via `hashlib.sha256(json.dumps(model.model_dump(mode="json"),
      sort_keys=True))` in `evidentia_api.routers.ai_gov`. Pydantic
      changes the canonical form across some majors (e.g., default
      datetime serializer, enum dump shape), which would make
      previously-stored idempotency keys produce different hashes
      and silently appear as "different body" → 409 Conflict on
      legitimate replays after upgrade. Mitigation: at the
      Pydantic-upgrade commit, snapshot the existing idempotency
      store via `mv _idempotency.json _idempotency.pre-pydantic-N.json`
      so the new key/hash mapping starts fresh + the prior state is
      preserved for audit. Document the version transition in the
      CHANGELOG.

---

## Step 2.A - Pre-publish credential readiness check (LL-V105-1)

> Added v0.10.6 per the v0.10.5 partial-publish lesson-learned
> (LL-V105-1). For every release that introduces a new PyPI-published
> workspace package, the pending publisher MUST be configured on PyPI
> BEFORE tagging. A configured pending publisher can create its project on the
> first successful authorized upload.

For every release:

- [ ] Identify any workspace packages new to this release:

  ```bash
  diff <(git ls-tree HEAD packages/ --name-only) <(git ls-tree <prev-tag> packages/ --name-only)
  ```

- [ ] For each new package, check whether it exists on PyPI:

  ```bash
  for pkg in $new_packages; do
    curl -sI "https://pypi.org/pypi/${pkg}/json" -o /dev/null -w "${pkg}: %{http_code}\n"
  done
  ```

- [ ] If any package returns 404, the release MUST NOT tag until a pending publisher is configured at:
  https://pypi.org/manage/account/publishing/
  Configure with: PyPI Project Name = `<package>`, Owner = `Polycentric-Labs`,
  Repository name = `evidentia`, Workflow name = `release.yml`,
  Environment name = `pypi`.
- [ ] For an existing project, verify its Trusted Publisher configuration. For a
      new project, verify the pending publisher in the authorized owner account.
      HTTP 404 alone neither proves nor disproves pending-publisher readiness.
      A pending publisher does not reserve the project name. See the
      [PyPI pending-publisher documentation](https://docs.pypi.org/trusted-publishers/creating-a-project-through-oidc/).

**Failure mode this prevents**: partial PyPI publish chain halt. v0.10.5's
publish step bailed at `evidentia-eval-0.10.5-py3-none-any.whl` because
no pending publisher existed for the new package, leaving 3 of 8
packages unpublished. Recovery required PyPI dashboard work + workflow
re-run.

---

## Step 2.B - Release candidates (X.Y.ZrcN)

A candidate is a complete release that installers pass over unless somebody asks for it. Publish
one when the plan of the release calls for it, as the
[v1.0 review protocol](releases/plans/v1.0-review-protocol.md) does, or when `release.yml` or a
PyPI Trusted Publisher claim has changed.

While a candidate is out, two versions are in use. The *current build* is the version in
`packages/evidentia-core/pyproject.toml`. The *latest final release* is the newest final block in
`CHANGELOG.md`, and it stays the version that readers are told to install. In
`scripts/version_tracked_files.yaml` the field `follows` says which of the two a tracked file or an
anchored line has to match, and `scripts/check_version_consistency.py` checks both.

| What | Candidate | Final release |
|---|---|---|
| Package versions, inter-package constraints, `uv.lock`, the UI's `package.json`, `package-lock.json` and `openapi.json` | move | move |
| The release block in `CHANGELOG.md` | opened or renamed | renamed, or opened when there was no candidate |
| Every line that names the current release for a reader: the entries with `follows: latest_final`, such as `SECURITY.md`, the install and verification pages, `docker/requirements.in`, `CITATION.cff` and the marketplace plugin, and the release list in `README.md` | stay | move |
| Cycle headings in `docs/ROADMAP.md` | stay | move with `X.Y.0` |

The container image of a candidate contains the candidate although `docker/requirements.in` stays:
`release.yml` compiles its requirements from the tag and the wheels of the same run.

To publish the candidate `X.Y.Zrc1`:

- [ ] Write the notes under `## [Unreleased]` and commit them, then run the version command from
      Step 2 with `--to X.Y.Zrc1`. `X.Y.Z` is the next patch, minor or major version.
- [ ] Go through Steps 5 to 9 with `X.Y.Zrc1` as the version. The tag is `vX.Y.Zrc1`, for example
      `v1.0.0rc1`, with no dash and no dot before `rc`. It is signed and approved like any other.
- [ ] After publication, go to [Step 9.7](#step-97---release-candidates-in-the-workflows). It says
      which checks a workflow does by itself, and it lists the ones that are left for a person.

The next candidate takes the same steps with `rc2`; the command does not skip a number.

To install a candidate, use the commands on its Release page, for pip or for uv. They name each
package with `==`, so they always bring this version of all of them. A shorter command,
`pip install "evidentia[gui,mcp]==X.Y.Zrc1"`, does that only while the candidate is the newest
build; with uv it needs version 0.12 or later. The constraints between the packages are lower
bounds, so an installer takes the newest siblings that it may, up to the next minor version. An
older candidate therefore comes with the siblings of a later build. So does a final release when
pre-releases are allowed: with `pip install --pre` or `uv pip install --prerelease=allow`,
`evidentia==0.14.0` comes with the siblings of `0.14.1rc1` once that is out. Either way, all eight
packages come only with the extras `gui` and `mcp`. Without them it is six.

To cut the final release from the last candidate:

- [ ] Compare the tree with the tag of that candidate: `git diff --stat vX.Y.ZrcN`. The final
      release contains what was tested. If code, dependencies or the release path changed since
      then, publish another candidate first.
- [ ] Run the version command with `--to X.Y.Z`. It needs no new notes. The block of the candidate
      becomes the block of the release, and the lines for readers move now.
- [ ] Go on with Step 4 and the steps after it.
- [ ] Before the tag, compare `evidentia-container-requirements.txt` from the Release of that
      candidate with the same file of a preflight. The image gets its third-party packages from PyPI
      anew for each release, so a dependency can move while the tree stays the same. The commands are
      at the end of [Step 9.7](#step-97---release-candidates-in-the-workflows).

`tests/unit/test_scripts/test_release_transitions.py` takes a copy of the repository through these
steps each time the unit tests run.

To patch the latest final release while a candidate is out, leave `main` at the candidate and work
on a maintenance branch. For `0.13.4` during `0.14.0rc1`:

- [ ] Start the branch at the tag of the last final release:
      `git switch -c release/v0.13.4 v0.13.3`. Bring in the fix, and make sure that `main` has it
      too, or the next candidate goes out without it.
- [ ] Go through Steps 2 to 9 on that branch, and tag its last commit instead of one on `main`. The
      required checks run only for `main`, so run Step 5 in full and start the preflight of
      Step 5.6 with `--ref release/v0.13.4`.
  - Tags up to `v0.13.3` have the old version command. It leaves the heading in `CHANGELOG.md`, the
    console's own version in `packages/evidentia-ui/package-lock.json`, `uv.lock`, the release list
    in `README.md` and the wiki mirrors as they are. On a branch from such a tag, change the first
    two by hand after the command. Rename the heading the way Step 3 shows it. In the console lock,
    set the version at the top and in `packages[""]`; the consistency check in such a tag passes
    without it. Then run `uv lock`, `python scripts/gen_readme_releases.py` and
    `python scripts/wiki/sync_mirrors.py`.
- [ ] After publication, carry the release over to `main` in a pull request. Package versions,
      constraints and `uv.lock` stay at the candidate; do not merge the branch.
  - Copy the block of `0.13.4` into `CHANGELOG.md`, directly below the block of the candidate.
  - `python scripts/check_version_consistency.py` now names every file with a line that has to move
    to `0.13.4`. Take those lines from the release with
    `git diff v0.13.3 v0.13.4 -- <those files> | git apply --3way`, and resolve what conflicts.
  - Run `python scripts/gen_readme_releases.py` and `python scripts/wiki/sync_mirrors.py`, then the
    consistency check again.

The next candidate and the final release then come from `main` as described above.

After 1.0, an older minor version can get a patch too ([EOL.md](EOL.md)). For `1.0.4` while `1.1.0`
is out, take the same steps on a branch from the last tag of that version:
`git switch -c release/v1.0.4 v1.0.3`. Two things are different:

- [ ] `1.1.0` stays the latest release. `release.yml` compares the tag with the release that GitHub
      marks as the latest one, and an older version gets neither the `latest` container tag nor that
      mark. Check both after publication. The documentation site shows `main` and does not change.
- [ ] On `main`, the block of `1.0.4` goes directly above the block of `1.0.3`, below those of `1.1`.
      No line for readers moves to `1.0.4`. Only the release list in `README.md` and the wiki mirrors
      have to be written again.

---

## Step 3 - CHANGELOG

- [ ] Write a 2-3 paragraph release-summary block at the top of
      `## [Unreleased]`. Include test count (`uv run pytest -q | tail -1`),
      headline features, and a cross-link to any deliverable docs
      from a pre-tag review (e.g., positioning-and-value.md,
      capability-matrix.md, vX.Y.Z+1-plan.md).
- [ ] Add a "Deferred to vX.Y.Z+1" section if applicable, with
      design rationale.
- [ ] Verify CHANGELOG renders cleanly in Markdown preview, and commit it.
- [ ] Leave the heading to the version command. It turns `## [Unreleased]` into
      `## [X.Y.Z] - YYYY-MM-DD` and opens an empty `## [Unreleased]` above it.

There is one cumulative block per target version:

- While candidates are out, the heading reads `## [X.Y.ZrcN] - YYYY-MM-DD`. The next candidate, or
  the final release, renames that heading, sets the new date and adds what is under
  `## [Unreleased]` to the block. The text of an earlier candidate stays on its own GitHub Release
  page.
- The release list in `README.md` and the roadmap check look at final releases only, so a
  candidate does not appear there. That is intended.
- The entry of the final release in that list is made from the theme and the first bullets of the
  block. Leave the number of the candidate out of both. The bump to the final release stops at an
  entry that names it.
- The text of a release page has to reach 1500 bytes, for a candidate as well.
  `verify-changelog.yml` and `release.yml` check that, and so does the version command.
- GitHub takes at most 125,000 characters. If the block is longer than its page can be, the
  page has the introduction, the headline of each entry and the whole Security section, with a
  link to the rest. So begin each entry with a bold sentence that says what changed. If even
  that is too long, the version command and `verify-changelog.yml` stop.

---

## Step 4 - Documentation refresh

- [ ] Update `docs/ROADMAP.md`:
  - The version command has moved the cycle headings of an `X.Y.0` release: the released cycle
    from `PLANNED` to `SHIPPED`, and the next `RESERVED` cycle to `PLANNED`. That cycle has to have
    its heading, with a link to its plan under `docs/releases/plans/`, before the command runs.
    A `SHIPPED` heading says that the changelog has the release block, not that the release is
    public. A candidate and a patch release leave the headings alone.
  - Add the release summary and mark it ready for tag approval once verified.
    Mark it SHIPPED only after publication and post-release verification.
  - Reword the `Last updated` line in the header. The command changes only the version in it.
  - Run `python scripts/wiki/sync_mirrors.py` after these edits.
- [ ] Update `docs/enterprise-grade.md` if any BLOCKER / HIGH /
      MEDIUM / LOW items moved status. Refresh the BLOCKER score.
- [ ] Verify `README.md` "Current status" section reflects the new
      version. Update version-callout banners.
- [ ] If a `docs/positioning-and-value.md` re-sync is due (quarterly
      cadence, see Step 11):
  - Re-run the 7 research streams that the note at the top of that page names
  - Snapshot the prior version as `docs/positioning-and-value-YYYY-Q[N].md`
  - Promote new synthesis to canonical `docs/positioning-and-value.md`
  - Update the version-history table in the doc
- [ ] Update `docs/log-schema.md` if any new `EventAction` entries
      were added in this release.
- [ ] If new CLI commands or REST endpoints were added, update the
      counts and command lists in:
  - `README.md` §3.4 (REST endpoint count) + §"Typer + Rich CLI"
  - `docs/capability-matrix.md` §Surface tier 7 / 8
- [ ] If the OpenSSF Best Practices badge tier changed in this
      release cycle (Passing → Silver, Silver → Gold), verify the
      [README badge embed](../README.md) renders the correct tier
      and add a CHANGELOG entry under "Added" or "Changed"
      referencing the new tier. Roadmap:
      [`docs/openssf-best-practices-badge.md`](openssf-best-practices-badge.md).

---

## Step 5 - Test gate

Run from a clean worktree:

```bash
uv sync --all-extras --all-packages
uv run --no-sync ruff check
uv run --no-sync ruff format --check .
typing_failed=0
for package in \
  evidentia-core evidentia-collectors evidentia-api evidentia-ai \
  evidentia-integrations evidentia evidentia-mcp evidentia-eval
do
  if ! uv run --no-sync python -m mypy "packages/$package" --strict-optional; then
    printf 'mypy failed for %s\n' "$package" >&2
    typing_failed=1
  fi
done
if [ "$typing_failed" -ne 0 ]; then
  exit 1
fi
uv run --no-sync python -m pytest -q --cov=packages
uv build --all-packages --build-constraints .github/workflows/requirements/release-build.txt --require-hashes
uvx --from twine==7.0.0 twine check dist/*
# v0.9.9 - supply-chain gate. Generates the CycloneDX SBOM and scans
# it with osv-scanner: surfaces transitive + DISPUTED advisories the
# Dependabot alert feed suppresses. Requires osv-scanner on PATH (the
# pinned v2.4.0 binary from github.com/google/osv-scanner/releases, or
# `brew install osv-scanner`). This is the SAME shared script CI's
# `osv-scan` job runs - gate and CI stay in lockstep by construction.
uv run --no-sync python scripts/run_osv_scan.py
# v0.10.7 - workflow least-privilege gate. Fails (exit 2) if any
# .github/workflows/*.yml grants a top-level `write` scope without a
# `# JUSTIFIED: <reason>` comment on the line above its `permissions:`
# key. JUSTIFIED workflows (issue-opening bot, PR-comment smoke tests)
# are accepted exceptions. Same `--strict` check CI's
# `verify-workflow-perms.yml` job runs - gate and CI stay in lockstep.
uv run --no-sync python scripts/audit_workflow_permissions.py --strict
```

**For releases that touch the container or release dependency closure**,
validate the container before tag approval. The current `release.yml` builds
and checks wheels, SBOMs and a container from local wheels before either
publish job. The required container smoke workflow also runs for PRs and
merge groups, using its step-level relevance policy.

Use the reviewed release preflight in Step 5.6 when authorized, or the
equivalent isolated local build and smoke checks. Check the exact platform,
version, non-root user and `/api/health` response. Preserve failed attempts.
Container execution and any workflow dispatch still require their applicable
authority; this checklist does not grant it.

Acceptance:

- [ ] ruff: `All checks passed!`
- [ ] ruff format: `N files already formatted`, no `Would reformat` line
- [ ] mypy: `Success: no issues found in N source files`
- [ ] Record current pytest totals, failures, skips, warnings and platform
      scope. Every required suite must pass; explain each skip and preserve
      any exact owner-approved exception. Historical counts are not acceptance.
- [ ] `uv build --all-packages`: 8 evidentia-* wheels + sdists at the
      new version (no shim wheels)
- [ ] `twine check dist/*`: every distribution PASSED
- [ ] (v0.9.9+) `scripts/run_osv_scan.py`: `PASS: osv-scanner found no
      un-allowlisted vulnerabilities`. Accepted findings live in
      `osv-scanner.toml`, each with a reason + an `ignoreUntil`
      re-validation date. CI's `osv-scan` job runs the identical
      shared script (gate-fidelity: CI and this checklist run one
      check, not two).
- [ ] (v0.10.7+) `scripts/audit_workflow_permissions.py --strict`:
      exit 0 (`STRICT: PASS`). Any workflow with a top-level `write`
      scope must carry a `# JUSTIFIED: <reason>` comment above its
      `permissions:` key, else the gate fails. CI's
      `verify-workflow-perms.yml` job runs the identical `--strict`
      check (gate-fidelity: CI and this checklist run one check).
- [ ] (If Dockerfile / container-build.yml touched) local
      `docker build` succeeds; in-image `evidentia version` and
      `evidentia catalog list` return expected output
- [ ] For a final release, `docker/requirements.in` names the new version
      (`evidentia[gui]==X.Y.Z`); the version command sets it. For a candidate
      it stays at the latest final release. The `Dockerfile` names no version
- [ ] The health check of the image asks `/api/health`, NOT `/health`: the
      web console answers that one even when the API is broken. A local
      `docker build` installs the list in `docker/requirements.txt`, so its
      image contains a published release and not the new version. The
      preflight of Step 5.6 builds and checks the image of the new version

---

## Step 5.5 - Doc consistency sweep (v0.7.12+)

Every release MUST run a doc-consistency sweep before the tag, so
that all pages say the same thing about the new version.

Cross-doc invariants to verify (pre-tag):

- [ ] **Test count** consistent across README, CHANGELOG, recent
      docs: bump to current release's pytest count
- [ ] **Source-file count** consistent ("across N source files")
- [ ] **Bundled catalog count** consistent with the current registry and
      verified CLI/API output. Do not reuse a historical count.
- [ ] **Package count** consistent: eight Python distributions, evidentia,
      evidentia-core, evidentia-ai, evidentia-collectors, evidentia-integrations,
      evidentia-api, evidentia-mcp and evidentia-eval. The workspace root is
      virtual; evidentia-ui is a Vite project, not a Python distribution.
- [ ] **Latest version references** match the current release
      (no straggler "v0.7.X" where X is one or more behind).
      While a candidate is out, that is the latest final release
- [ ] **Cross-doc links resolve** - each relative Markdown link
      points at an existing file
- [ ] **Feature-claim consistency** - same feature described
      same way across README + docs/positioning-and-value.md +
      docs/capability-matrix.md
- [ ] **Capability-matrix freshness** - surfaces tested count +
      revalidation date current
- [ ] **Claim-bearing deltas are verifier-sourced (G28 inversion;
      added 2026-07-19)** - every NEW claim-bearing sentence in the
      capability-matrix / threat-model deltas is written FROM a
      `doc-runtime-verifier` PASS (or an equivalently exercised
      behavior), BEFORE the release-prep commit - never drafted from
      memory during release-prep. Rationale: all three v0.11.0
      self-inflicted doc overclaims (F-V0110-4/6/7), and prior cycles'
      G28 findings, were introduced at release-prep time from memory.
      Scope: claim-bearing prose only (mechanisms, gates, active
      behavior); CHANGELOG narrative is exempt.
- [ ] **threat-model.md delta** - append a v{X.Y.Z}-delta sub-
      section covering any new public surface
- [ ] **enterprise-grade.md** - every BLOCKER / HIGH / MEDIUM /
      LOW row reflects current shipped state
- [ ] **ROADMAP.md** reflects the actual release boundary (Step 4). Mark the
      release summary SHIPPED after verified publication.
- [ ] **AI-assistance acknowledgment** in README - Allen's
      per-release manual update; flag if missing

Apply via Grep/Edit; commit as a single
`docs(consistency):` commit per release.

---

## Step 5.6 - Release preflight dry-run (required if the release path changed, v0.10.17+)

If `release.yml`, a script that it runs, the `Dockerfile` or a locked dependency
changed since the last tag, a green preflight on the exact commit is a condition for the
tag, because a build that fails after the tag uses up the version. Otherwise it is
optional. Run it on the day of the tag: the advisory gate depends on the date. The
**release preflight** is a `workflow_dispatch` on `release.yml` that executes
the FULL pre-publish path on a runner (the SSOT gate suite + wheels + per-package
SBOMs + the reproducible-build double-build + the container-built-FROM-LOCAL-WHEELS
and all the image smoke tests) **without publishing anything**. It catches the
classes that historically surfaced only at tag time - a base/dep regression, a
`uvx` exit-127, a `pip-compile` hash mismatch (the v0.10.14 / v0.10.15 ghost-tag
failures).

```bash
# After explicit dispatch approval, run on the verified release commit:
gh workflow run release.yml --ref main
# then watch it:
gh run watch "$(gh run list --workflow release.yml --event workflow_dispatch \
  --limit 1 --json databaseId --jq '.[0].databaseId')"
```

Publish-safe by construction: `tag-guard` and both publish jobs require
`github.event_name == 'push'`, so a dispatch - even one selected on a `v*` tag
ref - yields `publishable=false` and `publish-pypi` / `publish-container` SKIP.
The `pypi` / `ghcr` deployment environments are independently restricted to `v*`
**tag** refs (with required reviewers), a second, platform-level belt.

Acceptance:

- [ ] The preflight dispatch run is GREEN through `build` (gate + build +
      reproducible-build check + container smoke all pass)
- [ ] `publish-pypi` and `publish-container` show **skipped** - confirm nothing
      published on the dispatch

---

## Step 5.7 - Rehearsal on TestPyPI (prepared, not in use)

The preflight uploads nothing, so the first upload of a release is the real one. `release.yml` could
send a candidate to TestPyPI before its tag exists. It has no job for that, because the job can only
fail until the maintainer has done this setup once:

1. **GitHub environment.** Open
   `https://github.com/Polycentric-Labs/evidentia/settings/environments`.
   - Click **New environment**, enter the name `testpypi` and click **Configure environment**.
   - Select **Required reviewers**, enter your own name and click **Save protection rules**.
   - Under the deployment branches choose **Selected branches and tags**. Click
     **Add deployment branch or tag rule**, choose the ref type **Branch**, enter the name pattern
     `main` and click **Add rule**. The rehearsal runs on `main`, before the tag.
2. **TestPyPI account.** An account on PyPI does not work there. The new one needs a confirmed email
   address and two-factor authentication, or the token page, the publisher pages and the upload in
   steps 3 and 4 refuse it.
   - Register at `https://test.pypi.org/account/register/` and open the link in the email that you get.
   - At `https://test.pypi.org/manage/account/two-factor/` click **Generate recovery codes**. Store the
     codes, click **Continue**, enter one of them and click **Verify**. That code is then used up.
   - Click **Add 2FA with authentication application**, scan the QR code, enter the six digits from the
     app and click **Set up application**. The button for a security device works as well.
3. **The eight projects.** Upload the latest final release once by hand. All eight names were free on
   2026-12-25.
   - At `https://test.pypi.org/manage/account/token/` enter a token name, choose the scope
     **Entire account (all projects)** and create the token.
   - Run these commands and paste the token when `twine` asks for it:

     ```bash
     for name in evidentia evidentia-{ai,api,collectors,core,eval,integrations,mcp}; do
       pip download --no-deps --dest first-upload "${name}==X.Y.Z"
     done
     uvx twine upload --repository testpypi first-upload/*
     ```

   - Remove the token at `https://test.pypi.org/manage/account/`: **Options** in its row, then
     **Remove token**.
4. **Trusted publishers.** For each of the eight projects open
   `https://test.pypi.org/manage/project/<name>/settings/publishing/`. For GitHub, enter the owner
   `Polycentric-Labs`, the repository name `evidentia`, the workflow name `release.yml` and the
   environment name `testpypi`, then click **Add**.

Pending publishers cannot replace step 3. An account can have three of them at a time, and TestPyPI
takes only one for the same repository, workflow and environment.

The job then needs a dispatch input of its own, the environment `testpypi`, `id-token: write`, and
the publish action with `repository-url: https://test.pypi.org/legacy/`. It has to refuse a final
version, and it must not loosen the condition of the two real publish jobs.

| The rehearsal shows | It does not show |
|---|---|
| An index accepts the sixteen files with their metadata, README and attestations | The publisher entries on PyPI and the `pypi` environment are right |
| `release.yml` can publish without a stored token | The tag guard accepts the tag |
| A plain install keeps the final release while a candidate is newer | The image, its signature and the Release page |

A file name can be uploaded only once, on TestPyPI as well, so a second rehearsal needs the next
candidate number. To install from TestPyPI, download our eight files with
`pip download --no-deps --index-url https://test.pypi.org/simple/` and take everything else from PyPI.
Anybody can upload a package there under the name of one of our dependencies.

---

## Step 6 - Inconsistency scour

Per the testing-playbook 3-pass scour pattern. Passes 2 and 3 are for final
releases only. While a candidate is out, the lines for readers stay at the
latest final release, and `scripts/check_version_consistency.py` checks which
version belongs where.

```bash
# Pass 1: the old project name (nowhere under packages/, and elsewhere only in
# what is about the rename)
git grep -il "controlbridge"

# Pass 2 (final releases only): prior-version mentions (must only
# appear in CHANGELOG entries documenting prior versions)
grep -ri "PREV.X.Y"
grep -ri "X.Y-1.0"

# Pass 3 (final releases only): current-version coverage (should
# appear in 9 pyproject.toml + package.json + CHANGELOG + ROADMAP +
# enterprise-grade.md + capability-matrix.md as the current release)
grep -ri "X.Y.Z"

# Email leak audit (must return zero hits)
git log --all --format="%ae" | sort -u | grep "@allenfbyrd.com$" || echo "OK: zero non-noreply emails"
```

- [ ] Zero stale-name hits outside expected files.
- [ ] Prior-version mentions only in historical CHANGELOG entries
      (final releases only).
- [ ] Current-version mentioned consistently across all sources (final
      releases only).
- [ ] No real email addresses in commit history (only noreply forms).

---

## Step 7 - External repo + service review

```bash
gh repo view polycentric-labs/evidentia --json name,description,isArchived,defaultBranchRef
gh secret list --env pypi --repo polycentric-labs/evidentia
gh api repos/polycentric-labs/evidentia/environments/pypi --jq '{name, url, deployment_branch_policy}'
gh api repos/Polycentric-Labs/evidentia/rulesets --jq '.[] | {id, name, target, enforcement}'   # main PR-flow ruleset + org baseline
gh search commits --author-email allen@allenfbyrd.com --owner polycentric-labs  # zero hits
```

- [ ] **Repo About description is managed as code** (no stale
      "Previously: ..." text). The source of truth is
      [`.github/repo-description.txt`](../.github/repo-description.txt)
      (single line, no version literal - so it is NOT part of per-version
      bumping; `.github/**` is in the `frozen` list of
      [`scripts/version_tracked_files.yaml`](../scripts/version_tracked_files.yaml),
      so `check_version_consistency.py` does not flag it). Re-assert the
      live GitHub About from the tracked file each release so the two
      cannot silently drift:

      ```bash
      gh repo edit Polycentric-Labs/evidentia \
        --description "$(cat .github/repo-description.txt)"
      ```

      This **needs the maintainer's approval** (it mutates
      public GitHub state) - surface the exact command and wait for
      explicit approval before running it. If the About copy itself needs
      to change, edit `.github/repo-description.txt` first (in its own
      commit), then re-assert from the file.
- [ ] PyPI environment exists.
- [ ] PyPI Trusted Publisher entries exist for all eight published packages
      (verify via `https://pypi.org/manage/project/<name>/settings/publishing/`).
- [ ] Zero `allen@allenfbyrd.com` commits across all owned repos.
- [ ] **`main` PR-flow ruleset still active** (v0.10.14). Confirm the
      repository ruleset `main - PR flow (required checks + merge queue)` is
      `enforcement: active` with `bypass_actors: []`, a `pull_request` rule, a
      `required_status_checks` rule listing the full meaningful set, a
      `merge_queue` rule (`merge_method: SQUASH`), and
      `required_linear_history`. The org `polycentric-labs-default-branch-baseline`
      ruleset additionally enforces signatures / non-FF / deletion. Classic
      branch protection was intentionally removed (the ruleset is the single
      source of truth). If protection has changed or weakened, stop release
      preparation, document the discrepancy and obtain explicit authority
      before changing protections.
- [ ] **`pypi` environment branch policy correct**: with branch
      protection in place,
      `deployment_branch_policy.custom_branch_policies` should be
      `true`, with the approved `v*` tag policy and required reviewer.
      The release publish jobs use tag refs; do not add a `main` branch
      policy as a workaround. Verify both `pypi` and `ghcr` environments.
- [ ] **Dependabot review** - check the open Dependabot PR queue
      (`gh pr list --label dependencies --state open`). Resolve in-scope updates
      through signed commits, required checks and the protected merge queue.
      Any deferral must be documented and consistent with the owner-approved
      release scope. Keep unresolved security advisories visible at the gate.
- [ ] **Security vulnerability-coordination flow**: confirm
      [`.github/SECURITY.md`](../.github/SECURITY.md) is current: SLA still accurate (3 business days
      initial / 10 business days triage), 90-day disclosure timeline
      still applies, supported-versions table reflects the
      single-supported-patch policy as of this release. If a CVE
      shipped between releases, ensure its handling is documented.

### Repo secret rotation (v0.9.4 P4.6)

Credential rotation is an owner-operated, separately approved action. Keep
secret values out of chat, tool arguments and captured output. If the owner
rotates `CODECOV_TOKEN` (or another repo secret), use one of these two forms - `gh secret set` does NOT
have a `--body-file` flag (common mis-recall; only `-b/--body
string`, `-f/--env-file file`, or stdin work):

```bash
# Option A - dotenv format (the file has KEY=value lines)
gh secret set -R polycentric-labs/evidentia -f path/to/settings-file

# Option B - standard input (the file has the bare value only)
gh secret set CODECOV_TOKEN -R polycentric-labs/evidentia < path/to/token-file
```

Keep both files outside the repository. PowerShell has no `<` for this, so
option B reads there:

```powershell
Get-Content path/to/token-file | gh secret set CODECOV_TOKEN -R polycentric-labs/evidentia
```

After rotation, the Codecov badge cache may take ~15-30 min to
clear (Fastly edge). Operators can append `?v=<release-tag>` to
the README badge URL to bust the cache (same workaround as v0.8.2
`?v=silver` for the OpenSSF tier upgrade).

---

## Step 8 - Tag and push (the irreversible step)

**STOP for explicit user approval before proceeding.** Surface a
comprehensive pre-tag overview including:

- Commit list since the prior release tag
- Test results (passed / skipped / warnings)
- Build artifacts (eight wheels and eight sdists at the new version)
- Scour findings (zero stale references)
- External services state (PyPI publishers, GitHub repo)
- Known deferrals (HIGH-bucket items deferred to next release)

After explicit approval:

```bash
git tag -s vX.Y.Z <verified-main-commit> -m "Release vX.Y.Z: <one-line summary>"
git verify-tag vX.Y.Z
git push origin refs/tags/vX.Y.Z  # the approved tag triggers release.yml
gh run watch                   # monitor the release workflow
```

For a candidate, `vX.Y.ZrcN` takes the place of `vX.Y.Z` in each command.

> **v0.10.17+ - deployment approval gate.** The `pypi` and `ghcr` deployment
> environments carry **required reviewers** (Allen; self-review allowed), so
> after the tag push the `release.yml` run PAUSES at `publish-pypi` (and again at
> `publish-container`) awaiting an "Approve deployment" click in the Actions run
> UI - the approval of each publish enforced by the platform, not just by
> discipline. Approve each once the preceding jobs are green. These environments
> are also restricted to `v*` **tag** refs and are consumed ONLY by `release.yml`;
> do not re-add a branch policy or point another workflow at them without
> re-checking this guard (a `custom_branch_policies:true` environment with zero
> matching policies blocks ALL deployments → a wheels-only half-release).

If the release.yml workflow fails:

- For OIDC bootstrap issues (per-package PyPI Trusted Publisher
  registration mismatch), check the per-package
  `https://pypi.org/manage/project/<name>/settings/publishing/`
  page. Prepare the correction and obtain the required authority.
  Preserve the existing immutable tag; never delete, move or force-push it.
  Follow [release rollback](runbooks/release-rollback.md) for approved recovery.
- For SBOM / attestation issues, fix the workflow YAML, push the
  fix through the protected queue, then obtain approval for a forward patch
  release. Keep the failed tag and its evidence.
- For partial publishes (some wheels published, others 403), fix
  the failing publisher only with explicit authority. Reconcile which artifacts
  were published before selecting the approved recovery. `skip-existing: true`
  skips existing files; it does not make every release step idempotent.

### PR flow via merge queue (v0.10.14 - the "never ship a failed test" flip)

As of v0.10.14, `main` is governed by a **repository ruleset** that makes the
full CI matrix gate **before** a change lands, not after. This reverses the
prior direct-push pattern, under which admin pushes bypassed the required
checks (`enforce_admins: false`), so the full matrix only ran post-merge / at
release - the structural root cause of the v0.10.12 layered failures (a
`python:3.14` base regression + a dead container smoke test surfaced only after
the PyPI publish).

The ruleset on `main` (created via `gh api repos/.../rulesets`) enforces:

- **Require a pull request before merging** - 0 required approvals (solo
  maintainer; a PR is still mandatory). `bypass_actors: []` - **no one
  bypasses, including admins**.
- **Require status checks** - the full meaningful set: the 3-OS `pytest`
  matrix + `pytest no-extras`, `ruff`, `mypy`, `frontend (typecheck + build)`,
  `docker/requirements drift`, `openapi schema drift`, `osv-scanner (SBOM)`,
  `staleness guards …`, `gitleaks …`, `Analyze (python/js/actions)`,
  `CLI<->GUI parity`, `verify-conformance-evidence`,
  `Audit workflow permissions (strict)`, and the container `Build + smoke test`.
- **Merge queue** (`merge_method: SQUASH`) - re-tests the prospective `main` +
  PR merge so two individually-green PRs can't break `main`. SQUASH is the only
  method compatible with `required_signatures` + `required_linear_history`
  (`merge` breaks linearity; `rebase` produces commits GitHub cannot sign, which
  would fail the signature rule). Every workflow producing a required check
  carries the `merge_group:` trigger, or the queue stalls waiting for a
  conclusion that never arrives. Paths-filtered workflows are **not** required -
  they do not run on `merge_group` (GitHub does not expand the queue-branch
  diff), so requiring one would hang the queue; the container smoke test avoids
  this by always running and early-exiting on a step-level relevance check
  rather than an `on.paths` filter.
- **required_linear_history + required_signatures + non_fast_forward** (the org
  `polycentric-labs-default-branch-baseline` ruleset also enforces signatures /
  non-FF / deletion org-wide).

The classic branch protection was removed so the ruleset is the single source
of truth.

How to ship a change now - code, docs, **and** releases all go through a PR:

```bash
git checkout -b <branch>
# ... make changes ...   (signed commits authored solely by Allen)
git push origin <branch>
gh pr create --base main --head <branch> --title "..." --body "..."
# wait for the required checks to go green, then add to the merge queue:
gh pr merge <PR#> --squash --auto     # or "Merge when ready" in the UI
# the queue re-tests main+PR and squash-merges (GitHub-signed) when green
```

A direct `git push origin main` now **fails** by design (the ruleset requires a
PR). Tagging a release is unchanged - `git tag -s vX.Y.Z && git push origin
vX.Y.Z` fires `release.yml`; the tag is pushed to its own ref, not to `main`.
Each `git push`, `gh pr merge`, and tag push still needs the maintainer's
explicit approval.

---

## Step 9 - Post-release verification

Within 30 minutes of `release.yml` reporting success:

- [ ] PyPI: each of the eight packages shows version X.Y.Z at
      `https://pypi.org/project/<name>/`.
- [ ] **Codecov badge** registers ≥80% coverage (post-v0.7.12 fix:
      coverage.xml emits repo-relative paths via `[tool.coverage.run]
      relative_files = true` so Codecov's path matcher resolves
      against the GitHub tree).

### Step 9.5 - Release notes audit (v0.7.12+)

Every release MUST audit the GitHub Release body for missing entries
after the tag, and complete it where something is missing.

For the just-tagged release `vX.Y.Z`, verify the release body
contains:

- [ ] Body present (not auto-generated empty default)
- [ ] CHANGELOG `[X.Y.Z]` block content matches the release body
      (or release body summarizes correctly)
- [ ] Container image stanza (post-v0.7.5; the Dockerfile-
      published releases) - `ghcr.io/polycentric-labs/evidentia:vX.Y.Z`
      with image digest
- [ ] PEP 740 verification stanza - pypi-attestations verify
      command line that an operator can copy-paste
- [ ] Cosign verify stanza for the container (post-v0.7.5)
- [ ] CycloneDX SBOM noted as a release asset
- [ ] Step 7 post-tag verification snapshot (v4 pre-release-
      review skill output)
- [ ] Hot-fix mention if applicable (e.g., v0.7.4 fixed the
      v0.7.3 Dockerfile invocation; v0.7.7.1 fixed v0.7.7's
      container-pin drift)

The notes of a published release can still be edited, but
`gh release edit` changes a public page: show the maintainer the
difference first and get explicit approval for each edit.

For prior releases (v0.7.0 → previous-X.Y.Z), the same audit
runs once per cycle to catch any historical gaps. v0.7.12
introduced this practice retroactively.

### Step 9.6 - Other PyPI checks

- [ ] PyPI per-file pages show the "Provenance" / PEP 740 attestation
      section with the GitHub Actions workflow URL + commit SHA.
- [ ] **Verify PEP 740 publish attestations (PyPI path)** - primary
      verifier for the per-file Sigstore-signed PEP 740 attestation
      that PyPA's publish action uploads alongside each wheel/sdist:
      ```bash
      uvx pypi-attestations verify pypi \
          --repository https://github.com/Polycentric-Labs/evidentia \
          "pypi:evidentia_core-X.Y.Z-py3-none-any.whl"
      ```
      Repeat for the other seven wheels and the source distributions.
      Record each exact filename, digest, publisher identity and result.
      `gh attestation verify` does NOT validate this - it defaults
      to the SLSA provenance v1 predicate, while PEP 740 publish
      attestations use `https://docs.pypi.org/attestations/publish/v1`.
      Use the SLSA-path verifier below for `gh attestation verify`.
- [ ] **Verify SLSA build provenance (GitHub path)** - secondary
      verifier covering the build-provenance attestation that
      `actions/attest-build-provenance` stores under the repo's
      Attestations endpoint (added in v0.7.3 S3 per
      [`v0.7.3-plan.md`](releases/plans/v0.7.3-plan.md)):
      ```bash
      gh attestation verify dist/evidentia_core-X.Y.Z-py3-none-any.whl \
          -R Polycentric-Labs/evidentia
      ```
      In a terminal, expect `Loaded digest sha256:...` and
      `Verification succeeded!`. In a script or behind a pipe gh prints
      nothing, and exit code 0 is the answer. The same command
      also validates the CycloneDX SBOM's attestation
      (`gh attestation verify evidentia-sbom.cdx.json -R Polycentric-Labs/evidentia`).
      Releases before v0.9.1 return HTTP 404. v0.7.0 to v0.7.2 have
      only the PEP 740 publish attestation, and GitHub no longer finds
      the provenance of v0.7.3 to v0.9.0 since the repository moved to
      the Polycentric-Labs organization.
- [ ] CycloneDX SBOM attached to the GitHub Release.
- [ ] CHANGELOG entry renders correctly on GitHub.
- [ ] `pip install evidentia==X.Y.Z` from a clean venv succeeds; CLI
      commands work end-to-end. Also verify `pip install "evidentia[gui]==X.Y.Z"`
      pulls in `evidentia_api` (the `[gui]` extra; required to import
      the FastAPI surface).
- [ ] **(v0.7.5+) Container image published to ghcr.io** - pulls
      successfully and the in-image CLI works:
      ```bash
      docker pull ghcr.io/polycentric-labs/evidentia:vX.Y.Z
      docker run --rm ghcr.io/polycentric-labs/evidentia:vX.Y.Z version
      docker run --rm ghcr.io/polycentric-labs/evidentia:vX.Y.Z catalog list | head -5
      ```
- [ ] **(v0.9.3+) GHCR package visibility is PUBLIC** - the first
      container push to a new GitHub org defaults to **private**
      visibility. This bit us at v0.9.1 (org migration to
      Polycentric-Labs) and again at v0.9.2. One-time manual fix:
      1. Go to `https://github.com/orgs/Polycentric-Labs/packages/container/evidentia/settings`
      2. Scroll to "Danger Zone" → "Change package visibility"
      3. Select "Public" → confirm by typing the package name
      4. Verify: `docker pull ghcr.io/polycentric-labs/evidentia:vX.Y.Z`
         succeeds from an unauthenticated context (e.g., incognito
         `docker pull` without `gh auth setup-git`).
      After the one-time flip, subsequent pushes to the same package
      inherit public visibility. Only re-check if the org is
      recreated or the package is deleted and re-pushed.
- [ ] **(v0.7.5+) Verify cosign keyless signature on the image** -
      validates the OIDC identity binding (release.yml at this tag).
      Needs cosign 3.1.6 or newer:
      ```bash
      cosign verify ghcr.io/polycentric-labs/evidentia:vX.Y.Z \
          --new-bundle-format=false \
          --certificate-identity \
          'https://github.com/Polycentric-Labs/evidentia/.github/workflows/release.yml@refs/tags/vX.Y.Z' \
          --certificate-oidc-issuer 'https://token.actions.githubusercontent.com'
      ```
      Expect `"type":"cosign container image signature"` in the JSON. The
      type `https://slsa.dev/provenance/v1` is a FAIL for this item: cosign
      checked the provenance and not the signature (see
      [`verification.md`](verification.md#verifying-the-cosign-signed-container)).
- [ ] **(v0.7.5+) Verify SLSA build provenance on the image digest**
      - independent of cosign, validates the build-provenance predicate:
      ```bash
      gh attestation verify oci://ghcr.io/polycentric-labs/evidentia:vX.Y.Z \
          -R Polycentric-Labs/evidentia
      ```
      Expect "Verification succeeded!" and the signer workflow
      `release.yml@refs/tags/vX.Y.Z`.
- [ ] **(v0.7.5+) Tag and `:latest` resolve to same digest** (for the latest
      release only; Step 9.7 covers a candidate, and Step 2.B a patch of an
      older version) - sanity check the rolling-pointer is up to date:
      ```bash
      docker buildx imagetools inspect ghcr.io/polycentric-labs/evidentia:vX.Y.Z --raw | grep -i digest
      docker buildx imagetools inspect ghcr.io/polycentric-labs/evidentia:latest --raw | grep -i digest
      # both should print the same sha256:... line
      ```

### Step 9.7 - Release candidates in the workflows

A tag `vX.Y.ZrcN` goes through the same jobs, checks and approvals as `vX.Y.Z`. The tag guard in
`release.yml` accepts these two forms and nothing else. What differs afterwards:

| | Final release | Candidate |
|---|---|---|
| Image tags | `:vX.Y.Z`, and `:latest` unless a newer release is out | `:vX.Y.ZrcN` only |
| GitHub Release | the latest one, unless a newer release is out | marked as a pre-release; the first lines say what it is and how to install it |
| `post-publish-smoke.yml` | installs the packages, runs the image, and runs the [acceptance kit](acceptance-kit.md) on both | the same, and checks that the final release is still the current one |
| `post-publish-rescan.yml`, every week | scans the latest one | scans the newest one while it is newer than the final release |
| `verify-recipes.yml`, every week | checks the latest one | checks one only when a dispatch names it |
| `container-build.yml` | builds the latest one | never builds one |

After `release.yml` has published a candidate, `post-publish-smoke.yml` starts by itself. Nobody has
to repeat by hand what it does:

- It installs the packages from PyPI with pip and with uv, with and without the extras `gui` and
  `mcp`, and requires this version of each of them.
- It pulls the image and runs it.
- Its job **Candidate is not the current release** looks at the pre-release mark, the latest Release,
  a plain `pip install evidentia` and the digest behind `:latest`.

What is left for a person:

- [ ] Look at the run for its tag: all jobs of `post-publish-smoke.yml` are green. If one is red, see
      [A bad release candidate](runbooks/release-rollback.md#a-bad-release-candidate).
- [ ] Start the verification commands for it. After explicit dispatch approval:

      ```bash
      gh workflow run verify-recipes.yml --ref main -f version=X.Y.ZrcN
      ```

      The run covers the attestations of the eight wheels on PyPI, the signature and the provenance
      of the image, and the SBOM.
- [ ] Do Step 9.5 with its version.
- [ ] Do the items of Step 9.6 that the two workflows leave: the provenance section on the PyPI
      pages, the attestations of the eight source distributions, the build provenance of the wheels
      and the SBOM, the changelog entry on GitHub, and CLI commands other than `version`, which is
      the only one that the smoke workflow runs.

Before the tag of the final release:

- [ ] Its image gets the third-party packages that the last candidate was tested with. Since v0.14
      every Release has the resolved requirements of its image as
      `evidentia-container-requirements.txt`, and a preflight (Step 5.6) keeps the same file for
      seven days:

      ```bash
      gh release download vX.Y.ZrcN --repo Polycentric-Labs/evidentia \
        --pattern evidentia-container-requirements.txt --dir candidate
      gh run download <run id> --repo Polycentric-Labs/evidentia \
        --name 'release-dist-preflight-<run id>' --dir preflight
      diff <(grep '==' candidate/evidentia-container-requirements.txt | grep -v '^evidentia') \
           <(grep '==' preflight/evidentia-container-requirements.txt | grep -v '^evidentia')
      ```

      No output means the same set. A line in the output is a dependency that changed on PyPI in the
      meantime. Decide whether that needs another candidate before you tag.

---

## Step 10 - Post-release housekeeping

Within 1-3 days:

- [ ] Bring the maintainer's own notes, which are not part of the
      repository, up to date with the shipped version.
- [ ] Archive any merged feature branches.
- [ ] Open GitHub issues for any known follow-ups discovered during
      the release process.
- [ ] If this is the first release after a major review, update
      `docs/capability-matrix.md` with any new bug findings + their
      resolution status.
- [ ] Outreach (per `docs/positioning-and-value.md` §12.5):
  - Tweet / Substack post / LinkedIn announcement
  - Engage 1-2 of the top-4-to-pitch voices (Mike Privette,
    AJ Yawn, Greg Elin, FedRAMP team)
  - Submit to OSCAL Plugfest if not already done
  - Open issue on `oscal-compass/community` for new interop
    scenarios if applicable
- [ ] Optional manual PyPI yank operations (e.g., yank shim wheels
      from prior versions if a contract specified yank at a future
      version - we did this for v0.5.1 controlbridge-* shims at v0.7.0).

---

## Step 11 - Quarterly cadence (independent of releases)

Run quarterly regardless of release schedule:

- [ ] Re-sync `docs/positioning-and-value.md`: repeat its research
      streams, snapshot the old version to a dated file, review the
      diff, promote the new one (the item in Step 4 names the files).
- [ ] Refresh `docs/enterprise-grade.md` if standards have evolved
      (NIST SSDF v1.X, FedRAMP RFC-NNNN, EU regulation enforcement
      timelines).
- [ ] Run `gh attestation verify` against a recent release to confirm
      the Sigstore / Rekor chain still validates.
- [ ] Verify Dependabot has been keeping `actions` and Python deps
      current. Apply security-only PRs immediately; batch other
      updates monthly.
- [ ] Check OpenSSF Scorecard score (after v0.7.1 ships the
      Scorecard workflow). Address any regressions.

---

## DevSecOps + GRC alignment

This checklist explicitly aligns with:

- **NIST SSDF v1.1** (PO.3 Implement Supporting Toolchains, PW.4 Reuse
  Existing, RV.2 Identify and Mitigate Vulnerabilities)
- **OpenSSF Scorecard** (Pinned-Dependencies, SBOM, Signed-Releases,
  Security-Policy)
- **CISA Secure by Design Pledge** (signed software, transparency)
- **PEP 740** (Index-Hosted Attestations for Python Package Index)
- **SLSA v1.0 Build Level 2** (signed build provenance from a hosted build
  platform; Level 3 needs a build in an isolated, reusable workflow, which
  `release.yml` does not use)

The 11 steps map to GRC release-management discipline:

| Step | GRC discipline |
|---|---|
| 0 (this checklist) | Continuous control monitoring (CCM) |
| 1 (scope) | Change management |
| 2-4 (versions/CHANGELOG/docs) | Configuration management baseline |
| 5 (test gate) | Verification & validation |
| 6 (scour) | Configuration audit |
| 7 (external review) | Third-party access management |
| 8 (tag/push) | Approved change deployment |
| 9 (verification) | Release verification |
| 10 (housekeeping) | Post-implementation review |
| 11 (quarterly) | Continuous monitoring |

---

## Future automation candidates

Items currently manual that could be scripted/automated:

- **Step 2 (version bumps)**: maintain the implemented `scripts/bump_version.py`
  and its `scripts/version_tracked_files.yaml` manifest as package and
  documentation surfaces change. Keep its dry-run and consistency checks.
- **Step 6 (scour)**: a `scripts/_release_scour.sh` script running the
  three grep passes + the email-leak audit.
- **Step 7 (external review)**: a `scripts/_release_external_check.sh`
  script wrapping the gh API calls.
- **Step 11 (quarterly research re-sync)**: can run on a schedule, for
  example as a GitHub Actions workflow.

---

*End of release-checklist.md. Step 0 keeps the checklist itself up to
date.*
