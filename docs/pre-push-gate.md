# Pre-push gate

> Local, blocking quality gate that runs on `git push` before any commits
> leave the machine. Introduced in v0.10.7 (Phase D5) as the structural
> defense against pushing a change that would fail CI, leak a secret, or
> ship a version bump without a CHANGELOG block.
>
> Cross-link to: [release-checklist.md](release-checklist.md) (the
> per-release runbook whose pre-tag gates this hook mirrors locally) and
> [ide-setup.md](ide-setup.md) (the commit-time `.pre-commit-config.yaml`
> hooks, a separate layer — see "Why hand-rolled" below).

---

## The three-layer design

The pre-push gate was specified as three layers. **Only Layer 2 ships in
v0.10.7.** Layers 1 and 3 are explicitly deferred.

| Layer | Purpose | Status |
|---|---|---|
| **L1 — local Scorecard sweep** | Run an OpenSSF Scorecard pass locally before push | **DEFERRED to v0.10.8+** — duplicates the scheduled CI Scorecard workflow with no new signal |
| **L2: blocking checks** | 22 fast checks that BLOCK the push on failure | **SHIPPED v0.10.7**; grown each cycle since |
| **L3 — warning-only** | actionlint + online pinact advisories | **DEFERRED to v0.10.8+** — catches syntax errors the GitHub Actions UI already surfaces |

The marginal value of L1 + L3 did not justify the added push latency +
maintenance for this cycle. They may return if a concrete failure pattern
justifies them.

---

## Layer 2 — the blocking checks

The orchestrator is [`.githooks/pre-push`](../.githooks/pre-push). It runs
every check below, collects the failures, and exits non-zero if any
blocking check failed — so a single push surfaces **all** problems at once,
not just the first. Each individual check lives under `scripts/pre_push/`
(or reuses an existing repo script).

The set shipped with 7 checks in v0.10.7 and has grown every cycle since;
the hook's own header comment is the authoritative list, and this table is
kept in step with it. Numbering matches that header.

| # | Check | Script | Blocks on |
|---|---|---|---|
| 1 | `check_action_pins` | `scripts/pre_push/check_action_pins.sh` | an unpinned `uses:` in `.github/workflows/` (only when `pinact` is installed — see below) |
| 2 | `check_secrets` | `scripts/pre_push/check_secrets.sh` | a secret-shaped filename or content pattern in the push range, or a file that could not be scanned |
| 3 | `check_changelog_present` | `scripts/pre_push/check_changelog_present.py` | a `pyproject.toml` version bump with no matching `## [X.Y.Z]` CHANGELOG block |
| 4 | `check_docs_health` | `scripts/check_docs_health.py --strict` | any doc-health FAIL (exit 2) |
| 5 | `check_wiki_mirrors_drift` | `scripts/wiki/sync_mirrors.py --check` | a canonical source page differing from its committed wiki mirror |
| 6 | `check_wiki_reference_drift` | `scripts/wiki/sync_reference.py --check` | a CLI-reference wiki page differing from the live Typer app |
| 7 | `check_wiki_api_docs_drift` | `scripts/wiki/sync_api_docs.py --check` | an API wiki page differing from the packages' source |
| 8 | `check_workflow_perms` | `scripts/audit_workflow_permissions.py --strict` | an un-justified workflow `write` permission (exit 2) |
| 9 | `check_uv_lock_pin_drift` | `scripts/pre_push/check_uv_lock_pin_drift.py` | a third-party pin that moved alongside a workspace version bump |
| 10 | `check_osps_crosswalk_drift` | `scripts/catalogs/gen_osps_crosswalks.py --check` | OSPS crosswalk drift (only when an OSPS file is in the push range) |
| 11 | `check_version_consistency` | `scripts/check_version_consistency.py` | a tracked file missing the current version, or an unclassified version literal |
| 12 | `check_commit_signatures` | inline (`git log --format=%G?`) | any unsigned commit in the push range (closes the F-V107-1 admin-bypass path) |
| 13 | `check_readme_regen` | `scripts/gen_readme_releases.py` | a stale README Recent-Releases block |
| 14 | `check_doc_counts` | `scripts/check_doc_counts.py` | a README at-a-glance count, or a total of catalogs, collectors or MCP tools on another live page, that disagrees with code-derived truth |
| 15 | `check_ruff` | `ruff check . --no-cache` | any lint error (shifted left from CI so a cached pass cannot hide one) |
| 16 | `check_roadmap_currency` | `scripts/check_roadmap_currency.py` | a ROADMAP status heading disagreeing with the CHANGELOG, more than one open cycle, or an open cycle with no on-disk plan doc |
| 17 | `check_public_surface` | `scripts/check_public_surface.py` | a frozen model module, symbol or callable that does not resolve, an undocumented model module, a frozen import that no longer resolves, an MCP frozen-tool/live-server mismatch, or a frozen env var that vanished from `packages/*/src` |
| 18 | `check_ruff_format` | `ruff format --check . --no-cache` | any file the formatter would change (the tree has been format-clean since the v0.13 whole-repo reformat) |
| 19 | `check_catalog_truth` | `scripts/check_catalog_truth.py` | a manifest text_depth that disagrees with the depth derived from its catalog, an invalid crosswalk framework id, crosswalk ids that fail to resolve against the bundled catalogs, a Tier C catalog missing the placeholder/license_required/headings invariant, or a stale catalog-inventory summary block |
| 20 | `check_workflow_gate_fidelity` | `scripts/check_workflow_gate_fidelity.py` | an unreviewed workflow source, missing or ambiguous check/job/step identity, missing required PR or queue coverage, or failure masking in an enforced validation step |
| 21 | `check_gitleaks` | `scripts/pre_push/check_gitleaks.py` | a missing or wrong-version scanner, CI command drift, or a full-history secret finding |
| 22 | `check_version_limits` | `scripts/check_version_limits.py` | a version limit without an entry in `scripts/version_limits.yaml`, an entry whose limit is gone or has another version, a requirement without the bound that its entry names, or a version that only the run knows (a review date that has passed only prints a warning here) |

## Full secret-scan parity

Install the Gitleaks version pinned in
[secret-scan.yml](../.github/workflows/secret-scan.yml) from the
[official release](https://github.com/gitleaks/gitleaks/releases/tag/v8.30.1),
verify its published archive checksum, and put the binary on PATH. The current
pin is 8.30.1. The local gate requires that version and the same git-history
scan, config and redaction flags as CI. Missing tools and command drift block
the push. The existing filename and focused pattern checks still run.

From the repository root, in PowerShell or Bash:

```text
uv run --no-sync python scripts/pre_push/check_gitleaks.py
```

The wrapper does not print scanner output or match values. To investigate a
failure, keep Gitleaks redaction enabled and inspect only the required local
diagnostics. A verified public workflow checksum has one anchored exact-value
exception in `.gitleaks.toml`; other values remain subject to the default rules.

## PR admission before the merge queue

The local pre-push checks run before a feature branch is published. Once PR
jobs finish, `scripts/check_pr_readiness.py` collects GitHub evidence for the
reviewed PR number and full head SHA. It makes read-only GitHub requests and
writes a local JSON receipt. It does not submit the PR to the queue.
The current collector accepts same-repository PRs; fork PRs require a separate
reviewed admission path.

From the repository root with the development environment already synced,
these commands work in PowerShell and Bash:

```text
uv run --no-sync python scripts/check_workflow_gate_fidelity.py
uv run --no-sync python scripts/check_pr_readiness.py --help
```

Use the admission command's `--pr`, `--head` and `--output` arguments to name
the reviewed PR, full 40-character commit and an ignored local receipt path.
The caller must check its exit code, `ready`, head, checker/policy identity,
invocation ID and expiry before submitting that exact head through the queue.
Each run creates a new receipt; an older receipt is not evidence for a rerun.
The JSON contains captured repository evidence and should remain local.

The policy declares a minimum set of required checks independently of live
rules. Live additional required checks must also resolve to a unique reviewed
identity. Applicable workflows must have their complete job and mandatory-step
records. Renamed and deleted paths participate in applicability, and incomplete
file lists fail closed. The checker binds current run attempts, check suites,
jobs and checks to the expected PR and commits, then compares two normalized
captures before issuing a receipt with a 120-second lifetime.

CodSpeed benchmark execution and its external analysis are separate evidence.
The analysis must resolve to the reviewed head and base and complete after the
selected benchmark step. The provider does not attest the GitHub run/attempt
ID, so this remains a commit-and-time linkage. API conclusions cannot expose
an error already converted to success by a shell command or by an action's
internal handling. Source review and execution logs are still needed for those
cases, including the existing advisory security pilots.

The workflow guard verifies reviewed sources and rejects missing coverage or
changed enforcement. A source or policy change requires review and a new
normalized content digest; updating a digest alone does not establish that a
new command is safe. The guard supports the repository's declared static
workflow patterns and rejects unsupported forms rather than guessing.

GitHub enforces required checks at the protected merge; the local receipt
does not. It can become stale immediately after collection. Verify the actual queue
candidate and its source tree, then inspect the merged SHA and all resulting
main checks. PR fuzzing and CodSpeed are not certified queue lanes. Treat a
combined source tree that differs from the tested tree as unverified until
matching evidence exists.

### 1. check_action_pins — and the pinact SKIP-vs-BLOCK rule

`check_action_pins` wraps [`pinact`](https://github.com/suzuki-shunsuke/pinact)
in offline mode (`pinact run --check`, no GitHub API calls) to verify every
action `uses:` is pinned to a full 40-char commit SHA (OSPS-VM-04 /
Scorecard `PinnedDependenciesID`).

`pinact` is a Go binary and is **not auto-installed** by this repo. The
SKIP-vs-BLOCK rule is deliberate:

- **pinact not on PATH → SKIP with a nag (exit 0, does NOT block).** We do
  not want to block a routine push on a missing optional dev tool. The
  check prints install instructions and lets the push proceed; CI's
  Scorecard workflow remains the backstop.
- **pinact installed + an unpinned action → BLOCK (exit 1).**

Install pinact (one of):

```bash
winget install Suzuki-Shunsuke.pinact
go install github.com/suzuki-shunsuke/pinact/v2/cmd/pinact@latest
```

> Implementation note: pinact was not installed in the environment where
> this check was authored, so the exact offline-flag form
> (`pinact run --check`, with a `--no-api` probe) was written to the
> documented pinact v4+ CLI rather than live-verified. The script probes
> `pinact run --help` at runtime and adapts if the installed build exposes
> a different offline flag.

### 2. check_secrets — never leaks the value

`check_secrets` scans the files in the push range for:

- **Filename patterns**: `.env`, `.env.*` (except `.env.example` /
  `.env.template`), `*.pem`, `*.key`, `*.pfx`, `*.p12`, and SSH key names
  (`id_rsa`, `id_dsa`, `id_ecdsa`, `id_ed25519`).
- **Content patterns**: AWS access key (`AKIA…`), GitHub PAT (`ghp_…`),
  and PEM `-----BEGIN … PRIVATE KEY-----` blocks.

**The script never prints, echoes, or otherwise surfaces the matched
secret value or the file's contents.** It reports only the filename + the
pattern-type that matched (for example, `potential AWS access key in
config/foo.txt`). Content scans always use `grep -l` (filenames-only) so a
matching line is never echoed. This is a hard requirement: a secret-scanner
that leaks the secret in its error output is worse than no scanner.

When `grep` fails on a file, the check blocks the push and names the file,
because a file that was not scanned is not clean.

### 9. check_uv_lock_pin_drift

Guards against the v0.10.0 third-party-pin-over-bump pattern: a workspace
version bump (the 8 `evidentia-*` packages plus the workspace root) must
not drag any third-party (registry-sourced) pin in `uv.lock`. The check
only fires when `uv.lock` changed in the range AND a workspace version
moved; it then BLOCKs if any existing third-party pin's version also moved.
A genuine dependency add/remove is not flagged (only version movement of an
existing pin). Commit a deliberate dependency change separately from a
version bump.

### 10. check_osps_crosswalk_drift

Runs `gen_osps_crosswalks.py --check` only when a
`mappings/osps-baseline_*.json` or `_osps_upstream.py` file is in the push
range (skipped otherwise for speed). Pre-push is the architecturally
correct home for this drift gate rather than CI: the regenerator needs the
`.local/`-cached upstream OSPS YAMLs (or a live `gh api` fetch), which a
clean CI runner would not have without an extra fetch + auth step.

### 17. check_public_surface

Runs `check_public_surface.py`, the v0.12 freeze-prep gate that holds
[`api-stability.md`](api-stability.md) to the code. It executes every
import statement in §5's frozen list, diffs the frozen MCP tool table
against the tools `build_server()` actually registers, and asserts every
frozen env var still appears in `packages/*/src`. Live env vars that are
NOT frozen do not fail — they are counted as freeze candidates for the
v1.0 decision (see [`v1.0-freeze-candidates.md`](v1.0-freeze-candidates.md)).

The gate is doc-driven: expectations are parsed out of `api-stability.md`
rather than duplicated in the script, so the document cannot drift away
from its own enforcement. Its first run found four §5 imports that had
never resolved on any shipped release.

---

### 18. check_ruff_format

Runs `ruff format --check . --no-cache`. One dedicated commit in the v0.13
cycle reformatted the whole repository (500 files; the testing playbook
had carried the debt as "format-the-world" since v0.7.0), and from then
on this check and the format step in the CI `ruff` job both refuse a tree
the formatter would change. Fix: `uv run --no-sync ruff format .`, then
re-stage and commit. Ruff 0.16 also formats Python code fences inside
Markdown, so a drifted snippet under `docs/` trips this check as well.

---

## Activation

The gate activates the same way as the existing `commit-msg` hook —
through `core.hooksPath`:

```bash
bash scripts/setup-githooks.sh
```

This sets `git config core.hooksPath .githooks` and marks every script in
`.githooks/` (including `pre-push`) executable. No change to the setup
script was needed when `pre-push` was added — it already chmod's and
activates every file in `.githooks/`.

Verify:

```bash
git config core.hooksPath        # should print: .githooks
ls -la .githooks/                # pre-push + commit-msg, both +x
```

---

## Bypass mechanism

The gate is bypassable in an emergency, but a bypass **requires a reason**
and is **logged**.

```bash
EVIDENTIA_ALLOW_PRE_PUSH_BYPASS=1 \
EVIDENTIA_PRE_PUSH_BYPASS_REASON="why this bypass is justified" \
git push ...
```

- The env var `EVIDENTIA_ALLOW_PRE_PUSH_BYPASS=1` requests the bypass.
- A reason is mandatory. Supply it via `EVIDENTIA_PRE_PUSH_BYPASS_REASON`,
  or — when a terminal is attached — the hook prompts for it on `/dev/tty`.
- If the bypass is requested non-interactively **with no reason env var,
  the bypass is REFUSED** (the hook exits non-zero). This prevents a silent
  unreasoned bypass in CI or scripts.

Every bypass appends a JSONL row to `.local/hooks/pre-push-bypass.log`
(the `.local/` directory is gitignored, so the log never enters the repo):

```json
{"timestamp": "2026-06-10T12:00:00Z", "user": "Allen Byrd", "branch": "main", "reason": "...", "head": "<sha>"}
```

Bypassing the gate does not bypass the approval of the push itself. A push
to a remote is still a deliberate step that needs the maintainer's yes.

---

## Why hand-rolled, not the pre-commit framework

This repo sets `git config core.hooksPath .githooks` and ships a
hand-rolled [`.githooks/commit-msg`](../.githooks/commit-msg). The
pre-commit framework installs its shims into `.git/hooks/`, which git
**ignores** when `core.hooksPath` points elsewhere — so a pre-commit
`stages: [pre-push]` hook would never fire here. The pre-push gate is
therefore implemented directly as `.githooks/pre-push`, consistent with the
existing `commit-msg` hook.

Benefits of the hand-rolled approach for this repo:

- **Consistency** with the existing `.githooks/commit-msg` pattern.
- **No `core.hooksPath` conflict** — the framework's `.git/hooks/` shims
  would be silently ignored.
- **No new framework dependency** in the push path — valuable for a
  security-tooling project's supply chain.
- `scripts/setup-githooks.sh` already activates everything in `.githooks/`.

The repo's `.pre-commit-config.yaml` still serves the **commit-time** hooks
(ruff, mypy, yamllint, markdownlint, the keyword sweep) for contributors
who run `pre-commit install`; that is an independent, optional layer. The
pre-push gate does not depend on it.
