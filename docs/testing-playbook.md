# Evidentia testing playbook

This playbook codifies the test-and-release workflow for Evidentia
maintainers. It's the operational counterpart to
[`docs/enterprise-grade.md`](enterprise-grade.md), which lists the
quality bar; this document is **how to verify** Evidentia meets it.

Maintain this file alongside each release. The "Per-release update
checklist" below is the minimum maintenance.

## Local development test loop

Run before every commit:

```bash
uv sync --all-extras --all-packages   # incl. sigstore + trestle dev-deps
uv run --no-sync ruff check                   # lint — ENFORCED in CI
uv run --no-sync ruff format --check .        # formatting, ENFORCED in CI + pre-push
uv run --no-sync mypy \
  packages/evidentia-core/src/evidentia_core \
  packages/evidentia/src/evidentia \
  packages/evidentia-api/src/evidentia_api \
  packages/evidentia-integrations/src/evidentia_integrations \
  packages/evidentia-collectors/src/evidentia_collectors \
  packages/evidentia-ai/src/evidentia_ai \
  packages/evidentia-mcp/src/evidentia_mcp \
  --strict-optional                           # the same call as in CI
uv run --no-sync python -m pytest -q --no-header
```

Expected: ruff lint clean, mypy clean and every test passing. The full
suite has more than 5,000 tests and takes several minutes, so run the
folder that covers your change first.

The whole repository has been `ruff format` clean since the v0.13 cycle:
one dedicated commit applied the formatter to the 500 files that still
carried hand-wrapped lines, and `ruff format --check .` now reports
nothing to change. Run `uv run --no-sync ruff format .` before
committing so it stays that way. Ruff 0.16 also formats Python code
fences inside Markdown, so the check covers `docs/` as well. Both
`ruff check` and `ruff format --check .` are gated in CI (the `ruff`
job) and by the pre-push hook (`check_ruff` and `check_ruff_format`).

## Pre-release smoke test sequence

Run after the last commit before tagging. This is the operationalized
3-pass scour that closes a release.

### Pass 1 — automated checks

```bash
# Lint / type-check (the mypy command is in the section above)
uv run --no-sync ruff check

# Formatting (whole repo; format-clean since v0.13)
uv run --no-sync ruff format --check .

# Tests with coverage
uv run --no-sync python -m pytest -q --cov=packages

# Build all wheels + sdists (excludes shim packages — those are removed)
uv build --all-packages

# PyPI metadata sanity
uvx twine check dist/*
```

Acceptance: zero ruff errors, zero files to reformat, zero mypy errors, all tests passing,
all 8 wheels produced (no `shim-*` wheels), twine check ✅ on all
distributions.

### Pass 2 — manual codebase review (regex-grep based)

`X.Y.Z` stands for the version under release.

```bash
# The old project name: nowhere under packages/, and elsewhere only in what is
# about the rename
git grep -il "controlbridge"

# All nine pyproject.toml files have X.Y.Z
grep -n '^version = ' pyproject.toml packages/*/pyproject.toml

# Every other file that names a version has the right one, and no file has one
# that nobody classified
uv run --no-sync python scripts/check_version_consistency.py

# evidentia-action@v1 only in the history and in migration notes
git grep -n "evidentia-action@v1"
```

Plus visual checks:

- `docs/enterprise-grade.md` BLOCKER score: 10/10
- `README.md`: "Recent Releases" starts with `vX.Y.Z`. While a candidate is
  out, it starts with the latest final release
- `CHANGELOG.md`: the first block below `[Unreleased]` is
  `[X.Y.Z] - YYYY-MM-DD`, with the date of the release

### Pass 3 — external repo + service review

```bash
# Confirm action repo state
gh repo view allenfbyrd/evidentia-action

# Confirm PyPI environment + secrets
gh secret list --env pypi --repo polycentric-labs/evidentia
gh api repos/polycentric-labs/evidentia/environments/pypi

# Confirm zero email leaks
gh search commits --author-email allen@allenfbyrd.com --owner polycentric-labs
```

Plus PyPI publisher check: visit each of the 8 packages'
`https://pypi.org/manage/project/<name>/settings/publishing/` page and
confirm Trusted Publisher entries match the workflow claims (Owner,
Repository, Workflow, Environment).

## How to add a new collector + matching test

Use AWS IAM Access Analyzer as the canonical example:
- Collector source: `packages/evidentia-collectors/src/evidentia_collectors/aws/access_analyzer.py`
- Tests: `tests/unit/test_collectors/test_access_analyzer.py`

Pattern:

1. **Define the collector**: write a class whose `collect_v2()` returns
   the findings and a `CollectionManifest`, and whose `collect()` returns
   the findings alone as `list[SecurityFinding]`. There is no base class
   for all collectors. One that reads an HTTP API can subclass
   `BaseSaaSCollector` from `evidentia_core.plugins.collectors`.
2. **OLIR mapping tables**: define module-level `_*_MAPPINGS` dicts
   with `relationship` (subset-of / equivalent-to / etc.) and
   `justification` strings citing authoritative sources (AWS / NIST /
   etc.).
3. **BLIND_SPOTS list**: enumerate what the collector does NOT cover,
   each entry with `id`, `title`, `description`. The list reaches the AR
   back-matter only when a Python caller passes it to
   `gap_report_to_oscal_ar(blind_spots=...)`; no `evidentia` command does
   that. The Access Analyzer collector therefore also names its entries in
   the `warnings` of the manifest, which the AR embeds.
4. **Retry**: wrap network calls with `@with_retry` from
   `evidentia_core.audit.retry`.
5. **Pagination**: add a 100-page safety cap (10k items max) for any
   API that paginates; emit a manifest warning when the cap is hit.
6. **Tests**: use moto for AWS mocking, responses for HTTP mocking.
   Cover empty-result, single-page, multi-page, retry-recovery,
   credential-failure, and BLIND_SPOTS-shape paths.
7. **CollectionContext**: every finding must carry a `CollectionContext`
   identifying the collector + run + credential identity.

## How to validate OSCAL output manually

```bash
# Generate an AR
uv run --no-sync evidentia gap analyze \
  --inventory examples/meridian-fintech/my-controls.yaml \
  --frameworks nist-800-53-mod \
  --output /tmp/ar.json \
  --format oscal-ar

# Schema-validate via trestle (Extra.forbid catches unknown fields)
uv run --no-sync python -c "
import json
from trestle.oscal.assessment_results import Model
ar = json.load(open('/tmp/ar.json'))
parsed = Model.parse_obj(ar)
print(f'AR valid: uuid={parsed.assessment_results.uuid}')
print(f'  results: {len(parsed.assessment_results.results)}')
print(f'  findings: {len(parsed.assessment_results.results[0].findings)}')
"

# Optional: jsonschema fallback against bundled NIST schema
# (if trestle is unavailable in your environment)
# pip install jsonschema
# python -m jsonschema -i /tmp/ar.json oscal_assessment-results_schema.json
```

## Test fixtures index

| Fixture | Location | Covers |
|---|---|---|
| Meridian fintech v2 | `examples/meridian-fintech-v2/` | Realistic SOC 2 + NIST scenario; canonical end-to-end test |
| Acme healthtech | `examples/acme-healthtech/` | HIPAA-focused inventory |
| Northstar systems | `examples/dod-contractor/` | DoD CMMC scenario |
| Sample inventories | `tests/fixtures/` | Per-test minimal yaml/csv/json |

Sample collector outputs (de-identified) live in `tests/fixtures/`
when present; new test data should be added there with a comment
documenting de-identification provenance.

## Per-release update checklist

Run this list at the start of each release branch (e.g. v0.7.1):

- [ ] Bump the version with `scripts/bump_version.py --to X.Y.Z`. It
      changes the 9 `pyproject.toml` files (workspace root + 8 published
      packages) and the pages that name the version
- [ ] CHANGELOG.md: rename `[Unreleased]` to `[X.Y.Z] - YYYY-MM-DD`,
      add a fresh `[Unreleased]` block above
- [ ] `docs/enterprise-grade.md`: refresh BLOCKER / HIGH / MEDIUM /
      LOW status table; bump scoring section with current numbers
- [ ] `docs/ROADMAP.md`: mark current release as SHIPPED, add next
      release scope
- [ ] Run the 3-pass smoke test sequence above
- [ ] Cut an RC tag (`vX.Y.Zrc1`, see Step 2.B of the
      [release checklist](release-checklist.md)) before the final tag, especially
      when changing release.yml or PyPI Trusted Publisher claims
- [ ] After RC succeeds: cut `vX.Y.Z` final tag and push
- [ ] Update GitHub repo About text if any rename/repositioning
- [ ] Update README "Current status" line + version-callout banners

## Inconsistency-scour checklist (regex commands)

Quick reference for the manual scour pass:

```bash
# The old project name (nowhere under packages/)
git grep -il "controlbridge"

# Off-version mentions and current version coverage
uv run --no-sync python scripts/check_version_consistency.py

# Stale action references
git grep -n "evidentia-action@v1"

# Author email scrubbing (must be zero post-audit)
git log --all --format="%ae" | sort -u | grep "allen@allenfbyrd.com" || echo "✓ zero leaks"
```

## Test mode

Set `EVIDENTIA_TEST_MODE=1` to zero out retry backoff in
`@with_retry`-decorated functions. Used by the test suite to keep
retry tests fast. Production should never set this.

## See also

- [`docs/enterprise-grade.md`](enterprise-grade.md) — the quality bar
- [`docs/log-schema.md`](log-schema.md) — ECS / NIST AU-3 / OpenTelemetry
  audit log schema
- [`docs/ROADMAP.md`](ROADMAP.md) — release plan
- [`.github/actions/gap-analysis/README.md`](../.github/actions/gap-analysis/README.md)
  — composite action surface
