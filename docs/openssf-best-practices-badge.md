# OpenSSF Best Practices Badge — tier roadmap

Authoritative in-repo plan for Evidentia's OpenSSF Best Practices
Badge progression. Companion to [`docs/release-checklist.md`](release-checklist.md):
each release is an opportunity to harden whichever tier is in flight.

BadgeApp project entry: <https://www.bestpractices.dev/projects/12724>.

## Status snapshot (2026-12-25)

| Tier | Status |
|------|--------|
| **Passing** | Awarded on 2026-05-03. |
| **Silver** | Awarded on 2026-05-04. |
| **Gold** | Not held. The badge page shows 30 percent. |

Gold is not a condition for v1.0
([acceptance gates](v1.0-transition.md#acceptance-gates-for-v10)). The project
aims to meet every Gold criterion that one maintainer can meet. This is where
each criterion stands:

| Gold criterion | State |
|---|---|
| `repo_distributed`, `test_invocation`, `test_continuous_integration`, `crypto_used_network`, `crypto_tls12`, `hardening`, `dynamic_analysis`, `dynamic_analysis_enable_assertions` | Recorded as met on the badge site. |
| `bus_factor`, `contributors_unassociated`, `two_person_review` | **Structural: one maintainer cannot meet them.** They ask for a bus factor of two or more, two unassociated significant contributors, and a second person who reviews at least half of all proposed changes. |
| `copyright_per_file`, `license_per_file` | Open. The source files do not carry the lines. |
| `test_branch_coverage80` | Open. Branch coverage is not measured. |
| `small_tasks` | Open. No open issue is marked as a small task for newcomers. |
| `code_review_standards` | Open. No document says how a review is done and what it must check. |
| `test_statement_coverage90` | Codecov measured 90.02% on `main` at the start of December 2026. Not recorded on the badge site yet. |
| `require_2FA`, `secure_2FA`, `build_reproducible`, `security_review`, `hardened_site` | Not answered on the badge site yet. |

## Passing-tier embed

```markdown
[![OpenSSF Best Practices](https://www.bestpractices.dev/projects/12724/badge)](https://www.bestpractices.dev/projects/12724)
```

Goes in the README badge cluster near the top. The image auto-updates
as the project advances tiers, so it's a one-time embed. The act of
embedding it also satisfies Silver's `documentation_achievements`
criterion.

## Silver-tier work

Silver was awarded on 2026-05-04. v0.7.10 closed the last of it:

1. ✅ **Passing badge embed in README** — landed in v0.7.9.
2. ✅ **Coverage publishing via Codecov** — `test.yml` now runs
   `pytest --cov` on Linux + uploads `coverage.xml` via the
   pinned `codecov/codecov-action@v6.0.0`. `codecov.yml` locks
   the project gate at 80% with a 1% PR threshold. README badge
   live.
3. ✅ **`docs/assurance-case.md`** — landed in v0.7.9 (single
   direct URL stitching threat-model + security-review +
   accepted-findings).

Coverage history:

| Cycle | Statement coverage | Note |
|---|---|---|
| v0.7.9 ship | not measured publicly | Codecov not yet wired |
| v0.7.10 P2 (this slice) | 81.87% | Locked at 80% floor via codecov.yml |
| v0.7.11+ target | ≥85% | Add CLI integration tests for the omitted display layers |
| `main` after v0.13 | 90.02% | Measured by Codecov. Gold asks for ≥90% statement and ≥80% branch coverage. |

## Silver-tier defensible Unmets

These remain Unmet after the work above. All are defensible because
they are SHOULD or SUGGESTED criteria with explicit project-stage
rationale:

- **`dco`** (SHOULD) — single-maintainer; will adopt when 2nd contributor joins.
- **`bus_factor`** (SHOULD) — single-maintainer; mitigated by keyless infrastructure.
- **`version_tags_signed`** (SUGGESTED): recorded as unmet. Every release
  tag since v0.10.5 is signed, so the answer on the badge site can change.

`access_continuity` (MUST) is recorded as met.
[`access-continuity.md`](access-continuity.md) is the plan behind it.

## Gold-tier sequencing

Silver is awarded, so the Gold answers can be filed at any time. This
work does not depend on more contributors, in priority order:

1. **Branch coverage to ≥80%.** The test run does not measure it yet.
   Statement coverage has reached the ≥90% that Gold asks for.
2. **`good first issue` labels** — label 5-10 catalog-refresh /
   docstring / additional-test issues; refresh quarterly.
3. **The `build_reproducible` answer.** `release.yml` builds every wheel
   twice and stops when the SHA-256 hashes differ (since v0.8.3). What is
   missing is the answer on the badge site.
4. **`docs/code-review-standards.md`** — describe what a future
   reviewer would check (security, tests, docs, CHANGELOG entry,
   ruff/mypy clean, CI green). Useful even before a second reviewer
   exists; shows the infrastructure is ready.
5. **Per-file copyright + SPDX headers.** A one-time script can add them
   to the Python and TypeScript files:

   ```python
   # Copyright (c) <YEAR> Allen Byrd. Licensed under Apache-2.0.
   # SPDX-License-Identifier: Apache-2.0
   ```

   Plus add `reuse lint` as a pre-commit hook to enforce going
   forward.

The three structural criteria wait for more people:

- **`bus_factor`** (MUST): a second maintainer.
- **`contributors_unassociated`** (MUST): two significant contributors who are
  not associated with each other.
- **`two_person_review`** (MUST): a second person who reviews at least half of
  all proposed changes.

## Per-release operational tie-in

Add to [`docs/release-checklist.md`](release-checklist.md) Step 4
(doc refresh) when next updated:

> If the OpenSSF Best Practices badge tier changed in this release
> cycle, update the README badge embed (auto-updates anyway, but
> verify it renders correctly) and add a CHANGELOG entry under "Added"
> or "Changed" referencing the new tier.

## References

- BadgeApp project: <https://www.bestpractices.dev/projects/12724>
- BadgeApp criteria spec: <https://www.bestpractices.dev/en/criteria/0>
