# Accepted security-tooling findings

> Companion to [`docs/enterprise-grade.md`](enterprise-grade.md).
> Documents the small set of static-analysis / supply-chain
> findings that we have **knowingly accepted** instead of fixing,
> with rationale per finding so an external auditor can read the
> closed-as-accepted alerts without a workflow run id.

The bar for acceptance is high: each finding here represents a
case where (a) the tool's recommended remediation conflicts with a
different security or operational requirement, OR (b) the tool's
flow analysis doesn't recognize a project-internal sanitizer that
already addresses the underlying class. Each entry is dated, links
to the GitHub Security alert, and is reviewed against
[`docs/release-checklist.md`](release-checklist.md) Step 5 every
release.

---

## CodeQL `py/path-injection` false positives

CodeQL's Python path-injection query reports a file access whose path
somebody outside can influence. It knows a check only by its form:
`os.path.realpath`, `abspath` or `normpath`, then `str.startswith` on
the result.

Through v0.13.3, [`validate_within`](../packages/evidentia-core/src/evidentia_core/security/paths.py)
used `Path.resolve` and `Path.is_relative_to` instead. The query does
not know that form. It reported every file access behind the check, and
reported it again whenever the code around it changed. The table lists
alerts that were dismissed for that reason.

**Closed at the source in v0.14.0.** `validate_within` now has the form
that the query knows, which took the `py/path-injection` results from
33 to 0. A custom QL pack (v0.7.7) and a Models-as-Data row (v0.10.17)
had not helped, because the stock query loads neither. An alert behind
`validate_within` is therefore no longer a known false positive. Treat a
new one as a finding.

| Alert | Path | Why CodeQL flags it | Why it's actually safe |
|---|---|---|---|
| **#73** | `packages/evidentia-core/src/evidentia_core/security/paths.py:91` | `candidate.resolve(strict=False)` accepts an externally-influenced Path. | This IS the sanitizer. The next two lines re-resolve the safe-root and assert `is_relative_to`. Every callsite of this function is downstream-safe by construction. |
| **#72** | `packages/evidentia-core/src/evidentia_core/gap_store.py:185` | `path.read_text(encoding="utf-8")` reads from a user-controlled path key. | The `path` variable is the return value of `validate_within(candidate, store)` on line 181, which raised `PathTraversalError` if the resolved candidate sat outside the gap-store directory. Read is on a guaranteed-safe path. |
| **#71** | `packages/evidentia-core/src/evidentia_core/gap_store.py:182` | `path.is_file()` check on a user-controlled path. | Same `validate_within` upstream as #72. The `is_file()` check itself doesn't read content; even if it did, the path is sanitized. |
| **#181** (v0.12.0) | `packages/evidentia-core/src/evidentia_core/gap_store.py:252` | `path.read_text(encoding="utf-8")` — same sink as #72. | **Re-surfaced #72, not a new finding.** The v0.12.0 `GapReportRepository` seam added ~69 lines above `load_report_by_key`, moving the identical `read_text` sink from line 185 to 252 and re-fingerprinting the dismissal. The code is byte-identical: `_validate_key_shape` still rejects anything that is not exactly `[0-9a-f]{16}` (so `..`, `/` and `\` are unrepresentable), and `validate_within(candidate, store)` still resolves-and-contains before the read. The new caller, `GapReportRepository.load_by_key`, validates the shape a *second* time before delegating. This is the same re-fingerprint class as #170/#171 (which re-surfaced #132/#134). |
| **#182-#192** (v0.13, PR #289) | `packages/evidentia-api/src/evidentia_api/routers/catalog.py:389,401`; `packages/evidentia-collectors/src/evidentia_collectors/sql/sqlite/collector.py:259`; `packages/evidentia-core/src/evidentia_core/evidence_store.py:457,459`; `gap_store.py:235,237`; `metric_store.py:103`; `retention_metadata_store.py:93,95`; `workflow_store.py:92` | The same `exists()`, `is_file()`, `read_text()` and `write_text()` sinks as #132/#133/#170, #174, #137/#138, #71/#72/#181, #141, #144/#145 and #149. | **Re-surfaced, not new findings.** PR #289 ran `ruff format` over the whole repository. The formatter rejoined multi-line calls such as `out_path.write_text(` and `path.read_text(encoding="utf-8")` onto single lines and shifted every line number, so CodeQL's fingerprints for the dismissed alerts no longer matched and the identical sinks reopened under new numbers; the PR check itself noted that the diff was too large to attribute alerts. The code is AST-identical to `main`: the id-shape validation and `validate_within(candidate, base)` guards upstream of every sink are unchanged. |
| **#201, #202** (post-v0.13.0, opened 2026-10-19) | `packages/evidentia-api/src/evidentia_api/routers/risks.py:132` (`context_path.is_file()`); `packages/evidentia-ai/src/evidentia_ai/risk_statements/templates.py:99` (`Path(path).read_text()` inside `SystemContext.from_yaml`) | The v0.13.0 review fix H2 (CWE-22) made `POST /api/risk/generate` accept `context_path` from the request body, so CodeQL traces the body value to the `is_file()` check in the router and to the `read_text` sink inside the library loader. | **Same `validate_within` class as #71/#72.** The router binds `context_path = validate_within(Path(payload.context_path), Path.cwd())` before the stream starts (`risks.py:264`) and answers 400 `invalid_body` on `PathTraversalError`; the stream and the loader only ever see the containment-checked path, and `SystemContext.from_yaml` is reached from the API solely through that binding. Covered by `tests/integration/test_api/test_sse_endpoints.py` (a path outside the working directory is refused before any file access). |

One dismissal of another kind was wrong. Alert #176 (`py/partial-ssrf` on
the GitHub client) was closed as a false positive because a repository
name cannot change the host of the request. It could change the path.
Since v0.14.0 the collectors accept only names that GitHub allows.

---

## OpenSSF Scorecard `Token-Permissions` accepts

GitHub Actions OpenSSF Scorecard scores any job that declares
`contents: write` (or other write permissions) at job level as a
risk, recommending zero-write or step-level grants. Evidentia's
release jobs need write permissions for legitimate reasons that
can't be reduced without losing functionality.

| Alert | Workflow | Permission | Status | Why it's needed |
|---|---|---|---|---|
| **#75** | `.github/workflows/release.yml:211` | `contents: write` on `publish-container` job | open / accepted | The job's final step creates the GitHub Release with `gh release create` (until v0.13.3 with `softprops/action-gh-release`). That requires write access. |
| **#29** | `.github/workflows/release.yml:32` | `contents: write` on `publish-pypi` job | **CLOSED 2026-06-24** (commit `18ea82d1`) | The job no longer has the permission. It only uploads the packages to PyPI; the SBOM and the section on the container reach the Release in `publish-container`, the row above. |
| **#30** | `.github/workflows/release.yml` (workflow-level) | top-level permissions block missing | **CLOSED v0.7.8 P0.5 S4** (commit `1c3bba5`) | Workflow-level `permissions: contents: read` default added; job-level `contents: write` retained at `publish-pypi` + `publish-container` jobs as documented above. |

**Mitigations in place** (so the permission isn't a security
weakening):

- All three jobs run only on tag pushes (`push: tags: v*`), not on
  PRs from forks or untrusted contributors.
- The repo has only one writer (Allen). Branch ruleset enforcement
  + admin-bypass review is tracked in v0.7.6 P0.8 GE3.
- Trusted Publisher OIDC handles PyPI publish; no long-lived tokens.
- No third-party action holds that permission to create the Release:
  since v0.14.0 the job uses the `gh` program of the runner.

**Action**: dismiss as `won't_fix` with the above mitigations
listed in the dismissal comment.

---

## OpenSSF Scorecard `Pinned-Dependencies` accept

| Alert | File:Line | Pin form | Why Scorecard flags it | Why it's accepted |
|---|---|---|---|---|
| **#74** | `Dockerfile:62` (`pip install evidentia[gui]==0.7.5`) | Exact-version pin (`==X.Y.Z`) | Scorecard wants `--hash=sha256:<digest>` style cryptographic pin | The `evidentia==X.Y.Z` wheel on PyPI is signed with PEP 740 attestations + SLSA build provenance; verification runs in the docker build's pre-PyPI propagation wait step (`pip index versions`) and again post-image via `pypi-attestations verify pypi`. The end-to-end chain is more rigorous than `--hash=sha256:` alone. |
| **#84** | `Dockerfile:62` (`pip install evidentia[gui]==0.7.7.1`) | Exact-version pin (`==X.Y.Z`) | Same as #74 (Scorecard re-flags on each Dockerfile pin update) | Same rationale as #74. v0.7.8 P0.5 S5 considered switching to `pip install --require-hashes -r Dockerfile.requirements.txt` but deferred it: generating + maintaining a hash-pinned requirements.txt for evidentia[gui]'s ~80-element transitive dep graph adds CI complexity (regenerate-on-each-release-bump) without changing the security posture in a meaningful way given the PEP 740 + SLSA provenance chain already enforced. |
| **#206** (v0.14, opened 2026-12-26; earlier #157 and #159) | `.clusterfuzzlite/build.sh:24` (`pip3 install --no-deps` of two folders of the checkout) | Local source folders, no version | Scorecard wants a hash for every `pip install` | There is nothing to hash: the command installs our own packages from the commit that is being fuzzed. Their dependencies come from `install_requirements.py` in the next command. The result stays in the fuzzing container. |

Other `apt-get install` floating-version pins in the Dockerfile are
intentional and already documented in-line per the v0.7.5 S5
work — those alerts have already been suppressed in code-scanning.

**Action**: dismiss #74 + #84 as `won't_fix` with the above rationale.

---

## Review cadence

This document is reviewed at every release per the release-checklist
Step 5 acceptance bullet "Code-scanning open-alert count stays at
the prior baseline OR every new HIGH is documented here as
accepted." If a new HIGH appears that isn't covered here, the
release ship is gated until the alert is either fixed, accepted in
this doc with rationale, or dismissed via the GitHub UI.

---

*Last reviewed: v0.7.10 ship cycle (2026-05-04). v0.7.10 review:

- 4 new CodeQL `py/path-injection` alerts opened against
  `packages/evidentia-core/src/evidentia_core/model_risk_store.py`
  (#94 / #95 / #96 / #97). Same template as the v0.7.9
  vendor_store alerts (#87 / #88 / #89 / #90). CodeQL doesn't
  recognize `validate_within(candidate, store_dir)` as a
  sanitizer; all four model_risk_store call sites use the same
  belt-and-suspenders pattern (UUID-shape `_validate_id_shape`
  followed by `validate_within` containment check). **Accepted as
  false positives** under the existing rationale; the long-term
  CodeQL custom-pack fix (write a query suite that recognizes
  `validate_within` as a sanitizer) is queued for v0.7.11 P3.
- F-V10-S1 inline-fix added `validate_within` to
  `effective_challenge_store.py` so it now joins vendor_store +
  model_risk_store under the same pattern. Future CodeQL custom
  pack must cover all 3 stores.
- The Dockerfile pin is now `evidentia[gui]==0.7.10` (was 0.7.9).
  When Scorecard surfaces a new alert for the 0.7.10 pin, dismiss
  with the same `won't_fix` rationale as #74 / #84.
- New v0.7.10 surfaces (model-risk module + governance primitives
  + 7 new bundled catalogs + Codecov integration) added 4 net-new
  accepted findings (#94 / #95 / #96 / #97 above) — all CodeQL
  false positives in the same `py/path-injection` template.

v0.7.9 review (carried forward):

- Re-confirmed CodeQL `py/path-injection` false positives (#71/#72/#73)
  remain accepted under the same rationale; the long-term CodeQL
  custom-pack fix is still queued (v0.7.10+).
- Re-confirmed Scorecard `Token-Permissions` accepts (#29 + #75)
  under the existing single-writer-on-tag-push rationale.
- Scorecard `Pinned-Dependencies` accept on the Dockerfile pin:
  re-flagged on every patch bump (each new exact-pin string is a
  fresh alert). Accepted under the existing PEP 740 + SLSA provenance
  chain rationale. The Dockerfile is now pinned to
  `evidentia[gui]==0.7.9` (was 0.7.7.1 at v0.7.8 review). When
  Scorecard surfaces a new alert for the 0.7.9 pin, dismiss with
  the same `won't_fix` rationale as #74 / #84.
- New v0.7.9 surfaces (TPRM module + 4 vendor-risk-collector
  quartet + OSCAL TPRM emit) added 0 net-new accepted findings
  beyond the pre-existing categories above.

History: v0.7.6 created (5 NEW HIGH alerts post-v0.7.5 push: 3
CodeQL `validate_within` false positives + 1 Scorecard
`contents: write` + 1 Scorecard `==X.Y.Z` pin). v0.7.8 P0.5 S4
closed #30 (workflow-level `permissions: contents: read`
default added) and accepted #29 / #84 per existing templates.*
