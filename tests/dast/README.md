# Evidentia DAST tests (v0.9.5 P1.2; stateful suite added Horizon-A H-2)

Dynamic Application Security Testing scaffolding for the
pre-release-review Step 4 capability-matrix DAST sub-step.

## What's here

- `test_openapi_fuzz.py` — Schemathesis fuzz the FastAPI OpenAPI
  spec; surfaces input-validation gaps the unit tests don't cover
  (large strings, unicode edge cases, schema-violation requests).
  STATELESS: each operation is fuzzed independently.
- `test_openapi_stateful.py` (Horizon-A H-2) — Schemathesis STATEFUL
  suite: walks create -> read -> update -> delete operation sequences
  over the ai-gov (`register` -> `GET`/`PUT`/`DELETE
  /systems/{system_id}`) and catalog (`import` -> `DELETE
  /{framework_id}`) lifecycles via the OpenAPI `links` this deliverable
  added to those routes. Runs schemathesis's FULL DEFAULT CHECK SET
  (no `excluded_checks`) — catches IDOR / state-leak / stale-reference
  / sequence-dependent 5xx classes that stateless per-operation fuzzing
  cannot reach, since those require a real prior response's ID to
  chain off of. See the module docstring for the source-side fixes
  (whitespace-only field 500, OpenAPI links, schema-mirrored business
  rules, body-parse-error normalization) this suite's green run
  depends on.
- `playwright.config.ts` — Playwright config for end-to-end UI
  probing against a locally-running `evidentia serve` instance.

The DAST suite is **opt-in** and NOT part of the default pytest
collection. Tests are kept under this dedicated directory + run
via an explicit invocation so a flaky DAST baseline can't gate
the unit/integration suite that the daily CI run depends on.

## Pre-flight (one-time)

```bash
uv sync --all-packages          # pulls schemathesis + playwright
uv run playwright install        # downloads chromium/firefox/webkit
```

## Running

```bash
# OpenAPI fuzz only (faster, stateless):
uv run pytest tests/dast/test_openapi_fuzz.py -v

# Stateful lifecycle fuzz (ai-gov + catalog link-chains):
uv run pytest tests/dast/test_openapi_stateful.py -v

# Playwright UI probing only (requires a running server, see "Access" below):
uv run pytest tests/dast/test_playwright_e2e.py -v

# Full DAST suite:
uv run pytest tests/dast/ -v
```

## Access

The API answers only callers on the same machine unless a token is
configured, and it gives such a caller the editor role. An editor can
read and write, but cannot delete records or save the configuration.

- `test_openapi_stateful.py` calls the app in-process as a local caller
  with the admin role, because both lifecycles end in a DELETE. A 401 or
  403 fails the run, so a change to the access rules cannot shrink what
  the walk covers without anybody noticing.
- Playwright drives a server that you start yourself. Run it on the same
  machine as `evidentia serve --no-browser --loopback-role admin`, and
  every console action is within reach.

## Integration with pre-release-review

`docs/release-checklist.md` Step 4 (DAST sub-step) prescribes
running the DAST suite at every minor release. Pre-release-review
v4 SKILL guidelines #G11 (DAST runtime probing in Step 4)
captures the framework expectation; the actual scope of DAST per
release is the in-repo capability-matrix.md DAST row.

## Threat model

DAST is **complementary** to the existing SAST (mypy, ruff, code
review). It catches:

- Input validation gaps (length, encoding, schema)
- Missing rate limits on previously-untested endpoints
- Error-message information leakage (stack traces, file paths)
- Authentication bypasses through malformed inputs
- CORS misconfigurations
- (stateful suite) IDOR / state-leak / stale-reference /
  sequence-dependent bugs across a create -> read -> update -> delete
  lifecycle, which stateless per-operation fuzzing cannot reach

It does NOT catch:

- Business-logic flaws (those are unit/integration tests)
- Supply-chain compromises (those are osv-scanner + Sigstore)
- Authorization-policy bugs that the test inputs don't trigger
