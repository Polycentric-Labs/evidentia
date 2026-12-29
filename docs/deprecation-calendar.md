# Deprecation calendar

> **Status**: NORMATIVE (v0.9.7+).
>
> **Scope**: enumerates every active deprecation on Evidentia's
> public surface (CLI flags, env vars, configuration keys, library
> entry points, REST URIs, model fields, EventAction values, plugin
> contract methods, MCP tool names). Operators MAY rely on a deprecated surface
> continuing to work until the target removal release.
>
> **Canonical location**: `docs/deprecation-calendar.md`.
> **Cross-references**: [api-stability.md](api-stability.md)
> (deprecation policy section), [CHANGELOG.md](../CHANGELOG.md)
> per-release Deprecated / Removed blocks.

---

## Active deprecations

| Surface | Replacement | Deprecated since | Target removal | Notes |
|---|---|---|---|---|
| `evidentia conmon check --last-completed-file` (CLI flag) | `--state-file` | v0.9.6 (2026-05-18) | **v1.0.0** | Normalized to match `conmon watch`, `conmon health`, `conmon mark-completed`. DeprecationWarning emitted when used; specifying both flags exits with code 2. |
| `evidentia_core.models.finding.SecurityFinding` (library class name) | `evidentia_core.models.finding.Finding` (same class, new canonical name) | v0.10.1 (2026-05-23) | **v2.0.0** (earliest major) | Both names refer to the same class, so nothing behaves differently and `isinstance` works with either one. The rename aligns with OCSF's "Finding" terminology (Compliance Finding, Detection Finding). The old name gives no warning yet. It starts to warn before v1.0: item V15-03 of the [v0.15 plan](releases/plans/v0.15-plan.md). Use `Finding` in new code. Existing code keeps working through the 1.x line. The target was v1.0.0 until 2026-12-25. |
| OMB **M-24-10** impact leveling on the command line and over REST: `evidentia ai-gov set-omb-impact`, `POST /api/ai-gov/systems/{system_id}/set-omb-impact` and its request model `OMBImpactRequest` | The OMB **M-25-21** high-impact determination: `evidentia ai-gov set-high-impact`, `POST /api/ai-gov/systems/{system_id}/set-high-impact` and `HighImpactRequest` | v0.10.12 (2026-06-23) | **v1.0.0** | OMB M-24-10 was rescinded 2025-04-03 and superseded by M-25-21, so new code should record the M-25-21 determination. Since v0.12.0 the announcement is machine-readable. The command emits a `DeprecationWarning`. The REST operation is marked `deprecated: true` in OpenAPI, so generated SDKs mark it too, and its response carries a `Deprecation: true` header and a `Link` header with `rel="successor-version"` that points to `set-high-impact`. No `Sunset` header is sent: the commitment is to a removal *release*, not to a date. **The library symbols stay, with no removal scheduled**: `OMBImpactCategory`, the `omb_impact` field of a registry entry, and `crosswalk_from_legacy()`. Stored records keep loading, and an old value can still be mapped to the new determination. |
| Framework id `occ-sr-26-02` (catalog id) | `occ-sr-26-2` | v0.12.1 (2026-09-05) | **v2.0.0** (earliest major) | V13-15 designator correction: the FRB letter is SR 26-2 (no leading zero, matching the SR 11-7 style) and the OCC bulletin is 2026-13 (no "a" suffix). The old id resolves through a loader alias (`evidentia_core.catalogs.loader`) with a `DeprecationWarning`; a regression test exercises the alias per process rule 5. The target was v1.0.0 until 2026-12-25. |
| ConMon state key `occ-2026-13a-model-risk` (cadence slug in operator `--state-file` YAML) | `occ-2026-13-model-risk` | v0.12.1 (2026-09-05) | **v2.0.0** (earliest major) | Same designator correction, applied to the bundled cadence slug. Both state-file readers (the daemon's `load_state_file` and the CLI loader) migrate the old key to the new one on read with a `DeprecationWarning`; when both keys are present the new key's value wins so a half-migrated file cannot regress a newer completion date. Writes (`conmon mark-completed`) accept the new slug only. The target was v1.0.0 until 2026-12-25. |
| Nested list `frameworks.default` in `evidentia.yaml` (a key `default:` below `frameworks:`) | The list directly under `frameworks:` | v0.2.1 (2026-04-16) | **v2.0.0** (earliest major) | `evidentia init` wrote the nested form in every release before v0.2.1. It still works, and reading it emits a `DeprecationWarning`. To migrate, delete the `default:` line and indent the list one level less. Before v0.14.0 the warning announced the removal, first for v0.3.0 and later for v0.5.0, but neither release removed it. This row was added on 2026-12-25. |

No other surfaces are currently deprecated as of the v0.14 cycle (current release v0.14.0).

One notice is older than this calendar and has no row yet. The notes of the
sample catalog `nist-800-53-mod` call it deprecated and announce its removal for
v0.3.0, but it still works and gives no warning. It gets its row in v0.15 (item
V15-06 of the [plan](releases/plans/v0.15-plan.md)). It is not due at v1.0.0.

### Former names in stored files

Files from before v0.12.1 can still hold two of the names above. Evidentia
reads both until the release that removes them. Replace them before you upgrade
to that release:

- **Framework id `occ-sr-26-02`.** Write `occ-sr-26-2` in `evidentia.yaml`, in
  scripts and on the command line. A catalog that you imported under the old id
  stays in use for both ids. Import it again with `--framework-id occ-sr-26-2`.
  `gap diff` treats reports with either id as reports on one framework. If the
  base report of your comparison has the old id, make a new one with
  `gap analyze`. The next analysis of the same inventory also replaces the
  report in the gap store that has the old id.
- **Cadence slug `occ-2026-13a-model-risk`.** Write `occ-2026-13-model-risk` in
  the ConMon state file and in the status files for `conmon ksi`. All commands
  and the MCP tool `conmon_check_state` still accept the old slug in them. The
  next `conmon mark-completed` also changes the state file, and the alert dedup
  file changes with the next alert.

To find them, search your files for both names. A command that looks up a
framework or a cadence by a former name prints one line on standard error with
the current name and the release that removes the former one. A new gap report,
the files of `evidentia init` and the answer of `explain control` carry the
current framework id, also when you name the former one. The library warns with
a `DeprecationWarning`. Python hides it by default and shows it with
`PYTHONWARNINGS=default`.

---

## Recently removed (history)

Removals stay listed here for ≥ 2 minor releases past the removal
so operators searching their CHANGELOG can find the trail.

| Surface | Replacement | Deprecated since | Removed in | Notes |
|---|---|---|---|---|
| `evidentia_ai.eval` + its 7 submodules (`claim_extraction`, `faithfulness`, `faithfulness_semantic`, `harness`, `metrics`, `seeds`, `signing`) — library import path | `evidentia_eval` (same symbols, same signatures) | v0.10.5 (2026-05-25) | **v0.12.0** | The v0.10.5 P9 extraction moved the DFAH determinism + faithfulness harness to the dedicated `evidentia-eval` workspace package so air-gap installs of the production risk-statement runtime stopped pulling the dev-time eval stack. The old paths were retained as re-export shims emitting a `DeprecationWarning` at import time, with removal announced for v0.12.0 in the shim docstring, [api-stability.md](api-stability.md) §5, and the `evidentia-ai` dependency comment. v0.12.0 executes it: the shim package is deleted and the unconditional `evidentia-eval` base dependency on `evidentia-ai` goes with it. **Migration**: replace `from evidentia_ai.eval import X` with `from evidentia_eval import X`. The `evidentia-ai[eval-faithfulness]` **install extra is NOT removed** — it is a packaging alias, not an import path, and still proxies to `evidentia-eval[faithfulness-semantic]`. Note this row is backfilled: the deprecation predates this calendar's first revision (v0.9.7) in announcement but was never carried in the Active table, so the earlier "no surfaces removed yet" statement described the table, not the project's full deprecation history. |

---

## How removals are sequenced

The [deprecation policy](api-stability.md#deprecation-policy) in
`api-stability.md` states the same rule:

1. **Announce.** A minor release begins to tell users: the command or the
   library emits a warning, or the REST response carries a `Deprecation`
   header. The same release adds an entry under "Deprecated" to the
   CHANGELOG and a row to this calendar.
2. **Maintain.** The surface keeps working unchanged, and keeps warning,
   for the whole notice period.
3. **Remove.** The surface goes in a major version, with an entry under
   "Removed" in the CHANGELOG. Its row moves to "Recently removed".

**Notice period.** For a deprecation announced from v0.14.0 on, it is two
minor releases and at least 180 days, whichever is later. It is counted
from the first release that emitted the warning or the header. Example: a
flag starts to warn in v1.2.0. It still works in v1.3.0 and v1.4.0, and
v2.0.0 may remove it if at least 180 days have passed since v1.2.0.
Deprecations announced before v0.14.0 follow the rule of their time, at
least one full minor release cycle, and their target in the table above.

**Release candidates.** A removal targeted at vX.0.0 may land in that
version's release candidates, so that the people who test a candidate see
the surface that will ship. The removals for v1.0.0 land in its first
candidate.

Two cases have no window: a default that exposes data or control to an
unauthenticated caller, and an operation that replaces or removes a stored
record without telling the caller. Both are fixed in the release that
announces them. See the exceptions in the
[policy](api-stability.md#deprecation-policy).

---

## Process for proposing a new deprecation

1. Open a PR adding the surface to the "Active deprecations"
   table above with the proposed target removal release. The notice
   period above sets the earliest one.
2. Update [api-stability.md](api-stability.md) if the surface is
   declared frozen there.
3. Add the deprecation announcement in the implementing release's
   CHANGELOG under "Deprecated".
4. Wire the `DeprecationWarning` (Python) or `Deprecation: true`
   header (REST) in code.
5. Add a regression test that EXERCISES the deprecated surface
   AND asserts the warning fires (preserves the deprecation path's
   testability through the maintenance window).

---

## Why this calendar exists

Operators integrating Evidentia in production GRC pipelines need
predictability about when they MUST migrate code paths. This page
lists every active deprecation in one place, with its target removal
release and its replacement. A published calendar is one of the
[v1.0 acceptance gates](v1.0-transition.md#acceptance-gates-for-v10),
and that gate is met.

The calendar is binding under the v0.9.7 NORMATIVE api-stability
contract: Evidentia will not remove a surface listed here earlier
than its declared target removal release, whose release candidates
count as that release. Pushing a removal later
(extending the maintenance window) is non-breaking and may happen
when operator feedback surfaces.
