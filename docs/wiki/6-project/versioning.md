# Versioning

Evidentia follows [Semantic Versioning 2.0.0](https://semver.org/). This
page explains how that maps onto Evidentia's pre-1.0 development, what
the bump heuristic is today, and what the transition to v1.0 requires.

For the binding, NORMATIVE definition of which surfaces carry
semantic-versioning guarantees (Pydantic models, the `EventAction` enum,
CLI flags, REST URIs, plugin contracts, MCP tool names, env vars), see
[API stability](api-stability.md) — that document is the contract; this
page is the orientation.

## SemVer interpretation

| Bump | Meaning | Example |
|---|---|---|
| **Major** (X.0.0) | Breaking change to a frozen surface | Remove a Pydantic field, rename a CLI flag |
| **Minor** (0.X.0 / 1.X.0) | New functionality; additive-only changes to frozen surfaces | New EventAction, new CLI command, new optional model field |
| **Patch** (0.0.X / 1.0.X) | Bug fixes, security patches, doc updates, catalog content refreshes | CVE fix, threshold-default adjustment, typo |

## Pre-1.0 reality

Evidentia is still in the **0.x** series. Two pre-1.0 nuances matter:

**1. The minor-vs-patch heuristic.** Within the 0.x series, the choice
between a minor and a patch bump is made per release, not formulaically:

- **Minor bump** (`0.X.Y → 0.(X+1).0`) — reserved for a release bringing
  **meaningful new feature surface**. The 0.10.0 line, for instance,
  opened with the OCSF normalized-findings schema + SARIF emit; that was
  a minor because it added a substantial new capability surface, not a
  continuation of 0.9.x patches.
- **Patch bump** (`0.X.Y → 0.X.(Y+1)`) — hardening, bug fixes, doc work,
  and supply-chain polish *on the same feature surface*. Most 0.10.x
  releases are patches: they consolidate, harden, and document the
  0.10.0 feature surface.

**2. The API-stability contract binds from 0.9.7 onward.** Although
Evidentia is pre-1.0, the
[API stability](api-stability.md) document has been **NORMATIVE since
v0.9.7**. Evidentia will not knowingly break a frozen surface in any
0.x release after that without a deprecation cycle. Earlier (0.9.0 to
0.9.6) was the "stabilization window" where the public contract was
identified and documented in DRAFT form; before that (≤0.8.x), minor
bumps could contain breaking changes to any surface.

The v1.0.0 release **ratifies** the contract already in force — it does
not add new constraints.

## Deprecation cycle

When a frozen surface must change, it goes through three steps. The
[Deprecation policy](deprecation-policy.md) page has the full rule and every
active deprecation.

1. **Announce.** A minor release starts to warn: a warning from the command or
   the library, or a `Deprecation` header from the REST API. The CHANGELOG lists
   the surface under "Deprecated".
2. **Maintain.** The surface keeps working unchanged, and keeps warning, for the
   whole notice period.
3. **Remove.** The surface goes in a major version. A removal targeted at vX.0.0
   may already land in that version's release candidates.

For a deprecation announced from v0.14.0 on, the notice period is two minor
releases and at least 180 days, whichever is later. It is counted from the first
release that emitted the warning or the header.

A current example is the class name `SecurityFinding`. `Finding` has been the
canonical name since v0.10.1. The older name keeps working through the 1.x line,
starts to warn before v1.0, and has v2.0.0 as its target removal.

## The transition to v1.0

v1.0 is **RESERVED**: it is scoped, and it has no date.
[`v1.0-transition.md`](https://github.com/Polycentric-Labs/evidentia/blob/main/docs/v1.0-transition.md)
holds its acceptance gates. v1.0 combines two themes:

- **Federal compliance.** The features shipped across the 0.9.x to 0.11.x
  lines (continuous monitoring, POA&M, FedRAMP output). An outside domain
  expert walks through them.
- **API stability.** The public API contract is frozen with full semver
  guarantees. The contract is already NORMATIVE, and v1.0 ratifies it.

### Acceptance gates

- A domain expert from outside the project has walked through a release
  candidate. There is no waiver.
- One operator independent of the maintainer installed the release candidate
  from PyPI or GHCR on infrastructure the maintainer does not control, ran the
  acceptance kit, and returned the environment record and the kit's full
  result, failures included. There is no waiver.
- The federal compliance theme has shipped *(met)*.
- All public API surfaces are documented in `api-stability.md` *(met:
  NORMATIVE since v0.9.7)*. v0.15 decides the surfaces that are still outside
  it.
- A deprecation calendar is published *(met)*.
- Every claim in `positioning-and-value.md` §10.4 has public evidence.
- The pre-release review ends PROCEED-CLEAN, and every check after the tag
  passes.

OpenSSF Best Practices Gold is not a gate, because three of its criteria need
more than one person.

Publishing a release tag is always a deliberate, human-gated action. There is
no auto-tagging.

## See also

- [API stability](api-stability.md) — NORMATIVE; the frozen-surface
  contract this page orients you to.
- [Deprecation policy](deprecation-policy.md) — the formal deprecation
  calendar.
- [Roadmap](roadmap.md) — release-by-release theme history + the v1.0
  RESERVED section.
- [Changelog](changelog.md) — the per-release mechanical record.
