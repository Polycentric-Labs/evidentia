# Framework conformance

There are two different "conformance" questions about Evidentia, and
they are easy to confuse:

1. **Which frameworks does Evidentia ship catalogs for?** That is the
   [Catalog inventory](catalog-inventory.md): the catalogs Evidentia
   helps *you* assess against.
2. **Which standards does Evidentia itself conform to, as a software
   project?** — that is *this* page.

This page covers the second question. Everything below is a
**self-assessment**: Evidentia has not undergone a third-party audit.
Where a claim is independently checkable (a public badge, a CI gate),
the link is provided so you can verify it yourself.

## OpenSSF OSPS Baseline: a self-assessment

Evidentia publishes a per-control self-assessment against the
**OpenSSF Open Source Project Security Baseline v2026.02.19** at
[`docs/OSPS-CONFORMANCE.md`](https://github.com/Polycentric-Labs/evidentia/blob/main/docs/OSPS-CONFORMANCE.md).

On 2026-05-27 the maintainer walked **64 active assessment-requirements**
across 41 top-level controls (1 requirement, `OSPS-BR-01.02`, is `Retired`
upstream and excluded). The verdicts were **57 PASS / 7 HONEST_GAP /
0 FAIL**:

| Maturity | PASS / Total |
|---|---|
| Maturity 1 | 24 / 24 |
| Maturity 2 | 39 / 41 |
| Maturity 3 | 55 / 62 |

These are the project's own verdicts. No third party has checked them, and
they have not been entered on the OpenSSF Best Practices site. Two Maturity 2
requirements are open, so the project does not claim that level.

### The gaps

Two of the seven gaps need a second person: one maintainer cannot review the
maintainer's own permission grants or pull requests. Each of the other five
has a resolution path in the gap table of the document itself.

### What the CI gate checks

A GitHub Actions gate,
[`verify-osps-conformance.yml`](https://github.com/Polycentric-Labs/evidentia/blob/main/.github/workflows/verify-osps-conformance.yml),
checks **every evidence link behind a PASS** on every push to `main`, on
every pull request, and on a weekly cron. Each link is translated to its
GitHub REST API endpoint and probed for HTTP 200; any 404 fails the workflow.
A renamed or deleted evidence file therefore breaks CI. The gate does not
judge whether the evidence meets the control. That part is the maintainer's
reading.

For the full walkthrough of the OSPS Baseline catalogs, crosswalks, and
the 16 GitHub conformance-check collector helpers, see the
[OSPS Baseline mapping](osps-baseline-mapping.md) showcase page. To fork
this self-attestation pattern for your own project, see
[Guides → OSPS self-assessment](../2-guides/osps-self-assessment.md).

> **First-mover note.** At the time of publication (2026-05-27), a
> `gh api search/code "filename:OSPS-CONFORMANCE.md"` query returned
> `total_count: 0`. Evidentia is, to its knowledge, the first public
> open-source project to ship a machine-readable per-control OSPS
> Baseline conformance attestation paired with a re-validating CI gate.

## OpenSSF Best Practices Badge: Silver

Evidentia holds the **OpenSSF Best Practices Badge at the Silver tier**
(project [#12724](https://www.bestpractices.dev/projects/12724)). The
badge is rendered live in the
[README](https://github.com/Polycentric-Labs/evidentia#readme); click it
to see the per-criterion answers.

**The project does not hold Gold.** Three
[Gold criteria](https://www.bestpractices.dev/en/criteria/2) need more than
one person: a bus factor of two or more, two unassociated significant
contributors, and a second person who reviews at least half of all proposed
changes. The project aims to meet the criteria that one maintainer can meet,
and some of those are still open. Gold is not a condition for v1.0. The
[badge page](https://github.com/Polycentric-Labs/evidentia/blob/main/docs/openssf-best-practices-badge.md)
lists every Gold criterion and where it stands.

## OpenSSF Scorecard

Evidentia runs the **OpenSSF Scorecard** weekly (and on push to `main`)
via [`scorecard.yml`](https://github.com/Polycentric-Labs/evidentia/blob/main/.github/workflows/scorecard.yml),
publishing to [scorecard.dev](https://scorecard.dev/viewer/?uri=github.com/Polycentric-Labs/evidentia).
It surfaces ~20 supply-chain checks (Pinned-Dependencies,
Branch-Protection, Code-Review, SBOM, Signed-Releases, etc.). The score
is a live, third-party-computed signal — the badge in the README links
to the current viewer.

## Supply-chain attestations (per release)

Each tagged release publishes supply-chain evidence that anyone can check:

| Evidence | What it is |
|---|---|
| **PEP 740** attestations on every wheel + sdist | Sigstore-signed, Rekor-logged, served by PyPI |
| **cosign** signature on the container image | Keyless Sigstore signing. `cosign verify` checks it, with cosign 3.1.6 or newer and `--new-bundle-format=false` |
| **SLSA build provenance** for the wheels, sdists, SBOM and container image | SLSA v1.0 Build Level 2, the level that [GitHub documents](https://docs.github.com/en/actions/concepts/security/artifact-attestations) for its artifact attestations. `gh attestation verify` checks it |
| **CycloneDX 1.7 SBOM** attached to each GitHub Release | The components of the release |

Consumer-side recipes to verify each of these yourself are in
[Project → Verification](../6-project/verification.md). For a vendor
questionnaire,
[`positioning-and-value.md`](https://github.com/Polycentric-Labs/evidentia/blob/main/docs/positioning-and-value.md)
§10.4 has a paragraph and the place to check each claim in it.

## What Evidentia does NOT claim

To keep this page honest:

- **No third-party audit.** The OSPS Baseline work is a self-assessment, and
  there is no SOC 2 report.
- **No SLSA Build Level 3.** That level needs a build in an isolated, reusable
  workflow, which the release does not use.
- **No NIST 800-53 "compliant" claim.** Evidentia ships NIST 800-53
  catalogs and maps its own release pipeline to specific SSDF / 800-53
  controls in its per-release security reviews, but it does not claim a
  formal 800-53 authorization or ATO.
- **No OpenSSF Gold.** Three criteria need more than one person (above).

## See also

- [`OSPS-CONFORMANCE.md`](https://github.com/Polycentric-Labs/evidentia/blob/main/docs/OSPS-CONFORMANCE.md):
  the full per-control self-assessment.
- [OSPS Baseline mapping](osps-baseline-mapping.md) — the catalogs,
  crosswalks, and conformance-check collectors behind the claim.
- [Guides → OSPS self-assessment](../2-guides/osps-self-assessment.md) —
  how to fork the pattern.
- [Project → Verification](../6-project/verification.md) — verify the
  supply-chain attestations yourself.
- [Project → Security](../6-project/security.md) — vulnerability
  disclosure + signing policy.
