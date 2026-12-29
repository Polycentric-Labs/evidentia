# Security review: v0.14.0

**Release**: v0.14.0, dated 2026-12-29. Its only candidate was v0.14.0rc1, and the
review below covers that commit. v0.14.0 differs from it in version text and in documents,
and in no line of code. Tags wait for the owner's approval.
**Review shape**: every work item of the [v0.14 plan](../plans/v0.14-plan.md) was built
on a branch of its own and then read by a second reader who had not written it. Findings
went back to the builder, and a third reading checked the repairs. After the branches
were merged, five readers compared the whole tree with the plan, with the way an upgrade
goes and with every claim of the changelog. Another one read the release workflow. The
[Q4 safeguards sweep](safeguards-resweep-2026-Q4.md) belongs to the same preparation.

## Cycle scope

Diff = v0.13.3..v0.14.0rc1, about 1,660 files. The cycle was a hardening cycle and adds
no catalog and no collector. It changes who may call the API, which hosts the server may
contact, what an exit code means, how a run says that it is incomplete, how the stores
are locked, and how a release is published.

## Verdict

**PROCEED to v0.14.0rc1**, on these conditions:

1. All checks of the pull request and of the merge queue are green.
2. A preflight run of `release.yml` on the exact commit of the tag is green. The release
   path changed in this cycle, and part of it has never run.
3. An image built from the release wheels has no advisory with a fix.
4. The owner approves the tag and both environments.

All four were met, and v0.14.0rc1 was published on 2026-12-29.

v0.14.0 itself follows when the candidate has passed the same checks from outside. It has:
Step 7 below has the results.

## Summary

The most serious findings are older than this cycle. They are in v0.13.3 and, as the
changelog lists per item, in releases back to v0.4.0-alpha.1.

| Area | What a caller could do up to v0.13.3 | Since v0.14.0 |
|---|---|---|
| Who is an administrator (CWE-306, CWE-1188) | Every caller from the network was one while no token was set | A caller from another machine needs the token. A caller from the same machine is an editor |
| Policy file (CWE-862) | A denied caller could still read. 13 commands of the CLI asked, the others did not | Every route and every command asks before it does anything |
| Host of a collector (CWE-918, CWE-522) | Name a host of its own and receive the server's credential for that integration | The operator lists the hosts. No credential follows a redirect |
| Name of a model | Lead the key for Hugging Face to another host | A request can name a model only by a plain name |
| Alerts by webhook (CWE-918) | A redirect or a changed name could lead an alert to a private address | Each delivery checks the address that it connects to, and follows no redirect |
| Address of the caller (CWE-348) | Write any address into the log and past the rate limit | Counts only from a proxy that the operator named |
| Foreign web page (CWE-352) | Change data through a proxy that adds the token | Refused |
| History of a workflow | Store approvals that never happened | The server writes status, history and times |
| Signed documents | Get a PASS from `oscal verify` for a document with removed or hidden evidence | FAIL, or exit 5 if there is nothing to verify |
| Links in a permitted folder (CWE-22, CWE-59) | Reach a file outside | Checked after every link is followed |
| Windows network shares | Make the server sign in to a host of the caller's choice | Refused before the system sees the path |
| Terminal output (CWE-150) | Control the terminal with a name in a file | Shown as text |
| Logs | Contain what a model had answered | Class of the error only |

An operator who ran an affected version where people without those credentials could use
the API should replace the credentials. The changelog says for which integrations.

**Compliance posture**: NIST SSDF PW.4, PW.7 and PW.8; ISO 27001:2022 A.8.28 and A.8.29;
SOC 2 CC7.1 and CC8.1.

## Found in the last reviews and repaired before the candidate

| Severity | Finding | Repair |
|---|---|---|
| Blocker | The notes of this release are longer than GitHub accepts. The candidate would have failed as its last step, after the packages were public | Long notes are shortened to the introduction, the headlines and the whole Security section. The version command and the check of the changelog stop a text that still does not fit |
| High | The weekly scan of the published image had left out the operating system since v0.13.3, and was green. The image has 23 advisories with a fix | The scan sees those packages again and fails when it does not ([2.2](safeguards-resweep-2026-Q4.md)) |
| High | The weekly mutation run had never tested a mutant, and was green | See [2.1](safeguards-resweep-2026-Q4.md) of the same record |
| Medium | A candidate did not rehearse the step that publishes a final release | One command publishes both |
| Medium | The packages of a release were kept for one day while it waited for an approval | 30 days |
| Medium | A damaged ConMon state file showed its folder to API clients | Only its name |
| Medium | `pip` in the image brought copies of three packages with published holes | Removed |
| Low | The audit record of a refused read did not name the caller | It does |
| Low | Two pages told operators the wrong role or an old number of commands | Corrected |

## Open, with the reason

- **The protection against network shares on Windows has no second reading.** It has
  tests of its own, among them one that watches which paths reach the operating system.
  A review by somebody who did not write it is still to be done.
- The items that need a decision before v1.0 are in the
  [v0.15 plan](../plans/v0.15-plan.md).
- The new jobs for Python 3.15, for the acceptance kit and for the browser are not
  required checks yet ([2.7](safeguards-resweep-2026-Q4.md)).
- 93 advisories of Debian for the operating system of the image have no fix. The weekly
  scan lists them.

## Step 7: after the tag

The steps are in [`verification.md`](../../verification.md). Results for v0.14.0rc1, checked on
2026-12-29 against what PyPI, ghcr.io and GitHub serve:

| Step | Result |
|---|---|
| Packages | 16 files on PyPI with the digests of the build, each with an attestation of `release.yml` |
| Provenance | Valid for the packages, the SBOM and the image |
| Image | Signature valid, no advisory with a fix, 93 without one |
| SBOM | 176 packages, no known advisory |
| Fresh installation | Passed with pip and uv, on Python 3.12 and 3.14 |
| [Acceptance kit](../../acceptance-kit.md) | Passed for the packages on Linux and Windows, and for the image |
| Current release | A plain install and `:latest` still gave v0.13.3 |

The same steps are repeated for v0.14.0 after its tag.

## Cross-references

- [`CHANGELOG.md`](../../../CHANGELOG.md), the entry of this release
- [`capability-matrix.md`](../../capability-matrix.md), the v0.14.0 snapshot
- [`threat-model.md`](../../threat-model.md), the v0.14.0 attack-surface delta
- [`safeguards-resweep-2026-Q4.md`](safeguards-resweep-2026-Q4.md)
- [`release-checklist.md`](../../release-checklist.md)
