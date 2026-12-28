# Quarterly safeguards re-sweep: 2026 Q4

**Swept**: 2026-12-28, during the v0.14 release preparation.
**Tracking issue**: #382 (opened 2026-10-01 by `safeguards-resweep.yml`).
**Baseline**: `main` @ `718e6048`, and the v0.14 tree of that day. File and line
references are to the v0.14 tree. "Closed by v0.14" means that this tree holds the
fix. Run numbers are GitHub Actions run IDs, and all times are UTC.

**Scope** (per the tracking issue): confirm that the tag-time release gate, the
CLI and GUI parity ratchet and the scheduled safeguards are still enforced, find
gaps that opened since the last sweep, adopt any backlog item that is ready, and
run the practice pass.

**Verdict**: every gate that can stop a merge or a release is enforced. **Two
scheduled safeguards were green without doing their work**: the mutation run had no
result to show for any of its 34 runs (2.1), and the container rescan had not checked
an operating system package since v0.13.3 (2.2). v0.14 repairs both. Four smaller
items are open (2.7 to 2.10).

This sweep read the output of at least one recent run of each scheduled job. The
Q3 sweep relied on the run result for most of them, and a result alone would have
missed 2.1, 2.2, 2.8 and 2.9.

---

## 1. Enforcement confirmations

| Safeguard | Enforced how | Confirmed |
|---|---|---|
| Tag-time release gate | `release.yml:156` runs `run_gate_suite.py --scope full` on the tagged commit, and `build` needs that job | v0.13.3, run 46733887736: "PASS, all 17 check(s) green". v0.13.2, run 39589995462: the same 17. In v0.14 the scope has 19 checks |
| CLI and GUI parity ratchet | `parity.yml:64` fails on the exit code of `check_parity.py`; required check; also part of the tag gate | Run 52055837242 on `main`, 2026-12-27. The floor is 0 CLI-only commands (`docs/cli-gui-parity.yaml:67`) |
| Merge rules for `main` | Ruleset 18097115: 25 required checks, merge queue, signed commits, linear history, no bypass | Active. The v0.14 tree still produces all 25 check names |
| Release tags | Ruleset 18175057 on `v*`: no deletion, no move, signatures, no bypass | Active |
| OpenSSF Scorecard | Weekly | Run 52238653564, 2026-12-28 |
| CodeQL | Every push and pull request, plus weekly | Runs 52055837131 (2026-12-27) and 50798372231 (2026-12-21) |
| OSPS conformance | Every push and pull request, plus weekly | Run 52214610251, 2026-12-28: 57 claimed controls checked against 57 evidence links |
| Release verification recipes | Weekly | Run 51768703754, 2026-12-25: 8 of 8 wheels, image signature and provenance of v0.13.3 |
| Mutation testing | Weekly | **Not confirmed.** Green, but it tested nothing until v0.14 (2.1) |
| Container rescan | Weekly | **Confirmed for Python packages only**, until v0.14 (2.2) |

There are 16 workflows with a schedule. Fifteen have a recent run, and none is
disabled. The sixteenth, `version-limits-watch.yml`, came to `main` with #516 and
has not had its first Thursday yet. The liveness check in run 51010836819
(2026-12-22) reported 0 findings. Every push run on `718e6048` is green.

**New since Q3**: `catalog_truth`, `workflow_gate_fidelity`, `ruff_format` and the
two version limit checks joined the tag gate. `scripts/version_limits.yaml` gives
each version limit a reason and a review date; it passes today, and the first date
is 2027-02-15.

---

## 2. Findings

### 2.1 The mutation run had never shown a result: **CLOSED by v0.14, first run in CI pending**

`mutmut.yml` was green in all 34 runs since 2026-05-10. In the five runs whose logs
were read (37190484068, 40156763726, 43670433412, 46218450499, 52047864056)
mutmut stopped while it loaded its settings, before it created a mutant:

```text
TypeError: can only concatenate list (not "str") to list
```

`tests_dir` in `pyproject.toml` was a string, and mutmut adds it to a list. The
workflow ran `uv run mutmut run || true`, so the job passed anyway. The logs of the
older runs have expired, but all 34 jobs took between 44 and 77 seconds, including the
installation and one normal test run. The Q3 sweep confirmed this safeguard from "last
run success". That confirmation was wrong.

**Repair.** The settings use the names that the locked mutmut 3.10 reads. That alone
would not have been enough: with paths below `packages/`, the tests load the installed
packages and no mutant, so the workflow links the two packages into `src/` first.
`scripts/check_mutation_run.py` prints how many mutants were tested, and the job fails
when that is none, when no test noticed one, or when mutmut stopped early. A test loads
the settings with the locked mutmut on every pull request. The pages that described a
baseline and a check against it say now that neither exists.

**First result**, measured on 2026-12-28 in a container on a maintainer's machine: 2,959
mutants of `gap_analyzer` and `risk_statements`, of which the tests killed 1,970, 980
survived, and 9 are not reached by a selected test. That is a score of 66.8 percent, in
8 minutes 22 seconds. No score is enforced.

### 2.2 The container rescan did not see the operating system packages: **CLOSED by v0.14**

| Run | Image | Result |
|---|---|---|
| 46373503830, 2026-11-30 | v0.13.2 | 28 fixable, 70 unfixable |
| 46771030989, 2026-12-01 | v0.13.3 | 0 fixable, 0 unfixable, "Filtered 82 local/unscannable package/s from the scan" |
| 52247183444, 2026-12-28 | v0.13.3 | the same as on 2026-12-01 |

Docker changed the base image `dhi.io/python:3.13` on 2026-11-29: its
`/etc/os-release` now says `ID=dhi` where it said `debian`. osv-scanner derives the
advisory source from that name. It does not know `dhi`, so it drops the packages and
reports no advisories. v0.13.3 was the first release on the changed base.
`scripts/check_osv_fixable.py` accepted an empty report, so the job was green.

**What it hid.** On 2026-12-28 both images were scanned on a maintainer's machine, with
the same osv-scanner 2.4.0 and a copy of the image whose `/etc/os-release` says
`ID=debian`:

| Image | Operating system packages | Fixable | Unfixable |
|---|---|---|---|
| v0.13.3 as published | 82 | **23**: 21 CVEs and 2 advisories of Debian, in `openssl` and `glibc`, all high | 93 |
| New base images of v0.14.0 | 82 | 0 | 93 |

Docker Scout, which reads Docker's own feed, reported 50 fixable vulnerabilities in 15
packages for the image of v0.13.3, 1 of them critical and 23 high. For the new base it
reported none in a package of the operating system.

**Repair.** The packages come from Debian, so the job now scans a copy of the image that
says so. `check_osv_fixable.py --need-os-packages` fails when a scan has no package of
the operating system, and its report says how many packages of each kind were examined.
A test runs the step with the `os-release` of the new base image, and an image that is
not based on Debian stops the job.

Moving osv-scanner from v2.4.0 to v2.8.1 would not have helped: the library that maps
the names had no entry for `dhi` on 2026-12-28.

**In the same pass**: the environment of Evidentia in the image has no `pip` any more.
Nothing ran it, and the copies of `urllib3`, `msgpack` and `setuptools` that it brings
had published holes. A scan of the image of v0.14.0 itself, built from the release
wheels, belongs to the release checklist.

### 2.3 Container rescan after v0.12.0 (carried forward from Q3 2.2): **CONFIRMED, with a delay to note**

The rescan went green on 2026-08-24 (run 32704359257). Of the 19 scheduled runs from
then to 2026-12-28, 13 were red. In the logs that were read, the cause was a fixable
advisory in the published image, so the job did what it is for. Rebuilds followed in
v0.12.1, v0.13.1, v0.13.2 and v0.13.3. The image of v0.13.0 was red on its first day
(run 39317584999).

Twice the published image stayed red for about five weeks: from 2026-09-14 to the
v0.13.1 release on 2026-10-21, and from 2026-10-26 to v0.13.3 on 2026-12-01. In Q3 the
same finding was to get a patch release if a rebuild took longer than two to three
weeks. The four green scheduled runs since 2026-12-07 count for Python packages only
(2.2).

### 2.4 `fedramp-schema-watch` (carried forward from Q3 2.3): **CLOSED by v0.14, run pending**

It cleared after the v0.12 update (run 32955819376, 2026-08-26). Since then 11 of 18
scheduled runs were red, by design, because FedRAMP changed its rules again. The last
red run (51296676498, 2026-12-23, issue #496) found a new hash for the KSI section.
The re-sync in #516 pins exactly that hash, and its two commits were still the newest
upstream on 2026-12-28. The next run is due on 2026-12-30.

### 2.5 Fuzzing stopped on a missing wheel: **CLOSED by v0.14**

Run 51739825578 (2026-12-25) could not build: pip chose a release of `rpds-py` that
has no wheel for Python 3.11, the version of the fuzzing base image.
`.clusterfuzzlite/install_requirements.py` now lets pip choose a release that fits.
Runs 51909159487, 52068830020 and 52241105022 are green.

### 2.6 Base image age and Python 3.15: **CLOSED by v0.14**

- `base-freshness` reported an outdated base (issue #507). `Dockerfile:17` and `:92`
  have new pins. The published image changes when v0.14.0 ships.
- `python-ceiling-watch` reported that litellm allows Python 3.15 (issue #467).
  `pyproject.toml:23` now says `>=3.12,<3.16`, and CI tests 3.15 on three systems.

### 2.7 New CI jobs are not required checks yet: **OPEN, repository setting**

These jobs run on every pull request, but the ruleset does not list them, so a red
one does not stop a merge:

- `pytest (<system>, Python 3.15)` for Linux, Windows and macOS, and the no-extras
  job on 3.15
- `acceptance kit (wheels of this tree, <system>)` for Linux and Windows
- `console (browser)`

**Needed**: a maintainer adds them to ruleset 18097115 once they have been green on
`main`. The 3.14 jobs were added after three green runs. The 3.15 jobs have one so
far (run 52055837142); the other jobs arrive with v0.14.

### 2.8 The API fuzz job covers less than its name says: **OPEN, minor**

The job is called "schemathesis (stateless + stateful)", but it has two tests. One
walks through 6 of the 142 API operations. The other, in
`tests/dast/test_openapi_fuzz.py:64`, only loads the schema. No test sends generated
input to each operation, although `tests/dast/README.md` says so.

**Needed**: add that test, or correct the job name and the README.

### 2.9 One fuzzer makes no progress: **OPEN, minor**

`fuzz_dsse` stayed at the same coverage (12) in four nights that were read, for
example through 15.6 million inputs in run 52241105022. Its corpus is five inputs of a
few bytes. The other six fuzzers start from a sample document in `tests/fuzz/corpus/`;
this one has none.

**Needed**: add a valid signature envelope as `tests/fuzz/corpus/dsse/`. The build
script picks the folder up by its name.

### 2.10 One open code-scanning alert: **OPEN, minor**

Scorecard alert 206 (2026-12-26) reports a pip command without hashes at
`.clusterfuzzlite/build.sh:24`. The command installs our own two packages from the
checkout, for which there are no hashes to pin. **Needed**: a maintainer dismisses it
with that reason. There are no open Dependabot alerts.

---

## 3. Practice pass

Each candidate was checked at its primary source on 2026-12-28. A practice is adopted
only when it closes a gap that this repository has.

| Practice | Verdict | Reason |
|---|---|---|
| Scan a hardened image with a scanner that reads the publisher's advisory feed | **CANDIDATE** | The repair of 2.2 reads Debian's feed. The publisher's own feed also knows which findings it has patched itself, and which do not apply. Docker names Docker Scout, Grype and Wiz as scanners that read its feed. Grype reads it from v0.122.0 on; v0.124.0 fixes the lookup for Debian-based images |
| A scheduled check reports how much it examined, and fails at zero | **ADOPTED in v0.14** | Closes the common cause of 2.1 and 2.2. It extends lesson 9 of `engineering-practices.md` |
| Run a catalog refresh job three times on a schedule | **RETIRE** | `catalog-refresh.yml` says that it finds upstream changes, but the same header calls it a skeleton. It compares the manifest with the files in the repository and runs the catalog tests, which pull requests run too. Keep one weekly run under an accurate name, or build the upstream checks |
| Block npm install scripts (`ignore-scripts`) | Not now | One of 366 locked packages has an install script (`fsevents`, macOS only), and CI installs from the lock file |

Grype has not been run on our image yet. Docker's integration guide says that images
built on top of a hardened base need extra steps to find the packages of that base, so
the first run has to be compared with the package list of the image.

Sources, all read 2026-12-28:

- Docker, scanner support for hardened images:
  <https://docs.docker.com/dhi/explore/scanner-integrations/> and
  <https://docs.docker.com/dhi/how-to/scan/>
- Docker, integration guide and state of the `ID=dhi` change:
  <https://github.com/docker-hardened-images/advisories/blob/main/integration/README.md>
- Docker, image definition with the changed ID (commit `f198f41f39`):
  <https://github.com/docker-hardened-images/catalog/blob/main/image/python/debian-13/3.13.yaml>
- Grype releases v0.122.0 and v0.124.0: <https://github.com/anchore/grype/releases>
- osv-scanner and the library that maps the names:
  <https://github.com/google/osv-scanner> and <https://github.com/google/osv-scalibr>
- mutmut settings and commands (source of 3.5.0, 3.6.0 and 3.10.0):
  <https://github.com/boxed/mutmut>
- npm, `ignore-scripts`: <https://docs.npmjs.com/cli/v11/commands/npm-ci>

---

## 4. Backlog adoption

No Phase G item from the [v0.10.8 plan](../plans/v0.10.8-plan.md) became ready this
quarter. Stale-branch flagging and this sweep are adopted and running. Automatic merging
of Dependabot updates was adopted and then retired on 2026-11-02 (#442).

The Q3 candidate, a check of the command-line flags against a frozen list, is accepted
and planned as item V15-09 of the [v0.15 plan](../plans/v0.15-plan.md). Until then
nothing compares the frozen flag names with the commands.

---

## 5. Not checked

- Four runs from 2026-11-16 and 2026-11-17 failed and have no log to read: 43818917500
  and 44031693102 (fuzzing), 43865895856 (CodeQL) and 43824453878 (container rescan).
  The first three ended within two seconds. Later runs of the first two workflows are
  green.
- One failed run of the API fuzz job on 2026-09-03 (33753978524).

---

## 6. Next sweep

`safeguards-resweep.yml` opens the next tracking issue on 2027-01-01. Carry forward:

- 2.1: a mutation run that reports a number of tested mutants above zero.
- 2.2: the first scheduled container rescan after v0.14.0. It has to name 82 or a
  similar number of Debian packages. Until v0.14.0 is out, a rescan of v0.13.3 is
  red, with the 23 advisories above.
- 2.4: the `fedramp-schema-watch` run of 2026-12-30, and the first
  `version-limits-watch` run, due 2026-12-31.
- 2.7: the new required checks.
- 2.3: the time from the first red rescan to the rebuilt release, against two to three
  weeks.

For each scheduled job, read what the run examined. A green result is not enough.
