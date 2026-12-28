# Acceptance kit

The acceptance kit checks a published version of Evidentia on your own computer.
It writes a report that you can hand back: what was installed and on what, which
steps passed, and which failed with what output. You need no copy of the
repository, and you do not have to know the project.

The kit starts the `evidentia` command as a user does and compares the answers
with the values that belong to the release:

1. **Catalogs and crosswalks**: the number of controls in every bundled catalog,
   the text of one control, and one lookup in every bundled crosswalk.
2. **Inventory, gap analysis and report**: the bundled sample inventory, and every
   gap with its severity and status in the JSON, CSV, SARIF and Markdown report.
3. **OSCAL export and verification**: a document with one piece of evidence. The
   kit verifies it, changes one byte of the evidence, and expects the document to
   be refused.

## Before you start

- You need Python 3.12 or later on Windows, macOS or Linux. The kit is a single
  file and brings no packages along. On Debian and Ubuntu, `--install` also needs
  the system package `python3-venv`.
- Only the installation and the download of an image use the network. The three
  scenarios do not.
- Docker is needed for one thing: testing the container image.

Your own Evidentia data stays as it is. The kit works in a temporary folder, keeps
every store of the run there, and deletes the folder at the end.

## Get the kit

Every [release](https://github.com/Polycentric-Labs/evidentia/releases) from
v0.14.0 on has the files `evidentia-acceptance-kit.py` and
`evidentia-acceptance-kit.py.sha256`. Download both into the same folder, from the
release you want to test or from a newer one. The oldest version that a kit can test is
0.13.3. Then compare the checksum:

**Bash / Linux / macOS**

```bash
# On macOS: shasum -a 256 --check evidentia-acceptance-kit.py.sha256
sha256sum --check evidentia-acceptance-kit.py.sha256
```

**PowerShell (Windows)**

```powershell
# Prints True
(Get-FileHash evidentia-acceptance-kit.py).Hash -eq (Get-Content evidentia-acceptance-kit.py.sha256).Split()[0]
```

A checksum finds a damaged download. To see that the file comes from the release
workflow of this project, ask the GitHub CLI:

```bash
gh attestation verify evidentia-acceptance-kit.py -R Polycentric-Labs/evidentia
```

## Run it

| To test | Run |
|---|---|
| a published version, in a new environment | `python evidentia-acceptance-kit.py --install 0.14.0` |
| a release candidate | `python evidentia-acceptance-kit.py --install 0.14.0rc1` |
| what is installed for this Python | `python evidentia-acceptance-kit.py --installed` |
| the container image | `python evidentia-acceptance-kit.py --image ghcr.io/polycentric-labs/evidentia:v0.14.0` |
| wheel files in the folder `dist` | `python evidentia-acceptance-kit.py --wheels dist --expect 0.14.0` |

On Linux and macOS the program is often called `python3`.

`--install` asks pip for the package `evidentia`, as you would, and `--wheels` for its
wheel. pip then finds the other packages of Evidentia. The kit only tells it to take
those of the same release, and reports one that did not come along.

An application that was installed with pipx or `uv tool` has a Python of its own.
Name that one:

**Bash / Linux / macOS**

```bash
python evidentia-acceptance-kit.py --installed "$(pipx environment --value PIPX_LOCAL_VENVS)/evidentia/bin/python"
python evidentia-acceptance-kit.py --installed "$(uv tool dir)/evidentia/bin/python"
```

**PowerShell (Windows)**

```powershell
python evidentia-acceptance-kit.py --installed "$(pipx environment --value PIPX_LOCAL_VENVS)\evidentia\Scripts\python.exe"
python evidentia-acceptance-kit.py --installed "$(uv tool dir)\evidentia\Scripts\python.exe"
```

Three more options:

- `--expect RELEASE` names the release whose values count. The kit chooses them by
  the version it finds. It cannot do that for a build from a checkout or an image
  from another registry, because such a build keeps the number of the last release
  even when it already behaves differently.
- `--report-dir FOLDER` writes the report into this new folder.
- `--keep-work-folder` leaves the temporary folder in place, for a closer look at a
  failure.

## Read the report

The report is a new folder whose name starts with `evidentia-acceptance-`. Read
`summary.md` first. `report.json` has every command with its exit code, its
duration, its hashes and each value that was compared. Of a long list it has the
number of entries and those that differ. The folder `failed-output` exists only when
a failed step wrote files, and holds them.

| Result | Exit code | Meaning |
|---|---|---|
| passed | 0 | Every step passed. |
| failed | 3 | At least one step did not pass. The report has all of its output, and says what would block a release. |
| incomplete | 4 | Nothing failed, but a step does not apply to this release. The report says why. |
| could not run | 1 | The kit did not get to its end, for example because there was no network. This is no verdict about the release. |
| no report | 2 | An argument is wrong. |

A step that does not apply never counts as passed. Version 0.13.3, for example, has
no answer of its own for a document without evidence, so scenario 3 is "incomplete"
there. The result as a whole is "failed" for that version. It ends in a crash for a
framework that does not exist, and on Windows its CSV report has an empty row after
each row.

An installation that fails ends as "could not run", with one exception. When the
packages of the release exclude each other, nobody can install them together, and the
result is "failed". In every other case read what pip printed, which the report has.
The network, the package index or a setting of pip can be the reason, and so can the
release, for example when it needs a package that does not exist.

A passed report covers what the kit looks at, and no more:

- The kit runs a part of the
  [scenarios for v1.0](releases/plans/v1.0-review-protocol.md#4-scenario-pack).
  Every report lists the rest under "Not covered by this kit yet". That list has
  the scenarios that the kit does not run, and what it leaves out of those that it
  runs. It compares the text of a single control, for example.
- The document in scenario 3 is not signed. Evidentia compares each piece of
  evidence with its hash, so it does not notice a change in another part of such a
  document. A [signature](wiki/2-guides/sign-and-verify-evidence.md) covers all of
  it.

## Repeat a step

`report.json` has every command and, under `variables_set_by_the_kit`, the environment
variables that the kit sets for it. Two of them change how a command prints: the width
of the output, and the colors. The ones whose names start with `EVIDENTIA_` name the
stores of the run. To get the same output and the same SHA-256 as the report, start the
kit with `--keep-work-folder`. At its end it names the folder that it left behind. Go to
the folder `work` in there, set the variables, and start the command. This example lists
the catalogs. It needs the store for catalogs, or the list also has those that you
imported yourself:

**Bash / Linux / macOS**

```bash
export COLUMNS=200 NO_COLOR=1
export EVIDENTIA_CATALOG_DIR="$PWD/stores/evidentia_catalog_dir"
# On macOS: shasum -a 256
../venv/bin/evidentia catalog list | sha256sum
```

**PowerShell 7.4 or later (Windows)**

```powershell
$env:COLUMNS = 200; $env:NO_COLOR = 1; $env:PYTHONIOENCODING = "utf-8"
$env:EVIDENTIA_CATALOG_DIR = "$PWD\stores\evidentia_catalog_dir"
..\venv\Scripts\evidentia.exe catalog list > list.txt
(Get-FileHash list.txt).Hash
```

The folder `venv` is there after `--install` and `--wheels`. Otherwise use the
`evidentia` that you tested. Set all the variables whose names start with `EVIDENTIA_`
before you repeat a command of scenarios 1 to 3, or it uses your own stores.

Only what the commands of scenarios 0 and 1 print has the same SHA-256 again. The reports
of the other two have the time and new identifiers in them, and what a command writes to
the error stream can have the time in it.

## Hand the report back

Send the whole folder to the person who asked you for the run, whatever the result
is. A report with failures is as useful as one without.

Read it before you send it. Both files list what they record and what they leave
out. Your user name, the name of your computer, your folders and your environment
variables are left out. Only an account or a computer that is called `evidentia`, like
the product, keeps its name. Look closely at the output of a failed step: the kit
replaces the private names it knows there, and it cannot know all of them.

If nobody asked you for the run, report a failed step as a
[bug](https://github.com/Polycentric-Labs/evidentia/issues/new/choose) and attach
the summary. Use the
[private form](https://github.com/Polycentric-Labs/evidentia/security/advisories/new)
when it looks like a security problem.

## For maintainers

The kit is [`scripts/acceptance_kit.py`](../scripts/acceptance_kit.py). The release
workflow attaches it to the Release under its longer name.

- `EXPECTED` has one set of values per release. A release that answers differently
  gets a set of its own, and the older sets stay as they are, so that a newer kit
  can still test an older release. The tests compare the newest set with this tree.
- Each value has its source beside it: a published file, a published number or a
  calculation. For many catalogs and crosswalks no other source was counted, and the
  comment says so. A match says there that the bundled data is the same as before, and
  not that it is complete.
- The `acceptance-kit` job in `consistency.yml` builds the wheels of a change and
  runs the kit against them with the newest set.
- A new scenario is a function and an entry in `scenarios()`. Take its number out of
  `NOT_COVERED`.
- Raise `KIT_VERSION` when the kit checks something else than before, and
  `REPORT_SCHEMA` when a field of `report.json` goes away or changes its meaning.
