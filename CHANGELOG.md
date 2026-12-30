# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Changed

- The installation page lists the collectors that the container image cannot run, because the image
  does not include their libraries: S3 retention, the SQL databases except SQLite, Databricks,
  Snowflake, the scan imports, InCommon and OCSF. The collector guide says it for S3 retention, which
  also needs an exact botocore version.
- Dependencies: fastapi 0.168.5 in the lock file, and patch updates of the Radix and TanStack
  packages of the console. The committed package list of the container preview installs Evidentia
  0.14.0.
- minimatch 11.0.27 for the linter of the console, because of GHSA-p9q2-3w37-w9wr. It is a development
  tool and part of no package or image.
- The container image of a final release gets the third-party packages that its last release
  candidate was tested with, with the same versions and hashes. The release stops when it would need
  others. Until now it took the newest ones from PyPI: for 0.14.0, four of 89 differed from the
  candidate.

## [0.14.0] - 2026-12-29

**Theme**: *Secure defaults, honest results and release candidates.*

A server that other machines can reach asks for a token now, and nobody is an administrator until
the operator says so. A check that could not run, or that read only part of the evidence, says that
and no longer passes. Each exit code has one meaning. The gap analysis action works on a clean
runner, Python 3.15 is supported, and a release can be published as a candidate first.

**Before you upgrade.** This release changes who may call the API and what the exit codes mean.
The entries below have the details and the steps.

- **You run the container, or `evidentia serve` behind a proxy.** Every caller from the network
  needs the API token now, and the console asks for it. "Migration" under Security has the
  commands. If you use `EVIDENTIA_TRUST_PROXY_HEADERS=1`, name your proxies in
  `EVIDENTIA_TRUSTED_PROXIES`.
- **You have a policy file.** It now counts for every command that reads or changes data, and not
  only for the API, so give a role to whoever runs them, scheduled jobs included. Without
  `default_role` the file denies everybody whom it does not list. A file with tenants also needs
  `default_tenant`, or the API token is refused.
- **Your scripts test exit codes.** 3 means that a check failed, 4 that evidence is missing, and 5
  that there was nothing to check. 1 now says only that the command could not do its work, and 2
  that an argument is wrong. [`docs/exit-codes.md`](docs/exit-codes.md) lists the old and the new
  code of each command.
- **You collect on a schedule.** A `collect` command exits 4 when it missed some of the evidence.
  `--allow-incomplete` accepts a gap that you know. The AWS collectors use two more read
  permissions.
- **You collect from a server of your own over the REST API**, such as GitHub Enterprise or a
  database. List the host in `EVIDENTIA_COLLECTOR_ALLOWED_HOSTS` first.
- **You may want to go back.** Copy your stores first. v0.13.3 cannot read every record that this
  release writes. [Persisted data](docs/api-stability.md#persisted-data) names the folders.
- **You use the gap analysis action.** The versions in its old documentation could not run. Take
  `@v0.14.0`, and merge the pull request that adds the inventory first.

The software bill of materials (SBOM) of this release, in CycloneDX format, is the file
`evidentia-sbom.cdx.json` on its GitHub Release page.

### Added

- **`evidentia serve --loopback-role`.** Sets what a browser or program on the server's own
  machine may do while neither a token nor a policy file is configured: `deny`, `reader`,
  `editor` (the default) or `admin`. `EVIDENTIA_API_LOOPBACK_ROLE` and
  `create_app(loopback_role=...)` do the same for a server started with uvicorn or gunicorn.
  An unknown value stops the server at startup.
- **`GET /api/health` has a `loopback_role` field.** It tells a local caller without a token
  which role it has. For everybody else it is `null`. `auth_configured` is unchanged.
- **The image is checked from outside.** `scripts/check_container_access.py` starts an image
  with its defaults and requires a 401 on a data route and a 200 on `/api/health`, then starts
  it with a token file and requires a 200 with the token and a 401 without. The container
  workflow and the release workflow run it, the latter before anything is published.
- **Each exit code has one meaning.** 0 is a yes, 1 says that the command could not do its
  job, 2 that an argument is wrong, 3 is a no (a regression, an overdue cycle, a signature
  that does not verify), 4 says that part of the evidence is missing, 5 that nothing was
  checked and 77 that the role policy refused. [`docs/exit-codes.md`](docs/exit-codes.md)
  lists what every checking command answers, which commands can exit 77, and how to branch on
  the code in bash, PowerShell and GitHub Actions. In Python the numbers are
  `evidentia_core.exit_codes.ExitCode`.
- **Verifiers accept the identifiers of both domains.** Evidentia names its OSCAL properties
  and its signing predicate with URIs on `evidentia.dev`, a domain that belongs to somebody
  else. This release still writes them. v0.15.0 will write the same paths on
  `evidentiagrc.com`, and `oscal verify` accepts either predicate type from now on, the old one
  with no end date. Upgrade the machines that verify before the machines that sign: an older
  verifier refuses the new value. The UUIDs in traceability exports no longer depend on the
  namespace, so the move will not change them. Documents that 0.11.2, 0.12.1 and 0.13.3 signed
  with a key are part of the test suite now, and they still verify. See
  [`docs/verification.md`](docs/verification.md).
- **`oscal verify` reports what it did not check.** `status` is `verified`, `failed` or
  `not_verified`. `skipped_checks` names every check that was due and did not run, with the
  reason, for example evidence that is only linked or Sigstore in offline mode. Both are in
  `--json`, `POST /api/oscal/verify`, the MCP tool `verify_signed_artifact` and
  `VerifyReport`. All older fields stay. `overall_valid` is still true when nothing was
  checked, so read `status` instead.
- **More reports name what they leave out.** `gap diff` has the field
  `frameworks_missing_from_head`, in its JSON, in `POST /api/gap/diff` and in the MCP tool.
  `poam calendar --json` has `unreadable_records`, the number of records it could not read.
  `conmon check` and `conmon health` have that number too, together with `unreadable_files`,
  the names of those records, and `left_out_slugs`, the cadences whose stored evidence does
  not count. `POST /api/conmon/check` and `POST /api/conmon/health` return the same three.
- **`conmon series` names the evidence that it could not read.** `--json`,
  `POST /api/conmon/series` and the MCP tool `conmon_series` have two new fields,
  `unreadable_records` and `unreadable_files`, which mean the same as in `conmon check`. They
  cover each record whose current version cannot be read and that may belong to the cadence:
  an older version is linked to it, the file still names it, or the file does not say where it
  belongs. If an older version of such a record stays in the series, its
  `newer_version_unreadable` is true and the table marks it with `*`. The text output names at
  most 20 files. The verdict stays what the readable records show. Library code gets the same
  evidence from `evidentia_core.conmon.read_series_evidence`.
- **`UnusableFrameworkError` in `evidentia_core.gap_analyzer`.** `GapAnalyzer.analyze` raises
  it for a framework that a gap analysis cannot use. It is a `ValueError`, so existing
  handlers still catch it, and it carries the framework ID and the kind of the catalog.
- **Every collection says whether it is complete.** With `--output PATH`, each `collect`
  command that writes a findings list, except `collect ocsf`, also writes the record of that
  run to `PATH.manifest.json`. The record says whether the run read everything it set out to
  read, what is missing and why, and which limit stopped it. Its warnings, such as text that
  was shortened, also go to stderr and leave the exit code alone. A later `collect` command
  that replaces `PATH` replaces or removes the record, except when `collect convert` converts
  the file in place. If the file cannot be replaced, the earlier findings keep their record.
  This holds for one run at a time, so give concurrent jobs their own output paths. The record
  is PROVISIONAL: a minor release can change it.
- **Exit code 4 for missing evidence, and `--allow-incomplete`.** A `collect` command that
  wrote its result but missed some of the requested evidence prints the reason on stderr and
  exits 4. The flag turns only that 4 into 0. The reason is still printed and recorded.
- **Completeness over REST.** The 15 collector routes that return a findings list send the
  header `X-Evidentia-Collection-Complete`, and for an incomplete run also
  `X-Evidentia-Collection-Reason` with at most 512 ASCII characters. With
  `include_manifest=true` they answer `{"findings": [...], "manifest": {...}}`. The list that
  they return by default is unchanged.
- **Three limits that could not be set before.** The new options are
  `collect aws --max-findings`, `collect okta --max-mfa-users` and
  `collect snowflake --login-history-max-rows`. The REST routes of these collectors take the
  optional body fields `max_findings`, `max_mfa_users` and `login_history_max_rows`, from 1 to
  100000. A command that a limit stopped names the option to raise, if that option accepts a
  higher value.
- **An Assessment Result says whether its evidence is complete.** An `oscal-ar` export embedded
  collector findings and said nothing about the runs behind them, so a collection that lost half
  of its sources looked like one that read everything. The run records are now embedded next to
  the findings, each with its own SHA-256 digest. The property `collection-completeness` says
  `complete`, `incomplete` or `not-recorded` on every embedded finding, on every record and once
  for the whole result, where its remarks name the runs and the reasons. A run is also
  `incomplete` when the document holds fewer findings than its record reports. Two different
  findings that share an id count as two, while a copy of the same finding does not count. A
  finding without a record is `not-recorded`, never `complete`. So is a run whose record leaves
  open whether a limit stopped it. Most records written by v0.13 do, so collect again where the
  answer matters. A source that refused everything leaves no finding, but its record can be
  embedded and makes the whole result `incomplete`. In the library, `gap_report_to_oscal_ar` and
  `export_report` take the records as `collection_manifests`. The POA&M and the traceability
  profile embed no findings, so they take none.
- **`evidentia gap analyze` reads the run records of its findings.** `--findings FILE` picks up
  `FILE.manifest.json`, the record that `evidentia collect` writes next to its findings.
  `--collection-manifest PATH` names a record yourself and can be repeated, for findings merged
  from several runs. The command prints for each run whether it was complete. When some of the
  embedded evidence is missing, the report is still written and the command exits 4, or 0 with
  `--allow-incomplete`, which changes nothing in the document. A record that belongs to other
  findings, cannot be read or is no run record stops the command with exit 1 before anything is
  written. Findings without a record keep exit 0 and get a note.
- **`POST /api/gap/export` takes evidence.** The optional fields `findings` (up to 100,000) and
  `collection_manifests` (up to 1,000) take what a collect route returns, for `oscal-ar` only.
  Evidence with another format, or a record that does not belong to the findings, gives 400.
- **`evidentia oscal verify` checks what a document says about its completeness.** No digest
  covers a property, so the verifier works the answer out again from the embedded records and
  findings, which do have digests. It fails when the document says something else, leaves the
  answer out, or names a run whose record is not there. It also compares the `evidence-digest`
  property with the content, which nothing did before. An authentic document with incomplete
  evidence passes, and documents of earlier releases pass as `not-recorded`. The JSON, REST and
  MCP reports have the result in `collection_completeness`. Only a signature shows that a record
  was removed together with every reference to it.
- **Run records say more.** Entra and Microsoft 365 records fill `truncated`, `truncated_by` and
  `validation`. The AWS record counts the Config rules by result, and its `filters_applied` says
  whether AWS Config and Security Hub were asked. The evidence artifacts of Greenbone and Nessus
  imports carry `is_complete` and `incomplete_reason`.
- **Stored data from v0.11, v0.12 and v0.13 is tested with every change.**
  `tests/fixtures/persisted_data/` holds the stores and files that v0.11.2, v0.12.1 and
  v0.13.3 wrote, recorded with the packages from PyPI. The unit tests load, verify and update
  them, and read files that only commands use through those commands. A new store needs a
  recording or a written reason, otherwise the tests fail.
- **`docs/api-stability.md` says which stored data an upgrade keeps.** The new "Persisted
  data" section covers upgrades, the step from 0.x to 1.0.0, going back to an earlier release
  and files of a later version. The deprecation calendar says how to replace the two former
  names in stored files, and the rollback runbook says what to do with the stores.
- **Python 3.15.** Every package now supports Python 3.12 to 3.15 (`requires-python` is
  `>=3.12,<3.16`), and CI runs the tests on 3.15 on Linux, Windows and macOS. Two libraries
  cannot be used there yet. The extras that need them install without an error but leave the
  library out, and so does `evidentia-collectors[all]`:
  - `[ocsf]` of `evidentia-core` and `evidentia-collectors`: `py-ocsf-models` has no release
    for Python 3.15.
  - `evidentia-collectors[snowflake]`: Evidentia supports `snowflake-connector-python` below
    version 5, and none of those releases has a wheel for Python 3.15.

  A command, REST route or MCP tool that needs one of them gives this reason and says to use
  Python 3.14 or earlier. The installation page lists them. The container image stays on
  Python 3.13.
- **Version limits have a reason and a review date.** `scripts/version_limits.yaml` has an
  entry for the caps, exact pins, overrides, security floors and tool versions in the
  repository: why each exists, what ends it, which role checks it, and by when.
  `scripts/check_version_limits.py` compares the entries with the files on every pull request
  and before every push. It fails when a limit has no entry, when an entry has no limit, when
  the two name different versions, and when only the run knows a version. A review date that
  has passed fails the release gate and a weekly workflow, never a pull request.
  `docs/engineering-practices.md` explains the register and names what it leaves out.
- **Release candidates.** A tag `vX.Y.ZrcN` now goes through the same jobs, checks and approvals
  as a final release. Its image gets only its own tag, its GitHub Release is marked as a
  pre-release, and the page begins with what a candidate is and with the install commands for
  pip and uv. `pip install evidentia`, an image pull without a tag and the latest Release stay on
  the last final release.

  The version tooling can cut `X.Y.ZrcN` (tag `vX.Y.ZrcN`) and 1.x
  releases, which it refused or misread before. While a candidate is out, the packages, the
  pins between them, `uv.lock`, the console and the changelog carry its version, and every line
  that tells a reader which release to install stays at the latest final release. A new field
  in `scripts/version_tracked_files.yaml` says which of the two a line follows, and the
  consistency check enforces both. Step 2.B of `docs/release-checklist.md` describes the way
  from the first candidate to the final release. A unit test takes a copy of the repository
  through ten version steps, up to 1.1.0, and runs the quick consistency checks after each one.
- **The resolved requirements of the container are a Release asset.** Every Release carries
  `evidentia-container-requirements.txt`, the pinned and hashed list that its image was built
  from, so the dependencies of two releases can be compared.
- **Gap reports name their system.** `GapAnalysisReport` and the rows of `GET /api/gap/reports`
  have a new field, `system_name`, so the reports of two systems in one organization can be told
  apart. It is `null` for a report without a system name and for every report that an earlier
  version stored. The console shows it wherever it lists reports, and its Integrations page
  shows the date as well.
- **`skipped_checks` names what stands beside the OSCAL model.** Apart from a `$schema`
  reference, OSCAL allows one object at the top level of a file. `oscal verify` lists any other
  one, such as `Assessment-Results`, because it checked no digest in there. Such an object
  changes neither the status nor the exit code.
- **The OpenAPI document names the answers that the server gives in place of a route.** These are
  the 401, the 403 of the role check, and the new 409 `newer_schema_version` in the areas that
  keep data. Until now most operations left out the 401 and many the 403. A client that is
  generated from the document knows all three. The answers themselves do not change with this.
- **A Deployment for Kubernetes.** The
  [installation page](docs/wiki/1-getting-started/installation.md#kubernetes) shows one that keeps
  the API token in a Secret and mounts it as a single file with `subPath`. With a whole mounted
  Secret volume the server does not start: the files in it are symbolic links, and the server
  refuses a token file that is one.
- **An acceptance kit for operators.** The page of each release from this one on has the file
  `evidentia-acceptance-kit.py`, with a checksum and a build attestation. It needs Python 3.12
  or later and no copy of this repository. It installs a version from PyPI into an environment
  of its own, or tests an existing installation, a folder with wheels or the container image.
  The oldest version it can test is 0.13.3. It first checks that every package of the release
  came along. Then it runs three scenarios and compares them with the values of that release:
  the number of controls in every bundled catalog, with the text of one control and one lookup
  in every crosswalk; every gap of the sample inventory with its severity and status, in the
  JSON, CSV, SARIF and Markdown report; and an OSCAL document that has to be refused after one
  byte of its evidence changed. A crash never counts as a refusal. The report has every command
  with its exit code, its duration and a hash of its output, and the variables that the kit
  sets, so that a step can be repeated. It also names the scenarios, and the parts of them, that
  the kit does not cover yet. User and computer names, folders, the address of a private package
  index and the values of your environment variables are left out or replaced. The kit exits 0
  when every step passed, 3 when one failed or the packages of the release exclude each other, 4
  when a step does not apply to that release, 1 when it could not run and 2 for a wrong argument.
  Every pull request runs it on the packages it builds, and the check after each release runs it
  on PyPI and on the image. See [`docs/acceptance-kit.md`](docs/acceptance-kit.md).
- **The gap analysis action says what it found.** New outputs are `result` (`no-regression`,
  `regression`, `incomplete` or `not-compared`), `diff-json-path`, `artifact-name` and
  `evidentia-version`. The new input `wheel-dir` is for testing the action itself. All earlier
  names of inputs and outputs stay.
- **`collect sql --active-write-test`.** On PostgreSQL and MySQL it adds a test that creates a
  temporary table and removes it again. This writes to the inspected server, so it is off by
  default. Over REST the field is `active_write_test`. The other SQL adapters refuse the option.
- **The write check of a SQL login says how it knows.** `EVIDENTIA-WRITE-PRIV-DETECTED` names the
  rights it found and the method, in the text and in `raw_data` as `write_rights`,
  `write_access_method` and `active_write_test`. For PostgreSQL, MySQL, SQL Server and Oracle a
  blind spot `EVIDENTIA-<SERVER>-WRITE-ACCESS-SCOPE` names what the check does not look at. SQL
  Server and Oracle are asked for broad roles and privileges only, so a right on a single table
  gives no finding there. See [`docs/sql-collectors.md`](docs/sql-collectors.md).
- **A cadence series says which window it used and why.** `CadenceSeries` has the new fields
  `window_basis` (`dates`, `lookback_days`, `cadence` or `twelve_months`) and
  `two_intervals_days`, and the description says the same in words. If a window that you chose is
  too short for two observations, the description says that as well.
- **MCP results say whether they were signed.** While `EVIDENTIA_MCP_SIGN_OUTPUTS` is on, the
  metadata of every result has `evidentia/signature-status`: `signed`, `failed` or `not_covered`.
  The last one marks the error of a tool that raised and results that the envelope cannot carry.
  The status is a notice and not a proof, so keep verifying the signature. Each failed signature
  also writes the audit event `evidentia.sign.signing_failed`.
- **The web console asks for the API token.** When the server wants a token and nothing in front
  adds it, the console shows a sign-in form in place of its pages. It keeps the token in the
  memory of the page only, sends it to `/api/` of its own server and nowhere else, and asks again
  after a reload. **Sign out** forgets the token, cancels running requests and clears the data
  that the page had loaded. The form warns when the page came over plain HTTP from another
  machine. If the server has no token and refuses the browser, the page names the setting that the
  operator has to change. A local browser, and one behind a proxy that adds the token, is asked
  nothing. The form is for one operator or a small team that shares the token. For several people,
  a proxy with TLS that signs them in stays the recommended setup. The threat model names the
  remaining risk.
- **The collector forms offer the limits of AWS, Okta and Snowflake**: `max_findings`,
  `max_mfa_users` and `login_history_max_rows`. When such a limit stopped a run, the page offers to
  raise it.
- **CI tries the console in a real browser.** Chromium runs against the real API server with a real
  token file: sign-in, sign-out, a changed token, a stream, and every page under the content
  security policy.
- **`EVIDENTIA_COLLECTOR_ALLOWED_HOSTS`.** Lists the hosts that the REST API may contact for a
  collector or an integration, besides the documented hosts of each vendor. An entry is
  `integration=host[:port]`, entries are separated by commas, and `*.example.com` stands for one
  or more labels. An unknown integration or a malformed entry stops the server at startup, and so
  does `http://` for Okta, Tableau or an OCSF feed, which always use HTTPS. See
  [Which hosts the server may contact](docs/wiki/2-guides/run-collectors.md#which-hosts-the-server-may-contact).
- **`EVIDENTIA_COLLECTOR_KEY_DIR` and `EVIDENTIA_COLLECTOR_ALLOWED_AWS_PROFILES`.** The first
  names the folder with the key and certificate files that a request may name, the second the AWS
  profiles that a request may choose. Without them a request can name none.
- **`EVIDENTIA_TRUSTED_PROXIES`.** Lists the IP addresses and networks of the proxies whose
  `X-Forwarded-For` counts. The list alone is enough to turn that on. An entry that cannot be
  right, or that names every address, stops the server at startup.
- **The MCP tool `conmon_check_state` names what it did not check.** It skipped a cadence name
  that it does not know and a date that it cannot use, so a client could not tell that
  something was missing. `unknown_slugs` and `left_out_slugs` list both now, as in
  `conmon check`. A date with a time is read, and the number of the file format no longer
  counts as an entry.
- **A command says when a framework ID or a cadence slug is a former name.** Python hides a
  `DeprecationWarning` by default, so nobody saw it on the command line. One line on standard
  error now gives the current name and v2.0.0 as the release that removes the former one. The
  library still raises the `DeprecationWarning`.
- **Lists say how many records they had to leave out.** A stored record that cannot be read used
  to disappear from a list with a line in the log and nothing in the answer. These answers now
  have the field `unreadable_records`: `/api/poam/items`, `/api/poam/calendar`,
  `/api/tprm/vendors`, `/api/tprm/concentration`, `/api/model-risk/models`,
  `/api/governance/challenges`, `/api/governance/metrics`, `/api/governance/workflows`,
  `/api/retention`, `/api/ai-gov/acquisitions`, `/api/gap/reports` and
  `/api/evidence/{lineage_id}/history`. `GET /api/ai-gov/systems` and the two text reports have no
  room for a field and send the header `X-Evidentia-Unreadable-Records`. The list and report
  commands, and `evidence history`, name the files in a warning on stderr. It is still a success:
  the status stays 200 and the exit code 0. The MCP tools `tprm_vendor_list` and `poam_list`
  return a plain list and leave the names to the log of the server.
- **`EVIDENTIA_EVIDENCE_STORE_MODE=group` shares an evidence store between accounts.** On Linux
  and macOS a new version of evidence can be read only by the account that saved it. With `group`
  it gets the mode 0640, a new folder 0750, and both get the group of the store folder. If the
  group cannot be set, nothing is saved. A command then exits 1 with the reason, and the API
  answers 503 `feature_unavailable`. A server does not start with a value other than `owner` and
  `group`. Evidence that is in the store already stays as it is. The
  [guide](docs/wiki/2-guides/track-evidence-lineage.md#share-a-store-between-accounts) has the
  setup.
- **The audit log names a milestone that is removed.** A milestone that is not finished can be
  left out of a POA&M item. The event `evidentia.poam.updated` then lists it in
  `removed_milestones`, with its ID and its last state.
- **`create_poam`, `update_poam` and `locked_store` for programs that use the library.** The first
  two, in `evidentia_core.poam_store`, apply the rules below. `save_poam` still writes what it is
  given. `evidentia_core.record_files.locked_store` holds the lock of a store while a program
  reads, changes and saves a record.
- **An audit record for the outcome of every operation.** Each command and API request that
  changes or deletes a record, sends one to an outside system, writes a signed or official
  document, or checks one now leaves an event that says how it ended, also when it fails or
  is refused. Before, the vendor and model stores, the Jira, Tableau and Power BI integrations,
  `conmon ksi`, both series checks and most failures left none. The new field
  `evidentia.operation` names the command or route on every event of the run, and
  `evidentia.result` is `done`, `incomplete`, `not_verified`, `gate_failed`, `cancelled`,
  `refused` or `failed`. A run that breaks after it wrote its own event, for example because
  the output cannot be written, leaves a second one. A record has IDs, names and counts, and
  of an exception only the class. See
  [the log schema](docs/log-schema.md#one-record-for-the-outcome-of-each-operation).
- **The server writes its audit records to its own log.** `evidentia serve`, the container image
  and `uvicorn evidentia_api.app:app` now write every record from `info` on to stderr. Until
  v0.13.3 a success left nothing there, and a warning was a line without its fields. The log is
  text with the fields of the record as JSON at the end of the line. `evidentia --json-logs serve`
  or `EVIDENTIA_API_JSON_LOGS=1` writes each record as one line of ECS JSON instead, while all
  other lines stay text. `--verbose`, `--quiet` and `EVIDENTIA_API_LOG_LEVEL` set the lowest
  level. A level above `info` leaves out the record of everything that succeeded. An application
  that mounts Evidentia and sets up its own logging keeps it. See
  [the log of the server](docs/log-schema.md#the-log-of-the-server).
- **Twenty new audit events, and fourteen that existed only as names.** The new ones cover
  vendors, models, projects, gap reports, settings, AI features, integrations and continuous
  monitoring. The storage backends, run records, signatures that offline mode prevents and
  `evidentia.yaml` now emit the events that the log schema already listed. Four names are
  documented as reserved. The schema describes every event, and a test compares the names, the
  code and the document.
- **Every audit event of a command or request names its caller**: the kind of caller, and its
  identity and tenant if they are known.
- **A governance record says how Evidentia knows a name.** `Workflow`, `WorkflowStepEvent` and
  `EffectiveChallenge` have the new optional field `attribution` with the kind of caller, its
  identity, and whether the name is only a claim. Older records load without it. `AuthResult`
  has the optional field `shared` for a credential that proves no person, such as the API token.
- **`evidentia_core.operations`.** One table lists every command and REST operation with the
  role it needs and the audit events it can end with. Tests compare it with the command tree,
  the routes and the parity map.
- **`EVIDENTIA_API_CONFIG_FILE` names the configuration file of the server.**
  `evidentia --config FILE serve` sets it, and a server started with uvicorn or gunicorn reads
  it too. Without it the server looks for an `evidentia.yaml` from its working directory, as
  before.
- **The collector guide has a policy for AWS.** `docs/wiki/2-guides/run-collectors.md` gives a
  read-only policy with the five permissions of `collect aws` and says which evidence is missing
  when one of them is denied. The guide now covers all 22 `collect` subcommands and all 13 tabs
  of the console, and a test compares it with the code.
- **How to verify the images of v0.7.5 to v0.9.0.** They stayed at `ghcr.io/allenfbyrd/evidentia`,
  an address that gets no updates and whose `latest` tag will always be v0.9.0.
  `docs/verification.md` shows how to check their signature and their provenance there.
- **The weekly rescan reads the committed container pins.** `post-publish-rescan.yml` has a
  separate job that runs osv-scanner on `docker/requirements.txt` and fails on a known
  advisory. The drift script and `docs/dockerfile-pinning.md` already described this check,
  but no workflow ran it.
- **ESLint runs in CI.** The frontend job now runs the console's lint script, and the
  verification policy lists the step as mandatory.

### Changed

- **A policy file without `default_role` now denies whoever it does not list.** The omitted
  value used to mean `admin`. This applies to single-tenant and multi-tenant policies, in the
  API and in the CLI. In the API a denied caller gets a 403 from every route that touches
  data. In the CLI every command except `serve`, `version`, `doctor` and `mcp doctor` asks the
  policy file now, and a denied one exits 77.
  [Commands that can exit 77](docs/exit-codes.md#commands-that-can-exit-77) lists the role of
  each one. The CLI without a policy file stays as it is. Migration: see Security.
- **`detail` in a 401 is an object.** It was the string `Authentication required` and is now
  `{"error": "authentication_required", "message": "..."}`, the envelope that the other errors
  use. The message names the settings that let a caller in. `reason` and `provider` still stand
  beside `detail` when a token is configured, and the answer keeps its
  `WWW-Authenticate: Bearer` header.
- **`evidentia serve` says at startup who gets in.** A bind off loopback without a token logs
  one warning that callers from outside will be refused, and names the fix. A bind to loopback
  logs the role of local callers. With a policy file, that is the role the file gives them, and
  the line says that `--loopback-role` has no effect. All of 127.0.0.0/8 now counts as loopback
  in this check.
- **The deprecation policy has a security exception.** When a default exposes data or control
  to an unauthenticated caller, the fix takes effect in the release that announces it, and the
  changelog entry carries the migration recipe. This release is the first to use it.
- **Commands that check something answer with their exit code.** 1 used to mean both "the
  command broke" and "the answer is no", and several commands exited 0 whatever they found. A
  script that tests for 1 to find a regression or a bad signature has to test for 3 now, and a
  job that runs a command which used to exit 0 can fail. These are the changes, old number
  first; the [migration table](docs/exit-codes.md#moving-from-a-version-before-v0140) has them
  one by one:
  - `gap diff`: a regression with `--fail-on-regression` 1 to 3, a report that does not exist
    2 to 1, an unknown `--format` 1 to 2. The documented workflows test for any code other than
    0 and keep working.
  - `oscal verify`: a failed check 1 to 3. Nothing to check, or every check skipped, 0 to 5,
    and the text says NOT VERIFIED where it used to say PASS. A document that does not exist
    2 to 1, JSON that is not an OSCAL document 0 to 1, and `--expected-identity` without
    `--expected-issuer`, or the reverse, 0 or 1 to 2. A Sigstore bundle in offline mode counts
    as skipped and no longer as failed, so the other checks decide.
  - `eval verify`: a signature that is not valid 1 to 3, offline mode 2 to 5, no Sigstore
    library installed 2 to 1.
  - `eval stub-smoke` and `eval risk-determinism`: a failed check 1 to 3. For the second one
    also a report without gaps 2 to 5, and an input file that it cannot read or a model client
    that it cannot set up 2 to 1.
  - `conmon check`, `conmon health` and `poam calendar`: something overdue 0 to 3, nothing to
    check 0 to 5, a malformed `--today` 1 to 2. An unknown cadence, a record that cannot be
    read, or a cadence whose stored evidence does not count 0 to 4.
  - `conmon series` and `conmon release-series`: a gap 0 to 3, too few observations 0 to 4.
    `conmon watch`: alerts without `--alert-dedup-file` 1 to 2.
  - `doctor --check-air-gap`: a row that says `REVIEW CONFIG` 0 to 3. `mcp doctor`: a missing
    tool, or no framework installed, 1 to 3.
- **`conmon series` exits 4 if a continuous series is missing evidence that could not be
  read.** A record that was damaged, or written by a later release, was skipped with a log
  line, an older version of it counted in its place, and the command exited 0. A gap exits 3
  either way. `--emit-findings` now writes a low-severity finding for such a series instead of
  an empty array, which reads as an all-clear. `conmon release-series` already exited 1 on a
  store that holds a record it cannot read, and still does.
- **`gap analyze` refuses a framework that has no controls to compare.** An empty catalog, a
  catalog whose controls are all withdrawn, and a list of blank names used to give a report
  with 100% coverage and exit 0. Each now ends in a message and exit 1. The MCP tools refuse
  an empty list of frameworks as well.
- **Exit code 1 of a `collect` command now means that the command itself failed.**
  `entra-m365`, `retention`, `enterprise-retention`, `incident-clock`, `registry` and
  `release-cadence` also exited 1 for partial or unavailable evidence. That case is 4 now. The
  other commands exited 0 for an incomplete run and now exit 4 as well, among them `nessus`
  and `greenbone` for an unfinished scan, and `scap` when the selected assessment holds no
  evaluated outcome. A job that accepts known gaps passes `--allow-incomplete`.
- **`collect okta --max-users` refuses a value below 1** as a usage error, like the other
  limits.
- **PROVISIONAL has one meaning in the stability contract**: public and documented, but
  outside the freeze, so a minor release can change the surface. The run record has this
  status, and so has the gap store handle of v0.12.0. The register of v1.0 freeze candidates,
  which called it "FREEZE (provisional)", now uses the same word.
- **An MFA check passes or fails only when the users it could not check cannot change the result.**
  Otherwise it is `UNKNOWN`. Okta's enrollment check judged a sample of at most 100 active users
  and counted a user whose factors it could not read as having none. Google Workspace's two 2-Step
  Verification checks judged the part of the user list that `max_users` let through, so a list that
  was cut after one enrolled user read "1/1 active users (100.0%)" and passed. A Google Workspace
  list without an active super admin now makes the run incomplete, because every account has one.
  An account without an active user is an open question and no longer a resolved finding.
  `source_finding_id` stays the same.
- **The GitHub checks read rulesets.** A branch that only a ruleset protects was reported as open
  to direct pushes, and it failed the OSPS checks AC-03.01, AC-03.02 and QA-03.01. The collector
  and these checks now read both classic branch protection and the rulesets. Required reviews and
  status checks count from either one, and a workflow that a ruleset requires counts as a check.
  GitHub shows who may bypass a ruleset only to a token that may edit it, so every branch with a
  ruleset gets a new finding, `ruleset_bypass`, with the result `UNKNOWN`. Warnings in the run
  record say so and name the rule types that the collector does not judge. An OSPS check passes
  when either source meets the control. When neither does and one of them could not be read, it is
  `UNKNOWN`. A server without the rules endpoint gives an incomplete run.
- **The AWS collectors use two more permissions.** `config:DescribeConfigRuleEvaluationStatus`
  tells a Config rule that found nothing in its scope from one that never ran. Without it, such
  rules count as a gap. `access-analyzer:GetAnalyzer` tells whether the analyzer still works.
  Without it, the run warns and does not attest that there was nothing to find.
- **Library examples keep the run record.** Thirteen docstrings showed `collect()`, or
  `collect_all()` for AWS, which return the findings alone. They now show `collect_v2()` and
  `collect_all_v2()` and what to do with the record. The older methods stay as they are.
- **Data with a higher `schema_version` than this version knows is refused with the reason.**
  Until now a strict reader reported an unexpected field, and a lenient one read the part it
  understood. A command that needs the file ends with an error that gives the reason, the REST
  API answers with the new error key `newer_schema_version` (409 for stored data, 400 for data
  in the request), an MCP tool returns the reason, and a list leaves the record out with a
  warning. While the manifest of the imported catalogs is newer, no framework can be looked
  up, bundled ones included, because an import can replace any of them. `GET /api/metrics`
  goes on without the values of the ConMon daemon. `evidentia version`, `doctor` and `init` go
  on with a warning when `evidentia.yaml` is newer. `doctor --check-air-gap` then says
  `REVIEW CONFIG` for the LLM client unless `EVIDENTIA_LLM_MODEL` is set, because the model in
  the file is not known. The exit code is 1 for a DLP export (was 2) and an incident clock
  profile file (was 77) of a later version.
- **In a stored file `schema_version: 1` is accepted and means the same as no number**, also
  written as `1.0`, and also in the file for `eval risk-determinism --source-clauses-file`,
  which took it for a prompt id. Any other value, such as `v1` or a date, is an unknown field
  as before.
- **A file of a later version is not overwritten** unless you ask for it, for example with
  `--force`. This covers the stores, saved gap reports, the file storage plugin, the settings
  page, the idempotency keys of the AI registry and the alert deduplication file. A record
  type of the file storage plugin may have a `schema_version` field of its own. Then a file is
  kept only if its version is later and the type cannot read it. The explanation cache and the
  status file of the ConMon daemon are still replaced, because Evidentia can produce them
  again. An AI system registration with an idempotency key answers 409 until the upgrade,
  because without the keys a repeated request would register the system twice. Alerts are
  still sent, and the running process remembers them. `gap analyze` on the command line still
  writes its report and says that it left the stored snapshot alone.
- **Locked packages with wheels for Python 3.15.** Sixteen packages move to their first
  release that has one, among them cffi 2.1.0, greenlet 3.5.1, rpds-py 2026.5.1, scipy 1.18.1,
  torch 2.15.0 and uvloop 0.23.0. On Python 3.15 the lock takes tiktoken 0.14.0; older
  versions keep 0.12.0. Nine of the sixteen also move in `docker/requirements.txt`.
- **The Python ceiling watcher needs no edit after a lift.** It compared litellm's bound with
  a fixed version. It now reads our bound from `pyproject.toml` and reports when litellm
  allows the first Python version that the bound excludes.
- **Tool versions that had drifted.** The pre-commit ruff hook moves to 0.17.8, the version in
  `uv.lock`. The weekly mutation run uses the uv version of the other workflows instead of the
  newest. Dependabot no longer ignores rich 15, because the locked instructor allows it.
- **`scripts/bump_version.py` changes every file or none.** It works out all edits before it
  writes the first one, and it now also moves the changelog block, the roadmap headings and the
  workspace versions in `uv.lock`. It stops, and says what to do, on a tree with uncommitted
  changes, a version that is not higher than the current one, a candidate of a version that is
  already released, and a skipped number.
- **A release stops when its tag, its packages and its changelog name different versions.**
  `scripts/check_release_tag.py` compares them before anything is built.
- **The checks after publication look at every package, and at candidates.** The smoke test
  installs with pip and with uv and checks the version of each Evidentia package. For a candidate
  it also checks that the last final release is still the current one. The weekly rescan includes
  a candidate that is newer than the last final release, and the check of the published
  verification commands can be started for any released version.
- **`OSPS-AC-03.01` reads what a branch protection rule says.** Any rule used to pass, even one
  that only asks for status checks and so accepts direct pushes. A rule now has to ask for a pull
  request, lock the branch or let nobody push. A repository that passed without one of these, and
  without a ruleset that closes the gap, fails now. A pass also names who may still push directly:
  administrators and custom roles that may bypass the rule, unless the rule includes them, and the
  people, teams and apps that may skip the pull request. Its title then ends in "with exceptions",
  and `raw_data` has the full list as `protection_exceptions`. GitHub's answer does not show who
  may bypass a ruleset. A pass that rests on one says so, its title ends in "with possible
  exceptions", and `raw_data` has the same under `ruleset_exceptions`. The
  [self-assessment guide](docs/wiki/2-guides/osps-self-assessment.md) explains the settings.
- **The report of an uploaded inventory no longer shows a path on the server.** For an inventory
  in the request, `POST /api/gap/analyze` recorded the path of a temporary file as the source.
  `inventory_source` is `null` for such a report now, and the new field `inventory_sha256` has
  the SHA-256 of the text. The store keeps the report under its text, organization, system name
  and frameworks: a changed inventory gets a report of its own, as before, and a second run of
  the same one replaces the report instead of adding another copy. An inventory that is a file
  on the server counts by its path. Reports that are stored already keep their keys.

  **The links to Jira issues and ServiceNow records go with a report that is replaced.**
  Evidentia does not look for the tickets of an earlier report, so the next push creates a ticket
  for every open gap again. The
  [integration guide](docs/wiki/2-guides/push-to-integrations.md#when-you-analyze-the-inventory-again)
  says how to keep them.
- **`GET /api/collectors/status` calls a collector installed only if a run can start.** AWS
  without boto3 counted as installed, and every run failed. Snowflake with version 5 or later of
  its driver does not count either, because the collector now refuses it.
- **Two deprecation warnings refer to the calendar.** The warnings for the nested list
  `frameworks.default` in `evidentia.yaml` and for the former model-risk cadence slug in a state
  file named v0.5.0 and v1.0.0 as the releases that remove them, and both were wrong. Now only
  [`docs/deprecation-calendar.md`](docs/deprecation-calendar.md) gives the release.
  `frameworks.default` has a row there, with v2.0.0 as the target.
- **`evidentia mcp serve --stdio/--no-stdio` no longer announces a removal.** None is planned. The
  help says what the two flags do.
- **The error for an unsuitable `cross_tenant_admin_role` gives the reason**: with a lower role,
  everybody who holds it in a tenant could do there what only an admin may.
- **The documentation build fails on a link to a heading that does not exist.** A test checks the
  links of the wiki by GitHub's rule as well, because GitHub and the site make different anchors
  from a heading with a dash.
- **The test jobs try a refused catalog download again.** Three pinned source files come from
  the publisher's repository, which refuses shared runner addresses now and then. The download
  now makes up to six attempts and waits as long as the server asks, at most a minute. A
  missing file and changed bytes still fail at once.
- **The action compares a pull request with the commit that it starts from.** It analyzes both in
  the same run with the same release of Evidentia, so nothing has to run on the main branch first.
  If a commit has the inventory or can have it, a recorded report is used only when the base
  commit cannot be analyzed, and a warning then gives the reason.
- **Without a comparison the check of a pull request is red.** The action used to skip the gate
  then. The exit code is 3 for a regression, 4 when a framework is no longer analyzed and 5 when
  there was nothing to compare with. A pull request that adds the inventory still passes, with a
  warning, unless the base branch has a recorded report of it. One that moves the inventory is
  compared with the file in its old place, even if a link or a note stays there, and a warning
  names that file, because the action can only guess it. A move that also rewrites or adds a lot
  counts as a new inventory. `fail-on-regression: 'false'` turns all three into warnings.
- **The action installs the Evidentia release that it belongs to.** The default of
  `evidentia-version` was `>=0.7,<0.8`. Evidentia gets an environment of its own, and the Python
  of the job stays as it is. If pip does not find the release, the newest older one is used, with
  a warning.
- **The action needs a readable Git checkout, and Git 2.38 or later in a job container.** Without
  one the check of a pull request stays red. A self-hosted runner needs version 2.327.1 or later,
  because the actions that this one uses run on Node.js 24.
- **`collect sql` no longer writes to find out whether its login can write.** The PostgreSQL and
  MySQL collectors created a temporary table on every run. They now read the rights of the login
  from the catalog. The finding depends on those rights and no longer on
  `default_transaction_read_only` or `read_only`, so a superuser whose transactions are read-only
  by default now has a finding. If `TEMPORARY` on a PostgreSQL database is the only right, the
  severity is `low`.
- **"Not determined" is an answer of the write check.** If the catalog does not settle whether a
  login can write, the run is incomplete, its record says `write privilege: not determined`, and
  the command exits 4. On MySQL that includes a login without a proven right to write that holds
  a right the collector does not judge, such as `EXECUTE` or `PROXY`.
- **The default window of a cadence series follows the cadence.** `conmon series`,
  `POST /api/conmon/series`, the MCP tool `conmon_series` and the `series` verdict of
  `conmon check` always looked back 365 days. The window now holds two intervals of the cadence
  with tolerance and is never shorter than 365 days: 743 days for an annual cadence, 2,203 for a
  triennial one. With `--until` alone the length counts back from that date and no longer from
  today, so you can judge a past period. `--since` and `--lookback-days` still win, and a
  look-back still counts from today. An annual cadence whose first evidence is recent can now
  read `gapped`. Give the date on which it started as `--since`.
- **Several SAM records of one firm are a definite result.** A `sam-exclusions` or `sam-entity`
  lookup by UEI that returns more than one record is `found`, no longer `ambiguous`, when every
  record carries that UEI. A complete exclusions lookup of this kind exits 0 instead of 4.
  `ambiguous` stays for a lookup by name and for records of different firms.
- **The security headers are on for a loopback bind too.** A console behind a proxy on the same
  machine is bound to loopback and had none. Strict-Transport-Security stays off there, because it
  would bind the whole domain of the proxy to https; `--security-headers` adds it.
  `--no-security-headers` sends none, also when `EVIDENTIA_API_SECURITY_HEADERS` says otherwise.
  The answers 401, 403 and 429 carry the headers now as well.
- **The banner of the console says who can use the server.** Without a token it said that anyone
  who can reach the API can read and change data, which is no longer true. It now names who gets in
  and the role of the session. A denied action shows the message of the server, which names the
  setting.
- **A webhook alert goes to its receiver directly.** The daemon ignores `http_proxy` and
  `https_proxy`, because a proxy would look the name up again after the check. If a proxy is the
  only way out of your network, send alerts by mail, or to a receiver inside the network that
  passes them on.
- **A redirect to another address ends the collection or marks it as incomplete.** The error or
  the reason names the scheme, host and port of the refused address, or says that the address has
  no single reading. This holds on the command line too. If your Tableau Server or gateway
  redirects to another name, use that name.
- **New files and reports carry the current framework ID, also when you name a former one.**
  This holds for a gap analysis on the command line, over the REST API and over MCP, for both
  files of `evidentia init` and the command that it suggests, and for the answers of
  `explain control` and `POST /api/explain/{framework}/{control_id}`. `catalog crosswalk`,
  `catalog where` and `catalog license-info` accept a former ID as `catalog show` does. Two
  things follow:
  - The next analysis of an inventory replaces the report that an earlier release stored under
    the former ID. Its key in the gap store is gone, and so are its links to Jira issues and
    ServiceNow records, as with every report that is replaced.
  - An explanation that was cached under the former ID is generated once more, which is one
    call to the model.
- **`gap analyze` refuses an OSCAL component definition with a requirement that has no
  `control-id`.** OSCAL requires one. Such a requirement was loaded as a control with an empty
  ID. The exit code is 1.
- **`tprm dd-questionnaire ingest` refuses a questionnaire whose `format` it does not know.** It
  was read like a file without a format, shown as "(unknown)" and ended with exit code 0. The
  message names the value and the five that exist, the exit code is 1, and the REST route
  answers 400. A file may still leave the format out.
- **A POA&M item keeps its history, whoever changes it.** Only the update of a single milestone
  looked at the state machine. A `POST` with an ID that exists replaced the item, and a `PUT` or
  `poam create --overwrite` could set a verified milestone back or drop it. The API and the
  command line now follow one set of rules:
  - The status of an item and of a milestone never goes back.
  - A completed or verified milestone cannot be left out, and its `evidence_ref` can be replaced
    but not cleared.
  - A milestone that is already completed or verified when it first appears names its evidence in
    `evidence_ref`.
  - Two milestones of an item cannot have the same ID.
  - `POST /api/poam/items` does not replace an item. The same body again is a retry and gets a 201
    with the stored item. Another body gets a 409 `already_exists`.

  The dates of creation stay as they are stored. A refused change gets a 400 `invalid_body`, or a
  422 for the `POST` of an item, and changes nothing. The commands exit 1. `poam create` names each
  item that it refused or whose stored file it cannot read, and saves the others. This takes effect
  without a deprecation window, under the new data loss exception of `docs/api-stability.md`.

  **Migration**

  - **You update items with `POST /api/poam/items`.** Send `PUT /api/poam/items/{id}` instead, with
    the whole item as you read it and your changes in it.
  - **You reopen a remediated item or a completed milestone.** File a new item, or add a new
    milestone with a new `target_date`.
  - **You import milestones that were finished elsewhere.** Put what proves the work, such as a
    ticket or an evidence ID, into `evidence_ref`.
  - **You run `poam create` in a script.** It exits 1 if it refused an item or could not read a
    stored one, with and without `--overwrite`. The output names each of them.
  - **Your import gives milestones IDs of its own.** Make them unique within an item, or leave the
    field out and Evidentia sets it. An item that was stored with such a pair can still be changed.
- **A store that is busy answers 503 `store_locked`.** A change holds the lock of its store from
  the read to the write. If another program holds it for more than five seconds, nothing is
  changed, the API answers 503 and a command exits 1. The request can be sent again. Each store
  that is changed keeps an empty file `.evidentia.lock` in its folder, which a backup can leave out.
- **The refusal of a status names the ones that are possible.** The old text called every refused
  step a backward one, also a step that skips ahead.
- **With a policy file, every command asks for a role before it runs.** Until v0.13.3 only 13
  commands did, so a file that made somebody a `reader` promised a limit that most of the command
  line did not keep. Each command needs the role of the REST operation that does the same, and a
  refused one exits 77. `serve`, `version`, `doctor` and `mcp doctor` stay open. `eval stub-smoke`
  and `traceability emit` are for a `reader`, but a signature that goes to Sigstore needs an
  `editor`, because it is published for good. That includes the signature that `eval stub-smoke`
  makes on its own in a GitHub Actions job with `id-token: write`. A policy file that cannot be
  read stops a command with exit code 1. Without a policy file every command runs as before.
  [If you had a policy file before v0.14.0](docs/wiki/3-concepts/rbac-and-multi-tenancy.md#if-you-had-a-policy-file-before-v0140)
  says what to add to it.
- **An identity has to name somebody.** A blank `--rbac-identity` or `--rbac-tenant`, or an
  identity such as `@@acme` that has only a tenant, is a usage error (exit code 2), also
  without a policy file. A variable with only spaces in it counts as not set.
- **`--actor`, `--challenger-email` and the `actor` of a workflow step are optional** for a
  caller with an identity, who is then the one that the record names.
- **Names in governance records are one line of at most 320 characters.** The API answers 400
  (`invalid_field`) otherwise and publishes the rule in its schema, and a command exits 2.
  Stored records with other names still load.
- **A text in an audit record has at most 1,000 characters.** The rest is cut, after credentials
  are scrubbed. Before, a caller could write a whole document into the log through the name of a
  workflow or the topic of a challenge.
- **Four audit loggers have the prefix that the log schema promises.** `log.logger` is now
  `evidentia.api.ai_gov`, `evidentia.api.conmon`, `evidentia.conmon.alerting` and
  `evidentia.conmon.daemon`. The first two began with `evidentia_api.routers.` and the other two
  with `evidentia_core.conmon.`. Because of that `--json-logs` and the log level did not reach
  them. Adjust a filter that uses the old names.
- **`evidentia.verify.digest_passed` and `digest_failed` come once for each document**, not
  once for each resource in it.
- **More commands exit 2 for a wrong argument.** A value that a command refuses before it starts
  to work used to exit 1, the code of a command that broke, and some values ended in a traceback.
  A script that tests for 1 to notice such a mistake has to test for 2 now. Most of the messages
  moved to standard error, in the form `Invalid value for --option: reason`. An ID that is not a
  UUID is a wrong argument; an ID that no record has still exits 1. The
  [migration table](docs/exit-codes.md#moving-from-a-version-before-v0140) has every case. They
  are in these commands:
  - `collect github`, `google-workspace`, `okta`, `ocsf`, `sql`, `databricks`, `greenbone`,
    `nessus`, `bitsight`, `drata`, `securityscorecard` and `vanta`;
  - `ai-gov`, `governance`, `model-risk`, `poam`, `retention` and `tprm`;
  - `conmon next`, `conmon mark-completed`, `conmon ksi`, `catalog import`, `explain control`,
    `gap analyze`, `init`, `risk generate`, `risk quantify` and `integrations tableau publish`.

  Three of them noticed the mistake too late. `gap analyze --format bogus` ran the whole analysis
  first, `explain control --format bogus` paid for a call to the model, and `init --preset bogus`
  left an empty folder behind.
- **Some wrong values are no longer ignored.** These used to exit 0 and exit 2 now:
  - `model-risk model list` with an unknown `--tier` or `--methodology` listed no models.
  - `integrations jira push --severity` passed over a name that it did not know, and a value
    without any name, such as `,`, pushed nothing.
  - `integrations jira status-map` printed its tables for an unknown `--format`.
  - `gap analyze` with only blank framework names, such as `--frameworks ,`, wrote a report.
- **An address that cannot work is refused before anything is sent.** This holds for the
  `--base-url`, `--org-url`, `--workspace-url`, `--server-url` and `--input` of the commands
  above. With an address without a host, `collect bitsight`, `drata`, `securityscorecard` and
  `vanta` used to exit 0 or 1. The message does not repeat the address, because it can hold a
  password; `collect okta` used to repeat it.
- **The web server asks the model of its configuration file.** Explanations and risk statements
  used `EVIDENTIA_LLM_MODEL` or `gpt-4o`, whatever `evidentia.yaml` said. The server now follows
  the order of the command line: the model in the request, `EVIDENTIA_LLM_MODEL`, `llm.model` in
  the file, the default. The temperature comes from `EVIDENTIA_LLM_TEMPERATURE`, else from
  `llm.temperature`. A server that finds an `evidentia.yaml` with a model sends its calls to that
  model from now on. `GET /api/llm-status` and the air-gap page report on the same model. The
  server does not expand a `${VARIABLE}` in the file, so set `EVIDENTIA_LLM_MODEL` if the model
  has to come from the environment. If the file cannot be read, these routes answer 500, or 409
  if a later version of Evidentia wrote it, and no model is asked.
- **JSON on standard output writes characters outside ASCII as escapes**, such as `\u0144`. The
  values are the same, and they survive a reader that does not expect UTF-8.
- **More of the documentation is checked against the code.** `scripts/check_doc_counts.py` read
  only the table in the README. It now compares the totals of catalogs, crosswalks, collectors
  and MCP tools on every page that describes the current state, in `CITATION.cff` and in the
  label of the container image. New tests cover the commands in docstrings, help texts, messages
  and editor settings, the links into this repository, the folders of the stores, and references
  to files that readers do not have.
- **A release is built with pinned tools.** The packages, the SBOM and the container image were
  made with whatever version of hatchling, cyclonedx-bom, twine and BuildKit was the newest that
  day, and a new hatchling stopped v0.11.1. The workflows now name each version. The packages are
  built with a backend that is locked with hashes in
  `.github/workflows/requirements/release-build.txt`, and `scripts/check_version_limits.py`
  reports a tool that a workflow or a script fetches without a version.
- **Every release is published by one command, and its files last longer.** The step that creates
  the release page was a different one for a candidate than for a final release, so a candidate did
  not rehearse it. Now `gh release create` does both. The built packages stay available for 30 days
  and no longer for one day, so a release that waits for an approval over a weekend can go on.
- **Dependency sweep (supersedes Dependabot PRs 448, 466, 484, 488, 497, 499 to 501, 509 to 515,
  517, 518, 520, 521 and 523 to 531).** The Python lock moves to current releases, among them
  pydantic 2.14.4, FastAPI 0.168.3, Starlette 1.11.2, the MCP SDK 2.4.0, httpx 0.29.0, litellm
  1.114.3, huggingface-hub 2.8.0, sigstore 4.6.0, securesystemslib 1.6.0, databricks-sdk 0.178.0,
  paramiko 5.1.0 and pytest 9.2.0. The console moves to vite 8.4.6, vitest 5.1.2, jsdom 31.3.0,
  eslint 10.17.0 and current TanStack, Tailwind and Playwright releases. The reviewed exact pins
  (boto3, botocore, signxml, httpcore) and the MCP, Snowflake, typer and rich caps do not move.
- **The container pin check covers every package and can fix what it finds.**
  `scripts/check_requirements_drift.py` compared nine named packages, so
  `docker/requirements.txt` gathered 31 open advisories in two others while the check passed.
  It now compares every third-party package that both files pin, reads names with extras and
  dots, and treats an empty comparison as an error. `--refresh` regenerates the file inside
  the pinned builder image with `uv.lock` as constraints. Drift stays a warning on pull
  requests. The release and container workflows are unaffected: they already regenerate the
  file before they build an image.
- **FedRAMP upstream re-sync (2026-12-25).** The CR26 pins move to `FedRAMP/rules` release
  CR26.v33 (commit `43e916b3`) and `FedRAMP/schemas` at `5ab5b8a9`. That clears the drift
  behind the weekly sentinel's failures since 2026-12-09 (issue 496). The KSI catalog keeps 10
  families and 46 indicators with the same ids and descriptions, and the 800-53 crosswalk
  keeps its 393 rows. New is each indicator's force: three are MUST for every certification
  class, and the other 43 are optional (MAY) for Class A, six of them for Class B too. The
  guide, `docs/fedramp-ksi.md`, now has a table by class. `fedramp-frr-2026` goes from 179 to
  177 rules. Added: `CDS-TRC-NAA`, `CDS-TRC-NDA` and `FRC-CLA-KSI`. Removed: `CDS-UTC-AAD`,
  `FRC-CLA-IVV`, `FRC-CLA-MFR`, `FRC-CLA-OFR` and `FRC-CLA-RFR`. A `conmon ksi` status file
  that uses one of the five removed ids still loads: the command names them in a warning and
  does not count them. Delete those entries once you no longer need them. Also check the
  entries for rules you implement only in part:
  `SDR-CSO-FRR` now asks for both how the rule is implemented and the reason and customer risk
  for the part that is not. The SDR schema is re-vendored byte-identical at 1.1.2, which
  changes only the status values of the `securityControls` block. Evidentia does not emit that
  block, so the emitter is unchanged.
- **The CR26 catalogs say which certification classes a rule applies to.** Upstream retired
  its lists of mandatory, recommended and optional Class A rules and records applicability on
  the rules themselves. Class A is now declared on 71 provider rules; before, 20 declared it
  and the lists named 31 more. Guidance in `fedramp-frr-2026` therefore names the
  certification types, paths and classes, for example "Applies to FedRAMP 20x authorizations:
  Program path, Class A.", and both CR26 catalogs give the force by class. The catalog version
  strings follow upstream's new release names: `CR26.v33` instead of `2026.11.02.01 (CR26)`.
  Coverage in `conmon ksi` still counts the whole catalog, whatever class you are seeking.
- **Workflow tools (supersedes Dependabot PRs 505 and 519).** The action pins move, among them
  setup-uv 10.4.2, setup-node 7.2.0, CodeQL 4.39.7 and cosign-installer 4.1.4. Every workflow
  that installs uv now pins 0.13.17, except `uv-pilot-watch.yml`, which tests the newest
  release on purpose. The scanner downloads in the rescan and recipe workflows retry after a
  dropped connection.
- **More than half of the findings of GitHub's code quality scan are resolved**, in the packages,
  the tests, the scripts and the console. Behavior stays the same. The test doubles for untrusted
  values now also refuse `!=`, so a guard that compares such a value before it checks the type
  fails its test. Most of the others are kept on purpose: assignments that release a value as soon
  as it is no longer needed, and handlers that catch every exception so that cleanup also runs
  when a collection is cancelled.
- **The way to v1.0 is written down.**
  `docs/releases/plans/v0.14-plan.md` covers secure defaults, honest results and release
  machinery. `docs/releases/plans/v0.15-plan.md` decides everything that the v1.0 freeze would
  lock. New catalogs, collectors and emitters move to the 1.x minor releases.
- **v1.0.0 removes two surfaces, not five.** They are `evidentia conmon check
  --last-completed-file` and the OMB M-24-10 command, REST route and request model. The library
  symbols `OMBImpactCategory`, `omb_impact` and `crosswalk_from_legacy()` stay, with no removal
  scheduled. The class name `SecurityFinding`, the framework id `occ-sr-26-02` and the cadence
  key `occ-2026-13a-model-risk` now target v2.0.0.
- **Deprecations announced from v0.14.0 on get a longer notice period**: two minor releases and
  at least 180 days, whichever is later. A removal targeted at vX.0.0 may land in that
  version's release candidates.
- **The v1.0 acceptance gates are settled.** A walk-through by a domain expert and a run by an
  independent operator are required and cannot be waived. OpenSSF Gold is not a gate. The final
  release is checked against its last candidate, because a re-tag is not possible.
- **The MCP tool contract no longer names an SDK version.** It covers tool names and input
  schemas, and both only grow. The results of the tools stay outside it for now, apart from the
  models that the contract freezes itself. v0.15 gives `verify_signed_artifact` a typed result.

### Removed

- **Nine console packages that nothing imported**: `@hookform/resolvers`, `react-hook-form`,
  `recharts`, `@tanstack/react-virtual` and the Radix dialog, dropdown-menu, select, toast and
  tooltip packages. The npm lock drops from 448 packages to 365, es-toolkit and its open
  advisory among them.

### Fixed

- **A bearer token with a character outside ASCII gets a 401 instead of a 500.**
- **The browser opens the right address after `evidentia serve --host 0.0.0.0`.** It opened
  `http://0.0.0.0:8000`, which is not an address to visit. It now opens `127.0.0.1`.
- **`gap diff` no longer counts the gaps of a dropped framework as closed.** When the head
  report left out a framework of the base report, the command said PASS and called those gaps
  resolved, although nobody had looked at them. Every output format now names the framework,
  and `--fail-on-regression` exits 4. A pull request that drops a framework on purpose fails
  the gate too; the [GitHub Action guide](docs/github-action/README.md) has the steps to merge
  it. A damaged report gives a message with its name and no longer a traceback.
- **The eval commands do not pass a run that they could not judge.**
  - `eval risk-determinism --check-faithfulness` names each gap without a scored claim and
    exits 4. One scored claim in one gap used to be enough for PASS.
  - One sample per gap has nothing to be compared with. Such a run exits 5 unless it asked for
    another check.
  - `eval stub-smoke` fails when a replay gives a different output. It used to print the
    difference and pass.
  - A threshold has to be a number from 0 to 1. `nan` turned the gate off, and a wrong
    `--faithfulness-threshold` came to light only after the model calls. Fewer than one sample
    and a negative `--limit`, which dropped gaps without a word, are refused as well. All of
    these exit 2.
- **`doctor --check-air-gap` judges the server that offline completions use.** The command and
  `POST /api/doctor/check-air-gap` looked at `EVIDENTIA_LLM_API_BASE`, which no completion
  reads, and passed every model with a local prefix, so a public `OLLAMA_API_BASE` went
  unnoticed. They now read the variable of the selected provider: `OLLAMA_API_BASE`,
  `HOSTED_VLLM_API_BASE`, or `OPENAI_API_BASE` and then `OPENAI_BASE_URL`. The rule for a local
  address is the one that the completion code applies.
- **The cycle and milestone checks no longer print an all-clear for something that they did not
  check.** `conmon check`, `conmon health` and `poam calendar` say so when there was nothing to
  check, and `poam calendar` reports records that it cannot read, which it used to leave out in
  silence. A state file that cannot be read ended in a traceback in some cases; the message now
  names the file. An unknown cadence name with markup in it, which could end in a traceback as
  well, is printed as plain text.
- **Evidence that cannot be used no longer hides a cadence.** With `--evidence-store`,
  `conmon check` and `conmon health` dropped a cadence in silence when its only evidence could
  not be read, came from a scan that did not finish, was dated by the importer or lay after the
  day of the check. One field from a later release was enough to make an overdue cycle vanish
  from the report. Both commands now name what they left out and exit 4. The
  [runbook](docs/conmon-runbook.md) says which evidence counts. Without `--today`, evidence
  counts up to the current day in UTC. The local date used to decide, so west of UTC a scan
  from the evening did not count until the next day.
- **`oscal verify` gives the right reason.** Trouble with one signature no longer keeps the
  others from being checked, and an invalid GPG signature comes with GPG's own message.
  `--no-check-sigstore --require-signature` no longer says that no signature was found when a
  bundle lies next to the document. A Sigstore trust root that cannot be fetched is a check
  that could not run, here and in `eval verify`, and no longer an invalid signature. A document
  or an envelope that is not UTF-8 gives a message instead of a traceback.
- **The demo verifies evidence that exists.** Its last command, `oscal verify`, ran on an
  export without evidence and checked nothing. The Meridian example now has two synthetic
  findings. The demo script embeds them, and the example README shows the two commands.
- **Three documentation pages are corrected.** The Sigstore quickstart said that a bundle can
  be verified in air-gap mode, but that check is skipped there. The evidence integrity guide
  and the financial sector overlay each showed a command that does not exist in that form.
- **A change to `docs/catalog-currency.md` reaches the published wiki.** The sync workflow did
  not list the page.
- **`gap analyze` says which framework it cannot use, and why.** With `eu-gdpr`, or any other
  obligation, technique or vulnerability catalog, it ended in a traceback that named a Python
  function. It now prints one message with the framework, the kind of its catalog and what to
  do instead, and names `evidentia.yaml` if the framework comes from there. An unknown
  framework and a catalog that is missing or damaged get a message too. The exit code stays 1.
  `POST /api/gap/analyze` answers 400 with the same words, and the MCP tools `gap_analyze` and
  `gap_analyze_sarif`, which gave their client no reason, now pass it on. Any other error of
  the analysis is a bug: the REST API answers 500, where a 400 used to blame the frameworks.
- **`gap analyze` names the inventory or configuration file that it cannot read.** A damaged
  file, or one with a missing or wrong value, ended in a traceback. It now gives one message
  with the file and the reason, and the exit code stays 1. This holds for every inventory
  format (Evidentia YAML and JSON, CSV, OSCAL component definitions, CISO Assistant exports)
  and for `evidentia.yaml`, which every command reads. The message never shows what a `${VAR}`
  in `evidentia.yaml` stands for, because that may be a secret. Three kinds of input are read
  differently now:
  - `frameworks: soc2-tsc` in `evidentia.yaml`, written as text and not as a list, names that
    framework, and commas separate several. The text used to be taken apart into letters.
  - `{}` or an empty text no longer counts as an empty list of `controls`, nor as any of the
    lists in an OSCAL component definition or a CISO Assistant export. Such a file used to
    pass with exit 0, and an OSCAL control with such `props` counted as implemented. It is
    refused with exit 1.
  - A CSV line that ends before the control ID, such as a total, is skipped like a line with
    an empty ID. It used to end the command in a traceback; now the analysis runs and exits 0.
- **The Meridian v2 example runs as its README shows it.** Its `evidentia.yaml` listed
  `eu-gdpr`, so `evidentia gap analyze` without `--frameworks` ended in a traceback. The entry
  is gone, and the examples and guides no longer say that a gap analysis takes obligation
  catalogs. A new test runs every command on that page except the five that ask a model. The
  page now also says correctly where a gap ID comes from, what happens without an API key and
  which gaps the sample pull request opens.
- **`collect convert` replaces its output file in one step.** It wrote straight into the
  file, so an interrupted conversion in place could leave the findings cut short. An output
  that cannot be written, for example in a folder that does not exist, is now one line with
  exit code 1 and no longer a traceback.
- **The help and the guides described `--output` wrongly.** They said that the findings go to
  stdout without it. The `collect` commands concerned print only a summary then, and the text
  says so now.
- **A failed or partial read no longer passes or fails a control.** These collectors reported a
  complete run, and often a verdict, for something they had not read. What could not be read is
  now an error in the run record, which makes the run incomplete, and a check that depends on it
  is `UNKNOWN`. Collect again to replace evidence from earlier versions.
  - AWS Config: rules that never gave a result, and failed rules without details, ended as "zero
    non-compliant rule evaluations (attested empty)". So did a region without any rule, which is
    a warning now.
  - IAM Access Analyzer: a resource that AWS could not analyze was reported as external access,
    and an analyzer that no longer works read as "zero active findings".
  - GitHub: a token without admin rights gets a 404 for the branch protection rule, and that
    counted as "no branch protection". An answer that was not JSON, or a 404 that GitHub had not
    written, counted as that too, and as "CODEOWNERS missing". For a default branch whose name
    contains `#` or `%`, the collector asked about another branch, so an unprotected one could count
    as protected. Dependabot alerts that a filter left out no longer count as matched.
  - Google Workspace: an answer without a user list passed the check of the super admins with "0
    of 0". A sign-in time that could not be read counted as "never signed in".
  - Okta: a factor in `PENDING_ACTIVATION` counted as MFA. These users now count as without MFA,
    and the finding gives their number. Active users whose `lastLogin` cannot be read are counted
    in the run record.
  - Snowflake: a password state of NULL was read as "no password", so the user never got an MFA
    finding. The masking and row access policy queries asked for views that do not exist and were
    reported as empty; they now read `SNOWFLAKE.ACCOUNT_USAGE`. The record says when
    `login_history_max_rows` cut the login history.
  - Databricks: audit logs, table lineage and network policies were attested as empty, although
    the collector never reads them. A service principal without an active flag and a cluster
    without a runtime version are no longer judged.
  - Oracle: the encryption check failed when the wallet view could not be read.
  - SQL Server: a login without `VIEW ANY DEFINITION` or `VIEW ANY DATABASE` sees fewer rows and no
    error, which failed the audit check and passed the encryption check. The collector now asks
    for both permissions first. Databases that are being decrypted no longer pass, and a server
    without user databases has no encryption to judge.
  - MySQL and MariaDB: a variable that the server does not have counted as "disabled", so every
    MySQL 8.4 server failed the TLS check. `require_secure_transport` and `tls_version` decide
    there now, and the record names the variables that are absent. A `general_log` that was read
    as `0`, which means off, no longer passes the audit check.
  - PostgreSQL: a setting that the server did not list was judged by its empty value. The empty
    `log_connections` of PostgreSQL 18 now counts as off.
  - Vanta: the collector expected another answer than the one Vanta documents and could not read
    the real service. It also looked for risk levels in fields that Vanta does not document. A
    vendor whose `inherentRiskLevel` or `residualRiskLevel` is `HIGH` or `CRITICAL` now gets the
    high-risk finding, and a warning counts the vendors without a level that can be read.
  - Vanta and BitSight answers without a vendor list no longer read as an empty register, and list
    entries that are no objects are counted, also for Drata and SecurityScorecard.
  - Greenbone: a stopped or interrupted scan, and a report that holds only one page of its results,
    counted as a whole scan.
  - Greenbone and Nessus: results without a readable severity became informational findings, and
    nothing said so. They are counted now.
- **An embedded finding no longer breaks the OSCAL schema.** The exporter named the attachment
  after the finding id, and OSCAL refuses a file name that starts with a digit, which most ids do.
  The name now starts with `finding-`. Content and digest stay the same.
- **A large gap export no longer holds up the server.** `POST /api/gap/export` and
  `POST /api/oscal/verify` did their work on the event loop, so every other request, the health
  check included, waited until they were done. Both run in a worker thread now. Reading a large
  request body can still delay the others for a moment.
- **`evidentia oscal verify --json` no longer stops with an encoding error** in a pipe that is not
  UTF-8. It escapes text that is not ASCII now.
- **The SQL guide names the database versions that its queries target** and no longer calls them
  tested. The adapters are checked against recorded or authored responses.
- **`conmon ksi` accepts status files of earlier releases again.** A file may name the former
  cadence slug `occ-2026-13a-model-risk` and rules that FedRAMP has removed since. The command
  keeps such statements in the SDR, does not count them toward coverage and names them in a
  warning. Before, it rejected the whole file.
- **`gap analyze` loads the inventory of the `empty` preset.** `evidentia init` writes
  `controls:` with only a comment below it for that preset, and the loader stopped with a
  `TypeError`.
- **`gap diff` compares reports across a renamed framework id.** A report on `occ-sr-26-02`
  from before v0.12.1 and a later one on `occ-sr-26-2` showed every gap as closed and opened
  again, so `--fail-on-regression` failed without a regression.
- **Commands read the `system-context.yaml` that `evidentia init` writes.** A key without a
  value keeps its default instead of failing validation.
- **A catalog imported under a former framework id stays in use.** After v0.12.1 renamed
  `occ-sr-26-02` to `occ-sr-26-2`, the bundled catalog took its place without a message.
- **The former model-risk cadence slug is recognized in every stored file.** The MCP tool
  `conmon_check_state` left the cadence out, and an alert that was already sent could be sent
  again. `conmon dedup-list` shows such an alert under the current slug, and `--slug` accepts
  either one.
- **`evidentia gap analyze` prints the reason when the OCSF library is missing.** The formats
  `ocsf` and `ocsf-detection` ended with a traceback, on every Python version. The exit code
  is still 1.
- **The MCP tool `collect_ocsf` says why it refuses a file.** A client read only "Error
  executing tool collect_ocsf" when the file was malformed or the library was missing. It now
  gets the collector's own message. A path outside `--allow-root` and a missing file keep the
  generic text.
- **Two statements in the documentation.** The OCSF page named an old version range for
  `py-ocsf-models`, and the warehouse page called the Snowflake driver pure Python, while it
  contains compiled code.
- **The version checks no longer go blind at 1.0.** The scan for stale versions and the guard
  against a version written into the console saw only 0.x numbers, so any 1.x number would have
  passed. The check of the pins between the packages read `1.0.0rc1` as `1.0.0`.
- **Every line of the release checklist is checked for broken links again.** An exemption tied
  to a line number had come to cover an unrelated line.
- **Collectors leave open what they cannot tell.** These checks passed or failed on an answer that
  did not settle the question, or overlooked one that did. A check without a clear answer is
  `UNKNOWN` now, and the run record names what is missing. Collect again to replace evidence from
  earlier versions.
  - GitHub: a refusal, such as the 404 for a token that may not look, counted as "Dependabot alerts
    are off" (`OSPS-VM-05.03`) or "code scanning is off" (`OSPS-VM-06.02`). The two checks now fail
    only when GitHub's message says so, and quote its reason otherwise. A proxy that answered with
    its sign-in page passed the second check.
  - Dependabot alerts: when the filters left out every alert, the run attested that the repository
    has none. A warning now gives the number of alerts for each state.
  - Google Workspace: a user record without one of the flags for suspended and archived accounts,
    admin roles and 2-Step Verification counted as a "no". The findings now count these accounts
    separately, the run is incomplete, and the 2-Step Verification checks pass or fail only when
    these accounts cannot change the result. Neither check passes while no active super admin is
    known. One login entry in an unexpected form ended the whole run. Such entries are counted now.
    The login finding closes only when the whole list was read and shows nothing suspicious, so it
    stays open when `--max-login-events` cut the list short.
  - Okta: a list entry that is no JSON object counted as an administrator, or ended the MFA check
    for all users. A list with such an entry now counts as not read.
  - Databricks: every cluster was reported as running an outdated runtime, because the collector
    looked for names that the API does not use. It now reads the release from the name and compares
    it with Databricks' lists of supported and ended releases, as they stood in December 2026. A
    runtime that is on neither list, or has no release in its name, gets the new finding "runtime
    not determined". Entries such as `20.x-lts` in `DATABRICKS_EXTRA_LTS_RUNTIMES` match real
    clusters now.
  - MySQL: the encryption-at-rest check knew only a keyring plugin that MySQL 8.4 no longer has. It
    now asks the server for any active keyring plugin or component, and fails when there is none.
    The login may need one more grant, see [`docs/sql-collectors.md`](docs/sql-collectors.md).
  - Oracle: the network encryption check failed when `V$PARAMETER` did not show
    `sqlnet.encryption_server`, which it normally does not. The result is `UNKNOWN` now, and a
    warning says where the setting is. The finding also named the wrong default. It is `ACCEPTED`,
    not `REJECTED`.
  - PostgreSQL 18: `log_connections` with only `receipt` or `setup_durations` passed the audit-log
    check, although the log then does not say who signed in. It fails now.
  - Drata: the collector did not know `impactLevel`, so a vendor with a `MAJOR` or `CRITICAL`
    inherent risk got no high-risk finding. It now reads that field, and asks Drata for the level
    names in `inherentRiskLevel` and `residualRiskLevel`. A warning counts the vendors without a
    level that can be read.
  - Drata and Vanta: a second warning counts the vendors with a level in only some of their
    ratings, and shows the others, such as `UNSCORED` or a level on your organization's own scale.
    A low rating used to hide them.
- **`collect drata` reads the vendor list to its last page.** The collector asked for an address
  and a way of paging that Drata does not document. It read only the first page and overlooked the
  cursor for the next one, so a run could call itself complete without the rest of the list. It now
  follows the cursor of `/public/v2/vendors` to the end, and when it has read fewer vendors than
  Drata reports, the run is incomplete. The token needs the permission `Vendors: List Vendors`.
  Collect again to replace evidence from earlier versions.
- **`SnowflakeCollector` logs in once per run.** Python code that calls `collect_v2()` without a
  `with` block logged in again for each part of the run. One wrong password meant six failed logins,
  and Snowflake locks a user after five in a row. Now one error in the run record names the parts
  that were not read. The command and the REST route logged in once already.
- **Vendor lists keep what was read before an error.** Vanta, Drata, BitSight and SecurityScorecard
  send their lists in pages. When a later page failed, the vendors before it were dropped, and a
  token that expired on the way ended the command without any output. The findings stay now, the run
  record says that the list is incomplete and why, and the command exits 4.
- **Nessus and Greenbone imports count an exact copy once.** An export can list the same entry
  twice. Both became findings, while an Assessment Result counts a copy once and so called the run
  incomplete. The copy is left out now, and a warning gives the number. Two entries that differ
  anywhere stay two findings: `entry_sha256` in `raw_data` is a hash of the whole entry, including
  the parts that the import does not read. In a Nessus file, the scan time and the other properties
  of the host are part of it. The id of a Greenbone result is not. Greenbone findings also have the
  result's own description there, as `result_description`. It says what was found on the host, and
  where.
- **A Nessus finding has the time of its own scan.** One file can hold two scans of a host, or two
  hosts with the same name. All their findings got the time of the last one.
- **Findings that share an id no longer break an OSCAL export.** A source can report two things
  under one id, for example two problems that one plugin found on one port. Two runs of one source
  give the same ids as well. The Assessment Result then had one uuid twice, which compliance-trestle
  rejects. Each of these findings now gets a uuid made from its content, which stays the same from
  run to run while the finding does. The new property `finding-id` (PROVISIONAL) holds the id that
  they share. A finding with an id of its own keeps it as its uuid.
- **The collect routes check every limit before they send anything.** A limit that makes no sense
  gets a 400 that names the field. In four routes a 0 turned into the default without a word, so
  a `score_threshold` of 0 for SecurityScorecard became 70, and text ended in a 500. `true` and
  1.9 both counted as 1, and `max_users: -1` was a 503 that blamed Okta.
  `inactive_threshold_days` ends at 100,000 for Okta and Google Workspace now. For Google
  Workspace, a number too large for a date ended in a 500 after the requests had been sent.
- **A Jira push over REST keeps to its limit.** A `max_issues` that was not a JSON integer, such
  as `"1"`, was ignored, and the push created an issue for every open gap. It is a 400 now, and
  nothing is sent to Jira.
- **`oscal verify` and `POST /api/oscal/verify` have an answer for content that Python cannot
  handle.** JSON that is nested too deeply or holds a number with more than 4,300 digits, and
  text with half of a surrogate pair, ended in a traceback or a 500. That was so for the document
  and for the envelope of a key signature. A document that cannot be read is now reported as
  such, over REST with a 400 `verification_failed`. An envelope that cannot be read fails its
  check, and a question mark stands for half of a pair.
- **More long requests no longer hold up the server.** The routes that analyze, list and compare
  gap reports, show a framework or one of its controls, import or remove a catalog, save or read
  evidence, check the monitoring cadences, run a collector or report its status, and talk to Jira,
  ServiceNow, Tableau or Power BI work in a thread now. The first load of the AI libraries does
  too. Before, every other request, the health check included, waited for a slow Okta or Jira, and
  the first page of the largest catalog, `au-ism`, held them up for 18 seconds. Requests that read
  a history of evidence, stored gap reports or a native catalog, and analyses, need several times
  the space of their files in memory. Those of one kind run one after the other, so that many at
  once do not need it all at once. Changes to imported catalogs and pushes to an outside system
  also wait for each other, because two pushes at once could create the same issue twice. If a
  new analysis replaces the report while a Jira push is running, the new report stays, and only
  the answer to the push lists the issue keys. Every thread that a process starts after
  `create_app()` gets a stack of at least 16 MB, except on Windows, because deeply nested JSON
  needs more than the 1 MB that a thread has in the container image. That is address space and
  not memory in use.
- **`POST /api/collectors/ocsf/collect` refuses JSON that is nested too deeply with a 400.** For a
  document behind a URL it was a 500 without a reason, and from Python 3.14 on for content in the
  request too.
- **A gap report that cannot be saved leaves the stored one intact.** The file was written in
  place, so a full disk left half a report.
- **The `system_name` in an Evidentia inventory file is read.** The reference page described the
  key, but the reader ignored it. `--system-name`, `evidentia.yaml` and the field of the request
  still come first.
- **`GET /api/llm-status` finds the model server that completions use.** It looked at
  `EVIDENTIA_LLM_API_BASE`, which no completion reads. Now `OLLAMA_API_BASE` and
  `HOSTED_VLLM_API_BASE` count, and `OPENAI_API_BASE` and `OPENAI_BASE_URL` when they hold a local
  address. Nothing reads `EVIDENTIA_LLM_API_BASE` any more, so the reference page drops it.
- **Listing AI systems no longer warns about a file of its own.** After a registration with an
  idempotency key, every listing called `_idempotency.json` malformed and wrote one of the stored
  keys into the log.
- **Retries no longer use a parameter that tenacity 9.2 deprecates.** The waits stay the same.
- **The stability contract matches the code.** [`docs/api-stability.md`](docs/api-stability.md)
  left out the commands `init`, `doctor`, `version` and `traceability`, the option
  `--rbac-tenant`, the variable `EVIDENTIA_API_AUTH_TOKEN_FILE` and the address prefixes
  `/api/version` and `/api/collect`. It listed the option `--health-score-weights`, which no
  release had. One row of its revision history now names the additions of this release.
- **The documentation says what a tenant separates.** With a policy file that has tenants, the
  tenant decides the role of a caller, not which records the role applies to: all tenants share
  the same stores. Only release cadence keeps the evidence of each tenant apart. The threat model
  said that the separation is enforced end to end. To keep the data of two organizations apart,
  run a server for each. `cross_tenant_admin_role: admin` grants nothing more than `deny`.
- **The release cadence guide says who may use its two API operations.** It said that they refuse
  every caller when the server has no policy file. In that case whoever has authenticated may use
  both. A policy file that the server cannot read stops it at start.
- **More statements about access and provenance are up to date.** Five older sections of the
  threat model and a note at the top of the capability matrix point to the access rule of this
  release. Four more documents no longer claim or promise SLSA Level 3.
- **The page on scanner imports describes the files that the collectors accept.** `gvm-cli` prints
  the whole answer of the server, and `evidentia collect greenbone` refuses that file.
  [The page](docs/vuln-scan-collectors.md) shows how to take the report out of it. The format of
  `source_finding_id` there includes the host name, and the collector guide links the cases in
  which a Nessus or Greenbone run is incomplete.
- **The ConMon guide lists all 12 bundled cadences.** Five were missing, and one had its former
  name. The ConMon pages use `--state-file` instead of the deprecated option.
- **Nine links to headings lead to them again**, on GitHub and on the site. They are in the
  roadmap and in four guides.
- **Two promises that were too large.** The MCP reference promised stable results, which the
  contract does not cover yet. The assurance case said that offline mode is on by default for the
  AI module, while the operator turns it on.
- **The console says what it could not check.** After a cadence check, the ConMon page names
  the cadences and records that were left out, and the cadence evidence panel names the records
  that could not be read. Both answers had this information, but the page showed only the
  counts and the verdict, which could read as an all-clear.
- **On Windows, two writers can start a new store at the same moment.** If one of them created
  the store's folder while the other was checking its own path, the check could refuse that
  path as outside the store, and the record was not saved. For evidence, the message said that
  the lineage ID "would escape store root". The check now asks Windows again. A path that
  really leads outside is refused as before.
- **The gap analysis action works on a clean runner.** It installed `evidentia-core`, which does
  not have the `evidentia` command, so it stopped with an error unless an earlier step had
  installed Evidentia. The documented versions `0.7.0` and `latest` did not work either. Use
  v0.14.0 or later of the action.
- **The action no longer passes a change that makes compliance worse.**
  - The first report of the main branch stayed the baseline for good, because a cache entry is
    never overwritten.
  - A comparison that crashed went unnoticed. A failure of the tool is always red now, and the
    message calls it one.
  - Runs that a review starts (`pull_request_review` and `pull_request_review_comment`) are
    compared like any other run for the pull request.
- **The action works for pull requests from forks and with a merge queue.** The token of a fork
  cannot write, so only the comment is left out there.
- **The guides for the action show workflows that work as they are copied.** They named a tag
  `@v0` that does not exist. The reference now also says that a tag or a commit SHA fixes the
  action and the Evidentia release, but not the packages that Evidentia needs, and how to fix
  those with a constraints file.
- **The Meridian sample is compared with the base commit.** Our own workflow compared every pull
  request with the oldest stored report, or with itself when there was none.
- **An annual or longer cadence could never pass without options.** It needs two observations and
  its window could hold only one, so the verdict was `insufficient` however well it was kept.
- **Signed MCP answers stopped after minutes.** The Sigstore signer kept the identity token it
  started with, and once that expired every answer went out with `"signature": null` and nothing
  in the log. The signer now gets a new token from the environment. A token passed as
  `identity_token=` is never replaced, because an ambient one could belong to another identity.
- **An empty signature no longer passes for one.** If a signer returns nothing or an empty value,
  `signature` is null and `signing_error` says why.
- **The guides on MCP signing were wrong in two places.** The signature covers the structured
  content of a result and not its text form. The server calls the signer factory for the first
  answer that it has to sign, not at startup. If the factory fails, the answer is withheld.
- **The Copy buttons of the starter files no longer fail without a word.** A browser gives a
  page that came over plain HTTP from another machine no access to the clipboard, and the
  buttons on the home page then did nothing. They now select the text, say why, and leave the
  copying to the keyboard. The same happens when the browser refuses the copy for another
  reason.
- **An incomplete collection no longer looks like a clean result in the console.** The Collect page
  says first whether the run read everything, then the reason, errors and warnings, and whether the
  collector was ever checked against the live service. The Nessus and Greenbone tabs give the
  reason too.
- **Four pages of the console show when an answer covers less than it seems to.** A SCAP import
  without evaluated outcomes, an OSCAL document that is `not_verified`, frameworks that the newer
  report of a comparison leaves out, and stored evidence that the health summary could not use are
  now stated at the top.
- **Downloads keep the bytes of the server.** The console wrote the Entra and Microsoft 365 result
  and the native bundle of a catalog again before it saved them, so the digest of the file differed
  from that of the answer.
- **Parts that need https say so.** A browser checks digests only on a page that came over https or
  from `localhost`. Over plain HTTP from another machine, the console reported the bundled catalogs
  `au-ism` and `cisa-scuba` as not found and refused valid SCAP files. It also sent a release poll
  whose answer it could not accept. These pages now give the reason and send nothing.
- **Explain and Risk Generate show their results again.** The console did not recognize the end of
  an event in the stream of the server and stopped with "Stream ended without a result".
- **The health poll no longer interrupts native catalog work.** It aborted imports and loads in
  progress and switched off finished downloads every 15 seconds.
- **The catalog page says what removing does.** The entry leaves the list and the files stay. The
  page said that the catalog is deleted permanently.
- **A link to the next page that cannot be read no longer ends in an unexpected error.** If BitSight
  sends one, the pages before it are kept and the run is marked as incomplete. For GitHub the
  error names the reason.
- **A redirect is no longer read as data.** The collectors for Okta, Vanta, Drata, BitSight,
  SecurityScorecard and Google Workspace took the JSON body of a redirect for the answer. It is
  an error now.
- **The Collect page shows why the server refused.** It prints the sentence of the refusal, which
  names the setting, and no longer the JSON around it.
- **The guard for private addresses looks at the right Snowflake host in China.** The driver
  connects to a `.cn` name there, and the guard checked the `.com` one.
- **The text of the SQLite route is correct.** It said that an unset `EVIDENTIA_SQLITE_SAFE_ROOT`
  means no limit. The route reads only files below the current folder then.
- **The gap analysis reads the status words of OSCAL and CISO Assistant correctly.**
  - `not-applicable` in an OSCAL component definition became `not_implemented`, so a control
    that does not apply showed up as a gap. A word that Evidentia did not know counted as
    implemented. It counts as `not_implemented` now, as in the other formats.
  - CISO Assistant keeps its answer in `result`, which was not read. If `result` is missing,
    null or empty, `status` counts. A requirement whose `ref_id` is null made the whole file
    unreadable. Its `urn` is the ID now.
  - A list field with nothing after its name is an empty list in an inventory of Evidentia. A
    value of a wrong type is still refused.
- **An inventory entry that is only similar to a control no longer replaces the exact one.** If
  several entries claimed one control, the last one counted, even if it only had a similar title
  and an earlier one named the control. An implemented entry could so hide that the control itself
  is not implemented. The entry with the ID of the control wins now. If several are equally
  certain, the lowest status counts, the description of the gap names the entries, and `gap
  analyze` prints a warning. The order of the entries no longer changes the report. The
  [inventory reference](docs/wiki/4-reference/inventory-and-system-context.md) has the rules, and
  it no longer says that an unknown status fails at load. `gap diff` can therefore show new gaps
  against a base report of an earlier release. Make that report again.
- **A YAML inventory with a value that cannot be read is refused with the line.** A value that does
  not fit its YAML tag, such as `!!bool maybe`, ended `gap analyze` in a traceback, and
  `!!int ""` was a 500 of `POST /api/gap/analyze`. The command now gives the line, also for a
  date that does not exist, and the route answers 400.
- **The MCP tools `gap_analyze` and `gap_analyze_sarif` say why they cannot read an inventory.** A
  client read only "Error executing tool". It now gets the name of the file and the first
  problem in it, or that there is no such file. The path on the server stays out of the answer,
  and so do the values that a parser quotes.
- **`POST /api/gap/analyze` no longer blames the inventory for a bug in its loader.** It answered
  such an error with a 400. That is a 500 now.
- **A stored record counts for a cadence only by its newest version.** If that version had lost
  its link, named another cadence or lay outside the window, an older one was still counted, in
  `conmon series`, `conmon check` and `conmon health`. So a correction that takes evidence back
  had no effect. If the newest version names no cadence any more, `left_out_slugs` lists the
  cadence that the older ones name. If it names another cadence, the record counts for that one,
  and the one before is not listed.
- **The ConMon commands name the file and the entry of a date that cannot be used.** An unquoted
  date that does not exist, such as `2026-02-30`, ended `conmon check` in a traceback. So did
  `9999-12-31` in `conmon check` and `conmon health`, because its next cycle is after the year
  9999. Either date made the MCP tool `conmon_check_state` fail as a whole. The commands now
  exit 1 with the file and the entry, and the tool checks the other entries and lists this one in
  `left_out_slugs`. `conmon watch` names both as well, and so does `conmon mark-completed` for a
  date that does not exist. `mark-completed` can still replace a date that is too late, and it
  suggests `conmon list` for an unknown cadence only.
- **`conmon ksi` refuses a status file that it cannot parse with exit code 2 in every case.** A
  file that is not UTF-8, a date that does not exist, a value that does not fit its YAML tag and
  a list where a name belongs ended in a traceback with exit code 1. An unquoted date that does
  not exist is refused in every field, with its line. In quotes it is text.
- **`poam calendar --window-days` decides what is due soon.** The number stood in the title and in
  the JSON, but the list always held the milestones of the next seven days.
- **A damaged manifest of imported catalogs no longer stops every catalog command.** One wrong
  field in its `frameworks.yaml` ended them in a traceback. The error now names the file and the
  first problem in it. A bundled framework that the file does not mention stays usable, with a
  warning. One that it does mention is refused, so that the bundled copy does not take the
  place of yours unnoticed. The REST API answers 503 with `catalog_manifest_invalid`, where it
  used to say "not found" or give a plain 500.
- **`evidentia catalog list` is faster.** It derived the ISM and SCuBA catalogs anew from the files
  of their publishers just to count the controls. It took 33 seconds on one Windows PC and takes
  4 there now. The table is the same. If one of these files or the converter has changed, the
  command loads the catalog as before.
- **`evidentia mcp cimd-migrate` keeps entries that it does not know.** Contacts, keys and other
  fields of a client that RFC 7591 defines were gone after the migration.
- **Two changes at the same time are both kept.** Routes and commands read a record, changed it and
  saved it without a lock, so one of two callers lost its change without notice. This covers POA&M
  items, vendors, models, metrics, workflows, retention records, AI systems and acquisitions, and
  the gap reports that a Jira push updates. `model edit` and `vendor edit` save nothing if somebody
  else changed the record while the editor was open, and keep the text. Two writers of one file
  also shared a temporary file, which could leave half of one in the other. Each write now has its
  own, and gap reports are replaced in one step like the other records.
- **A record exists once, however its ID is written.** The model, metric, workflow, challenge and
  retention stores, and the vendor store before v0.9.0, used the ID as it was typed for the name of
  the file, so `{ID}`, upper case or no hyphens made a second copy. A new file has the ID in lower
  case with hyphens. A file with another name is still found, listed once and updated where it is.
  If a record is in two files, the one that was saved last counts, and a damaged copy does not hide
  the good one.
- **A saved record keeps the access rights of its file.** On Linux and macOS a save put a new file
  in place that followed the umask, so a file that you had closed to others was open again. The new
  file now has the mode and the group of the one that it replaces.
- **An alert that failed on one channel is sent again.** `conmon watch` remembered an alert by
  cadence and state, so a mail that went out kept a failed webhook quiet for the whole window. Each
  channel is remembered on its own now, and `conmon dedup-list` and `GET /api/conmon/dedup-list` show
  it in `channel`. The table of the command is also readable in a narrow terminal. An entry of an
  earlier version counts for every channel until its window ends. The API also says how many entries
  it left out, in `unreadable_records`, and whether the file could be read, in `file_unreadable`. A
  damaged file no longer stops the alerts.
- **`evidence history` does not take an old version for the current one without a word.** If the
  newest file is damaged, the command and the API say that a version is missing. If no version can
  be read, the command says so and no longer "No versions found".
- **A failed call to the model provider is reported as what it is.** A rate limit, a timeout, a
  wrong key and a call that offline mode refused were all reported and recorded as an answer that
  did not fit (`validation_exhausted`), and the retry for network errors never ran. A rate limit,
  a timeout and a lost connection are now tried three times with a wait in between, and then raise
  `LLMUnavailableError` (`transient_after_retries`). Anything else raises `RiskGenerationFailed`
  or `ExplainGenerationFailed` (`unexpected`), and an `OfflineViolationError` reaches the caller.
  `LLMValidationError` now means only that the model gave no valid answer, so check code that
  catches it for the other cases.
- **The record of `eval risk-determinism` agrees with its verdict.** The run passes if the rate
  reaches `--fail-on-determinism-rate-below`, but `evidentia.ai.eval_completed` had the outcome
  `failure` as soon as one output was different. The event also has the new field
  `evidentia.determinism_threshold`, and `EvalHarness.run` has the parameter
  `determinism_threshold`.
- **A new workflow or challenge no longer replaces a stored one with the same ID.** The answer
  is a 409 (`already_exists`).
- **`evidentia.config.invalid` is emitted when `evidentia.yaml` cannot be read**, and it names
  the caller.
- **The server says that it cannot use its configuration file.** `GET /api/config` and
  `POST /api/doctor/check-air-gap` answered a missing file and a syntax error with a bare 500, and
  the second one a value of the wrong kind too. They now give the usual error object, and the
  server log names the file and the problem. The traceback of the air-gap check could hold the
  value of a `${VAR}` in that file. The new message does not.
- **`evidentia --config FILE` counts in three more commands.**
  - `doctor --check-air-gap` judged the `evidentia.yaml` that it found from the working directory
    and said nothing about it. A job could get a 0 while FILE named a hosted model.
  - `serve` read FILE and then ignored it. The settings page showed and overwrote the
    `evidentia.yaml` of the working directory, and the air-gap page judged it.
  - `eval risk-determinism` did not read any configuration, although its help said so. Without
    `--model` and `EVIDENTIA_LLM_MODEL` it asked the hosted default, also where the configuration
    names a local model.
- **Data on standard output arrives whole.** `collect convert` without `--output` broke long lines
  at the width of the terminal, so redirected output was not valid JSON, and the exit code was
  still 0. Other commands that print JSON, Markdown, CSV or HTML stopped in a Windows pipe at a
  character that its encoding does not have. `explain cache where` broke a long path in two.
- **Sentences for people no longer stand in the data.** `gap diff --format json
  --fail-on-regression` printed its closing sentence after the JSON, so the output did not parse
  in exactly the cases that the option is for. The sentence goes to standard error now. So do the
  note of `gap diff` about the reports it picked, the progress line and the note about a missing
  key of `explain control`, the note of `risk quantify --csv`, and the hint of
  `explain cache where`.
- **Names with brackets or colons are printed as they are.** Words in brackets were read as
  markup and could vanish, and a name such as `a:key:b` got an emoji in its middle.
- **A symbol that the terminal cannot show no longer stops a command.** In a Windows pipe with
  cp1252, an arrow or a check mark in a message ended some commands with a traceback, at times
  after the record was saved. So did a title in another script in `oscal verify`, whose exit code
  was then 1 and not 3. An escape is printed now.
- **`gap analyze --findings` names a file that it cannot use.** A file that is not valid JSON or
  not a list of findings ended in a traceback. The message now names the file, the entry and what
  is wrong with it, and the exit code is 1. `--vendor-inventory` and the input of
  `collect convert` get the same check.
- **`collect convert` says when its input is incomplete.** If the run record next to the findings
  says that something is missing, the command repeats the reasons on standard error. If the record
  is damaged or belongs to another run, it says that it is not known whether the findings are
  complete. The OCSF output and the exit code stay as they are.
- **CSV files have no empty line after every row on Windows.** This concerns the gap report, also
  from `POST /api/gap/export`, and `tprm concentration-report` and `tprm dd-questionnaire generate`.
- **`collect ocsf` prints its summary once.** It printed the tables twice.
- **Help texts and errors name the extra to install.** The terminal library took `[sigstore]` in
  `pip install 'evidentia-core[sigstore]'` for formatting and dropped it, so the command that the
  reader saw did not install what was missing. This concerned the help of `serve`, `gap analyze`,
  `eval risk-determinism` and `tprm dd-questionnaire generate`, the hints of `init` and `doctor`,
  and the errors of `serve`, `collect`, `integrations`, `tprm` and `traceability` when a library
  is not installed.
- **The commands on the pages exist.** The documentation showed commands and options that were
  planned once or have another name today, for example `evidentia oscal export`,
  `conmon watch --poll`, `doctor --check-sigstore` and `evidentia serve --offline`. Every
  `evidentia` command in the pages, the docstrings and the messages was compared with the command
  tree. The debug launches and tasks in `.vscode` start again too.
- **The Sigstore quickstart works from top to bottom.** It has a complete workflow for GitHub
  Actions and shows how to get a token on your own computer, also without a browser. The signer
  finds an identity by itself on GitHub Actions, Google Cloud, GitLab CI, Buildkite and CircleCI.
  The page and the help of `gap analyze` had counted AWS among them, but you need a token there.
  The example identities now name the owner as `Polycentric-Labs`, because the check is
  case-sensitive.
- **Three guides can be followed to the end.** The first quickstart called `trestle validate` with
  a type that trestle does not know. The federal walkthrough ran `ai-gov set-practice` without the
  high-impact determination that it needs. The BI guide read the key of a report from an answer
  that has none; `GET /api/gap/reports` lists it.
- **The README names extras that exist.** One install line asked for `ai`, `api` and `collectors`.
  The package has none of them and pip only prints a warning, so the REST API and the drivers of
  the collectors were missing afterwards. The line is now
  `pip install 'evidentia[gui,mcp]' 'evidentia-collectors[all]'`.
- **Old totals are corrected.** Several pages, `CITATION.cff` and the label of the container image
  still gave between 82 and 97 catalogs, and some pages counted six packages. There are 107
  catalogs and eight packages.
- **The architecture page shows the way of the evidence.** `gap analyze` compares the control
  inventory with the catalogs. Findings do not change that comparison; they are embedded in the
  OSCAL document. The page on Databricks and Snowflake now shows the Python call that writes the
  known blind spots of a collector into that document, because no command does it.
- **The pages on the calibration corpus say what it can test.** Its 195 entries are claims with
  sources and a label. They test the faithfulness score and not a model. The tuning command in
  the README of the corpus now runs, and DFAH is written out as in its paper:
  Determinism-Faithfulness Assurance Harness.
- **The pages say where the stores are.** By default, `%LOCALAPPDATA%\Evidentia` holds all of
  them on Windows. Two pages and five docstrings said `%APPDATA%`, so whoever looked there before
  a backup or a cleanup found nothing. Eight of the twelve stores are in the subfolder
  `evidentia`; those for challenges, metrics, workflows and retention metadata lie beside it. The
  page on vendor risk named a function that does not exist. It now gives the folder on Windows,
  macOS and Linux.
- **The pages name the one collector option that takes a secret.** Several of them said that no
  collector accepts a secret on the command line, but `collect github` has `--token`. A value
  given there shows in the process list, so prefer the variable `GITHUB_TOKEN`.
- **Two errors point to something that exists.** When no row of a SIG questionnaire matches, the
  error names `evidentia --verbose` and no longer an option that was never there. The signer for
  MCP results names `evidentia-core[sigstore]` and the guide on signing.
- **The page on the image build describes the build of today.** Since v0.10.16 the image is made
  from the wheels of the same run, before anything is published. `docs/dockerfile-pinning.md`
  still presented the build of v0.8.4.
- **The notes of a published Release can be corrected.** GitHub locks the tag and the files, but
  not the title and the notes. Several pages called the notes immutable. The rollback runbook now
  has the commands for a correction.
- **Three links to files that had moved.** The badge for the code of conduct in the README and
  the links to the contributing guide and the end-of-life page in the wiki work again.
- **A patch of an older version line leaves `latest` alone.** After 1.0, an older minor version
  can get a patch when a newer release is already out. The release workflow would have moved the
  `latest` container tag and GitHub's mark for the latest release back to the older version. Both
  now stay at the newest release. Step 2.B of `docs/release-checklist.md` describes such a patch.
- **The console's npm lock names the version of its release.** In ten of the fourteen tags from
  v0.10.14 to v0.13.3, `packages/evidentia-ui/package-lock.json` named an older version than the
  packages. `scripts/bump_version.py` now moves it, and `scripts/check_version_consistency.py`
  compares it.
- **Checks that could not look, or did not compare, no longer pass.** The secret check of the
  pre-push hook blocks the push when `grep` fails on a file. `scripts/check_docs_health.py` fails
  when it cannot evaluate the release list of the README. The container workflow compares the
  whole version when it waits for PyPI and when it tests the built image; before, that test
  compared nothing. The smoke test after publication skips a manual run of the release workflow,
  because such a run publishes nothing.
- **A name can no longer break the starter files or change a setting in them.** The setup wizard and
  `evidentia init` put a name between two quote marks as it was. A quote mark in it, or a
  backslash at its end, made the file unreadable, and a line break could add a setting. A list
  entry such as `yes` became true. Files with ordinary names are the same as before.
- **Every audit record of a refused request names the caller.** When a policy file refused a read at
  the API, the record of the refusal had no name in it.
- **A completion date without a next cycle is refused with its reason.** A date near the end of the
  calendar gave a 500 at `POST /api/conmon/next` and `/api/conmon/health` and a traceback in
  `evidentia conmon next`. The API answers 422 for dates outside 1970 to 9000, the command exits 2,
  and the MCP tools `conmon_next_due` and `conmon_health` give the reason.
- **A damaged ConMon state file no longer shows its folder to API clients.**
  `POST /api/conmon/mark-completed` blamed `slug` for it with a 400 that had the full path. It
  answers 503 with `error: feature_unavailable` and names only the file. The log of the server has
  the path.
- **The page of a release with many changes is no longer cut off.** GitHub takes at most 125,000
  characters, and the rest was dropped without a word, the Security section and the commands that
  verify the release included. Such a page now has the introduction, the headline of each entry
  and the whole Security section, with a link to the full changelog.
- **The weekly mutation run tests mutants.** mutmut had crashed at its start since v0.8.2, and the
  workflow hid that, so 34 green runs had tested nothing. The job now prints how many mutants it
  tested, and fails on a crash and when that number is zero. The first result for the two modules
  that it covers is a score of 66.8 percent. [`docs/mutation-testing.md`](docs/mutation-testing.md)
  has the numbers and the commands, and no longer describes a baseline that never existed.
- **Requirements that vary by class were missing text.** `fedramp-frr-2026` dropped the lists
  and notes that upstream records only per class. `IEC-CSO-IIR` and `IEC-CSO-OIR` ended in
  "for each item:" with nothing after it, `SDR-CSX-KMT` lacked its Class B and Class C lists,
  and `CDS-CSO-AVR` lacked its notes. The guidance now carries the statement, list and note
  for each group of classes. Rules that upstream limits to some classes, such as
  `FRC-CLA-ASF` for Class A, also no longer claim to apply to all FedRAMP authorizations. The
  catalog still leaves out control lists, impact ratings and deadlines, so `FRC-CSF-BSL`,
  `IVV-CSF-AIA`, `VER-EVA-EPA` and `VDR-TFR-PVR` end in a colon as before. It also leaves out
  examples and the artifacts a rule asks for.
- **Rules with more than one note were missing all of them.** Upstream keeps a single note in
  one field and two or more in another, and the generator read only the first. The guidance in
  `fedramp-frr-2026` now shows the notes of all 28 such rules, for example what `VER-EVA-EIR`
  counts as internet-reachable. It also shows the warnings on `AFC-CSO-INB`, `IEC-CSO-AIR` and
  `VDR-CSO-DET`.
- **`conmon ksi` no longer calls every missing indicator a recommendation.** The coverage hint
  and the help text cited `FRC-CSX-MAS`, a SHOULD about how much of an offering the indicators
  cover. Whether FedRAMP requires an indicator depends on the certification class. The hint
  now says so and names the command that shows an indicator's force for each class.
- **The FedRAMP drift sentinel names every generator to re-run.** Its finding for a rules
  release pointed only at the KSI generator, although the requirements catalog comes from the
  same dataset. The re-sync procedure next to the vendored schemas had the same gap.
- **The wheel check in the Release body and on three pages works.** `pypi-attestations` takes
  a file name such as `pypi:evidentia-0.13.3-py3-none-any.whl` and compares the repository
  name case-sensitively. The old commands passed a requirement, a lower-case owner or the
  output of `pip download`. The Release pages up to v0.13.3 still show the old command.
- **The fuzz build no longer breaks when a dependency drops Python 3.11.** pip applied
  `--ignore-requires-python` to every dependency and picked an rpds-py release that has no
  wheel for 3.11. The build now uses that flag for our own packages only, and it names any
  direct requirement that has no release left for 3.11.
- **The keyword sweep in the commit hook blocks the commit when it cannot scan a file.** A
  failed `grep` used to count as "no match". The refusal text also ran the command that it
  mentions, because its heredoc was not quoted.
- **Claims without public evidence are corrected or gone.** The documents said SLSA Level 3;
  GitHub documents Build Level 2 for its artifact attestations. A SOC 2 examination "in
  progress", a percentage for the OSPS Baseline and a list of control mappings are struck.
  `docs/OSPS-CONFORMANCE.md` says that it is a self-assessment.
- **Counts that had fallen behind.** The positioning page, the integration survey and the
  marketplace README named 13 or 14 MCP tools and 15 collectors. There are 15 tools and 19
  collectors, and the positioning page now describes all 19.
- **Instructions that led nowhere.** Questions go to GitHub issues, because Discussions are
  disabled. The v1.0 review protocol named two commands that do not exist. The ConMon runbook
  called `evidentia conmon watch` future work, although it has shipped since v0.9.3. Six wiki
  links to the OSPS self-assessment and four entries in the index of
  `docs/positioning-and-value.md` work again.

### Security

- **The API refuses callers from the network unless they send the token, and only
  authenticated callers are admins by default (CWE-306, CWE-1188).** Through v0.13.3 the
  published container served the REST API on every interface, authentication was optional, and
  without a policy file every caller was an admin. Anybody who could reach the port could read
  and change the data.
  Now the server decides for each request who is calling, whatever address it is bound to, so
  the rule is the same under `evidentia serve`, uvicorn, gunicorn and in the container:
  - **With a token** (`--auth-token-file` or `EVIDENTIA_API_AUTH_TOKEN_FILE`), every `/api/*`
    route except the open ones below needs `Authorization: Bearer <token>`, also from the same
    machine. The token holder is an admin unless a policy file says otherwise.
  - **Without a token**, only a program or browser on the server's own machine gets in. It is
    an `editor`, which reads and writes but cannot delete records or save the settings, or has
    the policy file's `default_role` if there is one. The peer address and the `Host` header
    must both be loopback. A forwarding header, HTTP/1.0, a foreign `Origin` or the browser's
    mark for a cross-site request rules a caller out. That stops DNS rebinding and requests from
    other web sites, and it recognizes a proxy by the traces it leaves. A forged
    `X-Forwarded-For` does not help a caller, not even with `EVIDENTIA_TRUST_PROXY_HEADERS=1`.
  - **Everybody else gets a 401.** Open to all are only `/api/health`, `/api/version`,
    `/api/openapi.json`, `/api/docs`, `/api/redoc` and the static files of the console. The
    server log now gives the reason for each 401. The answer gives one only while a token is
    configured, as it did before.

  **What the server cannot see:** a proxy on the same machine that adds no forwarding header,
  sets `Host` to a loopback name and speaks HTTP/1.1 looks like a local program. nginx 1.29.7
  and later do exactly that with a bare `proxy_pass http://127.0.0.1:8000;`. A proxy that passes
  on the client's `Host` and a plain TCP forwarder, such as HAProxy in TCP mode, `socat` or an
  nginx `stream` block, have the same effect, because the client can write `Host: localhost`.
  A server behind any of them needs a token or `--loopback-role deny`. With a policy file, its
  `default_role` takes the place of the loopback role.

  **Migration**

  - **You run the container.** A request through a published port needs a token now, also from
    the same computer. Create one and mount it:

    ```bash
    (umask 077 && openssl rand -base64 32 > evidentia-token)

    docker run --rm -p 127.0.0.1:8000:8000 \
        -v "$PWD/evidentia-token:/run/evidentia/token:ro" \
        -e EVIDENTIA_API_AUTH_TOKEN_FILE=/run/evidentia/token \
        -e EVIDENTIA_API_OFFLINE=1 \
        ghcr.io/polycentric-labs/evidentia
    ```

    On Linux, let gid 65532 read the file (`sudo chgrp 65532 evidentia-token` and
    `chmod 640 evidentia-token`). It must not be a symbolic link. Leave out
    `EVIDENTIA_API_OFFLINE=1` if you run collectors. Scripts then send
    `Authorization: Bearer <token>`. The console asks for the token, which is enough for you alone
    or for a small team that shares it. For several people put a proxy in front that adds it, as
    in the next point. If you are the only user of a Linux computer, you need neither, because its
    own browser gets in like this:

    ```bash
    docker run --rm --network host ghcr.io/polycentric-labs/evidentia \
        serve --host 127.0.0.1
    ```

  - **You run `evidentia serve` behind a proxy.** Start it with `--auth-token-file` and let the
    proxy sign people in and add the token. "Several people behind nginx" in
    `docs/air-gapped.md` has a complete configuration, tested with nginx 1.28 and 1.31. If you
    copied the example that stood there before, replace it: its `auth_request` named a location
    that the example did not define, so nginx let everybody in. Until the token is in place,
    start the server with `--loopback-role deny`. A policy file overrides that flag. If you have
    one, its `default_role` must be `deny` or missing.
  - **Your policy file has no `default_role`.** Add `default_role: admin` (in a multi-tenant
    file, to each tenant) to keep the old behavior. Better, list who needs a role: the API token
    signs in as `local-operator`, and the CLI takes its name from `--rbac-identity` or
    `EVIDENTIA_RBAC_IDENTITY`. A CLI call without a name gets `default_role`. A command that the
    policy file denies exits with code 77, so give scheduled jobs a name and a role too.
  - **Your policy file has tenants but no `default_tenant`.** The API token and a caller without
    a name belong to no tenant. The API now refuses both, and no `default_role` changes that.
    Through v0.13.3 they could read nearly everything, but not write or delete. To let the token
    read again, set `default_tenant` to one of your tenants and list `local-operator` there as a
    `reader`. A caller without a name then gets the `default_role` of that tenant, so do not set
    it to `admin` for the token's sake.
  - **Your own application wraps `create_app()` in a login.** While no token is configured, the
    API lets a caller from the network in only if your middleware has written a name to
    `request.state.identity`. Without a policy file, whoever has a name is an `admin`. Pass
    `create_app(loopback_role="deny")`, so that a caller without a name is refused on the
    server's own machine too. A policy file overrides that role, and its `default_role` then
    decides about such a caller. So leave `default_role` out or set it to `deny`, and list
    everybody who may read. Refuse names that contain `@@`, unless your own code adds the
    tenant: with a multi-tenant policy file, the part after `@@` picks one. "A login of your
    own" in `docs/wiki/3-concepts/rbac-and-multi-tenancy.md` has an example and its limits.
  - **You work alone with `evidentia serve`.** Nothing to do for reading and writing. To delete
    records or save the settings, start it with `evidentia serve --loopback-role admin`.
- **A caller that the policy file denies can no longer read data through the API (CWE-862).**
  In v0.13.3, three of the 51 `GET` operations behind the token checked the role of whoever
  sent it. The other 48, the vendors and the POA&M items among them, answered even a token
  holder with the role `deny`. Now every route that touches data asks the policy file first. A
  client that is meant to read, such as a dashboard with the token, needs at least `reader`.
- **A token file counts even if the server runs no startup code.** `uvicorn --lifespan off` and
  an application that mounts this one skip that code. In that case v0.13.3 ignored
  `EVIDENTIA_API_AUTH_TOKEN_FILE` without a word and let everybody in without the token. Now the
  server reads the file at the first request for data. If it cannot, it refuses every such
  request and logs why.
- **`oscal verify` no longer passes a document with damaged, removed or hidden evidence.** When
  the content of one record could not be read, or had been taken out, an intact record next to
  it was enough for PASS. Rewritten evidence went unchecked when another top-level key with a
  `back-matter` stood in front of the OSCAL model. All three are failed checks now (exit code
  3). A signature covers the whole file, so a document that was changed after it was signed
  failed before, too. Run the check again on documents that you accepted on their digests
  alone.
- **Text in a document cannot forge the output of `oscal verify`.** An evidence title with a
  line break, markup or a terminal code could add a result line of its own or stop the command.
  Such text is printed as plain characters now.
- **The Snowflake collector refuses version 5 and later of its driver.** From version 5 on,
  `snowflake-connector-python` looks up the Snowflake host in compiled code, where Evidentia's
  protection against DNS rebinding cannot reach it. The `[snowflake]` extra keeps such a
  version out, but nothing checked one that another package had installed, and the collector
  connected with it. It now reads the installed version before it imports the driver, on every
  Python version.
- **Links could hide a way out of a permitted folder (CWE-22, CWE-59).** Evidentia checked the
  path that Python had resolved. On Linux and macOS, Python gives up without a word when a path
  gets longer than the system allows, and Python 3.12 also at a link that leads back to itself.
  The rest of the path then stays as it is. If a link in it led out of the folder, Evidentia
  opened the file outside. Such links had to be in the folder already, as in a cloned repository
  that serves as the working folder of `evidentia serve` or as the `--allow-root` of the MCP
  server. A path is now refused as long as a link is left in it below the permitted folder. The
  lookup of imported catalogs uses the same check. On Linux, two kinds of paths ended in an
  error 500. An address with a NUL character, such as `/%00`, now gets the start page of the
  console like any other unknown address. Half of a surrogate pair, which JSON can carry, gets
  a 400 from `POST /api/gap/analyze` in `inventory_path`.
- **The GitHub collectors and their client accept only repository names that GitHub allows
  (CWE-918).** With `owner/x/../../../user` as the repository, the collector asked the GitHub API
  for `/user` with the token of the server. The host could not be changed, and the findings did
  not repeat such an answer, but a caller of `POST /api/collectors/github/collect` could try out
  addresses that way. With `owner/repo/../other`, the findings about one repository were filed
  under the name of another. Now no request goes out, the REST route answers 400 `missing_field`,
  and `evidentia collect github` ends with 1. `GitHubClient.get_contents()` escapes the path of
  the file and refuses `..` in it.
- **The release image is signed with cosign 2.6.6.** It fixes GHSA-m887-h3mp-ww97 and
  GHSA-vv3j-mww7-7h5p, both flaws in verifying old-format attestations, not in signing.
- **`oscal verify` refuses a document that programs can read in two ways.** JSON readers keep one
  of two equal names in an object, and not all of them keep the same one. Digests and key
  signatures are computed from the parsed document. So both still fitted after somebody added a
  second value to a signed file, and a program that keeps the other value showed evidence that
  nobody had checked. A document that repeats a name in an object, or holds two OSCAL models, is
  now `not_verified` with exit code 1. The library function `sign_oscal_file()` does not sign one
  that repeats a name. GPG and Sigstore signatures cover the bytes of the file and were not
  affected. Run the check again on documents that you accepted on their digests or on a key
  signature alone.
- **A 401 quotes no part of the `Authorization` header.** If a client left out `Bearer` and its
  token had a space in it, the answer repeated the first part of the token as the name of an
  unknown scheme. The reason in the server log does not quote it either.
- **The console's build uses js-yaml 4.3.3** (GHSA-2xrw-5p2q-h55j, high). Earlier releases need
  far too much time for some documents. Evidentia uses the parser only while it builds the
  console, not in the console itself.
- **The action pastes no input into a shell script any more.** A `$`, a quote or a space in an
  input stays part of the value.
- **The action refuses a workspace that does not hold the pull request.** With
  `ref: ${{ github.head_ref }}` in the checkout step, a fork could name its branch like one of
  yours, and that branch would be checked instead of the change. Leave `ref` out. The action also
  refuses `pull_request_target`.
- **A checkout of a fork does not decide what a pull request is compared with.** The action finds
  the base commit through the commit in which GitHub has merged the pull request, and never through
  a branch of the checkout. If the checkout step has a `ref` and the job cannot fetch that commit,
  the check is red. The reference names what the action cannot prevent: a report that a pull request
  puts into its own part of the cache, and a base branch that the author changes after the check.
- **Dependabot updates the actions that the gap analysis action uses.** It did not look into that
  folder, and the pins there had fallen two or three major versions behind.
- **The write check sees rights that it used to miss.** On PostgreSQL these include ownership of a
  table or materialized view, `REPLICATION`, `ADMIN OPTION` on a role, and `ALTER SYSTEM` on a
  parameter, which can switch off the logging that the same collector assesses. On MySQL and
  MariaDB they include administrative rights such as `ROLE_ADMIN` and `SYSTEM_VARIABLES_ADMIN`.
  On SQL Server a role membership that the server answers with `NULL` no longer passes as "no".
  Run `collect sql` again for logins that had no finding.
- **The console runs no inline scripts.** Its content security policy allowed `'unsafe-inline'`, so
  an injected script could have read the token. `/api/docs` and `/api/redoc` have a policy of their
  own, which allows their viewer from its CDN and one script by its hash.
- **A caller could have the server send its own credential to any host (CWE-918, CWE-522).** A
  REST request can name the system to collect from, and the server signs in there with its own
  credential. Up to v0.13.3 nothing limited that host. A caller with the `read` role could name a
  host of its own and obtain the server's API token for that integration. A server without a token
  and a policy file gave that role to every caller, and before v0.13.0 these routes asked for no
  role at all. The guard for private addresses did not help: such a host is public, and the same
  request could switch the guard off.

  | Versions | Field of the request | What went to the host |
  |---|---|---|
  | v0.7.7 to v0.13.3 | Okta `org_url` | The API token |
  | v0.7.7 to v0.13.3 | `connection_uri` of PostgreSQL, MySQL, SQL Server and Oracle | A login with the password of the server |
  | v0.7.8 to v0.13.3 | Databricks `workspace_url` | The token, or the login that the SDK finds |
  | v0.7.8 to v0.13.3 | Tableau `server_url` | The access token. Since v0.13.0 this route needs the `write` role; before that it asked for none |
  | v0.7.9 to v0.13.3 | Vanta, Drata, BitSight and SecurityScorecard `base_url` | The API token |
  | v0.10.10 to v0.13.3 | GitHub `base_url` | The API token |
  | v0.13.0 to v0.13.3 | Google Workspace `base_url` | The access token |

  Before v0.13.0 a request could also name the environment variable that holds the credential, so
  the value of any variable could go to that host. From v0.7.8 on, a Snowflake request could name
  any key file that the server can read.

  Now the operator decides, and nothing in a request can add a host:
  - Each integration accepts the documented hosts of its vendor and the entries of
    `EVIDENTIA_COLLECTOR_ALLOWED_HOSTS`. A database, Tableau Server and GitHub Enterprise always
    need an entry, and so does an `org_url` of Okta with a path. An OCSF feed gets no credential,
    so it may be on any public host over HTTPS and needs an entry only for a private address.
  - A refusal is a 403 with the error `not_allowed_by_operator`. It names the setting and shows
    an example. An address that two programs could read differently is a 400 `invalid_field`, and
    so is `http://` for Okta or Tableau. The check comes before the server looks for the
    credential, so a 503 `credentials_missing` can turn into one of them.
  - `"block_private_ips": false` works only for a host with an entry of the operator.
  - A key or certificate file has to be in the folder that `EVIDENTIA_COLLECTOR_KEY_DIR` names,
    and `profile` of the AWS route in `EVIDENTIA_COLLECTOR_ALLOWED_AWS_PROFILES`.
  - No credential follows a redirect or a link to another host, port or scheme. The Snowflake
    driver is the exception, because it follows redirects by itself.

  The command line has no such list, because the person who types the host also owns the
  credential.

  **Migration**

  1. Collect the hosts that your API calls and console users send. They are in the fields
     `base_url`, `org_url`, `workspace_url`, `account`, `server_url`, `connection_uri` and `url`.
  2. Add an entry for each host that is not a documented one of the vendor, and restart the server:

     ```bash
     export EVIDENTIA_COLLECTOR_ALLOWED_HOSTS="github=github.example.com,tableau=tableau.example.com,postgres=db.example.com,mysql=db.example.com:3307"
     ```

     [The guide](docs/wiki/2-guides/run-collectors.md#which-hosts-the-server-may-contact) has the
     defaults and one example per integration.
  3. If requests name a key file or an AWS profile, set the two variables above.
  4. If people whom you would not give those credentials could use the API of an affected version,
     replace the credentials.
- **The name of a model could send the key of the provider elsewhere.** LiteLLM, which calls the
  providers, reads an address out of some model names. In v0.4.0-alpha.1 to v0.13.3 the `model` of
  `POST /api/explain/...` and `POST /api/risk/generate` could lead the server's key for Hugging
  Face to a host that the caller chose. Since v0.13.0 both routes ask for the `write` role; before
  that they asked for none. A request can now choose a model only by a plain name, such as
  `gpt-4o` or `ollama/llama3.1:8b`. Any other name gets the 403 `not_allowed_by_operator`, unless
  the operator has set exactly that name with `EVIDENTIA_LLM_MODEL` or in `evidentia.yaml`.
- **Webhook alerts are checked at every delivery (CWE-918).** The daemon checked the address of
  the receiver once, at its start. It then followed redirects, also from `https://` to `http://`,
  and resolved the name again for every alert, so an alert could end up at a private address. Now
  each delivery checks the address and connects to the one that it checked, without a proxy. It
  follows no redirect, so give the final URL of the receiver. In offline mode, alerts by webhook
  and by mail to a host outside [the list](docs/air-gapped.md#what---offline-guards) are refused.
- **`X-Forwarded-For` counts only from a proxy that you named (CWE-348).** With
  `EVIDENTIA_TRUST_PROXY_HEADERS=1` the server believed that header from everybody. A caller could
  write a new address into each request, so the rate limit never applied and the access log named
  the wrong address. **Migration:** list your proxies in `EVIDENTIA_TRUSTED_PROXIES`, for example
  `10.0.0.5,192.0.2.0/24`. The old switch without that list trusts a proxy on the same machine
  only, and prints a warning.
- **A page of another site can no longer change data through a proxy that adds the token
  (CWE-352).** A request that carries a credential and changes something gets a 403 with the error
  `cross_origin_refused` if the browser says that it comes from another site. An origin in
  `create_app(cors_origins=...)` is allowed. A program that is no browser sends neither `Origin`
  nor `Sec-Fetch-Site` and is not affected.
- **A caller can no longer write the history of a workflow.** `POST /api/governance/workflows`
  took the status of each step and the history from the request, so any caller could store
  approvals that never happened, under any name. Evidentia now sets status, history and times.
  Whoever signed in to the API under a name of their own is the initiator, actor or challenger,
  and a request that names somebody else gets a 403 (`actor_mismatch`). A command with a
  configured identity exits 2 in that case. Any other name is kept as a claim.
- **A name or a note can no longer forge a line in the workflow log.** The Markdown log put
  text in as it came, so a line break and two asterisks could add a line such as
  "Status: approved". Text from a caller now stays on its line, and its Markdown characters are
  escaped. This covers stored workflows from earlier releases, too.
- **The logs no longer hold what a model answered.** When a model gave no valid answer,
  `evidentia.ai.risk_failed` and `evidentia.ai.explain_failed` recorded the whole text of the
  error, which can quote every answer in full, and the server wrote the same text with a traceback
  to its log. The events now have the class of the error, the kind of failure and the number of
  attempts, and the line in the server log has the class only. Check who can read logs from earlier
  releases.
- **Text from outside cannot control the terminal (CWE-150).** The commands printed names from
  files, errors of servers and values of options as they came, so such a text could change colors,
  add a link, send terminal codes or start a line of its own. Terminal codes, line breaks and
  characters that change the reading direction are now shown as spaces, and markup is shown as
  text. An error with several lines keeps them, and each line after the first begins with `|`.
  A catalog text and an explanation keep their lines inside a frame. The question before a
  deletion is covered too, where a stored name could add a line to the question. All of this holds
  for every command except `evidentia mcp`.
- **On Windows, a request can no longer make the server sign in to a host of its choice.** Windows
  signs in to the host of a network share as soon as a program asks about a path there, and
  Evidentia asked before it compared the path with the permitted folder. The page route of the
  console did so with the address of the request, which needs no sign-in, so a foreign web page
  could cause it too. `inventory_path` and `context_path` in the REST API and the file arguments
  of the MCP tools with `--allow-root` did the same. Such a path is now refused before the system
  sees it. If the permitted folder lies on a share, a path has to start with its name, and a link
  from another folder of the share no longer counts. Starlette had the same fault for the files
  below `/assets` (CVE-2026-48818), so Evidentia needs version 1.3.1 or later of it now. All
  earlier releases with the console are affected on Windows. If you cannot update yet, block
  outgoing file sharing (ports 139 and 445) on that computer and stop its WebClient service,
  which reaches shares over HTTP.
- **Versions of five dependencies with published security holes are no longer accepted.** The lower
  limits had stood still, so an older environment could keep such a version when Evidentia was
  updated. The gravest hole is in the Snowflake driver: it lets somebody on the network path pass
  for Snowflake (CVE-2026-15925). The lower limits are now `snowflake-connector-python` 4.8.1,
  `cryptography` 50.0.0, `PyMySQL` 1.1.1, `python-multipart` 0.0.31 and `azure-identity` 1.16.1.
  A new installation already got later ones. The Snowflake collector also refuses an older driver
  that is still installed, and says why.
- **The container image takes new base images and two stricter lower limits.** Both bases are those
  of 2026-12-27. The signatures of the hardened runtime image pass the strict check, its
  provenance included. The list of Python packages asks for `urllib3` 2.8.0 or later
  (GHSA-8988-9cw3-xx77 and GHSA-vxq7-64xx-v4gw, both high, and GHSA-gh4c-6fx4-qh6g) and for
  `filelock` 4.4.2 or later, past three advisories of low severity that only its own repository
  lists.
- **The container image no longer has `pip` in the environment of Evidentia.** Evidentia does not run
  it, and it brought its own copies of `urllib3`, `msgpack` and `setuptools`, with published holes
  that no update of ours could close. If you build an image on top of ours, install with
  `/usr/bin/python -m pip --python /opt/venv/bin/python install`.
- **The weekly rescan of the container image sees the operating system again.** Since v0.13.3 the
  hardened base image gives its system a name that the scanner does not know. The scanner then left
  out all 82 system packages without an error, and the job stayed green. The image of v0.13.3 has 23
  advisories with a fix, in `openssl` and `glibc`. The image of this release has none of them. The
  job now tells the scanner that the packages are Debian's, says how many packages it examined, and
  fails when none of them belongs to the system.
- **All 38 open dependency alerts are cleared.** They concern the workspace lock, the
  console's build tools and the committed container preview. The weekly rescan of the
  published v0.13.3 packages and image was green through 2026-12-21.
  - orjson has three advisories and no fixed release: GHSA-x24x-6cph-g679 (critical),
    GHSA-8w9h-qcf8-jg86 (high) and GHSA-xx49-6mph-j9xm (medium). Only compliance-trestle, a
    test dependency, brought it in. Its maintainers have removed orjson since their 5.2.2
    release, so the workspace lock builds that upstream commit, fixed by commit and
    SHA-256, until a release carries the change. No published Evidentia package depends on
    either one.
  - transformers moves to 5.25.0 (GHSA-p9cj-vqc4-6qf6, high).
  - In the console's build tools, vite moves past GHSA-p4f5-76q4-ffq7 (critical) and minimatch
    past GHSA-3924-r96c-gp9w; es-toolkit (GHSA-mc5p-3gj7-h877, high) is gone. parse5 and
    semver also move past advisories that osv-scanner reported and Dependabot had not.
  - The committed container pins take filelock 4.4.2 (30 alerts) and litellm 1.114.3
    (GHSA-237m-2qxv-ww7c, high).
- **The published container check verifies the signature again.** With cosign 2.6.3 to 2.6.6
  and 3.0.2 to 3.1.5, our `cosign verify` command checked only the build provenance and still
  reported success (GHSA-8984-84r5-8mvx); cosign 3.1.6 rejects it. The new command needs
  cosign 3.1.6 or newer and works for every image at `ghcr.io/polycentric-labs/evidentia`,
  v0.9.1 to v0.13.3. The documentation, the Release body and the weekly recipe check now ask
  for the type `cosign container image signature`; the weekly check had only counted payloads
  since July 18, 2026. Anyone who ran the old command was still protected, because the
  provenance is signed by the same release workflow for the same digest.
- **The workflows no longer use uv 0.12.12.** That version falls under GHSA-hq85-5cpj-mr62
  (high, a compromised certificate authority in the list that uv bundles),
  GHSA-2cv4-cqwr-gwf7 (medium, a wheel could write outside the environment on Windows) and
  GHSA-vjvj-3m3f-fgmm (low, a crafted ZIP file could unpack differently in uv and pip).
- **The CodeQL action is past GHSA-r4rr-x8p7-qv2x** (high, fixed in 4.39.7). Tokens given to two
  of its inputs could reach later steps or the Actions cache. No workflow here has used either
  input.

## [0.13.3] - 2026-12-01

**Theme**: *Third day-N rebuild: the dependency sweep and cosign 2.6.5.* A rebuild patch in the v0.12.1 pattern. The weekly rescan of the published v0.13.2
image fails on advisories published after it was built, and the base-freshness sentinel
reports that the pinned runtime base digest has drifted (issue 411); this release refreshes
both bases. Since v0.13.2 the locked
closure has moved past advisories in filelock, oauthlib, dnspython, pyasn1, graphql-core,
opentelemetry-api and setuptools; the container requirements are regenerated from the
published wheels at tag time, and the image is rebuilt, smoke-tested, signed and attested.
This is the first release signed with cosign v2.6.5, the fix release for GHSA-fx35-mq7g-6g98;
v0.13.2 and earlier were signed with v2.4.1.

The same tag corrects the Snowflake collector, which from v0.7.8 through v0.13.2 counted every
failed login as a success because it applied `bool()` to the VARCHAR `IS_SUCCESS` column.
Re-run Snowflake collection to replace evidence gathered with the affected versions. The tag
also carries the 2026-11-30 FedRAMP upstream re-sync, the botocore 1.43.117 pin that lets
LiteLLM update again, the Snowflake connector cap below 5, and bounded retries on the scanner
downloads behind required checks.

### Changed

- **FedRAMP upstream re-sync (2026-11-30).** The CR26 pins move to `FedRAMP/rules` dataset
  2026.11.02.01 (commit `64fa7695`) and `FedRAMP/schemas` at `c233f2ac`. That clears the
  drift the weekly sentinel has reported since 2026-11-04. The KSI catalog keeps 10 families
  and 46 indicators: upstream reworded `KSI-SCR-MIT` and records the change as having no
  material impact, and the 800-53 crosswalk keeps its 393 rows. `fedramp-frr-2026` keeps 179
  rules; the regenerated text picks up the reworded `FRC-CCL-UCC`, the corrected form name in
  `MKT-CSO-PML`, `SDR-CSX-KSI` added to the mandatory Class A list (`FRC-CLA-MFR`),
  `CPO-CSF-CPM` dropped from the recommended Class A list (`FRC-CLA-RFR`), and the new term
  "Minimum Assessment Scope" on six rules. Common-definitions 0.4.2 is re-vendored
  byte-identical; the SDR and significant-change-notification schemas did not move. No code
  changed: no rule or indicator uses the class key `g` that upstream added to its dataset
  schema. The FRR generator still does not project the plural `notes` list or the notification
  metadata, so upstream edits to those fields do not appear in the catalog.
- **LiteLLM can update again; botocore moves to 1.43.117.** Every stable litellm release from
  1.106.3 on requires `boto3>=1.43.117`, which conflicted with the exact `botocore==1.43.98`
  pin the retention collector's S3 signer enforces, so Dependabot could not resolve a litellm
  update. The reviewed pin moves to botocore 1.43.117 (the `retention` and `all` extras and
  `SUPPORTED_BOTOCORE_VERSION`), and the boto3 floor rises to 1.43.117 wherever it is
  declared. A source diff of the signer's helper surface between the two versions found one
  change, the exclusion of W3C trace headers from SigV4 signing, and the signer never sets
  those headers. The `evidentia-ai` litellm floor rises to 1.108.3, the first stable release
  above the malicious 1.107.0 upload (GHSA-92x9-889m-jgmw) that declares `filelock<5`. With
  that floor the lock resolves filelock by itself, so the workspace
  `override-dependencies` entry described under Security below is removed. The lock moves
  litellm from 1.105.0 to 1.111.1 and boto3 and botocore from 1.43.98 to 1.43.117.
  `docker/requirements.txt` is regenerated from published wheels and keeps a filelock
  floor, now `filelock>=4.3.0` (see Security below).
- **CI action pins (supersedes Dependabot PR 487).** astral-sh/setup-uv 10.4.0,
  actions/setup-python 7.1.0, github/codeql-action 4.39.4, CodSpeedHQ/action 5.8.0,
  docker/login-action 4.8.0, actions/dependency-review-action 5.0.1, ossf/scorecard-action
  2.6.0, sigstore/cosign-installer 4.1.3, softprops/action-gh-release 3.0.4 and
  zizmorcore/zizmor-action 0.9.2, each SHA-pinned to the commit its tag resolves to. The
  tracked workflow source digests and `POLICY_SHA256` are re-recorded. zizmor itself stays
  pinned at 1.26.1.
- **signxml 5.2.0, after review (supersedes Dependabot PR 434).** The `registries` extra pins
  signxml exactly, and the InCommon verifier refuses any other installed version because it
  replaces SignXML's private `_c14n` hook to keep canonicalized source bytes out of the debug
  log. The upstream 5.1.0 to 5.2.0 diff changes typing syntax, one default-argument object and
  a schema-validation exception path this verifier does not use; `_c14n` is unchanged, and the
  one functional change (leading zeros in `ECKeyValue` points) is on the EC signing path. The
  two pins, the version gate and the install-profile test move together. platformdirs 4.13.7,
  sentence-transformers 6.2.0, sigstore 4.5.1, sse-starlette 3.5.1 and tableauserverclient
  0.42 move in the lock. Dependabot now ignores version updates for signxml and httpcore, the
  two exact pins the install-profile test enforces, as it already does for boto3 and botocore;
  security updates are still proposed.
- **CI action pins (supersedes Dependabot PR 420).** github/codeql-action 4.39.0,
  CodSpeedHQ/action 5.5.0 (Ubuntu 26.04 support) and zizmorcore/zizmor-action 0.7.1,
  SHA-pinned. `codeql.yml`, `codspeed.yml` and `zizmor.yml` are policy-tracked, so their
  reviewed source digests and `POLICY_SHA256` are re-recorded.
- **Dependabot groups split by update type.** The `python-runtime`, `python-dev`,
  `npm-runtime` and `npm-dev` groups become patch and minor pairs, so a patch-only PR exists
  most weeks and one minor no longer holds a batch of patches back. In the 90 days before the
  split, 86 of 108 group PRs carried a patch but only 15 were patch-only. The uv and npm
  open-PR caps rise from 5 to 8 and 7 to fit the extra groups.

### Removed

- **Dependabot auto-merge workflow.** `dependabot-auto-merge.yml` never added a PR to the
  merge queue: GitHub does not let a workflow's built-in token enqueue, so each request waited
  until a maintainer queued the PR or a newer group replaced it. Its security exclusion also
  assumed security updates are never grouped, and the grouped `pip` security update for the
  litellm advisory passed it. A maintainer now queues every Dependabot PR. The workflow's three
  verification-policy entries are removed and `POLICY_SHA256` is refreshed. The policy loader,
  the PR readiness checker and the workflow gate fidelity check drop the conditional-skip and
  job-conditional exceptions that existed only for this workflow, so a re-added
  `allow_non_dependabot_skip` field is rejected. The docs that described the auto-merge record
  its retirement.

### Fixed

- **Snowflake collector counted failed logins as successes.** The collector applied `bool()`
  to fetched flag columns. `LOGIN_HISTORY.IS_SUCCESS` is documented as VARCHAR and holds `YES`
  or `NO`, and any non-empty string is true in Python: from v0.7.8 through v0.13.2 every
  failed login was counted as a success, the per-user login inventory reported zero failures,
  and no `login-failed` finding (AC-7 and IR-4 evidence) was emitted. `USERS.DISABLED` is
  documented as VARIANT, which the Python connector returns as text; on that reading the same
  releases reported every user as disabled and emitted no `user-never-logged-in` finding. The
  `DISABLED` behaviour follows from the documented type and the connector's conversion rules
  and has not been confirmed against a live account. Flags are now read by value: a real
  boolean, or one of the strings Snowflake itself converts to BOOLEAN. Any other value,
  including NULL in `IS_SUCCESS`, withholds that source's findings and marks the collection
  manifest incomplete with the column name instead of guessing. The `evidentia collect
  snowflake` command and the REST collector route call the findings-only `collect()` and do
  not surface that manifest: they log a `COLLECT_FAILED` warning and still exit 0 or return
  200, so read the log when a run returns fewer findings than expected. NULL in the four
  `USERS` flags keeps its earlier reading as false. Re-run Snowflake collection to replace
  evidence gathered with the affected versions.
- **Catalog storage tests under pytest 9.2 (clears the seven failures on Dependabot PR 482).**
  pytest 9.2.0 makes its fd capture call `os.fstat` on its own capture file when a test body
  returns. Seven tests in `tests/unit/test_catalogs/test_user_dir.py` left strict fakes of
  `os.open`, `os.fstat` and `os.close` on the shared `os` module until fixture teardown, so
  pytest's call reached the fake. The fakes now go in through `monkeypatch.context()` and end
  with the call under test. The assertions are unchanged, the catalog tests pass under pytest
  9.1.1 and 9.2.0 on Windows, and no product code changed.
- **FedRAMP KSI guide rule count.** `docs/fedramp-ksi.md` said the `fedramp-frr-2026` catalog
  holds 180 provider-facing rules; it has held 179 since the 2026-10-18 re-sync.
- **Required checks no longer fail on one transient download error.** On 2026-11-30 the
  required `verify-osps-conformance` check failed in the merge queue when its cue download
  returned HTTP 618, which evicted a pull request; the same check passed minutes later. The
  cue, osv-scanner (two workflows) and gitleaks downloads behind required checks now use
  bounded retries (`--retry 5 --retry-delay 3 --retry-all-errors`), and so do the two
  osv-scanner downloads in the release workflow. Every checksum
  verification is unchanged and still gates the downloaded file. The tracked workflow digests
  and `POLICY_SHA256` are re-recorded, and two workflow comments that tied the container's
  `filelock>=4.2.1` floor to the removed workspace override are corrected.
- **Roadmap currency.** `docs/ROADMAP.md` still described v0.13.2 as "tag pending"; it was
  tagged and published on 2026-10-21.
- **`cmmc-l2-triennial` cadence citation.** The bundled CONMON cadence cited
  "48 CFR Part 204" for the CMMC program rule; the program rule is 32 CFR
  Part 170 (48 CFR carries the acquisition clauses). The `conmon` output and the
  deployment guide now cite 32 CFR Part 170.
- **Stale public-doc facts.** The positioning doc counted 19 bundled state
  privacy catalogs (15 ship) and said no open-source GRC project had changed
  its licence in 2024 to 2026 (OpenGRC and Eramba had); the federal walkthrough
  still gave 2026-11-10 for CMMC Phase 2, suspended on 2026-07-13. The v0.10.7
  and v0.13 plans carry dated errata for the Phase 2 date and for the DFARS
  "renumbering" wording (the clauses were replaced by class deviation).

### Security

- **Both pinned container bases move to their current digests**: the `dhi.io/python:3.13`
  runtime (`207a4534…` to `0a2adb09…`, amd64 child `6dbcb4c6…`) and the `python:3.13-slim`
  builder (`98ce6fb1…` to `168d3a5d…`, at its four pin sites: the `Dockerfile`,
  `docker/Dockerfile.demo`, `container-build.yml` and `release.yml`). The DHI SBOM predicate
  verifies strictly; the provenance predicate failed strict verification three times with the
  signature absent from the transparency log and passed by Docker's published key, so the
  public-key exception extends to the provenance predicate of this digest only
  (`docs/dockerfile-pinning.md`).
- **cross-spawn 7.1.2 in the UI lock (Dependabot alert 138, GHSA-ghv9-86vm-4v8m / CVE-2026-137199,
  Critical).** The advisory, published 2026-12-01, covers command injection on Windows when
  cross-spawn spawns a batch file. cross-spawn arrives in `packages/evidentia-ui/package-lock.json`
  only as a development dependency of eslint, and the lock moves it from 7.0.6 to 7.1.2 with no
  `package.json` change (eslint asks for `^7.0.6`). Its code reaches neither the wheels nor the
  container image, which carry only the built UI bundle; the npm SBOM inside the evidentia-api
  wheel lists the package and now records 7.1.2.
- **filelock 4.3.2 (GHSA-jcf5-mpj4-xfg8, Medium; GHSA-69rv-9gxw-r2jh, GHSA-gvhc-qmqx-22pq and
  GHSA-386w-3w6q-9c53, Low).** The tox-dev/filelock repository published these advisories on
  2026-11-18 and 2026-11-22; all four cover filelock 4.2.6 and need a local attacker with write
  access to a shared lock directory. They are repository-only advisories, absent from the global
  advisory database, so osv-scanner and Dependabot did not report them. The lock moves filelock
  from 4.2.6 to 4.3.2 (it arrives through litellm, huggingface-hub, snowflake-connector-python and
  torch), and the container regeneration floor rises from `filelock>=4.2.1` to `filelock>=4.3.0`.
- **cosign v2.6.5 in the release and verify-recipes workflows (GHSA-fx35-mq7g-6g98, High).**
  `release.yml` installed cosign v2.4.1 and `verify-recipes.yml` v2.6.3; the advisory,
  published 2026-08-06, is fixed in v2.6.5 and v3.1.3. It covers `verify-blob` and
  `verify-blob-attestation` with a legacy bundle, which neither these workflows nor the
  documented recipes call (they use `cosign sign`, `verify` and `verify-attestation` on image
  references), so this is pin hygiene. The advisory is published on the cosign repository only
  and is absent from the global advisory database, which is why no scanner reported the pins.
- **UI lint toolchain moved to a patched minimatch (Dependabot alert 136, GHSA-g3hv-75wg-m249).**
  eslint 10.15.0 and typescript-eslint 8.73.0 accept minimatch 11, so
  `packages/evidentia-ui/package-lock.json` resolves minimatch 11.0.9 in place of 10.2.5
  without an override. The advisory is a medium-severity denial of service and every changed
  lockfile entry is a development dependency. The minimatch 5.1.9 copy under
  `@redocly/openapi-core` is outside the affected range and stays.
- **oauthlib 4.0.1 (GHSA-3jp2-3mrg-2vxc / CVE-2026-49272, High 8.5), published 2026-10-27, and
  dnspython 2.9.2 (GHSA-vvf4-9x63-8xvv / CVE-2026-128089, High 7.5), published 2026-11-13.**
  The locked closure moves from 4.0.0 and 2.9.1. Both are transitive: oauthlib reaches the lock
  through jira (requests-oauthlib) and dnspython through email-validator. Each advisory fails
  the required osv-scanner SBOM gate on its own, so the two single-package Dependabot fixes
  could not pass separately and every other open pull request failed the same gate; the two
  move together here.
- **Snowflake connector capped below 5.** `evidentia-collectors[snowflake]` declared
  `snowflake-connector-python>=3.10` with no upper bound, so a fresh install resolved to the 5.x
  line. Per the vendor, 5.x runs its networking in a Rust core rather than Python's HTTP stack, so
  the collector's DNS-rebind pin (a patched `socket.getaddrinfo`) would silently stop covering the
  connection while the pre-connect public-host check still ran. The `snowflake` and `all` extras
  now require `<5`, and Dependabot ignores 5.x majors until a boundary replay reviews them. The
  lock already held 4.8.1, so nothing installed in CI changes.
- **graphql-core 3.2.13 (GHSA-vj8h-fx38-h3vc / CVE-2026-75507 and GHSA-r77w-qph3-7vf8 /
  CVE-2026-75508, both High 7.5), published 2026-10-22.** The locked closure moves from 3.2.8;
  the fix release is 3.2.12. graphql-core reaches the lock only through schemathesis (dev
  group).
- **opentelemetry-api 1.45.2 (GHSA-xcq7-p3pf-p88h / CVE-2026-114603, Medium 5.3), published
  2026-10-22.** The locked closure moves from 1.44.0; the fix release is 1.45.1.
- **setuptools 84.2.1 (GHSA-xmj3-9gf7-h52w, Low), published 2026-10-23.** The locked closure
  moves from 83.0.0; the fix release is 84.1.0.
- **dnspython 2.9.1 (GHSA-45c3-73f7-pv4m / CVE-2026-114605, High 7.5), published 2026-10-27,
  and pyasn1 0.6.5 (GHSA-fm9c-5rcf-2q5p, GHSA-9m75-vc3g-4x39, GHSA-2qm8-x737-gmw5 and
  GHSA-mm57-4v3p-rchx / CVE-2026-119194 to CVE-2026-119197, all High 7.5), published
  2026-10-30.** Both are osv-scanner SBOM gate findings with no Dependabot alert; the required
  gate failed on every open pull request until the lock moved. The locked closure moves from
  2.8.0 and 0.6.4; the fix releases are 2.9.0 and 0.6.5.
- **filelock 4.2.6 (GHSA-v4x8-3wr5-3wq8 / CVE-2026-112940, High 7.1; GHSA-9vhv-jxww-xfm5 /
  CVE-2026-112913, Low 3.3; GHSA-567q-5qvw-pf92 / CVE-2026-112907, Low 2.5), published
  2026-10-23.** The fix release is 4.2.1. `docker/requirements.txt` moves from 3.32.5 and re-pins
  filelock with the two PyPI digests; the container closure reaches filelock only through
  huggingface-hub. The locked closure moves from 3.25.2 behind a `[tool.uv]`
  `override-dependencies` entry (`filelock>=4.2.1,<5`): litellm 1.104.0 to 1.106.6 declare
  `filelock<4.0` without importing it, and upstream lifted the cap to `<5` in
  BerriAI/litellm#49137 on 2026-10-30 with no release carrying it yet. snowflake-connector-python
  moves from 4.8.0 to 4.8.1, which lifted its own `filelock<4` cap. The override goes once a
  stable litellm release carrying the lift is locked. Six further filelock advisories visible only
  to the osv-scanner gate close with the same move. The container pins are regenerated from PyPI at
  tag time and in the container smoke test, where the same litellm cap resolved filelock 3.32.7, so
  both regeneration inputs (`release.yml`, `container-build.yml`) and `docker/requirements.in` gain a
  `filelock>=4.2.1` floor beside the standing `urllib3>=2.7.0` one; pip-compile then backtracks
  litellm to 1.103.10 and resolves filelock 4.2.6 with no osv-scanner finding, and takes the newest
  litellm again once the lift ships. `container-build.yml` is policy-tracked, so its reviewed source
  digest and `POLICY_SHA256` are refreshed.
- **pypa/gh-action-pypi-publish v1.14.3 (GHSA-5xjx-3w67-w9x9, Critical), published 2026-10-30.**
  The advisory covers the revocation of a certificate authority in the chain Sigstore uses for
  Trusted Publishing and PyPI digital attestations; releases up to 1.14.2 are affected. The
  `release.yml` publish step moves from 1.14.2 to 1.14.3, SHA-pinned to the signed tag's commit.
  zizmor's known-vulnerable-actions audit, a required check, failed on every open pull request
  until the pin moved.

## [0.13.2] - 2026-10-21

**Theme**: *Second day-N rebuild: the certifi Critical and fresh bases.* A rebuild
patch in the v0.12.1 pattern, one day after v0.13.1: PYSEC-2026-4320 (Critical 9.1)
was published against certifi 2026.7.22 after the v0.13.1 artifacts were built, and
both pinned container bases had moved again. The closure moves to certifi
2026.10.19, both bases move to their current digests, and the image is rebuilt,
smoke-tested, re-signed and re-attested end to end. The same tag carries the
closed-vocabulary rewrite of the OSCAL verify API error categories.

### Security

- **certifi 2026.10.19 (PYSEC-2026-4320 / GHSA-6q48-6c7w-9gw2, Critical 9.1), published
  2026-10-20.** The locked closure moves from 2026.7.22 and the container requirements re-pin
  certifi with the PyPI digests. The v0.13.1 artifacts were built before the advisory was
  published; this rebuild carries the fix.
- **Both pinned container bases move to their current digests**: the `python:3.13-slim`
  builder (`70729b46…` to `98ce6fb1…`, also in `container-build.yml`, `release.yml` and
  `docker/Dockerfile.demo`) and the `dhi.io/python:3.13` runtime (`ae6f4847…` to
  `207a4534…`, amd64 child `d2e9030d…`). Both DHI predicates verified strictly against the
  transparency log this time, so no publisher-verification exception applies to this
  digest (`docs/dockerfile-pinning.md`).

### Fixed

- **OSCAL verify API error categories come from a closed vocabulary (CodeQL #203).** The
  v0.13.1 scrub returned a slice of the verifier message, which the taint analysis still
  treated as verifier text; the API now returns one literal from a fixed set of categories
  and `Verification error` for anything else. The CLI output is unchanged.

## [0.13.1] - 2026-10-19

**Theme**: *Container rebuild on a fresh hardened base (day-N CVE response).* A
rebuild patch in the v0.12.1 pattern: the post-publish rescan of the published
v0.13.0 image (run 39317584999, the day of the release) found six fixable expat
advisories in the DHI runtime base with the fix available upstream, and the
standing policy is "a fix is available, so rebuild the published image on a fresh
base". The runtime base moves to its current digest, the image is rebuilt,
smoke-tested, re-signed and re-attested end to end, and the post-publish rescan
re-verifies it afterwards. The same tag carries the aiohttp advisories published
on the release day and the two CodeQL findings that opened on `main` after the
release.

**Deferred**: the v0.13.0 review deferrals recorded in
[`docs/releases/plans/v0.13.1-plan.md`](docs/releases/plans/v0.13.1-plan.md) now
target the next patch (v0.13.2); the file keeps its name and carries a banner.

### Security

- **The `dhi.io/python:3.13` runtime base moves to index `ae6f4847…`** (amd64 child
  `5a833fd5…`). The published v0.13.0 image carried expat 2.8.3-1~deb13u1+dhi5 with
  DEBIAN-CVE-2026-102633 (Medium 5.9), -66046 (High 8.7), -76956 (High 7.5), -76957
  (High 7.8), -77214 (High 8.3) and -93990 (High 8.7), fixed in 2.9.0-1~deb13u1; the
  rebuilt image picks up the patched base. Publisher verification of the amd64 child
  is recorded in `docs/dockerfile-pinning.md` (SBOM strict, provenance by public key).
- **aiohttp 3.14.4 (GHSA-2g87-pp6c-29x5 8.7, GHSA-5wr8-gcqf-gqf3 8.2, GHSA-494j-54xm-rwp3), published
  2026-10-19.** The locked closure moves from 3.14.3 and yarl follows to 1.25.1; the required
  osv-scanner check failed on every open PR until the lock moved. The container requirements
  re-pin aiohttp with the PyPI digests; the rebuilt image carries it.

### Fixed

- **OSCAL verify API returns error categories only (CodeQL #203, CWE-209).** `POST
  /api/oscal/verify` strips verifier detail (exception text, server paths) from each
  `errors` entry and returns the category, for example `DSSE verification failed`;
  the CLI keeps the full message.
- **Risk generation logs the malformed system-context path and parser text escaped
  (CodeQL #204, CWE-117).** Control characters in either value can no longer start a
  new log record.

## [0.13.0] - 2026-10-19

**Theme**: *Evidence provenance and native imports*.

**Release summary**: Retention and incident observations, public registry evidence,
SCAP and native catalog imports, release-cadence analysis and explicit CycloneDX
1.7 exports preserve their source limitations. FINOS CCC remains excluded pending
owner legal review.

### Added

- **Upstream release publication cadence (V13-28).** `collect release-cadence`,
  its API and the Collect screen observe the fixed public GitHub Releases
  profile. Full results retain native selected facts, source occurrence and
  time provenance, bounded traversal, duplicate conflicts and explicit save
  outcomes. Persistence is opt-in and preserves version-one publication and
  source-observation records without overwriting prior evidence.
  `conmon release-series`, its API and the CONMON screen evaluate verified local
  publication families in an explicit UTC window using exact microsecond gaps.
  Zero or one eligible event is insufficient; source conflicts remain explicit.
  These results describe upstream publication spacing, not installed patches,
  remediation or compliance. See the [release-cadence guide](docs/wiki/2-guides/release-cadence.md).

- **Explicit CycloneDX 1.7 exports (V13-26).** Gap-report VEX exports retain
  version 1.6 by default and accept an explicit 1.7 selection in the CLI, API
  and console. Both versions preserve control-gap source fields. Corrected
  output uses a deterministic UUID URN, tool `publisher` metadata and the
  source analysis instant in canonical UTC. Detail-only lifecycle observations
  replace unsupported vulnerability-impact assertions; no component applicability
  or exploitability conclusion is inferred. Invalid and cross-format selectors
  refuse before export effects. Static demo VEX export is explicitly unavailable.
  Historical files remain unchanged. See the
  [CycloneDX export guide](docs/wiki/2-guides/emit-cyclonedx-vex.md).

- **Native catalog sources (V13-08).** Australian ISM and CISA Microsoft 365
  SCuBA retain pinned source documents, ordered native context, exact identifiers
  and projection references. An external-only BSI Grundschutz++ importer accepts
  three operator-selected files at the reviewed commit. CLI, API and console
  expose exact-generation source bundles; the fifteenth MCP tool,
  `get_catalog_native`, requires an explicit CIMD grant. Source browsing preserves
  literal text and complete verified downloads. Catalog imports and removal share
  a locked manifest transaction with immutable generations and retained payloads.
  CLI write/admin checks precede catalog path access. Publication failures report
  observed state rather than claiming rollback. FINOS CCC remains excluded
  pending owner legal review. See [Manage catalogs](docs/wiki/2-guides/manage-catalogs.md).

- **Local SCAP imports (V13-25).** `collect scap`, its raw XML API and the
  Collect screen accept explicit XCCDF 1.2 and OVAL 5.8, 5.11.2 or 5.12.3
  core-results profiles. Full native graphs, selected assessments and exact
  source hashes retain completion provenance and artifact-unavailability reasons.
  Bounded parsing keeps source references and instructions inert. File and
  browser downloads preserve complete validated JSON; saving remains an explicit
  action. OVAL completion assertions retain their caller-declared or authenticated
  actor provenance without treating generator timestamps as assessment completion.
  See the [SCAP operator guide](docs/scap-collectors.md).

- **Incident workflow clocks (V13-06).** `collect incident-clock`, its API
  operation and console tab observe one selected ServiceNow, Jira Cloud or
  PagerDuty record under an explicit profile grant. Full results preserve native
  timestamps, exact elapsed seconds, event occurrences, read receipts, source
  completeness and unresolved clock states. Owned bounded transport and
  whole-page admission keep rejected data out of the admitted projection.
  CLI output is atomic; downloads retain the full validated JSON. Authored
  synthetic fixtures establish offline behavior. Live access, workflow correctness
  and legal notification determinations remain unassessed. See the
  [incident clock design](docs/designs/incident-clock-collector-design.md).
- **Public registry evidence (V13-07 and V13-27).** `collect registry`, its API
  endpoint, Python collector and console screen select one identity across eleven
  registry contracts. Full results retain native values, source reads, traversal
  limits, literal dates, trust state and lookup outcome. Reviewed FedRAMP, CMVP
  and FCC packages regenerate from their complete selected tuples. InCommon uses
  a pinned verifier and an explicit optional extra. SSL Labs live access stays
  disabled before all I/O. Synthetic examples cover supported result states
  without live-provider acceptance claims. The narrowly approved FedRAMP data
  exception preserves 22 publisher-data matches in two exact files; all other
  standing rules and gates continue to apply. See the
  [registry design](docs/designs/registry-collector-design.md). A mobile page
  selector keeps navigation accessible while giving forms the available width.
- **Enterprise retention configuration (V13-04).** `collect enterprise-retention`,
  its API endpoint, Python collector and console tab read selected Google Vault
  matters/holds, Splunk Enterprise indexes and Elasticsearch ILM configuration.
  Trusted profiles separate exact API-principal grants from local CLI permission.
  Full results retain native values, every selected resource and the unique read
  ledger, including partial and unavailable evidence. CLI output is atomic; API
  output and console downloads preserve the validated complete JSON. Authored
  synthetic fixtures and demo scenarios do not establish live-provider acceptance.
  Vault retention rules, effective enforcement and record coverage remain unassessed.
  See [the enterprise design](docs/designs/enterprise-retention-collector-design.md).
- **Storage retention configuration (V13-04, storage milestone).** A new
  `collect retention` command, matching API endpoint, Python collector and
  console tab observe explicitly selected S3 buckets, Azure Blob containers
  with account/service context, and GCS buckets. Full results retain native
  policy units, source timestamps, component states, provenance and a manifest.
  API authentication and read RBAC precede input/provider work. The CLI bounds
  JSON input and publishes full results atomically after request/result checks.
  Synthetic provider fixtures cover accepted, partial and unavailable evidence;
  live cloud acceptance remains unverified. Configuration does not establish
  object enforcement, complete recordsets or compliance. Enterprise retention
  supplies the separate Vault, Splunk and Elastic surface; Entra/M365 supplies
  retention-label configuration evidence.
  See [the storage collector design](docs/designs/storage-retention-collector-design.md).
- **Entra ID and Microsoft 365 evidence (V13-02).** Nine bounded capabilities
  cover identity, Intune device state, Purview retention labels, supplied DLP
  configuration, and Defender alerts and incidents. Python `collect_v2`,
  `collect entra-m365`, the matching API endpoint and console tab return a full
  result with capability states, exact event windows, provenance and a manifest.
  Partial and unavailable evidence remains visible; the tenant alias and token
  mode are operator-declared. CLI output uses atomic replacement. Graph collection
  through the API requires authentication; local DLP ingestion retains read-role checks.
  Transport and parser acceptance uses labeled synthetic Graph fixtures and a
  pinned recorded CISA DLP projection. Live-tenant acceptance is unverified.
  See [the collector design](docs/designs/entra-m365-collector-design.md).
- **MCP protocol regression coverage.** Connected default and legacy clients
  exercise all fourteen tool contracts, per-request scope decisions, signed
  payloads, concurrent identities, error recovery and isolated stdio shutdown.
  In-process transport checks cover valid requests, Host/Origin checks and
  request-body limits for SSE and Streamable HTTP.
- **Local secret-scan parity.** The pre-push gate now requires the CI-pinned
  Gitleaks binary and full-history scan. A verified public workflow checksum has
  an exact-value exception; default secret detection remains enabled.
- **Workflow and PR admission verification.** A reviewed policy binds checks to
  their source workflows, jobs, steps and GitHub Apps. The existing consistency
  and pre-push gates validate workflow coverage and enforcement. A separate
  read-only command checks complete PR evidence and writes a short-lived local
  receipt before queue submission, including external performance analysis.
- **CMS ARS 5.2 and CJIS 6.1 companion catalogs (V13-09).** The CMS import
  retains 1,681 source rows in 605 control/enhancement reference units. The CJIS
  companion retains 1,533 fragments in 324 reference units with role and scenario
  qualifications, independent audit/priority/cloud fields and reviewed source
  annotations. CLI and console control details expose original source evidence.
  Historical CMS and CJIS records remain available without automatic migration.
  The companion does not claim complete policy coverage or universal applicability.
- **Catalog source evidence.** Optional source rows preserve original cell values,
  source locations, identifier interpretations and explicit spreadsheet merge anchors
  through native and API imports. These rows do not add assessed controls.
- **Catalog currency notices (V13-09, first catalog batch).** Optional lifecycle,
  verification-date, successor, per-authority audit-context and publication-notice
  fields preserve source scope without changing gap applicability automatically.
  CLI, API and console views expose the notices. Imported catalogs retain validated
  currency and licensing metadata. Six additional FFIEC booklets supply 373 public
  body headings; Swift's 2026 attestation catalog adds 32 licensed-text placeholders.
  Historical FFIEC Operations, CAT and Swift 2024 references remain available with
  explicit notices. See [Catalog currency](docs/catalog-currency.md).
- **Cadence evidence series (V13-01).** `evidentia conmon series <slug>` reads the
  evidence store, builds the dated series of artifacts linked to a cadence through
  `metadata.cadence_slug`, and judges it `continuous`, `gapped`, `insufficient` or
  `unknown` over a look-back window (default twelve months), with per-kind tolerance
  and boundary gaps at both window edges. `--emit-findings` writes a finding for a
  gapped or insufficient series (id deterministic in slug and window). The same
  result is served by `POST /api/conmon/series` and the `conmon_series` MCP tool.
  Wording rule enforced in code: the description never claims compliance; a
  gap-free series is evidence of cadence and nothing more.
- **Day-granular cadences.** `CadenceFrequency` gains `weekly`, `biweekly`,
  `semiannual` and `custom`; `ConmonCadence.interval_days` carries the interval of a
  custom cadence (35 days for NERC CIP-007 R2). Five bundled cadences join the set:
  `pci-dss-11-6-1-weekly`, `nerc-cip-007-r2-patch-evaluation`,
  `irs-pub-1345-weekly-asv-scan`, `glba-314-4-d-semiannual-vulnerability-assessment`
  and `glba-314-4-d-annual-penetration-test`.
- **`evidence_store.iter_artifacts`**, the filtered walk (time window, source system,
  metadata equality) the series reads; linear over the store, no index yet.
- **`conmon check` and `conmon health` can read the evidence store.** With
  `--evidence-store` (CLI) or `use_evidence_store` (API), a cadence missing from the
  state file takes the date of its latest evidence artifact, the state file wins
  where it has a date, and check rows gain a series verdict; the state file becomes
  optional when the store is given.
- **Nessus scan ingest (V13-05, first half).** `evidentia collect nessus --file` parses a
  Nessus v2 export with `defusedxml` (entities refused, 50 MB cap) into one finding per
  report item (deterministic ids, RA-5 and SI-2 mappings, trimmed plugin output) plus a
  collection manifest, and saves one evidence artifact whose `metadata.cadence_slug`
  (default `fedramp-conmon-scans`) feeds `conmon series`. `POST
  /api/collectors/nessus/collect` takes the XML text only and saves to the server's own
  store; the console's Collect page gains a Nessus tab; the new `scan` extra carries
  `defusedxml`. Importers do not raise the README collector count. See
  `docs/vuln-scan-collectors.md`.
- **Greenbone report ingest (V13-05, second half).** `evidentia collect greenbone --file`
  parses a Greenbone Community Edition GMP report (wrapped or bare `report` element) with
  the shared defusedxml loader into one finding per result (deterministic ids, severity
  from the numeric score with the threat label as fallback, the same RA-5 and SI-2
  mappings) plus a manifest and one evidence artifact for `conmon series`;
  `POST /api/collectors/greenbone/collect` and a console tab mirror the Nessus surfaces.
- **Google Workspace collector (V13-03).** `evidentia collect google-workspace` reads a
  pre-minted OAuth 2.0 access token from `GOOGLE_WORKSPACE_ACCESS_TOKEN` and pulls the
  Directory API and, when `--login-window-days` is greater than 0, the Reports API,
  emitting six NIST-mapped findings: user inventory, inactive accounts, admin accounts,
  super admin 2-Step Verification enrollment, tenant-wide 2-Step Verification
  enrollment, and login activity. `POST /api/collectors/google-workspace/collect` and a
  Collect-page console entry mirror the CLI; four blind spots document the token's lack
  of a refresh path, the coarse 2SV signal, the Reports API's retention window, and the
  enumeration caps. The evidence-collector count moves from 14 to 15. See
  `docs/designs/google-workspace-collector-design.md`.
- **FedRAMP Significant Change Notification writer (V13-17).** `SCRForm.to_scn_document()`
  emits the SCN-CSO-INF JSON shape and `evidentia_core.fedramp.validate_scn_document()`
  validates it offline against the vendored
  `fedramp-significant-change-notifications-schema-2026-06-24.json` (vendored at 0.1.2,
  byte-identical to `FedRAMP/schemas@c3ed146`; re-vendored at 0.1.3 from `0e836c0d` in the
  2026-10-18 re-sync recorded under Changed), pinned in `UPSTREAM.json` and watched by the
  `fedramp-schema-watch` sentinel like the SDR schemas). Two optional `SCRForm` fields carry
  the certification package overview URI and the categorization explanation; the schema
  admits only the Adaptive and Transformative categories, so the writer raises for a
  routine recurring change. A golden document is round-tripped through the validator in
  the tests. `to_oscal_scr_notification()` still emits the RFC-0007 draft field list
  unchanged.
- **In-repo FedRAMP baseline extractor and sentinel coverage (V13-20).**
  `scripts/catalogs/build_fedramp_baselines.py` re-derives
  `scripts/catalogs/upstream/fedramp-rev5-baselines.json` from the FedRAMP PMO OSCAL
  profiles (fetched from the OSCAL Foundation republication, or read from a directory),
  re-checks every membership invariant, refuses a profile whose sha256 differs from the
  recorded pin unless the change is accepted explicitly, and has a `--check` mode that
  compares a fresh derivation against the vendored copy. The vendored file was re-derived on
  2026-09-07 with identical membership and methods (the date sits in its new
  `provenance.reverified`, beside the original `retrieved`); its notes now record that 155
  of the 156 LI-SaaS controls carry a FedRAMP Tailored method and that `IA-2(12)` carries
  none.
  The weekly `fedramp-schema-watch` sentinel also probes the four profiles at the
  republisher: a missing profile or a changed membership is MAJOR, metadata-only churn is a
  NOTICE.
- **Text depth on every catalog surface (V13-13).** Each bundled catalog now carries a
  derived `text_depth` of `full`, `partial` or `headings`, computed from its entries by
  `evidentia_core.models.catalog.derive_text_depth` (an entry counts when its description
  is non-empty, differs from its title and is not a placeholder; withdrawn controls are
  left out) and never declared. It appears in `frameworks.yaml`, in `evidentia catalog
  list` (new `Text` column), `catalog where` and `catalog license-info`, in `GET
  /api/frameworks`, `GET /api/catalog/where` and `GET /api/catalog/license-info/{id}`,
  and in the generated catalogs reference page; imported catalogs get it at import time.
  The redistribution tier keeps its meaning (what may be redistributed) and no longer
  implies that control text is present: 29 Tier A and 3 Tier D control catalogs and the
  15 state-privacy obligation catalogs ship control numbering and titles only, and every
  surface now says so.
- **Crosswalk families.** `frameworks.yaml` gains `crosswalk_family`: the NIST SP 800-53
  Rev 5 and FedRAMP Rev 5 baselines (and the legacy 16-control sample) belong to
  `nist-800-53-rev5`; the three OSPS Baseline maturity levels belong to `osps-baseline`.
  `CrosswalkEngine` consults a member's own key and its family's on every lookup, so a
  gap found against a baseline receives the cross-framework value of the crosswalks keyed
  on the parent catalog. On the bundled sample inventory, 118 of the 277 gaps against
  `nist-800-53-rev5-moderate` now carry cross-framework value; through v0.12 the count was
  zero, so the priority formula's cross-framework bonus never fired on the README
  quickstart path. `evidentia_core.catalogs.crosswalk.resolve_crosswalk` and
  `FrameworkRegistry.control_ids_for` measure how many of a crosswalk's ids exist in the
  bundled catalogs.
- **`CatalogControl.withdrawn`**, set from the OSCAL `status` prop. NIST SP 800-53 Rev 5
  carries 182 withdrawn entries (24 controls and 158 enhancements).
- **`scripts/check_catalog_truth.py`**, in the `consistency` gate scope and as pre-push
  check 19: the manifest's text depth equals the derivation for every catalog, families
  are well formed, every crosswalk names a bundled catalog, a family or one of three
  declared external targets, every bundled side resolves 100 percent, Tier C entries are
  placeholders with headings only, and the summary block in the wiki's catalog inventory
  page equals what the script computes. `--report` prints the per-catalog and
  per-crosswalk truth tables that seed the v1.0 catalog provenance report.
- **Section 1 of `api-stability.md` is gated (V13-11).** `scripts/check_public_surface.py`
  parses the frozen-model table, imports every listed module, checks that every listed
  class and callable exists, and requires a row for every `evidentia_core/models/*.py`
  module.

### Changed

- **Role gates on every mutating REST operation (2026-10-18 review, decision D8).**
  Hard deletes (ai-gov system, model-risk model, POA&M item, TPRM vendor) and
  `PUT /api/config` require `admin`; creates, updates, the five outbound pushes, the
  Nessus and Greenbone store writes, gap analysis, risk generation and explanations
  require `write`; compute-only operations and every other collect route require
  `read`. The default policy maps every identity to admin, so deployments without a
  policy file see no change, and `tests/integration/test_api/test_rbac_coverage.py`
  fails on any future ungated mutator. CLI gating beyond `evidence`, `catalog`,
  `collect` and `conmon release-series` is a v0.13.1 item.
- **Credential env-var names in request bodies are confined (D9).** `token_env`,
  `password_env`, `pat_name_env`, `pat_secret_env` and `client_secret_env` must match
  `^[A-Z][A-Z0-9_]{0,63}$` and start with the integration's own prefix; anything else
  is a 400 before any environment read. The integration flags `overwrite`,
  `clear_before_push`, `force` and `block_private_ips` must be JSON booleans.
- **`GET` and `PUT /api/config` return the file as written (D10).** `${VAR}`
  references come back as placeholders; the library still expands them at load
  time. PUT refuses unknown top-level keys, caps the document at 1 MiB and writes
  atomically.
- **Cadence series count lineages and honour importer provenance (D11).** One
  observation per lineage at its current version; artifacts marked
  `collection_complete: false` or `timestamp_source: collection_time` are left out
  and reported in the new `excluded_observations` field, and the evidence-store
  anchor used by `conmon check` and `conmon health` ignores artifacts after the
  as-of day. The Nessus and Greenbone importers write both keys, and a zero-host
  Nessus export is recorded as incomplete. `conmon series` exits 2 on an unknown
  slug, as documented, `--evidence-store` must name an existing directory, and
  annual and longer cadences need `--lookback-days` to span two intervals (runbook).
- **`save_evidence` publication (operability note).** Since the atomic publication
  change in this release, saving a new version needs hard-link support on the
  store's filesystem (FAT, exFAT and some SMB or FUSE mounts refuse), and on POSIX
  new versions are owner-only (0600). A store shared between users needs a single
  owner; the mode decision is a v0.13.1 item.
- **Eval gate semantics.** `eval risk-determinism` hashes the model-controlled
  fields only, replay and faithfulness violations fail the gate when their checks
  are requested, and the semantic faithfulness method defaults to 0.7 instead of
  the Jaccard 0.3.
- **release.yml pins uv 0.12.12 and syncs with `--locked`**, matching the PR
  workflows, and two publish-path pins carry their correct version comments. The
  first 2026-10-18 preflight exposed a latent pattern in the build job: the check
  that displays the regenerated `evidentia[gui]` pin did not match the extras form
  pip-compile writes, and the new pipefail default turned the empty grep into a
  failed step; the pin is asserted with the right pattern now.
- **Console authentication boundary (known limitation).** The console sends no
  bearer token of its own; its credentialed flows enable only when the server
  reports `auth_configured`. A deployment that sets the token file therefore needs
  a reverse proxy that authenticates the user and injects `Authorization: Bearer`
  for the API (serve guide). A token field in the console is a v0.13.1 item.
- **Registry snapshot freshness (known limitation).** The packaged FedRAMP and FCC
  snapshots carry capture dates of 2026-09-10 and 2026-09-09; a found and complete
  snapshot lookup older than seven days exits 1 with `freshness: stale` until the
  snapshots are refreshed through the reviewed source procedure.
- **Pre-release dependency reconciliation.** Align boto3 and botocore at
  1.43.98, platformdirs at 4.11.11 and PyMySQL at 1.2.3. Retain the exact
  AWS signing-version guard and matching container dependency hashes. Pin
  the Codecov action to the reviewed v7.1.0 commit; its existing advisory
  upload policy is unchanged.

- **Security dependency bump (2026-10-18).** Move fsspec to 2026.9.0, multidict to
  6.9.1 and werkzeug to 3.1.9, clearing the fixable advisories osv-scanner reported
  against the lock (PYSEC-2026-4217 / GHSA-27vj-qcqg-25rc, PYSEC-2026-4244 /
  GHSA-54p9-h82j-f925, PYSEC-2026-4312 / GHSA-g6x2-hccm-hh4m). No other resolved
  version changes.

- **Container base refresh (2026-10-18).** Move the builder base `python:3.13-slim`
  to index `70729b46c69b` (shared by the pip-compile steps in `release.yml` and
  `container-build.yml` and by `Dockerfile.demo`) and the runtime base
  `dhi.io/python:3.13` to index `553f074749f9`, after the post-publish rescan of the
  v0.12.1 image reported fixable base advisories, including a Critical glibc fix.
  The workflow-fidelity policy digest for `container-build.yml` is re-recorded. The
  runtime's amd64 child verifies its SBOM and provenance attestations against
  Docker's published key; transparency-log inclusion is still absent for this
  digest, as the pinning policy records.

- **FedRAMP upstream re-sync (2026-10-18).** Re-verify the CR26 pins against
  `FedRAMP/rules` dataset 2026.10.13.01 and `FedRAMP/schemas` at `0e836c0d`, closing
  the sentinel's MAJOR drift (issue #375). The KSI catalog keeps 10 families and 46
  indicators; its 800-53 crosswalk grows from 286 to 393 rows. `fedramp-frr-2026`
  carries 179 rules: upstream removed `FRC-CSX-MOT`, whose note now appears under
  the SDR metrics rule.
  Common-definitions 0.4.1 and the SCN schema 0.1.3 are re-vendored byte-identical;
  the SDR schema is unchanged.

- **Container platform and base refresh.** Pin the reviewed DHI Python runtime
  base and target `linux/amd64` explicitly in build and release workflows.
  Check the image architecture before smoke tests, artifact transfer and
  publication. The pinning policy records the exact approved publisher-key
  verification exception and its missing transparency-log assurance.

- **Console dependency maintenance.** Update Tailwind Merge to 3.7.0,
  Prettier to 3.9.8 and the Vitest family together to 5.0.1. Complete missing
  registry metadata for unchanged lockfile entries and retain their exact versions.

- **Final Python dependency follow-up.** Update Schemathesis to 4.27.3 and
  the Databricks SDK to 0.139.0. Keep all other resolved package versions
  unchanged. Offline compatibility checks cover the affected local paths.

- **Python dependency updates.** Align boto3 and botocore at 1.43.96 while
  retaining the exact retention-signing version guard. Update Azure Blob
  Storage, LibCST, mutmut, Ruff, Schemathesis, platformdirs and Snowflake,
  including the matching container pins. Keep the missing-Snowflake-SDK test
  offline and apply the new Ruff context-manager rule to MCP transport tests.

- **AWS SDK group isolation.** Exclude boto3, botocore and s3transfer from
  the broad Python runtime and development update groups. These packages
  remain in their dedicated compatible SDK group; security updates retain
  their existing policy.
- **AWS SDK update alignment.** Update boto3 and botocore together to 1.43.95,
  preserve the exact retention-signing version guard, and group compatible
  AWS SDK minor and patch updates in Dependabot. Update Schemathesis to 4.27.0
  with jsonschema-rs 0.56.0. Refresh the matching container dependency hashes.

- **Console form runtime.** Update React Hook Form to 7.88.0 with its exact
  lockfile resolution. No other console dependency version changes.

- **Python dependency maintenance.** Update Google Cloud Storage to 3.14.1,
  Hypothesis to 6.168.0, Schemathesis to 4.26.1, botocore to 1.43.94,
  Databricks SDK to 0.138.0, Instructor to 1.17.0, LiteLLM to 1.100.1 and
  Okta SDK to 3.4.5. Retention signing keeps an exact botocore version check
  and rejects the previous and adjacent versions. The Okta user-agent test
  resolves its synthetic host locally without a DNS request.

- **Async dependency security and pin alignment.** Update AnyIO to 4.15.1 for
  GHSA-82r6-8w77-94w6 and GHSA-5p39-cfhj-2xmp, with typing-extensions 4.16.0.
  Align certifi 2026.7.22 and requests 2.34.2 with the existing container pins.
  The strict dependency-drift check now includes AnyIO. Console dependencies
  advance React to 19.3.0, React Router to 7.18.4 and Vite to 8.3.0, with
  the resolved companion packages retained in the lockfile.

- **FedRAMP rules refresh.** Update the pinned CR26 rules to
  `2026.09.13.02` and regenerate the KSI and provider requirement catalogs.
  Indicator and requirement membership stays at 46 and 180. Updated source
  guidance and reporting language are retained; tracked schemas and baseline
  pins pass a fresh upstream comparison.

- **Dependency maintenance.** Update LiteLLM to 1.100.0, boto3 and botocore to
  1.43.92, Schemathesis to 4.26.0 and Lucide React to 1.42.0. The lockfiles also
  refresh Ruff, platformdirs, ESLint, Playwright and React Virtual, alongside
  sse-starlette 3.4.11, compliance-trestle 5.1.0 and NumPy 2.5.3. Retention
  signing uses the reviewed botocore contract and refuses other versions. Docker
  requirements retain complete hash pins. The Pages artifact action uses the
  reviewed v5.0.1 commit.

- **MCP SDK 2.2 (V13-16).** The server uses the SDK's typed `MCPServer` API.
  Tool names, input/output schemas and CLI transport selectors remain unchanged.
  Description wording and relative indentation are preserved; Python 3.13 and
  later remove the common docstring margin during compilation. Both dependency
  declarations require `mcp>=2.2.0,<3.0`;
  future major updates stay isolated in Dependabot. SDK validation and ordinary
  handler failures use tool-error results; explicit MCP protocol exceptions
  retain their protocol error code. Out-of-root failures now use the SDK's
  generic tool-error text.
- **Catalog source corrections (V13-09).** CISA CPG 2.0 replaces the stale subset
  with 34 goal headings across six functions. CMMC Level 1 now uses the current 15
  FAR-based identifiers instead of 17 older NIST-style rows. NERC carries 13 current
  US standard headings as Tier C, with 15 approved future records and one pending
  record outside the assessed controls. EU AI Act and NYDFS date metadata preserve
  scope and transition distinctions. FDA's existing 2026-02-03 guidance reference
  was rechecked. These are non-frozen catalog-content changes, with no automatic
  ID equivalence or activation on elapsed dates. CMS/CJIS content follows separately.
- **Direct JSON catalog imports are validated before registration.** `evidentia catalog
  import` now loads the supplied catalog through the category-aware loader to derive its
  text depth. Malformed catalogs that previously passed import are rejected with exit 1;
  rejection leaves the existing catalog and manifest intact, including with `--force`.
- **Whole-repository `ruff format`.** `ruff format --check .` had failed on `main` for
  many releases while `ruff check .` stayed clean: 500 of 989 files still carried
  hand-wrapped lines narrower than the configured 120 columns, and neither CI nor the
  pre-push hook ever ran the formatter (the testing playbook had carried this as
  "format-the-world" debt since v0.7.0). One dedicated commit applies the unmodified
  output of `uv run ruff format .` under the locked ruff 0.16.5: 481 Python files and
  19 Markdown files (ruff 0.16 formats the Python code fences in Markdown; prose
  outside the fences is untouched). The AST of every changed Python file is identical
  to its previous version once docstring whitespace is normalized, so behavior does
  not change. `.pre-commit-config.yaml` moves from ruff-pre-commit v0.7.4 to v0.16.5
  (hook id `ruff-check`) so an opt-in pre-commit run formats the same way as the
  locked ruff instead of fighting it. `ruff format --check .` now runs as a second
  step of the CI `ruff` job, as pre-push check 18 (`check_ruff_format`) and in the
  tag-time gate suite's `full` scope, so the drift cannot come back.
- **Whitespace-only text is rejected at the API boundary with the standard 422** on
  the six request fields that carried a bare `minLength: 1`:
  `CatalogImportPayload.content`, `NextDueRequest.slug`, `MarkCompletedRequest.slug`,
  `WorkflowAdvancePayload.actor`, `VerifyRequest.content` and
  `MilestoneCreatePayload.description`. Such a value used to pass validation and fail
  later inside the stripping core model. The ai-gov register, update and acquisition
  requests keep their documented 400 `invalid_body` and publish the same non-blank
  pattern as documentation only.
- **SDR `metadata.updateSource`.** The FedRAMP Security Decision Record emitter writes
  the third metadata key as `updateSource`, the name SDR schema 1.1.0 requires; the
  status file's operator-facing field is still `source`.
- **`SaaSCollectorError` carries the HTTP status that produced it**, and
  `build_retrying`/`with_retry` accept an optional `retry_predicate` that replaces the
  type-based retry check with one driven by that status, so a caller can retry a 429 or
  a transient 5xx without retrying an auth failure or another 4xx.
- **The Okta collector (V13-03).** Every finding now carries authored `control_mappings`
  instead of the discarding `control_ids` shim; every request is wrapped in the new
  bounded retry (429 and the transient 5xx class); the manifest's coverage counts move
  from a hardcoded single row to four real per-resource-type rows; and the
  user-inventory finding's `raw_data` gains a full `status_counts` breakdown. No CLI, API
  or console surface changed.
- **`@tanstack/react-table` 8.20.5 to 9.2.4 (V13-19).** `GapTable` moves to the v9 API
  (`useTable` with an explicit `tableFeatures` set, `sortFn`, instance methods called on
  their instances); the rendered table and its sorting, filtering and density controls
  are unchanged and now covered by a component test. This is the single-dependency major
  bump the v0.12 isolation rule reserves for a scheduled migration, and the Dependabot
  `ignore` rule that held the major back is removed with it.
- **Withdrawn controls are no longer gaps.** A gap analysis against the full
  `nist-800-53-rev5` catalog reported all 182 withdrawn entries (AC-13, AC-2(10) and the
  rest) as CRITICAL missing gaps; the analyzer now skips them. The baseline catalogs never
  contained them, so their results are unchanged.
- **The four legacy crosswalks keyed on the 16-control sample are re-keyed to the full
  catalog** and renamed: `nist-csf-2.0_to_nist-800-53-rev5.json`,
  `iso-27001-2022_to_nist-800-53-rev5.json`, `nist-800-53-rev5_to_hipaa-security.json` and
  `nist-800-53-rev5_to_soc2-tsc.json` (whose name was already right). Keyed on
  `nist-800-53-mod`, between half and 61 percent of the rows in three of them named
  controls outside the sample and resolved to nothing; every row now resolves, and the
  sample itself still answers through the family. `scripts/catalogs/gen_crosswalks.py`
  regenerates all six hand-authored crosswalks byte for byte and gains `--check`.
- **The five OSPS Baseline crosswalks are keyed on the `osps-baseline` family at
  assessment-requirement level.** They declared a source framework
  (`osps-baseline-2026.02.19`) that was not a catalog and carried rows at control level
  (`OSPS-AC-01`) while the bundled catalogs hold assessment requirements
  (`OSPS-AC-01.01`), so no row ever resolved. Each requirement now inherits its parent
  control's upstream guideline mappings; six upstream target identifiers with
  transcription errors (`ID.AM.01`, `PR.A-02`, `PR.A-05`, `P0.3.1`, `P0.4.2`, `RV 2.2`)
  are normalized and named in their row notes; SSDF practice-level references are
  expanded to the practice's tasks. Provenance and the `self-attested-via-upstream`
  posture are unchanged; the generated crosswalks reference page carries the row counts
  and the resolution of every crosswalk.
- **The ISO/IEC 42001:2023 stub uses the published Annex A numbering.** It shipped 38
  sequential placeholders (`A.1` to `A.38`); it now carries the 38 Annex A control
  identifiers under their nine objectives (A.2 to A.10), with neutral titles. The NIST AI
  RMF crosswalk onto it, whose 23 rows targeted identifiers of the form `ISO42001.A.6.1`
  that matched nothing, is re-targeted onto the real identifiers (28 rows, `verification:
  self-attested`, confidence reflecting title-level correspondence only).
- **Catalog documentation matches the files.** The wiki's catalog inventory, the catalogs
  and crosswalks reference pages, the catalog and crosswalk concept pages, the contributor
  guide and the positioning document describe the tier as a redistribution posture and
  report text depth separately; the counts come from the manifest (107 catalogs: 58 A, 4 B,
  24 C, 21 D; 36 with full text, 71 with headings only). Links to a never-committed
  `ATTRIBUTION.md` now point at the contributor guide and the manifest's license columns.
  The OCC and FRB designators in the README and the positioning document read `OCC
  Bulletin 2026-13 / FRB SR 26-2`, as the catalog does.

### Removed

- **Cursor IDE support**, following Cursor's acquisition by SpaceX. Removed: the
  `.cursorrules` guardrail file, the Cursor sections of `docs/ide-setup.md` (now
  a VS Code guide), the Cursor walkthrough in the wiki's MCP client setup guide,
  the `.cursor/` yamllint scope, and the Cursor mentions in the README and the
  editor-config comments. The `.vscode/` workspace files, `.editorconfig`, the
  dev container, and the MCP server are unchanged; any MCP host that speaks the
  standard `mcpServers` stdio contract still works. Historical changelog and
  roadmap entries are left as written.

### Fixed

- **Pre-tag review fixes (2026-10-18).** The full pre-release review (eight reviewers,
  three probers; `docs/releases/reviews/security-review-v0.13.0.md`) closed two
  CRITICAL, eight HIGH and twenty-six MEDIUM findings before the tag. The
  configuration routes no longer disclose expanded server env values (CWE-526);
  request bodies can no longer name an unrelated credential env var (CWE-201); the
  API refuses to start on an unloadable RBAC policy file instead of falling back to
  the permissive default (CWE-636); `POST /api/risk/generate` confines
  `context_path` to the working directory and no longer echoes parser excerpts
  (CWE-22, CWE-209); the Okta admin lookup failure reads UNKNOWN instead of PASS;
  the nine v0.13 collectors emit COLLECT_STARTED, COMPLETED and FAILED audit events
  (CWE-778); the DNS-rebinding pin applies to internationalised hostnames
  (CWE-367); the SCN and SDR validators assert date formats and the SCR model
  validates its URI; read-only catalog loads follow a symlinked directory again;
  `EVIDENTIA_TEST_MODE=0` no longer zeroes the retry backoff; lone surrogates,
  non-finite numbers, far-future dates, blank milestone descriptions, NaN metric
  values and oversized inline inventories are refused with 400 or 422 instead of a
  500 or an unloadable record; `/api/oscal/verify` reports an unverifiable document
  as not valid and refuses identity pins it cannot check (CWE-347); provider error
  text stays in the server log; the auth and rate-limit middlewares key on the
  routing path and the API package floors Starlette at 1.0.1; the offline vLLM
  path reads `HOSTED_VLLM_API_KEY` (CWE-522); Tableau and Power BI cells are
  formula-neutralised (CWE-1236) and Power BI treats only a 404 as an empty table;
  `gap analyze` refuses signing flags with a format it cannot sign (exit 2); YAML
  timestamps in the CONMON state file load, a failed daemon poll is logged as a
  failure, `mark-completed` refuses future dates and the alert channels honour
  `--offline` (CWE-693); the scan CLIs end a write or save failure in one line,
  refuse Windows device names and refuse an enterprise-retention output that
  aliases the profile registry; the OSPS evidence probe, the docs link classifier,
  the Tier C row check and the pre-push OSPS filter close their fail-open gaps; the
  OpenAPI document declares the bearer scheme, an unknown `/api` path is a JSON
  404, and the `evidentia-api` wheel ships `py.typed`.
- **Package-root typing.** The seven `hatch_build.py` build hooks carry typed
  `initialize` signatures so `mypy packages/<name>` passes on each package root; the
  release checklist's typing gate runs mypy per package with `--strict-optional`.

- **Configuration diagnostic privacy and scope.** Omit configured model and
  endpoint values from the CLI and API air-gap report. Mark dependency
  telemetry as unverified and label console results as configuration only.
  Pending and unavailable checks have distinct states. The diagnostic does
  not establish network isolation or resolve every completion option.

- **Offline AI routing.** Use a dedicated local-server transport for Ollama
  and OpenAI-compatible servers, including vLLM. Offline calls ignore
  environment proxies, refuse redirects and bypass LiteLLM provider discovery,
  callbacks and shared client caches. Text messages, function schemas, structured
  output and streaming remain supported. In-process vLLM model loading is
  deferred pending qualification; operators must use a separately running local
  server. Online routing is unchanged. `EVIDENTIA_LLM_API_BASE` remains
  diagnostic-only. See the offline guide for provider endpoint settings and
  the roadmap for the in-process follow-up.
- **Generated risk review state.** Newly generated risks start unaccepted and
  unreviewed, with treatment PENDING and no treatment rationale. Generated
  author/time and model-inventory references come from application context and
  operator configuration. Analytical content and recommendations are retained;
  existing human-reviewed records still deserialize without resetting their state.
- **MCP signing documentation.** Correct the replay claim: schema-v1 signatures
  cover the selected payload, not the envelope timestamp or tool name. Signed
  bytes, schema and verification behavior are unchanged.

- Include the project Apache 2.0 license text in all eight Python wheels and
  source archives, with explicit license-file metadata and drift checks.
- Restore three altered lines in the root Apache 2.0 license text to the
  standard terms while preserving the project copyright notice.
- Report a fixed strict failure when the documentation audit cannot start
  the GitHub CLI, retaining the existing authentication and success paths.

- **Container registry authentication.** Authenticate required container builds
  to `dhi.io` with a dedicated public-image-read-only token. Missing access
  fails the build. Keep fork credentials unavailable, log out after the job,
  and retain all digest, platform, vulnerability and publication gates.

- **Console loading and markup.** Load the synthetic SCAP fixture asset only
  when an example is requested. Capture collection inputs before loading and
  reject stale, unmounted or invalidated completions. Preserve all 20 fixed
  demo cases, exact downloads and the strict response decoder. Badge labels
  use inline HTML inside paragraph descriptions, and Vite resolves the source
  alias with the ES module directory in both supported config loaders.

- **Console development checks.** Badge and Button export their components
  without unused variant-helper exports. The entry point imports its selected
  router from a dedicated module, preserving normal and demo navigation while
  resolving the three Fast Refresh lint warnings. Source lint excludes only the
  unchanged Asciinema 3.15.1 minified publisher artifact; every other path retains
  its existing rules.

- **Quality corrections.** Catalog listing and diagnostics distinguish missing
  optional support from broken imports. PostgreSQL collection opens an explicit
  transaction for its temporary-table privilege probe and stops when the probe
  savepoint cannot be restored. Secondary transaction-cleanup interruptions
  preserve the directly captured probe failure. Fuzz harness cleanup preserves
  the original parser failure, and the local SAM TLS fixture stops at EOF.
  Reviewed dead code and ambiguous variable names are removed, and regression
  tests cover the corrected failure paths.

- **Registry TLS minimum.** Every registry HTTPS context now explicitly requires
  TLS 1.2 or later. Certificate trust, hostname verification and disabled key
  logging remain enforced; a weaker context default cannot lower the protocol floor.

- **SAM transport test portability.** Native HTTP response fixtures use
  bounded loopback TCP sockets on every supported platform, preserving the
  connection, parsing, deadline and cleanup checks.
- **MCP scope and signing dispatch.** Real protocol calls on the prior locked
  SDK 1.29.1 could bypass wrappers attached after server construction. The typed
  dispatch path now checks scope before handler or signer execution. Malformed
  identity metadata cannot inherit a permitted fallback. Signed payloads use
  the JSON representation delivered to the client, and an enabled signer
  factory returning a non-callable value fails instead of silently disabling
  signing. The existing payload-only signature envelope is unchanged.
- **CI failure propagation and dependency identity.** Frontend unit-test failures
  now fail their existing job. Container catalog smoke checks cannot lose a
  producer failure when shortening output, and scheduled catalog regeneration
  propagates pipeline errors. Scoped CI workflows pin uv and reject stale
  project locks while retaining their existing groups and extras. PR fuzzing
  also runs for bundled data and dependency-declaration changes.
- **Fuzzing toolchain compatibility.** Keep catalog source mappings importable by
  the pinned Python 3.11 fuzzing image. Each harness now imports before packaging,
  so unsupported syntax fails directly instead of becoming a missing-module error
  in every packaged fuzzer.
- Render control titles, statements, guidance and family text literally in CLI
  catalog views, including bracket-like source text that previously raised markup
  errors. Correct the historical CMS ARS 5.1 edition date to 2023-07-26.
- **YAML catalog imports.** Non-string mapping keys reject before JSON conversion
  can coerce or collapse source cells; rejected imports preserve installed files.
- **Nested gap requirements.** Gap analysis now visits active enhancements at every
  depth and excludes every descendant of a withdrawn control. Inventory matching
  also searches every depth by ID or title with the existing fuzzy thresholds.
- Accept unquoted YAML date fields in API catalog imports. Unsupported YAML values return 400 before replacing an installed catalog. Render imported source and license strings literally in CLI output.

- Correct NYDFS CISO, governing-body, Class A monitoring and notice headings; add section 500.24. Prior evidence tied to the corrected IDs needs review. Keep EU AI Act Article 27 date metadata within its Annex III and deployer scope.

- **Catalog license links in the console.** The license view now reads the API's
  `source_url` and `license_url` fields instead of a nonexistent `url` field.
- **Native catalog metadata preservation.** Loading native catalogs now retains
  declared family hierarchy and existing EU risk-category and legacy-note fields.

- **UI build dependency security.** The `js-yaml` override now requires at least
  4.3.2, fixing [CVE-2026-84375](https://github.com/nodeca/js-yaml/security/advisories/GHSA-2883-xcg3-v3hh)
  in development tooling. Frontend CI, release builds and the dev container use
  Node 24, matching the supported engine range of the current `jsdom` dependency.
- **Catalog import preservation and OSCAL source selection.** The API validates
  JSON and YAML imports in a temporary file before replacing an installed catalog,
  preserving the existing catalog and manifest when validation rejects a forced
  replacement. CLI profile imports now honor `--catalog`; the resolver includes
  top-level controls and recursively nested groups. `resolve_profile()` gains an
  optional keyword-only `source_catalog_path` override for a single-import profile.
  An explicit override with multiple imports fails because its source is ambiguous.
  Direct CLI and API imports tolerate denied temporary-directory removal without
  recursive cleanup on Python 3.12 POSIX systems. API framework IDs reject trailing
  newlines and Windows device basenames, and resolved destinations must remain
  inside the user catalog directory.
- **Crosswalk lookup cost.** Mapping lookups use a control-ID index instead of
  scanning the whole graph for every gap. Mapping order, duplicate rows, incremental
  loads and returned report content are preserved.
- **Published schema and runtime agree on non-blank strings.** `NonBlankStr`
  (`evidentia_core.models.common`) carries `minLength: 1` plus the full Python
  whitespace class, and every stripping core model uses it, so a schema-driven client
  can no longer produce a value the runtime rejects (the 2026-09-06 stateful DAST run
  generated a lone U+0085 owner). A regression gate over `openapi.json` fails if a new
  `minLength: 1` string ships without the pattern.
- **Stateful DAST harness isolation.** Each Hypothesis example starts with fresh
  registry and catalog stores; state left behind by earlier examples changed which
  link-derived rules were available on replay and surfaced as
  `FlakyStrategyDefinition` in CI.
- **FedRAMP CR26 pins re-verified (#275).** The vendored `common-definitions` (0.3.0)
  and `security-decision-record` (1.1.1) schemas are byte-identical to
  `FedRAMP/schemas@c3ed146` again; `FedRAMP/rules` did not move, so the KSI and FRR
  catalogs are unchanged. (Both pins moved again in the 2026-10-18 re-sync recorded
  under Changed: common-definitions ships at 0.4.1 from `0e836c0d`.)
- **The `catalog pin` promise is withdrawn (V13-14).** `api-stability.md`,
  `v1.0-transition.md` and the wiki's frozen-surfaces and catalog-inventory pages described
  a `catalog pin <framework> <version>` command as the operator escape hatch for bundled
  catalog drift; the verb never existed. The pages now describe the real one: import the
  catalog copy assessed against with `catalog import`, which shadows the bundled catalog
  under the same id, and confirm with `catalog where`. The verb is not built (v0.13 plan,
  ratified answer 8).
- **`api-stability.md` section 1 described models that never existed (V13-11).** Seven
  rows named module files with no definition anywhere under `packages/*/src`
  (`vendor.py`, `vendor_finding.py`, `vendor_manifest.py`, `assessment.py`, `claim.py`,
  `oscal_profile.py`, `governance.py`) and sixteen class names had no definition, while
  seven real model modules (`fedramp_ksi`, `gap_diff`, `model_risk`, `obligation`,
  `risk`, `threat`, `traceability`) had no row. The table now lists the real modules and
  classes with paths relative to `evidentia_core/`, and the gate above keeps it that way.
  Not a breaking change: no operator could have depended on a class that did not exist.

## [0.12.1] - 2026-09-05

**Theme**: *Container rebuild on a fresh hardened base (day-N CVE response),
carrying the v0.13 cycle's opening batch.* A rebuild patch in the v0.10.18
pattern: the 2026-08-31 weekly rescan of the published v0.12.0 image surfaced
three High openssl CVEs (DEBIAN-CVE-2026-14456, -14457 and -18798; openssl
3.5.6, fixed in 3.5.7) with the fix available upstream, and the standing
policy is "a fix is available, so rebuild the published image on a fresh
base". Both pinned bases move to their current digests (the drift the
base-freshness sentinel flagged in issue #258), the image is rebuilt,
smoke-tested, re-signed and re-attested end to end, and the post-publish
rescan re-verifies the published image afterwards. The two open Dependabot
advisories (transformers, browserslist) close in the same release.

Because a tag ships everything merged to `main` since the prior tag, this
one also carries the v0.13 cycle's opening work: Python 3.14 support with
the `requires-python` cap lifted to `<3.15`, the OSCAL empty-array
conformance fix, the `occ-sr-26-2` designator correction with its
deprecation aliases, the retirement of the "cryptographic CIMD signatures"
misnomer, the roadmap-gate and FedRAMP-generator hardening, the Dependabot
cooldown-spec fix, and the routine dependency batches (including
compliance-trestle 5.0). Full suite at tag time: see the release notes.

**Deferred to v0.13.0**: the FedRAMP CR26 schema re-vendor flagged by the
schema-watch sentinel (issue #275; common-definitions 0.2.1 → 0.3.0 and SDR
1.0.3 → 1.1.1, NOTICE-level), and the class-level non-blank string type for
the remaining `min_length=1` fields (the DAST fix below covers the two
fields the scanner reached).

### Security

- The container's two pinned bases move to their current digests: the
  `python:3.13-slim` builder (`ffb752e…` → `9d2e5553…`, also synced in
  `release.yml`'s pip-compile step and `Dockerfile.demo`) and the
  `dhi.io/python:3.13` runtime (`e512071…` → `fec89928…`). The 2026-08-31
  post-publish rescan of the published v0.12.0 image found openssl 3.5.6
  carrying DEBIAN-CVE-2026-14456, -14457 and -18798 (High 7.5, fixed in
  3.5.7); the rebuilt image picks up the patched base.
- `transformers` 5.8.0 → 5.15.1 in the lock (GHSA-xrqw-3rrv-vx5w, path
  traversal in `save_pretrained`; reachable only through the optional
  `faithfulness-semantic` extra, never in the container closure) and
  `browserslist` 4.28.2 → 4.28.9 in the UI lock (GHSA-73wf-gq98-2v4g,
  build tooling only).

### Added

- **Python 3.14 support** (closes #212): `requires-python` lifted to
  `>=3.12,<3.15` across the workspace after litellm 1.98.x raised its own
  ceiling (the documented removal trigger), with 3.13/3.14 trove
  classifiers and 3.14 pytest legs on all three OSes. The cap deliberately
  stays at `<3.15`, matching litellm, because it prunes the resolver fork
  that used to error every Dependabot run.
- A drift gate for the web console's demo fixtures: every catalog entry in
  `fixtures.ts` must name a real `frameworks.yaml` id and carry its exact
  version string (the stale "Rev 5 (2023)" string it now prevents is
  fixed).

### Changed

- The model-risk catalog's designators are corrected (V13-15): the catalog
  id is now `occ-sr-26-2`, naming "OCC Bulletin 2026-13 / FRB SR 26-2"
  (the FRB letter carries no leading zero and the OCC bulletin no "a"
  suffix), and the bundled ConMon cadence slug is now
  `occ-2026-13-model-risk`. Live docs swept to the corrected designators.
- The "cryptographic CIMD signatures" misnomer is retired from every live
  document (V13-12): the real mechanism is `SignedToolOutput` at the
  FastMCP dispatch layer (shipped v0.9.7/v0.9.8). CIMD is an OAuth
  client-metadata document and signs nothing.

### Deprecated

- Framework id `occ-sr-26-02`: resolves through a loader alias with a
  `DeprecationWarning`; scheduled for removal in v1.0.0.
- ConMon state key `occ-2026-13a-model-risk`: both state-file readers
  migrate it to `occ-2026-13-model-risk` on read (the new key's value wins
  when both are present) with a `DeprecationWarning`; scheduled for
  removal in v1.0.0.

### Fixed

- `POST /api/ai-gov/register` no longer rejects a schema-compliant request:
  the descriptor `name`/`purpose` fields now publish an engine-independent
  non-blank `pattern` that spells out every code point Python's `str.strip()`
  removes, so the OpenAPI schema and the strip-then-`min_length` runtime
  agree in every regex engine (the 2026-09-03 stateful DAST run generated a
  lone U+00A0, which `\S` admitted and the runtime stripped to empty).
- The weekly "Dependabot Updates" uv job no longer errors: `typer >=0.27`
  (blocked by our deliberate `<0.27` cap) and `rich >=15` (blocked by
  instructor's `<15` cap) are ignored with removal triggers, instead of
  being retried into a `dependency_file_not_resolvable` job error.
- The OSCAL emitters no longer write empty optional arrays: a zero-gap
  Assessment Results omits `observations`/`findings`, and a POA&M whose
  severity filter selects no gaps omits `observations`/`risks` (OSCAL
  minItems=1 forbids the empty form; trestle >= 5.0 enforces what the 4.x
  line tolerated, and the round-trip conformance test caught it the moment
  the isolated trestle 5.0.0 bump arrived). Verified against both trestle
  4.2 and a 5.0 overlay.
- `check_roadmap_currency.py`'s A5 ordering key (V13-21): a bare cycle
  heading now ranks above its own concrete releases, matching the file's
  actual layout, and `vX.Y+` no longer collides with `vX.Y`.
- The FedRAMP baseline invariant gate in `gen_fedramp_cmmc.py` raises
  `RuntimeError` instead of bare `assert`, so `python -O` can no longer
  compile the gate away (V13-21).
- `gen_fedramp_cmmc.py` no longer writes catalog files at import time: the
  emits run only under `__main__`. Importing the module used to silently
  regenerate the four FedRAMP baselines as stage-1 pointer files, stripping
  every title and description until the stage-2 enrichment reran.

## [0.12.0] - 2026-08-22

**Theme**: *Pre-1.0 hardening — the project's promises become enforceable.*
The ratified LEAN cycle between the v0.11 federal wave and the v1.0
candidate line. Its through-line is that three NORMATIVE documents which had
been binding on paper since v0.9.7 gained mechanical teeth, and each one
found something when it did: the api-stability contract gained a gate
(`check_public_surface.py`) whose first run exposed four §5 frozen imports
that had never resolved on any shipped release, two of them naming
collectors that were never built; the deprecation calendar executed its
first scheduled removal (the `evidentia_ai.eval` shims) and made its first
REST deprecation machine-readable (RFC 8594 on `set-omb-impact`); and the
FedRAMP CR26 emitter's "cheapness" re-verify found that `SDR-CSO-FRR` is a
MUST the v0.11 emitter had left empty, closed by the new `fedramp-frr-2026`
catalog and `fedRampRequirements` block. Alongside: CLI↔GUI parity reaches
**100%** by shipping the five federal AI-governance consoles rather than
reclassifying them; the vendored CR26 schemas are re-synced byte-identical
to upstream now that FedRAMP has merged the `$ref` fix Evidentia carried as
a local delta; the container rebuilds on the current DHI base; the
Dependabot batches stop being poisoned by uncapped majors; the v1.0
professional-review protocol and the freeze-candidate register are
committed; and the repo root is tidied from 19 to 12 tracked files — a
move that itself exposed, and fixed, a fidelity bug in the required OSPS
evidence gate. Late in the cycle the same instinct was turned on the bundled
data itself, and it found the largest defect of the release: **all four
FedRAMP Rev 5 baselines had the wrong control membership**, the Low baseline
missing six entire families because a generator truncated a family-ordered
list. That correction changes FedRAMP gap-analysis output for every existing
user and is the first entry under *Fixed*. 97 bundled catalogs. Four issues
closed (#134, #219, #239, #248). Full suite 5099 passed.
Three PRs (#250, #251, #252) plus the release-preparation branch, all through
the merge queue green.

### Added

- **`conmon ksi` now emits the SDR's `fedRampRequirements` block (SDR-CSO-FRR);
  new `fedramp-frr-2026` catalog — 97 bundled catalogs.** The v0.12 plan gated
  the "FRR statements" extra on a cheapness re-verify against the post-08-14
  schema set. The re-verify found something the plan missed: **`SDR-CSO-FRR`
  is a MUST** — the SDR "MUST include at least" an explanation, verification,
  validation, and related statements *for each applicable FedRAMP rule* — and
  the v0.11 emitter wrote `fedRampRequirements: []`. That satisfies the
  *schema* (the array is required, its contents are not) but not the *rule*:
  an emitted SDR was schema-valid and rule-incomplete, and the emitter's own
  docstring framed FRR as "out of scope" rather than as a gap. v0.12 closes it
  structurally, mirroring the KSI block exactly: the operator's status file
  gains a `requirements:` map keyed by FRR ID (`FrrRequirementEntry`: status +
  implementation / validation / assessment statements), IDs are checked
  against the new **`fedramp-frr-2026`** catalog, and the block is emitted in
  sorted-ID order with coverage reported on the console — separately from,
  and more loudly than, the KSI coverage, since the KSI obligation is a SHOULD
  and this one is a MUST. Back-compat: v0.11 status files with no
  `requirements` key still load and emit `[]`; the coverage line is what
  surfaces the gap. **Nothing is invented** — the statements are
  operator-authored governance prose, exactly as KSI statements are.
  The catalog (`scripts/catalogs/gen_fedramp_frr.py`, a `--check`-gated
  generator that reuses the KSI generator's pinned fetch + sha256 check so the
  two cannot disagree about the dataset) holds the **180 CR26 rules whose
  upstream `affects` names Providers, across 15 families**. Rules addressed to
  FedRAMP itself, assessors, or agencies are deliberately excluded: an SDR is
  the provider's record, and listing obligations a provider cannot implement
  would make the coverage report noise. Each entry carries the rule's force
  (MUST / SHOULD / MAY), its applicability (all / 20x / rev5), and upstream's
  `following_information` sub-points verbatim; the 29 rules defined only per
  certification class (`varies_by_class`) take the class-C statement as the
  description with every variant preserved in guidance — the same handling
  the KSI catalog uses. `evidentia catalog show fedramp-frr-2026` is therefore
  a prioritised to-do list. Tests: 14 new emitter/model/coverage tests (RED
  first), 4 CLI tests, 7 catalog-content tests. Catalog-count claims updated
  96 → 97 across README, the console's nav rail (which had been sitting at a
  stale 95), and the living docs; dated ship records are left as written.
- **The five v0.11 federal AI-governance verbs now have a web console — CLI↔GUI
  parity reaches 100%.** `ai-gov set-practice` ships as a form in the `/ai-gov`
  system detail panel, gated on the system already carrying an M-25-21
  high-impact assessment (the API 400s without one, so the console shows
  guidance instead of letting the operator hit that error) and revealing the
  CAIO waiver fields only for `waived` status, per M-25-21 §4(a)(ii). The four
  `ai-gov acquisition` verbs ship as a new **`/ai-gov/acquisitions`** console:
  register form, list, and a detail panel carrying the M-25-22 §4
  lifecycle-progress roll-up plus the set-phase form.
  **Backend first**: the five routes previously returned bare
  `dict[str, Any]`, so `openapi.json` described them as
  `{"additionalProperties": true}` and the generated TypeScript was an index
  signature with no field information — the console would have been typed
  against `unknown`. They now declare real response models
  (`SetPracticeResponse`, `RegisterAcquisitionResponse`,
  `ListAcquisitionsResponse`, and `AcquisitionDetailResponse`, shared by show
  and set-phase), so the regenerated types carry actual fields. A new
  `tests/unit/test_openapi_response_models.py` pins this, including that a
  named-but-empty model cannot satisfy it vacuously.
  `AppLayout`'s nav matching also becomes longest-prefix: a nested route like
  `/ai-gov/acquisitions` no longer lights up its parent's rail entry and take
  its breadcrumb.
- **`version` and `init` reclassified from `api-only` to `exempt`.** Neither is
  GUI debt. `version` is chrome — the running version renders in the sidebar
  footer on every screen, read live from `GET /api/version` — and a dedicated
  route would duplicate always-visible chrome. `init`'s onboarding wizard **is**
  shipped in the GUI; it lives at the index route, which has no `path=`
  attribute for the parity checker's route model to match. Both carry that
  reasoning in `docs/cli-gui-parity.yaml`.
  Net distribution: **104 full / 0 api-only / 0 cli-only / 13 exempt = 100.0%
  GUI coverage** (was 99 / 7 / 0 / 11 = 93.4%). Five of the seven closed by
  shipping console; two by honest reclassification. The parity claims in
  `capability-matrix.md`, `enterprise-grade.md`, `positioning-and-value.md` and
  `ROADMAP.md` are updated to match, and state the honest reading — *104
  shipped consoles plus 13 by-design exemptions*, not "every verb has a route".
- **`evidentia_core.gap_store.GapReportRepository`** — an explicit-root
  handle on the gap-report store. A frozen-slots dataclass whose mandatory
  `root` is resolved once through `get_gap_store_dir(root)`, with `save` /
  `load_latest` / `list` / `load_by_key` delegating to the existing module
  functions under that bound root, so a caller can hold a store handle
  instead of depending on ambient process state. Ships with
  `GapStoreRootChangedError` and an optional `root_revalidator` hook. New
  companion `evidentia_api.routers.gaps.create_stored_report_read_router(repository)`
  builds a narrow read-only router (`GET /gap/reports/{key}`) over one
  repository — an embedding seam, **not mounted by `create_app()`**, so no
  route or OpenAPI surface changes. The existing stored-report route is
  refactored onto the same shared helpers, behaviour-preserving. Additive:
  three new public symbols, nothing renamed or removed. Documented **public,
  provisional** — see
  [`v1.0-freeze-candidates.md`](docs/v1.0-freeze-candidates.md) §4, which
  flags `root_revalidator` for removal rather than freeze if it still has no
  caller at v1.0.
- **`scripts/check_public_surface.py` — the api-stability contract is now
  mechanically enforced.** `docs/api-stability.md` has been NORMATIVE since
  v0.9.7, but nothing had ever verified it. The new gate (a) executes every
  import statement in §5's frozen list, (b) diffs the frozen MCP tool table
  against the tools `build_server()` actually registers, and (c) asserts
  every frozen env var still appears in `packages/*/src`. It is *doc-driven*
  — expectations are parsed out of `api-stability.md` rather than duplicated
  in the script — so the document cannot drift away from its own
  enforcement. Wired into the `consistency` gate scope (`run_gate_suite.py`,
  so it blocks in `consistency.yml` on push/PR/merge_group) and the pre-push
  hook, which goes from 16 to 17 blocking checks.
- **`docs/v1.0-freeze-candidates.md`** — the surface delta between what the
  NORMATIVE contract covers and what actually ships, with a proposed
  disposition (FREEZE / FREEZE-provisional / LEAVE UNFROZEN / DECIDE) for
  each candidate: 43 unfrozen env vars grouped by the promise each deserves,
  the v0.11.0 federal library surfaces, the new gap-report repository seam,
  and the `Finding` / `SecurityFinding` **inversion** — where the published
  "remove the alias at v1.0.0" plan is really a class rename that would
  change the OpenAPI schema title, with a three-step non-breaking plan to
  execute it. Freeze decisions land in `api-stability.md`; this document is
  a proposal register, not a contract.
- **`docs/releases/reviews/safeguards-resweep-2026-Q3.md`** — the quarterly
  safeguards re-sweep record (issue #134): every scheduled safeguard
  confirmed still enforced, plus the findings below.
- **`docs/releases/plans/v1.0-review-protocol.md`** — the acceptance program
  v1.0.0 must pass: three reviewer lenses (GRC domain expert, hands-on
  operator, security/supply-chain), the frozen-candidate rule (`rc.N`, and a
  release is a re-tag of the reviewed tree), an 8-scenario pack with
  expected-output fixtures, a 7-dimension rubric where any score of 1 blocks
  the release, a reproducible issue ledger, the exit rule, and explicit
  rules of engagement — reviewer identities are never published without that
  reviewer's separate written authorization, and acceptance testing is not
  marketing permission. Reviewers are identified by role, never by name. The
  document is LIVING, with update triggers on every release tag in the
  v0.12 → v1.0 window. It authorizes no reviewer contact; outreach is a
  separate maintainer gate.
- **RFC 8594 deprecation signalling for REST operations** — new
  `evidentia_api.deprecation` module with `deprecation_headers()` (pure
  header construction) and `DeprecationAwareRoute`, an `APIRoute` subclass
  that makes FastAPI's existing `deprecated=True` flag drive wire behaviour
  as well as the OpenAPI document. Applied to `POST
  /api/ai-gov/systems/{system_id}/set-omb-impact`, which now answers with
  `Deprecation: true` and `Link: </api/ai-gov/systems/{system_id}/set-high-impact>;
  rel="successor-version"` on success *and* on deliberately-raised 4xx (a
  client probing an unknown ID still learns the verb is going away). The
  operation is flagged `deprecated: true` in `openapi.json`, which carries
  through to the generated TypeScript types as `@deprecated`, and carries an
  `x-successor-version` extension naming its replacement. **No `Sunset`
  header is emitted**: `docs/deprecation-calendar.md` commits to a removal
  *release* (v1.0.0), not a calendar date, and RFC 8594 §3 `Sunset` is an
  HTTP-date — publishing a guessed timestamp would be a machine-readable
  promise the project has not made.

### Fixed

- **All four bundled FedRAMP Rev 5 baselines had wrong control membership;
  every one is corrected. Control counts change, so FedRAMP gap-analysis
  output changes for existing users.** Low **125 → 156**, Moderate
  **329 → 323**, High **404 (401 unique) → 410**, LI-SaaS **150 → 156**.
  The generator derived Low and LI-SaaS by truncating Moderate
  (`[c for c in FEDRAMP_MODERATE if "(" not in c][:125]` and `[:150]`), and
  because the source list is family-ordered that silently dropped **every
  family from PS onward**: the shipped Low baseline was missing **PS, RA, SA,
  SC, SI and SR in their entirety**: 57 controls, including `RA-5`
  (vulnerability monitoring), `SC-7` (boundary protection) and `SI-2` (flaw
  remediation). The truncation also cut through the families either side
  of the boundary, so Low gains **69 controls in total** and sheds 38 (12 of
  them `PM`) for a net 125 → 156. Independently, Moderate and High carried
  33 `PM` and 9 `PT`
  controls that **SP 800-53B Tables 3-13 and 3-15 allocate to no baseline**,
  High carried all four controls **withdrawn** in Rev 5 (`CM-8(5)`,
  `CP-2(4)`, `SA-12`, `SC-13(1)`) and Moderate carried `CM-8(5)`, and High
  listed `AC-4(21)`, `AC-6(7)` and `MA-3(3)` twice. The control *text* was correct throughout, which is why
  this survived many releases invisibly: nothing asserted membership.
  **What this means for you:** a `gap` run against `fedramp-rev5-low` now
  evaluates 156 controls where v0.11.2 evaluated 125, so a stored coverage
  percentage from a prior release is **not comparable** to a v0.12.0 one;
  the denominator moved, and previously it was wrong. Re-run any FedRAMP gap
  report you rely on. Membership now comes from the FedRAMP PMO's own OSCAL
  profiles (published 2024-09-24), vendored with provenance and per-file
  SHA-256 at `scripts/catalogs/upstream/fedramp-rev5-baselines.json`, and is
  held there by build-time invariants plus regression tests asserting counts,
  uniqueness, strict Low ⊆ Moderate ⊆ High nesting, no `PM`/`PT`, no
  withdrawn ids, and the presence of the specific controls the truncation
  dropped. `GSA/fedramp-automation` has been deleted upstream, so the
  provenance points at `OSCAL-Foundation/fedramp-resources`. **Known
  limitation:** LI-SaaS selects the same control set as Low; the FedRAMP
  Tailored distinction lives in a per-control method property (ATTEST /
  ASSESS / CONDITIONAL / NSO / FED) which the pointer catalog does not yet
  represent.

- **`evidentia[worm-s3]`, `[worm-azure]` and `[worm-gcs]` were
  uninstallable, and had been since v0.11.0.** Each extra pinned
  `evidentia-core[worm-*]>=0.10.0,<0.11.0` while the base dependency moved
  with the release, so the two ranges no longer intersected and
  `pip install "evidentia[worm-s3]"` failed outright with
  `ResolutionImpossible`, on a documented install path that
  `docs/worm-backends.md`, `docs/audit-chain-of-custody.md` and the README
  all tell operators to use. The version sweep could not see it: the bumper
  builds its search pattern from the version being bumped *from*, so a pin
  that falls one minor behind stops matching and is then invisible to every
  later bump. Both the pins and that blind spot are fixed:
  `check_version_consistency.py` now asserts, no matter how far a pin has
  drifted, that **every intra-workspace pin's lower bound is the current
  version**, across `[project.dependencies]` and every
  `[project.optional-dependencies]` group.

- **FedRAMP baselines advertised 20 control families while covering 18.**
  Removing the `PM` and `PT` controls left both families declared with zero
  members, and `ControlCatalog.families` is documented as the families *in
  this catalog*, and the GUI renders that count verbatim, so FedRAMP Moderate
  read "323 top-level controls (20 families)", naming Program Management and
  PII Processing as in scope when neither is. The generator now derives the
  family list from the controls actually present, matching what the loader
  already does for OSCAL-sourced catalogs.

- **Container base rebuilt on the current DHI digest** (`Dockerfile`
  `sha256:0815063751f2…` → `sha256:e512071462b6…`), closing issue **#248**.
  The `post-publish-rescan` sentinel had failed three consecutive weeks on
  **7 fixable `util-linux` advisories** in the published v0.11.2 image
  (DEBIAN-CVE-2025-14104, -2026-13595, -2026-27456, and -2026-53612 through
  -53615) — the "a fix is now available, rebuild the image" signal the gate
  exists to raise. The 2026-08-17 rescan ran 67 minutes *after* v0.11.2
  published, so it was scanning the current image, and the base-freshness
  sentinel confirmed a fresher base existed a day later. Reachability is low
  — the image is distroless, with no shell or `apt`, and the Python process
  never invokes these binaries — but `SECURITY.md` § Supported versions
  promises the latest patch carries no disclosed advisories, so it does not
  get to sit. Found by the quarterly safeguards re-sweep (see
  `docs/releases/reviews/safeguards-resweep-2026-Q3.md` §2.2, which also
  records the release-prep re-check).
- **`docs/api-stability.md` §5 listed four import paths that never resolved.**
  The new public-surface gate's first run found them; each raised
  `ImportError` / `ModuleNotFoundError` on every release that shipped the
  list. `GapFinding` → **`GapStatus`** (no `GapFinding` symbol has ever
  existed in the codebase — the same phantom is corrected in §1's `gap.py`
  row); `from evidentia_core.poam import POAMState, Milestone` →
  **`from evidentia_core.models.gap import …`** (the `poam` package exports
  state *helpers*, not the models); `evidentia_collectors.vendor_risk` → the
  real per-vendor modules **`evidentia_collectors.bitsight`** and
  **`evidentia_collectors.securityscorecard`** (no `vendor_risk` module has
  ever existed), **dropping `RiskReconCollector` and `UpGuardCollector`,
  which were never built**; `SmtpChannel` / `WebhookChannel` → the real
  **`SMTPAlertChannel`** / **`WebhookAlertChannel`** (plus `SMTPConfig` /
  `WebhookConfig`). **Not a breaking change** — a path that never resolved
  cannot have been depended on; this retires a false promise in a NORMATIVE
  document. Recorded in the api-stability revision history.
- **`docs/pre-push-gate.md` documented 7 blocking checks; the hook ran 16.**
  The doc had not been updated since v0.10.7 while the hook grew each cycle.
  The table now enumerates all 17 (including the new
  `check_public_surface`), numbering matches the hook's own header comment,
  and that header is named as the authoritative list.
- **`docs/v1.0-transition.md` currency** — the v1.0 acceptance gates sat
  all-unchecked from v0.8.6 through v0.11.2 although three had been
  satisfied for releases. Each gate now states its evidence, the unmet ones
  state what blocks them, and the stale "`docs/api-stability.md` (TBD doc)"
  parenthetical is retired (that doc has been NORMATIVE since v0.9.7). The
  v0.8.5-era narrative body is deliberately preserved as authored, with a
  header explaining that it is read as history.

### Changed

- **Repo-root tidy (Option B-lite): seven files move out of the root.** The
  root is the first thing a visitor and every tooling scan sees; it had grown
  to 19 tracked non-dot files, most of them project process documents that
  belong with the docs they describe. Moves, all `git mv` (history
  preserved): `Evidentia-Architecture-and-Implementation-Plan.md` →
  `docs/architecture/`; `OSPS-CONFORMANCE.md` and `EOL.md` → `docs/`;
  `CONTRIBUTING.md` and `CODE_OF_CONDUCT.md` → `.github/` (GitHub's
  community-profile detection honours that location natively, and the
  repo's own OSPS collector already probes both the root and `.github/`
  paths); `codecov.yml` → `.github/` (a documented Codecov config location);
  `check-docs-health-patterns.yaml` → `scripts/`, beside the script that
  reads it. Root tracked non-dot files 19 → 12. `README.md`, `SECURITY.md`,
  `GOVERNANCE.md`, `LICENSE`, `CITATION.cff`, `CHANGELOG.md`, and
  `.well-known/security.txt` are deliberately unchanged — they are the
  surfaces external tooling and the security-contact standard locate by
  fixed path.
  Every referencer was updated by category rather than by blanket
  substitution, because several hits are OSPS Baseline *catalog data* where
  the filename is control text, not a path: the three path constants
  (`check_docs_health.BASE_CONFIG_PATH`, `verify_osps_conformance.CONFORMANCE_DOC`,
  the OSPS conformance test), the wiki-mirror `MIRRORS` tuple and the
  `sync-wiki.yml` paths filter, `version_tracked_files.yaml`, the
  `security-insights.yml` policy URLs, and **seven absolute evidence URLs in
  `OSPS-CONFORMANCE.md` itself** — those last ones passed the local verifier
  only because `main` still carried the old paths at the time; they would
  have 404'd, and turned the required `verify-osps-conformance` check red,
  the moment this merged. All 17 distinct evidence targets now resolve
  against the post-move tree. The 36 relative cross-links the docs-health
  gate flagged are rewritten; the `filename:OSPS-CONFORMANCE.md` first-mover
  search claim is unaffected (GitHub's `filename:` qualifier matches the
  basename in any directory).
- **`verify_osps_conformance.py` now probes evidence against the commit under
  test, not a hardcoded `main`.** The chore above exposed a fidelity bug in the
  required `verify-conformance-evidence` gate: its `blob`/`tree` probes were
  built with `?ref=main`, so any PR that correctly *moved* an evidence file
  could never pass — `main` still had the old path, the new path 404'd, and
  the check went red on a change that was right. Yet the workflow's own header
  says its purpose is catching renames of evidence files; it has to be able to
  pass the rename that fixes the links, too. The probe ref is now
  `GITHUB_SHA` when set (the PR's merge commit on `pull_request`, the queue
  candidate on `merge_group`, the pushed commit on `push`), falling back to
  `main` when absent (the weekly cron and local runs keep the original
  main-HEAD link-rot semantics). Tags and branch refs are repo-level objects
  and are unaffected. Proven against real refs: the same document yields
  **7 × 404** probed against `main` and **57/57 resolved** probed against the
  chore commit. Five new unit tests pin the ref selection (RED first).

- **Vendored FedRAMP CR26 schemas re-synced to upstream `ae43ae29`
  (2026-08-15); the `$ref` local delta is retired.** Upstream fixed the
  cross-document `$ref` defect on 2026-08-11 (their issue #11 → PR #15: the
  JSON Pointer moved from the URI path into the fragment, as JSON Schema
  2020-12 requires) — exactly the rewrite the vendored SDR schema had carried
  locally since the 2026-07-18 re-vendor. Both vendored files
  (`fedramp-security-decision-record-schema-2026-06-24.json` 1.0.0 → 1.0.3,
  `fedramp-common-definitions-schema-2026-06-24.json` 0.1.1 → 0.2.1) are now
  **byte-identical to upstream**, verifiable by `git hash-object` against the
  `blob_sha` pins in `UPSTREAM.json`, which records `local_delta: null` for
  both. The same sync absorbs upstream's 2026-08-14 five-schema
  description/validation pass and the advisor/assessor 0.1.1 → 1.0.1
  Marketplace-field moves that had the `fedramp-schema-watch` sentinel red as
  MAJOR drift since 2026-08-12. The schema changes are additive for the
  emitter's purposes — the only new `required` (`isOverdue` on
  `vulnerabilityDetail.overdueStatus`) is in a definition `conmon ksi` never
  emits — and `additionalProperties` remains absent, so the emitted metadata
  block stays valid. The FedRAMP/rules consolidated-rules blob is unchanged,
  so the bundled `fedramp-ksi-2026` catalog content is identical; only the
  repo-commit pin moved. The drift sentinel runs clean against the new pins;
  the 16 emitter and 8 CLI round-trip tests validate offline against the
  re-vendored copies. Closes #239.
- **Breaking majors no longer poison the routine Dependabot batches.** A
  group's `update-types: [minor, patch]` filter does not reliably keep a
  major out of a **uv re-lock**: an uncapped direct dependency can still
  move to a new major when the group's lock is regenerated. `mcp`
  1.28.1 → 2.0.0 did exactly that, riding the routine `python-dev` batch and
  putting PRs #236, #243 and #249 red on pytest + mypy in turn — 12 innocent
  dev bumps blocked behind one breaking major. On the npm side
  `@tanstack/react-table` 8.21.3 → 9.1.2 did the same to the 20-package
  `npm-runtime` group (#234, #242), failing the frontend build and holding 19
  unrelated bumps hostage. Fixes: the root dev-dep is capped
  `mcp>=1.28.1,<2.0` (the SDK's own published recommendation for projects
  not yet migrated — 1.x stays supported for security and critical fixes),
  and `.github/dependabot.yml` gains matching major-`ignore` entries for both
  packages. Each carries an explicit removal trigger, and both migrations are
  now tracked items in `docs/ROADMAP.md` (`mcp` SDK 2.0 — `signed_dispatch.py`
  snake_case attributes + the `McpError` relocation; react-table v9 —
  `GapTable.tsx`). The caps come off in those migrations' own PRs.
- **`evidentia ai-gov set-omb-impact` now emits a real `DeprecationWarning`.**
  The verb has been deprecated since v0.10.12 (OMB M-24-10 rescinded
  2025-04-03, superseded by M-25-21), but through v0.11.x the only signal was
  a dim Rich note on stdout — invisible to `python -W error`, to log
  scrapers, and to anything consuming the command in a script. The note
  stays; the warning is what the deprecation calendar's § How removals are
  sequenced step 4 has required all along. Behaviour is otherwise unchanged
  and the verb keeps working through its v1.0.0 removal target.
  These two entries close the gap where `docs/deprecation-calendar.md`
  documented machine-readable signalling that no REST surface actually
  implemented.

### Removed

- **`evidentia_ai.eval.*` deprecation shims — the first scheduled removal
  under the NORMATIVE api-stability contract.** The shim package
  (`evidentia_ai.eval` plus `claim_extraction`, `faithfulness`,
  `faithfulness_semantic`, `harness`, `metrics`, `seeds`, `signing`) is
  deleted, executing the removal announced for v0.12.0 in v0.10.5 P9 —
  simultaneously in the shim docstring, `docs/api-stability.md` §5, and the
  `evidentia-ai` dependency comment. The v0.10.5 P9 extraction had already
  moved the DFAH determinism + faithfulness harness to the dedicated
  `evidentia-eval` package; these shims only re-exported it while emitting a
  `DeprecationWarning`. **Migration**: replace `from evidentia_ai.eval import
  X` with `from evidentia_eval import X` — same symbols, same signatures, no
  behaviour change. Migration window was 3 minor cycles (v0.10.5 announce →
  v0.11.x maintain → v0.12.0 remove), above the 1-cycle policy minimum.
- **`evidentia-eval` is no longer an unconditional dependency of
  `evidentia-ai`.** The pin existed solely to keep the shims importable, so it
  goes with them: a production `evidentia-ai` install no longer resolves the
  dev-time eval stack at all — the air-gap-weight win the v0.10.5 extraction
  set up. The **`evidentia-ai[eval-faithfulness]` extra is deliberately
  retained** (it is a packaging alias, not an import path) and still proxies to
  `evidentia-eval[faithfulness-semantic]`; `evidentia-eval` also remains
  installable on its own.
  `docs/deprecation-calendar.md` gains its first "Recently removed" row and
  `docs/api-stability.md` its v0.12.0 revision-history row.

## [0.11.2] - 2026-08-17

**Theme**: *Day-N dependency sweep on a fresh hardened base.* A security patch that clears **all 26 open Dependabot advisories** across the three manifests (`uv.lock` 11, `packages/evidentia-ui/package-lock.json` 11, `docker/requirements.txt` 4) in one consolidated bump, rebuilds the published image on the current DHI base (the drift the base-freshness sentinel flagged in issue #218), and fixes a shipped packaging defect in the `evidentia-ai[eval-faithfulness]` extra. Per `SECURITY.md` §Supported versions the latest patch is the only release guaranteed free of disclosed advisories — v0.11.0 no longer was. The required `osv-scanner (SBOM)` check had been failing on every open PR because the Python SBOM carried aiohttp + cryptography + pyasn1 advisories that no single-package Dependabot PR could clear together; this release lands all three at once, so the Dependabot queue (parked at its 15-PR cap) drains again. This tag also ships everything that merged to `main` after v0.11.0 (the README brand refresh, below). No package (`packages/*/src`) code changes beyond the version bump. (The **0.11.1 tag was created but never published** — the atomic release's validate-before-publish design stopped it: every pre-publish gate and the full artifact build passed, then the publish job's `twine check` rejected the wheels because hatchling 1.32.0 (2026-08-11) had bumped their core-metadata version to 2.5 and the pinned `pypa/gh-action-pypi-publish` v1.14.0 still bundled twine 6.1.0; nothing reached PyPI, GHCR, or Releases. Per the ghost-tag runbook the tag stays — protected, append-only — and 0.11.2 re-releases the identical tree with the action bumped to v1.14.2 / twine 7.0.0, below.)

### Security

- **Python (`uv.lock`)** — `cryptography` 46.0.7 → **50.0.0** (CVE-2026-69247 PKCS#7 Bleichenbacher oracle, CVE-2026-69248 wildcard-DNS `permittedSubtrees` escape, CVE-2026-69249 exponential path building; fixed 50.0.0 / 49.0.0); `aiohttp` 3.14.1 → **3.14.3** (CVE-2026-69244 OOB heap read, CVE-2026-69243 request smuggling via WebSocket upgrade, CVE-2026-59881 unnegotiated compressed frames); `pyasn1` 0.6.3 → **0.6.4** (CVE-2026-59884/-59885/-59886 long-form tag-ID DoS, quadratic OID, REAL-value resource consumption); `pymdown-extensions` 10.21.3 → **11.0.1** (CVE-2026-67422 ReDoS + b64 path traversal, CVE-2026-61632). `pyopenssl` floats 26.0.0 → 26.4.0 alongside cryptography.
- **Container (`docker/requirements.txt`)** — regenerated against the freshly built 0.11.1 wheels: `cryptography` 49.0.0 → 50.0.0 (CVE-2026-69247), `aiohttp` 3.14.1 → 3.14.3 (CVE-2026-69244 / -69243 / -59881). Both pinned bases move to their current digests: builder `python:3.13-slim` (`eb43ff12…` → `ffb752e1…`, pip 26.2.1) and final `dhi.io/python:3.13` (`1842a6b9…` → `08150637…`, the digest the sentinel has reported current since 2026-07-28); the image is rebuilt, smoke-tested, re-signed and re-attested end-to-end by `release.yml`. Closes issue #218; supersedes Dependabot PR #203 (whose 07-20 DHI digest no longer resolves).
- **Web UI (`packages/evidentia-ui/package-lock.json`)** — `react-router` / `react-router-dom` 7.18.1 → **7.18.2** (GHSA-qwww-vcr4-c8h2 RSC-mode CSRF bypass; the only runtime-scope npm advisory); dev-scope: `js-yaml` 4.2.0 → 4.3.1 (GHSA-5p4m-2wfm-xmqj, CVE-2026-59869 quadratic CPU; the `overrides` pin follows), `postcss` 8.5.19 → 8.5.26 (CVE-2026-69153 arbitrary `.map` read via `sourceMappingURL`), `undici` 7.28.0 → 7.29.0 (CVE-2026-13697 / -15157 / -14643 / -16729 / -16728), `brace-expansion` 2.1.1 → 2.1.4 and 5.0.6 → 5.0.9 (CVE-2026-13149 exponential `{}` expansion). `npm audit`: 0.
- **`py-ocsf-models` range widened 0.9.x → `>=0.9.0,<0.11.0`** (evidentia-core `[ocsf]`, evidentia-collectors `[ocsf]`/`[all]`, root dev-deps): 0.10.0 (2026-07-13) dropped the `cryptography>=44.0.3,<47` cap that had pinned the full-extras dev lock at 46.0.7 and blocked the cryptography fixes above; the OCSF mapping, round-trip, collector and CLI suites pass unchanged on 0.10.0.
- **`osv-scanner.toml`: zero active allowlist entries.** The accepted cryptography GHSA-537c-gmf6-5ccf entry (dev-SBOM-only, accepted 2026-06-15) is REMOVED — its documented removal trigger fired (the py-ocsf-models cap lift above). The history note stays in the file per the allowlist convention.

### Fixed

- **`evidentia-ai[eval-faithfulness]` was unsatisfiable on a clean install** — the extra pinned `evidentia-eval[faithfulness-semantic]>=0.10.4,<0.11.0` against a base dependency of `evidentia-eval>=0.11.0,<0.12.0` (masked locally by uv workspace path resolution; a PyPI install of the extra hit a resolver conflict). Root cause: `scripts/bump_version.py`'s inter-package pin regex required the bare member name to be followed directly by `>=`, so a PEP 508 extras bracket was silently skipped at every sweep. The regex now admits `[extras]` inside the preserved name group (regression test added), and the pin is `>=0.11.1,<0.12.0`.
- **Release publish step accepts core-metadata 2.5** — `pypa/gh-action-pypi-publish` v1.14.0 → **v1.14.2** (`release.yml`; twine 6.1.0 → 7.0.0, "Fix uploading packages with metadata version 2.5", twine #1317). hatchling 1.32.0 emits `Metadata-Version: 2.5` by default with no option to pin it back, and PyPI already accepts 2.5 (hatchling's own wheel is 2.5) — only the action's bundled twine was behind. This is the defect that turned v0.11.1 into a ghost tag (theme paragraph above); it is the release workflow's first live execution on the new pin, per the first-live-run audit.
- **gitleaks allowlist** (`.gitleaks.toml`) — the two v0.12 gap-report-repository seam test modules (`tests/integration/test_api/test_gap_report_repository_router.py`, `tests/unit/test_gap_analyzer/test_gap_store_repository.py`) join the existing module-scoped allowlist for fake 16-hex `report_key` fixtures (the same generic-api-key false-positive class as `test_gaps.py`). Recorded because the CI scan fetches every branch and runs history-wide, so a false positive on any pushed branch fails the required `gitleaks` check for every open PR — which is exactly what happened when the seam branch was pushed.
- **Release regeneration tooling** — the pip-compile regen (`release.yml`, `container-build.yml`, `bump_version.py --regenerate-requirements`) moves `pip-tools` 7.5.3 → **7.6.1**: 7.5.3 breaks on the pip 26.2 shipped in the current `python:3.13-slim` (`make_requirement_preparer() missing 'allow_editables'`), which would have failed the tag-time regen. `bump_version.py` now reads the builder digest from the `Dockerfile` (single source of truth; the script's own literal had drifted behind it — a unit test asserts the two workflows carry the same pin), preserves non-`evidentia` lines in `docker/requirements.in` (the deliberate `urllib3>=2.7.0` floor was being dropped), and no longer requires Git Bash's `pwd -W` on Windows.

### Changed
- **README brand refresh** — a Polycentric Labs family visual identity: a
  light/dark `<picture>` banner and purpose-tiered, federal-blue-accented
  badges, from the new Evidentia brand kit committed under `docs/brand/`
  (banners, mark, seals, branded pills, dividers, the portable brand-token
  sheet + the PL-repo brand template). README content — every claim, count,
  and URL — is unchanged.
- `readme_size_guard` budget raised 11,000 → 11,300 bytes
  (`scripts/check_docs_health.py`, documented in-code) to seat the branded
  README banner; the flair is image-borne, but the `<picture>` markup and
  tiered badge rows cost ~130 bytes.

## [0.11.0] - 2026-07-18

**Theme**: *The federal wave — three verified federal firsts on machine-readable rails.* v0.11.0 ships the re-cut Wave 1-2 scope of the v0.11 plan: **FedRAMP CR26 Security Decision Record emission** — `evidentia conmon ksi` emits the SDR `keySecurityIndicators` block (10 families / 46 KSIs) conformant to FedRAMP's official 2026-06-24 schemas, vendored at pinned upstream SHAs (re-verified at the schemas' 1.0.0 graduation) and drift-watched weekly — the **first production-grade open-source emitter** of the CR26 SDR format, and the first from any established tool; **OMB M-25-21 minimum-practice tracking** — structured per-practice status for the memo's seven §4(b) practices with CAIO waiver objects carrying the annual re-certification and 30-day OMB-report clocks, structure the federal AI Use Case Inventory lacks entirely; and **OMB M-25-22 acquisition-lifecycle tracking** — Evidentia's first procurement surface, modeling the memo's six §4 phases as auditable records with the §4(a) high-impact determination tie-in. The cycle's OSCAL 1.2.1 → 1.2.2 evaluation closed with a ratified **DEFER-WITH-TRIGGER** verdict (emitted documents stay on 1.2.1; adoption triggers armed), and a pre-release **claim-accuracy sweep** re-verified every public claim against primary sources (parity restated at the live 93.4%; machine-gated counts; first-mover registry updated with explicit caveats). Test suite: 4,947 passed; mypy strict clean; ruff clean.

**Deferred (ratified v0.12 plan re-cut, 2026-07-18 — see [`docs/releases/plans/v0.12-plan.md`](docs/releases/plans/v0.12-plan.md))**: Wave 4 phase 3 (EU-AI-Act ↔ ISO 42001 crosswalk) → v0.12-if-capacity; Wave 4 phases 1/2/4, Wave 3 DORA, and the medical-device traceability enrichment → v1.1; Waves 5-6 (OpenVEX/VSA, SARIF collector, auto-review) → post-1.0; arXiv preprint timing = open decision. The GUI parity pass for the five federal api-only verbs leads v0.12.

### Changed

- **FedRAMP CR26 vendored schemas re-synced to the upstream 1.0.0 graduation** (#198)
  (`FedRAMP/schemas` @ `ae0dc43e`, 2026-07-15 — caught by a manual drift probe
  inside the weekly sentinel's blind window): the Security Decision Record
  schema's `$schemaVersion` moved 0.1.0 → **1.0.0**, fixing the Public-Preview
  draft's vacuous `items` wrapper nesting so the per-KSI constraints now
  actually enforce — constraints `evidentia conmon ksi` output already
  satisfies (emitted documents re-validated against upstream 1.0.0, zero
  emitter changes). `fedramp-common-definitions` re-vendored byte-identical at
  0.1.1; `UPSTREAM.json` pins refreshed (all 11 tracked `$schemaVersion`s).
  The documented one-line cross-document `$ref` delta is retained — upstream
  fix PR #4 remains unmerged; the 1.0.0 graduation did not include it.

- **Claim-accuracy sweep across the public docs** (#197) (pre-v0.11.0; every change
  traced to the 2026-07-15 primary-source verification pass): CLI↔GUI parity
  claims recomputed from the manifest (98% → **93.4%**, 99 full / 7 api-only /
  0 cli-only — README badge, `parity-coverage.md` regenerated, positioning,
  enterprise-grade, ROADMAP); count drift fixed to the machine-gated truths
  (96 catalogs / 16 crosswalks / 14 collectors / 13 MCP tools / 4,900+ tests);
  the FedRAMP first-mover registry row updated to the shipped `conmon ksi`
  verb + CR26 SDR schema framing with explicit caveats, and two new
  first-mover rows registered (M-25-21 practice/waiver-clock tracking,
  M-25-22 acquisition lifecycle); the CISA SbD Pledge described as an
  alignment self-attestation everywhere (never a signatory claim; formal
  signing planned at v1.0); OSCAL-MCP landscape statements aligned to "one
  of several" (CISO Assistant `ca_mcp` + trestle-mcp exist); the stale
  "Sept 30 2026 FedRAMP mandate" framing replaced with CR26 FRC-CSO-JSN
  (mandatory 2027-01-01) + NTC-0009 (2027-11-01, Class D High,
  format-agnostic — never an "OSCAL mandate"); the unverifiable "18 months
  ahead" claim removed; GovReady-Q described as dormant, not defunct;
  OpenVEX / VSA rows moved to planned-tense with no version commitment; the
  federal-SI walk-through refreshed (M-25-21 primary lens consistently,
  M-26-05 rescission of the M-22-18 self-attestation form, the v0.11
  federal-wave surfaces added, resolved limitations pruned).

### Fixed

- **Pre-tag review hardening of the Wave-2 federal surfaces** (found by the
  v0.11.0 `/pre-release-review` security fan-out, fixed before tag):
  `ai-gov set-high-impact` no longer silently discards recorded M-25-21
  practice status + CAIO waiver provenance when a later call amends the
  determination's bases/rationale — the practices are carried forward per the
  model's retention contract (API + CLI; regression tests on both surfaces).
  `conmon ksi` now rejects duplicate KSI indicator keys in the status file
  (previously last-wins-merged, silently dropping a block from the emitted
  SDR — while still honoring legal YAML merge keys), warns when a
  `--state-file` anchor keys a cadence slug that matches no
  bundled cadence (its dates would otherwise be silently absent), and writes
  `--out` atomically with a clean error contract instead of a raw traceback on
  a missing/unwritable path. `PracticeWaiver.issued_by` and
  `AIAcquisition.linked_system_id` gained the `max_length` bound every sibling
  string field already carries.

### Added

- **OMB M-25-22 AI acquisition-lifecycle tracking — `evidentia ai-gov
  acquisition`** (#196) (v0.11 Wave 2; spec ratified 2026-07-14, lifecycle phases
  verified verbatim against the memo text): Evidentia's first procurement
  surface. `AIAcquisition` records track a procurement through the six §4
  phases (Identification of Requirements → Market Research & Planning →
  Solicitation Development → Selection and Award → Contract Administration
  → Contract Closeout) with status-only per-phase records (M-25-22 defines
  no waiver mechanism) and carry the §4(a) initial likely-high-impact
  determination in M-25-21 vocabulary plus an optional AI-registry link
  (acquisitions may precede registration). `AIAcquisitionStore` clones the
  registry-store pattern (UUID filenames, traversal guard, atomic writes,
  trusted-directory boundary, `EVIDENTIA_AI_ACQUISITION_DIR`).
  CLI `ai-gov acquisition register|list|show|set-phase` + API mirror under
  `/api/ai-gov/acquisitions` (parity `api-only` pending the next GUI pass);
  `acquisition_progress()` roll-up never fabricates a status for an
  unrecorded phase; `AI_ACQUISITION_REGISTERED` /
  `AI_ACQUISITION_PHASE_RECORDED` audit events.

- **OMB M-25-21 minimum-practice tracking — `evidentia ai-gov set-practice`**
  (#195) (v0.11 Wave 2): fills the per-practice extension point reserved at
  v0.10.12. `OMBHighImpactAssessment` gains structured status for the seven
  §4(b) minimum risk-management practices (practice headings verified
  against the memo text), each recordable as implemented / in_progress /
  not_started / **waived** — waived requires a §4(a)(ii) **CAIO waiver
  record** (written determination, granting official, annual
  re-certification date, 30-day OMB report date), enforced by a model
  validator. `practice_compliance()` rolls up recorded / missing /
  satisfied without ever inventing a status for an unrecorded practice;
  `waiver_certification_due()` / `waiver_omb_report_overdue()` evaluate the
  memo's two waiver clocks. Ships as CLI verb + API mirror
  (`POST /api/ai-gov/systems/{id}/set-practice`, parity `api-only` pending
  the next GUI pass) + `AI_SYSTEM_PRACTICE_RECORDED` audit event. Persisted
  v0.10.12-era assessments load unchanged (the field defaults to empty —
  reported as missing, never as satisfied).

- **FedRAMP CR26 KSI emission — `evidentia conmon ksi`** (#194) (v0.11 Wave 2,
  target re-verified against the live CR26 stack + ratified 2026-07-14; see
  the plan's §Wave 2 re-base record): emits the `keySecurityIndicators`
  block of a CR26 **Security Decision Record** as a standalone JSON
  document, validated OFFLINE against
  `fedramp-security-decision-record-schema-2026-06-24.json` before writing
  (rules SDR-CSO-FRR / SDR-CSX-KSI / SDR-CSO-MTD; in force for 20x since
  2026-07-04). Ships with:
  - the **`fedramp-ksi-2026` bundled catalog** (10 families / 46 Key
    Security Indicators, generated verbatim from `FedRAMP/rules`
    `fedramp-consolidated-rules.json` at a pinned commit by
    `scripts/catalogs/gen_fedramp_ksi.py`, `--check` drift mode included)
    plus a **KSI→NIST 800-53 Rev 5 crosswalk** extracted from the upstream
    per-indicator `controls` declarations (base-control granularity;
    enhancement citations preserved verbatim in notes);
  - **vendored CR26 schemas** under `evidentia_core/fedramp/schemas/` with
    full provenance pins (`UPSTREAM.json`) and one documented local delta:
    upstream publishes every cross-document `$ref` with the JSON Pointer in
    the URI path, which no conforming JSON Schema 2020-12 validator can
    resolve (FedRAMP/schemas#3; fix PR #4 unmerged) — the vendored copy
    moves the pointer into the fragment;
  - **CONMON cadence integration**: `persistence_cycles` entries in the
    operator's KSI status file render the SDR-CSX-KSI "cycle for measures
    implemented persistently" statements from the same cadence calendar the
    rest of `evidentia conmon` runs on (last-completed / next-due dates via
    `--state-file`);
  - the **`fedramp-schema-watch` weekly sentinel** (Wed 09:17 UTC):
    compares live `FedRAMP/rules` + `FedRAMP/schemas` against the
    UPSTREAM.json pins — NOTICE drift opens/updates a tracking issue; a KSI
    content change, MAJOR `$schemaVersion` bump, or a new dated ruleset
    (CR27) also reds the run. Both upstream repos are 2026 Public Preview
    drafts with same-day churn observed at vendor time — the pins rot
    without a watcher.
  - Operator doc: `docs/fedramp-ksi.md`. `jsonschema` + `referencing`
    promoted from transitive to direct `evidentia-core` dependencies (the
    offline validation path).

## [0.10.18] - 2026-07-14

**Theme**: *Container rebuild on a fresh hardened base (day-N CVE response).* A rebuild-only patch fired by the post-publish rescan's fixable-only gate: the 2026-07-13 weekly rescan of the published v0.10.17 image surfaced **DEBIAN-CVE-2026-34743** (xz-utils/liblzma 5.8.1-1, Medium 5.3) with a fix published upstream (`5.8.1-1+deb13u1`), and the standing policy is *"a fix is now available → rebuild the published image on a fresh base"*. Both pinned bases move to their current digests (the same drift the base-freshness sentinel flagged in issue #182) and the image is rebuilt, smoke-tested, re-signed, and re-attested end-to-end; the post-publish rescan re-verifies the published image's CVE posture after release. This tag also ships everything that merged to `main` between v0.10.17 and the tag: the v0.11 cycle-open gate work (ROADMAP-currency gate + ROADMAP restructure, previously tracked as Unreleased) **and the entire v0.11 hygiene track (H1–H6, below)** — the hygiene PRs merged ahead of the tag, so the v0.11 plan's release boundary re-cuts to v0.11.0 = Waves 1–2. No package (`packages/*/src`) code changes beyond the version bump.

### Added

- **ROADMAP-currency gate** (`scripts/check_roadmap_currency.py`) — the
  roadmap's status headings must agree with the CHANGELOG's shipped
  `## [X.Y.Z]` blocks: nothing PLANNED/RESERVED that has shipped, no SHIPPED
  entries inside a PLANNED cycle umbrella, exactly one open cycle, and the
  open cycle must link an on-disk plan doc (plus an advisory that every
  release in the latest cycle has its entry). CHANGELOG blocks are the
  source of truth — deliberately not git tags, which the shallow CI checkout
  cannot see and which unpublished ghost tags would poison. Runs in the
  required `consistency` scope and the pre-push hook, and was observed
  firing on the real v0.10.x roadmap drift (four shipped releases
  mis-marked PLANNED) before the tree was fixed. Two prose currency anchors
  registered alongside it (the deprecation-calendar closing line and the
  enterprise-grade maintenance-summary claim), so those live lines now
  force-update on every version bump and hard-fail when stale. Recorded as
  lesson 11 in `docs/engineering-practices.md`: *a doc's currency claim is
  a gate or it is a lie.*

### Added (v0.11 hygiene track — H1–H6, merged ahead of this tag)

- **H2 — `dependency-review.yml`**: GitHub-native diff-level dependency gate on
  every PR (`actions/dependency-review-action` v5.0.0, SHA-pinned,
  `fail-on-severity: low`) — blocks a PR introducing a known-vulnerable
  dependency before it lands in a lockfile.
- **H3 — `verify-recipes.yml`**: the published consumer-verification recipes
  (PEP 740 wheel attestations, cosign signature + SLSA provenance,
  `gh attestation verify`, SBOM download + osv-scan) now run weekly against
  the latest Release with coverage assertions (8/8 wheels) and a recipe-drift
  guard coupling the workflow to `docs/verification.md`. Its dry-run already
  fixed real doc rot: the SBOM recipe moves off the deprecated
  `osv-scanner scan --sbom` form to `scan source -L`.
- **H4 — release-SBOM enrichment + NTIA gate** (`enrich_release_sbom.py` +
  `check_sbom_ntia.py`, wired into `release.yml` and active in THIS release's
  build): the release-asset SBOM gains `metadata.supplier`/`authors` and
  first-party supplier/publisher/purl identity (osv-scanner previously
  skipped all 8 `evidentia*` components — "Neither CPE nor PURL found"), then
  an NTIA minimum-elements gate fails the build if the SBOM is structurally
  present but useless. Observed firing with 18 findings on the real v0.10.17
  SBOM before the enrichment.
- **H5 — `uv-pilot-watch.yml`**: weekly graduation sentinel for the `uv audit`
  / `UV_MALWARE_CHECK` preview pilots (functional no-preview-flag probe + uv
  CHANGELOG stabilization scan; detect-and-nudge, never a gate).
- **H6 — four small deferrals**: #18 changelog-vs-commits advisory diff (in
  `verify-changelog.yml`, always-exit-0); `security-insights.yml` CI-validated
  against the official OpenSSF v2.2.0 CUE schema (`cue vet`, vendored
  byte-identical schema — the gate fired on a real missing required
  `rulesets` field, fixed honestly); demo-image pyyaml hash-pin
  (`--require-hashes`); `cflite-batch.yml` 60-minute runtime cap.
- **Wave 1 OSCAL 1.2.2 verdict recorded** (ROADMAP + v0.11 plan):
  **DEFER-WITH-TRIGGER — emitted documents stay on OSCAL 1.2.1** (the 1.2.2
  schema delta is byte-identical for every emitted surface, while
  compliance-trestle v4.2.0 hard-rejects `oscal-version: 1.2.2`); plus fixes
  for live docs still claiming the POA&M emitter produces OSCAL 1.1.2 (false
  since v0.9.6).

### Changed

- **Emitted CycloneDX SBOMs move 1.6 → 1.7 (H1)** across all four emission
  sites (release asset, post-publish rescan, SSOT osv gate,
  PEP 770 per-wheel SBOMs), with the pinned **osv-scanner bumped
  v2.3.8 → v2.4.0** at all six install sites — v2.3.8 rejects CycloneDX 1.7
  ("invalid specification version"), a break the local full gate suite caught
  before it could ship; v2.4.0 verified against the repo's exact SSOT
  invocation. The gap-analyzer CycloneDX **VEX** emitter deliberately stays
  1.6 (a product schema surface, moving only with its own review).
- **setuptools floated to 83.0.0** (PYSEC-2026-3447, Medium 6.1, published
  2026-07-14 — the fixable-means-upgrade policy applied same-day), floating
  torch 2.11.0 → 2.13.0 + triton in the dev closure; two osv allowlist
  entries whose documented removal triggers fired were removed
  (GHSA-rrmf-rvhw-rf47: torch 2.13.0 exits the advisory's last_affected
  2.12.0; PYSEC-2025-183: the disputed pyjwt advisory was bounded upstream to
  last_affected 2.10.1, below the locked 2.13.0).
- **Container base digests refreshed (day-N CVE rebuild)** — the
  `dhi.io/python:3.13` distroless runtime pin moves
  `b41747df…` → `1842a6b9…`, and the `python:3.13-slim` builder pin moves
  `c33f0bc4…` → `eb43ff12…` in lockstep across its four sites (the main
  Dockerfile, the demo Dockerfile's `assets` stage, and the two
  interpreter-parity `pip-compile` runner pins in `release.yml` /
  `container-build.yml`). Fired by the post-publish rescan's fixable-only
  policy on DEBIAN-CVE-2026-34743; the 28 unfixable base-OS advisories
  remain notify-only per that policy, and the rescan re-verifies the
  published image after this release. The fresh DHI digest also
  **restructured the base's python layout** (`/opt/python` → the standard
  `/usr/bin` + `/usr/lib/python3.13`) — caught by the PR's container gate
  (`exec /opt/venv/bin/evidentia: no such file or directory`),
  CI-probe-verified against the exact pinned digest, and fixed by repointing
  the `venv-fix` stage's interpreter symlinks + `pyvenv.cfg` at `/usr`.
- **ROADMAP restructured at the v0.11 cycle open** — the v0.10.x line is
  closed SHIPPED (16 published releases), the four mis-marked entries
  (v0.10.5 / v0.10.9 / v0.10.11 / v0.10.12) are corrected to SHIPPED, the
  four missing entries (v0.10.10 / v0.10.13 / v0.10.16 / v0.10.17) are
  backfilled, and v0.11 is promoted to the open cycle linking its plan doc
  (`docs/releases/plans/v0.11-plan.md`, ratified 2026-07-09).
  `docs/enterprise-grade.md`'s header is restructured so its live currency
  claim sits on a single anchorable line. The quarterly safeguards-resweep
  issue template gains a practice-delta item (method recorded in
  `docs/engineering-practices.md` §Research rigor).

## [0.10.17] - 2026-07-09

**Theme**: *v0.10.x hardening close-out.* The final v0.10.x release, completing the Horizon-A elite-engineering-practice arc. Lands a publish-safe release-pipeline **preflight dry-run** — a `workflow_dispatch` that runs the full build/validate path (gate + wheels + per-package SBOMs + reproducible double-build + container-from-local-wheels + smoke tests) but is *structurally unable to publish* (the publish jobs require `github.event_name == 'push'`) — backed by `v*`-tag-only PyPI/GHCR deployment environments with required-reviewer approval, so a real release now pauses for an explicit deployment sign-off. Also: **two real audit-logger security fixes** surfaced by an adversarial review of the CodeQL 2.26.0 findings (CWE-117 log CR/LF injection + CWE-312 cleartext credential in an exception field); the dead CodeQL `.qll` path-injection sanitizer pack replaced with a Models-as-Data `barrierModel` extension (honestly dismissal-managed until the stock query consumes it); the Tier-1 demo image reworked to a **shell-free distroless multi-stage build**; CodSpeed perf reporting activated; CI job timeout caps; and a refreshed distroless base digest. No package API changes.

### Added

- **Release-pipeline preflight dry-run** — `release.yml` now accepts a manual
  `workflow_dispatch` that runs the full pre-publish path (the SSOT gate suite +
  wheels + per-package SBOMs + the reproducible-build double-build + the
  container-built-from-local-wheels + the image smoke tests) **without publishing**,
  so the failure classes that previously surfaced only at tag time (a base/dep
  regression, a `uvx` exit-127, a `pip-compile` hash mismatch — the v0.10.14 /
  v0.10.15 ghost-tag failures) can be caught on-demand before a tag is cut
  (`gh workflow run release.yml --ref main`). The dry-run is structurally incapable
  of publishing: `tag-guard` and both publish jobs require `github.event_name ==
  'push'`, so a dispatch — even one selected on a `v*` tag ref — yields
  `publishable=false` and `publish-pypi` / `publish-container` skip. As a second,
  platform-level belt the `pypi` and `ghcr` deployment environments are restricted
  to `v*` **tag** refs with required reviewers, so a real release now also pauses
  for an explicit deployment approval. See `docs/release-checklist.md` Step 5.6.

### Changed

- **`timeout-minutes` caps added to the `dast` and `codspeed` jobs** — the two
  observe-first suites added this cycle ran open-ended (schemathesis stateful
  fuzzing and CodSpeed Valgrind instrumentation), so a pathological path or a hung
  upload could tie up a runner indefinitely. Both now carry an explicit cap (dast
  30 min, codspeed 20 min), mirroring `mutmut.yml`'s existing cap on the other
  heavy suite.
- **`docker/Dockerfile.demo` reworked to a shell-free multi-stage build** — the
  Tier-1 hosted-demo image (the real CLI behind an argv allowlist) now builds its
  final stage FROM the distroless signed release base with `COPY` + `ENV` + `USER`
  + exec-form `ENTRYPOINT` only — no `RUN`, no `/bin/sh`. All the build-time shell
  work (vendoring `pyyaml`) moved to a `python:3.13-slim` `assets` builder stage,
  and the launcher + namespace shim are now committed files (`docker/demo/`) rather
  than `printf`-generated. It drops privileges to the distroless nonroot uid
  **65532** (numeric — no `useradd`), replacing the pre-DHI `USER evidentia`
  (uid 1000) assumption that broke on the distroless migration. Runtime behavior is
  unchanged (still refuses a raw shell / off-allowlist argv, forced `--offline`,
  credential-empty); locally smoke-validated with `--build-arg BASE=python:3.13-slim`.
- **Refreshed the DHI runtime base image digest** — the pinned
  `dhi.io/python:3.13` base advanced to `sha256:b41747df…`, picking up the
  latest Docker Hardened Images patches; the release rebuilds on the fresh
  base (closes the base-freshness sentinel nudge, issue #143).
- **`Documentation` URL repointed to the owned docs domain** — the
  `evidentia` package's project URL now points at `https://docs.evidentiagrc.com`
  (the published docs site on an owned domain) instead of an un-owned host.
- **Content currency** — added the OMB M-24-10 → M-25-21 deprecation row to
  the deprecation calendar; refreshed the enterprise-grade maintenance
  summary through v0.10.16; de-dangled a stale cross-reference in the
  v0.9.1 security-review backfill.

### Fixed

- **CodSpeed perf-regression pilot now reports** — added the `mode: simulation`
  input that CodSpeed Action v4 now requires (the Valgrind instruction-counting
  instrument for standard GitHub-hosted runners; without it the step errored out
  before ever benchmarking, and step-level `continue-on-error` silently masked
  it as green). With the repo now registered on codspeed.io, the job benchmarks
  `tests/benchmarks/` and reports per-PR perf deltas via the CodSpeed dashboard
  and PR comment. `continue-on-error` stays at the step level so a transient
  CodSpeed upload/outage remains non-blocking (observe-first); the
  perf-regression signal comes from the PR comment, not from failing the check.

### Security

- **Audit log CR/LF injection + credential leakage hardened**
  (`evidentia_core.audit.logger`). Two defects surfaced by an
  adversarial review of CodeQL 2.26.0 findings: (1) CWE-117 — in the
  default (non-JSON) logging mode the message is rendered verbatim by
  the stdlib formatter, so attacker-controlled CR/LF (e.g. a `Metric`
  `name` via `POST /api/governance/metrics`) could forge log lines;
  the plaintext-rendered message now escapes newlines. (2) CWE-312 —
  the secret scrubber covered only the free-text `message`, leaving a
  credential inlined in an exception string (`error.message =
  str(exc)`) in cleartext in the structured record; the `error` field's
  string values are now scrubbed too. Structured JSON emission was
  already newline-safe via `json.dumps` and is unchanged.

### Fixed

- **CodeQL custom path-injection sanitizer pack removed (never loaded)**
  — the `validate_within` / `resolve_catalog_path` `py/path-injection`
  false-positive class was held down by per-instance dismissals because
  the custom `.qll` sanitizer pack never loaded: `packs:` accepts only
  published registry specs (a local path was logged as "Invalid CodeQL
  pack specification" and ignored), and an external library pack cannot
  inject a barrier into a stock query anyway. Replaced with a
  Models-as-Data `barrierModel` extension (loaded via the config's
  `dataExtensions:` key, which does resolve cleanly). NOTE:
  `py/path-injection` does not yet consume MaD `barrierModel`, so the
  model is a forward-looking hook and this FP class remains
  dismissal-managed for now.
- **Unauthenticated 500 on `POST /api/ai-gov/register`** — a
  whitespace-only `provider`/`owner` passed the request model's raw
  `min_length` but failed the whitespace-stripping registry model,
  raising an uncaught `ValidationError`. Now normalized to a structured
  400, matching the sibling update handler. Found by the new DAST work.

### Added

- **CodSpeed performance-regression gate (non-required, observe-first)** —
  a `pytest-codspeed` micro-benchmark suite (`tests/benchmarks/`, excluded
  from the default collection) over the hot paths from `docs/benchmarks.md`:
  gap analysis (1 + 2 frameworks), catalog load, report serialization, and
  two API request paths (health + gap-reports). A new `codspeed.yml`
  workflow runs them under CodSpeed's instruction-counting runner and
  reports per-PR perf deltas. `continue-on-error` and not a required check;
  it lands inert until the repo is registered on codspeed.io (free OSS
  tier), then activates with no further change.
- **`uv` supply-chain pilots (non-required, observe-first)** — two uv
  preview features run in `test.yml` as second opinions to the
  authoritative `osv-scanner` SBOM gate, both `continue-on-error` so they
  never block a merge: a `uv audit` advisory scan, and a
  `UV_MALWARE_CHECK=1` sync that queries OSV MAL advisories for the locked
  closure (a resolution-time tripwire for known-malicious packages). The
  malware check runs in its own non-required job rather than on the
  required sync steps while the feature is in preview.
- **Stateful DAST suite + `dast.yml` sentinel** — a schemathesis
  state-machine test (`tests/dast/test_openapi_stateful.py`) walks
  create→read→update→delete link chains over the ai-gov and catalog
  lifecycles (hunting IDOR / state-leak / stale-reference /
  sequence-dependent 5xx classes that stateless per-operation fuzzing
  cannot reach), complementing the existing stateless
  `test_openapi_fuzz.py`. A new non-required `dast.yml` workflow runs
  both on a weekly cron, manual dispatch, and API-surface PRs
  (observe-first; not a merge gate).
- **DAST-driven API schema + error-contract hardening** — several
  fixes surfaced while building the stateful-DAST harness: OpenAPI
  `links` on the ai-gov register→get/put/delete and catalog
  import→delete lifecycles; `UpdateSystemRequest`'s
  at-least-one-field rule mirrored into the published schema (`anyOf`);
  a non-whitespace `pattern` on the AI-system descriptor
  `name`/`purpose` so the schema matches the strip+`min_length`
  runtime; the `system_id` UUID shape documented on the lifecycle ops;
  and an app-wide handler normalizing FastAPI's hardcoded body-decode
  400 to the structured `ErrorEnvelope` shape every other deliberate
  error already carries.
- **`EvidenceRef` two-mode contract in the published schema** — the
  at-least-one-of (`artifact_id`, `file_path`) and `file_path`→`sha256`
  business rules, previously enforced only by a Pydantic model validator,
  are now mirrored into the OpenAPI component via `json_schema_extra`
  (top-level `anyOf` + `if`/`then`). Closes a DAST `RejectedPositiveData`
  finding on `POST /api/model-risk/models` (schema-valid-but-422 bodies) and
  tightens the generated UI types.
- **PEP 770 per-wheel SBOMs** — every published wheel now embeds a
  deterministic CycloneDX SBOM in `.dist-info/sboms/` (generated by
  `scripts/gen_package_sboms.py`, injected by a per-package hatchling build
  hook, skip-clean for local builds without it). The `evidentia-api` wheel
  additionally embeds the bundled React SPA's npm-closure SBOM — the
  phantom-dependency surface Python tooling can't see. The release build
  generates once before its reproducible double-build and fails if any
  wheel is missing its SBOM.
- **Workflow tool-availability + extras-validity checker (G8+G9)** —
  `scripts/check_workflow_tools.py`, a strict CI job: every `run:` command in
  every workflow job must be provided by that job's own `uses:` steps or the
  runner image (the v0.10.15 exit-127 class), and workspace install-specs may
  only name declared extras (pip silently skips unknown extras — the class
  that left two assurance workflows verifying nothing). Mechanizes
  engineering-practices lessons 8-9.
- **Workflow-liveness sentinel (G10)** — the weekly base-freshness sentinel
  now flags structurally dead trigger events (e.g. `release:` triggers, which
  GITHUB_TOKEN-created Releases never fire) and automatic triggers with zero
  runs ever past a 30-day grace window (`scripts/check_workflow_liveness.py`),
  via a single tracking issue. A companion self-liveness guard in the Monday
  rescan goes red if the sentinel itself stops running.

### Fixed

- **Post-publish smoke now actually fires after releases** — replaced the
  structurally dead `release:` trigger (zero runs in the workflow's lifetime)
  with `workflow_run` on the release workflow's completion, gated on success +
  a strict semver tag check.
- **Wrong-passphrase signing errors are classified robustly** — an
  unrecognized upstream (cryptography/OpenSSL) message variant no longer
  misreports an incorrect passphrase as key corruption.
- **`docker/requirements.txt` preview regenerated against PyPI at 0.10.16**
  (the committed file is an operator preview; release builds regenerate from
  scratch). Dependabot now ignores docker `python` version bumps — major AND
  minor, since Dependabot classifies 3.13→3.14 as minor — while digest bumps
  continue to flow (litellm `requires-python <3.14`).

### Changed

- **REST error payloads converge on one machine-readable shape** — every
  deliberate 4xx/5xx `HTTPException` across all 19 error-raising API routers
  (plus the rate-limit middleware's 429) now carries
  `{"detail": {"error": "<snake_case_key>", ..., "message": "<human text>"}}`,
  generalizing the v0.9.5 `rbac_denied` 403 shape and retiring both the
  bare-string majority and the evidence router's ad-hoc
  `{detail, next_version}` 409 (its `next_version` recovery hint keeps its
  key, now beside `error: worm_violation`). Human-readable texts are
  preserved verbatim in `message`. The stable key registry + `api_error()` /
  `error_responses()` helpers live in `evidentia_api.errors`. The v0.7.8
  F-V08-DAST-3 *status* normalization (manual body errors → 400 in most
  routers, except the documented F-V1012-S4-1 manual-422 convention on
  model_risk/tprm/poam/governance) is unchanged. Every operation now
  documents its deliberately-raised 4xx/5xx statuses in OpenAPI `responses`
  (closing the schemathesis undocumented-status class ahead of the
  Horizon-A stateful suite) — 422 responses that can occur both ways (a
  manual domain-422 and FastAPI's own request-validation 422) now document
  the union of the `ErrorEnvelope` and `HTTPValidationError` shapes — and
  the web console extracts `detail.message` via a shared
  `extractApiErrorMessage()` helper (legacy string details still accepted).
- **`docs/engineering-practices.md`** gains lessons 8 (a release pipeline's
  publish jobs failed on their first live run — twice; the first-live-run audit)
  and 9 (assurance jobs green while verifying nothing — assert coverage, not
  exit codes; a gate is not real until observed firing), plus a supply-chain
  bullet: release pipelines regenerate resolution artifacts from scratch and run
  cache-free. **`docs/runbooks/release-rollback.md`** gains the
  nothing-published "ghost tag" recovery case (verify-nothing-shipped → never
  weaken the tag ruleset → re-release as the next patch → record the ghost
  honestly). Distilled from the v0.10.14/v0.10.15 unpublished-tag incident.

## [0.10.16] - 2026-07-02

**Theme**: *Engineering hardening + distroless container base — never ship a failed test again.* Bundles the accumulated supply-chain work into one release: cryptography-native DSSE/in-toto air-gap signing, the atomic (validate-before-publish) release pipeline, and the migration of the published container onto a distroless **Docker Hardened Images** base (nonroot uid 65532; no shell, `curl`, or `gpg`). No package API changes. (The 0.10.14 and 0.10.15 tags were created but never published — in both cases the atomic release's validate-before-publish design stopped anything from shipping. 0.10.14's build caught a non-reproducible container-requirements-hash issue; 0.10.15 fixed that, built and validated everything, then failed pre-upload on a missing `uv` install in the restructured publish job's `twine check` — the publish jobs' first-ever live execution, since they cannot run in PR CI. 0.10.16 is the same release content plus both pipeline fixes.)

### Added

- **Cryptography-native air-gap signing via DSSE/in-toto** — a binary-free,
  network-free signing path that works inside distroless and minimal-base
  containers (`evidentia_core.oscal.keysign`). Operators pass a PEM/PKCS#8
  Ed25519 or RSA private key via `--sign-with-key` on `evidentia gap analyze`
  and `evidentia traceability emit`; Evidentia writes a `.dsse.json` sidecar
  (DSSE envelope carrying an in-toto Statement v1, signed with Ed25519 or
  RSA-PSS-SHA-256). Verify with `evidentia oscal verify <artifact>
  --verify-key <pubkey.pem> --require-signature` (fail-closed; pinned key
  required). Encrypted private keys are supported via the
  `EVIDENTIA_SIGNING_KEY_PASSPHRASE` env var (never a CLI flag). The API and
  MCP surfaces accept the signed artifacts for verification; the UI console
  verifies and emits unsigned (artifact signing remains an air-gap CLI
  operation). This path is the recommended signing method for air-gapped
  deployments and distroless containers where the `gpg` binary is absent.
- **`docs/engineering-practices.md`** — a public account of the engineering safeguard stack (PR-flow + merge queue, atomic releases, SLSA provenance + cosign + SBOM + OIDC publishing, continuous fuzzing + Scorecard + CodeQL, verified docs) and the candid failure classes that shaped each safeguard.
- **Security posture documents.** `docs/SECURE-BY-DESIGN-PLEDGE.md` (voluntary alignment with the CISA Secure by Design Pledge's seven goals), `docs/slsa-source-track.md` (an honest SLSA v1.2 Source Track self-assessment — the L3 technical controls are enforced and verifiable, the L4 two-party-review gap disclosed), `docs/runbooks/ghsa-cve-issuance.md` and `docs/runbooks/release-rollback.md` (maintainer runbooks for GHSA + CVE issuance via GitHub-as-CNA and for release rollback/yank per PEP 592), and a root `security-insights.yml` (OpenSSF Security Insights v2.2.0 manifest). All linked from `SECURITY.md`.

### Changed

- **PR-flow + merge queue on `main`.** A repository ruleset now requires a pull request, the full set of status checks, and a squash merge queue, with an empty bypass list — no direct push to `main`, including by administrators. This reverses the prior direct-push model so the complete CI matrix gates every change *before* it lands, not after. Every workflow producing a required check gained a `merge_group` trigger (paths-filtered workflows do not run on `merge_group`, so the container smoke test instead always runs with a step-level relevance early-exit).
- **Atomic release.** `release.yml` builds and validates all artifacts — wheels, SBOM, and the container image (built from the locally-built wheels, not the package index) — *before* the irreversible PyPI publish, then pushes the byte-identical validated image. This closes the post-publish container-build-failure class (the v0.10.12 packages-only release) and the index-propagation race. The Dockerfile is now multi-stage with an `INSTALL_SOURCE` build argument; the operator default (install from PyPI) is unchanged.
- **Container base migrated to Docker Hardened Images.** The published image now rides a distroless `dhi.io/python:3.13` runtime (nonroot uid 65532, home `/home/nonroot`) built via a multi-stage `python:3.13-slim` builder that installs the hash-pinned closure into a venv — dropping the shell, `curl`, and `gpg` binaries from the runtime. Air-gap evidence signing inside the container uses the binary-free DSSE path (above); the GPG-emit code path fails closed (`GPGNotAvailableError`) when no `gpg` binary is present, and Sigstore stays online-only. The healthcheck is reimplemented in pure Python (no `curl`). Because `cryptography` became a direct core dependency with the DSSE signing path, the container closure now resolves `cryptography` 49.0.0 (≥48.0.1 — so GHSA-537c-gmf6-5ccf is fixed in the shipped image, not merely allowlisted). **Honest framing:** the win is post-exploitation attack-surface reduction plus keeping the fixable-rescan gate green, **not** a raw CVE-count cut (the distroless base still carries unfixable advisories, and removing `curl` is not egress denial — Python `socket`/`urllib` remain). A scheduled **base-image freshness sentinel** opens a tracking issue when the DHI base digest drifts or the published image ages past 90 days, so the day-N clock is reset by an ordinary rebuild-and-release rather than left to the rescan alone. NOT Alpine (musl breaks the manylinux AI/crypto wheels).
- **The container smoke test is now a required check.** Restructured to run on every pull request with a relevance early-exit, so it reports success on changes that do not touch the container while still building whenever the Dockerfile or its inputs change — which is what lets it be required without blocking unrelated PRs.
- **Required-check concurrency.** The four required-check workflows (`test`, `consistency`, `container-build`, `secret-scan`) now cancel in-progress runs only on `pull_request` events; `push:[main]` and `merge_group` runs always run to a green conclusion, so every `main` commit earns its own completed required check (no spurious cancelled runs on rapid back-to-back merges).
- **Post-publish container rescan gates on *fixable* advisories.** The scheduled rescan of the published container image (`post-publish-rescan.yml`) no longer goes permanently red on day-N base-OS CVEs that have no upstream fix — the chronically-red-gate failure class the doctrine forbids (an osv-scanner dispatch on the published image reports 81 advisories, only 4 fixable). `osv-scanner` has no native fixable gate and exits non-zero on any advisory, so the job now captures the scan as JSON and a committed, unit-tested policy step (`scripts/check_osv_fixable.py`) fails **only** when a detected advisory has an applicable fix for the *detected package* — matched on the package's own ecosystem and name (exact down to the Debian release suffix), so a fix in an unrelated release that merely shares the CVE does not count (matching any shared-CVE affected entry would instead flag 110 of the 248 raw vulnerability records, not 4). Unfixable base-OS CVEs are notify-only, rendered in full to the run job-summary; the scan step fails *closed* on any osv-scanner exit code other than 0/1 (so a partial or errored scan that writes an empty result cannot be mistaken for a clean image), and a missing or malformed report is rejected too. The gate is expected to fire on the current published image until its 4 fixable advisories are cleared by a rebuild. The JSON schema and the fixable determination were verified empirically against real `osv-scanner` v2.3.8 output on the published image and captured as a committed regression fixture. The PyPI-closure rescan job is unchanged. Doctrine in `docs/engineering-practices.md`; the companion minimal-base-image migration that shrinks the OS-CVE surface itself ships in this release (see *Container base migrated to Docker Hardened Images* above).

### Fixed

- **Flake-resistance policy** (`docs/testing-flake-policy.md`) — bans wall-clock-timing assertions and treats a skipped or dead gate as a failure, after a Windows clock-granularity flake and a Hypothesis-deadline flake were eliminated.

### Security

- **npm registry-signature verification.** The frontend CI job runs `npm audit signatures` after `npm ci`, verifying installed UI tarballs against npm's registry signatures and maintainer Sigstore provenance — the JS/TS analogue of the Python side's PEP 740 attestations.
- **Release-tag root-of-trust protection.** A server-side repository ruleset makes `refs/tags/v*` append-only (no force-move, no delete, signatures required), and GitHub Immutable Releases locks published release assets and tags — so the cosign certificate-identity binding on a signed tag cannot be silently broken after publish.

## [0.10.13] - 2026-06-23

**Theme**: *Patch — restore the container base to Python 3.13.* v0.10.12 published to PyPI successfully, but its container image failed to build: the base had been bumped to `python:3.14-slim`, which the AI stack (`litellm`, `requires-python <3.14`) cannot resolve. This patch reverts the base to `python:3.13-slim` so the published container is complete and CVE-clean. The Python packages are otherwise identical to 0.10.12.

### Fixed

- **Container base reverted to `python:3.13-slim`** after a Dependabot bump (#83) to `python:3.14-slim` broke `release.yml`'s container build. The 3.14 base contradicted the Dockerfile's own guard comment — `litellm` declares `requires-python <3.14`, so on a 3.14 base the resolver caps at `litellm 1.83.7` (which carries CVE-2026-40217, HIGH) and the regenerated CVE-clean pin (`litellm` 1.89.x) is uninstallable; the container build failed only *after* the PyPI publish had already succeeded. Re-pinned to `python:3.13-slim@sha256:c33f0bc…` (the current 3.13-slim digest), realigning the `FROM` line with its own guard comment so the container resolves the CVE-clean AI stack. This regression surfaced the same cycle the patch/minor Dependabot auto-merge was removed in favour of human review — it is exactly the class of unreviewed-dependency-change that review catches.
- **Container smoke test un-broken — the gate that should have caught the above.** `container-build.yml`'s smoke test had silently exited at version-extraction on every push since v0.10.11: its `sed` for `evidentia[gui]==` never matched the pip-compile-normalized `evidentia==` line in the perennially-stale committed `docker/requirements.txt` (which `bump_version.py` never advances), so it never reached the build step. A chronically-red gate became noise that masked exactly the `python:3.14` base regression above. The version is now read from PyPI's latest published release — self-correcting, with no dependency on the committed preview pin — so the smoke test builds the container on every Dockerfile change again, and an incompatible base-image bump is caught at PR/push time instead of at release.

## [0.10.12] - 2026-06-23

**Theme**: *v0.10.12 — full CLI↔GUI parity build-out + the OMB M-25-21 AI-governance migration*. A feature-rich minor release: the local web console reaches **~98% CLI↔GUI parity** (up from ~13% in v0.10.11), the AI-governance module migrates to current federal guidance (**OMB M-25-21**), and the supply-chain / security posture is hardened (continuous fuzzing, an SSRF fix, and OpenSSF Scorecard lifts).

### Added

- **OMB M-25-21 "high-impact AI" model** — the AI-governance module now reflects current federal guidance. OMB **M-24-10** (the prior basis for the rights-impacting / safety-impacting / both / neither taxonomy) was **rescinded on 2025-04-03 by M-25-21** ("Accelerating Federal Use of AI through Innovation, Governance, and Public Trust"), which collapses the old split into a single **"high-impact AI"** category — AI whose output is a principal basis for decisions with significant effect on civil rights/liberties/privacy, access to essential services (education, housing, insurance, credit, employment), critical government resources, human health & safety, critical infrastructure, or strategic assets. New core module `evidentia_core.ai_governance.omb_m_25_21` ships `HighImpactDetermination` (`high_impact` / `not_high_impact` / `not_assessed`), `HighImpactBasis` (the six consequence areas), the `OMBHighImpactAssessment` sub-model (determination + bases + rationale), `triggers_minimum_practices()`, and `crosswalk_from_legacy()` (an explicit, operator-invoked old→new mapping — Evidentia never silently re-determines a persisted M-24-10 value). Surfaced as a matched CLI ↔ REST ↔ console triple — `evidentia ai-gov set-high-impact <id> --determination <d> [--basis <b>]… [--rationale <t>]`, `POST /api/ai-gov/systems/{id}/set-high-impact` (RBAC `write`-gated), and a "High-impact AI (OMB M-25-21)" form + display on the `/ai-gov` console — plus a new `omb_high_impact` registry field, the `AI_SYSTEM_HIGH_IMPACT_CLASSIFIED` audit event, and the SCR change-classifier treating a `not_high_impact`→`high_impact` escalation as transformative. Purely additive + backward-compatible: every existing M-24-10 inventory entry still loads. The seven M-25-21 minimum risk-management practices are documented this cycle; structured per-practice tracking is a v0.11 extension of `OMBHighImpactAssessment`.
- **Full CLI↔GUI parity build-out** — the local web console grows to **22 consoles at ~98% CLI↔GUI parity** (up from ~13% in v0.10.11), with matched REST endpoints for every new console (governance, retention, evidence, catalog management, risk-quantify, TPRM, continuous-monitoring, model-risk, POA&M, AI-governance, OSCAL-verify, traceability, collect, integrations). The two credentialed / network-egress consoles — **Collect** and **Integrations** — surface a UI guard when no `AuthProvider` is configured: a `SecurityPostureBanner` plus disabled run/push buttons (a convenience guard, not a server-side control — the endpoints stay open until an auth token is set, which is the real fix). Artifact signing remains an air-gap CLI operation (the consoles verify and emit unsigned only).
- **Init wizard write-to-disk path** — `POST /api/init/commit` lets the onboarding wizard write the generated `system-context.yaml`, control inventory, and catalog index to the server's working directory (skips existing files unless `overwrite=true`, mirroring `evidentia init --force`).

### Changed

- **Web-console bundle reduced via route code-splitting** — every console page is now lazy-loaded with `React.lazy` + a Suspense boundary, dropping the main chunk to **339 kB** (105 kB gzip) and clearing the >500 kB build warning.
- **The CLI↔GUI parity gate is now bidirectional** — a new inverse-completeness check requires every live OpenAPI operation to be either served by a CLI leaf or listed (with a rationale) in an `api_extra` allowlist; an unclassified endpoint or a stale allowlist row fails the gate.
- **Audit vocabulary fully typed** — `EventAction.TRACEABILITY_EMITTED` and `EventAction.INTEGRATIONS_SERVICENOW_PUSH` promoted from ECS-style dotted strings to enum members (byte-identical emission; existing SIEM queries unaffected), completing the typed-`EventAction` refactor. A new `EventAction.RETENTION_METADATA_DELETED` distinguishes a retention metadata delete (the REST `DELETE /retention/{id}`) from a secure WORM purge, so an auditor querying the action vocabulary can no longer read a metadata delete as a secure purge.
- **Console accessibility (WCAG 4.1.3 Status Messages)** — fetch-error cards now announce via `role="alert"`, async pending states via `role="status"` / `aria-live`, and the OSCAL-verify identity hint is associated to its disabled control via `aria-describedby` (12 files across the console set).
- **Dependency-update auto-merge removed** — the v0.10.8 `dependabot-automerge.yml` workflow (which auto-enabled merge on green patch/minor Dependabot PRs) is removed and the repo `allow_auto_merge` setting is disabled. Dependabot itself stays fully on — grouped update PRs, alerts, and security updates — but dependency changes are now merged **deliberately, after human review**, rather than automatically. For a supply-chain-integrity tool the stronger posture is that *every* dependency change in this repo was reviewed by a human: the xz-utils / event-stream class of compromise ships as an innocuous, green-CI patch/minor bump, which is exactly what auto-merge would have admitted unattended.

### Fixed

- **Evidence console empty-state hint** — points operators to `evidentia evidence save` (which emits the lineage id) instead of the nonexistent `evidence list` command.
- **Framework-ID typo in operator guides** — corrected `nist-800-53-rev5-mod` → the canonical `nist-800-53-rev5-moderate` across the SARIF / OCSF-detection / gap-analysis guides (the invalid id made `gap analyze` exit non-zero).

### Security

- **SSRF + credential-exfil guard on the Tableau publish endpoint** — the request-body `server_url` is now validated through `network_guard.enforce_public_host` (default-on private-IP block) + `pin_resolved_host` (anti-DNS-rebind), with https-only enforcement, closing a path by which a caller could reach a cloud-metadata endpoint (e.g. 169.254.169.254) and exfiltrate the Tableau PAT. Configuration is validated before the report lookup.
- **Continuous fuzzing (ClusterFuzzLite) + a fuzz-found DoS fix** — six `atheris` harnesses (catalog import, OSCAL profile load/resolve, OSCAL verify, OCSF ingest, gap-report load, TPRM questionnaire) run in CI alongside cross-platform Hypothesis property tests; the first run found and fixed an uncaught-exception denial-of-service in `oscal verify` on malformed back-matter. This is the OpenSSF Scorecard "Fuzzing" lift; the harnesses graduate to OSS-Fuzz unchanged.
- **Pre-tag review hardening** — `oscal verify` is now exhaustively guarded to return a verdict (never raise) on **any** malformed-but-valid-JSON document, completing the fuzz-found CWE-248 fix across the whole `verify_digests` + digest-extraction chain (the robustness harness no longer swallows `TypeError`, so it guards the invariant). The two open compute endpoints bound their inline inputs (`risk/quantify` `scenarios` ≤ 1000; `oscal/verify` `content` ≤ ~8 MB). And the `SecurityPostureBanner` + the web-console security model now state plainly that disabling the credentialed buttons is a UI convenience guard, **not** a server-side control — the API endpoints stay open until `EVIDENTIA_API_AUTH_TOKEN_FILE` is set. The six full-model create endpoints (governance challenges/metrics/workflows, POA&M items, TPRM vendors, model-risk models) now return **422** rather than an unhandled 500 on a malformed client `id` (a DAST-found response-contract fix), and the audit secret-scrubber additionally redacts the in-tree credential shapes it previously missed — fine-grained GitHub PATs, OpenAI/Anthropic keys, DSN-embedded passwords, and bearer tokens.

### Deprecated

- **The OMB M-24-10 surface** — `evidentia_core.ai_governance.omb_m_24_10.OMBImpactCategory`, the `omb_impact` registry field, the `ai-gov set-omb-impact` CLI/REST verb, and the `AI_SYSTEM_OMB_CLASSIFIED` audit event — after M-24-10's 2025-04-03 rescission by M-25-21. **Retained and fully backward-compatible** (persisted inventories still load; no behaviour change; no runtime deprecation warning). Use the M-25-21 high-impact surface for new work, and `omb_m_25_21.crosswalk_from_legacy` to map a legacy value forward.

### Documentation

- **GitHub Pages site on the owned domain** — the Material-for-MkDocs documentation site is served at `docs.evidentiagrc.com` (CNAME + canonical `site_url`); a `pages.yml` workflow builds it under `mkdocs build --strict`. OpenSSF Scorecard was hardened in the same cycle (a `SCORECARD_TOKEN` for the branch-protection/webhooks checks; the SLSA build-provenance bundle is attached to each GitHub Release).
- **Operator console guides + screenshots** — six new console walkthroughs, with bash **and PowerShell** command variants across every command-bearing guide; three new console screenshots (Collect, Integrations, Traceability); a new `web-console-security.md` concept page documenting the standing security model for `evidentia serve` (inherited controls, the anonymous-by-default posture + auth-gating, per-console exposure, and a hardening checklist); and a refresh of `positioning-and-value.md` §3 to the current v0.10.12 surface.
- **Windows verification recipes** — the canonical `docs/verification.md` now carries the bash + PowerShell variants for every release-artifact verification recipe (PEP 740, cosign, SBOM, SLSA); the generated wiki mirror regenerates from it, so the two no longer drift.

## [0.10.11] - 2026-06-17

**Theme**: *v0.10.11 — public demo completion + signed traceability + hygiene*. Patch bump (v0.10.10 → v0.10.11). Finishes the public demo surface, promotes threat→control→evidence into a first-class signed capability, and clears the v0.10.10 follow-on hygiene. The full CLI↔GUI parity build-out (incl. a dedicated traceability console route) is the v0.10.12 cycle.

### Added

- **Signed Control↔Threat Traceability Matrix** — a new `evidentia traceability emit` verb produces a Sigstore-signable OSCAL profile mapping controls to the threats they mitigate. The representation was locked by a multi-model research pass (primary-source verified): a static control↔threat matrix is an OSCAL **profile** — NOT Assessment Results (a semantic abuse of an assessment-activity model) and NOT the OSCAL `mapping` model (released in 1.2.1, but control↔control only — its source/target are catalog/profile and items are control/statement, so it cannot target a threat ID). The profile imports a control catalog and adds a `link rel="mitigates"` + Evidentia-namespaced props to each control, with threats in integrity-hashed `back-matter.resources[]` (canonical JSON + SHA-256, the same tamper-evident pattern as the gap-analysis AR exporter). It signs via the existing `--sign-with-gpg` / `--sign-with-sigstore` path and round-trips through `evidentia oscal verify` (now generalized to locate any OSCAL model's back-matter, so digests + tamper detection work on the profile too). The relationship vocabulary is a domain mitigation set (`mitigates` / `partially-mitigates` / `compensating` / `detects`), deliberately NOT NIST OLIR (which is concept-to-concept / control↔control). Threat resource UUIDs + per-mapping IDs are derived deterministically (uuid5) so re-emitting the same matrix reproduces byte-identical evidence. Ships `models/traceability.py`, `oscal/traceability_exporter.py`, and an illustrative self-attested example (`examples/traceability-DEMO-example.yaml`). OWASP Threat-Dragon ingest, the MITRE CTID Mappings-Explorer crosswalk, and a CycloneDX representation are the v0.11 build.
- **OSCAL emit/verify console view** (demo-gated, read-mostly). A new `#/oscal` route renders a gap run's emitted OSCAL Assessment Results — the document summary, its integrity-hashed back-matter resources, the signed artifact, and an illustrative verification panel (digests + Sigstore/Rekor + the air-gap GPG path) — by extracting a shared `SignedArtifactCard` + `VerificationPanel` (now reused by both the FDA demo and this view). Fixture-backed; wiring it to a live run + a real verify endpoint is v0.10.12 parity.
- **FDA-index build mode** — a `VITE_DEMO_FDA_INDEX` flag renders `FdaDemoPage` full-bleed as the index (outside `AppLayout`), so `fdademo.evidentiagrc.com` can serve the **in-repo** bundle as the single source of truth, retiring the decoupled prototype fork. The build-time flag also tree-shakes the unused console routes. The main `VITE_DEMO` console deploy config (`packages/evidentia-ui/vercel.json`) shipped in v0.10.10; this completes the in-repo demo surface. Deploys + domain attaches remain operator-driven (Tier-4).

### Security

- **Collector SSRF guard now runs before the optional driver import.** The four SQL collectors (postgres / mysql / mssql / oracle) run the public-host SSRF guard (`enforce_public_host`) BEFORE importing their optional driver, so a private/loopback/link-local host is refused even when the driver is not installed — the security property is now verifiable in a no-extras environment (snowflake + databricks already guarded before their SDK import). A new CI `no-extras` smoke job asserts the guard with ZERO optional drivers installed, structurally backstopping the CI-vs-local extras gap that surfaced at v0.10.10. The SSRF tests are refactored to inject a fake driver module instead of `pytest.importorskip`.

### Fixed

- **`MetricCard` DOM nesting** — the value renders in a `<div>`, not a `<p>`, so the shipped `#/demo/fda` "Total gaps" card (a `<Badge>`, which is a `<div>`) no longer triggers a `validateDOMNesting` console error. Adds a regression guard.
- **`oscal sign` → `gap analyze --sign-with-*` doc correction** in `docs/threat-model.md` + `docs/troubleshooting.md` (the removed verb), landing the edits stashed during the v0.10.10 ship.
- **Roadmap accuracy** — the v0.11 "CycloneDX TM-BOM (ECMA-424 working-group track)" line overstated maturity; verification found no ratified CycloneDX TM-BOM type exists (CycloneDX = ECMA-424, current spec v1.7; threat data rides VEX + properties), so it is reframed as a forward-looking representation.
- **Demo console** is labeled a partial-functionality preview ("Preview · synthetic data · partial functionality · no live backend") and the `GapExportControl` test no longer trips a jsdom `Blob.stream` console error.

## [0.10.10] - 2026-06-15

**Theme**: *v0.10.10 — supply-chain hardening + the public demo suite*. Patch bump (v0.10.9 → v0.10.10). Closes the v0.10.9 Step-7 container findings, the post-ship Security-tab disposition, and the two product findings the Tier-1 demo threat model surfaced; and lands the in-repo artifacts for a three-tier public demo.

### Added

- **FDA Section 524B medical-device pack.** Generic, public support for FDA premarket device cybersecurity, in four parts. (1) A real bundled **catalog** `fda-524b-appendix1` (Tier A, the eight §V.B.1 security control categories — Authentication, Authorization, Cryptography, Code/Data/Execution Integrity, Confidentiality, Event Detection and Logging, Resiliency and Recovery, Updatability and Patchability — names verbatim from the Feb 3, 2026 guidance, characterizations in Evidentia's own words; framework count 92 → 93), reachable via CLI + API + the web console's Gap Analyze picker. (2) **License-respecting stubs** `iso-14971` + `aami-sw96` (placeholder + cite, no normative standard text) and two **illustrative, self-attested crosswalks** (`fda-524b-appendix1 → iso-14971` / `→ aami-sw96`) carrying the safety-vs-security risk-model note (ISO 14971 *probability × severity* vs AAMI SW96/TIR57 *exploitability × severity* on a shared patient-harm severity axis; 93 → 95). (3) A **demo-only** web-console route `#/demo/fda` (registered only in the `VITE_DEMO=true` build, inside the normal layout — the landing is untouched) that runs a synthetic, banner-labeled 524B gap analysis with zero backend, traces each STRIDE device threat → 524B control → verification test, and ends on an illustrative signed-evidence artifact, plus a synthetic display-fixture `examples/fda-524b-DEMO-example-assessment.oscal.json` (no signing key in the repo; it verifies nothing). (4) An FDA medical-device guide at [`docs/wiki/5-compliance/fda-medical-device-compliance.md`](docs/wiki/5-compliance/fda-medical-device-compliance.md). All content is generic and synthetic — no customer/third-party references.
- **Public demo suite (in-repo artifacts).** Three surfaces telling one story (the bundled `examples/meridian-fintech-v2` sample), per [`docs/demo-suite-design.md`](docs/designs/demo-suite-design.md): **Tier 2** — a static "demo mode" build of the web console (`VITE_DEMO=true`) that swaps the API client for a baked-fixtures module (`src/lib/demo/`), renders the SSE routes as canned streams, uses `HashRouter` for static subpath hosting, and shows a "DEMO · synthetic data · no live backend" banner — it issues **zero `/api` calls** (no backend, no credentials); **Tier 0** — a self-hosted asciinema cast (`packages/evidentia-ui/public/demo.cast`, generated by `scripts/demo/gen_cast.py` from the real CLI run) + a vendored player embedded on the demo page + README; **Tier 1** — a constrained argv-allowlist runner (`evidentia.demo.runner`) + a demo-profile `docker/Dockerfile.demo` enforcing the threat-model conditions (no raw shell, scrubbed env, forced `--offline`, network-free fixture-only verbs, built FROM the signed release digest). The deploy steps (Vercel, the hosted Tier-1 runner, the marketing-site link) are deferred Tier-4 actions, not part of this build.

### Security

- **Container base Python 3.14 → 3.13 — removes three container CVEs at the root.** The published v0.10.9 container was pinned to litellm **1.83.7** (the only release installable on Python 3.14), which carries **CVE-2026-40217 (HIGH — sandbox escape in litellm's custom-code guardrail)** and transitively held python-dotenv 1.0.1 (CVE-2026-28684) + aiohttp 3.13.5 (two client-cookie CVEs). litellm ≥ 1.84 — and the fix for all three — declares `requires-python <3.14`, so the ceiling was the `python:3.14-slim` base itself. Dropping the base to `python:3.13-slim` (digest-pinned) lets the container resolve the same CVE-clean set the library's `uv.lock` pins (litellm 1.89.0, aiohttp 3.14.1, python-dotenv 1.2.2, starlette 1.3.1) — and **supersedes** the v0.10.9 F-V109-4 "known limitation" (the aiohttp ceiling is gone). The live HIGH was not reachable (Evidentia uses litellm for completions, not the guardrail-proxy feature CVE-2026-40217 affects); the base change removes it regardless. Verified osv-clean by version; enforced by the new container osv-gate.
- **Collectors SSRF guard (threat-model T2), now rebind-resistant (closes F-V1010-S1).** The OCSF collector's private-IP refusal (the v0.10.2 `--block-private-ips`) is lifted into a shared `evidentia_core.network_guard.enforce_public_host` and applied **default-on** to all 13 outbound collectors (okta, databricks, snowflake, github, vanta, drata, bitsight, securityscorecard + the 4 SQL adapters) and the API collectors router — closing the surface where an operator-supplied host (or, on an exposed `serve`, an anonymous request) could reach cloud-metadata / internal endpoints. **The guard now PINS the validated IP through the actual connection** so a TOCTOU DNS-rebind cannot bypass it: `enforce_public_host` returns the addresses it classified as public, and `pin_resolved_host` forces the connecting library's independent re-resolution back to those addresses for the duration of the request (a thread-local `socket.getaddrinfo` pin covering httpx, urllib, and the thin/pure-Python DB drivers + SDKs; libpq `hostaddr` for Postgres; ODBC `HostNameInCertificate`+IP-dial for MSSQL). The hostname is unchanged, so TLS SNI, the `Host` header, and certificate verification still target the original hostname — only the dialed IP is locked. This corrects the v0.10.2 known-limitation note ("single-resolve at pre-fetch time; DNS rebinding … out of scope"): rebinding between validation and connection is now defeated. Secure-by-default: internal-endpoint collection requires the opt-out (`--allow-private-ips` / `block_private_ips=false`); fail-closed on unresolvable hosts. The blocked set also covers RFC 6598 carrier-grade NAT (100.64.0.0/10), which cpython's `ipaddress` does not classify as private. SSRF + per-transport rebind regression tests cover the httpx, urllib, and SQL/psycopg paths. (AWS is unaffected — boto3 resolves SDK endpoints, not an operator host.)
- **`tuf` 6.0.0 → 7.0.0** (closes GHSA-qp9x-wp8f-qgjj) — `sigstore` 4.3.0 relaxed its `tuf~=6.0` pin to `tuf<8,>=6`, firing the v0.10.7 removal trigger; the `osv-scanner.toml` ignore is dropped. The signing/verify paths (incl. the v0.10.9 Fulcio-cert-extension extraction) re-validate clean under sigstore 4.3.0.
- **Container osv-gate.** `release.yml` + `container-build.yml` now osv-scan the regenerated `docker/requirements.txt` (pinned osv-scanner v2.3.8) after the regen and before the docker build, so a vulnerable container dependency hard-fails the build instead of shipping silently — the exact gap that let the v0.10.9 container HIGH through. (The F-V109-4 `--upgrade` regen fix, landed in the workflows during the v0.10.9 re-fire, is now also applied to `bump_version.py`'s own regen path.)
- **Security-tab disposition** (no code) — 6 accept-only alerts dismissed with rationale: torch GHSA-rrmf-rvhw-rf47 (no fix exists; the `torch.jit.script` path is unused), the two container-aiohttp client-cookie CVEs (moot after the base change), and 3 OpenSSF-Scorecard code-scanning signals (justified job-scoped `contents:write` + the org-level ruleset Scorecard can't see). **Code-scanning is now 0-open.**
- **Workspace dependency hygiene.** `python-multipart` 0.0.27 → 0.0.32 and `starlette` 1.0.1 → 1.3.1 clear newly-surfaced osv advisories. `cryptography` **GHSA-537c-gmf6-5ccf** (a vulnerable statically-linked OpenSSL in the wheels; availability-only) is accepted-with-rationale in `osv-scanner.toml` — it is **absent from every shipped artifact** (the container ships `evidentia[gui]` and a base `pip install evidentia` pulls no cryptography; it surfaces only in the full-extras dev SBOM), the fix (48.0.1) is graph-blocked by `py-ocsf-models 0.9.0`'s `cryptography<47` cap, and the upstream cap-lift (`prowler-cloud/py-ocsf-models#300` + PR #301) is the documented removal trigger.

### Changed

- **`serve` posture hardening doc (threat-model T3)** — `docs/threat-model.md` documents that the container `CMD` defaults to `serve --host 0.0.0.0` (online, no-auth) and recommends 127.0.0.1 binding, `EVIDENTIA_API_AUTH_TOKEN_FILE` for any non-loopback exposure, and `--offline` / `EVIDENTIA_API_OFFLINE=1` when collectors aren't needed.
- **GitHub collector** gained a `--base-url` flag (+ API field) for GitHub Enterprise endpoints; the new SSRF guard runs in the client constructor (a no-op for the default `api.github.com`).

### Fixed

- **Config-test isolation** — `find_config_file` gained an optional `stop_at` boundary; the config unit + API tests now bound the upward `evidentia.yaml` walk to their tmp tree, so a stray ancestor config (e.g. a `~/evidentia.yaml` — pytest tmp dirs live under `$HOME`) can no longer leak into the suite and cause spurious failures.
- **Demo-suite polish** (pre-release-review Step 3) — the demo gap view shows an honest "representative N of {total}" caption when the rendered rows are a subset; in-app links use the router so navigation survives the static `HashRouter` host; the demo SSE stream honors Cancel (AbortController); and the runner's never-satisfiable `oscal verify` allowlist vector is removed (deferred to a bundled signed fixture at Tier-1 deploy).

## [0.10.9] - 2026-06-10

**Theme**: *v0.10.9 — debt + robustness patch*. Patch bump (v0.10.8 → v0.10.9). Closes the v0.10.8 ship findings and skill-iteration debt, and hardens the release machinery that cycle built.

**Release summary**: A consolidation cycle with one product-behavior fix and a set of release-machinery, UI-polish, and dependency items — every item traces to a named v0.10.8 finding or deferral. **Product fix:** the eval CLI's auto-sign now checks OIDC-token *obtainability* (not just `GITHUB_ACTIONS`), degrading gracefully to unsigned output with a warning in CI jobs lacking `id-token: write` instead of crashing (the F-V108-CI1 product fix — v0.10.8 only made the tests hermetic). **Release machinery:** the CLI↔GUI parity gate flips advisory → **blocking**, including a new `parity` check in the tag-time gate suite, so a parity regression can no longer reach PyPI; the uv-lock pin-drift pre-push check attributes drift **per commit**, eliminating the v0.10.8 false-positive class (SF-V108-3); the quarterly safeguards-resweep issue probe is idempotent across closed issues. **Dependencies:** the aiohttp accepted-CVE removal trigger fired — litellm 1.88.1 dropped its exact pin, aiohttp floats to 3.14.1, and both `[[IgnoredVulns]]` entries are removed. Alongside the cycle, a verified competitive/market research refresh corrected the positioning + integration-survey docs (every change traceable to a primary-source verification ledger). **3892 tests pass / 8 skipped; mypy strict 0/0 across 272 source files; ruff clean; frontend tsc + build + vitest 35/35.** Workspace ships **8 PyPI packages** unchanged from v0.10.8. Per-cycle detail in [`docs/v0.10.9-plan.md`](docs/releases/plans/v0.10.9-plan.md).

### Added

- **`lib/sse.ts` shared SSE reader** in the web console — one generic `readSse<T>` replaces the functionally identical per-page readers in ExplainPage and RiskGeneratePage, with a 6-case vitest spec locking in the exact streaming semantics (chunk-split frames, multi-`data:` records, keep-alive noise, trailing-partial discard). See commit `91742a3`.
- **`parity` check in the tag-time gate suite.** `run_gate_suite.py --scope full` now runs `check_parity.py` as its 8th check, so the irreversible publish is blocked on a CLI↔GUI parity regression, not just annotated. See commit `417c912`.

### Changed

- **Eval CLI auto-sign degrades gracefully without an OIDC token.** `_resolve_sign`'s auto-detect branch now additionally requires `ACTIONS_ID_TOKEN_REQUEST_TOKEN` + `ACTIONS_ID_TOKEN_REQUEST_URL` (present only in jobs with `id-token: write`); when CI is detected but no token is obtainable, the eval JSON is written **unsigned** with a stderr warning instead of crashing with `SigstoreSigningError`. An explicit `--sign` keeps attempt-and-raise semantics. 13 new tests cover the tri-state × token matrix. See commit `417c912`.
- **CLI↔GUI parity gate is blocking.** `parity.yml` propagates `check_parity.py`'s exit code (the v0.10.8 advisory `|| echo` escape is removed), completing the advisory → blocking flip planned at v0.10.8. See commit `417c912`.
- **`check_uv_lock_pin_drift` attributes pin drift per commit** (SF-V108-3): each commit touching `uv.lock` is diffed against its first parent (plus the working-tree pair), and the push blocks only when a *single commit* both bumps a workspace version and moves a third-party pin — a separately-committed dependency bump in the range no longer trips the gate (the v0.10.8 false-positive replays green; an aggregate-diff fallback preserves the old strictness on unusual topologies). See commit `417c912`.
- **safeguards-resweep is idempotent across closed issues** — exact-title matching across open *and* closed states; a deliberately closed quarterly tracking issue is no longer resurrected. See commit `417c912`.
- **`PoamPage` uses the generated OpenAPI `ControlGap-Output` type**, dropping the hand-rolled local widen. See commit `91742a3`.
- **litellm 1.83.14 → 1.88.1, aiohttp 3.13.4 → 3.14.1.** The documented aiohttp removal trigger fired: litellm 1.88.1 relaxed its exact `aiohttp==3.13.4` pin to `<4.0,>=3.10`, so aiohttp floats past the 3.14.0 fix release and both accepted client-cookie CVE entries (GHSA-hg6j-4rv6-33pg, GHSA-jg22-mg44-37j8) are **removed** from `osv-scanner.toml`. See commit `bd8650f`.
- The `check_secrets` test module resolves a *usable* bash (Git-for-Windows first) and skips with a precise reason when only the WSL System32 shim is on PATH, instead of failing 6/6 with exit 127 on Windows dev boxes. See commit `316582d`.
- **`readSse` no longer swallows handler exceptions** — the malformed-frame catch is narrowed to `JSON.parse` only, so an `onEvent` throw propagates to the caller instead of being silently eaten; the reader lock is released on all exits (`try/finally`).
- The safeguards-resweep issue probe lists `--state all --limit 100` without `--search`, removing the dependence on GitHub search tokenization and the 30-result default page; throwaway git-fixture repos in the pre-push-check tests pin `commit.gpgsign=false` so host signing config can't make them prompt or fail.

### Fixed

- **CI `secret-scan` workflow** — switched from `gitleaks/gitleaks-action` (which requires a paid `GITLEAKS_LICENSE` for organization-owned repos, so it failed at the license gate on every push without ever scanning) to the MIT-licensed gitleaks CLI binary (pinned v8.30.1, SHA256-verified, matching the osv-scanner pin). Running gitleaks end-to-end for the first time surfaced 7 findings, all verified as deliberately-fake test fixtures (the secret-scrubber test's placeholder credentials + fake 16-hex `report_key` test values) — now allowlisted by module path in `.gitleaks.toml`; no real secrets. See commit `3d7469a`.

### Docs

- **Verified competitive/market refresh** (quarterly-ish resync; last full pass v0.9.5) applied to `positioning-and-value.md` + `integration-survey.md` + the ROADMAP: the Credo-AI self-host/air-gap reframe, the CISO-Assistant MCP correction, the DFAH claim narrowed to "first/only OSS GRC-toolkit implementation", five fabricated-claim strikes (incl. "NASDAQ: SNYK" and a non-existent arXiv citation), the PCAOB five-capabilities framing corrected to Evidentia's own mapping, and the FedRAMP machine-readable timeline re-based to NTC-0009 (2027-11-01, Class D High). Every correction traces to a primary-source verification ledger; all four kickoff regulatory designators (CR26 / RFC-0024 / SR 26-2 / OCC Bulletin 2026-13) double-verified on .gov sources — the shipped `occ-sr-26-02` catalog stands. See commit `5cfaf06`.

### Security

- **F-V109-1 (HIGH, found by the in-cycle scoped security review): single-flag verify no longer silently skips identity pinning.** `verify_file` previously built its identity policy only when *both* `--expected-identity` and `--expected-issuer` were supplied — passing exactly one silently discarded the constraint and verified under an any-signer `UnsafeNoOp` policy, so a tampered artifact re-signed under any OIDC identity reported `VALID`. Identity pinning now follows the cosign model (both-or-neither): a single flag is a hard usage error on `evidentia eval verify` (exit 2), a report-level failure on `evidentia oscal verify`, and a structured tool error on the `verify_signed_artifact` MCP tool. Pre-existing since the verify surface shipped; not a v0.10.9 regression.
- **F-V109-2 (MEDIUM): flag-less verification now warns that signer identity is unverified.** `evidentia eval verify` without pinning flags checks the signature + transparency-log inclusion only — it now prints an explicit stderr warning that ANY Sigstore identity would pass and how to pin the signer (exit code unchanged for valid bundles; the MCP result payload carries the equivalent structured warning).
- **F-V109-3 (LOW): the verification output's `issuer:` line now shows the real OIDC issuer** (extracted from the Fulcio certificate extension, OID 1.3.6.1.4.1.57264.1.8) instead of the constant Fulcio X.509 DN, so the human cross-check line can actually discriminate identity providers (clearly-labeled DN fallback when the extension is absent).
- **New accepted advisory: GHSA-rrmf-rvhw-rf47** (torch 2.11.0, CVE-2025-3000, GitHub-reviewed severity LOW, local-only `torch.jit.script` memory corruption). GitHub-reviewed into the GHSA database 2026-06-10 (NVD-published 2025-03); **no fixed version exists** (affected through the latest torch); torch is transitive-only via the optional `faithfulness-semantic` eval extra and no Evidentia source references torch. Operator-confirmed accept; re-validate by 2026-12-10. See commit `bd8650f`.
- The aiohttp accepted-CVE pair is **closed** (not merely re-affirmed): the upstream block lifted and the fixed version now ships in `uv.lock` (see Changed).

## [0.10.8] - 2026-06-04

**Theme**: *v0.10.8 — safeguards automation + CLI↔GUI parity + Tier-B GUI build-out*. Patch bump (v0.10.7 → v0.10.8). Wires the v0.10.7 quality discipline into the **automatic** release mechanism and opens the CLI↔GUI parity programme.

**Release summary**: A release-hardening + parity + GUI-build-out cycle with no new end-user product capability — every item either automates a previously-manual safeguard, measures CLI↔GUI coverage, or surfaces an existing CLI/REST capability in the web console. **Release-hardening:** a tag-time `gate` job now runs the full check suite on the tagged commit and the PyPI/GHCR `publish` jobs `needs: gate`, so the irreversible publish is blocked on a red or stale tree (closing the gap that left the staleness guards pre-push-only); a `consistency.yml` CI job mirrors the version + docs-health + README guards onto every push/PR; the pre-push hook regenerates the README Recent-Releases block and fails if it drifted; and a `secret-scan.yml` (gitleaks) catches a committed credential even on a clone without the local hook. All of these (plus the pre-push hook and the tag-gate) read **one** declarative check-list via `scripts/run_gate_suite.py`, so the surfaces cannot drift (the v0.9.8 gate-fidelity lesson). **CLI↔GUI parity:** a new `docs/cli-gui-parity.yaml` manifest classifies every CLI leaf (full / api-only / cli-only / exempt) and `scripts/check_parity.py` enforces completeness + API-existence + GUI-existence + a cli-only debt-ratchet (catching the coverage gap a passing type-drift gate masks); **GUI coverage rises 6.1% → 13.3%** via four new Tier-B web screens. **Phase-G upkeep:** stale-branch flagging, Dependabot patch/minor auto-merge, and a quarterly safeguards re-sweep. **3869 tests pass / 14 skipped; mypy strict 0/0 across 272 source files; ruff clean.** Workspace ships **8 PyPI packages** unchanged from v0.10.7. Per-cycle detail in [`docs/v0.10.8-plan.md`](docs/releases/plans/v0.10.8-plan.md).

### Added

- **Tag-time release gate.** `release.yml` gains a `gate` job that runs the full SSOT check suite on the tagged commit, and the PyPI/GHCR `publish` jobs now `needs: gate`. A red or stale tree therefore can't reach the irreversible publish — `scripts/run_gate_suite.py --scope full` covers tests + types + lint + version-consistency + docs-health + osv, closing the gap that left those guards pre-push-only while the publish ran ungated. See commit `10efb09`.
- **CI staleness mirror.** New `consistency.yml` runs the same SSOT gate suite (`--scope consistency`: version-consistency + docs-health + README-releases) on every push/PR to `main`, so a stale version reference, broken doc cross-link, or stale README block fails fast rather than at tag time. See commit `10efb09`.
- **README Recent-Releases auto-regen in the pre-push gate.** A new pre-push check regenerates the README releases block from `CHANGELOG.md` and fails if it changed, making the v0.10.7-class README staleness mechanically impossible (the `--check` guard was version-only by design). See commit `586c1a3`.
- **CI secret-scan.** `secret-scan.yml` runs gitleaks on every push/PR to `main` with a shared `.gitleaks.toml` (upstream ruleset + a tests-fixtures/examples allowlist), complementing the local pre-push secret scan so a committed credential is caught even on a clone without the hook. See commit `2ef1fba`.
- **CLI↔GUI parity manifest + gate.** `docs/cli-gui-parity.yaml` classifies every CLI leaf; `scripts/check_parity.py` enforces completeness + API-existence + GUI-existence (catching the types-only illusion the OpenAPI-drift gate misses) + a cli-only debt-ratchet; `parity.yml` runs it advisory this release (blocking in v0.10.9); `docs/parity-coverage.md` is the generated burndown + the README badge. See commits `34a6c53`, `57bf51f`.
- **Four Tier-B web screens.** **POA&M** (`/poam`) — list + severity/status filters + in-page detail + forward-only milestone state-transitions; **TPRM** (`/tprm`) — vendor list + tier/type filters + atomic create form; **ConMon** (`/conmon`) — read-only cadence browser; **Explain** (`/explain`) — framework + control-id picker + SSE-streamed plain-English explanation with an LLM-provider guard. Each follows the existing inline-`useQuery` + shadcn/ui patterns; vitest covers render + the primary interaction (29/29). GUI coverage 6.1% → 13.3% as 7 CLI leaves flip api-only → full. See commits `b08ff49`, `7de204e`.
- **Phase-G upkeep automations.** `stale-branches.yml` flags branches with no commit in >30d to the run summary (read-only, never deletes); `dependabot-automerge.yml` enables auto-merge on green patch/minor Dependabot PRs (gated to the `dependabot[bot]` actor; major bumps stay manual; requires the repo "Allow auto-merge" setting enabled separately); `safeguards-resweep.yml` opens a quarterly tracking issue to re-run the automated-vs-manual safeguards audit. All pass `audit_workflow_permissions --strict` (the 2 write-scoped workflows carry JUSTIFIED annotations). See commit `f5ca9e7`.
- **Operator-walkthrough wiki media.** A web-console section added to `manage-poam` + `conmon-deployment`, the TPRM GUI walkthrough merged into `manage-third-party-risk`, and a new `explain-controls` guide — each with a captured screenshot under `docs/wiki/images/`. See commit `4318cff`.
- **README hero refresh.** A centered hero — the 2400×1260 OG brand card + a tight tagline + Get Started / Documentation / PyPI call-to-action buttons + the nine status badges centered beneath (presentation only; the Recent-Releases block + the container-tag version anchor untouched). See commit `87b851a`.

### Changed

- **`pyjwt` 2.12.1 → 2.13.0** — closes CVE-2026-48522 / 48524 / 48525 / 48526 (osv PYSEC-2026-175/177/178/179, up to CVSS 7.4), surfaced by the new osv gate; the bump resolves cleanly (only `pyjwt` moves) and the full suite re-validates green. See commit `7669ed3`.
- `.gitleaks.toml` is classified `frozen` in the version-tracking manifest — it carries a v0.10.8 audit-trail comment but no project-version literal, so the never-skip version-consistency guard flagged it once committed; classifying it alongside the other root-level config dotfiles resolves that. See commit `d611588`.

### Docs

- `explain-controls.md` intro corrected — the explanation is delivered over a Server-Sent-Events stream (a `start` frame, then a single terminal frame), not progressive token rendering; the prior wording over-stated incremental streaming. A G28 docs-from-verified-facts fix caught by diffing the guide against `ExplainPage.tsx`.
- The v0.10.5 / v0.10.6 / v0.10.7 in-repo security-review docs were backfilled (v0.10.5/.6 honestly mark ship-telemetry VERIFY-LIMITED where no per-run JSON exists; v0.10.7 is fully verified). See commit `70e8057`.
- `docs/sarif-ingestion-collector-design.md` NEW — design spec for a v0.11 `evidentia collect sarif` ingestion collector (control-agnostic default + attestation-gated candidate mappings, mirroring the v0.10.1 OCSF ingest path); `docs/integration-survey.md` gains an agentic-security interop assessment (data-layer SARIF handoff; no code reuse across the PolyForm/Apache-2.0 boundary). See commits `10b0a5c`, `a99273a`.
- `docs/v0.9.3-plan.md` 3 stale cross-link WARNs fixed; the accepted `tuf` 6.0.0 `osv-scanner.toml` ignore gains a removal-trigger note (drop when `sigstore` ships tuf-7 support). See commit `244ec83`.

### Security

- **`pyjwt` four-CVE bump** (see Changed) — the headline supply-chain fix this cycle, caught pre-tag by the new osv gate before publish.
- The tag-time gate's osv step and the gitleaks CI secret-scan are net-new supply-chain safeguards that now run on the irreversible publish path, not just the local pre-push hook.

## [0.10.7] - 2026-05-30

**Theme**: *v0.10.7 — web console (GUI v2) refresh + gap-report export + hygiene / automation-debt / wiki-fill / doc-accuracy base*. Patch bump (v0.10.6 → v0.10.7). Last cycle on the v0.10.x line before the v0.11 federal-compliance theme.

**Release summary**: A web-UI + hardening + automation-debt + documentation cycle. The headline end-user change is the **web console**: a full GUI v2 visual refresh (federal-blue/deep-navy design system, light/dark, self-hosted IBM Plex + brand assets, every route restyled) plus a real **gap-report export/download** surface (all 8 formats) guarded by an OpenAPI type-parity drift-gate. On the hardening side it closes the v0.10.6 code-quality reviewer backlog (Groups A + D), adds a blocking pre-push gate (Layer 2) — now also carrying a never-skip version-anchor guard and a frontend version-literal guard — fills the in-repo wiki tree (~47 pages) with generators wired into CI, adds 7 operator-walkthrough guides, fixes two real product bugs (enum-field rendering in the TPRM + governance CLIs), and runs a doc-wide CLI-example accuracy sweep that surfaced two multi-cycle naming/usage drifts (see §12 corrections). **3863 tests pass / 14 skipped; mypy strict 0/0 across 272 source files; ruff clean.** (The Phase-E version-tracker + README + commit-subject tooling added the tests beyond the mid-cycle 3666 baseline.) Workspace ships **8 PyPI packages** unchanged from v0.10.6 (no new packages this cycle, no LL-V105-1 partial-publish recurrence risk). Per-cycle detail in [`docs/v0.10.7-plan.md`](docs/releases/plans/v0.10.7-plan.md).

### Added

- **Web console — GUI v2 visual refresh.** A full design-system pass: federal-blue interactive primary on a warm off-white workspace with deep-navy brand chrome (nav rail + top bar), the CLI-matched severity palette preserved verbatim, self-hosted IBM Plex Sans/Mono + favicons / PWA manifest / Open-Graph brand assets (air-gap clean, no CDN), a wired light/dark toggle (with a no-flash inline theme script), and every route + the onboarding flow restyled. Presentation only — all API / SSE / Zustand wiring, the OpenAPI type contract, severity hues, and accessibility are preserved; live-validated across all 8 routes with zero console errors. See commits `499be2e`, `fa1c56d`, `37a7b62`, `aa2e0bd`.
- **Web console — gap-report export/download.** The Gap Analyze results expose a one-click export to all 8 report formats (`json`, `oscal-ar`, `sarif`, `ocsf`, `ocsf-detection`, `cyclonedx-vex`, `csv`, `markdown`) wired to the real `POST /api/gap/export` blob download, plus an OpenAPI → TypeScript type-generation step and a CI **type-parity drift-gate** so the typed frontend client cannot silently diverge from the API schema. See commits `4aea58f`, `76192d4`.
- `scripts/catalogs/gen_osps_crosswalks.py` — deterministic regenerator that rebuilds the 5 OSPS-Baseline crosswalk JSONs byte-for-byte from the pinned upstream YAMLs, with a `--check` drift mode. The literal upstream SHAs in the JSONs are now a reproducible generated artifact (a future upstream bump is a one-line constant change + regen, not a ~15-site hand-sweep). See commits `e76ba2d`, `2b537b6`.
- `packages/evidentia-core/.../catalogs/data/mappings/_osps_upstream.py` — single-source-of-truth module for the OSPS Baseline upstream commit pin (the regenerator reads it). See commit `dbd5403`.
- `scripts/verify_osps_conformance.py` — `translate_url()` extracted from the embedded Python in `verify-osps-conformance.yml` into a tested module + unit tests covering the URL shapes the workflow translates. See commit `0d89095`.
- `scripts/audit_workflow_permissions.py` `--strict` mode (exit 2 on un-justified FAIL) + a `# JUSTIFIED: <reason>` annotation parser + `--json` output. Promoted from advisory to a **blocking** CI gate via the new `verify-workflow-perms.yml` workflow; 3 workflows carry JUSTIFIED annotations (PR-comment + issue-opening bots). Release-checklist Step 5 lists the `--strict` gate so CI and the pre-tag checklist stay in lockstep. See commits `ee86687`, `2b79bd5`.
- Pre-push gate Layer 2 — a hand-rolled `.githooks/pre-push` orchestrator (consistent with the existing `.githooks/commit-msg`, no `core.hooksPath` conflict) running 7 blocking checks: action-pin syntax, secret-pattern scan, CHANGELOG-presence-on-version-bump, docs-health `--strict`, workflow-perms `--strict`, `uv.lock` third-party pin-drift, and OSPS-crosswalk drift. Includes bypass logging to a gitignored JSONL log. See commits `40a9b05`, `13db3e6`, `50ed380`.
- `evidentia.examples/sample-inventory.yaml` — a control inventory now **bundled in the `evidentia` wheel** (via `importlib.resources`) so the quickstart `gap analyze` is genuinely runnable for `pip install` users (previously only `tests/fixtures/` inventories existed, which don't ship). See commit `20f4344`.
- In-repo wiki content fill (~47 pages): auto-generated canonical-doc mirrors, auto-generated reference pages (CLI / MCP tools / configuration / catalogs / crosswalks) and 7 per-package API pages, plus hand-authored, triple-validated concept / guide / compliance pages and an FAQ. Generators (`scripts/wiki/sync_mirrors.py`, `sync_reference.py`, per-package API pages) are wired into `sync-wiki.yml` so the wiki auto-refreshes on pushes to the canonical sources. See commits `3463546`, `65b9105`, `65feed6`, `24a47ec`, `cef0a14`, `63f78ea`, `51c13b2`, `366c83b`, `19ed581`, `9c540ec`.
- **7 operator-walkthrough guides + an input-schema reference** in the in-repo wiki (`docs/wiki/2-guides/` + `docs/wiki/4-reference/`): generate-and-quantify-risk, manage-third-party-risk, manage-model-risk, governance-metrics-and-workflows, ai-governance, mcp-client-setup, serve-the-web-ui, plus an inventory / system-context schema reference. See commit `c52c801`.

### Changed

- `verify-osps-conformance.yml` — `pip install pyyaml` hash-pinned (`--hash=sha256:...`), closing Scorecard alert #123 (`PinnedDependenciesID`). See commit `f1c41a0`.
- `sync-wiki.yml` — top-level token scope reduced to `read-all`; the `contents: write` scope moved down to the job that pushes to the wiki remote, closing Scorecard alert #124 (`TokenPermissionsID`). See commit `f1c41a0`.
- `evidentia_collectors.github.osps` — `_unknown_finding()` factory dedupes the `UNKNOWN`-branch boilerplate across the `populate_osps_*` helpers (public behavior unchanged; internal structure only). See commit `ec0056f`.

### Fixed

- `_file_present_at_any` (github/osps) now surfaces `UNKNOWN` (not `FAIL`) when all file-presence probes fail with 5xx — an honest "we don't know" signal rather than a definitive "absent" on a transient upstream error. Adds 5xx-case regression tests. See commit `62396e1`.
- `audit_workflow_permissions.py` — `yaml.safe_load` `None`-result guard so an empty workflow file no longer raises `AttributeError`. See commit `f1c41a0`.
- `check_uv_lock_pin_drift` (pre-push hook) reads the workspace-member allowlist from `pyproject.toml` rather than a hardcoded list, so a new workspace package can't silently evade the third-party-pin-drift check (the v0.10.0 F-V100-M1 pattern). See commit `50ed380`.
- `check_secrets` (pre-push hook) now value-precisely allowlists the canonical AWS documentation example keys (`AKIAIOSFODNN7EXAMPLE` / `AKIAI44QH8DHBEXAMPLE`), so security docs that teach about AWS keys no longer false-positive the AWS access-key scan; a real `AKIA`+16 token in the same file still blocks (detection intact).
- `sync_wiki_to_github.py` flattener now maps the 3-level `4-reference/api/<pkg>.md` pages onto GitHub's flat wiki namespace (e.g. `API-Evidentia-Core`) instead of raising `ValueError: Unexpected wiki path depth` — the 7 per-package API pages were failing the `sync-wiki` workflow. Adds the flattener's first test coverage.
- **TPRM + governance CLI rendered enum-valued fields raw** (a real product bug). `evidentia tprm dd-questionnaire ingest` crashed, and the governance workflow `run` / `advance` status output showed the wrong value, because the Pydantic models store enum fields as plain strings under `use_enum_values` so `.value` was being called on a `str`. Fixed via the shared `evidentia_core.models.common.enum_value` helper, TDD, with CLI regression tests and a sibling-call-site audit. See commit `777d2a7`.
- **`poam milestone` commands now accept a unique milestone-id prefix** (matching the other id-prefix lookups) instead of requiring the full id. See commit `fd0950b`.

### Docs

- Doc-wide CLI-example accuracy sweep: fixed the `gap analyze` examples in `README.md`, both quickstarts, and the air-gapped guide to the real surface (`--inventory <file>` / `--frameworks <list>` / required `--output` / `--format oscal-ar`), and corrected the federal-SI walkthrough's Step-8 CLI to verbs that exist. The corrected `gap analyze` is proven to run end-to-end against the bundled inventory. See commits `1e5f514`, `4e18e70`, `08f2e42`.
- `docs/pre-push-gate.md` NEW — documents the 3-layer pre-push architecture (L1 + L3 marked DEFERRED), per-hook rationale, and the bypass protocol. See commit `11b639c`.
- `docs/capability-matrix.md` stale absolute-path reference fixed; README recent-releases entry-style polish. See commits `19ed581`, `79cb99e`.

### Security

- Accepted **GHSA-qp9x-wp8f-qgjj** (`tuf` 6.0.0, CVSS 4.0 MEDIUM — platform-dependent delegation-path matching) in `osv-scanner.toml` with a documented rationale + `ignoreUntil = 2026-11-29` re-validation trigger. The advisory was disclosed 2026-05-28 (v0.10.6 was osv-clean the prior day). The fix (tuf 7.0.0) is **upstream-blocked**: the latest `sigstore` (4.2.0) pins `tuf~=6.0`, so no resolvable upgrade path exists until sigstore ships tuf-7 support. `tuf` reaches Evidentia only transitively via sigstore's keyless trust-root fetch; no Evidentia entry point exposes operator-controlled tuf delegation, so the weakness is not reachable. Tracked for removal + tuf bump in v0.10.8 when sigstore updates.

### Repo hygiene + version-tracking hardening (Phase E)

- **Never-skip version-tracking.** New declarative manifest `scripts/version_tracked_files.yaml` (`tracked` + `frozen` lists) is the single source of truth that both the bumper and the new gate read. `scripts/bump_version.py` is refactored to drive its replacements from the manifest — and now also tracks `CITATION.cff` (`version` + `date-released`) and the `README.md` container-image tag (tightly anchored), which it previously skipped silently. New `scripts/check_version_consistency.py` hard-fails (pre-tag, wired as the 8th `.githooks/pre-push` check) on any project-version literal in a file that is neither `tracked` nor `frozen`, so a newly-added version reference can no longer drift unnoticed. See commits `eedde81`, `5f44982`, `458a94c`.
- **Live-version-in-frozen anchors + frontend version-literal guard.** A `current-version-anchor` manifest class pins the single live-version literal inside otherwise-frozen files (e.g. the air-gapped-docker block), guarded to require exactly one live literal per anchored line; a `version-decisions` manifest + a decisions-documented gate require every manifest entry to carry a rationale; and `check_frontend_no_hardcoded_version` (the 9th pre-push check) hard-fails on a project-version literal anywhere in `packages/evidentia-ui/src/**/*.tsx`, closing the blind spot left by freezing the evidentia-ui tree wholesale (the UI renders its version from the API). See commits `506ad52`, `9dae2c8`, `691de51`, `4dc1282`, `d2fc25b`, `9088f27`.
- **`openapi.json` tracked + `static/` ignore widened.** The committed OpenAPI schema the frontend type-gen reads is classified as a tracked version-anchor so it stays in lockstep with the release, and the `evidentia_api/static/` ignore rule is widened to a catch-all (`static/*` + `!.gitkeep`) so the web-UI build output — including the new public/ brand assets — cannot leak into git. See commits `34b6288`, `0fe9f26`.
- **CITATION.cff was stale** at `version: 0.7.8` / `date-released: 2026-05-02` (~14 releases behind, because nothing tracked it) and its abstract said "82 framework catalogs" — corrected to `0.10.7` / `2026-05-29` / "92", and now auto-tracked so it can't drift again. See commits `5f44982`, `d33147a`.
- **README "Recent Releases" auto-generated** from the top-3 CHANGELOG version blocks via new `scripts/gen_readme_releases.py` (+ `--check`), rotated to v0.10.7 / v0.10.6 / v0.10.5 (was stale at v0.10.6/5/4). README section headers Title-Cased (`What's in the Box`, `Recent Releases`, `Community & Governance`, `AI Assistance`). Two new `check_docs_health.py` pre-tag invariants — `readme_header_titlecase` + `readme_recent_releases_current` — keep both consistent every release. See commits `434d496`, `8c3ec57`.
- **Capitalized-subject commit convention** enforced by the `.githooks/commit-msg` gate (conventional descriptions after `type:` start uppercase; code-identifier-leading descriptions exempt). See commit `c58012d`.
- **GitHub About managed as code** — `.github/repo-description.txt` is the tracked source of truth, re-asserted to the repo description at release via a documented (Tier-4) `gh repo edit` checklist step, so it can't silently drift. See commit `6f90e3b`.
- **LICENSE** copyright line simplified (dropped the "(formerly ControlBridge)" parenthetical). See commit `bbecf0e`.
- **`docs/archive/` introduced**; `RENAMED.md` moved there (history preserved) with inbound references repointed and the ControlBridge-audit exclusion updated. See commit `21dafab`.
- **Pre-tag review refinements.** (1) Marketplace plugin: `.claude-plugin/plugin.json` is `tracked` so it mirrors the `evidentia-mcp` release per the plugin's own "tracks the release line" design; the plugin README is `frozen` with unpinned install examples + version-agnostic versioning prose (and its stale "12 MCP tools" count corrected to 13), so neither can drift. (2) The README "What's in the Box" table drops the exact test/source-file counts and the per-release PROCEED-CLEAN streak — volatile, non-version stats the version gate can't guard — in favor of a durable "3,700+ tests; mypy strict; ruff clean" floor; live test/coverage health is already shown by the CI + Codecov badges.

### §12 corrections-log entries this cycle

Two accuracy corrections were caught by the documentation verify-everything pass and fixed in the canonical surfaces this cycle (full detail in [`docs/v0.10.7-plan.md`](docs/releases/plans/v0.10.7-plan.md) §12):

- §12.5: **CIMD terminology** — `CIMD` is "Client ID Metadata Document" (an OAuth Dynamic Client Registration scope artifact, RFC 7591), **not** "Cryptographic Integrity Manifest Document". It does not sign anything; the actual cryptographic tool-output signing is the separate `SignedToolOutput` (Sigstore keyless) mechanism, and evidentia-core does GPG-detached OSCAL signing. Corrected in the new `evidence-integrity.md`, `architecture.md`, `api-stability.md`, and the regenerated wiki mirror. The broader scrub across the 4 active non-wiki docs is queued for v0.10.8.
- §12.6: **`gap analyze` CLI examples** — the README + quickstarts had never matched the real CLI (`--framework` vs `--frameworks`; `--evidence-dir <dir>` vs `--inventory <file>` — a conceptual error, not just a rename; missing required `--output`; `oscal` vs `oscal-ar`). Fixed doc-wide, and a runnable bundled inventory was added so the corrected examples execute.

## [0.10.6] - 2026-05-27

**Theme**: *v0.10.6 — OSS first-mover artifacts (carried from v0.10.5 deferred Phases 1-5) + downstream OSPS crosswalks + post-v0.10.5 hygiene*. Patch bump (v0.10.5 → v0.10.6).

**Release summary**: 17 cycle commits between v0.10.5 (tagged 2026-05-26) and this 2026-05-27 tag. **3536 tests pass / 14 skipped / 3550 collected across 279 source files (was 268 v0.10.5); mypy strict 0/0; ruff clean.** Workspace ships **8 PyPI packages** unchanged from v0.10.5; no new workspace packages this cycle (no LL-V105-1 recurrence risk).

### Added

- OSPS Baseline 3-catalog bundle (Maturity 1/2/3 YAMLs) + first public OSCAL Catalog 1.2.1 serialization (`osps-baseline.oscal.json`). Pinned at `ossf/security-baseline@ac6bbec8aecf51dce41f62712745f7949ab6bdeb`. See commit `ea9f117`.
- `SECURITY.md` refresh + `.well-known/security.txt` + GHSA private vulnerability reporting enabled. Closes OSPS-VM-01/02/03 + CISA SbD Pledge Goal 5. See commit `4d50627`.
- `OSPS-CONFORMANCE.md` self-attestation + `verify-osps-conformance.yml` CI gate (re-validates every evidence link on push/PR/cron). First public open-source project to ship this artifact. See commits `04e9e1e`, `77499ba`, `b55d83a`.
- `EOL.md` (root) + `docs/verification.md` — consumer-side end-of-life policy + cosign + PEP 740 + osv-scanner + SLSA Provenance v1 verification recipes. Closes OSPS-DO-03 + OSPS-DO-05. See commit `d44d899`.
- 5 OSPS-Baseline crosswalks in `catalogs/data/mappings/`: OSPS↔NIST-SSDF, OSPS↔NIST-CSF-2.0, OSPS↔EU-CRA, OSPS↔PCI-DSS-4.0, OSPS↔NIST-800-161. Shipped raw with upstream-attested provenance disclaimer per the 2026-05-26 brainstorm rigor decision; hand-verification deferred to v0.10.7. See commit `e443fa5`.
- `CrosswalkDefinition` Pydantic model extended ADDITIVELY with 3 optional fields (`provenance`, `verification`, `verification_note`). Existing 8 crosswalks load unchanged. See commit `e443fa5`.
- `evidentia_collectors.github.osps` module — 16 `populate_osps_*` helpers covering OSPS AC/BR/DO/GV/LE/QA/VM family assessment-requirements via GitHub API. Plus 4 new additive `GitHubClient` methods (`list_releases`, `are_vulnerability_alerts_enabled`, `is_code_scanning_enabled`, `list_security_advisories`). See commit `09bf498`.
- `scripts/audit_workflow_permissions.py` — advisory-mode workflow permissions audit (v0.10.7 will promote to blocking gate). See commit `e9e0865`.
- `docs/release-checklist.md` Step 2.A — pre-publish credential readiness check (LL-V105-1 prevention for new-PyPI-project pending-publisher verification). See commit `0acd843`.

### Changed

- `.github/workflows/verify-changelog.yml` action references SHA-pinned (closes Scorecard alerts #121 + #122 PinnedDependenciesID; restores Scorecard 6.2 → 6.5+ baseline). See commit `e9e0865`.
- `README.md` "Recent releases" section backfilled with v0.10.3 + v0.10.4 entries (deferred during v0.10.5 cycle). See commit `0acd843`.
- `docs/capability-matrix.md` updated with v0.10.6 snapshot (89→92 catalogs, 8→13 crosswalks, +16 OSPS collector controls, +1 workflow, +2 scripts). See commit `0acd843`.
- `docs/api-stability.md` revision-history rows for the 3 additive surface additions (CrosswalkDefinition fields, github.osps module, GitHubClient methods). See commits `e443fa5` + `09bf498`.

### Fixed

- v0.10.5 Scorecard regression (6.2 ← 6.5) via verify-changelog.yml SHA pinning. See commit `e9e0865`.

### §12 corrections-log entries this cycle

Four instances of the §12 pattern caught and documented in `docs/v0.10.6-plan.md` §12:
- §12.1: crosswalk format/path (JSON in existing `catalogs/data/mappings/`, NOT YAML in new `crosswalks/` dir)
- §12.2: OSPS Baseline counts (25/42/63 assessment-requirements, NOT plan's 21/38/58)
- §12.3: crosswalk source data (upstream per-family YAMLs at pinned SHA, NOT C1-flattened bundle)
- §12.4: OSPS control-ID granularity (OSPS-XX-YY.ZZ assessment-requirement, NOT OSPS-XX-YY family)

See commits `d755aed`, `ab85654`, `164426a` for §12.2, §12.3, §12.4 entries respectively.

## [0.10.5] - 2026-05-26

**Theme**: *v0.10.5 — output-format expansion (OCSF Detection
Finding + CycloneDX VEX emit) + workspace refactor (`evidentia-eval`
package extraction) + collector idempotency hardening for the v1.0
API freeze + positioning rewrite (no metaphors; EU AI Act delay) +
commercial-validation foundation (design-partner program draft)*.
Patch bump (v0.10.4 → v0.10.5).

**Release summary**: Six cycle commits authored 2026-05-25 between
v0.10.4 (tagged 2026-05-24) and this 2026-05-26 tag, all on the
same `main` branch. **3,443 tests pass / 14 skipped / 3,457
collected across 278 source files (was 268 v0.10.4); mypy strict
0/0; ruff clean.** Workspace now ships **8 PyPI packages** (was 7;
`evidentia-eval` added in Phase 9). The 2026-05-24 v0.10.5 plan
targeted Phases 1-5 (OSPS Baseline catalog + OSCAL conversion +
OSPS-CONFORMANCE.md + SECURITY.md refresh + EOL.md +
verification-recipe) as the "OSS first-mover artifacts" theme; a
2026-05-25 full-sweep research pass redirected scope to Phases 7-12
(output-format expansion + workspace refactor + idempotency + EU AI
Act delay + design-partner program). Phases 1-5 deferred to v0.10.6
without scope loss — see [`docs/v0.10.5-plan.md`](docs/releases/plans/v0.10.5-plan.md)
§0/§0.A for the full plan-vs-actual reconciliation.

**Cross-links**: [`docs/positioning-and-value.md`](docs/positioning-and-value.md)
§10 (no-metaphor rewrite) + §8.1 (EU AI Act Annex III deferred to
2027-12-02 per Digital Omnibus political agreement of 2026-05-07);
[`docs/v1.0-transition.md`](docs/v1.0-transition.md) §"Acceptance
gates for v1.0" (Gold honest-gap now tied to SOC 2 Type I
segregation-of-duties); [`docs/design-partner-program.md`](docs/design-partner-program.md)
v0 draft; [`docs/ocsf-mapping.md`](docs/ocsf-mapping.md) §7.B
(Detection Finding emit); [`docs/collector-idempotency-audit.md`](docs/collector-idempotency-audit.md)
NORMATIVE per-collector audit.

### Added

- **`evidentia gap analyze --format ocsf-detection`** (Phase 7): gap
  analysis output emits as an OCSF Detection Finding (`class_uid` 2004)
  JSON array. The OCSF ecosystem's actual production traffic is on
  Detection Finding 2004 — Prowler and AWS Security Hub emit 2004
  natively, and major SIEMs (Splunk / Elastic / Microsoft Sentinel /
  Datadog) wired their ingest pipelines to it. Compliance Finding 2003
  (the v0.10.4 default `--format ocsf` emit) is the semantically
  correct class for control pass/fail evidence and remains the default
  for OCSF-aware GRC tooling; `--format ocsf-detection` is the
  SIEM-target alternative. Detection Finding has no native `compliance`
  object, so framework + control_id rides in `finding_info.types[]` as
  a stable `<framework>/<control_id>` identifier (mirroring the SARIF
  `rule_id` shape); full gap JSON preserved under
  `unmapped["evidentia"]["gap"]` for round-trip fidelity. New
  `evidentia_core.gap_analyzer.ocsf_detection.gap_report_to_ocsf_detection_array`
  library helper.
- **`evidentia gap analyze --format cyclonedx-vex`** (Phase 8): gap
  analysis output emits as a CycloneDX 1.6 VEX document. Federal
  supply-chain mandates (EO 14028, SEC 2026 supply-chain enforcement)
  are driving CycloneDX VEX adoption; CycloneDX is already used in
  Evidentia's release-time SBOM emit, so VEX is an additive surface
  over the existing supply-chain artifact stack. Each `ControlGap`
  becomes one CycloneDX `vulnerability` entry; `analysis.state` is
  derived from the gap's `implementation_status` + `GapStatus`
  (`implemented` → `resolved`; `missing` + `OPEN` → `exploitable`;
  `missing` + `IN_PROGRESS` → `in_triage`; `missing` + `REMEDIATED` →
  `resolved`; `missing` + `ACCEPTED` → `not_affected` with
  `code_not_reachable` justification; `partial` / `planned` →
  `in_triage`; `not_applicable` → `not_affected` with `code_not_present`
  justification). Composable with the release-time SBOM via standard
  CycloneDX merge tooling. New
  `evidentia_core.gap_analyzer.vex.gap_report_to_cyclonedx_vex` library
  helper.
- **`OutputFormat` Literal extension**: extended additively per
  `docs/api-stability.md` §3 to include `"ocsf-detection"` +
  `"cyclonedx-vex"`. Existing emits (`json` / `csv` / `markdown` /
  `oscal-ar` / `sarif` / `ocsf`) unchanged. No breaking changes.
- **New workspace package `evidentia-eval`** (8th package): the DFAH
  determinism + faithfulness harness moves out of `evidentia-ai/eval/`
  to its own pip-installable package with its own optional extra
  (`evidentia-eval[faithfulness-semantic]` for the sentence-
  transformers + numpy path). Public API: `DFAHarness`, `EvalResult`,
  `EvalSample`, `DeterminismResult`, `ReplayResult`,
  `FaithfulnessResult`, `PromptFaithfulnessResult`,
  `faithfulness_score`, `faithfulness_score_semantic`,
  `extract_claims`, `determinism_score`, `replay_equivalent`,
  `normalize_for_determinism`, `hash_output`, `sign_eval_result`,
  `verify_eval_result`. Same symbols, same signatures as the prior
  `evidentia_ai.eval` location — only the import path changes.
- **`tests/unit/test_ai/test_lazy_imports.py`**: pins the lazy-import
  posture of `evidentia_ai`. Asserts via subprocess that
  `import evidentia_ai`, `import evidentia_ai.risk_statements`, and
  related production-runtime entry-points do NOT pull torch /
  transformers / sentence-transformers / evidentia-eval into
  `sys.modules`. Closes the Kimi engineering audit concern about
  air-gap installs transitively loading ML deps.
- **Deterministic `SecurityFinding.id` derivation (v0.10.5 Phase 10 —
  collector idempotency hardening for the v1.0 API freeze)**. New
  `evidentia_core.models.common.deterministic_finding_id(source_system,
  source_finding_id)` helper computes a UUID v5 from natural keys
  under the pinned `NAMESPACE_EVIDENTIA_FINDING` namespace. A new
  `@model_validator(mode="before")` on `SecurityFinding` runs the
  derivation when no explicit `id=` is supplied AND both
  `source_system` + `source_finding_id` are present at construction.
  Effect: two `collect()` calls against an unchanged source produce
  findings with byte-identical `id` values across runs — closes the
  audit-flagged idempotency gap before v1.0. Additive-only;
  `docs/api-stability.md` frozen-surface contract preserved (explicit
  `id=` always wins, OCSF round-trip via `unmapped["evidentia"]`
  unchanged, pre-v0.10.5 OSCAL AR documents continue to load).
- **`docs/collector-idempotency-audit.md`** — NORMATIVE per-collector
  audit covering the 13-collector + 1-ingest-module surface as of
  v0.10.5. Per-collector PASS/GAP verdicts on cursor model, natural
  key shape, and finding-identity contract. Refutes the principal-
  engineer architecture audit's "second-granularity cursor" diagnosis
  (no collector uses timestamp cursors) and "INSERT ... ON CONFLICT
  store" diagnosis (no DB-backed findings store exists; OSCAL AR is
  the canonical sink). Documents the actual gap: random `uuid4()` on
  `SecurityFinding.id` despite stable `source_finding_id` natural
  keys. Cross-referenced from `docs/api-stability.md` §"Frozen
  surfaces" + `docs/threat-model.md` §"Stuck-cursor guards" +
  `docs/v0.10.5-plan.md` Phase 10.
- **`tests/unit/test_collectors/test_idempotency.py`** — CI regression
  test: runs each mockable collector (AWS Config, AWS Security Hub,
  GitHub repo settings, GitHub Dependabot alerts, Okta, Vanta, Drata,
  OCSF file ingest) twice against deterministic fixtures and asserts
  zero net new `SecurityFinding.id` values on the second run. Plus an
  OSCAL JSON round-trip sanity assertion that the validator's
  "explicit id wins" branch survives serialize → deserialize.
- **`tests/unit/test_models/test_finding_idempotency.py`** — model-
  layer unit tests covering the `deterministic_finding_id` helper
  (UUID v5 verification, NAMESPACE pinning, NUL-separator collision
  resistance, empty-input rejection) and the `SecurityFinding`
  validator (explicit-id wins, falls back to random when natural
  keys missing, OCSF round-trip preservation).

### Changed

- **`evidentia-ai` extra `eval-faithfulness`** now proxies to
  `evidentia-eval[faithfulness-semantic]`. Existing
  `pip install evidentia-ai[eval-faithfulness]` invocations continue
  to pull the same `sentence-transformers >= 3.0` + `numpy >= 1.26`
  stack — the heavy deps just live on the eval package now. Tracking
  removal in v0.12.0 when the wider deprecation shim is dropped.
- **Architecture doc + api-stability doc**: workspace package count
  updated from 7 to 8; `evidentia-eval` added to the §5 public
  library entry-points and the §Revision history.

### Deprecated

- **`evidentia_ai.eval.*` import paths** are now deprecation shims
  that re-export from `evidentia_eval.*` and emit a
  `DeprecationWarning` at import time. **Removal scheduled for
  v0.12.0** (2-minor-version migration window). Migration: replace
  `from evidentia_ai.eval import X` with `from evidentia_eval import X`
  (or for submodule imports, `from evidentia_ai.eval.harness import Y`
  with `from evidentia_eval.harness import Y`). Same symbols, same
  signatures — the rename is mechanical.

### Internal

- **Lazy-import contract**: production runtime entry-points
  (`evidentia_ai`, `evidentia_ai.risk_statements`,
  `evidentia_ai.explain`) verified not to pull the eval stack on
  bare import. Air-gap installs of `evidentia-ai` no longer
  transitively load `sentence-transformers` / `numpy` / `instructor`
  (instructor was already lazy; sentence-transformers + numpy
  remained gated behind a now-moved optional extra).
- **`bump_version.py` workspace allowlist**: the F-V100-M1 close-out
  introduced in v0.10.1 reads `[tool.uv.sources]` dynamically;
  adding `evidentia-eval = { workspace = true }` to the workspace
  root pyproject.toml automatically includes it in the bump path
  (no script edit needed).
### Test coverage

- **`tests/unit/test_gap_analyzer/test_ocsf_detection_emit.py` (NEW)**:
  10 tests covering the adversarial-probe taxonomy from the v0.10.4
  capability-matrix shape (Vectors 1 / 2 / 4 / 7) — minimal positive
  (each gap becomes one Detection Finding), severity mapping,
  GapStatus → OCSF StatusID mapping, empty inventory, unmapped block
  round-trip fidelity, end-to-end via `export_report` dispatch.
- **`tests/unit/test_gap_analyzer/test_vex_emit.py` (NEW)**: 21 tests
  covering the same adversarial-probe shape for CycloneDX VEX — VEX
  envelope, severity mapping, recommendation flow, every state-mapping
  rule in the Phase 8 state-derivation table, justification handling
  (only emitted on `not_affected`), empty inventory, end-to-end via
  `export_report` dispatch, deterministic `serialNumber`, schema
  sanity check.
- **`tests/unit/test_gap_analyzer/test_end_to_end.py::test_export_all_formats`
  extended**: parameterized end-to-end smoke test now covers the new
  `ocsf-detection` + `cyclonedx-vex` formats alongside the existing
  json / csv / markdown / oscal-ar / sarif coverage.

### Documentation

- **`docs/ocsf-mapping.md`**: new §7.B documents the v0.10.5 Detection
  Finding emit — `ControlGap` → Detection Finding field map, the
  `types[]` strategy for framework + control_id, rationale for the
  two-emit shape (GRC-target Compliance Finding 2003 vs SIEM-target
  Detection Finding 2004), API examples.
- **`docs/api-stability.md`**: revision-history row added for v0.10.5
  Phases 7+8 (`OutputFormat` literal extension + two new library
  entry points, all additive-only). §5 library entry points section
  extended with the new `gap_report_to_*` helpers.
- **`docs/integration-survey.md`**: row 15 (Splunk / Datadog) updated
  to reflect the v0.10.5 Detection Finding path (production-traffic-
  compatible with Splunk / Elastic / Sentinel / Datadog ingest); new
  row 16 added for CycloneDX VEX emit; "Beyond the original sequence"
  section gains two new SHIPPED entries.

## [0.10.4] - 2026-05-24

**Theme**: *OCSF symmetry loop closed + v0.10.3 polish landed + Phase B
audit-synthesis staged for v0.10.5*. First ship reviewed under
`/pre-release-review` skill v5.1 (previous v0.10.x cycles ran under v4).
Patch bump (v0.10.3 → v0.10.4) — closes the v0.10.3 `/code-review`
polish queue, ships the symmetric counterpart to v0.10.0 SARIF emit +
v0.10.1 OCSF ingest, and lands an MCP wrapper for the `verify_ar_file`
signed-artifact verification surface. Phase B audit findings staged into
`docs/v0.10.5-plan.md` as forward direction; no v0.10.4 implementation
changes from Phase B.

### Added

- **`evidentia gap analyze --format ocsf`**: gap analysis output now
  emits as an OCSF Compliance Finding (class_uid 2003) JSON array
  alongside the existing `json` / `csv` / `markdown` / `oscal-ar` /
  `sarif` formats. Closes the `integration-survey.md` §3 row 15 — gap
  output flows into SIEMs / data lakes / OCSF-aware tooling natively
  (Splunk / Datadog / Elastic all ingest OCSF). Each `ControlGap`
  becomes one Compliance Finding; full gap JSON preserved under
  `unmapped["evidentia"]["gap"]` for round-trip fidelity (mirrors the
  v0.10.0 `SecurityFinding` unmapped block on the collector path).
  New `evidentia_core.gap_analyzer.ocsf.gap_report_to_ocsf_array`
  library helper; promoted to `docs/api-stability.md` MCP / public-API
  contract.
- **13th MCP tool `verify_signed_artifact`**: thin MCP wrapper exposing
  `evidentia_core.signing.verify_ar_file` to Claude clients (Claude
  Desktop, Claude Code, custom MCP clients). Path-gated via
  `validate_within(--allow-root)` mirroring the v0.8.2 F-V81-S1 pattern.
  Auto-routed through the CIMD scope gate per the v0.8.5 global wrapper
  (no per-tool exception list). Returns the standard
  `SignedToolOutput` envelope per the v0.9.8 wrap convention. Append-only
  per `docs/api-stability.md` §MCP tool contract — non-breaking.
- **CHANGELOG-presence pre-tag CI gate** (`.github/workflows/verify-changelog.yml`):
  PR-time gate that fails if `pyproject.toml [project].version` references
  an `X.Y.Z` for which no `## [X.Y.Z]` block exists in this file. Lesson
  from the v0.10.3 move-tag re-fire (where CHANGELOG was missing at
  first-tag time and required a same-version move-tag). The gate works
  as designed on this very release: the `[0.10.4]` block authored above
  is what unblocks the next version-bump.
- **`scripts/run_osv_scan.py`**: stdlib-only Python helper that runs
  `osv-scanner` against the project's CycloneDX SBOM and fails on any
  HIGH+ finding. CI-callable; mirrors the supply-chain hygiene pattern
  from v0.9.9 + v0.10.x.

### Changed

- **`evidentia_core.catalogs.loader._load_catalog_data` error-message
  polish (v0.10.3 `/code-review` P2)**: when the operator hands the
  loader a path with no file extension (drag-and-drop or scripted file),
  the error now names the case explicitly and tells the operator the
  fix — rename to `.yaml` / `.yml` / `.json`. Previous error reported
  `''` as the suffix, which was opaque.
- **`evidentia_core.catalogs.loader` module docstring choke-point note
  (v0.10.3 `/code-review` P1)**: explicitly documents that ALL catalog
  loaders MUST go through `_load_catalog_data` — no sibling `json.loads`
  or `yaml.safe_load` calls elsewhere. Hardens the choke point against
  future-contributor drift. Cross-referenced by the
  `test_no_sibling_json_loads_or_yaml_safe_load_in_catalogs_module` lint
  test that asserts the invariant at CI time.
- **`scripts/catalogs/regenerate_manifest.py` framework_id collision
  guard (v0.10.3 `/code-review` P3)**: after `scan_dir` builds its
  `entries` list, the scanner asserts no two entries share the same
  `framework_id`. Defensive guard against the failure mode where a
  contributor converts a `.json` catalog to `.yaml` but forgets to
  delete the old `.json` — both would otherwise land in the manifest.

### Fixed

- **Dead `_ensure_module_loaded_at_import_time` removed from
  `evidentia_core.gap_analyzer.ocsf`** (skill v5.1 prototype run finding):
  the placeholder function (carrying only `_ = datetime.now(tz=UTC)`)
  was added during initial scaffolding as a putative anchor for the
  module-level docstring; the module already has its own docstring
  documenting the lazy-load policy. Removed alongside the otherwise-
  unused `datetime` + `UTC` imports.

### Test coverage

- **`test_load_catalog_data_rejects_no_extension` (NEW)**: covers the
  v0.10.4 P2 polish branch (path with empty suffix) so a future
  contributor cannot silently remove the defensive `if suffix == ""`
  arm without test failure.
- **+14 tests vs v0.10.3 baseline** (3355 → 3369): test_yaml_loader.py
  (NEW), test_ocsf_emit.py (NEW), test_ocsf_round_trip.py (NEW),
  test_poam_ocsf_round_trip.py (NEW), test_mcp/test_server.py (extended).

### Documentation

- **`docs/positioning-and-value.md`**: §5.5 adds ComplianceCow MCP +
  AWS OSCAL MCP rows; §5.6.A adds Snyk AI Trust Platform + Knostic +
  2021.AI GRACE Governance; §11.2.A.1 extends academic citations from
  3 to 11 (Cilla Ugarte 2604.13767, DFAH v2 2601.15322v2, Gilda &
  Gilda 2601.21116, Parasuraman & Manzey 2010, Goddard 2012,
  AgenticSCR 2601.19138, Li & Storhaug 2604.01437, Aghajani ICSE
  2020). §16 version-history row added for v0.10.4.
- **`docs/integration-survey.md`**: new §8 — 4 first-of-its-kind OSS
  artifacts (OSPS Baseline OSCAL conversion, OpenVEX emit, CISA SbD
  Pledge SELFATTEST, SLSA VSA emit) + FedRAMP 20x KSI posture +
  ComplianceCow MCP / AWS OSCAL MCP cross-references. §9 Sources
  extended with 11 new URLs.
- **`docs/v0.10.5-plan.md` (NEW)**: 7-phase OSS first-mover artifacts
  cycle. Locks 4 RF decisions surfaced by the Phase B audit.
- **`docs/v1.0-transition.md`**: OpenSSF Best Practices Badge Gold
  acceptance gate revised — Gold is structurally unreachable solo per
  bestpractices.dev/en/criteria/2 ("at least two unassociated
  significant contributors"); revised v1.0 gate = Silver + OSPS
  Baseline Maturity 2 + declared Gold honest-gap.
- **`docs/ROADMAP.md`**: v0.10.5 / v0.10.6 / v0.11 / v1.1+ sections
  inserted before the existing v1.0 reserved block. v0.11 schedules
  KSI emission, DORA emitter, AI Profile catalog, EU AI Act × ISO 42001
  crosswalk, OpenVEX publish, VSA emit, DORA-metrics extractor, arXiv
  preprint.
- **`docs/capability-matrix.md`**: new 2026-05-24 v0.10.4 PRE-TAG
  snapshot.
- **`docs/api-stability.md`**: `verify_signed_artifact` row added to the
  MCP tool table; revision-history row for v0.10.4 (`OutputFormat`
  literal extension + new MCP tool + new public library helper, all
  additive-only).

### Operational note

This is the **first Evidentia ship under `/pre-release-review` skill
v5.1**. v0.10.0 → v0.10.3 ran under v4. v5.1 adds Guideline #12 (push
gate requires fresh per-run JSON < 4h + verbatim bypass phrase),
project-shape detection, the `/security-review-scoped` wrapper, doc-
inventory iteration, and the 19-row pre-push gate. This run produced 5
skill-iteration findings (SF-1 datetime deprecation, SF-2 Windows-
incompatible trigger-script shell, SF-3 Evidentia test on deprecated
flag, SF-4 direct-push workflow docs gap, SF-5 missing probe templates)
— logged for the v5.1.x iteration cycle in the parallel session.

## [0.10.3] - 2026-05-23

**Theme**: *YAML-format catalog support + OpenSSF Gemara reference-
model mapping*. **Fourth release of the v0.10.x line on the same
calendar day** as v0.10.0 + v0.10.1 + v0.10.2 — closes Candidates C
+ D from `docs/v0.10.3-plan.md` (Allen's "C, then D, both under
v0.10.3" cycle-entry directive). Phase 1 lowers the contributor
barrier for new framework catalogs (YAML alongside JSON); Phase 2
positions Evidentia surfaces onto the OpenSSF Gemara taxonomy so
FINOS Common Cloud Controls + OpenSSF Security Baseline adopters can
read Evidentia outputs through the same lens.

### Added

- **YAML-format catalog support (Phase 1, Candidate C)**: catalog
  files can now be authored in YAML in addition to JSON. New
  `evidentia_core.catalogs.loader._load_catalog_data` helper at the
  choke point of every catalog load — dispatches by file extension
  (`.json` → `json.loads`; `.yaml` / `.yml` → `yaml.safe_load`).
  Closed allowlist + non-mapping-root rejection with clear errors.
  All downstream loaders (`load_oscal_catalog`, `load_evidentia_catalog`,
  `load_non_control_catalog`, `load_catalog`, `load_any_catalog`)
  refactored to use the helper — uniform JSON/YAML acceptance
  throughout. **Existing JSON catalogs stay JSON**; no auto-migration.
- **`iso-27017-2015.yaml` proof catalog**: the smallest Tier-C stub
  (7 controls) converted from the equivalent JSON. Demonstrates
  round-trip equivalence; first YAML catalog in the bundled set.
  Bundled-catalog count unchanged (89).
- **`scripts/catalogs/regenerate_manifest.py` extended**: scanner
  globs `*.json` + `*.yaml` + `*.yml` in each tier directory;
  manifest entries record the actual file extension in the `path`
  field so the loader's auto-dispatch finds the right parser.
- **`docs/contributing-a-catalog.md` NEW**: the 3-file PR recipe
  for new framework catalogs. When to use YAML vs JSON, required
  schema, tier conventions. Lowers the contributor barrier.
- **`docs/gemara-mapping.md` NEW** (NORMATIVE positioning material):
  comprehensive component-by-component mapping of every OpenSSF
  Gemara reference-model component (Catalogs / Logs / Documents /
  Entities / Collections per Gemara v1.1.0, 2026-05-12) onto the
  Evidentia surface that satisfies it. 13-row mapping table.
  "Mapping, not conformance claim" framing — Evidentia does not
  yet emit Gemara-shape artifacts directly; CUE-constraint emit is
  a v0.11+ candidate. Adopters cited: FINOS Common Cloud Controls
  + OpenSSF Security Baseline.
- **`docs/v0.10.4-plan.md` NEW**: forward-looking plan for the
  next patch. Carries the 4 polish-class `/code-review` suggestions
  from v0.10.3 (loader.py choke-point docstring; no-extension
  error-message polish; regenerate_manifest `framework_id`
  collision guard; multi-line YAML round-trip test coverage) +
  placeholder for the operator-deep-dive findings Allen will
  surface after the v0.10.x line completes.

### Changed

- **`docs/positioning-and-value.md` §8.3** Gemara bullet corrected:
  Gemara is a machine-readable data model authored in CUE, not a
  "layered reference architecture." Cross-links to the new
  `docs/gemara-mapping.md`. v0.10.3 skip-by-reuse row added to §16
  Version history (4th release of 2026-05-23).
- **`docs/capability-matrix.md`** gains v0.10.3 PRE-TAG re-validation
  snapshot: 5 new surfaces (loader helper + YAML data files + the
  iso-27017-2015.yaml proof + the contributing-a-catalog.md +
  gemara-mapping.md) + 8-vector adversarial-probe taxonomy on the
  YAML loader. Step 4 disposition PROCEED-CLEAN.
- **`docs/v0.10.3-plan.md` §6 retro**: records what shipped per
  Allen's Candidates C + D selection. `/security-review` 0 findings;
  `/code-review` 4 polish suggestions deferred to v0.10.4.

### Tests

- **+7 new tests** in `tests/unit/test_catalogs/test_yaml_loader.py`
  covering: `_load_catalog_data` extension dispatch (`.json` /
  `.yaml` / `.yml`); unsupported-extension rejection with clear
  error; non-mapping YAML root rejection; bundled `iso-27017-2015`
  YAML loads end-to-end via `FrameworkRegistry`; round-trip
  equivalence asserting identical content via JSON or YAML produces
  the SAME `ControlCatalog` (the architectural claim that YAML
  support is a pure format addition, not a semantic change).
- **3355 → 3369 total pytest cases** (3352 pass + 17 environmental
  skip in this baseline run; full count stable vs v0.10.2's
  3348 + 21 = 3369; the 3-case skip drift is GnuPG / Windows
  symlink elevation / real-LLM opt-in, unchanged behavior).

### Security review

- **16th consecutive PROCEED-CLEAN** of the v0.7.x → v0.8.x →
  v0.9.x → v0.10.x line (every Evidentia release since v0.7.0).
- `/security-review` on `v0.10.2..HEAD` delta returned **0 findings
  ≥ confidence 8**. `yaml.safe_load` (not `yaml.load`) chosen
  deliberately — no YAML-deserialization-RCE surface introduced.
  Closed-allowlist extension dispatch + non-mapping-root rejection
  shut the small attack surface YAML parsing could expose.
- `/code-review --effort high` returned **0 critical, 4
  polish-class suggestions** — all deferred to v0.10.4 (see
  `docs/v0.10.4-plan.md`).
- **All v0.10.x findings remain closed**: F-V100-L1 + F-V100-M1
  + F-V100-S1 + F-V101-L1 (zero unfixed CRITICAL/HIGH/MEDIUM/LOW
  across the v0.10.x line).

### Release mechanics

- `bump_version.py --to 0.10.3`: 24 substitutions across 10 files.
  **Third consecutive bump preserves the `py-ocsf-models` pin**
  (`>=0.9.0,<0.10.0`) — closes-out and live-verifies F-V100-M1
  (workspace-allowlist hardening shipped in v0.10.1 Phase 5).
- pytest 3352 / 3369 / mypy strict 267 of 267 source files / ruff
  clean / osv-scanner 184 packages clean / 0 open code-scanning
  alerts / `test.yml` baseline green on `origin/main`.
- 16-row pre-push gate: **16/16 PASS** (1 N/A → post-tag container).

## [0.10.2] - 2026-05-23

**Theme**: *MCP-as-backend tool surface expansion + GRC Engineering
Club marketplace plugin (staged) + close v0.10.1 F-V101-L1 SSRF
surface*. Third release of the v0.10.x line on the same calendar
day as v0.10.0 + v0.10.1 ships. Brings the v0.10.x integration
foundation into AI clients (Claude Desktop, Claude Code) via 4 new
MCP tools, stages a marketplace plugin for community discovery via
the GRC Engineering Club, and closes the v0.10.1 SSRF finding with
a default-on private-IP block on `evidentia collect ocsf` URL mode.

### Added

- **4 new MCP tools (v0.10.2)**: `gap_analyze_sarif` (wraps
  `gap_report_to_sarif` so AI clients emit SARIF 2.1.0 for a CI
  gate directly), `collect_ocsf` (file-mode-only OCSF ingestion;
  URL ingest deliberately omitted at the MCP layer to harden out
  the SSRF surface by construction), `tprm_vendor_list` (read-only
  vendor enumeration), `poam_list` (read-only POA&M enumeration).
  Append-only per the §MCP tool contract in `docs/api-stability.md`
  — non-breaking; the 8 prior tools stay frozen. MCP surface
  expands 8 → 12 tools.
- **GRC Engineering Club marketplace plugin** staged in
  `marketplace/grc-engineering-suite/plugins/evidentia/`. Plugin
  manifest matches upstream `plugin.json` schema (cross-checked
  against `plugins/grc-auditor/.claude-plugin/plugin.json` via raw
  GitHub fetch). Two **generalist OSS** Claude Code skills:
  `gap-analyze-sarif` (gap-as-CI-gate workflow) and `ingest-ocsf`
  (Prowler / AWS Security Hub ingestion + optional framework
  crosswalk). **OSS-vs-paid scope decision locked**: persona-tied
  skills (TPRM / federal / model-risk) reserved for the future
  Evidentia Pro / Federal commercial tier. **Upstream PR not yet
  submitted** — see `docs/v0.10.2-marketplace.md` for the
  engage-first → fork-and-branch → PR plan.
- **`collect_ocsf_url(..., block_private_ips: bool = True)`**:
  additive Optional kwarg on the v0.10.1 ingest function. Default
  True. Non-breaking per api-stability §1.
- **`evidentia collect ocsf --block-private-ips/--allow-private-ips`**:
  new Typer flag, default `--block-private-ips`. Closes F-V101-L1
  (see Security section).
- **`docs/v0.10.3-plan.md`**: forward-looking next-release scope
  ranking 5 candidates (upstream the marketplace plugin, persona
  modes, YAML catalogs, Gemara mapping, operator deep-dive).
- **`docs/security-review-v0.10.2.md`**: 5th canonical
  pre-release-review deliverable.
- **`docs/v0.10.2-marketplace.md`**: marketplace plugin staging
  doc + upstream PR plan + standing OSS-vs-paid policy for future
  v0.10.x / v0.11.x scope decisions.

### Changed

- **`docs/api-stability.md`** §MCP tool contract: 4 new rows for
  v0.10.2 tools (append-only); revision-history row added.

### Fixed

- **F-V101-L1 (LOW, SSRF surface)**: closed by Phase 3's
  `--block-private-ips` default-True flag. Pre-resolves the URL's
  host via `socket.getaddrinfo` (covers IPv4 + IPv6 + literal IPs
  + DNS records) and rejects if ANY returned address falls into
  is_private (RFC1918), is_loopback, is_link_local (covers AWS /
  GCP / Azure metadata endpoints — 169.254.169.254 etc.),
  is_multicast, is_reserved, or is_unspecified ranges — BEFORE
  opening any socket. Adversarial close-out test
  (`test_block_private_ips_rejects_aws_metadata_endpoint`)
  confirms 169.254.169.254 is rejected. Operators with trusted
  internal endpoints flip to `--allow-private-ips` explicitly.

### Security

- 0 NEW findings in v0.10.2 pre-release-review (26th → 27th
  consecutive PROCEED-CLEAN across the v0.7.x → v0.10.x line).
- F-V101-L1 (v0.10.1 LOW) CLOSED inline.
- **All v0.10.x findings now closed** (F-V100-L1 + F-V100-M1 +
  F-V100-S1 closed at v0.10.1 ship; F-V101-L1 closed at v0.10.2
  ship). Zero unfixed CRITICAL / HIGH / MEDIUM / LOW.
- Known threat-model limitation (NOT a finding): the SSRF check
  is single-resolve at pre-fetch time; DNS rebinding between
  check and fetch is out of scope of v0.10.2's threat model
  (operator-typo case). Mitigation (IP-pin + Host header)
  deferred if the threat model expands.

## [0.10.1] - 2026-05-23

**Theme**: *OCSF integration consolidation + close both v0.10.0
pre-release-review findings*. v0.10.0 opened the v0.10.x line and
left two known findings on the table; v0.10.1 closes both inline and
ships the deferred third-party OCSF ingestion collector with a new
Detection Finding mapping path (Prowler / AWS Security Hub emit
Detection Finding, not Compliance Finding). Also completes the v0.10.0
pilot pattern by extending `compliance_status` population to every
remaining collector. Same-day patch — v0.10.0 published at 03:07 UTC,
v0.10.1 ships ~the same day.

### Added

- **OCSF ingestion collector + Detection Finding path (v0.10.1)**:
  new `evidentia_collectors.ocsf` package — `collect_ocsf_file(path)`
  + `collect_ocsf_url(url)` ingest OCSF JSON and return
  `list[SecurityFinding]`. Dispatches by `class_uid`: 2003 → the
  v0.10.0 Compliance Finding path; 2004 → the new
  `finding_from_ocsf_detection` Detection Finding path (synthesizes
  `compliance_status` from `severity_id`; control_mappings start
  empty for downstream enrichment). URL mode is HTTPS-only, no
  redirects, 10s timeout, 50 MB body cap. New `[ocsf]` extra on
  `evidentia-collectors` mirrors the per-vendor extras pattern.
- **`evidentia collect ocsf --input <file-or-url>` CLI verb**: file
  or HTTPS URL input; `--output` writes the converted SecurityFinding
  JSON list. Closes the v0.10.0-deferred third-party ingestion
  surface.
- **`evidentia collect convert --input X --format ocsf` CLI verb**:
  reverse direction — converts a SecurityFinding JSON list to an
  OCSF Compliance Finding bundle. Pairs with `collect ocsf` for full
  Evidentia ↔ OCSF round-trips. Currently only `--format ocsf`
  supported; other values exit with code 2.
- **`trust_unmapped: bool = True` kwarg on `finding_from_ocsf`**:
  additive keyword-only parameter. Default `True` preserves the
  v0.10.0 Evidentia-internal lossless round-trip; `False` ignores
  the `unmapped["evidentia"]` block and rebuilds from native OCSF
  fields only. The new ingestion collector uses `False`. Non-breaking
  per api-stability §1.
- **`Finding` class alias on `SecurityFinding`** (v0.10.1 rename):
  literal class alias (`Finding = SecurityFinding`), aligned with
  OCSF's "Finding" terminology. Both names refer to the same class
  — no runtime difference, no JSON-shape change, `isinstance` works
  either way. `SecurityFinding` retained ≥1 minor cycle per the
  deprecation policy; target removal v1.0.0. See
  [`docs/deprecation-calendar.md`](docs/deprecation-calendar.md).
- **`EventAction.COLLECT_OCSF_EMITTED`**: append-only enum addition
  (minor-safe per §2). Emitted by `collect convert --format ocsf`
  after a successful write with the input path, output path,
  finding count, and format in the audit event's evidentia object —
  replayable.
- **`docs/v0.10.2-plan.md`**: forward-looking next-release scope
  (MCP-as-backend + GRC Engineering Club marketplace plugin +
  optional F-V101-L1 SSRF hardening).
- **`docs/security-review-v0.10.1.md`**: 5th canonical
  pre-release-review deliverable.

### Changed

- **All 11 remaining collectors populate `compliance_status`
  explicitly**: Okta + the other 4 SQL adapters (MySQL, MSSQL,
  SQLite, Oracle) + Databricks + Snowflake + Vanta + Drata + BitSight
  + SecurityScorecard. 67 `SecurityFinding(...)` sites across 11
  modules; semantics per finding-type rules in
  [`docs/v0.10.1-plan.md`](docs/releases/plans/v0.10.1-plan.md) §4 (gaps → FAIL,
  inventory rows → UNKNOWN, vendor-risk degraded scores → WARNING,
  Vanta/Drata categorical HIGH/CRITICAL → FAIL). Completes the
  v0.10.0 pilot pattern across the full collector surface.
- **`docs/api-stability.md`**: `finding.py` frozen-models row notes
  the v0.10.1 `Finding` alias + v1.0.0 removal target for
  `SecurityFinding`. Revision-history row for v0.10.1.
- **`docs/ocsf-mapping.md`**: new §5.1 "trust_unmapped — the
  third-party ingestion path" + new §7.A "Detection Finding
  mapping" with the `severity_id → compliance_status` synthesis
  table. §7 expanded with the new mapping function + ingestion
  collector API.

### Fixed

- **F-V100-L1 (LOW, trust-boundary)**: closed by Phase 1's
  `trust_unmapped` parameter. A malicious OCSF producer can no
  longer impersonate Evidentia-native fields via the
  `unmapped["evidentia"]` block — third-party ingestion paths pass
  `False` and rebuild from native OCSF fields only. Adversarial
  close-out test asserts a forged block is ignored.
- **F-V100-M1 (MEDIUM, release tooling)**: closed by Phase 5's
  workspace allowlist in `scripts/bump_version.py`. The pin
  substitution regex now requires a workspace package name (read
  from `[tool.uv.sources]`) to precede the version range, so
  third-party pins with the same range shape (e.g.
  `py-ocsf-models>=0.9.0,<0.10.0`) are left untouched on the next
  minor bump. Dry-run on hypothetical `0.10.0 → 0.11.0` confirms.
  6 new tests + the pre-existing `tests/unit/test_bump_version.py`
  aligned to the new signature.

### Security

- v0.10.0 surfaced two findings (F-V100-L1 LOW, F-V100-M1 MEDIUM)
  in its pre-release-review; both **closed inline in v0.10.1**.
- v0.10.1 pre-release-review opens one new finding: **F-V101-L1
  (LOW)** — SSRF surface on `collect ocsf` URL mode (no private-IP
  block). Operator-driven, not attacker-controlled — there is no
  untrusted URL input path. Accepted for v0.10.1; optional
  `--block-private-ips` hardening tracked in
  [`docs/v0.10.2-plan.md`](docs/releases/plans/v0.10.2-plan.md) Phase 3.

## [0.10.0] - 2026-05-22

**Theme**: *OCSF-aligned findings schema + SARIF CI-gate output* —
opens the v0.10.x research-driven integration line. An OCSF-aligned
normalized findings schema is the keystone that makes downstream
integrations (Prowler, AWS Security Hub, Datadog, RegScale ingestion)
cheap rather than bespoke; v0.10.0 lays that foundation and ships the
first operator-visible payoff, SARIF emit for `evidentia gap`.

### Added

- **OCSF-aligned findings schema (v0.10.0)**: `SecurityFinding` gains
  two additive, optional fields — `compliance_status` (new
  `ComplianceStatus` enum: `pass` / `fail` / `warning` /
  `not_applicable` / `unknown`, mirroring the OCSF Compliance Finding
  `compliance.status` field) and `remediation` (optional remediation
  text, mirroring OCSF `remediation.desc`). Both default safely
  (`compliance_status` to `UNKNOWN`, `remediation` to `None`), so
  v0.7.x–v0.9.x serialized findings re-parse cleanly.
- **OCSF Compliance Finding mapping layer (v0.10.0)**: new
  `evidentia_core.ocsf` package. `finding_to_ocsf` / `finding_from_ocsf`
  convert `SecurityFinding` to and from the OCSF Compliance Finding
  class (`class_uid` 2003), with a lossless round trip for
  findings produced by Evidentia (the complete finding rides in the
  OCSF-standard `unmapped` block, so OLIR control mappings and
  `CollectionContext` provenance survive export/import). New optional
  `ocsf` extra — `pip install 'evidentia-core[ocsf]'` — pulls
  `py-ocsf-models`; the mapping module is its only importer, so the
  default install stays slim and the core model is insulated from OCSF
  schema churn. See [`docs/ocsf-mapping.md`](docs/ocsf-mapping.md).
- **SARIF 2.1.0 output for `evidentia gap` (v0.10.0)**: `evidentia gap
  analyze --format sarif` emits a SARIF 2.1.0 log so gap analysis can
  run as a CI gate — surfaced in GitHub code scanning, GitLab MR
  security dashboards, or any SARIF-aware viewer. Each `ControlGap`
  becomes a SARIF result; each distinct control becomes a rule; stable
  `partialFingerprints` track a gap across runs; physical + logical
  locations keep results from being misattributed to source code. New
  `evidentia_core.gap_analyzer.sarif` module.

### Changed

- **Pilot collectors populate the v0.10.0 fields**: the AWS, GitHub,
  and Postgres collectors now set `compliance_status` per finding and
  populate `remediation` where the source system supplies it (AWS
  Security Hub `Remediation.Recommendation`, GitHub Dependabot advisory
  data). The remaining collectors are unchanged — the schema evolution
  is additive — and are tracked for v0.10.1.
- **`docs/api-stability.md`**: `models/finding.py` joins the
  frozen-models table (`SecurityFinding`, `FindingStatus`,
  `ComplianceStatus`); the new `evidentia_core.ocsf` library entry
  point is documented.

## [0.9.9] - 2026-05-21

**Theme**: *Supply-chain hygiene + pre-push gate fidelity* — closes
the `paramiko` CVE carried forward from v0.9.8, adds an
`osv-scanner --sbom` pre-push gate so transitive and disputed
advisories surface before a tag rather than after it, and clears the
entire Dependabot PR queue.

A focused patch cycle, not a feature ship. The Dependabot queue is
emptied (five grouped version-update PRs merged; three orphaned PRs
from a removed `pip`/`uv-docker` config closed), the `osv-scanner`
gate now runs in CI and pre-tag through one shared script, and
`compliance-trestle` moves to 4.0.3 — which pulls `paramiko` to 5.0.0
and closes CVE-2026-44405. 3250 tests pass; mypy strict is clean
across 261 source files / 7 packages. No source or test code changed.

### Added

- **`osv-scanner --sbom` pre-push gate (v0.9.9)**: NEW
  `scripts/run_osv_scan.py` generates the CycloneDX SBOM (the exact
  command `release.yml` uses) and scans it with `osv-scanner`,
  honouring an allowlist. NEW `osv-scan` job in
  `.github/workflows/test.yml` and a matching Step 5 entry in
  `docs/release-checklist.md` — both invoke the one shared script, so
  the CI gate and the documented gate cannot drift. Closes the v0.9.8
  gate-fidelity gap: the 16-row pre-push gate's Row 14 read Dependabot
  alerts, which suppress DISPUTED CVEs, so a disputed `pyjwt` advisory
  surfaced only post-tag. `osv-scanner` reports transitive and
  disputed advisories the Dependabot alert feed omits.
- **`osv-scanner.toml`**: NEW allowlist (repo root). One entry —
  `pyjwt` PYSEC-2025-183 / CVE-2025-45768 (disputed, no fix exists) —
  with a reason and an `ignoreUntil` re-validation date.

### Changed

- **Dependabot dependency bumps**: the `python-dev` group (ruff,
  mypy, schemathesis, hypothesis, numpy, and other dev tooling), the
  `npm-runtime` and `npm-dev` groups (`evidentia-ui`), the
  `github-actions` group, and the Docker base-image digest — five
  grouped version-update PRs, all CI-green, merged.
- **Dependabot queue cleared**: three orphaned PRs targeting only
  `docker/requirements.txt` via a `pip`/`uv-docker` ecosystem no
  longer present in `.github/dependabot.yml` were closed.
  `docker/requirements.txt` is regenerated from `uv.lock` at release
  time (G4 Path 2), so they were superseded; `.github/dependabot.yml`
  was audited and confirmed to have no coverage gap.

### Security

- **`paramiko` CVE-2026-44405 closed**: `compliance-trestle` 4.0.2 →
  4.0.3 (within the existing `>=4.0,<5.0` dev constraint) pulls
  `paramiko` 4.0.0 → 5.0.0, past the `<= 4.0.0` vulnerable range.
  `paramiko` is a dev-only transitive dependency via
  `compliance-trestle` (OSCAL round-trip tests); no Evidentia code
  imports it. Carried forward from v0.9.8.
- **`osv-scanner` SBOM gate** (see Added): transitive and disputed
  advisories now surface pre-tag.

### Deferred

- **Federal-SI domain-expert walk-through** — deferred indefinitely
  per the v1.0 master-plan resequencing (2026-05-21). The 0.9.x line
  now iterates as many times as needed toward a solid product;
  walk-throughs and the multi-reviewer peer review run after the
  operator self-test + demo/pitch phase, and before v1.0.0. See
  `docs/ROADMAP.md`.

## [0.9.8] - 2026-05-21

**Theme**: *v0.9.7 deferral closure + v1.0-prep integration wiring* —
wires v0.9.7's data/decision-only primitives into live CLI, REST,
MCP-dispatch, and storage surfaces, closes the CR-V97 review polish,
and clears a class of supply-chain and type-safety gaps caught
during the pre-tag review.

Multi-tenant RBAC is now enforced end-to-end, and MCP tool outputs
are signed at the FastMCP dispatch layer with an in-tree
Sigstore-keyless reference signer. Three `SigningContext.production()`
runtime breaks (sigstore 4.2.0 removed that API) were caught and
fixed, and the two mypy gates that had missed them were aligned.
3250 tests pass; mypy strict is clean across 262 source files / 7
packages. Walk-through validation is deferred to the v1.0 self-test
phase.

### Added

- **Multi-tenant RBAC integration (v0.9.8 P1.3–P1.6)**: completes
  the v0.9.7 `evidentia_core.rbac.multi_tenant` primitives into live
  surfaces. NEW global `--rbac-tenant` CLI flag with tenant-aware
  policy auto-detection; the FastAPI `require_role` dependency now
  derives the tenant claim from the authenticated principal, closing
  **F-V97-multi-tenant-claim-spoofing** (no more operator-asserted
  env-var tenant); the POA&M and evidence stores gain per-tenant
  directory roots gated by a `validate_tenant_id` slug check. NEW
  `EventAction.RBAC_TENANT_BOUNDARY_CROSSED` audit event. A shared
  `load_rbac_policy_auto` lets the CLI and REST classify a policy
  file identically; `cross_tenant_admin_role` is constrained to
  admin/deny to remove a sub-admin escalation foot-gun.
- **MCP tool-output signing at the dispatch layer (v0.9.8 P1.1)**:
  wires the v0.9.7 `SignedToolOutput` primitives into the FastMCP
  tool-dispatch path. The signature rides in the `CallToolResult`
  `_meta` block as additive provenance — a tool's content and
  structured output are returned unchanged, and the low-level
  server's output-schema validation still passes.
- **In-tree Sigstore-keyless MCP signer (v0.9.8 P1.2)**: NEW
  `evidentia_mcp.sigstore_signer` — `make_sigstore_signer()` and
  `make_sigstore_verifier()` factories that remove operator key
  material from the trust path via short-lived Fulcio certificates
  tied to an OIDC identity. Closes **F-V97-mcp-signer-trust**.
- **Shared factory resolver (v0.9.8 P2.2)**: NEW
  `evidentia_core.factory_resolver` extracts the duplicated
  dotted-path factory-resolution logic (the WORM auto-mirror backend
  and the MCP signer) into one module, with result caching keyed on
  the gating + factory env-var values. Closes CR-V97-3
  (de-duplication) and CR-V97-1 (the WORM factory is now resolved
  once per process, not per save).
- **HF Hub GRC eval suite (v0.9.8 P1.9)**: NEW FedRAMP Rev 5 High
  and CMMC L2 calibration-corpus subsets (24 entries each), an HF
  dataset card, and `scripts/publish_hf_eval.py` — a two-phase
  publish script whose `--dry-run` path validates and assembles the
  dataset with no token, leaving only the operator-run upload. The
  combined corpus is regenerated to 195 entries.
- **`docs/conference-outreach-2026.md`**: NEW — talk-abstract drafts
  for the DEF CON AI Village, the GovForward FedRAMP Summit, and
  Billington, for operator review and submission.
- **`docs/security-review-v0.9.1.md` + `docs/security-review-v0.9.2.md`**:
  NEW — backfilled review artifacts for the two v0.9.x releases that
  predated the canonical per-release security-review doc.

### Changed

- **CI and release-checklist mypy gates aligned**: the CI `mypy` job
  now syncs `--all-extras`. Previously it synced `--all-packages`
  only, so optional-extra imports (`sigstore`, `psycopg`, …)
  resolved as `Any` and every extra-gated code path went
  type-unchecked; the release-checklist mypy command, conversely,
  omitted `evidentia-mcp`. Both gates now type-check all 7 packages
  with every extra installed.
- **`sign_tool_output()` canonical-JSON encoding (CR-V97-4)**:
  non-JSON-primitive payloads are now canonicalised via
  `default=str`.
- **`docs/api-stability.md`**: the EventAction example table now
  references real enum members and adds the `RBAC_*` namespace row.

### Fixed

- **Sigstore signing restored on sigstore 4.2.0**: sigstore 4.2.0
  removed the `SigningContext.production()` classmethod — a real
  runtime break, not a typing nit — in both
  `evidentia_core.oscal.sigstore.sign_file()` and the new
  `evidentia_mcp.sigstore_signer`. Both were migrated to
  `SigningContext.from_trust_config(ClientTrustConfig.production())`.
- **PostgreSQL collector type narrowing**: the `str | None`
  `_connection_uri` is asserted non-None before `psycopg.connect()`,
  clearing the `evidentia-collectors` mypy gate.

### Security

- **idna 3.11 → 3.15 (CVE-2026-45409)**: bumps `idna` past the
  vulnerable `< 3.15` range in both `uv.lock` and
  `docker/requirements.txt`.

### Deferred

- **Federal-SI domain-expert walk-through validation** — folded into
  the v1.0 master-plan self-test phase.
- **`paramiko` CVE-2026-44405 (LOW)** — a fix now exists upstream
  (paramiko 5.0.0, unblocked by `compliance-trestle` 4.0.3), but it
  is a major-version SSH-library bump that warrants its own focused
  verification rather than a release-day insert. Carried forward to
  v0.9.9 as a documented LOW.

## [0.9.7] - 2026-05-19

**Theme**: *Comprehensive v0.9.x close-out + v1.0 prep* — v0.9.6
carry-overs + headline v1.0-prep deliverables (api-stability
NORMATIVE + multi-tenant RBAC primitives + CIMD signatures
groundwork) + RFC-0007 SCR alignment + Q3 quarterly resync
academic-positioning sharpening + HF Hub eval scaffolding.
Walk-through deferred indefinitely per Allen's pre-v1.0 multi-
reviewer plan.

### Added

- **WORM auto-mirror (v0.9.7 P1.1)**: closes F-V96-worm-app-layer.
  NEW `EVIDENTIA_EVIDENCE_AUTO_MIRROR_WORM` (gate) +
  `EVIDENTIA_EVIDENCE_WORM_BACKEND_FACTORY` (dotted-path factory)
  env vars. `save_evidence()` calls
  `evidence_store_worm.mirror_to_worm()` after the local-store
  write succeeds. Mirror failure non-fatal (logged warning).
- **`evidentia mcp cimd-migrate` CLI verb (v0.9.7 P1.2)**: closes
  F-V96-conmon-mcp-cimd-migration. Adds the v0.9.6 `conmon_*` MCP
  tools to each client's `scope` field in an existing CIMD
  registry. Idempotent + atomic-write + `--dry-run` + `--client-id`
  filter + `--tools` override. Removes the operator hand-edit
  burden for v0.9.5 → v0.9.6 CIMD migrations.
- **Multi-tenant RBAC primitives (v0.9.7 P2.3)**: NEW
  `evidentia_core.rbac.multi_tenant` module —
  `TenantRBACPolicy` Pydantic model + `resolve_tenant_from_identity()`
  parser (the `@@<tenant>` claim convention) +
  `check_permission_multi_tenant()` decision helper +
  `load_multi_tenant_policy_from_file()` YAML loader +
  `from_single_tenant_policy()` backward-compat wrapper.
  Single-tenant v0.9.5 surface untouched. CLI + REST integration
  deferred to v1.0.
- **CIMD signatures groundwork (v0.9.7 P2.4)**: NEW
  `evidentia_mcp.signatures` module — `SignedToolOutput` Pydantic
  envelope (NORMATIVE) + `sign_tool_output()` /
  `verify_tool_output()` helpers + env-var-driven signer factory
  (`EVIDENTIA_MCP_SIGN_OUTPUTS` + `EVIDENTIA_MCP_SIGNER_FACTORY`).
  Signing failure is non-fatal. FastMCP dispatch-layer auto-wrap
  deferred to v1.0.
- **RFC-0007 SCR notification alignment (v0.9.7 P3)**: `SCRForm`
  extended with 8 Optional RFC-0007 fields
  (`service_offering_fedramp_id`, `three_pao_name`,
  `type_of_change`, `related_poam`, `reason_for_change`,
  `components_and_controls_affected`,
  `business_security_impact_analysis`, `approver_name_and_title`).
  NEW `SCRForm.to_oscal_scr_notification()` emitter raises
  `ValueError` listing every missing required field. Per-category
  structural extras auto-emitted.
- **`docs/deprecation-calendar.md` (v0.9.7 P2.2)**: NEW formal
  catalogue of every active deprecation with target removal
  release. Anchor entry: `conmon check --last-completed-file`
  → removal at v1.0.
- **`docs/hf-eval-suite-scaffolding.md` (v0.9.7 P4.2)**: NEW.
  Documents the planned HF Hub GRC LLM eval-suite structure
  (4 single-framework subsets in-repo + 5 expansion targets).
  Full publish deferred to v0.9.8+.

### Changed

- **`docs/api-stability.md` → NORMATIVE (v0.9.7 P2.1)**: HEADLINE
  v1.0-prep deliverable. Status flipped from DRAFT. v0.9.4-v0.9.6
  surfaces backfilled (45+ models / 60+ EventActions / 18+ CLI
  commands / 8 MCP tools / 8 env vars). NEW "MCP tool contract"
  section + "Env-var public contract" section. Pre-v1.0 binding
  semantics now in force.
- **Codecov target 80% → 85% (v0.9.7 P1.3)**: per the v0.9.6
  84.26% baseline. OpenSSF Silver `test_statement_coverage80`
  MUST floor still met with 5% headroom.
- **`docs/positioning-and-value.md` (v0.9.7 P4.1)**: NEW
  §11.2.A "OSS-native reference implementation for computational
  compliance" frame citing Marino & Lane (arXiv 2601.04474), de
  la Chica & Martí-González (arXiv 2605.14744), FedRAMP CR26 +
  RFC-0024 readiness. NEW §11.2.B eval-suite scaffolding pointer.

## [0.9.6] - 2026-05-18

**Theme**: *Federal expansion + WORM evidence versioning + CLI RBAC mirror
+ CONMON MCP first-mover + OSCAL 1.2.1 + mypy strict extension.*

Closes the three v0.9.5 deferrals (WORM store-side enforcement,
CLI RBAC mirror, federal-tier AI-gov fields), claims the
CONMON MCP first-mover position verified-unclaimed at the
v0.9.5 Q3 2026 quarterly resync, upgrades OSCAL emit to 1.2.1
via a single-source-of-truth constant, and extends the mypy
strict CI gate to cover all 7 evidentia-* packages (256 source
files clean). Walk-through deferred to v0.9.7 per scope lock-in.

### Added

- **CLI RBAC enforcement (v0.9.6 P1)**: `require_role_cli(action)` Typer
  decorator at `evidentia.cli._rbac` mirrors the FastAPI
  `evidentia_api.rbac_dependency.require_role`. Shares the
  `evidentia_core.rbac.check_permission` decision function + action
  taxonomy (read / write / admin), so a single YAML policy applies
  to both surfaces. Policy loaded once per process from
  `EVIDENTIA_RBAC_POLICY_FILE`; identity from
  `EVIDENTIA_RBAC_IDENTITY` env var or the new `--rbac-identity`
  global flag. Denied invocations exit with code 77 (BSD
  `EX_NOPERM`) so CI jobs can distinguish RBAC denial from generic
  failure.
- **Global `--rbac-identity` flag**: per-invocation identity
  override on every `evidentia` command. Takes precedence over
  `EVIDENTIA_RBAC_IDENTITY` env var.
- **WORM-enforced evidence store (v0.9.6 P2)**: closes the v0.9.5
  P3.2 deferral. `evidentia_core.evidence_store` ships
  append-only enforcement at the store layer: `save_evidence()`
  raises `EvidenceWORMViolation` when an existing `v<N>.json`
  would be overwritten, suggesting the canonical recovery
  (`EvidenceArtifact.new_version()` → `v<N+1>`). Storage layout
  is one directory per lineage chain, one file per version.
  `EVIDENTIA_EVIDENCE_STORE_DIR` env var + `platformdirs`
  default. UUID canonicalization + path-traversal protection
  mirror the v0.9.0 poam_store pattern.
- **Cloud-WORM mirror adapter (v0.9.6 P2)**:
  `evidentia_core.evidence_store_worm.mirror_to_worm()` +
  `fetch_from_worm()` compose with the v0.7.11 `WORMBackend` ABC
  (S3 Object Lock / Azure Immutable Blob / GCS Bucket Lock) for
  regulator-grade chain-of-custody. Record-id format
  `<lineage>_v<version>`; one immutable record per artifact
  version with caller-supplied `RetentionMetadata`.
- **`evidentia evidence` CLI (v0.9.6 P2)**: three new verbs gated
  by RBAC — `save <yaml>` (write), `history <lineage_id>` (read),
  `show <lineage_id> --version N` (read). Both human + `--json`
  output. WORM violations surface with the canonical recovery
  suggestion; bad YAML / schema violations exit 2 (CLI usage
  error); missing-version exits 1 (functional failure).
- **New EventActions (v0.9.6 P2)**: `EVIDENCE_VERSION_PERSISTED`,
  `EVIDENCE_WORM_VIOLATION_BLOCKED`, `EVIDENCE_LINEAGE_QUERIED`.
  Every persisted save, blocked overwrite, and lineage query
  fires the corresponding audit event for FedRAMP AU-2 / AU-3 /
  AU-9 + SOX §404 traceability.
- **FIPS 199 categorization (v0.9.6 P3)**:
  `evidentia_core.ai_governance.fips199.FIPS199Categorization`
  Pydantic model + `FIPS199Impact` enum (LOW / MODERATE / HIGH).
  High-water-mark validator enforces
  `overall = max(C, I, A)` per FIPS PUB 199 §3.
  `evidentia ai-gov categorize-fips <system-id>` CLI verb sets
  the categorization on a registry entry; fires
  `AI_SYSTEM_FIPS_CATEGORIZED` audit event.
- **OMB M-24-10 impact categorization (v0.9.6 P3)**:
  `evidentia_core.ai_governance.omb_m_24_10.OMBImpactCategory`
  enum (rights / safety / both / neither) +
  `triggers_minimum_practices()` helper.
  `evidentia ai-gov set-omb-impact <system-id>` CLI verb;
  fires `AI_SYSTEM_OMB_CLASSIFIED` audit event.
- **Significant Change Request emit (v0.9.6 P3)**:
  `evidentia_core.ai_governance.scr.SCRForm` Pydantic model
  matching the FedRAMP Significant Change Form Template +
  `emit_scr_form(prior, new)` diff function. Auto-classifies the
  change as `routine_recurring` / `adaptive` / `transformative`
  per NIST SP 800-37 Rev 2 §3.7 + FedRAMP Significant Change
  Policies §4.1. JSON + Markdown writers for AO submission
  packages. New `evidentia ai-gov update --emit-scr <PATH>` flag
  writes `<PATH>.json` + `<PATH>.md`. Fires
  `AI_SYSTEM_SCR_EMITTED` audit event.
- **Federal-tier registry fields (v0.9.6 P3)**:
  `AISystemRegistryEntry` extended with four Optional fields —
  `fips_199_categorization`, `ato_reference` (new
  `ATOReference` submodel: system name + Authorizing Official +
  ATO date + expiry + letter URI), `ssp_reference` (System
  Security Plan handle), `omb_impact` (OMB M-24-10 category).
  All Optional → backward-compat with v0.9.3 – v0.9.5 entries.
- **New EventActions (v0.9.6 P3)**:
  `AI_SYSTEM_FIPS_CATEGORIZED`, `AI_SYSTEM_OMB_CLASSIFIED`,
  `AI_SYSTEM_SCR_EMITTED`. Every federal-tier categorization
  change fires the corresponding audit event so the SSP / ATO
  / continuous-monitoring reviewer can trace inventory metadata
  provenance.
- **CONMON MCP first-mover (v0.9.6 P4.1)**: wraps the v0.9.3
  in-process CONMON daemon as 4 new MCP tools on the existing
  `evidentia mcp serve` surface — `conmon_list_cadences`,
  `conmon_next_due`, `conmon_check_state`, `conmon_health`.
  All gated by the existing v0.8.6 CIMD scope-enforcement; new
  tool names default-rejected by v0.9.5 CIMD registries until
  operators update scope. Verified-unclaimed at the v0.9.5 Q3
  2026 quarterly resync (positioning-and-value.md line 1159):
  existing OSCAL MCPs (oscal-compass, awslabs) are authoring-
  only; vendor MCPs (Vanta / Drata / Optro / ComplyAI) expose
  platform data only. First-mover lock established ahead of
  FedRAMP CR26 mandatory adoption (Jan 1 2027).

### Changed

- **OSCAL 1.1.2 → 1.2.1 upgrade (v0.9.6 P4.2)**: schema-version
  emit in catalog / profile / assessment-results / plan-of-
  action-and-milestones metadata blocks bumped to 1.2.1 via the
  new `evidentia_core.oscal.OSCAL_SCHEMA_VERSION` single-source-
  of-truth constant. Aligns with `compliance-trestle 4.0.2`
  (April 17 2026). The 1.2.0 release renamed observation
  `types: ["finding"]` to `["implementation-issue"]` — handled
  inline at the emit site in
  `evidentia_core.oscal.exporter`. Test fixtures updated to
  assert against the new version.
- **mypy strict gate extended (v0.9.6 P4.3)**: CI workflow
  `.github/workflows/test.yml` now runs mypy strict against all
  7 evidentia-* Python packages (was 5). Adds coverage for
  `evidentia-ai` (19 source files) and `evidentia-mcp` (now 6
  source files including the v0.9.6 `py.typed` marker). Full
  gate: **256/256 source files clean** with `--strict-optional`.
  Phase 0.3 baseline had 14 surfaced errors; by the Phase 4.3
  re-scout (post-P2 + P3 cross-package Pydantic surfaces and
  workspace re-resolution), the count fell to 0.
- **Positioning sharpened (v0.9.6 P4.4)**:
  `docs/positioning-and-value.md` §6.1.A introduces the **moat
  trinity** framing (OSCAL emission + DFAH / PRT determinism +
  cryptographic CIMD provenance) and §6.1.B documents the
  explicit counter-positioning vs the Q1 2026 wave of "agentic
  GRC" launches. §11.2 records the CONMON MCP first-mover claim.
  README adds a one-paragraph moat-trinity hook under "Why
  Evidentia is different."

### Changed

- **`conmon check --state-file` (v0.9.6 P1.4)**: canonical flag
  name aligned with `conmon watch`, `conmon health`,
  `conmon mark-completed`. The previous name
  `--last-completed-file` is retained as a deprecated alias that
  emits `DeprecationWarning` when used. Removal target: **v1.0**
  (6-month deprecation window). Specifying both flags simultaneously
  exits with code 2.

## [0.9.5] - 2026-05-18

**Theme**: *Walk-through-driven refinement + collaboration primitives + carry-over closure.*

Closes 18 deferred review findings from v0.9.3 + v0.9.4
(7 v0.9.3 LOWs + 8 v0.9.4 LOWs + 2 INFOs + 1 rebucketed Q),
adds 3 collaboration-primitive surfaces (POA&M ownership
fields + append-only evidence versioning + RBAC), validates
the federal-SI walk-through against an AI-persona reviewer
with FedRAMP 20x / RFC-0024 framing, and ships P2.3
daemon-status REST expansion + Prometheus daemon gauges.
Direct-push ship workflow per the post-v0.9.4 lesson.

### Added

- **Collaboration primitives (P3.1)**: POA&M `Milestone.owner` +
  `Milestone.reviewer` Optional string fields. `evidentia poam
  list --owner X --reviewer Y` CLI filter; `GET /api/poam/
  items?owner=X&reviewer=Y` REST filter. Backward-compat with
  v0.9.4 milestones (deserialize as `owner=None` /
  `reviewer=None`).
- **Append-only evidence versioning (P3.2)**:
  `EvidenceArtifact.version` + `lineage_id` + `predecessor_id`
  Optional fields. `EvidenceArtifact.new_version(**updates)`
  helper for the canonical N+1 construction. Data-model + helper
  only at v0.9.5; WORM store-side append-only enforcement lands
  in v0.9.6.
- **Basic RBAC primitives (P3.3)**: `evidentia_core.rbac` package
  with `Role` enum (reader / editor / admin / deny), `RBACPolicy`
  Pydantic model, `check_permission(identity, action, policy)`
  decision helper, `load_policy_from_file(path)` for YAML
  policies. FastAPI `require_role(action)` dependency factory
  for opt-in router-level enforcement.
  `EVIDENTIA_RBAC_POLICY_FILE` env var loads at `create_app()`.
  Default permissive policy preserves v0.9.4 behavior.
- **Daemon-history endpoint (P2.3)**:
  `GET /api/conmon/daemon-history?limit=N` reads a rolling
  JSONL history file the daemon appends to via the new
  `--history-file` CLI flag.
  `EVIDENTIA_CONMON_DAEMON_HISTORY_FILE` env var on the API
  server side. Operators detect flapping daemons that the
  point-in-time status sidecar can't reveal.
- **Prometheus conmon-daemon gauges (P2.3)**: when
  `EVIDENTIA_CONMON_DAEMON_STATUS_FILE` is set, `/api/metrics`
  emits `evidentia_conmon_daemon_last_poll_age_seconds`,
  `evidentia_conmon_daemon_last_poll_success`,
  `evidentia_conmon_daemon_recognized_cadence_count`,
  `evidentia_conmon_daemon_unknown_cadence_count`,
  `evidentia_conmon_daemon_uptime_seconds` gauges.
- **`evidentia_core.security.atomic_write_text` helper (P1.5)**:
  shared write-tmp → os.replace → cleanup-on-OSError helper.
  Refactored 4 v0.9.4 inline call sites
  (`write_daemon_status`, `save_state_file`,
  `AlertDeduper._save_state`, `_save_idempotency_store`).
- **ProxyHeadersMiddleware auto-wire (P1.6)**:
  `create_app(trust_proxy_headers=True)` or
  `EVIDENTIA_TRUST_PROXY_HEADERS=1` env var auto-wires
  uvicorn's `ProxyHeadersMiddleware` so the rate-limit + audit-
  log middleware see the real client IP behind a reverse
  proxy. Closes the v0.9.4 docstring deferral.
- **pytest-randomly + DAST baseline (P1.1 + P1.2)**:
  `pytest-randomly` + `schemathesis` + `playwright` added to
  `[dev]` deps. `tests/dast/` scaffold with
  `test_openapi_fuzz.py` (Schemathesis baseline) +
  `playwright.config.ts`. Opt-in suite — not part of default
  `pytest tests/` collection.

### Changed

- **Walk-through refinement (P2.1 + P2.2)**: AI-persona
  validation (a simulated senior federal-SI procurement officer)
  drove 10 refinement recommendations:
  - FIXED CLI flag bug in Step 2 (`--state-file` →
    `--last-completed-file` for `conmon check`).
  - REFRAMED AI lens around OMB M-24-10 + NIST AI RMF as
    primary, EU AI Act as secondary.
  - ADDED FedRAMP 20x / RFC-0024 / OSCAL machine-readable
    framing (Sept 30 2026 deadline).
  - ADDED Step 8: OSCAL POA&M emit demonstration (the
    federal-SI headline artifact).
  - ADDED "Trustworthiness of Evidentia itself" section
    (sigstore / PEP 740 / SBOM under EO 14028 + CISA SbD).
  - ADDED 3PAO / AO downstream-consumer perspective.
  - CLARIFIED CA-7 as meta-control (not a monthly task).
  - CLARIFIED health-score as internal dashboard (NOT
    PMO-grade).
  - DOCUMENTED SCR Form adjacency on lifecycle transitions.
  - FLAGGED FIPS 199 + ATO-linkage as v0.9.6 surfacing
    targets.
  Captured in `docs/walkthrough-validation-v0.9.5.md`.
- **`conmon daemon` accepts `--history-file` + `--history-max-
  entries`** for the v0.9.5 P2.3 history-rolling output.
- **`AlertDeduper` caches state-file reads** with mtime-based
  invalidation (F-V93-Q4 closure). Reduces per-poll I/O on
  multi-cadence / multi-channel daemons.
- **`load_state_file` enforces a configurable size cap**
  (1 MiB default; F-V93-S7 closure). Refuses to parse
  attacker-crafted or operator-misconfigured huge files.
- **SMTP recipient validation against RFC 5321 / RFC 5322
  syntax** (F-V93-S8 closure). Malformed recipients fail loud
  at config-construction time rather than silently dropping
  alerts at `smtp.send()`.
- **Webhook urlopen passes explicit `ssl.create_default_
  context()`** (F-V93-S4 closure). Verify behavior is now
  documented + auditable + identical across Python versions.
- **AI-gov CLI `update` re-validates merged dict via
  `model_validate`** (F-V94-S12 INFO closure). Partial CLI
  updates no longer bypass field validators.
- **Rate-limiter LRU eviction is idle-aware** (F-V94-S3
  closure / CWE-400). IPv6-spray attack on the bucket cap
  no longer evicts legitimate active clients.
- **FileLock closes fd on ANY exception path** (F-V94-S1
  closure / CWE-404). Previously leaked on non-
  BlockingIOError paths (signal-EINTR / KeyboardInterrupt).
- **Webhook resolved-IP sort by parsed `ipaddress`**
  (F-V94-Q11 closure). Stable across IPv6 scope-id suffixes
  + numeric-vs-lexicographic IPv4 ordering.
- **`sleep_fn` typed as `Callable[[float], None]`**
  (F-V94-Q8 closure). Drops the v0.9.4 `type: ignore[operator]`.

### Fixed

- **CLI flag bug in `docs/walkthrough-federal-si.md` Step 2**
  (P2.1 R1): `--state-file` → `--last-completed-file` per the
  actual `conmon check` flag.
- **Stale "GIL keeps races harmless" claim in rate-limit
  docstring** (F-V94-Q9 closure). Replaced with the actual
  guarantee ("absence of await in check()").

### Security

- **CWE-404 FileLock fd leak** (F-V94-S1) — fixed via try/except
  BaseException wrapping the acquire loop.
- **CWE-400 rate-limit LRU spray eviction** (F-V94-S3) — fixed
  by idle-aware eviction predicate.
- **CWE-662 fcntl per-fd semantics doc** (F-V94-S2) — fixed by
  clarifying FileLock's intra-process protection scope.

### Documentation

- **New canonical doc `docs/walkthrough-validation-v0.9.5.md`**:
  AI-persona report driving the P2.1 + P2.2 refinements.
- **`docs/release-checklist.md` Step 2**: added Pydantic-upgrade
  body-hash audit guidance (F-V94-S11 INFO closure).
- **`docs/walkthrough-federal-si.md`**: full refresh per the
  AI-persona report (HIGH/MEDIUM/LOW findings closed; v0.9.6
  follow-ups documented in "Known limitations").
- **Trust-boundary doc on `EVIDENTIA_AI_REGISTRY_DIR`**
  (F-V93-S5 closure) — registry-store module docstring now
  explicitly names the trust assumption.
- **SIGINT race window documented** (F-V93-S6 closure) in
  `evidentia conmon watch` CLI docstring.
- **Step 5.A inline-fix batch** (formal pre-release-review session;
  3 MEDIUM operator-visible accuracy fixes surfaced by the v0.9.5
  Q3 2026 quarterly research resync):
  - **F-V95-F1**: `docs/walkthrough-federal-si.md` FedRAMP RFC-0024
    deadline updated to Nov 1 2027 (Class D / High-impact only;
    per NOTICE-0009 March 25 2026); supersedes the original
    Sept 30 2026 program-wide deadline. Added FedRAMP CR26
    consolidated rules context (effective July 1 2026; mandatory
    Jan 1 2027) + EU AI Act Annex III deferral to Dec 2 2027 per
    the Omnibus political agreement May 7 2026 + CMMC Phase 2
    enforcement Nov 10 2026.
  - **F-V95-F2**: `docs/positioning-and-value.md` §5.5 commercial-
    landscape Eramba row corrected — Eramba still ships
    Community Edition (free, on-premise) plus the paid Enterprise offering.
    The v0.7.8 baseline claim that "Eramba shifted to closed-
    source application Q1 2026" was inaccurate (verified
    2026-05-18 via direct WebFetch of eramba.org).
  - **F-V95-F3**: `docs/positioning-and-value.md` §12.1 + §15
    Phil Venables affiliation updated from "Google Cloud
    strategic security advisor" to "Partner at Ballistic
    Ventures (departed Google Cloud CISO role March 2025)".
    Verified via direct LinkedIn WebFetch on 2026-05-18.
- **Positioning doc Q3 2026 quarterly resync** —
  `docs/positioning-and-value.md` version-history entry expanded
  to a substantive Q3 2026 quarterly resync entry (~6 weeks
  ahead of the July target) capturing material findings from 6
  parallel research streams + a calling-agent direct codebase
  walk (replaced Stream 7 hallucination per the v0.7.8 lesson).
  Surfaces FedRAMP CR26, Mini Shai-Hulud supply-chain attack
  (May 11 2026; reinforces PEP 740 + SLSA L3 + Sigstore
  narrative), Optro / Drata / Vanta "agentic GRC" convergence
  (Evidentia counter-positions with "deterministic, auditable,
  OSS-native"), and 8 new directly-relevant academic citations
  (Marino & Lane arXiv 2601.04474 "Computational Compliance" =
  seed citation; de la Chica arXiv 2605.14744 "Mechanical
  Enforcement" validates Evidentia's stub-trace dual-path
  architecture).

### Deprecated

- **N/A** at v0.9.5.

### Removed

- **N/A** at v0.9.5.

### Test count + supply chain

- **2862 tests** passing (was 2802 at v0.9.4 ship; +60 new).
- mypy strict 0/0 across **~225 source files** (was 219).
- ruff full-repo clean.
- pytest-randomly random-seed sweep clean.

## [0.9.4] - 2026-05-17

**Theme**: *Daemon hardening + operator polish + federal-SI walk-through.*
Consolidation pass closing v0.9.3 deferred review items + landing
the federal-SI walk-through reserved since v0.9.0. **19th
consecutive PROCEED-CLEAN** of the v0.7.x → v0.8.x → v0.9.x line.

### Added

- **Cross-platform file-locking helper** (`evidentia_core.security.
  FileLock`): POSIX `fcntl.flock` / Windows `msvcrt.locking`
  advisory locking with polling timeout. Pairs with the new
  `--state-lock` CLI flag on `evidentia conmon watch` and
  `mark-completed` to serialize multi-writer state-file access.
  Closes v0.9.3 F-V93-Q3 HIGH (CWE-362 race-condition).
- **Webhook SSRF mitigation** (`WebhookConfig.__post_init__`):
  default-deny `http://` schemes + loopback/RFC1918/link-local/
  reserved IP destinations. Opt-in flags `allow_plaintext` +
  `allow_private_network` (CLI: `--webhook-allow-plaintext` +
  `--webhook-allow-private-network`) for legitimate internal-
  network deployments. Blocks cloud-metadata-service IAM-
  credential exfiltration. Closes v0.9.3 F-V93-S2 MEDIUM
  (CWE-918).
- **Rate-limit middleware** (`evidentia_api.rate_limit.
  TokenBucketRateLimiter` + `RateLimitMiddleware`): stdlib-only
  per-client-IP token bucket (default 60/min + burst 10) on
  POST /api/ai-gov/register + /classify. Returns 429 with
  Retry-After: 5 header on bucket exhaustion. Closes v0.9.3
  F-V93-S10 LOW (CWE-770).
- **AI gov register idempotency**: `X-Idempotency-Key` header on
  POST /api/ai-gov/register. Replay with same key + body returns
  prior `system_id` (no duplicate); same key + different body
  returns 409. Sidecar `_idempotency.json` in
  `EVIDENTIA_AI_REGISTRY_DIR`; FileLock-serialized.
- **Daemon health endpoint** (v0.9.4 P2.1): NEW
  `GET /api/conmon/daemon-status` reads a JSON sidecar that the
  daemon writes after each poll cycle. CLI flag `--status-file`
  on `evidentia conmon watch`; env var
  `EVIDENTIA_CONMON_DAEMON_STATUS_FILE` on the server. Payload:
  last_poll_at, outcome, error, tracked_cadence_count,
  daemon_uptime_seconds. NEW `CONMON_DAEMON_STATUS_QUERIED`
  EventAction.
- **`evidentia conmon dedup-list` CLI verb**: inspects the
  alert-dedup state file. Shows per-(slug, state) last-dispatched
  timestamps + suppression-window remaining. `--slug` filter +
  `--json` output. NEW `AlertDeduper.list_entries()` public API.
- **`evidentia ai-gov update` + `retire` CLI verbs**: wires the
  `AI_SYSTEM_UPDATED` + `AI_SYSTEM_RETIRED` EventActions from
  the CLI (v0.9.3 reserved both in enum; only REST DELETE fired
  RETIRED). Update: partial field-level patch via
  `model_copy(update={...})`. Retire: sets
  `deployment_status=RETIRED` but PRESERVES the entry for audit.
- **Federal-SI walk-through** (v0.9.4 P3.1): new
  `tests/data/walkthrough-federal-si/` synthetic fixtures
  (state.yaml, ai-systems.yaml, ai-systems-low-risk.yaml) +
  `docs/walkthrough-federal-si.md` 7-step operator recipe + smoke
  test `tests/integration/test_walkthrough_federal_si.py`.
  Validates end-to-end SI workflow against real bundled cadences
  + EU AI Act tier classifier + AI registry lifecycle. Reserved
  since v0.9.0; P3.2 captured 3 refinements (real slug fix,
  truncate-tolerant assertions, valid enum value) from running it.
- **`workflow_dispatch` trigger on `.github/workflows/test.yml`**:
  operators can `gh workflow run test.yml --ref main` for manual
  re-runs (was HTTP 422 before; surfaced during v0.9.3 ship
  cycle).

### Fixed

- **F-V93-Q11**: Webhook User-Agent now `evidentia-conmon-daemon/
  {evidentia_core.__version__}` (was hardcoded "v0.9.3" string).
- **F-V93-Q12**: Windows shutdown-latency note added to
  `docs/conmon-daemon-deployment.md`.
- **F-V93-Q14**: Narrowed `except Exception` to
  `(ValidationError, ValueError)` in `cli/ai_gov.py::_load_descriptor`.
- **F-V93-S9**: Path-disclosure caveat added to
  `docs/log-schema.md` with SIEM-layer redaction guidance.
- **Flaky `TestJiraStatus::test_returns_auth_error_when_credentials_reject`**
  (v0.9.4 P4.4): root cause was a 0.7% probability assertion-
  collision with the random 12-char request_id, NOT fixture leak.
  Scoped the `"401" not in r.text` substring check to
  `payload["error"]` — precisely targets the user-visible error
  field that should not leak the upstream status. More durable
  fix than the planned `pytest-randomly` + fixture-tightening
  approach.
- **`gh secret set` token-rotation doc** (`docs/release-checklist.md`
  Step 7): added correct flag forms (`-f <dotenv-file>` or
  `Get-Content | gh secret set`); explicit note that
  `--body-file` doesn't exist.

### Deferred to v0.9.5

- F-V93 LOW polish residuals (S4, S5, S6, S7, S8, Q4, Q13)
- `pytest-randomly` dev dep + test-ordering audit
- DAST tools (schemathesis + playwright) in dev-tool pre-flight
- Real federal-SI domain-expert walk-through review
- Collaboration primitives (multi-user evidence store, owner/
  reviewer fields, basic RBAC)
- Daemon health REST surface expansion (history endpoint +
  Prometheus gauges)

See `docs/v0.9.5-plan.md` for the full forward scope.

## [0.9.3] - 2026-05-17

**Theme**: *CONMON daemon (A) + AI governance (B) + carry-over closure.*
The largest minor release of the v0.9.x line so far. Combines two
originally-PROPOSED themes — CONMON daemon (Theme A; builds on v0.9.0
read-only library + v0.9.2 REST router) and AI governance (Theme B;
time-aligned with EU AI Act high-risk obligations Aug 2026) — plus
4 carry-over deliverables (LLM-rater κ recompute on 147-entry corpus,
docker/requirements drift CI gate, GHCR public-flip release-checklist,
api-stability.md DRAFT).

### Added

- **`evidentia conmon watch --poll` long-running daemon**: actor-
  pattern transition from the v0.9.0 read-only library + v0.9.2 REST
  router. State-file-driven slug→last_completed tracking,
  configurable poll interval (default 3600s; min 60s double-enforced),
  graceful SIGINT/SIGTERM shutdown. New `evidentia conmon
  mark-completed <slug> --when YYYY-MM-DD` records cycle completion
  atomically. Operator deployment guide at
  `docs/conmon-daemon-deployment.md` with systemd / launchd /
  Windows-service reference configs.
- **CONMON alerting** (SMTP + generic webhook channels): plug-point
  for daemon `on_due_soon` / `on_overdue` callbacks. STARTTLS-only
  SMTP (Step 5.A F-V93-S1 fix adds `has_extn` assertion + explicit
  `ssl.create_default_context()`). Webhook HMAC-SHA256 signing with
  timestamp-included signed material (Step 5.A F-V93-S3 fix adds
  `X-Evidentia-Timestamp` header for capture-replay defense). File-
  backed dedup state with per-(slug, state) suppression (default
  24h). Reference impls in
  `evidentia_integrations.alerting.{smtp,webhook}`.
- **Secret-handling protocol enforced**: file > env > error
  resolution precedence via centralized `resolve_secret()` helper.
  CLI `--smtp-password` / `--webhook-secret` value flags are
  explicitly REJECTED (would leak via shell history + process
  lists). Operators MUST use `--*-password-file` / `--*-secret-file`
  or the corresponding env var. Test
  `test_no_password_value_flag` locks the behavior.
- **CONMON control health scoring**: `evidentia conmon health`
  CLI + `GET /api/conmon/health` REST endpoint produce per-
  framework attention-bucket counts (current / due_soon / overdue)
  plus a cross-framework overall health score. REST payload
  capped at 10000 state entries.
- **ContinuousEvidenceSource plugin Protocol** +
  `NoopContinuousSource` reference impl. The Protocol contract
  ships; production refs (AWS CloudTrail wrapper) deferred to
  v0.9.4 per the documented scope-cut in commit `f6e9ab7`.
- **AI governance suite** (Theme B): NEW `evidentia_core.
  ai_governance` package with `classify()` rule-based EU AI Act
  tier classifier (4 tiers: unacceptable / high / limited /
  minimal), `AISystemDescriptor` + `AISystemClassification` +
  `AISystemRegistryEntry` Pydantic models, file-backed
  `AIRegistryStore` (UUID validation + path-traversal guard +
  atomic write — matches v0.9.0 poam_store / v0.7.9 vendor_store
  pattern).
- **`evidentia ai-gov` CLI** (classify / register / list / get /
  delete verbs). Friendly upfront `--tier` and
  `--deployment-status` validation (Step 5.A F-V93-Q8 fix adds the
  `--deployment-status` upfront-validate matching `--tier`).
- **`/api/ai-gov/*` REST router** (5 endpoints) with audit events
  at parity with the CLI surface (Step 5.A F-V93-Q2 fix wires
  `AI_SYSTEM_CLASSIFIED` / `REGISTERED` / `RETIRED` to the
  mutating endpoints).
- **EU AI Act catalog enrichment**: every Article 9-15 control
  gains `risk_tier` + `applies_to_annex_iii` fields. Tier
  promoted D → A (statutory uncopyrightable + Evidentia primary
  maintainer ownership). 8 Annex III risk categories enumerated.
- **NIST AI RMF crosswalks**: bidirectional mappings to EU AI Act
  (26 entries) and ISO 42001 (23 entries). Catalog model gains
  `confidence` + `confidence_rubric` fields supporting per-
  mapping certainty.
- **LLM-assisted κ recompute** on the full 147-entry corpus:
  framework-agnostic κ = 0.8820; NIST κ = 1.0000; FFIEC κ =
  0.6667; ISO 27001 κ = 0.5000; FedRAMP/CA-7 κ = 0.8333; overall
  κ = 0.7956 (Δ = 0.0044 vs prior). Acceptance MET on 3 of 5
  subsets.
- **Docker/requirements drift CI gate**: new
  `requirements-drift` job in `.github/workflows/test.yml` runs
  `scripts/check_requirements_drift.py` to flag security-sensitive
  package drift between root `pyproject.toml` and
  `docker/requirements.txt`. Covers 8 packages (urllib3, requests,
  cryptography, paramiko, aiohttp, httpx, certifi, pyopenssl).
- **GHCR public-flip release-checklist** item under
  `docs/release-checklist.md` capturing the v0.9.1/v0.9.2 lessons
  about GHCR repo-visibility transitions.
- **API stability DRAFT** at `docs/api-stability.md` (360 LOC)
  scoping the v1.0 NORMATIVE commitment surface.
- **6 new CONMON EventActions**: `CONMON_DAEMON_STARTED`,
  `CONMON_DAEMON_STOPPED`, `CONMON_DAEMON_POLL_FAILED` (Step 5.A
  addition), `CONMON_CYCLE_MARKED_COMPLETED`,
  `CONMON_ALERT_DISPATCHED`, `CONMON_ALERT_SUPPRESSED`,
  `CONMON_HEALTH_REPORT_GENERATED`.
- **4 new AI governance EventActions**: `AI_SYSTEM_CLASSIFIED`,
  `AI_SYSTEM_REGISTERED`, `AI_SYSTEM_UPDATED`, `AI_SYSTEM_RETIRED`.

### Fixed (Step 5.A pre-release-review batch `d813f34`)

- **F-V93-S1** (CWE-319): SMTP STARTTLS-stripping vulnerability.
  `SMTPAlertChannel.dispatch` now asserts `client.has_extn(
  "STARTTLS")` BEFORE calling `starttls()`, refusing to send if a
  MITM strips the EHLO advertisement. Regression test added.
- **F-V93-S3** (CWE-294): Webhook HMAC capture-replay
  vulnerability closed. Signed material now includes a unix-epoch
  timestamp; new `X-Evidentia-Timestamp` header carries it.
- **F-V93-Q1**: Dead `per_fw_unknown` dict + `unknown` field on
  `FrameworkHealth` removed (was never populated; silent-false-OK
  vector).
- **F-V93-Q2**: AI governance REST router audit-trail gap closed.
- **F-V93-Q3** (HIGH; docs-only): Single-writer contract on
  `mark_completed` + `AlertDeduper.mark_dispatched` documented
  matching v0.9.0 poam_store + v0.7.9 vendor_store precedent.
  File-locking helper reserved for v0.9.4.
- **F-V93-Q5**: Daemon poll-loop error now emits the new
  `CONMON_DAEMON_POLL_FAILED` action.
- **F-V93-Q7**: Drop brittle `str()` wrapper on enum comparison.
- **F-V93-Q8**: Upfront validation of `--deployment-status`.
- **F-V93-Q10**: Corrupted alert-dedup state file backed up to
  `.json.corrupt-<utc-iso>` with WARNING audit event before reset.

### Deferred to v0.9.4

- F-V93-S2 (CWE-918): Webhook SSRF + plaintext HTTP mitigation
- F-V93-Q3 file-locking helper (HIGH; design-decision-laden)
- F-V93-S10: AI gov register endpoint rate-limit
- F-V93-Q11/Q12/Q14/S9: LOW polish batch
- Federal-SI walk-through (originally deferred from v0.9.0)

See `docs/v0.9.4-plan.md` for the forward scope.

## [0.9.2] - 2026-05-16

**Theme**: *CONMON REST parity + LLM rater + federal corpus.*
Walk-through-driven refinement delivering HTTP API surface for
continuous-monitoring cadences, multi-rater calibration tooling,
and federal-compliance corpus expansion.

### Added

- **CONMON REST router** (`/api/conmon/*`): 4 endpoints providing
  HTTP parity with the v0.9.0 `evidentia conmon` CLI. List cadences
  with optional `?framework=` filter, get single cadence by slug,
  compute next-due date, and batch attention-state check (overdue /
  due-soon / current bucketing). Batch capped at 100 entries.
- **LLM-assisted second rater** (`scripts/llm_rater.py`): standalone
  faithfulness rater using temperature-0 LLM classification. Produces
  `labels-llm-rater.jsonl` sidecar compatible with the kappa script's
  `--rater2` format.
- **`--rule llm` mode** in `compute_inter_rater_kappa.py`: integrated
  LLM rater invocation within the kappa computation workflow.
- **Federal calibration corpus** (`corpus_federal.jsonl`): 24 entries
  spanning FedRAMP ConMon, FedRAMP POA&M, and NIST 800-53 CA-7 domain
  content. Same 4-category structure as existing corpus files.
- **Federal walk-through scenarios** (FS-1 through FS-10) in
  `docs/capability-matrix.md`: 10 persona-driven scenarios covering
  CSP compliance engineer, 3PAO assessor, ISSO, AO reviewer,
  DevSecOps engineer, and federal auditor workflows.
- **Roadmap refresh**: v0.9.2-v0.9.4 PROPOSED milestones with
  v1.0 RESERVED timeline in `docs/ROADMAP.md`.
- **Inter-rater agreement documentation** update with v0.9.1 LLM
  rater methodology + federal corpus kappa results.
- **v0.9.1 plan document** (`docs/v0.9.1-plan.md`).

### Fixed

- Batch size cap on `POST /api/conmon/check` — `max_length=100`
  prevents unbounded request payloads.
- Stale `v0.8.2` version reference in `signing.py` docstring
  example updated to `v0.9.2`.
- Capability matrix: corrected `GET /api/conmon/check` to
  `POST /api/conmon/check` in FS-1 scenario.

## [0.9.1] - 2026-05-16

**Theme**: *Organization migration to Polycentric Labs.* Patch
release completing the transfer of `allenfbyrd/evidentia` to the
`Polycentric-Labs` GitHub Organization for enterprise credibility
signaling. All supply-chain identity surfaces updated atomically.

### Changed — GitHub Organization migration

- **Repository URL**: `github.com/allenfbyrd/evidentia` →
  `github.com/Polycentric-Labs/evidentia`. GitHub permanent
  redirect ensures all existing links, stars, and forks
  continue to resolve.
- **PyPI project URLs**: Homepage, Repository, Issues, and
  Changelog URLs across all 7 published packages now point to
  `Polycentric-Labs/evidentia`.
- **Container registry path**: GHCR images now publish to
  `ghcr.io/polycentric-labs/evidentia` (lowercase per OCI spec).
- **Cosign certificate identity**: `--certificate-identity-regexp`
  updated to `Polycentric-Labs` (canonical GitHub org casing)
  matching the OIDC token identity issued by GitHub Actions.
- **SLSA build provenance**: attestation subject and verification
  paths updated to the new org namespace.
- **CodeQL pack**: `allenfbyrd/evidentia-python-sanitizers` →
  `polycentric-labs/evidentia-python-sanitizers`.
- **Dockerfile OCI labels**: `org.opencontainers.image.source`,
  `org.opencontainers.image.url`, `org.opencontainers.image.documentation`,
  and `org.opencontainers.image.vendor` updated.
- **CITATION.cff**: `repository-code` URL updated.
- **PyPI Trusted Publishers**: all 7 packages re-registered with
  `owner: Polycentric-Labs` (OIDC binding validated via RC tag).
- **Test fixtures**: `owner="polycentric-labs"` in Dependabot
  collector tests and TPRM vendor store fixtures.
- **Living docs**: `docs/release-checklist.md`,
  `docs/sigstore-quickstart.md`, `docs/evidence-integrity.md`,
  `docs/testing-playbook.md`, and security review documents
  updated with new org references and `Polycentric-Labs` casing
  in attestation verification commands.

### Unchanged (intentionally preserved)

- `allen@allenfbyrd.com` — personal author email (not repo
  ownership; git attribution unchanged).
- `allenfbyrd/evidentia-action` — separate archived repository.
- `CHANGELOG.md` historical link references — GitHub redirects
  handle `allenfbyrd/evidentia` → `Polycentric-Labs/evidentia`.
- `allenfbyrd/controlbridge` predecessor references.
- `bestpractices.dev` project URL updated out-of-band (Allen
  manual step).

### Fixed

- **OIDC casing mismatch**: GitHub's OIDC token embeds the
  canonical org login `Polycentric-Labs` (mixed case). Cosign
  `--certificate-identity-regexp` and `gh attestation verify -R`
  flags now use `Polycentric-Labs` (not `polycentric-labs`) to
  match. GHCR paths remain lowercase per OCI spec. Without this
  fix, post-release cosign verification would fail silently.

### Infrastructure

- 2583 tests passing, 17 skipped. mypy strict 0/0 across 227
  source files. ruff clean.
- RC tag `v0.9.1-rc1` validated PyPI OIDC Trusted Publisher
  authentication under the new `Polycentric-Labs` org identity.
  All 7 wheels + 7 sdists uploaded successfully with PEP 740
  attestations.
- SLSA build provenance attestation uploaded to Rekor
  transparency log and GitHub repository attestations.

## [0.9.0] - 2026-05-15

**Theme**: *Federal compliance — POA&M lifecycle + CONMON cycle
calendar + walk-through-as-validation.* First minor of the
v0.9.x line. Opens the federal-compliance theme reserved at
v0.8.7 cycle-close. Lands operator-facing surfaces auditors
expect in any regulated-industry GRC tool: Plan-of-Action-and-
Milestones tracking + Continuous Monitoring cycle calendar.

### Added — Phase 1: POA&M data layer + state model

- **`evidentia_core.models.gap.POAMState`** — 5-state enum
  (`planned` / `in_progress` / `overdue` / `completed` /
  `verified`) aligned to FedRAMP POA&M Template Completion
  Guide v3.0 + NIST SP 800-53A Rev 5 Appendix F. Forward-only
  state transitions; backward transitions programmatically
  blocked to preserve auditor-defensible monotonic progress.
- **`evidentia_core.models.gap.Milestone`** — Pydantic record
  carrying `target_date` + `description` + `status` +
  optional `evidence_ref` + `created_at` + `updated_at`. UUID
  v4 stamp for OSCAL POA&M back-matter cross-reference.
- **`ControlGap.poam_milestones: list[Milestone]`** optional
  field with default-empty for backward-compat with v0.7.x +
  v0.8.x serialized gap reports.
- **`evidentia_core.poam`** sub-package: `state.py`
  (transition rules + `derive_overdue` predicate) +
  `milestone.py` (sort + group + upcoming + attention
  bucketing helpers).
- **`evidentia_core.poam_store`** — JSON file-store mirroring
  v0.7.9 P0.1.2 vendor_store: atomic-write + UUID-shape ID
  gate + `validate_within` path-traversal defense +
  `EVIDENTIA_POAM_STORE_DIR` env override + platformdirs
  default. Refreshes `Milestone.updated_at` on persisted
  state changes vs the on-disk version.
- **6 new EventActions** in `evidentia_core.audit.events`:
  `POAM_CREATED` / `POAM_UPDATED` / `POAM_MILESTONE_REACHED`
  / `POAM_OVERDUE` / `POAM_CLOSED` / `POAM_VERIFIED`.
- `docs/log-schema.md` — new `evidentia.poam.*` section
  documenting all 6 actions + common evidentia-extension
  fields per the AU-3 contract.

### Added — Phase 2: POA&M CLI + REST + OSCAL emit

- **`evidentia poam` Typer subcommand group** (7 verbs):
  - `create --from-gap-report <path>` — auto-materialize
    POA&M items. Default: CRITICAL + HIGH severity only per
    FedRAMP §3.1; `--all` opts into the full set;
    `--overwrite` replaces existing records.
  - `list [--all] [--severity csv] [--json]` — canonical
    sort (severity rank → has-open-milestones → earliest-
    open-target-date → control_id).
  - `show <poam-id> [--json]` — human-readable detail view.
  - `update <poam-id> --status / --assigned-to /
    --remediation-guidance / --add-tag / --remove-tag` —
    top-level field edits; `--status=remediated`
    additionally fires `POAM_CLOSED` audit event.
  - `milestone add <poam-id>` — append milestone.
  - `milestone update <poam-id> <ms-id>` — backward
    transitions blocked with "file a NEW milestone" hint.
  - `delete <poam-id> [--yes]` — interactive prompt by
    default.
  - `calendar [--window-days N] [--today YYYY-MM-DD]
    [--json]` — attention-state surface across all POA&Ms.
- **`/api/poam/*` FastAPI router** (8 endpoints): items
  CRUD + paginate + filter + milestones POST/PATCH +
  calendar. Mirrors v0.7.9 TPRM router shape + inherits
  v0.7.8 F-V08-DAST-3 error-normalization (400 for runtime
  body-content; 404 for shape-violation + not-found IDs).
  State-machine violations on milestone PATCH surface as
  400.
- **`evidentia_core.oscal.poam_exporter.gap_report_to_oscal_poam`**
  — emit OSCAL 1.1.2 plan-of-action-and-milestones JSON.
  Each `ControlGap` → one (observation, risk, poam-item)
  triple with UUID cross-references resolved via `gap.id`.
  Milestones emit as `tracking-entries` under
  `risks[].remediations[]`. Evidentia-namespaced status +
  target-date + evidence-ref props live under
  `ns=https://evidentia.dev/oscal`. Back-matter integrity:
  canonical JSON in `base64.value` + SHA-256 in
  `rlinks[].hashes[]` — mirrors v0.7.0 finding-resource
  embedding so tampering fails the chain-of-custody check.

### Added — Phase 3: CONMON cycle calendar (read-only)

- **`evidentia_core.conmon`** pure-function library:
  - `ConmonCadence` Pydantic model (slug + framework +
    activity + frequency + description + citation). Slugs
    stable across releases, append-only.
  - `CadenceFrequency` enum (`monthly` / `quarterly` /
    `annual` / `biennial` / `triennial`) + month-delta map.
  - `CycleAttentionState` enum (`current` / `due_soon` /
    `overdue`) — mirrors v0.9.0 P1 POA&M attention
    vocabulary so operator UIs render both signals through
    the same widgets.
  - **7 bundled cadences**: NIST 800-53 CA-7 (monthly) +
    FedRAMP ConMon × 3 (monthly POA&M + monthly scans +
    annual SAR) + CMMC L2 triennial + DoD RMF annual + OCC
    2026-13a model-risk annual. Each carries regulatory
    citation.
  - `next_due()` — calendar-aware + last-day-clamping
    month arithmetic (e.g., `2026-01-31 + 1 month →
    2026-02-28`); never produces invalid dates.
  - `derive_status()` — 3-state attention bucketing.
  - `register_cadence()` — process-local runtime extension
    for organization-specific cycles.
- **`evidentia conmon` CLI** (3 verbs): `list` (catalog
  browse) + `next` (compute single next-due) + `check`
  (state-file YAML → due-soon + overdue surfacing with
  audit-event emit).
- **2 new EventActions**: `CONMON_CYCLE_DUE` +
  `CONMON_CYCLE_OVERDUE`. Audit emit happens at the query
  layer, not in the library — current cycles do NOT emit
  (absence-of-events invariant).
- **NEW operator runbooks**:
  - [`docs/poam-runbook.md`](docs/poam-runbook.md) — end-
    to-end POA&M workflow (bootstrap → milestones →
    attention checks → close-out → OSCAL emit → audit-trail
    interpretation).
  - [`docs/conmon-runbook.md`](docs/conmon-runbook.md) —
    CONMON workflow (discover → compute next-due → state-
    file polling → CI integration → operator-extensible
    cadences → audit interpretation).

### Changed

- CLI JSON output across `cli/conmon.py` + `cli/poam.py`
  now goes through `typer.echo()` rather than `rich`'s
  `Console.print()` — fixes terminal-width wrapping that
  corrupted JSON in CliRunner output.
- **/pre-release-review v4 Pre-tag Step 5.A 14-item batch**
  (commit `ceab880`):
  - **UUID canonicalization** in `poam_store` + `vendor_store`
    `_validate_id_shape` — returns `str(UUID(id))` so brace-
    wrapped / URN-prefixed / hex-no-hyphens alias forms
    collapse to canonical form before filename composition.
    Prevents duplicate-records-per-alias + non-conformant
    OSCAL UUID emit. 8 new regression tests
    (`TestUuidCanonicalization` across both stores).
  - **`enum_value` defensive helper** extracted to
    `evidentia_core.models.common` — single source of truth
    for the `use_enum_values=True` duality; removes
    triplicated inline copies.
  - `evidentia poam create --from-gap-report` wraps malformed
    `gap.id` in try/except so one bad gap doesn't crash the
    materialize loop (surfaces yellow warning per-gap).
  - Cleanup: `GapStatus` + `timedelta` promoted to module-
    level imports; trivial `_add_days` wrapper inlined;
    unused `ConmonStatusLiteral` deleted; `out: dict[str, Any]`
    annotation removes 2 `type: ignore` directives.
  - `docs/log-schema.md` POA&M `overdue` event docs tightened
    — events fire ONLY on operator-set transitions; derived-
    overdue surfaces in `poam calendar` output but does NOT
    emit per-cycle audit (cross-references CONMON's opposite
    choice with design rationale).
  - `docs/capability-matrix.md` v0.9.0 snapshot test-count
    corrections (P2 + P3 carry-forward stats).
  - Autouse `_isolated_conmon_registry` test fixture replaces
    per-test `try/finally` cleanup in `test_conmon/test_calendar.py`.
  - `test_current_cycle_does_not_emit_event` strengthened
    with `caplog` assertion — pins the absence-of-events
    invariant the log-schema doc promises.
  - Stale-doc refresh: `governance/__init__.py` "Future
    v0.7.10" → "Shipped surfaces:"; `evidentia/config.py`
    "v0.5.0 deprecation" → "no deprecation scheduled";
    `generation_context` "tightened in v0.8" → "no
    deprecation scheduled; v1.0 may revisit."

### Notes

- Phase 4 (walk-through-as-validation) is operator-driven.
  If it runs before ship, federal-SI scenario rows
  materialize in `capability-matrix.md` + Cohen's Kappa
  recomputes on the v0.8.5 DFAH corpus (closes the v0.8.6
  §29 P2 R3 mitigation acceptance). If deferred, walk-
  through becomes a v0.9.1 reservation per §31.A POA&M-
  first / walk-through-as-validation triage.
- v1.0 carries-forward unchanged: CONMON live-trigger
  daemon (`evidentia conmon watch`); cryptographic CIMD
  signatures; API-stability commitment; OpenSSF Best
  Practices Gold tier (blocked on ≥ 2 contributors).

## [0.8.7] - 2026-05-08

**Final v0.8.x wrap-up.** Single focused session closing the
v0.8.6 P3 CLI deferral + backfilling v0.8.6 cycle-close
artifacts deferred during single-session compression. 14th
consecutive PROCEED-CLEAN of v0.7.x → v0.8.x line. v0.9.0
opens with a clean slate for the federal-compliance theme.

### Added

- **`--faithfulness-threshold-mode {framework-aware,fixed}`
  CLI flag** on `evidentia eval risk-determinism` (default
  `framework-aware`). Closes the v0.8.6 P3 CLI-surface
  deferral. Library + `resolve_threshold()` helper shipped
  v0.8.6 P3; v0.8.7 closes the operator-facing CLI surface.
- **Resolution precedence**:
  1. Explicit `--faithfulness-threshold` value always wins.
  2. `framework-aware` mode + `check_faithfulness=True` +
     samples non-empty → extract framework from first sample's
     `prompt_id` (canonical `<framework>:<control_id>`
     format) + `resolve_threshold(framework, method)`.
  3. `fixed` mode → `DEFAULT_FAITHFULNESS_THRESHOLD` (0.30)
     framework-agnostic.
- **Stdout summary** adds `faithfulness threshold: X.XX
  (<source>)` line where source is `explicit` /
  `framework-aware (framework=...)` / `fixed (framework-
  agnostic default)`.
- 3 new CLI tests in `TestFaithfulnessThresholdMode`:
  invalid mode → exit 2; fixed mode uses 0.30; framework-
  aware mode + DEFAULT_THRESHOLDS_BY_FRAMEWORK_JACCARD
  lookup verified.
- **6 v0.8.6 cycle-close artifacts backfilled** (P1; docs
  only):
  - `docs/security-review-v0.8.6.md` (5th canonical Pre-tag
    deliverable per v4 §G7).
  - `docs/v0.8.6-plan.md` (public-safe re-statement of §29
    scope).
  - `docs/threat-model.md` v0.8.6 attack-surface delta.
  - `docs/capability-matrix.md` v0.8.6 SHIPPED snapshot.
  - `README.md` Recent Releases v0.8.6 entry prepend.
  - `docs/ROADMAP.md` v0.8.6 PLANNED → SHIPPED transition +
    new v0.8.7 PLANNED section + v0.9.0 RESERVED → PLANNED
    transition.

### Changed

- **`--faithfulness-threshold` default**: `0.3` → `None`
  sentinel for backward-compatible framework-aware default
  resolution. Callers who explicitly pass `--faithfulness-
  threshold 0.3` see identical behavior; callers who relied
  on the implicit default now get framework-aware
  resolution.

### Deferred to v0.9.0

- **Real LLM-assisted second rater + κ ≥ 0.80** —
  v0.9.0 federal-compliance walk-through naturally surfaces
  a HUMAN second rater (domain expert); higher signal than
  LLM rater.

### Deferred to v1.0

- **Cryptographic CIMD signatures** (per Webscale OIDC
  profile) — substantial work; appropriate for v1.0 scope
  per `v1.0-transition.md` carries-forward section.
- **OpenSSF Best Practices Badge Gold tier** — BLOCKED on
  ≥ 2 contributors per bestpractices.dev criteria.

### Quality gates

- pytest 100% green: 2386 passed / 17 skipped (was 2383/17
  at v0.8.6 ship; +3 new)
- mypy strict 0/0 across 217 source files
- ruff clean
- Standing-rule keyword sweep clean across the v0.8.7-cycle
  commits

## [0.8.6] - 2026-05-07

**CIMD scope enforcement at MCP-protocol level + Cohen's Kappa
inter-rater agreement script + per-claim confidence + framework-
aware threshold defaults + v0.7.x retrospective + v1.0
transition narrative DRAFT.** Comprehensive scope closing all
3 v0.8.5 carry-overs + 3 cycle-additions in a single focused
session per Allen's explicit cycle-open lock-in (§29). 13th
consecutive PROCEED-CLEAN of v0.7.x → v0.8.x line.

### Added

- **MCP per-tool scope enforcement at protocol level (P1)**.
  Closes the v0.8.5 P4 deferral. New `evidentia_mcp.scope`
  module with `enforce_cimd_scope(server, default_client_id)`
  monkey-binds a wrapper to `FastMCP.call_tool` that:
  - Pass-through when `server.evidentia_cimd is None`
    (preserves v0.8.5 default no-gating behavior).
  - Resolves `client_id` via precedence
    `Context.client_id → default_client_id → None`.
  - Denies on ambiguous-caller / unregistered client / out-
    of-scope tool with `McpError` code -32602.
  - Emits structured `AI_MCP_TOOL_AUTHORIZED` /
    `AI_MCP_TOOL_DENIED` audit events per call carrying
    `run_id` (UUID4) + `client_id` + `tool_name` +
    `scope_allowlist`.
- **`--default-client-id <slug>` CLI flag** on `evidentia
  mcp serve` (P1). On stdio (canonical case) IS the
  client_id for the entire session (documented as
  INFORMATIONAL — audit-trail granularity, NOT a security
  boundary). On HTTP/SSE, fallback when MCP request meta
  does not carry a client_id.
- **2 new EventActions** (P1): `AI_MCP_TOOL_AUTHORIZED` +
  `AI_MCP_TOOL_DENIED`. Documented in `docs/log-schema.md`
  with the `evidentia.mcp.*` event family.
- **Operator-friendly CIMD example registries**:
  `examples/mcp/cimd-registry-readonly.json` + `cimd-registry-power.json`.
- **`scripts/compute_inter_rater_kappa.py`** (P2). Cohen's
  Kappa formula + Landis & Koch 1977 verbal interpretation
  + CI-gateable exit codes. Two modes: two-rater file mode
  + rule-based-rater mode (deterministic; no LLM tokens or
  human time).
- **`tests/data/dfah-calibration/inter-rater-agreement.md`**
  (P2). Documents the v0.8.6 κ probe results: best κ =
  0.4848 (moderate) at jaccard threshold 0.85 — below the
  ≥ 0.80 acceptance target. Per §29 R3 mitigation, ships
  as "single-rater + κ probe inconclusive" with documented
  rationale that the substantial moderate-to-poor agreement
  empirically demonstrates the v0.8.3 sentence-transformers
  semantic faithfulness path's necessity.
- **Per-claim bootstrap-resampled confidence (P3)**. New
  `FaithfulnessResult.confidence: float | None = None`
  field. Default-off (cost-aware ~100ms/claim). Opt-in via
  new `compute_confidence=True` kwarg + tunable
  `n_resamples` (default 100) + optional `confidence_seed`
  for deterministic test runs.
- **Framework-aware Jaccard threshold map (P3)**. New
  `DEFAULT_THRESHOLDS_BY_FRAMEWORK_JACCARD` constant maps
  `"nist-800-53" → 0.60`, `"ffiec-it-handbook" → 0.35`,
  `"iso-27001" → 0.30` per the v0.8.5 P2 empirical sweep.
  New `resolve_threshold(framework, method)` helper falls
  back to `DEFAULT_FAITHFULNESS_THRESHOLD` (0.30) for
  unknown frameworks / non-jaccard methods.
- **`FaithfulnessResult.framework: str | None = None`**
  field (P3). Persisted on result for audit-trail
  re-derivation.
- **`docs/v0.7.x-retrospective.md`** (P4). v0.7.0 → v0.7.16
  cycle narrative; per-release one-line highlights; what we
  got right / what slipped / carries into v0.8.x.
- **`docs/v1.0-transition.md`** DRAFT (P5). Plan-only
  narrative covering v0.8.x → v1.0 arc; v1.0 theme
  candidates (federal compliance per §10 Q4 / API stability
  commitment); what v1.0 will NOT do; deprecation cycle
  policy; acceptance gates. Footer marks as DRAFT for
  stakeholder review.

### Changed

- `build_server(cimd_registry=, default_client_id=)` calls
  `enforce_cimd_scope` AFTER `_register_tools` so the gate
  sees the same dispatch the SDK uses internally.
- `run_stdio` / `run_sse` / `run_http` all accept + forward
  the new `default_client_id=` kwarg.
- `tests/data/dfah-calibration/README.md` extended with
  v0.8.6 P2 κ-probe-shipped section + cross-link to
  `inter-rater-agreement.md`.
- `faithfulness_score()` extended with 4 backward-compatible
  kwargs: `framework=`, `compute_confidence=`,
  `n_resamples=`, `confidence_seed=`.

### Deferred to v0.8.7 / v0.9.0

- **Real LLM-assisted second rater + κ ≥ 0.80** (P2 R3
  mitigation acceptance). Carries forward to v0.8.7 /
  v0.9.0.
- **Human second rater (domain-expert pass)**. Reserved
  for v0.9.0 federal-compliance walk-through.
- **CLI flag `--faithfulness-threshold-mode {framework-aware,
  fixed}`** on `evidentia eval risk-determinism`. Library +
  helper shipped in v0.8.6 P3; CLI surface lands in v0.8.7.
- **Cryptographic CIMD signatures** (per Webscale OIDC
  profile). Reserved for future cycles.
- **OpenSSF Best Practices Badge Gold tier** (requires
  ≥ 2 contributors).

### Quality gates

- pytest 100% green: 2383 passed / 17 skipped (was 2338/17
  at v0.8.5 ship; +45 new across P1 + P2 + P3)
- mypy strict 0/0 across 217 source files (was 216; +1
  scope module)
- ruff clean
- Standing-rule keyword sweep clean across all 5 v0.8.6-cycle
  commits

## [0.8.5] - 2026-05-06

**DFAH faithfulness CLI flags + corpus expansion + real-LLM
integration tests + MCP CIMD richness.** Comprehensive scope
closing all 4 v0.8.4 carry-overs in a single focused session.
**MCP CIMD implemented** after 5 deferral cycles per Allen's
explicit "implement now" directive. 12th consecutive
PROCEED-CLEAN of v0.7.x → v0.8.x line.

### Added

- **`evidentia eval risk-determinism` faithfulness CLI flags**
  (P1):
  - `--check-faithfulness` enables faithfulness scoring on
    each sample's modal output. Default off.
  - `--faithfulness-threshold N` minimum claim-score below
    which `AI_EVAL_FAITHFULNESS_VIOLATION` fires. Default
    0.3 for jaccard; 0.7 recommended for semantic. Per-corpus
    calibration via `scripts/tune_faithfulness_threshold.py`.
  - `--faithfulness-method {jaccard,semantic}` scoring method.
    `jaccard` (default) is stdlib token-overlap; `semantic`
    requires `pip install evidentia-ai[eval-faithfulness]`.
  - `--source-clauses-file <yaml>` path to YAML mapping
    `prompt_id → list[str]` of source clauses. Required when
    `--check-faithfulness` is set; pre-condition validated
    before any LLM calls fire.

  Stdout summary on completion adds: faithfulness method +
  threshold; total claims scored + prompt count;
  faithfulness violations + per-prompt violation count.
  Closes the v0.8.4 P1.2 CLI-surface deferral.

- **DFAH calibration corpus expansion** to 123 entries (P2):
  - `corpus.jsonl` unchanged (51 framework-agnostic entries
    from v0.8.3 P1.3).
  - **NEW** `corpus_nist.jsonl` (24 entries) — NIST 800-53
    control text shapes.
  - **NEW** `corpus_ffiec.jsonl` (24 entries) — FFIEC IT
    Examination Handbook + OCC bulletin shapes.
  - **NEW** `corpus_iso27001.jsonl` (24 entries) — ISO
    27001:2022 Annex A shapes.

  Each framework-tagged entry carries a `framework` field
  (`"nist-800-53"` / `"ffiec-it-handbook"` / `"iso-27001"`)
  for downstream filtering.

- **`scripts/tune_faithfulness_threshold.py --corpus-pattern
  <glob>`** (P2): new flag for per-framework sweep. Loads
  each matching JSONL file separately and reports per-file
  recommended threshold + Youden's J. Empirical per-framework
  sweep (jaccard scorer, default 0.05 step):
  - `corpus_ffiec.jsonl`: threshold=0.35, J=0.417
  - `corpus_iso27001.jsonl`: threshold=0.30, J=0.417
  - `corpus_nist.jsonl`: threshold=0.60, J=0.417

- **Real-LLM integration tests** (P3):
  `tests/integration/test_eval/test_real_llm_extraction.py`
  with 4 tests gated by `EVIDENTIA_LLM_INTEGRATION=1` env
  var (3 LLM-burning + 1 ungated empty-input edge case).
  Tests validate `extract_claims()` + DFAHarness end-to-end +
  score-distribution trend (faithful entries score higher
  than unfaithful) against the calibration corpus.
  Cost-aware: ~5-10 LLM calls × ~$0.001/call ≈ $0.005-$0.05
  per full integration run with gpt-4o-mini.

- **MCP CIMD richness** (P4) — Client ID Metadata Document
  support for multi-tenant MCP deployments. Implements after
  5 deferral cycles (v0.8.0 → v0.8.4). New module
  `evidentia_mcp.cimd`:
  - `CIMDDocument` Pydantic model — one client's metadata
    per OAuth Dynamic Client Registration spec (RFC 7591) +
    MCP authentication conventions. Fields: `client_id`,
    `client_name`, `scope` (space-separated tool allowlist),
    `redirect_uris`, `policy_uri`, `tos_uri`. `has_scope()`
    method implements deny-by-default allowlist semantics.
  - `CIMDRegistry` — version-tagged registry of CIMDDocuments
    loaded from JSON via `CIMDRegistry.from_file()`.
    Validates top-level JSON object + version match +
    per-CIMDDocument Pydantic validation.

  Wired into MCP server: `build_server()` + `run_stdio()` +
  `run_sse()` + `run_http()` all accept optional
  `cimd_registry=` kwarg. Server attaches the registry as
  `server.evidentia_cimd` for tool implementations that opt
  into manual scope checks.

  Wired into CLI: `evidentia mcp serve --cimd-registry
  <path>` flag. Loader errors surface as exit 2 with explicit
  error messages.

  v0.8.5 ships the registry-loading + attachment infrastructure;
  per-tool scope enforcement at the MCP-protocol level
  (rejecting tool calls when client_id lacks scope) is a
  v0.8.6 polish item.

  Threat model (in `cimd.py` docstring): CIMD is NOT
  authentication — it's a metadata + scope layer that runs
  ON TOP of whatever authentication the transport provides.
  Operators deploying CIMD MUST also wire transport auth
  (reverse-proxy mTLS or bearer tokens) so clients cannot
  impersonate each other's CIMD entries.

### Changed

- `EvalSample.source_clauses` field surfaced via the new
  `--source-clauses-file` CLI flag. Field itself shipped in
  v0.8.4 P1; v0.8.5 closes the operator-facing surface.
- `tests/data/dfah-calibration/README.md` extended with
  multi-rater methodology section + Cohen's Kappa target
  (≥ 0.80 for inter-rater agreement once a second rater is
  brought in; deferred to v0.8.6) + per-framework tuning
  recipe.

### Deferred to v0.8.6

- Per-tool scope enforcement at MCP-protocol level
  (`CIMDDocument.has_scope()` shipped; FastMCP middleware
  hook to actually reject tool calls based on requesting
  `client_id` is the v0.8.6 polish).
- Multi-rater corpus labeling pass + Cohen's Kappa over the
  disagreement subset.
- Per-claim confidence scoring + per-corpus threshold
  defaults adjustment based on operator feedback.

### Quality gates

- pytest 100% green: 2338 passed / 17 skipped (was 2313/14
  at v0.8.4 ship; +25 from P1 + P4 unit tests + P3 real-LLM
  ungated edge case)
- mypy strict 0/0 across 216 source files (was 215; +1
  evidentia-mcp/src/evidentia_mcp/cimd.py)
- ruff clean
- Standing-rule keyword sweep clean across all 4 v0.8.5-cycle
  commits

## [0.8.4] - 2026-05-06

**Supply-chain G4 Path 2 ACTIVATED + DFAHarness check_faithfulness
wiring.** Closes the v0.8.3 ship-failure root cause + the v0.8.3
P1.2 deferred wiring. Aggressive ~3-week scope compressed to a
single focused session. Continues the v0.7.11 → v0.8.3.1
PROCEED-CLEAN streak (11 consecutive at close).

### Added

- **G4 Dockerfile `--require-hashes` ACTIVATED via Path 2**
  (closes the recurring Scorecard PinnedDependencies false-
  positive cycle — alerts #100 → #116 across v0.7.12 → v0.8.3.1
  — structurally + permanently). New `release.yml` step
  "Regenerate hash-pinned requirements.txt against PyPI" runs
  AFTER Wait-for-PyPI-propagation + BEFORE the docker build:
  - Overwrites `docker/requirements.in` to pin
    `evidentia[gui]==<release-version>`.
  - Runs `pip-compile --generate-hashes --no-emit-find-links`
    against PyPI's just-published wheels, computing SHA256
    hashes FROM PyPI's actual bytes.
  - Retry loop (3 × 30s) handles CDN propagation lag.
  - The committed `docker/requirements.txt` ships as preview
    state; release.yml overwrites it ephemerally for the
    container build.

  Path 2 sidesteps the v0.8.3 Path 1 cross-platform
  reproducibility issue (Windows local vs Linux CI uv build
  byte-divergence) because both pip-compile + pip install run
  inside the same Linux runner against the same PyPI bytes.
  Hashes match by construction.

- **DFAHarness `check_faithfulness=True` wiring (P1)** — closes
  the v0.8.3 P1.2 deferred wiring. New schema:
  - `EvalSample.source_clauses: list[str] | None = None` field
  - New `PromptFaithfulnessResult` Pydantic model with
    `prompt_id` + `claims` + `overall_faithful` /
    `passed_count` / `failed_count` properties
  - `EvalResult.faithfulness_results: list[PromptFaithfulnessResult]`
    field (default empty)
  - `DFAHarness.run(check_faithfulness=False,
    faithfulness_threshold=0.3, faithfulness_method="jaccard")`
    new kwargs; harness extracts atomic claims from MODAL
    output (post-determinism) + scores each claim against
    `sample.source_clauses` via stdlib Jaccard or semantic path
  - **`EventAction.AI_EVAL_FAITHFULNESS_CHECKED`** (v0.8.3-
    reserved) and **`AI_EVAL_FAITHFULNESS_VIOLATION`** (v0.8.0-
    reserved) audit events finally ACTIVATED with structured
    log fields (run_id + prompt_id + claim_count + passed_count
    + method)
  - 14 new tests in
    `tests/unit/test_eval/test_harness_faithfulness.py` cover
    default-False / sample-skipping / claim-result aggregation
    / audit-event firing / method-selection / model
    JSON-roundtrip

### Changed

- **`docs/dockerfile-pinning.md`** — v0.8.3.1 narrative
  preserved as historical context; new "v0.8.4 G4 Path 2
  activation (current)" section documents the release-time
  regeneration pipeline + verification recipe + Scorecard
  impact.

### Deferrals to v0.8.5

- **`evidentia eval risk-determinism --check-faithfulness` CLI
  flags** — `--check-faithfulness`, `--faithfulness-threshold N`,
  `--faithfulness-method {jaccard,semantic}`,
  `--source-clauses-file <yaml>`. The library API ships in
  v0.8.4; the CLI surface lands in v0.8.5 polish. Operators
  wire DFAHarness directly via library calls in the meantime.
  Matches the v0.8.3 P1.2 "library ships first; CLI follows"
  pattern.
- **DFAH calibration corpus expansion** to 100-200 entries +
  multi-rater labeling + per-framework subsets (NIST / FFIEC /
  ISO 27001).
- **Real-LLM integration tests** for atomic-claim extraction +
  DFAHarness faithfulness path. Gated by
  `EVIDENTIA_LLM_INTEGRATION=1` env var; uses calibration
  corpus as ground truth.
- **MCP CIMD richness** (5th cycle-deferral; per §24.6 R6
  still gated on empirical operator demand). v0.8.5 cycle-open
  re-evaluates with potential "formally retire" decision if no
  demand signal materializes.

## [0.8.3.1] - 2026-05-06

**Same-day hot-fix tag for v0.8.3**: reverts G4 Dockerfile
`--require-hashes` activation. v0.8.3 PyPI publish succeeded
(7 packages with PEP 740 attestations) but the container build
failed at the `pip install --require-hashes` step because uv
build is NOT byte-identical across host platforms (Windows
local pre-tag regeneration vs Linux CI build runner) even with
the same SOURCE_DATE_EPOCH. The hashes computed by local
pip-compile against Windows-built wheels didn't match what
release.yml uploaded to PyPI from Linux-built wheels. PyPI's
v0.8.3 wheels are valid + verifiable via `pypi-attestations
verify pypi`; the gap is solely the container image which
never published to ghcr.io.

Same-day hot-fix tag pattern follows the v0.7.4 + v0.7.7.1
precedent — small surgical fix to revert the failing change +
ship a working container.

### Fixed

- **Dockerfile install line REVERTED to exact-version pinning**
  (`pip install --no-cache-dir --user "evidentia[gui]==0.8.3.1"`)
  matching the v0.8.2 pattern. Container build at v0.8.3.1
  ship-time will install from PyPI without `--require-hashes`,
  bypassing the cross-platform reproducibility issue.
- **`docs/dockerfile-pinning.md`** updated with v0.8.3 G4
  Path 1 attempt + revert narrative + v0.8.4 G4 Path 2
  closure plan (post-PyPI regeneration in release.yml — pip-
  compile against PyPI's just-published wheels + ephemeral
  docker build; no cross-platform reproducibility required).

### Preserved

The structural foundation that landed across v0.7.14 P1.5 +
v0.8.2 G4 + v0.8.3 G4 Path 1 attempt remains in place:

- `docker/requirements.in` + `docker/requirements.txt`
  regeneration tooling (`bump_version.py --regenerate-requirements`)
- `release.yml` SOURCE_DATE_EPOCH + build-twice verification
  step (kept; provides reproducibility verification value
  independently of `--require-hashes` activation; helps
  v0.8.4 G4 Path 2 design)
- F-V82-S1 platform auto-detect (v0.8.3 P0.2 closure carries
  forward unchanged)
- All v0.8.3 AI-quality work (P1.1 sentence-transformers,
  P1.2 LLM atomic-claim extraction, P1.3 calibration corpus)
  carries forward unchanged

### Deferred to v0.8.4

- **G4 Dockerfile `--require-hashes` activation via Path 2**:
  release.yml regenerates docker/requirements.txt against
  PyPI's just-published wheels between Wait-for-PyPI step +
  docker build step. Path 2 doesn't have Path 1's cross-
  platform issue because hashes are computed FROM PyPI's
  bytes (downloaded by pip), not from independent local + CI
  builds.

## [0.8.3] - 2026-05-06

**Supply-chain G4 activation + AI-quality completion.** Aggressive
~3-week scope executed in a single focused session — closes 6 of
8 v0.8.2 carry-overs (G4 Dockerfile `--require-hashes` activation
via SOURCE_DATE_EPOCH-driven reproducible builds + 3 LOWs +
sentence-transformers faithfulness + LLM atomic-claim extraction
+ DFAH calibration corpus). MCP CIMD richness deferred to v0.8.4
(4th cycle-deferral; per §24.6 R6 still gated on empirical
operator demand). DFAHarness `check_faithfulness=True` wiring
also deferred to v0.8.4 polish — the `extract_claims()` standalone
function is the v0.8.3 ship; operators wire it manually until the
harness integration lands. Continues the v0.7.11 → v0.8.2
PROCEED-CLEAN streak (10 consecutive at close).

### Added

- **G4 Dockerfile `--require-hashes` ACTIVATED** (closes the
  recurring Scorecard PinnedDependencies false-positive cycle —
  alerts #100 → #115 across v0.7.12 → v0.8.2 — structurally +
  permanently). The Dockerfile install line flips to
  `pip install --require-hashes -r /tmp/requirements.txt`
  against `docker/requirements.txt` (every transitive pinned to
  a SHA256 hash). `release.yml` exports `SOURCE_DATE_EPOCH=$(git
  log -1 --format=%ct HEAD)` before `uv build` → byte-identical
  wheels across hosts → SHA256 hashes match between local pre-
  tag pip-compile + PyPI uploads. New `release.yml` "Verify
  reproducible build" step builds wheels twice + asserts
  `sha256sum` matches before publish-pypi proceeds. Locally
  pre-flight verified: 7 wheels matched byte-for-byte across
  two runs with same SOURCE_DATE_EPOCH.
- **Sentence-transformers semantic faithfulness path (P1.1)**
  — new `evidentia_ai.eval.faithfulness_semantic` module +
  `faithfulness_score_semantic()` function. Opt-in via
  `pip install evidentia-ai[eval-faithfulness]`. Default model
  `sentence-transformers/all-MiniLM-L6-v2` (~90 MB; cached at
  `~/.cache/huggingface/`). Default threshold 0.7 (calibrated
  for natural-language policy clauses per arXiv 2601.15322).
  Catches paraphrases that the v0.8.2 Jaccard baseline
  (default 0.3 threshold) misses. Result.method =
  `"sentence-transformers"` distinguishes from the stdlib
  path's `"jaccard-stdlib"`.
- **LLM atomic-claim extraction (P1.2)** — new
  `evidentia_ai.eval.claim_extraction` module + `extract_claims()`
  function. Decomposes any AI-generated artifact into atomic
  verifiable claims via LLM call (LiteLLM-driven). Defensive
  parsing: strips bullet/numbering prefixes; drops empty lines;
  caps at `max_claims`. Empty input returns `[]` without firing
  an LLM call (cost-aware). Tests inject `completion_fn=mock`
  so CI runs without LLM provider creds. New
  `EventAction.AI_EVAL_FAITHFULNESS_CHECKED` reserved (firing
  path lands in v0.8.4 DFAHarness wiring).
- **DFAH calibration corpus + threshold-tuning script (P1.3)**
  — `tests/data/dfah-calibration/corpus.jsonl` (50 entries; 4
  categories: verbatim faithful / paraphrase faithful /
  semi-related unfaithful / hallucination unfaithful). New
  `scripts/tune_faithfulness_threshold.py` measures FPR/FNR
  across thresholds 0.0-1.0 in 0.05 increments + recommends
  optimum via Youden's J. Operators tune per-corpus via
  `--method jaccard|semantic` + optional `--by-category`.
  Methodology + extension recipe in
  `tests/data/dfah-calibration/README.md`.

### Changed

- **F-V82-S1 LOW**: `bump_version.py --regenerate-requirements`
  auto-detects host platform vs target. On non-Linux hosts
  (Windows, macOS), the script auto-invokes pip-compile inside
  the pinned `python:3.14-slim` base image so Linux-only
  transitives (uvloop) resolve correctly. Removes the v0.8.2
  Windows-host caveat.
- **F-V82-S2 LOW**: `evidentia eval verify` CLI replaces broad
  `except Exception` with specific `SigstoreError` subclass
  catches:
  - `SigstoreNotAvailableError` → exit 2 + install hint
  - `SigstoreAirGapError` → exit 2 + GPG-fallback hint
  - `SigstoreVerifyError` → exit 1 (cryptographic failure)
  - `(FileNotFoundError, OSError)` → exit 1 (filesystem issue)
  CI gates can now distinguish "install extra + retry" from
  "real verification failure".
- **F-V82-S3 LOW** (transitive): faithfulness paraphrase
  precision concern from v0.8.2 closes via the P1.1
  sentence-transformers path. Stdlib Jaccard remains the floor;
  semantic is opt-in for paraphrase-tolerant scoring.

### Deferrals to v0.8.4

- **MCP CIMD richness** (4th cycle-deferral) — Client ID
  Metadata Document support for multi-tenant deployments.
  Per §24.6 R6 still gated on empirical operator demand from
  v0.8.1+v0.8.2 HTTP/SSE adoption; no signal observed yet to
  drive the spec design. v0.8.4 cycle-open re-evaluates.
- **DFAHarness `check_faithfulness=True` wiring** — the
  standalone `extract_claims()` ships in v0.8.3; the harness
  integration (`EvalSample.source_clauses` field; per-prompt
  faithfulness aggregation; `AI_EVAL_FAITHFULNESS_CHECKED`
  event firing) lands in v0.8.4 with real-LLM integration
  tests.
- **DFAH calibration corpus expansion** to 100-200 entries +
  multi-rater labeling + per-framework subsets.
- **Real-LLM integration tests** for atomic-claim extraction +
  DFAHarness faithfulness path. Gated by
  `EVIDENTIA_LLM_INTEGRATION=1` env var.

## [0.8.2] - 2026-05-06

**Review-deferral closure + supply-chain hardening + test-quality
+ DFAH faithfulness.** Aggressive ~3-week scope executed in a
single focused session — closes the 8 reservations carried out
of v0.8.1: F-V81-S1 + F-V81-S2 review deferrals + G4 Dockerfile
hash-pinning + G1 mutmut baseline infrastructure + G2 hypothesis
property-tests + DFAH faithfulness scoring + first-class Sigstore
signing for `evidentia eval` output. CIMD richness deferred
further to v0.8.3 per §24.6 R6 (best explored against real
operator demand from v0.8.1 HTTP/SSE adoption). Continues the
v0.7.11 → v0.8.1 PROCEED-CLEAN streak (9 consecutive at close).

### Added

- **F-V81-S1** — `evidentia mcp serve --allow-root <path>` flag
  gates file-path tool inputs (`gap_analyze.inventory_path`,
  `gap_diff.{base,head}_report_path`) via
  `evidentia_core.security.paths.validate_within`. Out-of-root
  paths surface as `PathTraversalError` (a `ValueError`
  subclass); FastMCP runtime converts to MCP tool error rather
  than crashing the server. Non-loopback HTTP/SSE bindings
  without `--allow-root` emit an additional startup warning
  recommending the flag.
- **G4 Dockerfile `--require-hashes` (foundation-only; activation
  deferred to v0.8.3)** — `docker/requirements.txt` is regenerated
  against the v0.8.2 dep tree (~140 transitive deps with SHA256
  hashes); `bump_version.py --regenerate-requirements` wires the
  regeneration into the version-bump flow. Activation of the
  Dockerfile install-line flip (`pip install --require-hashes -r
  /tmp/requirements.txt`) deferred per §25.6 R1: release.yml
  `uv build` is not byte-identical across build hosts (no
  SOURCE_DATE_EPOCH yet), so SHA256 hashes computed pre-tag don't
  match what release.yml uploads to PyPI. v0.8.3 closes this via
  either reproducible-build verification OR release-pipeline-
  integrated regeneration. The recurring Scorecard
  PinnedDependencies false-positive cycle (alerts #100 → #108)
  remains under the dismissal-per-release runbook in
  `docs/dockerfile-pinning.md` until v0.8.3 activation.
- **G1 mutmut mutation-testing baseline** — `[tool.mutmut]`
  config in root `pyproject.toml` targets `gap_analyzer` +
  `risk_statements` modules. New `.github/workflows/mutmut.yml`
  runs weekly + on workflow_dispatch. New
  `docs/mutation-testing.md` operator runbook.
- **G2 hypothesis property-based tests** — 8 new property
  tests in `tests/property/` covering invariants on the
  gap-analyzer normalizer + the catalogs CrosswalkEngine.
  `tests/property/conftest.py` registers `ci` (default,
  derandomized, 200ms deadline) + `dev` (random, 1000ms
  deadline) profiles.
- **DFAH faithfulness scoring (P3.1)** — second arXiv 2601.15322
  metric. New `evidentia_ai.eval.faithfulness` module with
  `FaithfulnessResult` Pydantic model + `faithfulness_score()`
  function using stdlib Jaccard token-overlap. Default
  threshold 0.3; conservative — catches gross hallucinations,
  misses paraphrases. v0.8.3 sentence-transformers semantic-
  similarity path planned. `EventAction.AI_EVAL_FAITHFULNESS_VIOLATION`
  (reserved in v0.8.0) now wired. `docs/dfah-faithfulness.md`
  operator guide.
- **First-class Sigstore signing for `evidentia eval` output
  (P3.2)** — `evidentia_ai.eval.signing` wraps the v0.7.x
  OSCAL Sigstore helpers with eval-output-specific surface.
  CLI: `--sign / --no-sign` flag on `stub-smoke` +
  `risk-determinism` (tri-state default auto-detects via
  `GITHUB_ACTIONS` env); new `evidentia eval verify <output>`
  subcommand. New `EventAction.AI_EVAL_OUTPUT_SIGNED` audit entry.

### Changed

- **F-V81-S2** — AuthProvider construction moved from import-
  time module-level → FastAPI `lifespan` async context
  manager. Importing `evidentia_api.app` is now side-effect-
  free (no filesystem I/O); env var
  `EVIDENTIA_API_AUTH_TOKEN_FILE` is read at app startup
  instead. Explicit injection via
  `create_app(auth_provider=...)` continues to take precedence.
  `AuthProviderMiddleware` is now always-attached + reads
  provider from `request.app.state.auth_provider` at dispatch
  — no-op when None preserves v0.8.0 backward-compat.

### Fixed

- **MCP `serve --help` tests stable on Windows CI** (post-
  v0.8.1 follow-up) — switched the assertion path from
  Rich/Typer-rendered help output (terminal-width-detection
  driven; ANSI escape codes vary by environment) to direct
  introspection of the underlying Click command's `.params`
  list via `typer.main.get_command()`. Deterministic across
  ubuntu / macos / windows runners.

### Deferrals to v0.8.3

- **MCP CIMD richness** — Client ID Metadata Document support
  for multi-tenant deployments. Per §24.6 R6 deferred for
  empirical operator demand from v0.8.1+v0.8.2 HTTP/SSE
  adoption.
- **Sentence-transformers faithfulness path** — opt-in
  `[eval-faithfulness]` extra carrying sentence-transformers
  for paraphrase-tolerant scoring.
- **LLM-driven atomic-claim extraction for faithfulness**
  pipeline — reuses v0.8.1 PRT decomposition pattern.
- **DFAH calibration corpus expansion** — >50 prompt-id corpus
  for faithfulness baseline tuning.

## [0.8.1] - 2026-05-06

**The v0.8.0 review-deferral close-out + LLM-driven richness +
network surfaces.** Aggressive ~4-week scope (per Allen's
v0.8.1 cycle-open lock-in) executed in a single focused
session: ALL 12 v0.8.0 review-bucketed findings closed, the
LLM-driven richness for two of the four v0.8.0 P0 surfaces
(DFAH + PRT), and the FastAPI AuthProvider middleware
integration that closes the v0.8.0 F-V08-S3 ``/api/metrics``
auth gate. Three Phase 4 infra primitives (G4 Dockerfile
``--require-hashes``, G1 mutmut, G2 hypothesis) deferred to
v0.8.2 per §24.6 R6 — they benefit from a thoughtful
integration plan rather than rushing at cycle-end.

### Added

- **DFAH risk-determinism CLI verb (Phase 2.1)** —
  ``evidentia eval risk-determinism --context X --gaps Y``
  runs the v0.8.0 DFAHarness against the live
  :class:`RiskStatementGenerator`. Loads system context YAML
  + gap report JSON (same shape as ``evidentia risk
  generate``); fires N samples per gap; exits 1 if the
  overall determinism rate falls below the CI-gate threshold
  (default 0.95 per arXiv 2601.15322). Supports ``--gap-id``,
  ``--limit``, ``--samples-per-prompt``,
  ``--fail-on-determinism-rate-below``, ``--output``,
  ``--model``, ``--temperature``, ``--check-replay``.
- **PRT LLM-driven per-claim decomposition (Phase 2.2)** —
  ``RISK_STATEMENT_TRACE_PROMPT`` augments the system prompt
  when ``emit_trace=True``. Instructor's structured-output
  extraction populates the ``reasoning_trace`` field with
  3-7 atomic claims, per-claim policy clause citations, and
  self-introspected confidence. Fallback to v0.8.0 stub trace
  when the LLM omits the trace. Audit log distinguishes via
  ``trace_kind=v0.8.1-llm`` vs ``trace_kind=v0.8.0-stub``.
- **MCP HTTP/SSE transport (Phase 3.1)** — ``evidentia mcp
  serve --transport <stdio|sse|http>`` with ``--host`` +
  ``--port`` flags. New ``run_sse(host, port)`` +
  ``run_http(host, port)`` helpers in
  ``evidentia_mcp.server``. Backward-compat
  ``--no-stdio`` flag retained as a deprecated alias with
  migration hint. Default bind is 127.0.0.1; non-loopback
  warns about reverse-proxy auth requirement.
- **FastAPI AuthProvider middleware (Phase 3.3)** — new
  ``evidentia_api.auth_middleware.AuthProviderMiddleware``
  Starlette middleware. Wired via ``create_app(auth_provider=...)``.
  Closes the v0.8.0 F-V08-S3 MEDIUM finding —
  ``/api/metrics`` + ``/api/risks`` + all data-bearing
  ``/api/*`` routes inherit the auth requirement.
  ``UNAUTHENTICATED_PATHS`` allowlist for liveness probes
  (``/api/health``, ``/api/version``, ``/api/openapi.json``,
  ``/api/docs``, ``/api/redoc``). Static SPA paths bypass at
  the API layer (SPA enforces in browser).
- **``evidentia serve --auth-token-file <path>``** flag
  exposes the AuthProvider plumbing ergonomically. Sets
  ``EVIDENTIA_API_AUTH_TOKEN_FILE`` env var; module-level
  ``app`` reads it + constructs LocalTokenAuthProvider on
  module load. When unset, no auth gating fires (v0.8.0
  backward compat for localhost-only deployments).

### Changed

- **F-V08-CR-1 (HIGH)**: ``EvidentiaLogger._emit`` now gates
  the Prometheus counter increment on
  ``self._stdlib.isEnabledFor(stdlib_level)``. Counters and
  log-stream stay in sync regardless of operator log-level
  filtering. Lifted ``record_event`` import from lazy to
  module level.
- **F-V08-CR-2 (HIGH)**: ``evidentia_core.audit.metrics``
  counters encapsulated in a thread-safe
  :class:`MetricsRegistry` class. ``record_event`` now
  enforces the outcome contract via
  ``_VALID_OUTCOMES = {"success", "failure", "unknown"}`` —
  unknown values raise ``ValueError`` rather than silently
  miscount.
- **F-V08-CR-3 (MEDIUM)**: ``BaseSaaSCollector._get`` now
  raises ``QUERY_ERROR_CLASS`` on non-dict JSON responses
  rather than wrapping as ``{"items": data}``. The wrap
  silently masked non-conformant API responses; the new
  raise surfaces them.
- **F-V08-CR-4 (MEDIUM)**: ``evidentia mcp doctor`` +
  ``test_four_core_tools_registered`` /
  ``test_each_tool_has_a_description`` switched from
  FastMCP private API (``_tool_manager._tools``) to the
  public ``list_tools()`` async method. Robust against SDK
  minor-version internal renames.
- **F-V08-CR-11 (LOW)**: ``discover_plugins()`` gains an
  optional ``of_type`` kwarg that narrows the result to
  subclasses of a specific ABC. Eliminates the
  ``isinstance + issubclass`` boilerplate every operator
  was writing.

### Fixed

- **F-V08-S2 (LOW)**: ``LocalTokenAuthProvider`` rejects
  symlinks at construction time via ``os.lstat`` +
  ``stat.S_ISLNK``. Closes the construction-time TOCTOU
  window where a non-operator user with shared parent-dir
  write could swap the symlink target mid-construction.
- **F-V08-CR-5 (LOW)**: ``evidentia mcp doctor``
  initializes report variables at function top so the
  report block is unconditionally safe.
- **F-V08-CR-8 (LOW)**: replaced ``assert`` statements in
  ``oscal/exporter.py`` and ``bitsight/collector.py`` with
  explicit ``if x is None: raise ValueError(...)`` so
  invariants survive PYTHONOPTIMIZE=1 / -O deployments.
- **F-V08-CR-12 (LOW)**: tests in
  ``test_plugins/test_contracts.py`` defensively check
  ``result.reason is not None`` before ``.lower()`` /
  substring access.
- **F-V08-S5 (INFO)**: ``LocalDirectoryMarketplaceProvider``
  manifest parse failure now emits a ``COLLECT_FAILED``
  audit warning rather than silently falling back. Operators
  see misconfigurations in their SIEM.

### Notes

- v0.8.0 review F-V08-CR-10 (LOW): documents why
  ``BaseSaaSCollector`` does NOT use a PEP 695 generic
  ``collect()`` return type (polymorphic shapes:
  ``list[SecurityFinding]`` OR ``tuple[list, manifest]``).
  Inline rationale; no behavior change.
- v0.8.0 review F-V08-S4 (INFO): documents the resource-
  bounds posture in ``DFAHarness`` docstring — the harness
  is a library API; operators own per-call timeouts +
  aggregate budgets via ``concurrent.futures`` wrappers +
  LLM provider config. Future v0.8.x may add
  ``max_total_calls`` + ``per_call_timeout_seconds``
  first-class kwargs.
- **Phase 3.2 deferred to v0.8.2**: MCP CIMD richness (Client
  ID Metadata Document) is best explored against real MCP-
  client deployments than guessed at without empirical
  signals. v0.8.1 HTTP/SSE transports unblock this future
  work; CIMD-aware multi-tenant features iterate against
  actual operator demand.
- **Phase 4.1 + 4.2 + 4.3 deferred to v0.8.2** per §24.6
  R6: G4 Dockerfile ``--require-hashes`` flip needs CI
  release-workflow coordination + build-twice
  sha256sum-match validation; G1 mutmut needs careful per-
  module baseline tuning; G2 hypothesis needs ≥ 5 well-
  designed property tests. These infra primitives benefit
  from shipping together with a thoughtful integration
  plan rather than rushed at cycle-end.

## [0.8.0] - 2026-05-05

**The OSS-native AI moat.** First minor release after the
v0.7.x cycle close (18 patch releases over ~12 days). Lands
the four AI-quality features that distinguish a Vanta-class
dashboard from a compliance-engineering tool: DFAH
determinism harness, Policy Reasoning Traces, MCP server,
and the plugin-contract scaffolding that makes a community
catalog ecosystem possible.

### Added

- **DFAH determinism harness (P0.1)** —
  `evidentia eval stub-smoke` CLI verb + `DFAHarness` library
  API per arXiv 2601.15322. Validates that AI-driven artifact
  generation is auditor-defensibly reproducible (same prompt
  + same model + same temperature → same output across N
  samples). New module `evidentia_ai.eval` with `harness.py`
  / `metrics.py` / `seeds.py` + result models
  (DeterminismResult, ReplayResult, EvalResult). CI-gateable
  via `--fail-on-determinism-rate-below 0.95` (per arXiv
  2601.15322 DFAH guidance). 4 new EventAction entries:
  `AI_EVAL_STARTED`, `AI_EVAL_DETERMINISM_VIOLATION`,
  `AI_EVAL_FAITHFULNESS_VIOLATION`, `AI_EVAL_COMPLETED`.
  Reserves the faithfulness-violation slot for the v0.8.1
  follow-up.
- **Policy Reasoning Traces (P0.2)** —
  `evidentia risk generate --emit-trace` flag +
  `RiskStatementGenerator.generate(emit_trace=True)` kwarg
  per arXiv 2509.23291. Decomposes AI-generated risk
  statements into ordered atomic claims + per-claim policy
  clause citations + confidence scores. New Pydantic models
  `TraceClaim` + `ReasoningTrace`. Optional
  `RiskStatement.reasoning_trace` field — backward
  compatible with pre-v0.8.0 payloads. OSCAL emit gains
  `risk_statements_with_traces` kwarg surfacing traces as
  Evidentia-namespaced back-matter resources with canonical
  JSON + SHA-256 + base64 (Sigstore-signable; tamper-
  evident). Trestle pydantic.v1 round-trip preserves the
  trace data. New EventAction `AI_RISK_TRACE_EMITTED`. v0.8.0
  ships a single-claim stub trace; v0.8.1 ships the
  substantive LLM-driven per-claim decomposition.
- **MCP server (P0.3)** — new `evidentia-mcp` workspace
  member exposing 4 read-only tools (`list_frameworks`,
  `get_control`, `gap_analyze`, `gap_diff`) over the canonical
  stdio transport. `evidentia mcp serve` runs the server;
  `evidentia mcp doctor` runs a 4-check health probe. Built
  on the official `mcp` Python SDK's FastMCP scaffolding;
  graceful CLI degradation when the `evidentia[mcp]` extra
  isn't installed. HTTP/SSE transports + CIMD richness
  defer to v0.8.1.
- **Plugin contract scaffolding (P0.4)** — four ABCs in
  `evidentia_core.plugins`:
  `AuthProvider` (Authorization-header authentication),
  `StorageBackend[T]` (Pydantic-record persistence with
  generic type parameter), `MarketplaceProvider` (OSCAL
  catalog provider with list/fetch separation), and
  `BaseSaaSCollector` (HTTP scaffolding for SaaS API
  collectors with `_auth_header()` hook). Three reference
  implementations (`LocalTokenAuthProvider`,
  `FilesystemStorageBackend`, `LocalDirectoryMarketplaceProvider`)
  + `discover_plugins()` helper using
  `importlib.metadata.entry_points(group='evidentia.plugins')`.
- **M-4 collector base-class refactor** — Vanta, Drata,
  BitSight, and SecurityScorecard collectors now inherit
  from `BaseSaaSCollector`. Per-collector scaffolding LOC
  drops ~60% (130→50 lines); 92 collector tests still pass.
  BitSight + SecurityScorecard override `_auth_header()` for
  HTTP Basic + `Token <key>` schemes respectively.
  Multi-inheritance with the SaaS\* base classes preserves
  existing `pytest.raises(VantaAuthError)` test semantics.
- **Prometheus `/metrics` endpoint (P1 G3)** —
  `GET /api/metrics` returns Prometheus 0.0.4 text-format
  exposition. New `evidentia_core.audit.metrics` stdlib-only
  counter aggregator taps the audit-event-firing path via a
  module-level dict + threading.Lock. Metrics:
  `evidentia_app_info{version=...}`, `evidentia_uptime_seconds`,
  `evidentia_audit_events_total{action=...}`,
  `evidentia_audit_events_failures_total`. Process-local;
  multi-process aggregation defers to v0.8.1.
- **`docs/evidence-integrity.md` (P1 G8)** — anti-tamper
  deployment guidance covering evidence-collection integrity
  + tamper-evident audit + emit pipeline + reproducibility +
  three deployment patterns (SaaS, air-gapped, federal SI) +
  verification commands operators wire into CI gates.

### Changed

- `EvidentiaLogger._emit` now records every audit event into
  the in-process Prometheus counter aggregator. Lazy import
  keeps logger.py free of the metrics module's threading
  primitives at import time.

### Fixed

- `DFAHarness.run` replay-equivalence check now compares
  against `DeterminismResult.modal_hash` (canonical
  determinism modal) rather than `outputs[0]` (potential
  outlier). Closes pre-release-review F-V08-CR-7 correctness
  finding.
- `evidentia_ai.eval.seeds` docstring now accurately
  describes whitespace-collapse + trailing-terminator-strip
  behavior. Closes pre-release-review F-V08-CR-6.
- `RiskStatementGenerator._attach_stub_trace` docstring
  carries auditor disclosure that the v0.8.0 stub
  `confidence=0.5` is a placeholder, not an LLM-introspected
  value. Closes pre-release-review F-V08-CR-9.

### Notes

- This is the first minor release after the v0.7.x cycle
  CLOSED 2026-05-05. The pre-release-review v4 Pre-tag run
  + Step 7 post-tag verification gate the ship.
- Five inline-fixes during pre-release-review Step 5.A
  (correctness + defense-in-depth doc clarifications); 12
  bucketed to v0.8.1 with documented rationale (F-V08-CR-1
  HIGH logger record_event level filter, F-V08-CR-2 HIGH
  metrics counter encapsulation, F-V08-CR-3/4 MEDIUM
  collector base + MCP private API, plus 9 LOW polish).
- `docs/security-review-v0.8.0.md` is the 5th canonical
  Pre-tag deliverable per pre-release-review v4 §G7.
- `docs/threat-model.md` extended with v0.8.0 attack-
  surface delta covering all 4 new public surfaces +
  inherited mitigations.

## [0.7.16] - 2026-05-05

**The v0.7.x cycle wrap — security bump + commit-msg hook variant
+ in-repo retrospective + post-ship release.yml hardening.**
Final v0.7.x release. v0.8.0 design phase opens immediately
post-ship.

### Added

- **`commit-msg` pre-commit hook variant** (`standing-rule-sweep-msg`
  in `.pre-commit-config.yaml`): scans the commit-message body for
  the canonical 21-pattern set. Closes the gap left by the v0.7.15
  P0.3 file-content-only hook — completes the dual-stage coverage
  (committed file content + commit message body). Same script
  (`scripts/standing_rule_sweep.sh`) handles both stages.
- **`docs/v0.7.15-shipped.md`**: in-repo retrospective for v0.7.15
  alongside the memory pointer. Captures the Tailwind 4 migration
  + SettingsPage refactor + standing-rule pre-commit shipment +
  the post-ship release.yml hardening incident.

### Fixed

- **PR #23 — python-dotenv 1.0.1 → 1.2.2** in
  `docker/requirements.txt`. Closes 2 Dependabot medium-severity
  alerts (#7 + #8) for CVE — symlink-following in
  `python-dotenv.set_key` allows arbitrary file overwrite via
  cross-device rename fallback (vulnerable < 1.2.2). The
  v0.7.14 P1.5 hash-pinned requirements.txt generation tooling
  picked this up automatically; first auto-bump from Dependabot
  on the new file.
- **`release.yml` publish-container Wait extension to all 6
  inter-package deps** (commit `fd36e78`; landed post-v0.7.15
  ship as ship-cycle hardening). Same fix as v0.7.14 P2.2 for
  `container-build.yml`. Closes the LAST PyPI propagation race
  surface in the release pipeline. The v0.7.15 first ship
  publish-container fire failed at this gap; recovery via
  `gh run rerun --failed`. v0.7.16 ship validates the fix.

### Changed

- **`.pre-commit-config.yaml`** doc comment paraphrased to remove
  the literal forbidden-token phrase that the v0.7.13-cycle
  9613e62 leak introduced. The file is no longer a self-reference
  exception; removed from `scripts/standing_rule_sweep.sh`'s
  SKIP_FILES list.
- **`scripts/standing_rule_sweep.sh`** docstring + SKIP_FILES
  updated to reflect the dual-stage coverage (commit + commit-msg).

### Notes

- **OpenSSF Silver tier `test_statement_coverage80` MET** as of
  v0.7.14 (Codecov dashboard 82.14%). The answer-sheet refresh
  in `~/.claude/plans/evidentia-badgeapp-silver-gold-answer-sheet.md`
  reflects v0.7.16 ship state for re-submission to bestpractices.dev
  if the form prompts for verification.
- **v0.7.x cycle CLOSED**: 17 releases over ~12 days
  (v0.7.0 → v0.7.16). 5 consecutive PROCEED-CLEAN
  /security-review verdicts (v0.7.11 + v0.7.12 + v0.7.13 +
  v0.7.14 + v0.7.15; v0.7.16 expected to make 6). Pin-trap
  fix validated 5 consecutive releases (will be 5 + 1 at
  v0.7.16). release.yml CHANGELOG auto-population validated
  4 consecutive releases. All 17 v0.7.x release bodies
  substantive.

## [0.7.15] - 2026-05-05

**The Tailwind 4 migration + SettingsPage refactor + pre-commit
standing-rule sweep release.** Final v0.7.x cycle close before
v0.8.0 design opens. Closes the v0.7.13 + v0.7.14 frontend
deferrals + the lesson-learned from the v0.7.13-cycle commit-
message leak. No new public surfaces.

### Added

- **`scripts/standing_rule_sweep.sh`** — pre-commit hook that
  runs the canonical 21-pattern keyword sweep on staged files.
  Closes the gap surfaced by the v0.7.13-cycle 9613e62 leak
  (sweep ran only at pre-push; staged content + commit
  messages weren't checked at commit time). Hook integrates
  via `.pre-commit-config.yaml` `standing-rule-sweep` local
  hook. Limitation documented inline: commit-message body is
  not scanned by this hook; the file-content sweep is the
  primary catch.
- **`@tailwindcss/vite`** + **`tw-animate-css`** as new dev
  dependencies (replace `tailwindcss-animate` + the v3
  PostCSS chain).
- **`<SettingsForm/>`** sub-component in `SettingsPage.tsx` —
  isolated form-state component keyed on
  `configQuery.data.source_path` so each new config-load
  triggers a remount with fresh state seeded by useState
  lazy initializers. React's canonical idiom for "initialize
  state from async data".

### Fixed

- **Tailwind 3 → 4 migration** (P0.1; closes v0.7.13 + v0.7.14
  deferral): full shadcn/ui new-york preset rewritten from
  `tailwind.config.ts` JS-config to CSS-first `@theme {}`
  blocks in `src/index.css`. PostCSS chain replaced with
  the first-class `@tailwindcss/vite` Vite plugin.
  `tailwindcss-animate@1.0.7` (last v3-era release; not
  v4-compatible) replaced with `tw-animate-css@1.4.0`
  (community fork; v4-native). Visual output verified
  unchanged (severity palette, dark-mode toggle, accordion
  animations all carry forward).
- **`react-hooks/set-state-in-effect` lint error** in
  `SettingsPage.tsx` (P0.2; closes v0.7.14 deferral): the
  v0.4.1 useEffect+setState pattern that copied
  `configQuery.data` into local form state replaced with a
  key-based remount of the new `<SettingsForm/>`
  sub-component. Lint rule promoted from `warn` (v0.7.14) →
  `error` (v0.7.15) so any future regression fails CI.

### Changed

- `tailwind.config.ts` (deleted) — config moved to CSS-first
  `@theme` block in `src/index.css`.
- `postcss.config.js` (deleted) — PostCSS chain replaced by
  `@tailwindcss/vite` plugin.
- `vite.config.ts` — added `@tailwindcss/vite` plugin.
- `src/index.css` — `@tailwind base/components/utilities`
  triple replaced with `@import "tailwindcss"` +
  `@import "tw-animate-css"`. All theme tokens (12 shadcn/ui
  colors + Evidentia severity palette + border radius +
  container width) declared as `--color-*` CSS custom
  properties under `@theme {}`. `@custom-variant dark`
  directive enables class-based dark-mode (Tailwind 4
  defaults to media-query without this).
- `eslint.config.js` — `react-hooks/set-state-in-effect`
  promoted to `error`; obsolete `tailwind.config.ts` override
  block removed.

### Notes

- **PR #21 backlog now FULLY ABSORBED** across the v0.7.x
  cycle: 13 frontend bumps total (v0.7.14 P0.2-P0.5: 7 bumps
  including TS 5→6 / ESLint 9→10 / plugin-react-hooks 5→7 /
  jsdom + minors; v0.7.15 P0.1: tailwind 3→4 + the
  tailwindcss-animate replacement). The v0.7.x line ships on
  the latest stable frontend toolchain.
- **Recurring Scorecard PinnedDependencies false-positive** on
  the Dockerfile pip install line continues. v0.8.0 G4
  closes structurally; v0.7.14's `docker/requirements.txt`
  preview is the foundation. Per-release dismissal continues
  per the runbook in `docs/dockerfile-pinning.md`.

## [0.7.14] - 2026-05-05

**The frontend modernization + Codecov P2.1 deep-dive + final
v0.7.x hygiene + v0.8.0 G4 foundation release.** No new public
surfaces — the work is supply-chain modernization, P3 carry-over
closures, internal observability fixes, and the hash-pinned
requirements.txt preview that v0.8.0 G4 reproducible-build
verification will switch the Dockerfile install to.

### Added

- **`docker/requirements.txt`** (~2200 lines; 80 packages with
  SHA256 hashes) generated via `pip-compile --generate-hashes`
  against `evidentia[gui]==0.7.13`. v0.7.14 P1.5 PREVIEW; the
  Dockerfile install line continues to use exact-version pinning.
  The full switch to `pip install --require-hashes` lands in
  v0.8.0 G4 alongside the reproducible-build verification work.
- **`scripts/bump_version.py --regenerate-requirements`** — new
  optional flag that calls pip-compile after the version-bump
  substitutions. Default OFF so routine bumps don't re-resolve
  the transitive closure.
- **`packages/evidentia-ui/eslint.config.js`** — ESLint 10
  flat-config (the legacy `.eslintrc.*` was missing entirely;
  pre-v0.7.14 the `npm run lint` step was effectively a no-op).
  Lints `src/**/*.{ts,tsx}` + `tests/**/*.{ts,tsx}` with
  typescript-eslint + react-hooks + react-refresh rule sets.
- **`packages/evidentia-ui/src/vite-env.d.ts`** — triple-slash
  reference to `vite/client` types so TypeScript 6's stricter
  side-effect-import resolution finds the `*.css` module
  declaration (without this, `import "@/index.css"` in main.tsx
  surfaces TS2882).
- **`DATABRICKS_EXTRA_LTS_RUNTIMES`** env var (Databricks
  collector) — operators on a newer LTS than what
  evidentia-collectors ships can supply additional version
  prefixes (comma-separated). v0.7.8 LOW × 9 item 6 closure.

### Fixed

- **container-build.yml smoke test propagation race** (P2.2):
  the existing Wait step polled only the `evidentia` umbrella
  package, but pip's resolution then failed on
  `evidentia-core<0.8.0,>=0.7.13` if evidentia-core hadn't
  propagated yet (surfaced on the v0.7.13 e32b742 PR #18 merge).
  Extended to poll all 6 inter-package deps (evidentia,
  evidentia-core, evidentia-ai, evidentia-collectors,
  evidentia-integrations, evidentia-api). Closes the same
  race that v0.7.6 P0.5 CI1 closed for the publish-container
  path.
- **Codecov 0% bug — attempt 1 of deeper P2.1 diagnosis**:
  removed the `flag_management.individual_flags[].paths` glob
  `["packages/*/src/"]` block from `codecov.yml`. The Codecov
  upload-state endpoint confirmed uploads land on their side
  but parse to 0 files; most likely cause is the glob filter
  not recursing deep enough into the new full-paths emitted
  by the v0.7.13 `source_pkgs` fix. If this attempt resolves,
  Codecov state will move from `error` to `complete` on
  post-push commits. If still broken, attempt 2 + escalation
  per §23.A.
- **Tableau Windows tempfile cleanup** (P1.2; v0.7.8 LOW × 9
  item 3 closure): refactored `publish_csv_datasource` from
  `tempfile.NamedTemporaryFile(delete=False)` + manual
  `unlink()` wrapped in `contextlib.suppress(OSError)` to
  `tempfile.TemporaryDirectory()` context manager. The
  directory cleanup at context exit reliably removes the file
  on both POSIX and Windows; if a handle is still open at
  exit time, `shutil.rmtree` retries (Python 3.12+ behavior).

### Changed

- **TypeScript 5 → 6** (P0.2): added `"ignoreDeprecations":
  "6.0"` to `tsconfig.json` to silence the `baseUrl` deprecation
  warning. Path-aliases will migrate to a `paths`-only setup
  in v0.7.15 / v0.8.0 when the broader TS6 cleanup cycle opens.
- **ESLint 9 → 10** (P0.3): bumped to flat-config (legacy
  `.eslintrc.*` removed in ESLint 10). NEW typescript-eslint
  ^8.59 dep replacing the deprecated separate
  @typescript-eslint/parser + plugin packages.
- **eslint-plugin-react-hooks 5 → 7** (P0.4): added
  `react-hooks/set-state-in-effect` rule to v7. SettingsPage.tsx
  uses this pattern for a config-load workflow that's
  intentional but needs refactoring in v0.7.15; rule is set
  to `warn` for v0.7.14.
- **eslint-plugin-react-refresh 0.4 → 0.5** (P0.4)
- **jsdom 25 → 29** + **postcss 8.4.47 → 8.5.14** + **@types/node
  22 → 25** (P0.5; minor bumps; no API breakage)
- **`docs/dockerfile-pinning.md`** updated with v0.7.14 P1.5
  preview-state section documenting what shipped + what stays
  deferred to v0.8.0 G4.

### Notes

- **Tailwind 3 → 4 deferred** to v0.7.15 / v0.8.0 P5 per the
  2-day time-box rule (§23.B). The migration requires switching
  from PostCSS chain to `@tailwindcss/vite` plugin + rewriting
  the full shadcn/ui preset config to CSS-first `@theme {}`
  block + replacing `tailwindcss-animate` (last v3-era release)
  with `tw-animate-css` (v4-compatible community fork).
  Estimated 1-2 days of careful work + visual validation;
  doesn't fit the v0.7.14 wrap-up cadence.

- **v0.7.8 LOW × 9 batch FULLY CLOSED** as of v0.7.14:
  - 5 closed in v0.7.13 (items 4 + 5 + 7 + 8 + duck-typing)
  - 1 already closed in v0.7.12 (logger contextlib.suppress)
  - 3 closed in v0.7.14 (items 1 + 3 + 6 — this release)

- **Recurring Scorecard PinnedDependencies false-positive**
  on the Dockerfile pip install line continues. v0.8.0 G4
  closes structurally; v0.7.14's `docker/requirements.txt`
  preview is the foundation. Per-release dismissal continues
  per the runbook in `docs/dockerfile-pinning.md`.

## [0.7.13] - 2026-05-04

**The dependency modernization + Codecov fix + P3 carry-over
closure release.** Wrap-up of the v0.7.x cycle before v0.8.0
opens. No new public surfaces — the work is supply-chain
modernization, internal-hygiene fixes, and release-process
ergonomics that prevent recurring gaps.

### Added

- **`docs/dockerfile-pinning.md`** documenting the exact-version
  pinning policy + recurring-Scorecard-alert dismissal runbook +
  roadmap to full hash-pinning (paired with v0.8.0 G4
  reproducible-build verification).
- **`scripts/extract_changelog_block.py`** + 21 self-tests
  covering every shipped v0.7.x CHANGELOG block — wired into
  `release.yml` so future releases auto-populate their GitHub
  Release body from the matching `[X.Y.Z]` block + canonical
  PEP 740 wheel-verify stanza. Closes the v0.7.5→v0.7.12
  stub-body gap structurally.
- **`tests/integration/test_oscal/test_uuid_in_two_locations.py`
  → `tests/unit/test_oscal/test_trestle_conformance.py`** v0.7.9
  M-9 closure: 2 new tests asserting Vendor UUID identity across
  `metadata.parties[].uuid` AND `back-matter.resources[].uuid`,
  with trestle-conformance round-trip + multi-vendor pairwise
  invariant.
- **Vanta + Drata `_is_high_risk` extended field shapes**
  (v0.7.9 L-2 closure): top-level `severity` / `tier` / `risk` /
  `riskRating` / `riskClass` field probes; nested `assessment` /
  `risk_summary` / `riskSummary` block probes; `SEVERE` matched
  alongside `HIGH` / `CRITICAL`. 2 new test cases (one per
  collector) covering all 7 extended shapes.
- **SIG BYO sparse-row debug logging** (v0.7.9 L-4 closure):
  `generate_from_byo_template` emits per-row `_log.debug(...)`
  on label mismatches, sparse rows, already-populated cells, and
  successful pre-fills. Operators ingesting partially-completed
  SIG templates can diagnose label drift via
  `evidentia --log-level debug`.

### Fixed

- **Codecov 0% on every commit since v0.7.10** (P0.3): root cause
  re-diagnosed against local `coverage.xml` — the v0.7.12 P0.7
  `relative_files = true` fix didn't help because Cobertura
  encodes file paths relative to whichever `<source>` root
  matches, and 6 source roots × filename collisions (every
  package has `__init__.py`, several have `app.py` etc.) made
  the XML fundamentally ambiguous. Switched to `source_pkgs` so
  the Cobertura output records full on-disk paths
  (`packages/evidentia-core/src/evidentia_core/...`) without
  per-source-root disambiguation. Codecov's path-resolver maps
  these directly to the GitHub repo tree.
- **Power BI `_row_value` None handling in lists** (v0.7.8 LOW
  item 5): `[None, "x", None]` was joining as `"None;x;None"`.
  Filtered Nones before join.
- **Power BI + Tableau Pydantic `.value` duck-typing collision**
  (v0.7.8 LOW items 7 + 8): the previous
  `hasattr(value, "value") and not isinstance(value, str|int|float)`
  matched ANY object with a `.value` field — including Pydantic
  models that happen to expose one. Tightened to
  `isinstance(value, Enum)` so only true Enum instances take
  the value-extraction branch.
- **Snowflake LOGIN_HISTORY datetime tz-cast** (v0.7.8 LOW
  item 4): naive `event_timestamp` values now force-cast to
  UTC + emit tz-aware ISO 8601 strings via the new
  `_to_utc_iso(value)` helper, ensuring audit-trail correlation
  works across operator infrastructure that mixes UTC + local-tz
  timestamps.

### Changed

- **`release.yml` GitHub Release body** now auto-populated from
  the matching `CHANGELOG.md` `[X.Y.Z]` block + PEP 740
  wheel-verify stanza template, via the new
  `Extract release body from CHANGELOG` step + `body_path:
  release-body.md` argument to softprops/action-gh-release. The
  publish-container append-step continues unchanged. Workflow
  fails fast (exit 1) if the extracted body is < 1500 bytes
  (a sanity gate against malformed CHANGELOG blocks shipping
  stub releases).
- **`docs/threat-model.md`** appended a v0.7.13 attack-surface
  delta sub-section documenting the no-new-surface state +
  carry-forward of v0.7.12 trust boundaries.
- **`docs/v0.8.0-plan.md`** documents M-4 collector base-class
  refactor as paired with the P0.4 plugin-contract scaffolding
  work. Acceptance criterion: `BaseSaaSCollector` ABC exists;
  v0.7.9 Vanta/Drata/BitSight/SecurityScorecard collectors
  inherit from it; per-collector LOC drops ≥ 25% on common
  scaffolding.
- **`docs/ROADMAP.md`** v0.7.12 promoted from NEXT to SHIPPED;
  v0.7.13 added as new NEXT section; v0.7.14 reserved for patches
  and remaining v0.7.13 deferrals.
- **`README.md`** v0.7.12 added to recent-releases section;
  CHANGELOG version-history range updated to v0.1.0–v0.7.12;
  forward-pointer simplified (v0.7.12-plan.md reference removed
  since v0.7.12 is shipped).

### Notes

- 3 of the 9 v0.7.8 LOW × 9 batch deferred to v0.7.14 with
  rationale: test-coverage gaps (item 1 — needs net-new tests),
  Tableau Windows tempfile cleanup (item 3 — current
  `suppress(OSError)` is acceptable; full fix is feature work),
  Databricks LTS hard-coded list (item 6 — env-var extensibility
  is feature work, paired better with v0.8.0 plugin contracts).
- 1 of the 9 was already closed in v0.7.12: contextlib.suppress
  on logger calls (4 collectors had the wrapping removed in
  v0.7.12 P3).

## [0.7.12] - 2026-05-04

**The cloud-WORM trifecta + GDPR Article 17 + FAIR Monte Carlo
release.** v0.7.12 carries the v0.7.11 P0 audit chain-of-
custody from operator-side-metadata-only to regulator-grade
hardware-WORM enforcement across S3 / Azure / GCS, closes the
v0.7.11 GDPR functional gap surfaced by Step-4 /security-review,
and adds the canonical Monte Carlo simulation form for FAIR risk
quantification (the v0.7.11 P1.5 G4 deterministic PERT-mean
shipped first, simulation here). Plus the v0.7.11 fresh-venv
install propagation foot-gun closure, Codecov 0% bug fix, and
CodeQL CRITICAL #92 (`py/partial-ssrf` in
`securityscorecard/collector.py`) closure.

### Added

- **3 cloud-WORM backends** with regulator-grade enforcement:
  `S3ObjectLockWORM` (`evidentia[worm-s3]` extra; boto3 + S3
  Object Lock), `AzureImmutableBlobWORM` (`evidentia[worm-azure]`;
  azure-storage-blob immutable policies), `GCSBucketLockWORM`
  (`evidentia[worm-gcs]`; google-cloud-storage Bucket Lock). All
  three implement the same `WORMBackend` ABC contract; switching
  clouds is a constructor swap. 53 new tests covering put / get /
  3-layer delete defense / extend_retention / legal_hold workflow
  / multi-tenant prefix isolation / GDPR purpose-limited records.
- **GDPR Article 17 `purge_immediately` flow**:
  `WORMBackend.purge_immediately(record_id, *, gdpr_request_ref,
  operator_id)` operator workflow. Pre-conditions enforced
  (GDPR-shaped record, no legal hold, populated audit fields).
  `transition_lifecycle()` gains `force_gdpr_purge: bool = False`
  parameter that scopes the override to GDPR records only. Closes
  the v0.7.11 functional gap surfaced by Step-4 /security-review.
  11 new tests covering the full workflow.
- **FAIR Monte Carlo simulation** (P1.5 G4.1):
  `evidentia risk quantify --method fair-mc --iterations N
  [--seed N] [--csv path]`. Stdlib-only Beta-PERT sampling (no
  numpy dep). `SimulationResult` Pydantic model with P10/P50/P90
  percentiles, mean, stddev, ASCII box-and-whisker, CSV export.
  Aggregate `generate_monte_carlo_report` sorted by P50
  descending. 24 new tests + 2 new CLI integration tests.
- **CodeQL custom sanitizer for SSC `portfolio_id`**:
  `_validate_portfolio_id_shape` allow-list (`^[A-Za-z0-9_-]
  {1,128}$`) applied at 3 layers (REST router early-fail with
  400; collector __init__ pre-construction reject;
  `_resolve_portfolio_id` defense-in-depth on API responses).
  Closes CodeQL CRITICAL #92 (`py/partial-ssrf`, CWE-918,
  CVSS 7.6). 29 new validation tests + 9 REST endpoint tests.
- **3 new operator runbooks**:
  - `docs/worm-backends.md` (~290 lines): S3 + Azure + GCS
    setup, IAM/auth, Compliance vs Governance modes,
    cross-cloud comparison, troubleshooting
  - `docs/fair-monte-carlo.md` (~205 lines): Beta-PERT
    methodology, iteration tuning, percentile interpretation,
    worked example
  - `docs/gdpr-purge-flow.md` (~260 lines): Article 17 rationale,
    operator 5-step workflow, cloud-specific considerations,
    legal-counsel-defensible audit-trail expectations
- **release-checklist.md Steps 5.5 + 9.5** — codifies the
  per-release doc-consistency sweep + release-notes audit
  practices (per Allen 2026-05-04 directive).
- **threat-model.md v0.7.12 attack-surface delta** — full STRIDE
  coverage for the 3 cloud-WORM backends, GDPR purge workflow,
  Monte Carlo, and SSC #92 closure.

### Fixed

- **Codecov 0% bug** (P0.7): `[tool.coverage.run]
  relative_files = true` in `pyproject.toml` + removed inverted
  `fixes:` mapping in `codecov.yml`. Coverage XML now emits
  literal repo-relative paths (`packages/evidentia-core/src/
  evidentia_core/foo.py`) which Codecov's path matcher resolves
  directly against the GitHub tree. Pre-fix: every commit
  registered `state: error` with `totals: {0,0,0,0.0}` despite
  v0.7.11 reporting 81.87% statement coverage internally.
- **PyPI inter-package pin propagation foot-gun** (P0.5):
  `scripts/bump_version.py` now tightens the LOWER bound of
  inter-package range pins to the current release version on
  every bump (during v0.7.12 ship: pins become `>=0.7.12,<0.8.0`
  not `>=0.7.0,<0.8.0`). Closes the v0.7.11 ship-time issue
  where `pip install evidentia==0.7.11` could resolve a cached
  `evidentia-core==0.7.10` from the loose pin during the PyPI
  propagation window. 13 new tests on `bump_pin_range`.

### Changed

- **v0.7.12 P3 carry-over batch (M-3 + cosmetic harmonization)**:
  Dropped over-defensive `contextlib.suppress(Exception)`
  wrapping on `_log.info` audit-logger calls in 4 collectors
  (vanta / drata / bitsight / securityscorecard). The audit
  logger should never raise; if it does, that's a real bug worth
  surfacing. Plus harmonized `Path(env).expanduser().resolve()`
  pattern across all 6 secure stores (vendor / model_risk /
  effective_challenge / metric / workflow / retention_metadata).
- **Doc consistency pass**: canonical 89 bundled catalogs
  applied across README / CHANGELOG / docs/positioning-and-
  value.md / docs/gui/* / docs/ide-setup.md / packages/
  evidentia-api/README.md (was inconsistently "82" / "88" / "77"
  in different places). README "Recent releases" refreshed with
  v0.7.9 / v0.7.10 / v0.7.11. ROADMAP.md "Last updated" line
  bumped to v0.7.11.

### Quality gates at this point in cycle

- 2074 tests passing (was 1929 at v0.7.11 ship; +145 new this
  cycle including 53 WORM-backend tests + 24 Monte Carlo +
  29 SSC validation + 9 REST SSRF + 13 bump_version + 11 GDPR
  + 6 CLI integration)
- mypy --strict 0/0 across 188 source files (was 184)
- ruff clean
- Standing-rule keyword sweep clean across all 12 v0.7.12
  commits

### v0.7.12 carry-overs (deferred to v0.7.13 or v0.8.0)

- Remaining P3 deferrals (M-4 base-class refactor / M-7 sheet-
  name overflow / M-8 hard-coded sheet name / M-9 OSCAL UUID
  trestle-conformance check / L-2 / L-4 / L-5 / L-8 + 9 v0.7.8
  LOWs)
- CodeQL custom sanitizer pack (deferred to v0.8.0; v0.7.12
  used inline regex validation + per-alert dismissal pattern)

## [0.7.11] - 2026-05-04

**The audit chain-of-custody + governance-trio + Open FAIR ship.**
Brings retention metadata + WORM (Write-Once-Read-Many) backend
abstraction, the third governance primitive (KRI/KPI/KGI metrics),
the fourth (Open FAIR risk quantification), the fifth (process-as-
code workflows), and a substantial deferral roll-up. First v0.7.x
release in this cycle to ship with **zero security findings** —
PROCEED-CLEAN at the Phase final pre-release-review.

Per the v0.7.11 plan, concrete cloud-WORM backends (S3 Object
Lock + Azure Immutable Blob + GCS Bucket Lock) + FAIR Monte Carlo
simulation + remaining ~12 deferrals are deferred to v0.7.12.

### Added

- **`evidentia retention` — audit chain-of-custody primitives**
  (v0.7.11 P0). Brings retention metadata + WORM (Write-Once-Read-
  Many) backend abstraction to Evidentia so collected evidence
  can carry per-record retention policies aligned with US/EU
  regulatory record-retention regimes (SEC Rule 17a-4 / FINRA 3110
  / IRS 1.6001-1 / Sarbanes-Oxley §404 / HIPAA / GLBA / PCI DSS
  10.7 / OCC 2011-12 / SR 11-7 model risk / GDPR purpose-limited).

  New module `evidentia_core.retention`:
  - `RetentionClassification` enum (10 regulator-aligned classes)
  - `RetentionPolicy` reusable policy template
  - `RetentionMetadata` per-record schema with auto-populated
    `lock_until` from `created_at + retention_period_days`
  - `RetentionLifecycleStage` enum (active / preserved / expired
    / purged) with state-machine transitions
  - `is_locked()` predicate (legal-hold-aware)
  - `transition_lifecycle()` enforces legal transitions; raises
    `RetentionTransitionError` on illegal moves (skipping ahead,
    transitioning while locked, transitioning out of PURGED,
    transitioning to EXPIRED while under legal hold)
  - `default_retention_days()` per-classification regulator
    defaults
  - `generate_retention_report()` deterministic Markdown audit
    report with executive summary + per-classification table +
    purge-eligible list + legal-hold list

  WORM backend abstraction:
  - `WORMBackend` ABC defining the put / get / get_metadata /
    delete / extend_retention contract
  - `LocalFilesystemWORM` reference implementation with
    application-level WORM enforcement (no hardware-level WORM —
    suitable for dev/test only). Concrete `S3ObjectLockWORM`,
    `AzureImmutableBlobWORM`, `GCSBucketLockWORM` deferred to
    v0.7.12 with their respective extras
  - `WORMBackendError` raised on contract violations: double-put,
    delete inside retention window, delete under legal hold,
    delete on non-EXPIRED records, retention-shortening attempts

  CLI: `evidentia retention {set, list, show, extend, transition,
  delete, report}`. JSON-file persistence
  (`evidentia_core.retention_metadata_store`) follows the
  harmonized v0.7.11 store pattern (UUID-shape gate +
  `validate_within` + atomic `os.replace`). Brings the secure-store
  pattern to a 6-store harmonization. 72 new tests (55 unit + 17
  CLI integration).

- **`evidentia governance workflow` — process-as-code governance
  workflows** (v0.7.11 P1.5 G5). Closes the v0.7.11 P1.5
  governance trio (G3 KRI/KPI/KGI + G4 Open FAIR + G5 workflows).
  Operators declare governance processes in YAML — change-approval,
  quarterly-review, validation-cycle, etc. — then execute + track
  via the CLI. New module `evidentia_core.governance.workflows`
  ships:
  - `WorkflowStepStatus` enum (5 states: pending / in_progress /
    approved / rejected / skipped)
  - `WorkflowStatus` enum (5 states: draft / in_progress /
    approved / rejected / canceled)
  - `WorkflowStepEvent` schema (timestamped state-transition with
    actor + optional note)
  - `WorkflowStep` schema (name + required_role + sla_days +
    history)
  - `Workflow` schema (name + subject + initiator + steps)
  - `current_step_index()` finds the active step
  - `evaluate_workflow()` derives overall status from step states
    (any rejected → REJECTED; all approved/skipped → APPROVED;
    otherwise IN_PROGRESS or DRAFT)
  - `advance_workflow_step()` enforces ordered execution + auto-
    promotes the next step to IN_PROGRESS on forward transitions;
    raises `WorkflowAdvanceError` on rule violation
  - `generate_workflow_log()` deterministic Markdown audit-log
    with rejection-callout + per-step status table + per-step
    event narrative
  - `evidentia_core.workflow_store` JSON-file persistence
    following the harmonized v0.7.11 store pattern
  CLI: `evidentia governance workflow {run,advance,status,list,
  log,delete}`. 42 new tests (28 unit + 14 CLI integration).
- **`evidentia risk quantify --method open-fair` — Open FAIR risk
  quantification** (v0.7.11 P1.5 G4). Implements the Open Group's
  Open FAIR (Factor Analysis of Information Risk) taxonomy for
  dollarized risk quantification (per the Open Group's Open Risk
  Taxonomy Standard + ISO/IEC 27005 Annex E). New module
  `evidentia_core.risk_quant.open_fair` ships:
  - `OpenFAIRScenario` Pydantic schema with TEF + Vulnerability
    + Primary Loss + Secondary Loss factors. Each factor accepts
    either a scalar OR a `PERTRange` (low / most-likely / high).
  - `PERTRange` 3-point estimate with `low <= most_likely <= high`
    invariant + Beta-PERT mean formula
    `E[X] = (low + 4*most_likely + high) / 6`
  - `compute_lef()` (LEF = TEF × Vulnerability)
  - `compute_loss_magnitude()` (LM = PrimaryLoss + SecondaryLoss)
  - `compute_ale()` (ALE = LEF × LM, the Annualized Loss Expectancy)
  - `categorize_risk()` mapping ALE to FAIR risk bands (severe /
    high / significant / moderate / low)
  - `generate_risk_quantification_report()` deterministic Markdown
    report with executive summary (total ALE + category
    distribution) + per-scenario detail (LEF + LM breakdown +
    each factor's resolved-mean) sorted by ALE descending
  CLI: `evidentia risk quantify --method open-fair --scenarios
  <yaml/json>` reads scenarios from disk + writes the Markdown
  report (stdout or `--output`). Full Monte Carlo simulation is
  deferred to v0.7.12; v0.7.11 ships the deterministic
  PERT-mean expected-value form. 30 new tests (23 unit + 7 CLI).

- **`evidentia governance metrics` — KRI / KPI / KGI metric
  primitives** (v0.7.11 P1.5 G3). Brings the third governance
  primitive into the v0.7.10 governance overlay. New module
  `evidentia_core.governance.metrics` ships:
  - `MetricKind` enum (kri / kpi / kgi) per IIA + COSO ERM
  - `MetricDirection` enum (higher_is_worse / higher_is_better)
  - `MetricStatus` enum (comfortable / watch / breach / no_data)
  - `Metric` Pydantic schema with name + description + kind +
    direction + unit + optional owner_email + optional warning
    + critical thresholds + observation history + notes
  - `MetricObservation` schema (date + value + optional note)
  - `evaluate_metric()` deterministic threshold-evaluation
  - `generate_metrics_report()` deterministic Markdown dashboard
    with executive summary + BREACH-state warning callout +
    per-kind tables + status counts
  - `evidentia_core.metric_store` JSON-file persistence (mirrors
    the v0.7.11-harmonized `validate_within` belt-and-suspenders
    pattern across all 4 stores: vendor_store + model_risk_store
    + effective_challenge_store + metric_store)
  CLI: `evidentia governance metrics {add,list,show,edit,delete,
  observe,report}` with full `--json` machine-readable mode +
  filterable list. 42 new tests cover schema validation +
  evaluate_metric across all 4 status branches + report
  rendering + store CRUD + 14 CLI integration tests.

### Fixed

- **F-V10-S2 closure** (v0.7.11 P3): `evidentia model-risk model
  edit --editor` and `evidentia tprm vendor edit --editor` no
  longer launch arbitrary `$EDITOR` binaries. New helper
  `evidentia.cli._editor.resolve_editor_or_exit` does
  `shutil.which` resolution, parses `$EDITOR` via `shlex.split`
  (handles patterns like `EDITOR='code -w'`), and applies a
  default allowlist of common editors (vi/vim/nvim/nano/emacs/
  micro/pico/code/subl/atom/gedit/kate/notepad). Operators with
  non-standard editors set `EVIDENTIA_EDITOR_ALLOW_ANY=1` to opt
  out. 13 new tests cover the helper across happy-path resolution,
  argv splitting, opt-out semantics, and 5 error paths
  (empty / not-on-PATH / not-allowlisted / unbalanced-quotes /
  custom-allowlist). Closes the v0.7.10 LOW-severity CWE-78 risk
  amplifier finding (F-V10-S2) AND the parallel surface that has
  shipped in the v0.7.9 TPRM CLI since v0.7.9 P0.1.3.

### Changed

- **`validate_within` harmonization across all 3 JSON-file stores**
  (v0.7.11 P3, Step 4 forward-look from v0.7.10 security review).
  The v0.7.10 P1.5 G2 `effective_challenge_store` shipped with
  belt-and-suspenders `validate_within(candidate, store_dir)` on
  every CRUD operation; the older v0.7.9 `vendor_store` and
  v0.7.10 P0.6.1 `model_risk_store` previously relied on UUID-shape
  gate alone for `save_*` paths. This release adds the same
  defense-in-depth check to `save_vendor` and `save_model` so all
  three stores follow identical secure patterns. No behavioral
  change for valid UUIDs; future shape-gate relaxations (e.g.,
  ULID acceptance) won't silently disable the second barrier.
- **v0.7.9 deferral closures (P3 second batch)**:
  - **L-1**: REST collector endpoints (vanta + drata + bitsight
    + securityscorecard + okta + servicenow) replace silent
    `int(body.get("max_x") or 2000)` coercion with explicit type +
    range validation matching the CLI's `min=1, max=100_000` Typer
    gate. Bad input now returns 400 with a clear message instead
    of silently defaulting to 2000.
  - **L-6**: SecurityScorecard CLI verb docstring rewritten with
    PEP-257 single-line summary.
  - **M-5**: BitSight cross-host pagination break + scheme-
    downgrade pagination break now emit structured warning events
    (`COLLECT_ABORTED` action with `reason` evidentia field). The
    previously-silent break is now observable in audit logs.
  - **M-6**: SecurityScorecard `_resolve_portfolio_id` emits a
    structured warning when auto-selecting from multiple
    portfolios so operators know the choice was non-deterministic.



## [0.7.10] - 2026-05-04

**The financial-services Model Risk Management + governance ship.**
Brings Evidentia into alignment with the Model Risk Management
regulatory stack (SR 11-7 / SR 26-02 / OCC Bulletin 2011-12 / OCC
Bulletin 2026-13a) and the IIA Three Lines Model 2020 governance
framework. Introduces the `evidentia model-risk` + `evidentia
governance` top-level capability modules; ships 6 new bundled
financial-sector regulatory catalogs (5 FFIEC IT Handbook booklets
+ FFIEC Cybersecurity Assessment Tool + OCC Bulletin 2026-13a /
FRB SR 26-02 model-risk supersession) on top of the v0.7.10 P1
first slice (FFIEC Outsourcing booklet); closes the last remaining
**OpenSSF Best Practices Silver-tier MUST** (`test_statement_
coverage80`) by publishing 81.87% statement coverage to Codecov;
closes 4 of the 17 v0.7.9-deferred MEDIUM/LOW findings (M-1 / M-2 /
L-3 / L-7); and ships comprehensive walkthrough docs covering both
modules. **All 7 OpenSSF Silver MUST criteria are now Met** —
Allen files the Silver application form post-tag.

Per the v0.7.10 plan, P3 follow-up (13 remaining v0.7.9 deferrals
+ 9 v0.7.8 LOWs) is deferred to v0.7.11 with documented rationale
per finding (none are correctness defects or active exploit paths).

### Added

- **Model Risk Management Pydantic schemas** (v0.7.10 P0.6.1
  first slice). New module
  `evidentia_core.models.model_risk` introducing `ModelInventory`
  + `ModelInput` + `ModelOutput` + `ValidationFinding` Pydantic
  models plus 5 supporting enums (`Methodology` / `Provenance` /
  `Tier` / `ValidationStatus` / `ValidationSeverity`) per SR 11-7
  / OCC Bulletin 2011-12 (historical) and SR 26-02 / OCC Bulletin
  2026-13a (April 2026 active guidance). Validation:
  `@model_validator(mode='after')` enforces the vendor-or-internal
  cross-link contract — vendor-provenance models MUST set
  `vendor_id` (cross-links to v0.7.9 TPRM `Vendor.id`); internal-
  provenance models MUST NOT set it. Auto-cadence helper
  `compute_next_validation_due()` maps Tier 1 → annual / Tier 2 →
  biennial / Tier 3 → triennial with leap-year-clamp month
  arithmetic mirroring v0.7.9 P0.1 `Vendor.compute_next_review_due`.
  `EvidenceRef` is reused from the v0.7.9 TPRM module so the same
  artifact_id-or-file_path two-mode contract applies. 22 unit
  tests covering enum coverage / sub-model construction /
  validator firing / cadence math / leap-year clamps / Pydantic
  extra-forbid sanity.
- **`evidentia_core.model_risk_store` JSON-file persistence**
  (v0.7.10 P0.6.1 first slice). One JSON file per ModelInventory
  record under platformdirs-backed user-dir; `EVIDENTIA_MODEL_STORE_DIR`
  env-var override; UUID-shape ID validation rejecting path-
  traversal; atomic `os.replace(tmp, out_path)` save semantics.
  CRUD primitives: `save_model` / `load_model_by_id` /
  `list_models` (sorted by Tier 1 → Tier 3 then name) /
  `delete_model`. 18 unit tests covering store-dir resolution
  precedence / ID-shape gate / save+load round-trip / atomic-tmp
  cleanup / validation-finding preservation / list sort order.
- **`evidentia model-risk model` CLI** (v0.7.10 P0.6 second
  slice). 5 verbs mirroring the v0.7.9 TPRM CLI pattern:
  `add` / `list` / `show` / `edit` / `delete`. Hybrid input model
  on `add` — atomic per-field flags (`--name` / `--purpose` /
  `--methodology` / `--vendor-or-internal` / `--tier` / `--owner`
  / `--last-validation-date` / `--next-validation-due` /
  `--vendor-id` / `--retirement-plan` / `--notes`) for the common
  case + `--from-yaml <path>` for full record including inputs /
  outputs / validation_findings. `edit` supports per-field flags
  + `--from-yaml` (full replace) + `--editor` (open YAML in
  `$EDITOR` for in-place edit). `list` filters by `--tier` /
  `--methodology` / `--vendor-or-internal` and ships a `--json`
  bare-array machine-readable mode. `show` / `delete` accept
  UUIDs only with strict shape validation. Auto-recompute of
  `next_validation_due` from `tier` + `last_validation_date`
  honors operator overrides via `--next-validation-due`. 23 CLI
  integration tests covering every verb + atomic + YAML +
  validation contract.
- **Financial-sector overlay catalogs (full P1 batch — 7 new
  bundled Tier A catalogs)** (v0.7.10 P1). All 7 catalogs that
  the v0.7.10 plan called for now ship with Evidentia. Total
  bundled catalogs: 82 → 89 (matches plan target). Tier A: 37 → 44.
  - **`ffiec-outsourcing`** — FFIEC IT Examination Handbook
    Outsourcing Technology Services booklet (June 2004 + 2008/
    2010 supplements; 30 controls, 7 categories).
  - **`ffiec-audit`** — FFIEC IT Examination Handbook Audit
    booklet (April 2012; 31 controls, 7 categories).
  - **`ffiec-management`** — FFIEC IT Examination Handbook
    Management booklet (November 2015; 25 controls, 7 categories).
  - **`ffiec-operations`** — FFIEC IT Examination Handbook
    Operations booklet (July 2004; 27 controls, 8 categories).
  - **`ffiec-information-security`** — FFIEC IT Examination
    Handbook Information Security booklet (September 2016; 41
    controls, 10 categories).
  - **`ffiec-cat`** — FFIEC Cybersecurity Assessment Tool (2017
    representative subset; 32 controls, 5 domains spanning
    Baseline / Evolving / Intermediate / Advanced maturity tiers).
  - **`occ-sr-26-02`** — OCC Bulletin 2026-13a / FRB SR 26-02
    Supervisory Guidance on Model Risk Management (April 17, 2026
    supersession of OCC 2011-12 / SR 11-7; 35 controls, 9
    categories, includes the explicit GenAI-out-of-scope narrative
    that motivates Evidentia's GenerationContext + AI-feature-
    linkage positioning).
  All catalogs are public domain (US federal inter-agency
  examination guidance per 17 USC §105). Authoring infrastructure
  ships under `scripts/catalogs/gen_ffiec.py` + `scripts/catalogs/
  gen_occ_sr.py`. Tests via `evidentia_core.catalogs.loader`
  exercise every bundled catalog automatically; 1730 tests pass
  total.
- **v0.7.9-deferred-finding closures** (v0.7.10 P3 first batch).
  Closes 4 of the 17 MEDIUM/LOW findings deferred from v0.7.9
  with explicit ship-velocity rationale:
  - **M-1** Whitespace-only token validation across all 4
    vendor-risk SaaS collectors (Vanta + Drata + BitSight +
    SecurityScorecard). Pre-fix `not "  "` is `False` so a
    whitespace-only env var bypassed the auth check, leading to
    silent `Authorization: Bearer    ` headers + opaque 401s on
    first request. Post-fix: `api_token.strip() or None` runs
    pre-check; whitespace tokens raise the typed *AuthError
    immediately with a clear message.
  - **M-2** `int(rating)` → `round(rating)` for BitSight ratings
    + `int(score)` → `round(score)` for SecurityScorecard scores.
    Pre-fix a float rating of 749.6 truncated to 749 and
    silently slipped under the 750 low-rating threshold;
    post-fix it rounds to 750 and triggers the finding.
  - **L-3** `_EXCEL_SHEET_BAD_CHARS` adds tilde (~) for defense
    against legacy Excel-on-Mac workbook-name conflict quirks
    (OOXML doesn't reserve tilde but defensive strip is cheaper
    than debugging an auditor's "Excel doesn't open this" report).
  - **L-7** Re-export `BLIND_SPOTS` + `COLLECTOR_ID` at the
    package level for all 4 vendor-risk SaaS collectors. Callers
    can now do `from evidentia_collectors.vanta import
    BLIND_SPOTS` instead of reaching into the module path.
  9 new tests (token-validation rejection × 4 collectors +
  re-export verification × 4 + BitSight rating-rounding edge
  case).
- **Codecov + statement-coverage80 closure** (v0.7.10 P2). Closes
  the **last remaining OpenSSF Best Practices Silver-tier MUST**
  (`test_statement_coverage80`) — Evidentia now publishes
  statement coverage to Codecov, an independent
  test-coverage service. Initial measurement: **81.87% statement
  coverage** across the in-scope Python source tree (1714 tests
  passing). Workflow: `tests` job on `ubuntu-latest` runs `pytest
  --cov --cov-report=xml` and uploads to Codecov via SHA-pinned
  `codecov/codecov-action@v6.0.0`. `codecov.yml` locks the
  project gate at 80% with a 1% PR-coverage-drop threshold.
  Coverage scope (`[tool.coverage.run]` in pyproject.toml) omits
  display-layer CLI wrappers (`evidentia/cli/{gap,risk,oscal,
  explain,integrations,init,collect}.py`) under the
  library-tested-elsewhere principle, plus environmental-
  dependency modules (`evidentia_api/cli.py`,
  `evidentia_core/oscal/{signing,sigstore}.py` — the latter two
  require Sigstore keyless OIDC env not available in pytest CI).
  CLI verbs introduced fresh in v0.7.9 P0.1 (TPRM) + v0.7.10 P0.6
  (model-risk) + v0.7.10 P1.5 (governance) are kept under coverage
  with their own integration test suites. README badge live.
  `docs/openssf-best-practices-badge.md` updated to reflect Silver
  as ready-to-file.
- **`docs/financial-sector-overlay.md` narrative composition**
  (v0.7.10 P4). Ties the v0.7.9 TPRM + v0.7.10 Model Risk +
  v0.7.10 Governance modules into one coherent financial-services
  regulatory overlay story. Maps the regulatory stack (OCC + FRB
  + FDIC + NCUA + FFIEC + Shared Assessments + IIA Three Lines
  Model + SR 11-7 + SR 26-02) to Evidentia's capability surface,
  walks an end-to-end 8-step example showing vendor + model +
  3LOD + effective-challenge + AI-linkage + OSCAL emit composition
  for a regional bank ML-driven credit-scoring deployment, and
  positions Evidentia as the SR-replacement-grade audit-evidence
  framework for the SR 26-02 / OCC 2026-13a GenAI-exclusion
  regulator-vacuum gap.
- **`docs/model-risk.md` comprehensive walkthrough** (v0.7.10
  P4). Full module-walk: regulatory rationale (SR 11-7 / SR 26-02
  / OCC 2011-12 / OCC 2026-13a + the GenAI-exclusion vacuum),
  module surface (CLI + REST + governance siblings), data model
  (ModelInventory + sub-models + vendor-or-internal contract +
  auto-cadence), quick-start sequence (add/list/doc/validation
  report), AI-feature linkage usage example, Three Lines of
  Defense workflow, Effective Challenge log workflow, OSS
  license + data sovereignty notes, cross-references.
- **`evidentia governance challenge` — Effective Challenge log**
  (v0.7.10 P1.5 G2). New `EffectiveChallenge` Pydantic schema +
  `ChallengeOutcome` enum (accepted/rejected/modify/pending) +
  `evidentia_core.effective_challenge_store` JSON-file persistence
  module mirroring the v0.7.10 P0.6.1 model_risk_store pattern.
  Fields capture the SR 11-7 §III.D + SR 26-02 effective-challenge
  documentation requirements: subject_model_id (cross-link to
  ModelInventory.id), challenger_email + challenger_role
  (substantiates independence), challenge_date, challenge_topic,
  challenge_substance, optional response, outcome + rationale,
  optional resolved_at. CLI: `evidentia governance challenge add`
  (atomic per-field flags), `... list` (filter by
  `--subject-model-id` / `--outcome` + `--json` bare-array mode),
  `... show <id>` (formatted text + `--json` mode). Records
  sorted newest-first by `challenge_date`. Atomic
  `os.replace(tmp, out_path)` save semantics. `EVIDENTIA_CHALLENGE_STORE_DIR`
  env-var override. UUID-shape ID validation rejects path-
  traversal. 28 new tests covering enum coverage / schema
  construction (minimal + with-outcome) / extra-fields rejection
  / store-dir resolution precedence / save+load round-trip /
  atomic-tmp cleanup / updated_at refresh / unknown-id None /
  invalid-id-shape raise / list sort order / delete True/False/
  invalid + 9 CLI verb tests.
- **`evidentia governance lines-report` — Three Lines of Defense
  capability** (v0.7.10 P1.5 G1). New foundation module
  `evidentia_core.governance` ships `LineOfDefense` enum
  (first/second/third per IIA Three Lines Model 2020 revision),
  `Owner` Pydantic model (email + line_of_defense + optional
  team/title), and `generate_lines_report()` deterministic
  Markdown report generator. CLI: `evidentia governance
  lines-report --classifications <yaml> [--output <path>]
  [--force]` reads a YAML overlay listing classified owners and
  produces a 4-section report — executive summary with
  per-line counts/percentages, **3LOD crossover warning callout**
  (any email classified across multiple lines is flagged as a
  regulator-noted anti-pattern; FFIEC + OCC + FRB expect strict
  separation between 1st-line execution / 2nd-line oversight /
  3rd-line audit assurance), per-line owner listing with
  team+title metadata, and per-team breakdown showing which lines
  each team participates in. Empty-input case renders a minimal
  valid report. 23 new tests covering enum coverage / Owner
  validation contract / report distribution math / crossover
  detection / per-line empty-state handling / team breakdown
  / determinism / CLI YAML loading + invalid-yaml + invalid-line
  + scalar-rejection + empty-file + crossover-in-CLI.
- **`evidentia model-risk doc generate` + `validation-report
  generate`** (v0.7.10 P0.6.2 + P0.6.3). New CLI verbs +
  REST endpoints (`GET /api/model-risk/models/{id}/documentation`
  + `GET /api/model-risk/models/{id}/validation-report`) producing
  SR 11-7 / SR 26-02 / OCC Bulletin 2011-12 / OCC Bulletin
  2026-13a-aligned model documentation + validation cycle reports
  from a `ModelInventory` record. Output is plain Markdown —
  diff-able, version-controllable, and consumable by every common
  auditor toolchain (Word via pandoc, PDF via pandoc, HTML, plain
  text). Both generators are deterministic — same input produces
  the same output character-for-character. Doc generator covers 9
  numbered sections (identification, purpose, methodology, inputs,
  outputs, assumptions/limitations, validation history, monitoring/
  retirement, audit trail) per SR 11-7 §III.B framework. Validation
  report includes executive summary with HIGH-open warning callout,
  finding-disposition counts (severity × status × total), detailed
  findings table, per-finding remediation narrative, and tier-driven
  cadence context. CLI surfaces `--output <path>` + `--force` flags
  with stdout default; REST endpoints return `Content-Type:
  text/plain; charset=utf-8` so the Markdown body lands raw. New
  `evidentia_core.model_risk` public module: `generate_model_
  documentation` + `generate_validation_report`. 22 new tests
  (11 unit + 4 CLI + 4 REST + 3 disposition/warning logic).
- **`RiskStatement.model_inventory_ref` AI-feature linkage**
  (v0.7.10 P0.6.4). New optional UUID field on
  `evidentia_core.models.risk.RiskStatement` pointing to a
  `evidentia_core.models.model_risk.ModelInventory.id`. Wired
  through the AI generator: `RiskStatementGenerator` accepts a
  new `model_inventory_id: str | None = None` constructor
  parameter; when set, `_enrich()` propagates the linkage onto
  every produced RiskStatement. Closes the SR 11-7 / SR 26-02 /
  OCC Bulletin 2011-12 / OCC Bulletin 2026-13a audit-traceability
  loop — federally-regulated model-risk-management programs can
  now trace back from a generated risk statement to the model
  inventory entry that documents its tier classification,
  validation history, and approval chain. Backward-compatible
  (default None preserves all pre-v0.7.10 behaviour). 6 new tests
  covering field optionality, JSON round-trip, backward-compat
  deserialization, and generator-path propagation.
- **`/api/model-risk/models` REST CRUD** (v0.7.10 P0.6 third
  slice). 6 endpoints mirroring the v0.7.9 P0.1.4 TPRM router
  pattern: `GET /api/model-risk/models` (list with skip/limit
  pagination + tier/methodology/vendor_or_internal filters),
  `POST /api/model-risk/models` (create; server fills id /
  created_at / updated_at / evidentia_version),
  `GET /api/model-risk/models/{id}` (single fetch),
  `PUT /api/model-risk/models/{id}` (full-replace; preserves
  id + created_at; auto-recomputes next_validation_due if
  anchor changed and operator did not override),
  `DELETE /api/model-risk/models/{id}` (204 no-body),
  `GET /api/model-risk/models/{id}/next-validation-due` (cadence
  preview without persisting). Error normalization follows the
  v0.7.8 F-V08-DAST-3 fix (manual HTTPException uses 400 / 404
  with `{detail: string}` shape; Pydantic 422s preserve
  array-shape detail). Path-traversal-shape IDs normalize to 404
  to match the not-found case. 24 TestClient integration tests.

## [0.7.9] - 2026-05-04

**The financial-services TPRM ship.** Brings Evidentia into the
regulated third-party-risk-management compliance domain via the
new `evidentia tprm` top-level capability module — vendor inventory
CRUD, due-diligence questionnaire generation + ingestion (5
formats incl. SIG BYO + caiq-full), concentration-risk reporting
across 6 dimensions, OSCAL TPRM emit, and 4 vendor-risk SaaS
collectors (Vanta + Drata + BitSight + SecurityScorecard). Plus
the v0.7.8 Step 5.A carry-over batch (4 MEDIUM findings closed),
defense-in-depth security headers middleware (closes v0.7.8
F-V08-DAST-2 LOW), and PR #18 actions-bump workflow fix.

Per the v0.7.9 plan §19 final-scope-narrowing decision, the
TPRM module ships **complete** (P0.1 → P0.5 finished); v0.7.10
will be the "Federal compliance + Model Risk" follow-on (P0.6
Model Risk overlay + P1 7 new bundled catalogs + P1.5 G1+G2
Three Lines of Defense + Effective Challenge governance
primitives), and v0.7.11 the "Audit chain-of-custody" follow-on
(P2 retention metadata + WORM backends + P1.5 G3+G4+G5 KRI/KPI/
KGI + Open FAIR + process-as-code).

### Fixed

- **v0.7.8 Step 5.A carry-over batch** — 4 MEDIUM findings closed +
  PR #18 actions-bump fix. Per the original v0.7.9 plan §"Carry-
  over from v0.7.8 Step 5.A".
  - **F-V08-CR-MEDIUM Snowflake count separation**: split the
    `_policy_inventory_findings` sub-check's coverage tracking
    into TWO `CoverageCount` entries (one per evidence source —
    `snowflake-masking-policy` + `snowflake-row-access-policy`)
    rather than mixing the two source counts under a single
    `snowflake-policy` bucket. Manifest reflects distinct coverage
    per evidence source. Orchestration loop normalizes both
    single-CoverageCount and list-of-CoverageCount returns from
    sub-checks.
  - **F-V08-CR-MEDIUM Snowflake quoted-identifier hardening**: new
    `_quote_snowflake_identifier()` static helper that escapes
    literal `"` per Snowflake's documented convention (double-up
    the quote — `my"db` → `"my""db"`). Replaces the unescaped
    f-string `f'"{db}".INFORMATION_SCHEMA.MASKING_POLICIES'`
    constructs in both masking + row-access query paths. Defensive
    hardening — Snowflake's published convention disallows `"` in
    identifiers, but operator-controlled inputs in third-party-
    managed accounts make the escape worth the one-line cost.
    4 new unit tests covering simple / single-quote / multi-quote
    / alphanumeric-passthrough cases.
  - **F-V08-CR-MEDIUM Databricks PermissionDenied typed catch**:
    replaced the `if "permission" in str(e).lower()` message-string
    heuristic in `_pat_inventory_findings` with a typed catch on
    `databricks.sdk.errors.PermissionDenied` +
    `databricks.sdk.errors.Unauthenticated`. Falls back to the
    message-string heuristic only when the typed-error module is
    unavailable (older databricks-sdk < 0.20). Stable across SDK
    upgrades; no longer mis-classifies localized error messages.
  - **F-V08-CR-MEDIUM Power BI 1MB byte-cap guard**: `push_rows()`
    now bisects batches whose serialized JSON exceeds Power BI's
    documented 1 MB request-body limit (using a 950 KB headroom
    threshold for the JSON envelope + multibyte expansion). Wide-
    schema customers (50+ string columns × 10K rows ≈ 2 MB)
    previously hit the byte cap with a 4xx; now they get split
    into sub-batches that each fit. Single-row exceedance raises a
    clear `PowerBIPublishError` so the operator can investigate.
    4 new unit tests covering small-batch single-post / wide-batch
    bisection / oversized-row error / empty-rows short-circuit.
  - **PR #18 Meridian gap diff workflow fix**: the actions/cache
    bump from v4.3.0 to v5.0.5 (along with checkout + setup-
    buildx + build-push + github-script bumps) tightened cache-
    key scoping; PR runs can no longer always restore the main-
    branch cache. The `Seed baseline on cache miss` step was
    previously gated on `github.event_name == 'push'`, so PR
    runs after a cache-key bump (or when the cache is otherwise
    missing) failed at the diff step with `File '/tmp/base.json'
    does not exist`. Dropped the event-name gate; the seed now
    fires on ANY cache miss, producing a clean no-regression diff
    for the first PR after a key bump (and recording the seeded
    baseline into the cache on push events).
- **v0.7.9 P0.4 Continuous-review HIGH findings** (5 inline-fixes
  + 2 added tests). Surfaced by the first /pre-release-review
  Continuous-variant pass on the v0.7.9 cycle, mid-flight after
  the P0.4 quartet + P0.5 OSCAL TPRM emit + P0.2 second slice
  landed.
  - **H-1 stuck-cursor guard** in Vanta + Drata `_paginate`. If the
    upstream API returns `hasNextPage: true` with the same
    `endCursor`/`nextPageToken` twice consecutively, the loop now
    breaks instead of running to the `max_vendors=2000` hard cap.
  - **H-2 explicit-key payload-priority** in Drata + SecurityScorecard
    pagination. The previous `data.get("data") or data.get("results")
    or []` chain mis-handled a legitimate `{"data": []}` empty-page
    response by falling through to other keys (because `[]` is
    falsy). Switched to explicit `if "data" in data and isinstance(
    data["data"], list)` precedence so an empty page is treated
    as a real response.
  - **H-3 monotonic-increase guard** in SecurityScorecard
    `_paginate_portfolio`. When the API reports more pages but our
    running output didn't grow this iteration, the loop stops
    instead of relying solely on the hard cap.
  - **H-5 column-write order** in `generate_from_byo_template` for
    SIG / SIG-Lite. Real-world Shared Assessments templates often
    put instruction text in column B and intend column C as the
    vendor response cell. The function now prefers column C when
    present + empty, falling back to column B only when C is
    absent or already populated.
  - **F-V09-S1 BitSight scheme guard (CWE-319)**. The cross-host
    pagination guard previously checked `parsed.netloc` but not
    `parsed.scheme`. A malicious upstream `next` URL of
    `http://api.bitsighttech.com/...` (HTTPS→HTTP downgrade) would
    have caused httpx to send the configured `Authorization: Basic
    <base64(token:)>` header over cleartext HTTP. The guard now
    refuses scheme downgrades alongside cross-host URLs.
  - **H-4 test gap closures**: new tests for (a)
    `parse_completed_questionnaire` JSON path with `vendor_id=None`
    in the prefill block (CLI surfaces a clear correlation error),
    (b) SIG BYO partial-label-match case (function silently skips
    non-matching rows instead of failing the whole operation).

### Changed

- **Dockerfile python base 3.12-slim → 3.14-slim** (PR #14, commit
  `5ff87ff`; Dependabot docker-group bump). Container-build CI
  validates new base post-bump.

### Docs

- **GOVERNANCE.md**, **CONTRIBUTING.md** coding-standards paragraph
  + stale-string fix, **SECURITY.md** Supported Versions table
  refresh (v0.7.2→v0.7.8), and **docs/openssf-best-practices-badge.md**
  — OpenSSF Silver-tier preparatory work (commit `6f862eb`).
- **README.md** OpenSSF Best Practices badge embed for project 12724
  (commit `77382f3`).
- **docs/v0.7.9-plan.md** carry-over section: rolled v0.7.8
  Step 5.A 11 deferred findings into v0.7.9 scope; dropped the
  now-shipped container-build trap note (commit `9b92e1e`).

### CI

- **container-build PyPI-propagation race fix**: added a Wait-for-
  PyPI step that polls the registry for the just-published wheel
  before kicking off the container build smoke test, plus dropped
  the fragile head-commit skip guard. Closes the v0.7.5-era trap
  that re-fired during v0.7.8 ship (commit `cd03675`).

### Added

- **TPRM DD-questionnaire P0.2 second slice** (v0.7.9 — completes
  the questionnaire round-trip workflow).
  - **XLSX output format**. New `--output-format xlsx` flag on
    `evidentia tprm dd-questionnaire generate` produces a multi-
    sheet Excel workbook (Sheet 1 = vendor metadata; one sheet per
    question domain). Gated behind a new optional `[xlsx]` extra:
    `pip install 'evidentia-core[xlsx]'` (openpyxl ~3 MB pure-
    Python). The collector raises a clear actionable
    `XlsxNotInstalledError` if openpyxl is missing.
  - **Ingest CLI + parser**. New `evidentia tprm dd-questionnaire
    ingest --questionnaire <path> [--vendor-id <id>]` command +
    `parse_completed_questionnaire()` engine function. Auto-
    detects format from the file extension (.json / .csv / .xlsx)
    + correlates back to a vendor inventory record via the
    questionnaire's embedded vendor_id (or explicit `--vendor-id`
    override). Returns a `CompletedQuestionnaire` carrying the
    per-question response map keyed by question.id; CLI prints
    table or JSON. Persistence to `Vendor.evidence_refs[]`
    deferred to a follow-up release once the audit-chain-of-
    custody Sigstore-signing wiring lands.
  - **SIG / SIG-Lite BYO XLSX template**. New `--from-template
    <path>` flag on `evidentia tprm dd-questionnaire generate`
    accepts an operator-supplied Shared Assessments licensed SIG
    XLSX. Evidentia opens the workbook, locates the standard
    "Vendor Information" / "Company Information" sheet via
    fuzzy name matching, and pre-fills vendor metadata into the
    documented label cells (Company Name / Vendor Type /
    Criticality Tier / Primary Contact / Contract Start Date /
    Region etc.). The SIG question content stays UNTOUCHED —
    Shared Assessments' license terms forbid redistribution, so
    Evidentia only writes to vendor-metadata cells. Returns
    pre-filled XLSX bytes; clear error messages when the
    workbook layout can't be recognized or no metadata rows
    matched.
  - **CAIQ-Full questionnaire**. New `caiq-full` format value
    with ~50 representative questions across all 17 CSA control
    domains (vs caiq-lite's ~25). Same CC BY 4.0 attribution
    string. Operators wanting the authoritative full 245-
    question CAIQ should download from CSA + use the BYO
    `--from-template` path once that surface lands for SIG-style
    XLSX templates.
  - **All four deliverables ship together** as one cohesive
    P0.2 second slice. New `evidentia-core[xlsx]` optional dep
    pulls `openpyxl>=3.1`. 15 new unit tests in
    `tests/unit/test_tprm_questionnaire.py` covering XLSX
    render + multi-sheet structure, JSON / CSV / XLSX ingest
    round-trip, SIG BYO pre-fill happy path, BYO error paths
    (non-BYO format / missing template / unrecognizable layout),
    + caiq-full domain coverage + CSA attribution.
- **OSCAL TPRM vendor-inventory emit** (v0.7.9 P0.5). Extends
  `evidentia_core.oscal.exporter.gap_report_to_oscal_ar` (and
  the `evidentia_core.gap_analyzer.export_report` driver) with
  a new optional `vendor_inventory: list[Vendor] | None`
  parameter. When supplied, each TPRM vendor lands in TWO
  surfaces of the OSCAL Assessment Results document:
  (1) `metadata.parties[]` as a `type=organization` party
  (standard OSCAL discovery surface — trestle-conformant tools
  can navigate vendors via the OSCAL party model) carrying
  Evidentia-namespaced props for criticality_tier /
  regulatory_classification / contract_start_date /
  contract_end_date / next_review_due / region /
  residual_risk_score / fourth_party_count / vendor_type;
  (2) `back-matter.resources[]` as a tamper-evident vendor
  record with canonical-JSON `base64.value` + SHA-256
  `rlinks[].hashes[]` (same integrity model as the v0.7.0
  finding-resource embedding — vendor-record tampering is
  detected by the existing
  `evidentia_core.oscal.verify.verify_ar_file` chain). The
  vendor's party UUID and back-matter resource UUID both equal
  `Vendor.id` so cross-references resolve. New `--vendor-inventory
  <path>` CLI flag on `evidentia gap analyze --format oscal-ar`
  accepting a JSON-array file (as produced by `evidentia tprm
  vendor list --json`). Top-level `metadata.props` gains an
  Evidentia-namespaced `vendor-inventory-count` property for
  quick auditor discovery. Closes the v0.7.9 P0 TPRM module
  loop: vendors flow from inventory → DD-questionnaire →
  concentration-report → vendor-risk-collector findings →
  OSCAL AR artifact, all in a single Sigstore-signable
  evidence bundle. Audit trail satisfies OCC Bulletin 2013-29
  + FRB SR 13-19 + FFIEC IT Examination Handbook Outsourcing
  booklet inventory expectations. 9 new unit tests covering
  parties+back-matter dual-encoding, UUID consistency, prop
  population, integrity-hash determinism, canonical-JSON
  round-trip, vendor-count metadata, no-vendor-no-noise, and
  vendor+finding coexistence.
- **SecurityScorecard portfolio collector** (v0.7.9 P0.4 fourth
  slice — completes the v0.7.9 P0.4 vendor-risk-collector quartet).
  New `evidentia collect securityscorecard [--portfolio-id <id>]`
  CLI command + `POST /api/collectors/securityscorecard/collect`
  REST endpoint. Read-only adapter pulling SSC portfolio companies
  via the SecurityScorecard API
  (`/portfolios/{portfolio_id}/companies`), surfacing each
  portfolio company as an INFORMATIONAL `company-inventory`
  SecurityFinding (NIST 800-53 SR-2 / SR-3 / SR-6 + OCC Bulletin
  2013-29 §III.A + FRB SR 13-19 §II + FFIEC IT Examination Handbook
  Outsourcing booklet §II) plus an additional MEDIUM-severity
  `company-low-score` finding when the score falls below the
  operator-configured threshold (default 70, the C/D grade
  boundary; range 0-100). Low-score mappings: RA-3 + CA-7 + OCC
  §III.A.4 + SR 13-19 §II.D. Portfolio resolution: explicit
  `--portfolio-id` flag OR auto-resolution by listing portfolios
  + picking the first available. Auth: `SECURITYSCORECARD_API_TOKEN`
  env var passed as `Authorization: Token <value>` (distinct from
  BitSight's HTTP Basic and Vanta/Drata's Bearer). Page+per_page
  pagination via response's `page_count` field. 13 unit tests with
  mocked httpx covering happy path, portfolio auto-resolution,
  configurable score threshold, unscored companies, page-based
  pagination, max-companies ceiling, 401 → SSCAuthError, empty
  portfolio handling, network failure → manifest-level error
  capture. First-slice scope is portfolio inventory + summary
  score; subsequent slices add per-company factor scores
  (Application Security, DNS Health, Endpoint Security, Hacker
  Chatter, IP Reputation, Network Security, Patching Cadence,
  Social Engineering) + historical grade trends.
- **BitSight portfolio collector** (v0.7.9 P0.4 third slice).
  New `evidentia collect bitsight` CLI command + `POST
  /api/collectors/bitsight/collect` REST endpoint. Read-only adapter
  pulling the operator's BitSight Security Ratings portfolio via
  the BitSight API (`/portfolio`), surfacing each portfolio company
  as an INFORMATIONAL `company-inventory` SecurityFinding (NIST
  800-53 SR-2 / SR-3 / SR-6 + OCC Bulletin 2013-29 §III.A + FRB
  SR 13-19 §II + FFIEC IT Examination Handbook Outsourcing booklet
  §II) plus an additional MEDIUM-severity `company-low-rating`
  finding when the company's BitSight rating falls below the
  operator-configured threshold (default 700, BitSight's "Basic"
  boundary; range 250-900). Low-rating mappings: RA-3 + CA-7 +
  OCC §III.A.4 + SR 13-19 §II.D. Auth: `BITSIGHT_API_TOKEN` env
  var; the collector wraps the token in HTTP Basic auth
  (token:empty-password) internally — the token never appears in
  URLs. Defensive cross-host pagination guard: refuses to follow
  `next` URLs pointing off-host. 13 unit tests with mocked httpx
  covering happy path, low-rating threshold emission (configurable),
  unrated companies, pagination via absolute `next` URLs, cross-host
  refusal, max-companies ceiling, 401/403 → BitSightAuthError,
  network failure. First-slice scope is portfolio inventory + summary
  rating; subsequent slices add per-factor scores + historical
  rating trends.
- **Drata vendor-inventory collector** (v0.7.9 P0.4 second slice).
  New `evidentia collect drata` CLI command + `POST
  /api/collectors/drata/collect` REST endpoint. Read-only adapter
  pulling the operator's Drata-managed vendor inventory via the
  Drata Public API (`/public/v1/vendors`), surfacing each vendor
  as a `vendor-inventory` SecurityFinding (NIST 800-53 SR-2 /
  SR-3 / SR-6 + OCC Bulletin 2013-29 §III.A + FRB SR 13-19 §II +
  FFIEC IT Handbook Outsourcing booklet §II) plus an additional
  `vendor-high-risk` finding whenever the underlying record carries
  a HIGH or CRITICAL risk-level flag (RA-3 + OCC §III.A.4 + SR
  13-19 §II.D). Auth: `DRATA_API_TOKEN` env var (Drata Personal
  API token), read-only vendor scope; the token NEVER flows
  through CLI args or request bodies. Uses Drata's documented
  `nextPageToken` cursor-based pagination with a 2000-vendor
  default ceiling (overridable via `--max-vendors`). Defensive
  high-risk detection across six field-shape variants:
  `riskLevel`, `risk_level`, `riskTier`, `risk_tier`, nested
  `riskAssessment.{level,tier,severity}`, plus numeric
  `inherentRisk`/`residualRisk` on Drata's documented 1-5 / 1-25
  scales. 13 unit tests with mocked httpx covering happy path,
  pagination, max-vendors ceiling, six high-risk field-shape
  variants, 401/403 → DrataAuthError, network failure → manifest-
  level error capture. First-slice scope is vendor inventory only;
  subsequent slices add control-test pulls + ongoing-monitoring
  posture per the v0.7.9 P0.4 plan.
- **Vanta vendor-inventory collector** (v0.7.9 P0.4 first slice).
  New `evidentia collect vanta` CLI command + `POST
  /api/collectors/vanta/collect` REST endpoint. Read-only
  adapter pulling the operator's Vanta-managed vendor inventory
  via the Vanta Public API (`/v1/vendors`), surfacing each
  vendor as a `vanta-vendor-inventory` SecurityFinding (NIST
  800-53 SR-2 / SR-3 / SR-6 + OCC Bulletin 2013-29 §III.A +
  FRB SR 13-19 §II + FFIEC IT Handbook Outsourcing booklet
  §II) plus an additional `vanta-vendor-high-risk` finding
  whenever the underlying record carries a HIGH or CRITICAL
  risk-tier flag (RA-3 + OCC §III.A.4 + SR 13-19 §II.D).
  Auth: VANTA_API_TOKEN env var (Personal Access Token or
  OAuth 2.0 client-credentials access token), scoped to
  `vendors:read`; the token NEVER flows through CLI args or
  request bodies. Lazy-import design: imports cleanly even
  when the optional `httpx` extra resolves at runtime; uses
  cursor-based pagination with a 2000-vendor default ceiling
  (overridable via `--max-vendors`). 13 unit tests with
  mocked httpx covering happy path, pagination, max-vendors
  ceiling, four high-risk field-shape variants (riskTier,
  risk_tier, riskLevel/risk_level, nested riskAssessment),
  401/403 → VantaAuthError, network failure → manifest-level
  error, empty inventory → empty findings. First slice scope
  is vendor inventory only; subsequent slices will add
  control-test pulls + ongoing-monitoring posture per the
  v0.7.9 P0.4 plan.
- **TPRM due-diligence questionnaire generator** (v0.7.9 P0.2).
  New `evidentia tprm dd-questionnaire generate --vendor-id <id>
  --format ... --output-format json|csv --output <path>` CLI +
  `POST /api/tprm/vendors/{id}/dd-questionnaire?format=...` REST
  endpoint. Pre-fills vendor metadata (name / type / criticality
  tier / contract dates / region / regulatory classification /
  4th-party disclosures) so the receiving vendor sees only
  control questions, not blank metadata templates. Two formats
  ship with packaged content: **`evidentia-generic`** (Apache-2.0
  Evidentia-original ~20-question baseline across FFIEC vendor-
  management domains: governance, access control, data handling,
  incident response, business continuity, 4th-party risk,
  personnel, insurance, compliance) and **`caiq-lite`**
  (representative ~25-question subset of the CSA Consensus
  Assessments Initiative Questionnaire v4.0.3, CC BY 4.0 with
  required attribution; covers all 17 CAIQ control domains).
  **`sig` / `sig-lite` are stubs** — Shared Assessments paywalls
  the question content; future versions will support
  `--from-template <licensed-xlsx>` BYO ingestion. Output
  formats: **JSON** (full Pydantic model dump) + **CSV** (flat;
  vendor-prefill header section + question rows + blank
  vendor_response column). XLSX deferred (would require
  openpyxl extra; CSV covers spreadsheet-pivot use case). Engine
  + types live in the new module
  `evidentia_core.tprm.questionnaire`. 24 unit tests + 7 CLI
  integration + 6 REST integration. The vendor `ingest`
  command (responses flow back into Evidentia for tracking) is
  deferred to a follow-up sub-slice.

- **TPRM concentration-risk reporting** (v0.7.9 P0.3). New
  `evidentia tprm concentration-report` CLI + `GET /api/tprm/
  concentration` REST endpoint aggregate the v0.7.9 P0.1 vendor
  inventory across configurable dimensions to surface
  concentration risk per FFIEC + OCC Bulletin 2013-29 + FRB SR
  13-19 expectations. Six supported dimensions: `region`,
  `cloud-provider` (combines direct cloud-provider vendors AND
  4th-party cloud-provider disclosures), `4th-party`,
  `service-category`, `criticality-tier`,
  `regulatory-classification`. Optional `--threshold <pct>` flag
  flags any per-value share meeting-or-exceeding the threshold
  (e.g., 30% to surface "9 of 12 vendors run on AWS"). Three
  output formats: HTML (single-file with sortable tables; no
  external deps), JSON (REST + scripted), CSV (spreadsheet
  pivot). Adds `region` field to the `Vendor` model
  (free-text geo / cloud-region label; nullable for legacy
  imports). Engine + types live in
  `evidentia_core.tprm.concentration` (new sub-namespace
  `evidentia_core.tprm` per the v0.7.9-plan). 20 unit tests +
  6 CLI integration + 6 REST integration.

- **Defense-in-depth security headers** on the FastAPI server via
  the new `SecurityHeadersMiddleware`
  (`evidentia_api.security_headers`). When enabled, every response
  carries `Content-Security-Policy` (locks resource loads to same-
  origin; `frame-ancestors 'none'`), `X-Frame-Options: DENY`,
  `X-Content-Type-Options: nosniff`,
  `Referrer-Policy: strict-origin-when-cross-origin`,
  `Strict-Transport-Security: max-age=31536000; includeSubDomains`,
  and `Permissions-Policy` denying camera / microphone /
  geolocation / payment / USB / FLoC. New `--security-headers /
  --no-security-headers` flag on `evidentia serve`; default is
  auto — ON when binding to non-loopback (operator opted into
  network exposure), OFF when binding to `127.0.0.1` /
  `localhost` / `::1` (dev-loop parity). Operators behind a
  TLS-terminating reverse proxy that already injects these
  headers can pass `--no-security-headers` to suppress
  duplicates. Closes v0.7.8 Step 5.A deferred F-V08-DAST-2 LOW
  finding (CWE-693 Protection Mechanism Failure).

Foundation for the v0.7.9 industry-overlay release. The first
slice of `evidentia tprm` lands the data + storage + CLI + REST
primitives that subsequent v0.7.9 sub-slices (DD-questionnaire
generator, concentration-risk reporting, vendor-risk collectors,
OSCAL TPRM emit) build on:

- **TPRM Pydantic models** (`evidentia_core.models.tprm`):
  `Vendor`, `FourthParty`, `EvidenceRef` plus three supporting
  enums — `VendorType` (saas / subservice_org / contractor /
  data_processor / cloud_provider / open_source), `CriticalityTier`
  (critical / high / medium / low), and `RegulatoryClassification`
  (custody / clearing / model / data_processor /
  critical_third_party). Aligned to FFIEC Vendor Management +
  NIST 800-161 SCRM categories + OCC Bulletin 2013-29 / FRB SR
  13-19. The `model` regulatory flag cross-links to the v0.7.9
  P0.6 Model Risk Management module under the active SR 26-02 +
  OCC Bulletin 2026-13a guidance.
- **`Vendor.compute_next_review_due`** — pure-function helper
  that maps criticality tier → DD-review cadence (critical/high
  → annual; medium → biennial; low → triennial) with
  calendar-aware month arithmetic (year roll + last-day clamp
  for Feb 29 leap → Feb 28 non-leap on annual roll).
- **`vendor_store` JSON-file persistence** — one file per
  vendor named `<vendor_id>.json` under a platformdirs-backed
  user-dir directory. `EVIDENTIA_VENDOR_STORE_DIR` env var
  override. CRUD surface: `save_vendor`, `load_vendor_by_id`,
  `list_vendors` (sorted by criticality → name),
  `delete_vendor`. ID-shape validation rejects non-UUID inputs
  (path-traversal segments, empty strings, etc.) with
  `InvalidVendorIdError`; resolved file path passes through
  `validate_within` for belt-and-suspenders boundary
  enforcement.
- **`evidentia tprm vendor add/list/show/edit/delete` CLI**
  with hybrid input UX: atomic-field flags for the common case
  (`--name`, `--type`, `--criticality-tier`, etc.) +
  `--from-yaml <path>` for complex adds with nested fields
  (4th-parties, evidence-refs). `edit` also supports
  `--editor` to open the current YAML in `$EDITOR`. `delete`
  prompts by default with `--yes` to bypass. Output: rich
  table by default, `--json` for machine-readable.
- **REST router** at `/api/tprm/vendors`: `GET` (with
  skip/limit pagination + criticality_tier/type filters),
  `POST` (201 on create), `GET/PUT/DELETE /{vendor_id}`, plus
  a `GET /{vendor_id}/next-review-due` cadence-preview helper.
  Error normalization preserves the v0.7.8 F-V08-DAST-3 fix
  (manual `HTTPException` uses 400, not 422, for runtime
  body-content errors so the `{detail: string}` response shape
  matches OpenAPI declaration).

48 new unit + integration tests (1305 → 1353); mypy strict
clean across 142 source files; ruff clean.

The full v0.7.9 plan (TPRM module + Model Risk Management
overlay + 7 new bundled catalogs + risk-governance primitives
+ audit chain-of-custody + WORM backends) lives in
`docs/v0.7.9-plan.md`. Estimated ship: 8.5–10.5 weeks after
v0.7.8 ship date.

## [0.7.8] - 2026-05-03

**The cloud data-warehouse + BI integrations release.** Brings
two long-anticipated capability areas into Evidentia: read-only
evidence collection from cloud data warehouses (Databricks +
Snowflake) and the first **output integrations to enterprise BI
platforms** (Tableau + Power BI). Positions Evidentia as the OSS
evidence feed beneath enterprise risk-officer + audit-committee
dashboards.

### Added

- **Databricks evidence collector**
  (`evidentia-collectors[databricks]`). Read-only adapter
  surfacing Personal Access Token inventory + lifecycle
  (long-lived, never-expires findings), cluster compliance
  (runtime version, libraries, init scripts), service-principal
  inventory + active/inactive status, and secret-scope inventory
  (Databricks-backed vs Azure Key Vault-backed) — all mapped to
  NIST 800-53 controls AC-2 / AC-2(3) / AC-2(11) / AC-3 / CM-2 /
  CM-3 / CM-8 / IA-5 / IA-5(1) / SC-12 / SI-2. Auth via the
  Databricks SDK's unified-auth resolver (PAT, OAuth M2M, Azure
  AD, AWS IAM, `.databrickscfg`). Ships 7 documented BLIND_SPOTS
  + 27 unit tests with full mock coverage. CLI: `evidentia
  collect databricks --workspace-url ...`. REST: `POST
  /api/collectors/databricks/collect`.
- **Snowflake evidence collector**
  (`evidentia-collectors[snowflake]`). Read-only adapter
  surfacing LOGIN_HISTORY (per-user inventory + per-failed-login
  row over a 90-day window), USERS inventory + MFA enforcement +
  disabled-account + never-logged-in findings, GRANTS_TO_USERS
  inventory + privileged-role grants (ACCOUNTADMIN /
  SECURITYADMIN / ORGADMIN), network-policy inventory + account-
  level baseline check, masking + row-access policy inventory
  per database, and operator-attested key-rotation status — all
  mapped to NIST controls AC-2 / AC-2(3) / AC-3 / AC-3(7) / AC-6
  / AC-6(7) / AC-7 / AU-2 / AU-3 / IA-2(1) / IA-2(2) / IR-4 /
  SC-7 / SC-7(5) / SC-12 / SC-28. Auth via password (env-var
  sourced) or key-pair (preferred for production — Snowflake is
  deprecating password auth). Ships 7 documented BLIND_SPOTS +
  29 unit tests + 4 API smoke tests. CLI: `evidentia collect
  snowflake --account ... --user ... --password-env ...`. REST:
  `POST /api/collectors/snowflake/collect`.
- **Tableau publish integration**
  (`evidentia-integrations[tableau]`). First substantive output
  integration since Jira (v0.5.0). Publishes gap inventory + risk
  register + collection-run audit trail to a Tableau Server /
  Tableau Cloud site as **CSV-based data sources** ready for
  refreshable risk-officer dashboards. Three datasets:
  `evidentia-gaps` (22 columns mirroring ControlGap), `evidentia-
  risks` (NIST SP 800-30 shape with AI-provenance fields surfaced
  from GenerationContext), `evidentia-collection-runs`
  (CollectionContext audit trail). Auth via Personal Access Token
  read from `TABLEAU_PAT_NAME` + `TABLEAU_PAT_SECRET` env vars
  (the integration NEVER accepts the PAT secret as a CLI flag or
  in a request body — only the env-var names). Ships 22 unit
  tests + 3 API smoke tests. CLI: `evidentia integrations tableau
  publish --gaps report.json --server-url ...`. REST: `POST
  /api/integrations/tableau/publish/{report_key}`.
- **Power BI publish integration**
  (`evidentia-integrations[powerbi]`). Pushes the same three
  datasets to a Power BI workspace as **Push Datasets** via the
  Power BI REST API + Azure AD service-principal OAuth2 (MSAL
  Python). Full-refresh semantics by default (clear-then-push).
  10,000-row batching per Power BI's documented limit. Schema-
  declared dataset creation auto-detects existing datasets by
  name and reuses IDs (idempotent re-runs). Auth via service
  principal with `Dataset.ReadWrite.All`; client secret read
  from `POWERBI_CLIENT_SECRET` env var server-side; never in
  request bodies. Ships 29 row-builder + schema unit tests + 15
  mocked-MSAL/httpx client tests + 4 API smoke tests. CLI:
  `evidentia integrations powerbi publish --gaps report.json
  --workspace-id ... --tenant-id ... --client-id ...`. REST:
  `POST /api/integrations/powerbi/publish/{report_key}`.
- **`docs/cloud-dw-collectors.md`** — comprehensive walkthrough
  for the Databricks + Snowflake collectors. Install, auth modes,
  required principal privileges (with the recommended hardened
  Snowflake setup SQL), every evidence source mapped to NIST
  controls, CLI/REST examples, programmatic-use snippets,
  BLIND_SPOTS tables, end-to-end pattern, future-work roadmap.
- **`docs/bi-integrations.md`** — comprehensive walkthrough for
  the Tableau + Power BI integrations. Includes the three-dataset
  schema tables, full audit-cycle workflow showing both
  integrations side-by-side, dashboard tips for Tableau and
  Power BI, troubleshooting playbook for common auth errors.
- **`examples/meridian-fintech-v2-with-bi/README.md`** — companion
  end-to-end demo to `examples/meridian-fintech-v2/`. Walks
  through cloud-DW evidence collection → gap analysis → AI risk
  generation → publish to BOTH Tableau AND Power BI →
  refresh-cadence recommendations.

### Changed

- **`evidentia-collectors`**: new `[databricks]` extra (pulls in
  `databricks-sdk>=0.30`) and `[snowflake]` extra (pulls in
  `snowflake-connector-python>=3.10`). Both included in the
  umbrella `[all]` extra alongside the existing AWS / GitHub /
  Okta / SQL family adapters.
- **`evidentia-integrations`**: new `[tableau]` extra
  (`tableauserverclient>=0.30` — pure-Python; no native deps)
  and `[powerbi]` extra (`msal>=1.31`; httpx is already a base
  dep). Both included in the umbrella `[all]` extra alongside
  Jira + ServiceNow.
- **`/api/collectors/status`**: now reports Databricks and
  Snowflake `installed` + auth-configured status flags
  alongside the existing AWS / GitHub / Okta / SQL family
  entries. The status endpoint NEVER returns secret values —
  only `<env_var>_configured: bool` indicators.
- **`evidentia integrations`**: new `tableau` and `powerbi`
  Typer subcommand groups alongside the existing `jira` and
  `servicenow` groups.

### Fixed

Pre-tag review batch fixes (v0.7.8 Step 5.A — see
`docs/security-review-v0.7.8.md` for the canonical 5th deliverable
with CVSS / CWE / EPSS columns):

- **Removed unbacked `[azure]` + `[gcp]` extras** from
  `evidentia-collectors`. These were declared from v0.5.0 onward
  without any implementing collector module — running
  `pip install 'evidentia-collectors[azure]'` would install Azure
  SDKs but no functional collector to import. The package
  description, keywords, and umbrella `[all]` extra are aligned
  with what actually ships. Azure + GCP remain on the forward
  architectural roadmap; the extras will return alongside the
  implementing modules. (F-V08-1)
- **DFAH + DSE arXiv expansions corrected** in
  `docs/v0.8.0-plan.md`: arXiv 2601.15322 is *Determinism-
  Faithfulness Assurance Harness* (not "Decision-Faithfulness
  Assessment"); arXiv 2406.11251 is *Document Screenshot
  Embedding* (not "Document Structure Embeddings"). Both papers
  verified to exist; substantive content unchanged. (F-V08-2)
- **`GET /api/frameworks/{framework_id}/controls/{control_id}`**
  now returns 404 (was 500) when the framework_id is unknown.
  The route handler's exception catch widened to include
  `ValueError` so manifest-resolution failures normalize to a
  client-friendly 404. Regression test added. (F-V08-DAST-1)
- **17 manual `HTTPException(status_code=422, detail="...")`
  sites converted to 400** across gaps + collectors + integrations
  + init_wizard + risks routers. 422 in OpenAPI declares
  `detail: array<ValidationError>` (the FastAPI auto-validation
  shape); manual 422s with `detail: string` violated the schema.
  18 corresponding tests updated. (F-V08-DAST-3)
- **Snowflake LOGIN_HISTORY query gains a defensive `LIMIT`**
  (default 10,000; new `login_history_max_rows` constructor
  argument). On a busy 90-day window the unbounded query could
  return 10K+ rows + emit a SecurityFinding per failed-login,
  bloating reports. (F-V08-CR-H1)
- **Snowflake `_policy_inventory_findings` opens a fresh cursor
  per per-DB query** (was reusing one cursor across SHOW
  DATABASES + every per-DB MASKING_POLICIES + every per-DB
  ROW_ACCESS_POLICIES query — cursor-state poisoning on
  permission-denied was making subsequent per-DB queries
  silently fail on most drivers). (F-V08-CR-H2)
- **Power BI `clear_table` now swallows 4xx + raises only on
  5xx**. First-publish flow on a freshly-created Push Dataset
  could return 404 from the rows-delete endpoint before
  v0.7.8's first publish; the pre-fix path raised
  `PowerBIPublishError` even though the post-condition
  ("no rows in the table") was already satisfied. (F-V08-CR-H3)
- **Databricks coverage construction O(4N) → O(N)** with
  single-pass dict accumulator; renamed misnamed
  `_cached_workspace_id` (held a URL, not an ID) to
  `_cached_workspace_url`; removed dead `active_finding_count`
  computation. (F-V08-CR-MEDIUM batch)

### Notes

- **CSV-only Tableau publish in v0.7.8**. `.hyper` extract
  publish (which would require the heavyweight
  `tableauhyperapi` native binary, ~100 MB) is documented as a
  v0.7.9+ enhancement under a separate `[tableau-hyper]` extra.
- **Push Datasets only for Power BI in v0.7.8**. Power BI
  Premium / Fabric capacity (full Tabular Model storage) is
  documented as a future enhancement; Push Datasets fits the
  compliance-dashboard use case cleanly and works on the
  standard Power BI Pro license (no Premium add-on required).
- **Some Databricks + Snowflake evidence sources DEFERRED to
  v0.7.9+**: Databricks workspace audit logs + table/column
  lineage (need SQL Warehouse plumbing); Databricks workspace
  network policies (need Account API auth path); Snowflake
  ACCESS_HISTORY lineage (large rowcount; pagination + sampling
  design needed); Snowflake failed-login spike-detection
  heuristic (separate from inventory). All deferred items are
  documented in `docs/v0.7.8-plan.md` and surfaced as explicit
  BLIND_SPOTS in each adapter.

**1259 tests passing** + 12 environmental skips (was 1100 at
v0.7.7 ship; +159 new tests covering Databricks + Snowflake +
Tableau + Power BI + new API surfaces + Step 5.A regression tests);
mypy strict clean across 138 source files; ruff lint clean.

### Carry-forward (unchanged from v0.7.7)

PyPI artifacts (6 wheels + 6 sdists), CycloneDX SBOM, PEP 740
attestations, SLSA L3 build provenance, Sigstore keyless signing,
container-image publish to ghcr.io with cosign verification, the
v0.7.7 SQL adapter family + ServiceNow integration, all v0.7.x
features carry forward.

## [0.7.7.1] - 2026-05-02

**Same-day Dockerfile-pin hot-fix for v0.7.7.** The `release.yml`
`publish-container` job ships an image tagged `:v0.7.7` that is
correctly built but installs `evidentia[gui]==0.7.6` inside —
because the Dockerfile pin is a hardcoded literal that
`bump_version.py` did not include in its sweep until this
release. Surfaced by the v0.7.7 pre-release-review Step 7.5
post-tag container smoke test.

Mirrors the v0.7.4 same-day Dockerfile-invocation hot-fix
pattern (different bug; same shape: ship → post-tag verify →
hot-fix → re-tag).

### Fixed

- **Dockerfile pin**: `evidentia[gui]==0.7.6` → `0.7.7.1`. Users
  who pulled `ghcr.io/allenfbyrd/evidentia:v0.7.7` got 0.7.6
  internally — no SQL collectors, no Okta, no ServiceNow, no
  Step 5.A security fixes. The `:v0.7.7.1` and `:latest` tags
  ship the correct binary.
- **`scripts/bump_version.py`** hardened to:
  - support 4-digit hot-fix versions (`X.Y.Z.W`) per the v0.7.4 +
    v0.7.7.1 precedent
  - sweep `Dockerfile` (in addition to `*.toml` + `*.json`) for
    the `evidentia[gui]==X.Y.Z` pin literal
  - use regex with negative-lookaheads instead of `str.replace`
    so the prefix-substring trap (`0.7.7` matching inside
    `0.7.7.1`) cannot recur

PyPI users on `pip install evidentia==0.7.7` are unaffected —
that wheel was correct. Only the container surface needed
remediation.

## [0.7.7] - 2026-05-02

**SQL family evidence collectors + Okta + ServiceNow + carry-forward
hardening.** First substantive new-collector release since v0.5.0.
Adds five read-only SQL adapters (PostgreSQL, MySQL/MariaDB,
SQLite, MS SQL Server, Oracle Database), a new Okta evidence
collector, and a ServiceNow output integration. All five SQL
adapters follow the v0.7.0 enterprise-grade collector pattern
(typed exceptions, CollectionContext, CollectionManifest, ECS
audit logging, BLIND_SPOTS, read-only principal probe).

The carry-forward CI hygiene from v0.7.6 lands cleanly: container-
build smoke test now skips on `chore(release):` commits (pre-empts
the PyPI propagation race during release-bump), advanced CodeQL
setup with custom config replaces the default setup, threat-model
publicly elevated to `docs/threat-model.md`, 5 v0.7.5 P0.7 alerts
dismissed.

### Added

- **PostgreSQL evidence collector** (`evidentia-collectors[sql-postgres]`):
  user + role inventory (`pg_roles` + `pg_authid`; AC-2),
  privilege grants (`INFORMATION_SCHEMA.TABLE_PRIVILEGES`,
  `pg_class.relacl`; AC-3, AC-6), audit log status
  (`pg_settings.log_*`, pgaudit; AU-2, AU-3), crypto config
  (`password_encryption`, TLS settings; SC-12), encryption posture
  (TLS-on-the-wire as proxy; SC-28 with documented BLIND_SPOT for
  filesystem-level), connection limits (`max_connections`; AC-3).
  16 unit tests + 3 Docker integration tests.
- **MySQL / MariaDB evidence collector**
  (`evidentia-collectors[sql-mysql]`): mirrors the Postgres surface
  using `mysql.user`, `INFORMATION_SCHEMA.USER_PRIVILEGES`,
  `general_log` / `audit_log_*`, `default_authentication_plugin`,
  InnoDB tablespace encryption + keyring plugin status. 13 unit
  tests. 3 BLIND_SPOTS documented (Community Edition audit gap,
  my.cnf filesystem access, cloud-managed variable visibility).
- **SQLite evidence collector** (`evidentia-collectors[sql-sqlite]`,
  empty extra — uses stdlib `sqlite3`): file-level + extension-
  level evidence — file ACL probe (UNIX mode bits; AC-3), write-
  privilege probe via `os.access` (AC-6), `PRAGMA journal_mode` +
  `synchronous` (durability; SC-28), `PRAGMA integrity_check(1)` +
  `foreign_key_check` (SI-7), encryption-extension probe
  (SEE / SQLCipher / WxSQLite3; SC-28). 16 unit tests using
  in-process `:memory:` databases.
- **MS SQL Server evidence collector**
  (`evidentia-collectors[sql-mssql]`, requires `pyodbc>=5.0` +
  Microsoft ODBC Driver 18 OS-level): `sys.server_principals` /
  `sys.database_principals` (AC-2), `sys.server_role_members` for
  sysadmin count (AC-6), `sys.server_audits` (AU-2),
  `sys.dm_database_encryption_keys` for TDE state (SC-28),
  `CONNECTIONPROPERTY` for TLS posture (SC-12). 20 unit tests.
- **Oracle Database evidence collector**
  (`evidentia-collectors[sql-oracle]`, uses `oracledb>=2.0` thin
  mode — no Oracle Client install required): `dba_users` (AC-2),
  `dba_role_privs` for DBA membership (AC-6), `dba_profiles` for
  password policy (IA-5), `AUDIT_UNIFIED_ENABLED_POLICIES`
  (12c+) or legacy `audit_trail` (AU-2),
  `v$encryption_wallet` + `dba_tablespaces.encrypted` for TDE
  (SC-28), `sqlnet.encryption_server` for in-transit (SC-12).
  23 unit tests. 4 BLIND_SPOTS documented (Advanced Security
  licensing, Unified vs Traditional audit, CDB/PDB context,
  sqlnet.ora client availability).
- **CLI `evidentia collect sql --adapter <name>`** routes to the
  per-adapter collector. Connection passwords MUST come from
  `EVIDENTIA_<ADAPTER>_PASSWORD` env vars per the secret-handling
  protocol — refused via CLI flag.
- **REST endpoints** `POST /api/collectors/sql/{postgres,mysql,sqlite,mssql,oracle}/collect`
  with corresponding `/api/collectors/status` extensions.
- **Okta evidence collector** (`evidentia-collectors[okta]`): MFA
  enrollment rate (sampled per-user `/api/v1/users/{id}/factors`;
  IA-2), inactive accounts (last_login > 90 days; AC-2(3)),
  privileged-account count (`/api/v1/iam/assignees/users`; AC-2,
  AC-6), password policy (`/api/v1/policies?type=PASSWORD`; IA-5),
  sign-on policies with adaptive MFA detection (AC-3). 20 unit
  tests. CLI: `evidentia collect okta --org-url ...` (token via
  `OKTA_API_TOKEN` env var). REST: `POST /api/collectors/okta/collect`.
- **ServiceNow output integration**
  (`evidentia-integrations[servicenow]`): push-only gap-to-record
  workflow via the Table API. Default target table `incident`
  with override to `sn_grc_issue` (GRC plugin) or custom GRC
  tables. Idempotent — `correlation_id = "evidentia-gap-<gap.id>"`
  detects existing records on re-push. 35 unit tests across
  mapper / client / sync. CLI: `evidentia integrations servicenow
  test` + `evidentia integrations servicenow push --gaps gaps.json`.
- **`docs/sql-collectors.md`** comprehensive walkthrough covering
  all 5 SQL adapters: common design, read-only principal
  verification table, secret handling, CLI + REST surface, NIST
  800-53 mapping summary table (9 controls × 5 adapters), per-
  adapter sections, troubleshooting guide.
- **`docs/threat-model.md`** publicly elevated from
  `.local/security-deep-pass-2026-Q3.md` with internal-detail
  scrub. Prereq for v0.8.0 minor per pre-release-review G5.

### Changed

- **CodeQL**: migrated from default setup to advanced workflow with
  custom config (`.github/codeql/codeql-config.yml`) +
  `.github/codeql/python-sanitizers/` pack scaffold. Sanitizer
  for `validate_within` deferred to v0.7.8+ (data-extension YAML
  + QL BarrierGuard subclass approaches both failed to fire; the
  3 false-positive `py/path-injection` alerts on `validate_within`
  were dismissed as part of the v0.7.5 P0.7 batch).
- **`.github/workflows/container-build.yml`**: `Build + smoke test`
  job skips when commit message starts with `chore(release):` —
  pre-empts the PyPI propagation race that briefly broke v0.7.5's
  first-fire publish-container.

### Fixed

- **mypy strict 0/0 across 123 source files** (was 2 pre-existing
  errors at v0.7.6 ship: `hatch_build.py:39` `BuildHookInterface`
  subclass + `jira/mapper.py:147` stale `type: ignore`).
- **F-001 / CWE-22**: SQLite REST + CLI surfaces now honor
  `EVIDENTIA_SQLITE_SAFE_ROOT` env var for path-traversal
  containment in multi-tenant deployments. Surfaced by the
  v0.7.7 pre-release-review Step 3 `/security-review` invocation.
- **F-002 / CWE-209**: connection-error wrappers in all 5 SQL
  adapters now report only the driver class name (e.g.,
  `(driver: OperationalError)`) instead of the full driver-side
  exception message — reduces accidental disclosure of
  connection-string internals to log streams.
- **F-003 / CWE-20**: SQLite `file:?mode=ro` URI now uses
  `urllib.parse.quote(path, safe="/")` before interpolation so
  paths containing `?`, `#`, or `%` cannot smuggle URI options.

EOF lifecycle: 1015 unit tests passing at v0.7.6 → 1103 at
v0.7.7 (88 SQL adapter unit tests + 20 Okta + 35 ServiceNow + 3
new SQLite REST safe_root tests + 8 mapping/aggregate test
extensions).

## [0.7.6] - 2026-05-01

**UI alpha.2 completion + carry-forward CI hygiene + perf benchmarks +
quickstart polish + accepted-findings doc.** This release closes
the alpha.2 GUI gap that's been outstanding since v0.4.0 (Gap
Analyze form / Gap Diff picker / Risk Generate streaming pages were
implemented but never routed in `App.tsx`), lands the 5-screenshot
walkthrough in `docs/gui/`, ships `docs/benchmarks.md` with
reproducible perf numbers, ships `docs/quickstart.md` (90-second
tutorial), and documents 5 accepted code-scanning false positives
in `docs/enterprise-grade-accepted-findings.md`.

Plus 3 carry-forward CI fixes from the v0.7.5 cycle: the PyPI
propagation race that briefly broke v0.7.5's first-tag publish-
container fire (now pre-empted by a Wait-for-PyPI step), the
composite-action-smoke `pip install` failure (uv-managed venvs
don't ship pip; switched to `uv pip install`), and the Meridian v2
baseline cache key that contained a stale legacy
`controlbridge_version` field from before the rename.

The v0.7.6 P1 Q2 `/security-review` deep pass walked 54 surfaces
across 5 tiers; **0 HIGH, 0 MEDIUM, 3 LOW (all design-choice or
intentional)**. v0.7.5 sanitization patterns confirmed clean at
every callsite.

### Added

- **U1 Gap Analyze form page** routed at `/gap/analyze` —
  interactive form with file upload + framework picker + per-run
  organization/system overrides; results render as a TanStack
  GapTable with critical/high/medium/low badges + coverage % +
  efficiency-opportunity counts.
- **U2 Gap Diff picker page** routed at `/gap/diff` — two-report
  selector from gap-store list with download-as-markdown +
  download-as-PR-comment buttons.
- **U3 Risk Generate streaming page** routed at `/risk/generate` —
  gap-id picker + LLM provider selector + SSE-streamed risk
  statements with per-gap progress indicators.
- **U4 5 web UI screenshots** captured at 1440×900 against
  `evidentia serve --dev` + reproducible Playwright capture recipe
  in `.local/capture_screenshots.py`. README §"Web UI flows"
  references all 5; `docs/gui/README.md` walkthrough updated to
  v0.7.6 alpha.2 wiring with embedded thumbnails.
- **B1 `docs/benchmarks.md`** (NEW, ~246 lines) — gap-analysis
  throughput across 4 sample inventories (5-13 ms median, 75-200
  reports/sec headroom on Ryzen-class hardware), NIST 800-53 Rev 5
  catalog load (138 ms median for 324 controls), web UI bundle
  (358 KB JS / 108 KB gzip / 22 KB CSS), test suite (977 tests in
  11.1 s). Hardware baseline + reproducibility recipe. Closes
  enterprise-grade M4 (performance benchmarks).
- **Q1 `docs/quickstart.md`** (NEW, ~165 lines) — 90-second
  tutorial: 5 commands from `pip install` to a verified OSCAL
  Assessment Results document. Cross-linked from README §Quick
  start.
- **GE5 `docs/enterprise-grade-accepted-findings.md`** (NEW,
  ~115 lines) — per-finding rationale for the 5 code-scanning HIGH
  alerts surfaced post-v0.7.5 push (3 CodeQL `py/path-injection`
  false positives on the `validate_within` sanitizer; 2 OpenSSF
  Scorecard accepts: `contents: write` for release-notes append +
  `==X.Y.Z` PyPI pin). Cross-linked from `docs/enterprise-grade.md`.
- **CI1 Wait-for-PyPI step** in the `publish-container` job of
  `release.yml`. Polls `pip index versions` until the new wheel
  appears (capped 5 min) + 20 s mirror catch-up sleep. Pre-empts
  the v0.7.5-trap PyPI propagation race that fired ~50 % of the
  time on first tag publish.

### Changed

- **App.tsx** routes 3 alpha.2 pages (`/gap/analyze`, `/gap/diff`,
  `/risk/generate`) instead of falling through to the 404 page.
  The page implementations have shipped since v0.4.x; the routing
  was the missing piece.
- **AppLayout sidebar** version-footer string bumped from
  `v0.4.1` to `v0.7.6 (alpha.2 wired)`.
- **CI2 `.github/workflows/action-smoke-test.yml`** switched from
  `python -m pip install -e packages/evidentia-core --no-deps`
  (failed with "No module named pip" because uv venvs lack pip) to
  `uv pip install -e packages/evidentia-core --no-deps`.
- **CI3 `.github/workflows/evidentia.yml`** Meridian baseline cache
  key bumped from `meridian-baseline-*` to
  `meridian-baseline-v0.7.6-*` to invalidate the stale snapshot
  that contained a legacy `controlbridge_version` field rejected by
  Pydantic strict-mode.
- **Dockerfile** pin `evidentia[gui]==0.7.5` → `evidentia[gui]==0.7.6`.
- All 6 `pyproject.toml` files bumped 0.7.5 → 0.7.6 atomically via
  `scripts/bump_version.py`. Inter-package pin range string
  (`>=0.7.0,<0.8.0`) unchanged — still inside the v0.7.x line.
- **`docs/v0.7.6-plan.md`** flipped status PLANNED → NEXT (now
  retro after this ship); marks Q1, Q2, U1-U4, B1, GE5, CI1-CI3
  all LANDED. P0.7 dismissals + P0.6 Dependabot batch + P1 R1
  Q3 quarterly resync remain ship-pending or carry-forward.
- **`docs/v0.8.0-plan.md`** gains a new §P0.5 "Identity +
  governance setup" covering GH1-GH5 (the GitHub Enterprise +
  Code Security + Secret Protection items deferred from v0.7.6
  P0.8) plus OR1 ORCID author-identifier registration. Deferred
  pairs with a forthcoming entity / governance setup.

### Deferred to v0.7.7+

- **P0.6 Dependabot batch** — PRs #11 (npm-runtime), #12
  (python-dev), #14 (docker python 3.12→3.14), #17 (github-actions
  re-bumped post-v0.7.5). Auto-merge disabled at repo level + PRs
  stale behind main; background routine
  `trig_01QJXnE5QHxdz3bNYs371pnM` (fires 2026-05-08T13:00 Z) handles
  the rebase + merge-recommendation cycle. PR #16 (npm-dev majors:
  tailwind 3→4 + ts 5→6 + eslint 9→10 + jsdom 25→29) deferred —
  needs targeted single-package PRs since the batched majors break
  the frontend build.
- **P0.7 dismissals** — 5 `gh api PATCH` commands to dismiss the
  accepted false-positive code-scanning alerts (#71, #72, #73, #74,
  #75) with rationale strings referencing
  `docs/enterprise-grade-accepted-findings.md`. Each dismissal is
  publish-authority gated; await explicit approval per
  CLAUDE.md.
- **P1 R1 quarterly research-resync** — Q3 2026 cadence
  (~July 2026); not yet due.

### Carry-forward (unchanged from v0.7.5)

PyPI artifacts (6 wheels + 6 sdists), CycloneDX SBOM, PEP 740
attestations, SLSA L3 build provenance attestation, Sigstore
keyless signing, ghcr.io container publish + cosign + SLSA L3
attestation against the image digest. All v0.7.5 features carry
forward unchanged.

**977 tests passing** + 9 environmental skips (unchanged from
v0.7.5; +6 vitest tests passing for evidentia-ui); mypy strict
clean (73 source files); ruff lint clean.

**Code-scanning alert delta vs v0.7.5**: 16 → 16 (5 new HIGH
documented as accepted; 5 dismissals queued for approval bring
the count to ≤11 once landed).

## [0.7.5] - 2026-05-01

**Container publish + critical security batch + quick-win polish.**
The headline ship: `ghcr.io/allenfbyrd/evidentia` with cosign keyless
OIDC signing + `actions/attest-build-provenance` SLSA L3 build
provenance against the image digest. Two independent verification
paths — `cosign verify` (PEP 740-equivalent for OCI) and
`gh attestation verify oci://...` (SLSA L3 path). Closes
enterprise-grade L1; the LOW score advances 1/5 → 2/5.

Plus 15 HIGH + 12 MEDIUM code-scanning alerts closed via the S1-S6
batch (path-injection containment, ReDoS fix, stack-trace exposure,
workflow permissions, Pinned-Dependencies triage, URL-substring
sanitization), a Dockerfile HEALTHCHECK false-positive fix
(`/health` → `/api/health`), a new `docs/troubleshooting.md` covering
common first-run issues, and an `evidentia oscal verify` UX clarity
fix that returns `PASS (no verification surface)` instead of FAIL on
metadata-only ARs.

### Added

- **C1-C3 ghcr.io container publish** in `release.yml` — new
  `publish-container` job, runs after `needs: publish-pypi`. Pushes
  `ghcr.io/allenfbyrd/evidentia:v0.7.5` AND `:latest` to the same
  digest. cosign keyless OIDC signs by digest; SLSA L3 build
  provenance attestation covers the same digest. Both verifiable via
  `cosign verify ghcr.io/allenfbyrd/evidentia:v0.7.5` and
  `gh attestation verify oci://ghcr.io/allenfbyrd/evidentia:v0.7.5
  -R allenfbyrd/evidentia`. The `publish-container` job runs in the
  new `ghcr` GitHub environment for OIDC scope binding. Append-body
  hook adds an Container image section to the GitHub Release notes.
  Design choice: implemented as a job in `release.yml` (Option A)
  rather than a separate `release-container.yml` (the v0.7.5-plan.md
  C1 description), for `needs: publish-pypi` deterministic ordering
  and a single-workflow-run audit narrative. The plan doc explicitly
  permitted either implementation.
- **C4 `docs/enterprise-grade.md` L1 status flip** — ⚠️ "not yet
  published" → ✅ "Published to `ghcr.io/allenfbyrd/evidentia` per
  release with cosign keyless OIDC signing + SLSA L3 build provenance
  attestation against the image digest". Score advances LOW: 1/5 →
  2/5. Container-image provenance bullet added to the supply-chain
  hardening narrative.
- **C2 `docs/sigstore-quickstart.md` extension** — three new
  top-level sections: "Verifying the published container image"
  (cosign keyless one-liner), "SLSA build provenance verification"
  (`gh attestation verify oci://...`), and "Pinning by digest for
  production deployment". Cross-link to the ghcr package page.
  Footer bumped to v0.7.5 cycle.
- **`docs/troubleshooting.md`** (Q3, NEW, ~220 lines) — common
  first-run issues with symptom/why/fix entries: PATH issues, Python
  version, missing `[gui]` extra, Sigstore TUF metadata fetch
  failures, the v0.7.4 `--version` subcommand recap, Docker uid 1000
  bind-mount perms, port 8000 conflicts, the v0.7.4-and-earlier
  HEALTHCHECK false-positive (cross-link to v0.7.5 Q2 fix), air-gap
  mode network-guard semantics. README §Quick start cross-links it.
- **`docs/release-checklist.md`** Step 5 + Step 9 image-verification
  gates — Step 5 acceptance: Dockerfile pin update + HEALTHCHECK
  `/api/health`; Step 9 acceptance: docker pull + cosign verify +
  gh attestation verify + tag/latest digest match.
- **R2 `evidentia oscal verify` `has_verification_surface` property** —
  `VerifyReport` now exposes whether any check actually ran (digest,
  GPG, or Sigstore). CLI distinguishes "PASS (no verification
  surface)" (yellow) from a meaningful PASS (green) and FAIL (red).
  JSON output (`--json`) exposes `has_verification_surface` for CI
  consumers.

### Fixed

- **S1 `py/path-injection`** — new
  `evidentia_core.security.paths.validate_within(path, safe_root)`
  helper: resolves a path and asserts `is_relative_to(safe_root)`,
  with explicit handling for symlink traversal, URL-encoded `..`,
  and absolute-path-injection inputs. Refactored 14 callsites in
  `evidentia_api/routers/{risks,integrations,gaps}.py`,
  `evidentia_api/app.py`, and
  `evidentia_core/gap_analyzer/inventory.py`. Closes 14 HIGH alerts.
- **S2 `py/polynomial-redos`** in
  `evidentia_core/models/catalog.py:42` — replaced polynomial-time
  alternation with a bounded character class + capped input length
  at the model-validation boundary. Closes 1 HIGH alert.
- **S3 `py/stack-trace-exposure`** in
  `evidentia_api/routers/integrations.py` (jira_status path) —
  errors now logged internally via `evidentia_core.audit.logger` and
  returned externally as generic 500s correlated by `request_id`.
  Closes 3 MEDIUM alerts.
- **Q2 Dockerfile HEALTHCHECK path** — corrected `/health` →
  `/api/health`. The `/health` request silently fell through to the
  SPA fallback handler and returned `index.html` with HTTP 200, a
  false-positive health pass even when the FastAPI app itself was
  broken. Affects every Dockerfile shipped since v0.7.3. Plus three
  regression tests in
  `tests/integration/test_api/test_basic_endpoints.py` covering
  exact response shape, content-type, and prefix path enforcement.
- **R2 `evidentia oscal verify` UX clarity** — a metadata-only AR
  with no embedded evidence + no signatures + `--require-signature`
  unset now returns `PASS (no verification surface)` with exit 0
  instead of the misleading `FAIL` it returned pre-v0.7.5. Pre-v0.7.5
  `overall_valid` consulted `digests_valid` which returned False on
  empty `digest_checks`, conflating "no surface" with "failed
  surface". Fix decouples the two: `overall_valid` now uses
  vacuous-truth semantics on empty surfaces while `digests_valid`
  retains False-when-empty for JSON-consumer back-compat. Two new
  regression tests.

### Changed

- **S4 Workflow permissions hygiene** in `.github/workflows/test.yml`
  — added explicit `permissions: contents: read` declarations for
  the test, lint, and typecheck jobs. Closes 4 MEDIUM
  `actions/missing-workflow-permissions` alerts.
- **S5 Pinned-Dependencies triage** — documented floating
  `apt-get install` package versions in `Dockerfile` with rationale
  for the floating intent (security patches + base-image-rebuild
  cadence); added Scorecard-suppression comment to
  `action-smoke-test.yml:63` for the intentional `pip install -e
  packages/evidentia-core` line. Closes 5 MEDIUM
  `Pinned-Dependencies` alerts.
- **S6 URL-substring sanitization** in
  `tests/unit/test_network_guard.py` — refactored test assertion
  from substring URL match to exact-string comparison via parsed-URL
  hostname checks. Test code only; not a runtime vuln. Closes 2 HIGH
  `URL-substring-sanitization` alerts in test code.
- **Dockerfile** pin: `evidentia[gui]==0.7.4` → `evidentia[gui]==0.7.5`.
- All 6 `pyproject.toml` files bumped 0.7.4 → 0.7.5 atomically via
  `scripts/bump_version.py`. Inter-package pin range string
  (`>=0.7.0,<0.8.0`) unchanged — still inside the v0.7.x line.

### Carry-forward (unchanged from v0.7.4)

PyPI artifacts (6 wheels + 6 sdists), CycloneDX SBOM, PEP 740
attestations, SLSA L3 build provenance attestation, Sigstore
keyless signing for evidence + now also for the container image.
All v0.7.4 features carry forward unchanged.

**977 tests passing** + 9 environmental skips (was 973+9 at v0.7.4
pre-batch; +2 Q2 health regression tests, +2 R2 oscal verify
regression tests); mypy strict clean; ruff lint clean.

**Code-scanning alert delta vs v0.7.4**: 37 → 15 (22 closed).
Remaining 15 are advisory Scorecard findings + a few pre-existing
findings to triage in v0.7.6.

### Deferred from v0.7.5 (carry-forward to v0.7.6)

- **Q1 OpenSSF Best Practices Badge filing** — Allen-driven; post-
  tag once the badge is awarded.
- **D1 Dependabot batch** — PRs #11 (npm-runtime), #12 (python-dev),
  #14 (docker python 3.12→3.14), #15 (github-actions) were rebased
  but not landed inside the v0.7.5 cycle (auto-merge disabled at
  repo level + PRs went stale behind main). PR #16 (npm-dev) closed
  with rationale (combined major bumps in tailwind/typescript/eslint
  break the frontend build; need targeted single-package PRs in
  v0.7.6).
- **R1 `docs/positioning-and-value.md` quarterly re-sync** — Q3
  2026 cadence target ~July 2026; today is 2026-04-30. Slipped to
  v0.7.6.

## [0.7.4] - 2026-04-29

**Same-day hot-fix release for v0.7.3.** Same-day patch correcting
three wrong CLI invocations that shipped in v0.7.3's container-image
work + an additional pre-existing wrong invocation in the composite
action's install step (latent since v0.7.0; never surfaced because
`.github/actions/gap-analysis/` was never externally consumed in
CI before v0.7.3 added the smoke-test workflow).

The Evidentia CLI registers `version` as a SUBCOMMAND (alongside
`init`, `doctor`, `serve`, `gap`, `catalog`, `risk`, `explain`,
`integrations`, `collect`, `oscal`) — not as a `--version` flag.
The Typer-driven CLI errors with "No such option: --version Did
you mean --verbose?" exit code 2 when invoked with the flag.
Similarly the framework-catalog subcommand is `evidentia catalog`
(not `evidentia frameworks`).

### Fixed

- **`Dockerfile` line 73**: `RUN evidentia --version` →
  `RUN evidentia version`. The image build was failing with exit
  code 2 in the v0.7.3 container-build.yml workflow on every push
  to main + every PR touching the Dockerfile. **Validated**:
  ran `docker build` locally during the v0.7.4 hot-fix cycle;
  build now produces the v0.7.4 image clean. The 3 failing
  container-build.yml runs from v0.7.3 push (run IDs `25142392128`
  on push-to-main + `25142414837` + `25142442386` on dependabot
  PRs) will succeed on next-trigger after this fix lands.
- **`.github/workflows/container-build.yml`**:
  `docker run --rm evidentia:smoke --version` →
  `docker run --rm evidentia:smoke version`;
  `evidentia frameworks list | head -10` →
  `evidentia catalog list | head -10`. Workflow comment header
  also updated to match the fixed invocations.
- **`.github/actions/gap-analysis/action.yml` line 107**:
  `evidentia --version` → `evidentia version`. Pre-existing bug
  in the composite action's install step — latent since v0.7.0
  but never exercised by any external consumer. Captured as part
  of the v0.7.4 sweep so future composite-action consumers don't
  hit it.
- **`.github/workflows/action-smoke-test.yml` line 64**:
  `.venv/bin/evidentia --version` → `.venv/bin/evidentia version`.
  Same root cause; same fix.
- **`.devcontainer/devcontainer.json` `postStartCommand`**:
  `evidentia --version` → `evidentia version`. The `|| echo ...`
  fallback was masking the failure but the line was still wrong.

### Changed

- **`docs/release-checklist.md` Step 5 — Test gate**: added a new
  "**Local Docker build**" line. Any release that touches the
  `Dockerfile` or `.github/workflows/container-build.yml` MUST
  build the image locally before tag (`docker build -t
  evidentia:rc .`) — the tag-triggered `release.yml` doesn't
  exercise the Dockerfile, and the PR-triggered
  `container-build.yml` only fires after push-to-main with
  Dockerfile changes. The v0.7.3 ship missed this because the
  Dockerfile was new in that release and no prior release-checklist
  entry covered it. v0.7.4 closes the gap.

### Carry-forward (unchanged from v0.7.3)

PyPI artifacts (6 wheels + 6 sdists), CycloneDX SBOM, PEP 740
attestations, SLSA L3 build provenance attestation, Sigstore
keyless signing, all v0.7.3 features (composite action SHA-pinning,
SLSA L3 release path, v0.8.0-plan, sigstore-quickstart,
pre-commit hooks, dev container, frontend dep CVE bumps) carry
forward unchanged.

**965 tests passing** + 8 environmental skips (matches v0.7.3
baseline); mypy strict clean (86 source files); ruff lint clean.

## [0.7.3] - 2026-04-29

**The composite action hardening + docs polish release.** Closes the
OpenSSF Scorecard "Pinned-Dependencies" check end-to-end (28
SHA-pinned `uses:` refs across the composite action + every workflow
file), adds a composite-action E2E smoke test that catches future
action.yml ↔ CLI drift, lands SLSA L3 build provenance via
`actions/attest-build-provenance@v2.4.0` (restoring
`gh attestation verify` as a working verifier alongside
`pypi-attestations verify pypi`), publishes the forward
[`docs/v0.8.0-plan.md`](docs/releases/plans/v0.8.0-plan.md) (the OSS-native AI
moat) + [`docs/sigstore-quickstart.md`](docs/sigstore-quickstart.md)
end-to-end walkthrough, lands `.pre-commit-config.yaml` +
`.devcontainer/devcontainer.json` (closing the two outstanding
promises in `docs/ide-setup.md`), and ships a non-publishing
container-image build workflow + `Dockerfile` (lightweight close
of enterprise-grade L1; full ghcr.io publishing gated to a future
release with cosign signing).

Also closes the v0.7.2-deferred frontend dev-tree CVE alerts —
coordinated `vite`/`vitest`/`@vitejs/plugin-react` bump past the
plugin-react peer-chain block; `npm audit` reports 0 vulnerabilities
in both production and full trees (was 7 moderate).

**965 tests passing** + 8 environmental skips on local Windows
(GnuPG entropy + Sigstore CI-OIDC; full pass on Linux CI per
v0.7.2 baseline); mypy strict clean (86 source files); ruff lint
clean.

This release also lands per-release follow-up items: A6 README
version-history truncation, A10 `CITATION.cff` (Citation File Format
1.2.0 metadata for the GitHub "Cite this repository" widget), B4
release-checklist refresh, A3 the frontend dev-stack CVE bumps. A2
release-note backfill for v0.7.0/v0.7.1, A4 local-only
pre-rewrite-backup ref cleanup, A5 stale-issue closure all
verified-complete during the v0.7.3 cycle. A1 `/security-review`
ran clean (zero HIGH/MEDIUM findings).

The DOC4 architecture-plan refresh adds a single "Updates since
v0.7.0" callout block to
[`Evidentia-Architecture-and-Implementation-Plan.md`](Evidentia-Architecture-and-Implementation-Plan.md)
covering v0.7.1 AI hardening + v0.7.2 supply-chain visibility +
v0.7.3 composite-action hardening + v0.8.0+ forward direction.
Document body unchanged.

### Added

- **`Dockerfile`** at repo root + **`.github/workflows/container-build.yml`**
  — repo-root container image build (audit-cleanup item B2,
  lightweight variant). Single-stage `python:3.12-slim` image
  installs `evidentia[gui]>=0.7,<0.8` from PyPI as a non-root user
  (uid 1000); runs `evidentia serve` on port 8000 by default;
  override `CMD` for any other CLI subcommand. Includes the gpg +
  ca-certificates + curl system deps so the air-gap GPG path
  works inside the image. The new workflow builds the image on
  every PR touching `Dockerfile` (and on push to `main`) and runs
  4 smoke tests: `evidentia --version`, `evidentia frameworks
  list`, OCI labels populated, non-root execution (uid 1000).
  Image is **not yet published** — the workflow does
  `push: false`, `load: true`. Publishing to
  `ghcr.io/allenfbyrd/evidentia` with cosign signing is gated to
  a future release that explicitly opts in. Closes the
  documentation half of enterprise-grade L1
  ([`docs/enterprise-grade.md`](docs/enterprise-grade.md))
  ("Not currently published" → "Repo-root Dockerfile + CI
  smoke-test, not yet published").
- **`.github/dependabot.yml`** — adds a `docker` ecosystem entry
  so Dependabot tracks the new `Dockerfile`'s `python:3.12-slim`
  base image. Same Monday 06:00 ET cadence and grouped-by-batch
  pattern as the existing uv / npm / github-actions ecosystems.
  `chore(docker)` commit prefix.
- **`packages/evidentia-ui/package.json`** + regenerated
  `package-lock.json` — coordinated frontend dev-stack bump
  (audit-cleanup item A3) closing the v0.7.2 deferred dev-tree
  Dependabot alerts. Bumps:
    - `vite` `^6.4.2` → `^8.0.10`
    - `vitest` `^2.1.3` → `^4.1.5`
    - `@vitejs/plugin-react` `^4.3.3` → `^6.0.1`
    - `@vitest/coverage-v8` `^2.1.3` → `^4.1.5`
    - `@vitest/ui` `^2.1.3` → `^4.1.5`

  v0.7.2 had pinned `vite` to `^6.4.2` because Dependabot's auto-PR
  proposed `vite@8.0.10` which broke the
  `@vitejs/plugin-react@^4.3.3` peer chain (plugin-react 4 supports
  vite 4-7, not 8). Bumping plugin-react to 6 resolves the peer
  chain and lets vite 7+ ship; bumping vitest to 4 closes the
  remaining 2 dev-tree moderate alerts (vitest's bundled
  vite/esbuild). Result: `npm audit` reports 0 vulnerabilities
  across both production and full trees. Validated via
  `npm run typecheck` (clean), `npm run build` (2.73s, 281 KB JS /
  22 KB CSS gzipped — in line with prior baseline), and
  `npm run test -- --run` (6/6 vitest tests passing under v4.1.5).
- **`CITATION.cff`** — Citation File Format 1.2.0 metadata at the
  repo root (audit-cleanup item A10). Renders as a "Cite this
  repository" widget on the GitHub repo sidebar; integrates with
  Zenodo when the user opts in to software-DOI minting. Documents
  the project title, sole author + email, abstract, repository URL,
  PyPI URL, version (0.7.2), date released, license, and the 13
  domain keywords (grc, oscal, nist-800-53, fedramp, cmmc, soc2,
  compliance-as-code, gap-analysis, risk-statements, sigstore,
  slsa, python). Updated at each release alongside the `version`
  bumps in the 7 pyproject.toml files.
- **`docs/release-checklist.md` Step 7** — added 4 new line items
  surfaced by the v0.7.2 post-audit hardening (audit-cleanup item
  B4): branch-protection-on-`main` verification, `pypi` environment
  branch policy verification (`custom_branch_policies: true` with
  both `main` and `v*` allowed for tag-triggered releases),
  Dependabot week-of-ship review, and SECURITY.md
  vulnerability-coordination-flow currency check. Closes the
  release-checklist refresh promised in the v0.7.2 audit findings.

- **`Evidentia-Architecture-and-Implementation-Plan.md`** — added
  an "Updates since v0.7.0" callout block at the top of the
  architecture plan (v0.7.3 P1 deliverable DOC4) covering: v0.7.1
  AI-features hardening (`GenerationContext`, 9 new `EventAction`
  entries, typed exception hierarchy, `with_retry_async`,
  audit-trail correlation, operator identity); v0.7.2 supply-chain
  visibility + IDE config + catalog-drift fix; v0.7.3
  composite-action hardening + SLSA L3 + pre-commit hooks + dev
  container; and a forward-direction pointer to v0.8.0+ (DFAH
  harness, PRT mode, MCP server, plugin-contract scaffolding) and
  v0.9.0 (federal-compliance reserved). Document body unchanged —
  the callout block carries the per-release deltas without
  rewriting the v0.7.0 baseline.
- **`.pre-commit-config.yaml`** + companion `.yamllint` +
  `.markdownlint.yaml` — pre-commit hook configuration (v0.7.3 P1
  deliverable DOC6). Activates the same quality gates as CI on
  every commit so contributors don't push CI-failing changes by
  accident. Hooks: ruff (check + format), mypy strict,
  markdownlint-cli2, prettier (UI), yamllint, end-of-file-fixer,
  trailing-whitespace, check-yaml, check-toml, check-json,
  check-merge-conflict, check-added-large-files. Both Cursor and
  VS Code pick up the hooks automatically once
  `pre-commit install` has been run. The promise in
  `docs/ide-setup.md` "Pre-commit hooks (planned for v0.7.x+)"
  flipped to "active since v0.7.3."
- **`.devcontainer/devcontainer.json`** — guaranteed-reproducible
  contributor environment (v0.7.3 P1 deliverable DOC7). Base image
  `mcr.microsoft.com/devcontainers/python:1-3.12` (matches the CI
  matrix Python version) layered with the dev-container features
  for Node 20, GitHub CLI, and uv (Astral). `postCreateCommand`
  runs `uv sync --all-packages --frozen` + installs pre-commit
  hooks. Forwards port 8000 for `evidentia serve`. Bakes the same
  VS Code extensions the version-controlled
  `.vscode/extensions.json` recommends so contributors get a
  fully-set-up editor on first open. The promise in
  `docs/ide-setup.md` "Dev container (planned, not yet enabled)"
  flipped to "active since v0.7.3."
- **`docs/ide-setup.md`** — pre-commit hooks + dev container
  sections rewritten from "planned" to "active since v0.7.3" with
  the concrete setup commands and full hook list.
- **`docs/sigstore-quickstart.md`** — five-minute end-to-end
  walkthrough for Sigstore signing + verifying OSCAL Assessment
  Results documents (v0.7.3 P1 deliverable DOC3). Covers: install
  with `[sigstore]` extra, why Sigstore for compliance evidence,
  signing in CI via the composite action's `emit-sigstore-bundle`
  flag, signing locally via OAuth browser fallback, opportunistic
  vs strict (`--require-signature` + `--expected-identity` +
  `--expected-issuer`) verification, common identity/issuer
  combinations table for GitHub Actions / GCP / AWS / local OAuth,
  air-gap fallback to GPG, and a troubleshooting matrix. Closes
  the v0.7.0 enterprise-grade documentation gap (the only Sigstore
  docs were the CLI `--help` text and action.yml inline comments).
- **`docs/v0.8.0-plan.md`** — forward-looking release plan for the
  v0.8.0 "OSS-native AI moat" minor (v0.7.3 P1 deliverable DOC2).
  Scopes the differentiation features sketched in
  [`positioning-and-value.md`](docs/positioning-and-value.md) §13.2
  into a single ~3-month minor: DFAH determinism harness
  (`evidentia eval`), Policy Reasoning Traces mode
  (`evidentia risk generate --emit-trace`), MCP server
  (`evidentia mcp serve`), and a stable plugin contract
  (`AuthProvider` / `StorageBackend` / `MarketplaceProvider`) for
  out-of-tree extension authors. P1 closes enterprise-grade
  follow-ups (mutation testing, property-based tests, Prometheus
  `/metrics`, reproducible builds, perf benchmarks doc, anti-tamper
  guidance doc). P2 carries optional / community items
  (DSE preview, evidentia-catalogs split, HF benchmark dataset).
- **`docs/ROADMAP.md`** — adds a v0.8.0 PLANNED section pointing
  at the new plan file, and a v0.9.0 RESERVED section for the
  federal-compliance capability work (POA&M, CONMON cycle
  calendar) informed by domain-expert input.
- **`.github/workflows/release.yml`** — SLSA L3 build provenance
  attestation step (v0.7.3 P0 S3) via
  `actions/attest-build-provenance@v2.4.0`. Generated after the
  build + CycloneDX SBOM steps so a single attestation covers the
  6 wheels + 6 sdists + the SBOM. Stored under the repo's
  Attestations endpoint and verifiable by consumers via
  `gh attestation verify dist/<wheel> -R allenfbyrd/evidentia`.
  This is the SLSA-path verifier; the PEP 740 PyPI path
  (`pypi-attestations verify pypi`) continues to work
  independently. Closes the H2 enterprise-grade item ("SLSA L2+
  reproducible builds + SBOM") and restores `gh attestation verify`
  as a working verifier alongside the PEP 740 path. Adds
  `attestations: write` to the publish-pypi job permissions.
- **`docs/release-checklist.md` Step 9** (DOC1) — split the
  post-release verification block into two clearly-labeled
  verifier paths: PEP 740 (`pypi-attestations verify pypi`) for
  per-file PyPI attestations, and SLSA L3
  (`gh attestation verify`) for the build-provenance attestation
  added by S3. Documents the predicate difference so future
  reviewers know which verifier handles which path.
- **`.github/workflows/action-smoke-test.yml`** — composite-action
  E2E smoke test (v0.7.3 P0 S2). Runs the consumer-facing
  `./.github/actions/gap-analysis` against the bundled Meridian
  fintech v2 sample inventory on every PR that touches the action
  surface, the underlying CLI, or the sample data. Catches the kind
  of action.yml ↔ CLI drift that surfaced as the
  `--bundle` vs `--sigstore-bundle` mismatch in v0.7.0 Step 4.
  Uses an editable install of the PR's `evidentia-core` so the
  action runs against the same-PR CLI source rather than the
  latest PyPI release. Validates that `gap-report.json` and
  `oscal-ar.json` land with the expected structure (`assessment-results`
  root key on the AR). Sigstore is intentionally off (covered by
  release.yml + S3); `fail-on-regression: false` because Meridian
  is a demo scenario.
- **`.github/actions/gap-analysis/action.yml`** — all four
  third-party actions SHA-pinned to specific 40-char commit SHAs
  with the pinned-version recorded in trailing comments
  (`@<sha> # vX.Y.Z`). Closes the OpenSSF Scorecard
  ["Pinned-Dependencies"](https://scorecard.dev/checks#pinned-dependencies)
  check for the composite action consumed by downstream audit
  pipelines: `actions/setup-python` v5.6.0,
  `actions/cache` v4.3.0,
  `marocchino/sticky-pull-request-comment` v2.9.4, and
  `actions/upload-artifact` v4.6.2. Dependabot's
  `github-actions` ecosystem (added in v0.7.2 post-audit hardening)
  opens grouped weekly PRs to advance the pins; review release
  notes per PR before merge. v0.7.3 P0 S1 per
  [`docs/v0.7.3-plan.md`](docs/releases/plans/v0.7.3-plan.md).
- **`.github/workflows/*.yml`** — same SHA-pinning treatment
  extended across every workflow file in the repo so the
  Scorecard score reflects end-to-end pinned dependencies, not
  just the externally-consumed composite action. Affected
  workflows: `catalog-refresh.yml`, `evidentia.yml`,
  `release.yml`, `scorecard.yml`, `test.yml`. Pinned actions:
  `actions/checkout` v4.3.1, `astral-sh/setup-uv` v3.2.4,
  `actions/github-script` v7.1.0, `actions/setup-node` v4.4.0,
  `softprops/action-gh-release` v2.6.2,
  `ossf/scorecard-action` v2.4.0,
  `github/codeql-action/upload-sarif` v3.35.2, plus the four
  also used by the composite action. Total: 28 pinned refs across
  6 files. The single remaining major-version-tag-pinned ref
  (`pypa/gh-action-pypi-publish@release/v1`) is the documented
  PyPA pattern for trusted-publisher OIDC publishes — the
  release branch is maintainer-controlled and Scorecard accepts
  it as a known-secure case.

- **`SECURITY.md`** — vulnerability disclosure policy at the repo
  root (rendered under the GitHub Security tab + linked from the
  "Report a vulnerability" affordance). Documents the GitHub
  Private Vulnerability Reporting flow (preferred channel) +
  email backup, required-info checklist for reports, SLA
  (3 business days initial / 10 business days triage), supported
  versions (single-supported-patch policy with explicit
  deprecation reasons for older patches that carry vulnerable
  transitive dep ranges), 90-day disclosure timeline with
  documented flexibility (shorter for upstream-fix-then-bump per
  v0.7.2 commit `8baa93d`, longer for architectural fixes by
  mutual agreement), in/out of scope (explicitly out: AWS
  canonical-example placeholders in test fixtures, Tier-C
  placeholder catalog text, third-party deps), supply-chain
  provenance verification command (`pypi-attestations verify
  pypi`).
- **`.github/dependabot.yml`** — weekly grouped version-update
  PRs across uv (Python — covers all 7 pyproject.toml files via
  uv.lock), npm (frontend), and github-actions ecosystems.
  Single Monday-06:00-ET batch (no daily drip), grouped by
  production/development split, per-ecosystem open-PR caps
  (5/5/3). Conventional-commit prefixes (`chore(deps)`,
  `chore(deps-dev)`, `chore(actions)`). Security update PRs
  remain ungrouped (groups scoped via `applies-to:
  version-updates`) so each advisory still gets its own PR with
  clear references, per the v0.7.2 supply-chain follow-up
  pattern.
- **README.md `## Security` section** — points at SECURITY.md +
  summarizes supply-chain provenance.
- **CONTRIBUTING.md `## Reporting security issues` section** —
  routes security reports to SECURITY.md; warns against using
  the bug-report template for vulnerabilities.

### Changed

- **GitHub repo settings (operational, not in source)** —
  branch protection on `main` (required status checks: pytest x
  3 OS + ruff + mypy + frontend; `enforce_admins: false`;
  `allow_force_pushes: false`; `allow_deletions: false`).
  Dependabot security updates + Dependabot malware alerts +
  automatic dependency submission enabled. CodeQL default-config
  analysis enabled. Secret-scanning non-provider patterns +
  validity checks deferred — currently unavailable on
  personal-account public repositories.
- **`README.md`** — version-history section truncated to last three
  releases (v0.7.2 / v0.7.1 / v0.7.0) with a pointer to
  `CHANGELOG.md` for full version history (audit-cleanup item A6).
  Removes 8 entries spanning v0.5.0 through v0.2.1 plus their
  in-section install snippets. Reduces the chronology from ~150
  lines to ~30.

## [0.7.2] - 2026-04-27

**The supply-chain polish + documentation refresh release.** Adds
`OpenSSF Scorecard` weekly workflow publishing to
`securityscorecards.dev` (S4 deliverable), version-controlled
Cursor + VS Code workspace configuration for testing/validation
inline (DOC6), and fixes the long-standing catalog-drift false
positive that opened daily as issues #1, #2, #3, and #4 between
2026-04-23 and 2026-04-26 (S0 — `yaml.safe_dump(width=200)` for
byte-stable manifest emit + `--ignore-all-space` belt-and-suspenders
guard in the catalog-refresh.yml workflow). Carries the
pre-release-review refinements pass (4 MEDIUM fixes for cross-platform
IDE config + doc accuracy + a stderr warning when the regen script
silently dropped malformed catalog files).

**965 tests passing** (8 environmental skips on local Windows for
GnuPG entropy + Sigstore CI-OIDC; full suite passes on Linux CI per
the v0.7.1 baseline). mypy clean against the CI gate
(`--strict-optional` over 86 source files); ruff lint clean.

This release also adds a `.local/` per-developer scratch directory
to `.gitignore` for working notes and drafts not ready to share. The
convention follows the existing `.vscode/` split: ignore by default;
un-ignore specific files only if they're meant to be shared. See
[`docs/ide-setup.md`](docs/ide-setup.md) for the contributor-facing
IDE walkthrough.

The v0.7.2 cycle ran the full `pre-release-review` SKILL.md flow
(Pre-tag variant, all 6 steps) on top of v0.7.1's ship; produced
[`docs/v0.7.3-plan.md`](docs/releases/plans/v0.7.3-plan.md) for the next release
(carries the v0.7.1-plan-originated S1+S2+S3 composite-action
hardening items that didn't make v0.7.2 + DOC2/DOC3/DOC5 docs
polish + DOC6 pre-commit hooks + DOC7 dev container).

### Added

- **`.github/workflows/scorecard.yml`** — OpenSSF Scorecard weekly
  workflow (Mondays 06:00 UTC + on push-to-main + workflow_dispatch).
  Publishes to `securityscorecards.dev` via OIDC; uploads SARIF to
  the GitHub Security tab. Permissions follow least-privilege
  (read-all at workflow level; per-job escalations explicit).
- **`.vscode/{settings,launch,tasks,extensions}.json`** — shared
  workspace config for VS Code + Cursor: pytest discovery + run-on-save,
  mypy strict inline, ruff format-on-save + auto-fix-on-save,
  coverage gutters, 7 debug launch configs (pytest current-file /
  full-suite / single-test, evidentia serve, gap analyze, explain,
  doctor), 16 pre-canned tasks (uv sync, pytest, mypy, ruff, build,
  twine check, pre-release gate composite, evidentia doctor, serve,
  + 4 frontend tasks).
- **`.cursorrules`** — Cursor AI guardrails encoding project
  conventions (typed exception hierarchy, audit logger, network
  guard, secret scrubber, commit-attribution, publishing-authority
  discipline). Inline-enforcement sister to CONTRIBUTING.md.
- **`.editorconfig`** — cross-editor consistency for any IDE that
  honors EditorConfig: utf-8, LF, trim trailing whitespace, final
  newline, 4-space indent for Python, 2-space for JS/TS/YAML, tab
  for Makefile, hands-off for `uv.lock` + `package-lock.json`.
- **`docs/ide-setup.md`** — contributor-facing walkthrough covering
  Cursor + VS Code paths from clone-to-test-feedback in one page.
  Tooling matrix, defined tasks, defined launch configs,
  Cursor-specific guidance, troubleshooting, planned pre-commit
  hooks + dev container.
- **`docs/v0.7.3-plan.md`** — forward-looking plan for the next
  release (composite action hardening + sample-data expansion).
- **`docs/positioning-and-value.md` §16 "Version history"** — new
  section capturing per-release skip-by-reuse decisions; first entry
  documents the v0.7.2 review-for-skip with all 5 skip criteria.
- **`.gitignore` `.local/`** — new per-developer scratch directory
  for working notes and drafts not ready to share. Convention
  follows the `.vscode/` split.

### Changed

- **`scripts/catalogs/regenerate_manifest.py`** — pinned
  `yaml.safe_dump(width=200)` so manifest emit is byte-stable across
  PyYAML versions and platform locales (closes false-positive issues
  #1-#4). Also: now emits `WARN: skipped malformed catalog file
  <path>: <repr>` to stderr on `(OSError, json.JSONDecodeError)`
  rather than silently dropping the catalog.
- **`packages/evidentia-core/src/evidentia_core/catalogs/data/frameworks.yaml`** —
  one-time canonical regen at the new `width=200` setting. 174 lines
  re-flowed; zero semantic changes.
- **`.github/workflows/catalog-refresh.yml`** — drift detection now
  uses `git diff --quiet --ignore-all-space` as belt-and-suspenders
  against future PyYAML word-wrap drift across versions.
- **`.vscode/settings.json`** — removed hardcoded
  `python.defaultInterpreterPath = "${workspaceFolder}/.venv/Scripts/python.exe"`
  which only worked on Windows. Python extension auto-discovers
  `.venv/` via `python.terminal.activateEnvironment` cross-platform.
- **`docs/positioning-and-value.md`** — minor refinements per the
  v0.7.2 pre-release-review Step 5.A: corrected stamp date 2026-04-25
  → 2026-04-24 to match git, re-phrased DORA Q1 2026 reference to
  past tense ("in force since Q1 2026") since the date has now passed.

### Supply-chain follow-up — disclosed CVEs

Dependabot surfaced 6 open advisories on the v0.7.2 push. Four
addressed in this release; two transitive vitest dev-deps deferred
to v0.7.3 with documented rationale.

- **`packages/evidentia-ai/pyproject.toml`** — `litellm` floor
  bumped from `>=1.83.0,<2.0` to `>=1.83.7,<2.0`. Resolves
  three open advisories that all affect LiteLLM's proxy server
  mode (Evidentia uses LiteLLM as a client library — `from litellm
  import completion` — so reachability is theoretical, but the
  visible-signal hygiene matters):
  - `GHSA-r75f-5x8p-qvmc` CRITICAL (CVSS 9.3) — SQL injection in
    proxy API key verification path.
  - `GHSA-xqmj-j6mv-4862` HIGH — server-side template injection
    in `/prompts/test` endpoint.
  - `GHSA-v4p8-mg3p-g94g` HIGH — authenticated command execution
    via MCP stdio test endpoints (`/mcp-rest/test/connection` +
    `/mcp-rest/test/tools/list`).
- **`packages/evidentia-api/pyproject.toml`** — `python-multipart`
  floor bumped from `>=0.0.9` to `>=0.0.26`. Resolves
  `GHSA-mj87-hwqh-73pj` / `CVE-2026-40347` MEDIUM — DoS via
  oversized multipart preamble or epilogue parsing. Reachable via
  FastAPI multipart endpoints under `evidentia serve`.
- **`packages/evidentia-ui/package.json`** — `vite` bumped from
  `^5.4.9` to `^6.4.2` (resolved at `6.4.2`). Pulls `esbuild` past
  `0.24.2` transitively (resolved at `0.25.12`). Resolves the
  direct-dep paths for `GHSA-4w7w-66w2-5vf9` / `CVE-2026-39365`
  (vite path traversal in optimized-deps `.map` handling) and
  `GHSA-67mh-4wv8-2f99` (esbuild dev-server CORS bypass).
  - **Choice rationale**: Dependabot's auto-PR proposed
    `vite@8.0.10`, which broke the `@vitejs/plugin-react@^4.3.3`
    peer chain (supports vite 4–7 but not 8). `6.4.2` is the
    smallest CVE-fix version that preserves peer compatibility
    with the existing React plugin. Coordinated bump of vite to
    7+ deferred to v0.7.3 alongside `@vitejs/plugin-react`
    upgrade.
  - **Vitest transitive vite/esbuild deferred**: vitest 2.1.9
    bundles its own vite 5.4.21 + esbuild 0.21.5 in its
    dependency tree. `npm audit --omit=dev` reports 0
    vulnerabilities (production tree is clean). Bumping the
    vitest tree to a vite-6-compatible version (vitest 3+)
    deferred to v0.7.3 with the broader frontend-stack-bump
    pass.

After the bump, `npm audit --omit=dev` reports zero
vulnerabilities. The 7 remaining moderate-severity advisories
are all dev-scope (vitest test runner) and never reach
production users.

## [0.7.1] - 2026-04-26

**The AI features hardening release.** Brings `evidentia-ai`
(`risk_statements/` + `explain/`) up to the v0.7.0 collector-pattern
enterprise grade — closing the v0.7.0 BLOCKER B3 carry-over for both
AI subsystems via the typed `EvidentiaAIError` hierarchy in
`evidentia_ai.exceptions`. Adds `GenerationContext` metadata on every
AI-generated artifact (sibling of `CollectionContext` in
`evidentia_core.audit.provenance`), 9 new `evidentia.ai.*`
`EventAction` entries for ECS-structured AI audit events, bounded
retry against the shared `LLM_TRANSIENT_EXCEPTIONS` set (LiteLLM
`RateLimitError` / `APIConnectionError` / `Timeout` /
`InternalServerError` / `ServiceUnavailableError` / `BadGatewayError`),
and `run_id`-correlated audit trails so SIEM operators can join AI
failures, retries, successes, and cache hits by namespace. Best-effort
operator identity is captured via the new
`evidentia_ai.client.get_operator_identity()` helper, closing the
NIST AU-3 "Identity" gap for AI-derived artifacts.

**973 tests collected** (965 passed + 8 environmental skips on local
Windows; the 8 skips are GnuPG entropy + Sigstore CI-OIDC-only and
pass on Linux CI per the v0.7.0 baseline). Net new tests for the
v0.7.1 P0 work ≈ 116 across `tests/unit/test_ai/`,
`tests/unit/test_audit/`, and `tests/unit/test_models/`. mypy strict
clean (98 source files); ruff lint clean.

**Shipped as P0-only by deliberate scope-narrowing decision** at ship
time. The P1 (supply-chain polish — SHA-pin composite action, action
E2E smoke test, SLSA L3 build provenance, OpenSSF Scorecard) and
P2/P3 (documentation polish + community-driven items) originally
scoped for v0.7.1 in
[`docs/v0.7.1-plan.md`](docs/releases/plans/v0.7.1-plan.md) **moved to**
[`docs/v0.7.2-plan.md`](docs/releases/plans/v0.7.2-plan.md) so v0.7.1 could land
focused on the BLOCKER B3 closure without scope creep. S5 ("Sigstore
verify warning log emission") was implemented as part of P0 and S6
("`PYPI_API_TOKEN` deletion verification") landed during v0.7.0
ship-day housekeeping (verified absent post-v0.7.1) — neither carries
to v0.7.2. See [`docs/v0.7.1-plan.md`](docs/releases/plans/v0.7.1-plan.md) (now
SHIPPED) for the line-item ship summary and
[`docs/v0.7.2-plan.md`](docs/releases/plans/v0.7.2-plan.md) for the forward plan.

### v0.7.1 detail — AI features hardening

#### Added

- **`GenerationContext`** Pydantic model in
  `evidentia_core.audit.provenance`, sibling to `CollectionContext`.
  Captures per-output AI provenance: `model`, `temperature`,
  `prompt_hash` (SHA-256 of system+user prompts via the new
  `compute_prompt_hash()` helper), `run_id` (ULID),
  `generated_at` (microsecond UTC), `attempts` (network-layer retry
  count), `instructor_max_retries` (validation-layer cap),
  `credential_identity` (best-effort operator label per NIST AU-3),
  `evidentia_version`.
- **9 new `EventAction` entries** under the `evidentia.ai.*` namespace:
  `AI_RISK_GENERATED`, `AI_RISK_FAILED`, `AI_RISK_RETRY`,
  `AI_RISK_BATCH_COMPLETED`, `AI_EXPLAIN_GENERATED`,
  `AI_EXPLAIN_FAILED`, `AI_EXPLAIN_RETRY`, `AI_EXPLAIN_CACHE_HIT`,
  `AI_EXPLAIN_BATCH_COMPLETED`. Documented in `docs/log-schema.md`.
- **`with_retry_async`** decorator + **`build_retrying`** /
  **`build_async_retrying`** factory functions in
  `evidentia_core.audit.retry`, supporting async callers and
  per-call attempt tracking.
- **`event_action`** kwarg on `with_retry`/`with_retry_async` (default
  `EventAction.COLLECT_RETRY` preserves pre-v0.7.1 collector
  behaviour); AI generators pass `AI_RISK_RETRY` /
  `AI_EXPLAIN_RETRY` so SIEM operators can filter retry storms by
  namespace.
- **`evidentia_ai.exceptions`** module with the typed exception
  hierarchy (`EvidentiaAIError`, `LLMUnavailableError`,
  `LLMValidationError`, `RiskStatementError`, `RiskGenerationFailed`).
- **`evidentia_ai.client.get_operator_identity()`** helper returning
  `$EVIDENTIA_AI_OPERATOR` if set, else best-effort
  `user@hostname`. Populates
  `GenerationContext.credential_identity`.
- Optional **`generation_context`** field on
  `evidentia_core.models.risk.RiskStatement` AND
  `evidentia_ai.explain.models.PlainEnglishExplanation` (default
  `None` for v0.7.x backward compat; will tighten to required in v0.8
  with a deprecation cycle).
- Shared **`LLM_TRANSIENT_EXCEPTIONS`** tuple in
  `evidentia_ai.exceptions` so `risk_statements/` and `explain/`
  retry on identical conditions (single source of truth).
- **`ExplainError`** + **`ExplainGenerationFailed`** in
  `evidentia_ai.exceptions` (sibling of the risk-specific hierarchy
  under the shared `EvidentiaAIError` base).

#### Changed

- `risk_statements/generator.py`: replaced stdlib `logging` with
  `evidentia_core.audit.get_logger`; wrapped LLM calls in bounded
  retry against the LiteLLM transient-exception set
  (`RateLimitError`, `APIConnectionError`, `Timeout`,
  `InternalServerError`, `ServiceUnavailableError`,
  `BadGatewayError`); replaced two `except Exception` BLOCKER B3
  sites with the typed exception hierarchy; emits structured events
  for every state transition with `run_id` correlation across success,
  failure, retry, and batch-summary events. Air-gap policy violations
  (`OfflineViolationError`) propagate unchanged.
- `explain/generator.py`: same hardening pattern as
  `risk_statements/generator.py` — structured logger, `@with_retry`
  via `build_retrying`, typed exception hierarchy
  (`ExplainError`/`ExplainGenerationFailed`), `GenerationContext`
  attached on cache miss (cache hits preserve whatever was cached),
  structured `AI_EXPLAIN_GENERATED`/`AI_EXPLAIN_FAILED`/`AI_EXPLAIN_RETRY`/
  `AI_EXPLAIN_CACHE_HIT` events with `run_id` correlation. Closes
  the v0.7.0 BLOCKER B3 carry-over for the explain subsystem.

#### Breaking changes

- **`evidentia_core.models.risk` module is no longer re-exported from
  the `evidentia_core.models` package root.** Callers must now use
  `from evidentia_core.models.risk import RiskStatement, RiskRegister, ...`
  directly. This mirrors the v0.7.0 exclusion of
  `evidentia_core.models.finding` and is required to break a circular
  import (`risk.py` now references `evidentia_core.audit.provenance`,
  which already imports from `models.common`). All in-tree callers
  already use the direct submodule path; downstream callers using
  `from evidentia_core.models import RiskStatement` must update their
  imports.

#### Deserialization compatibility note

- v0.7.0 readers will **reject** v0.7.1 `RiskStatement` JSON because
  `EvidentiaModel` sets `extra='forbid'` and the new
  `generation_context` field is unknown to v0.7.0. This is the same
  forward-compat property that v0.7.0 introduced when adding
  `collection_context` to `SecurityFinding`. Mixed-version
  deployments must upgrade `evidentia-core` to v0.7.1 on every
  reader before v0.7.1 writers go live. v0.7.1 readers accept v0.7.0
  payloads cleanly (the optional field defaults to `None`).

## [0.7.0] - 2026-04-25

**The enterprise-grade release.** Closes all 10 BLOCKER items in
[`docs/enterprise-grade.md`](docs/enterprise-grade.md). Adds Sigstore/Rekor
signing, CycloneDX SBOM on every release, PyPI Trusted Publishers (OIDC)
with PEP 740 attestations on every wheel + sdist, OSCAL Assessment Results
schema conformance via [`compliance-trestle`](https://github.com/oscal-compass/compliance-trestle),
AWS IAM Access Analyzer + GitHub Dependabot collectors with explicit
blind-spot disclosures embedded in the AR back-matter, ECS-8.11 / NIST-AU-3 /
OpenTelemetry structured logs, and a consolidated GitHub Action at
`.github/actions/gap-analysis/`. The 6 v0.5.1 `controlbridge-*`
deprecation shims are removed at this release per the public migration
contract documented since v0.6.0.

**857 tests passing (8 skipped).** Includes 3 new trestle conformance
tests (`tests/unit/test_oscal/test_trestle_conformance.py`) that
round-trip the AR through pydantic.v1 with `Extra.forbid`, catching
unknown-field bugs that NIST's JSON Schema misses, plus 8 new
Sigstore-verify integration tests added during the pre-tag review
cycle (`tests/unit/test_oscal/test_verify.py`) that mock the Sigstore
client to exercise bundle detection, custom paths, identity policies,
warning emission, and require_signature satisfaction by either GPG
or Sigstore.

### Pre-tag review cycle (Steps 1-5)

Before v0.7.0 was tagged, a comprehensive 6-step review was run
against `main` to validate the release end-to-end. Outputs:

- **`docs/positioning-and-value.md`** — exhaustive ~12k-word synthesis
  of Evidentia's competitive positioning, intellectual ancestry, AI
  posture, industry voices to follow/cite/pitch, and 12-month
  direction. Compiled from 7 parallel research streams (commercial
  GRC vendors, OSS GRC ecosystem, regulatory + M&A signals, academic
  foundations, AI/LLM tools in GRC, named industry voices, internal
  capability inventory).
- **`docs/capability-matrix.md`** — 5 risk tiers + 5 surface tiers,
  functional + code-review + adversarial smoke tests. Surfaced 18
  bugs across 5 categorized buckets (CRITICAL all fixed, HIGH
  deferred to v0.7.1, MEDIUM fixed in same review, LOW accepted).
- **`docs/v0.7.1-plan.md`** — forward-looking plan for the AI features
  hardening + supply-chain polish minor release. 6-8 week ship target.

Critical bugs fixed during the review:

- **Inter-package version pins** were stale at `>=0.6.0,<0.7.0`
  across 5 pyproject.toml files (would have made `pip install evidentia
  ==0.7.0` resolve `evidentia-core` at 0.6.0). All bumped to
  `>=0.7.0,<0.8.0`.
- **LiteLLM** dep range tightened from `>=1.50,<2.0` to
  `>=1.83.0,<2.0` to exclude the compromised 1.82.7 / 1.82.8 versions
  from the March 24, 2026 PyPI supply chain incident.
- **Sigstore CLI integration**: added `--sign-with-sigstore`,
  `--sigstore-bundle`, `--sigstore-identity-token` to `evidentia gap
  analyze` (the library API existed but the CLI flag was missing).
- **Sigstore verification**: `verify_ar_file` now detects
  `<path>.sigstore.json` bundles and verifies them alongside GPG
  `.asc` signatures. New CLI flags `--check-sigstore`,
  `--sigstore-bundle`, `--expected-identity`, `--expected-issuer`.
  `evidentia oscal verify` rich + JSON output extended.
- **Composite action.yml** flag rename `--bundle` -> `--sigstore-bundle`
  to match the new CLI surface (the old flag would have failed at
  runtime).
- **Secret scrubber** patterns expanded to cover Slack tokens,
  Stripe API keys, Google API keys, npm tokens (in addition to the
  existing AWS / GitHub / JWT / generic password= shapes).
- **`oscal/signing.py`** logger consistency: switched from stdlib
  `logging` to the v0.7.0 ECS-8.11 structured logger to match
  `oscal/sigstore.py`. Both signing paths now emit comparable
  `evidentia.sign.*` events for SIEM ingestion.
- **README documentation accuracy**: corrected REST endpoint count
  (18 -> 26 routes across 12 router modules), workspace sub-package
  count (4 -> 5), CLI command list (added `gap diff`, `explain`,
  `collect`, `integrations`, `oscal verify`, `serve`, global flags).

### Deferred to v0.7.1 (with documented design rationale)

Bringing `evidentia-ai` (`risk_statements/` + `explain/`) up to the
v0.7.0 collector-pattern enterprise grade requires 4 design decisions
that benefit from focused thought, not rushed inclusion in this
release. See `docs/v0.7.1-plan.md` for the scope: typed exception
hierarchy + `@with_retry` + new `GenerationContext` type + 7 new
`EventAction` enum entries + 250+ lines of mocked LLM tests for
`risk_statements/`.

### Supply-chain hardening (v0.7.0)

- **Build provenance**: GitHub Actions workflow with OIDC identity, no
  long-lived publishing tokens.
- **Signed publish**: PyPI Trusted Publisher (OIDC). The legacy
  `PYPI_API_TOKEN` is removed from GitHub secrets after first OIDC
  publish.
- **Per-artifact attestations**: PEP 740 Sigstore attestations on every
  wheel + sdist, signed with the GitHub Actions OIDC identity and
  logged to the Rekor public transparency log. Verifiable via
  `pip install pypi-attestations` + `pypi-attestations verify-pypi
  --repository allenfbyrd/evidentia <file>` or
  `gh attestation verify <file> -R allenfbyrd/evidentia`.
- **Software bill of materials**: CycloneDX 1.6 SBOM generated from
  `uv.lock`, attached to every GitHub Release alongside the wheels.
- **Schema conformance**: `compliance-trestle>=4.0` round-trip in CI.
- **Evidence integrity**: SHA-256 digests + GPG signatures (air-gap)
  or Sigstore bundles (online) on every Assessment Results document.

### Removed — controlbridge shim packages (per the public contract)

The 6 v0.5.1 `controlbridge-*` deprecation shims published in v0.6.0
are removed from the workspace at v0.7.0 per the public migration
contract documented in README.md, RENAMED.md, and CHANGELOG.md. The
v0.5.1 shim wheels remain on PyPI for installed users (manually yanked
at the v0.7.0 ship); future builds no longer produce shim wheels.

Removed:

- `packages/shim-controlbridge/`
- `packages/shim-controlbridge-core/`
- `packages/shim-controlbridge-collectors/`
- `packages/shim-controlbridge-ai/`
- `packages/shim-controlbridge-api/`
- `packages/shim-controlbridge-integrations/`
- `tests/unit/test_rename_shims.py`

`scripts/_create_shim_packages.py` is retained for historical reference
only with a deprecation header.

### Added — Composite GitHub Action consolidation

The legacy standalone `allenfbyrd/evidentia-action` repo is archived
in favor of a composite action at `.github/actions/gap-analysis/`.
External users invoke as:

```yaml
- uses: allenfbyrd/evidentia/.github/actions/gap-analysis@v0
  with:
    inventory: inventory.yaml
    frameworks: nist-800-53-rev5-moderate,soc2-tsc
    github-token: ${{ secrets.GITHUB_TOKEN }}
```

Surface: install evidentia-core from PyPI -> run `evidentia gap analyze`
against the user's inventory -> restore base-branch baseline from
actions/cache (cache key includes `hashFiles(inventory)`) -> run
`evidentia gap diff` -> post sticky PR comment via
`marocchino/sticky-pull-request-comment@v2` -> gate merge on
regressions when `fail-on-regression: true`. Optional OSCAL AR JSON
output and Sigstore signing of the AR via the workflow's ambient OIDC
identity (requires `id-token: write`).

See [`.github/actions/gap-analysis/README.md`](.github/actions/gap-analysis/README.md)
for the full input/output surface, SHA-pinned variant for audit
pipelines, and migration guide from `evidentia-action@v1`.

### Added — Evidence chain of custody (v0.7.0 scope)

Originally planned for v0.6.0, displaced by the rename release. Every
OSCAL Assessment Results export can now carry cryptographic proof of its
evidence payload and an optional GPG signature of the document itself.

#### Exporter (`evidentia_core.oscal.exporter`)

`gap_report_to_oscal_ar(report, *, findings=None)` now accepts an optional
list of `SecurityFinding` objects. When supplied:

- Each finding is serialised to canonical JSON (sorted keys, no whitespace),
  SHA-256 digested, and embedded in `back-matter.resources[]` with
  base64-encoded content — making the AR self-contained for later
  verification with no external files required.
- The digest is stored in two places: the OSCAL-standard
  `rlinks[].hashes[]` field (`{algorithm: "SHA-256", value: "<hex>"}`)
  and an Evidentia-namespaced prop `evidence-digest` under
  `https://evidentia.dev/oscal` (value formatted as `sha256:<hex>`).
- Observations whose `control-id` prop matches a finding's `control_ids`
  get a `relevant-evidence[]` cross-reference to the resource UUID, and
  their `methods` flips from `["EXAMINE"]` to `["TEST"]` (automated
  finding, not manual examination).

Back-compat: omitting `findings=` produces the exact same AR shape as
pre-v0.7.0 — the `back-matter` block is only emitted when there are
resources to include.

#### Digest primitives (`evidentia_core.oscal.digest`)

- `digest_bytes` / `digest_file` / `digest_model` / `digest_json` — pure,
  deterministic SHA-256 helpers. `digest_model` uses Pydantic's
  `model_dump(mode="json")` plus `sort_keys=True` so two callers with
  the same input produce bit-for-bit identical hashes.
- `format_digest` / `parse_digest` — wrap and unwrap the
  `"sha256:<hex>"` OSCAL prop convention.
- `verify_bytes` / `verify_file` — compare a payload against an
  expected prop value.

#### GPG signing (`evidentia_core.oscal.signing`)

Subprocess-based wrapper around `gpg` (no new Python dependency):

- `sign_file(path, *, key_id, signature_path=None, gnupghome=None)` —
  produces an ASCII-armored detached signature at `<path>.asc` by default.
- `verify_file(path, *, signature_path=None, gnupghome=None)` — returns
  a `VerifyResult` with `valid`, `signer_key_id`, and
  `signer_fingerprint`. Signature *mismatches* return
  `valid=False` rather than raising — infrastructure errors (missing
  files, GnuPG not installed) raise `GPGError` subclasses so the two
  failure modes are distinguishable.
- `gpg_available()` — returns True iff the `gpg` binary is on PATH.
  Callers should probe this before adding sign/verify buttons in UI.

Uses `--batch`, `--pinentry-mode loopback`, `--local-user`, and
`--status-fd 1` so all invocations are non-interactive and emit
machine-readable status output. `GNUPGHOME` overrides let callers
point at a CI-scoped keyring without touching the operator's default
`~/.gnupg`.

#### Verification orchestrator (`evidentia_core.oscal.verify`)

`verify_ar_file(path, *, require_signature=False, ...)` ties the two
checks together:

1. Re-hash every embedded evidence resource and compare to stored digests.
2. If `<path>.asc` exists (or `require_signature=True` and it's missing),
   run the signature check.

Returns a `VerifyReport` with per-resource `digest_checks` and an
`overall_valid` boolean. Missing signature counts as `None` (not
checked) unless `require_signature=True`.

#### CLI

- `evidentia gap analyze` grows two flags:
  - `--findings <path>` — embed collector output in the AR with digests
  - `--sign-with-gpg <key-id>` — write a detached signature alongside
    the AR JSON
- New subcommand tree `evidentia oscal`:
  - `evidentia oscal verify <path>` — check digests + optional
    signature. Exits 0 on pass, 1 on fail. `--require-signature`,
    `--signature`, `--gnupghome`, and `--json` options.

#### Testing

- New test modules: `test_oscal/test_digest.py` (22 tests), `test_verify.py`
  (10 tests), `test_signing.py` (7 GPG round-trip tests). Signing tests
  skip gracefully via `@pytest.mark.skipif(not gpg_available())` so CI
  matrices without GnuPG still pass.
- `test_exporter.py` extended with 7 new tests pinning the v0.7.0
  evidence-embedding shape (back-matter resources, digest prop values,
  observation cross-references, method-flip behaviour).

### Changed

- Project-folder rename (development-only, not a user-visible change):
  the repository moved from `.../Claude Code/ControlBridge/` to
  `.../Claude Code/Evidentia/`. All imports, editable-install pointers,
  and bytecode caches refreshed accordingly. Bundled Vite SPA
  (`packages/evidentia-api/src/evidentia_api/static/`) rebuilt from the
  already-renamed source so the browser tab title matches the CLI.
- README status badge dropped "Phase 1 MVP" (stale since v0.2). README
  Roadmap section re-grouped into Shipped / Next / Later buckets.
  `docs/ROADMAP.md` bumped to v0.6.0 stamp; v0.5.1 reclassified as the
  deprecation-shim release; v0.6.0 reclassified as the rename release;
  Evidence chain of custody content moved to v0.7.0.

### Fixed

- Two pre-existing `mypy --strict` errors in
  `packages/evidentia-ai/src/evidentia_ai/client.py` — added `cast()`
  around `instructor.from_litellm()` so the declared `Instructor` /
  `AsyncInstructor` return types propagate under strict type-checking.

### Added — Enterprise-grade audit + compliance infrastructure (v0.7.0 scope)

Second v0.7.0 batch, targeting the enterprise-grade checklist (Big-4
audit firm, FedRAMP 3PAO adoption bar).

#### Audit module (`evidentia_core.audit`)

Four new modules power the enterprise-grade audit trail:

- `events.py` — curated `EventAction` catalog: 30 action values across
  collect / auth / config / sign / verify / manifest namespaces. Plus
  ECS enums (`EventCategory`, `EventType`, `EventOutcome`).
- `logger.py` — ECS 8.11 JSON logger with NIST SP 800-53 Rev 5 AU-3
  content coverage (what / when / where / source / outcome / identity)
  + OpenTelemetry trace correlation (`trace.id` = run_id). Secret
  scrubber for AWS access keys, GitHub tokens, JWTs, generic
  password/token patterns. Third-party log record fallback. Rich
  console (default) and JSON (opt-in) output modes.
- `retry.py` — `@with_retry` decorator built on tenacity with
  exponential backoff + jitter. Emits `evidentia.collect.retry`
  events on every attempt. Zero-backoff under `EVIDENTIA_TEST_MODE=1`.
- `provenance.py` — `CollectionContext` (per-finding provenance),
  `CollectionManifest` (per-run completeness attestation),
  `PaginationContext`, `CoverageCount`, `new_run_id()` (ULID).

CLI: global `--json-logs` flag switches all logging to ECS JSON for
SIEM ingestion. Works with Splunk / Elastic / Datadog / Sumo Logic /
Microsoft Sentinel without custom parsers.

New deps: `tenacity>=9.0`, `python-ulid>=3.0`. Both small.

#### OLIR (NIST relationship typing) on control mappings

`evidentia_core.models.common.OLIRRelationship` — all six values from
NIST OLIR Derived Relationship Mapping vocabulary (`equivalent-to`,
`equal-to`, `subset-of`, `superset-of`, `intersects-with`, `related-to`).

`ControlMapping` extended with `relationship` (default `RELATED_TO`)
and `justification` (default empty, max 1024 chars). Pre-v0.7.0
callers that construct `ControlMapping(framework, control_id)` continue
to work without changes.

`aws/mapping.py` — 27 Config rules and 25 Security Hub controls
classified with authoritative per-entry OLIR relationships + FSBP/CIS
citations. Security Hub entries use `SUBSET_OF` (per AWS's own
"Related requirements" field as the authoritative subset claim);
Config rules use a mix of `SUBSET_OF` and `INTERSECTS_WITH` per rule
semantics. Added `map_config_rule_to_control_mappings` and
`map_security_hub_control_to_control_mappings` functions.

#### SecurityFinding schema migration

`evidentia_core.models.finding.SecurityFinding`:

- `control_mappings: list[ControlMapping]` replaces
  `control_ids: list[str]`. A `@model_validator` accepts the old
  `control_ids=[...]` kwarg at construction and auto-converts to
  `RELATED_TO`-typed ControlMappings with "Pre-v0.7.0 mapping"
  justification. A `.control_ids` property preserves read compat.
- New `collection_context: CollectionContext` field; defaults to a
  synthetic `"legacy-pre-v0.7.0"` placeholder so pre-v0.7.0 callers
  keep working. Upgraded collectors pass real context.

`models/migrations/v0_6_to_v0_7.py` — read-only JSON migration helper
that detects legacy finding shapes and synthesizes v0.7.0 fields,
emitting a WARN-level log event for audit visibility.

#### Sigstore / Rekor signing

New `evidentia_core.oscal.sigstore` (opt-in via
`pip install 'evidentia-core[sigstore]'`):

- Keyless signing via Fulcio + Rekor — the bundle
  (`<artifact>.sigstore.json`) carries cert, signature, and Rekor
  inclusion proof in one file.
- Four typed error classes: `SigstoreNotAvailableError` (lib missing),
  `SigstoreAirGapError` (offline refusal), `SigstoreSigningError`,
  `SigstoreVerifyError`.
- Air-gap mode refuses Sigstore before any network IO and points
  operators at GPG for offline deployments.
- Additive to GPG, not replacement. Both can coexist on the same AR
  artifact for defence-in-depth.

`export_report()` grows `sign_with_sigstore=True` + optional
`sigstore_identity_token` to thread Sigstore signing through the
OSCAL AR export path.

#### Collector hardening (AWS Config + Security Hub + GitHub branch
protection)

- `aws/collector.py`: bare `except Exception` replaced with typed
  catches emitting discrete ECS events. `@with_retry` wraps the
  STS `GetCallerIdentity` call. New `collect_all_v2()` returns
  `(findings, manifest)`. Every SecurityFinding carries a real
  CollectionContext with the STS caller ARN + account:region.
  `collect_all()` keeps the v0.6 signature; adds `dry_run=True`.
  Security Hub findings with `Compliance.RelatedRequirements`
  referring to NIST 800-53 get promoted to `SUBSET_OF` mappings
  with justification citing AWS's native mapping.
- `github/collector.py`: 9 inline `control_ids=[...]` call sites
  migrated to OLIR-typed `ControlMapping` tables at module scope.
  Every finding carries a CollectionContext. New `collect_v2()`
  returns `(findings, manifest)` with coverage counts. `dry_run=True`
  flag added to `collect()`.

#### New collectors (v0.7.0 greenfield)

- **AWS IAM Access Analyzer**
  (`evidentia_collectors.aws.AccessAnalyzerCollector`) — supports
  ExternalAccess, UnusedIAMRole, UnusedIAMUser\*Credential,
  UnusedPermission, and Policy Validation finding types. Each type
  has a curated OLIR-typed mapping to AC-2 / AC-3 / AC-4 / AC-5 /
  AC-6 / AC-6(1) / IA-2 / IA-5(1) / SC-7 with authoritative
  justifications. **Five blind-spot disclosures** (KMS grant chains,
  S3 ACLs vs Block Public Access, service-linked role exclusion,
  unsupported resource types, finding-generation latency) are
  emitted as manifest warnings — the OSCAL exporter will promote
  them to back-matter `class="blind-spot"` resources in a future
  v0.7.x so auditors see the limits of coverage inline (Q7=Yes).
- **GitHub Dependabot alerts**
  (`evidentia_collectors.github.DependabotCollector`) — full state
  coverage (open / fixed / dismissed / auto_dismissed) with
  policy-driven dismissal handling (Tier 3): `no_bandwidth` and
  `tolerable_risk` default to ACTIVE (auditor-surfaced gaps);
  `fix_started`, `inaccurate`, `not_used` default to RESOLVED.
  Operators override via `DismissalVerdict` policy dict. Seven
  control mappings per alert (SI-2, SI-5, RA-5, SR-3, SR-11, plus
  SSDF PO.3 / PW.4 / RV.2 with GitHub Well-Architected as the
  authoritative citation source).

#### Structured logging schema (`docs/log-schema.md`)

New reference doc describing the ECS 8.11 + NIST AU-3 + OpenTelemetry
field conventions used by the audit logger. Includes the EventAction
catalog and example log records.

#### Enterprise-grade credibility checklist (`docs/enterprise-grade.md`)

30-item checklist synthesized from AWS Audit Manager, AWS Security Hub,
FedRAMP Rev 5, NIST SP 800-53 AU-3, SSAE 18, AICPA TSP, and GitHub
SSDF references. Each item tagged BLOCKER / HIGH / MEDIUM / LOW with
the Evidentia v0.7.0 implementation status.

#### CycloneDX SBOM on release (Q2=A)

Release workflow now generates a CycloneDX 1.6 JSON SBOM via
`cyclonedx-bom` and attaches it to the GitHub Release alongside the
wheel artifacts. Addresses checklist item H2 (SLSA L2+/SBOM).

#### Testing

Total suite: **862 passed, 8 skipped** (up from 657 baseline at
`e6dc94d`, +205 new tests). mypy clean across 96 source files.
ruff clean.

New test modules:

- `tests/unit/test_audit/` — 79 tests (events vocabulary, ECS
  record shape, retry semantics, provenance roundtrip).
- `tests/unit/test_models/test_olir_and_finding_schema.py` — 20
  tests (OLIR enum, ControlMapping backward compat, SecurityFinding
  control_ids kwarg shim, migration shim).
- `tests/unit/test_collectors/test_aws_olir_mappings.py` — 31 tests
  (every Config rule + every Security Hub control classified).
- `tests/unit/test_oscal/test_sigstore.py` — 10 tests (structural +
  CI-gated sign/verify integration per Q5=A).
- `tests/unit/test_collectors/test_access_analyzer.py` — 23 tests.
- `tests/unit/test_collectors/test_dependabot.py` — 34 tests.

## [0.6.0] - 2026-04-22

### Renamed from ControlBridge to Evidentia

This release is a **project rename** with no functional changes. Every
feature, CLI command, API route, and test from v0.5.0 works identically
under the new name. Only naming changes.

#### Why

The ControlBridge name collided with [controlbridge.ai](https://www.controlbridge.ai/),
a live commercial SOX 302/404 compliance platform for internal audit and
finance teams. The markets overlap directly (GRC / compliance automation,
CFO / audit-committee buyers), so continuing to use the identical name
created trademark, SEO, and buyer-confusion risks. v0.5.0 shipped days
ago with ~0 external users, so the remediation window is at its minimum.
See [RENAMED.md](RENAMED.md) for the full background.

#### What changed

- **PyPI package names:**
  - `controlbridge` → `evidentia`
  - `controlbridge-core` → `evidentia-core`
  - `controlbridge-ai` → `evidentia-ai`
  - `controlbridge-api` → `evidentia-api`
  - `controlbridge-collectors` → `evidentia-collectors`
  - `controlbridge-integrations` → `evidentia-integrations`
- **Python module names:** `controlbridge_*` → `evidentia_*` (same pattern).
- **CLI entry point:** `controlbridge` → `evidentia`. The `cb` short alias
  remains unchanged under the new `evidentia` package.
- **Frontend npm scope:** `@controlbridge/ui` → `@evidentia/ui`.
- **GitHub repositories:**
  - `allenfbyrd/controlbridge` → `allenfbyrd/evidentia`
  - `allenfbyrd/controlbridge-action` → `allenfbyrd/evidentia-action`
  - Both redirects are permanent (GitHub's built-in rename mechanism).
  - Old URLs printed on resumes, blog posts, and chat logs continue to work.
- **Config file name:** user-project `controlbridge.yaml` → `evidentia.yaml`.
  The bootstrap wizard + `evidentia init` generate the new name; the
  `.gitignore` keeps `controlbridge.yaml` ignored for migration compatibility.

#### Migration

Install the replacements:

```bash
pip install evidentia                    # CLI + library
pip install "evidentia[gui]"             # + web UI server
```

Rewrite imports:

```python
# before
from controlbridge_core.models.gap import Gap

# after
from evidentia_core.models.gap import Gap
```

If you can't migrate in one shot, the six old PyPI names stay installable
as **v0.5.1 transitional shims**. Each emits a `DeprecationWarning` on
import and forwards every attribute + submodule to the new `evidentia-*`
equivalents via `sys.modules` aliasing:

```bash
pip install controlbridge-core==0.5.1   # works; emits deprecation warning
```

Deep imports like `from controlbridge_core.models.common import EvidentiaModel`
continue to resolve to the same object as `from evidentia_core.models.common
import EvidentiaModel`. The CLI entry `controlbridge` remains available via
the shim and delegates to the new `evidentia` app.

**The shims will be yanked in v0.7.0** (~October 2026). Please migrate
within six months.

#### Added

- `packages/shim-controlbridge{,-core,-ai,-api,-collectors,-integrations}/`
  — six transitional re-export packages.
- `RENAMED.md` at repo root — canonical rename-rationale document indexed
  by Google for users searching "ControlBridge".
- `tests/unit/test_rename_shims.py` — 16 parametrised tests guarding the
  shims' DeprecationWarning + submodule-aliasing + CLI-entry-point
  behaviour until v0.7.0.
- `scripts/_rename_content.py`, `scripts/_bump_version.py`,
  `scripts/_create_shim_packages.py` — one-shot rename tooling, retained
  as historical reference for anyone auditing the rename diff.

#### Changed

- All 7 `pyproject.toml` files version-bumped `0.5.0` → `0.6.0`; inter-package
  dependency pins widened from `>=0.5.0,<0.6.0` to `>=0.6.0,<0.7.0`.
- All 7 workspace package directories renamed via `git mv`
  (history preserved).
- All 6 Python module directories (`src/controlbridge_*` → `src/evidentia_*`)
  renamed via `git mv`.
- 2,094 mechanical string replacements across 203 tracked files (lowercase,
  title-case, and uppercase variants of "controlbridge"/"ControlBridge"/
  "CONTROLBRIDGE").
- `uv.lock` + `packages/evidentia-ui/package-lock.json` regenerated from
  scratch.
- README.md gets a "Renamed from ControlBridge" banner at the very top
  so visitors arriving via GitHub's redirect understand continuity.

#### Shipped as

- 6 × `evidentia-*` wheels @ v0.6.0 (primary)
- 6 × `controlbridge-*` shim wheels @ v0.5.1 (transitional, removed v0.7.0)

## [0.5.0] - 2026-04-20

The **"Phase 2 integrations"** release. Evidentia finally wires the
long-advertised `evidentia-integrations` and `evidentia-collectors`
packages with real implementations: push gaps as Jira issues,
bidirectionally sync status, and auto-collect evidence from AWS +
GitHub. Maps every collected finding to NIST 800-53 control families.

Also extends strict mypy to the two formerly-empty shells and adds
boto3 + moto to dev deps so collector tests run out of the box.

### Added — Jira output integration

New: `pip install "evidentia-integrations"` (no extra needed — the
bundled implementation uses httpx directly rather than the heavyweight
`jira` SDK).

- **`evidentia_integrations.jira.JiraClient`** — httpx-based
  REST v3 client with `test_connection`, `create_issue`, `get_issue`,
  `list_transitions`, `transition_issue`. Secret-safe: API tokens flow
  only through HTTP basic-auth; never logged, never in response bodies.
- **`evidentia_integrations.jira.mapper`** — pure functions mapping
  ControlGap <-> Jira issue body + GapStatus <-> Jira workflow name.
  Forward mapping covers all five `GapStatus` enum values; reverse
  mapping covers the default Jira Cloud workflow plus common custom
  statuses (Blocked, In Review, Reopened, Won't Fix, WontFix, etc.).
- **`push_gap_to_jira`, `sync_gap_from_jira`** — gap-level helpers that
  combine client + mapper. Mutate `gap.jira_issue_key` on create;
  update `gap.status` + `gap.remediated_at` on sync. Return typed
  `JiraSyncOutcome` entries so CLI / API callers can render per-gap
  results without a second pass.
- **`push_open_gaps`, `sync_report`** — batch wrappers over a
  `GapAnalysisReport` with severity-filter + max-issues safety rail.
- **CLI**: `evidentia integrations jira {test,push,sync,status-map}`
- **REST API**:
  - `GET /api/integrations/jira/status` — connection probe (never returns token)
  - `GET /api/integrations/jira/status-map` — current mapping for UI
  - `POST /api/integrations/jira/push/{report_key}` — batch push
  - `POST /api/integrations/jira/sync/{report_key}` — batch sync

Credentials: `JIRA_BASE_URL`, `JIRA_EMAIL`, `JIRA_API_TOKEN`,
`JIRA_PROJECT_KEY`, `JIRA_ISSUE_TYPE` env vars.

### Added — AWS evidence collector

New: `pip install "evidentia-collectors[aws]"` (adds `boto3`).

- **`evidentia_collectors.aws.AwsCollector`** — orchestrator for
  Config + Security Hub with per-subsystem `collect_*` methods +
  `collect_all()`. Sub-collector failures are swallowed + logged so one
  bad service doesn't drop the other's findings.
- **AWS Config collector** — iterates `describe_compliance_by_config_rule`,
  then expands each non-compliant rule via
  `get_compliance_details_by_config_rule`. One SecurityFinding per
  non-compliant resource.
- **Security Hub collector** — batches `get_findings` with workflow/state
  filters. Prefers `Compliance.RelatedRequirements` for NIST 800-53 IDs
  when present (direct AWS attribution); falls back to the curated
  mapping table otherwise.
- **Control mapping** — `map_config_rule_to_controls` + `map_security_hub_control_to_controls`
  with 25+ rule/control entries covering AC/IA/SC/AU/CM/CP/SI families.
  Rule-name normalizer handles hyphenated + camelCase + underscored
  forms consistently.
- Credentials via standard boto3 chain (env / ~/.aws / instance profile).

### Added — GitHub evidence collector

New: ships in the base `evidentia-collectors` package — zero extra
deps needed (uses httpx directly; `[github]` extra remains for users
who want pygithub for custom workflows).

- **`evidentia_collectors.github.GitHubCollector`** — collects from
  a single repo: visibility, default-branch protection state, CODEOWNERS
  presence at any of three canonical paths.
- Emits findings for both compliance (PR review required, status checks
  configured, admins enforced, CODEOWNERS present — all INFORMATIONAL /
  RESOLVED) and non-compliance (unprotected default branch, missing
  CODEOWNERS, public repo — HIGH / MEDIUM / ACTIVE).
- Control mapping: SA-11 (developer security testing), CM-2/CM-3
  (baseline/change), AC-3/AC-6 (access enforcement), SI-2 (flaw
  remediation).
- Credential: `GITHUB_TOKEN` env var (personal access token or Actions
  workflow token). Public repos work unauthenticated.

### Added — collector CLI + REST API

- **CLI**: `evidentia collect {aws,github}` — writes findings as
  JSON to `--output` (default stdout) + prints a Rich summary table
  broken down by severity + source.
- **REST API**:
  - `GET /api/collectors/status` — which collectors are installed +
    whether `GITHUB_TOKEN` is set (never returns token value).
  - `POST /api/collectors/aws/collect` — run AWS collector with
    optional region/profile/subsystem flags.
  - `POST /api/collectors/github/collect` — run GitHub collector;
    request body: `{repo: "owner/repo"}`.

### Added — dev deps

- `boto3>=1.35` + `moto[all]>=5.0` in the workspace dev group so
  collector tests run without any extra install step.

### Changed

- **CI mypy target** extended from 3 packages to all 5 Python packages.
  `evidentia-integrations` and `evidentia-collectors` now
  enforce `--strict-optional` on every commit.
- **Roadmap**: v0.5.0 shipped Jira + AWS + GitHub. Okta / ServiceNow /
  Vanta / Drata shifted to v0.5.1. Evidence chain of custody still
  targets v0.6.0.

### Tests: 501 → **604 passing** (+103)

- +43 Jira mapper / client unit tests (httpx.MockTransport-backed)
- +14 Jira sync helper tests (fake JiraClient via MagicMock)
- +8 Jira REST-endpoint integration tests (TestClient)
- +22 AWS collector tests (MagicMock paginators + curated mapping)
- +12 GitHub collector tests (httpx.MockTransport)
- +4 collector REST-endpoint tests

Frontend test count unchanged (6 Vitest).

### Migration

None — v0.5.0 is a strict feature add. Inter-package pins bump from
`>=0.4.0,<0.5.0` to `>=0.5.0,<0.6.0` across every package; existing
v0.4.x installs need to upgrade all six packages in lockstep (which
`pip install --upgrade evidentia` does automatically).

## [0.4.1] - 2026-04-19

Completes the v0.4.0 "Accessible GRC" release — adds every interactive
page the v0.4.0-alpha.1 backend exposed over REST. Non-technical users
can now run gap analysis, diff reports, generate risks, and edit
configuration entirely in the browser without ever touching the CLI.

Also ships the reusable GitHub Action as a separately-published repo
(`allenfbyrd/evidentia-action@v1`) and fixes three mypy regressions
that slipped into `evidentia-api` routers on the alpha.1 release.

### Added — interactive web UI

- **Three-path onboarding wizard on Home page** (Zustand state machine):
  - "Try sample data" — guides through the Meridian v2 walkthrough
  - "Upload inventory" — drag-drop file picker, auto-detects format
  - "Start from scratch" — 4-question wizard (industry / hosting /
    data types / regulatory) -> POST /api/init/wizard -> previews
    all three generated YAMLs with copy-to-clipboard
- **Gap Analyze page** — framework multi-select (89 catalogs filterable),
  file upload OR server-side path, organization / system_name overrides,
  run button -> TanStack Table with sortable columns + global filter +
  severity/effort/priority badges.
- **Gap Diff page** — two-report picker from gap store, summary cards
  (opened / closed / severity↑ / severity↓ / unchanged), regression
  alert, filterable per-entry table. Matches the CLI's `gap diff`
  output exactly.
- **Risk Generate page** — SSE-streamed per-gap progress. POSTs to
  `/api/risk/generate` and reads the `text/event-stream` response via
  `ReadableStream` + `TextDecoder`, parsing each `data: {...}` frame
  into a progress row. Supports cancel mid-stream; fails cleanly on
  offline-mode violations.
- **Settings edit form** — validated PUT to `/api/config`. Writes
  `evidentia.yaml` server-side; CLI + GUI both pick up changes.
  LLM-provider and air-gap sections stay read-only (env-var sourced).

### Added — separate reusable GitHub Action

- New repo: [`allenfbyrd/evidentia-action`](https://github.com/allenfbyrd/evidentia-action)
  at v1.0.0 + floating `v1` pointer. One-line replacement for the
  80-line drop-in workflow template from v0.3.0:
  `uses: allenfbyrd/evidentia-action@v1`.
- Shipped from `scripts/evidentia-action-skeleton/` which remains
  as the authoritative source for the action's files; future changes
  propagate via `cp -r` + tag.

### Added — shadcn/ui primitives

- `input.tsx`, `label.tsx`, `textarea.tsx`, `switch.tsx`, `tabs.tsx`,
  `alert.tsx`, `progress.tsx` — Radix-based, matching shadcn New York
  preset. WCAG 2.1 AA via underlying Radix primitives.

### Added — Vitest coverage

- `src/lib/utils.test.ts` — `cn()` behavior (Tailwind merge, falsy
  filtering, object syntax)
- `src/lib/severity.test.ts` — severity-rank ordering + badge mapping

Frontend CI now runs 6 passing tests. Deeper component coverage
queued for v0.4.2.

### Fixed

- **Three mypy regressions in evidentia-api routers** (caught by
  the `typecheck` job on CI, not reproduced locally until now):
  - `routers/gaps.py`: `valid` helper missing a type annotation
  - `routers/risks.py`: passed `yaml.safe_load(...)` dict where
    `RiskStatementGenerator.generate_async` expected a typed
    `SystemContext` — now loads via `SystemContext.from_yaml(path)`
    and emits a clear SSE error if no context file is provided.
  - `routers/explain.py`: called non-existent `gen.explain(...)` —
    actual method is `generate(control, framework_id, refresh)`.

### Tests: 501 passing (unchanged)

Frontend: +6 Vitest tests. Backend: unchanged at 501 pytest (mypy
regressions were caught at CI-time, not via tests).

### Migration

None — v0.4.1 is a strict feature add on top of v0.4.0. Inter-package
pins stay at `>=0.4.0,<0.5.0`.

## [0.4.0-alpha.1] - 2026-04-19

The **"Accessible GRC"** release — Evidentia grows beyond the CLI.
Adds a FastAPI REST server, a React + shadcn/ui web UI (localhost-only,
WCAG 2.1 AA via Radix primitives), an air-gapped mode (`--offline`
flag + `doctor --check-air-gap` validator), and a new sixth workspace
package (`evidentia-api`). The web UI is installable via the new
`[gui]` extra: `pip install "evidentia[gui]"` then
`evidentia serve`.

This `alpha.1` ships the backend end-to-end + the read-only web UI
surface (Home / Dashboard / Frameworks / Settings). Interactive pages
(onboarding wizard, Gap Analyze form, Gap Diff picker, Risk Generate
streaming) land in `alpha.2`. The full `v0.4.0` release is gated on
Playwright E2E coverage and a fresh-venv smoke test on
Windows/macOS/Linux.

### Added

- **New workspace package `evidentia-api`** (`packages/evidentia-api/`)
  shipping a FastAPI app with 18 endpoints under `/api/*`. The `[gui]`
  optional extra on the meta-package pulls it in:
  `pip install "evidentia[gui]"`.
- **New CLI subcommand `evidentia serve`** — launches uvicorn serving
  both the REST API and the bundled React SPA from `127.0.0.1:8000`
  (localhost-only by default; `--host 0.0.0.0` emits a security warning).
  Flags: `--port`, `--host`, `--dev` (permissive CORS for Vite HMR),
  `--no-browser`, `--reload`.
- **Global `--offline` flag on every command.** Wires through to the new
  `evidentia_core.network_guard` module; when set, any attempted LLM
  or network call to a non-loopback / non-RFC-1918 host raises
  `OfflineViolationError` before network IO is issued. Works with Ollama
  (localhost:11434), vLLM, and custom OpenAI-compatible endpoints on
  private IPs.
- **`evidentia doctor --check-air-gap`** — per-subsystem posture
  report (LLM client, catalog loader, AI telemetry, gap store, web UI).
  Renders as a Rich table in the CLI and as JSON via
  `POST /api/doctor/check-air-gap`.
- **Web UI pages (v0.4.0-alpha.1 scope):**
  - `/` — Home / quick-nav cards to Frameworks, Dashboard, Settings
  - `/dashboard` — historical gap reports + top-line metrics
  - `/frameworks` — 82-framework browser with tier / category / free-text filters
  - `/frameworks/:id` — framework detail with full control list
  - `/settings` — config view + LLM-provider presence + air-gap posture
- **18 REST endpoints under `/api/*`:** health, version, config (GET/PUT),
  doctor (GET, `/check-air-gap`), llm-status (presence only — never
  returns key values), frameworks (list, detail, single-control), gaps
  (analyze, reports list, single-report, diff), risks (`/generate` SSE),
  explain (`/{framework}/{control_id}` SSE), init-wizard.
- **Shared `evidentia_core.init_wizard` module** — starter YAML
  generators + deterministic framework recommender. The CLI
  `evidentia init` and GUI `/api/init/wizard` endpoint now produce
  identical files from the same code path. Presets:
  `soc2-starter`, `nist-moderate-starter`, `hipaa-starter`,
  `cmmc-starter`, `empty`.
- **`evidentia_core.config`** moved from the CLI meta-package
  (`evidentia.config`) into `evidentia-core` so both the CLI
  and the API backend consume it without a circular dependency. A
  transparent re-export shim at the old location keeps existing
  `from evidentia.config import ...` imports working unchanged.
- **Hatchling build hook** (`packages/evidentia-api/hatch_build.py`)
  that drives `npm run build` in `packages/evidentia-ui/` and copies
  `dist/*` into the Python package's `static/` directory before wheel
  assembly. Set `EVIDENTIA_SKIP_FRONTEND_BUILD=1` to bypass for
  Python-only build matrices.
- **New workspace directory `packages/evidentia-ui/`** — Vite + React
  + TypeScript + shadcn/ui frontend. Not a Python workspace member;
  builds via `npm run build`. Stack: React 18, Vite 5, Tailwind CSS,
  shadcn/ui (Radix primitives), TanStack Query / Table / Virtual,
  React Router 6, Zustand, React Hook Form + Zod, Recharts.

### Changed

- **Roadmap shuffle (`docs/ROADMAP.md`):** GUI pulled forward from v0.6.0
  to v0.4.0; `--offline` flag pulled forward from v0.5.0 to v0.4.0;
  Phase 2 integrations (Jira, AWS, GitHub, Okta, ServiceNow, Vanta,
  Drata) shifted right to v0.5.0; evidence chain of custody (SHA-256 +
  GPG) shifted right to v0.6.0. See roadmap for the full shape.
- **`evidentia_ai.client.get_instructor_client`** now wraps
  `litellm.completion` / `acompletion` with an offline guard. When
  offline mode is on, cloud LLM calls raise
  `OfflineViolationError` before any network IO.
- **Meta-package `evidentia` deps:** removed `fastapi>=0.115`,
  `uvicorn[standard]>=0.30`, `python-multipart>=0.0.9` (moved to
  `evidentia-api` where they're actually used).
- **`evidentia init` defaults:** `--frameworks` now defaults to
  `nist-800-53-rev5-moderate,soc2-tsc` (was
  `nist-800-53-mod,soc2-tsc`); new `--preset` flag accepts the five
  wizard presets above; new `--organization` flag for headless use.
- **CI test workflow** (`.github/workflows/test.yml`): new `frontend-test`
  job runs TypeScript typecheck + Vite build on Node 20; existing mypy
  target list extended to include `evidentia-api`.
- **CI release workflow** (`.github/workflows/release.yml`): adds Node 20
  setup + SPA-bundled-in-wheel verification step before PyPI publish.

### Fixed

- **Windows cp1252 encoding** on `evidentia --help`: the
  pre-existing `--config` help string used `\u2192` (→) which crashed
  legacy Windows consoles. Replaced with ASCII `->`. Same class of fix
  as v0.3.1's `gap diff --format console` normalization.

### Tests: 392 → **501 passing** (+109)

- `+43` from `evidentia_core.network_guard` (host classifier, URL
  guard, LLM-model guard, offline-mode toggle + context manager).
- `+30` from `evidentia_core.init_wizard` (3 YAML generators + the
  framework recommender's decision tree).
- `+36` from `evidentia-api` FastAPI TestClient coverage (basic
  endpoints, frameworks browser, config read/write, init-wizard,
  gap analyze/reports/diff, SSE endpoint validation, OpenAPI schema).

### Migration

- **Library users importing `evidentia.config`**: no change needed
  (shim re-export). For new code, prefer the canonical
  `evidentia_core.config` import.
- **Users of `evidentia init`**: default framework list changed
  from the legacy 16-control NIST sample to the full Rev 5 Moderate
  baseline; supply `--frameworks nist-800-53-mod,soc2-tsc` to keep the
  old behavior.
- **CI consumers building from source**: install Node 20+ in the
  environment (or set `EVIDENTIA_SKIP_FRONTEND_BUILD=1` when Node
  is unavailable; the wheel will serve a dev-placeholder page in lieu
  of the SPA).

## [0.3.1] - 2026-04-19

Comprehensive examples + dogfooded GitHub Action + one latent-bug fix
surfaced by the new integration tests. No new features, no breaking
API changes; scope is "prove every v0.3.0 feature works end-to-end
against realistic data."

### Added — three realistic end-to-end scenarios

- **`examples/meridian-fintech-v2/`** — 48-control inventory against
  `nist-800-53-rev5-moderate` + `soc2-tsc` + `eu-gdpr`. Baseline
  (`my-controls.yaml`) + PR branch (`my-controls-pr.yaml`) engineered
  to produce every `gap diff` classification (opened + closed +
  severity_increased + severity_decreased + unchanged). Ships with
  pre-generated `snapshots/baseline.json` + `snapshots/pr-branch.json`
  + `snapshots/pr-diff.md` for zero-setup demo. Uses the v0.2.1
  `evidentia.yaml` schema (flat `frameworks:`, `llm.model`,
  `organization`, `system_name`). Mixes NIST-pub (`AC-2(1)`) and
  NIST-OSCAL (`ac-2.3`) ID conventions to exercise the normalizer.
  `user-catalog-demo/soc2-tsc-licensed.json` is a fake "licensed
  AICPA copy" fixture for the `catalog import` shadow-precedence
  demo.

- **`examples/acme-healthtech/`** — 34-control HIPAA-covered-entity
  scenario. Frameworks: `hipaa-security` + `hipaa-privacy` +
  `hipaa-breach` + `nist-800-53-rev5-moderate`. Showcases HIPAA's
  `164.308(a)(1)(i)` dotted-section ID style and multi-rule cross-
  framework efficiency where one control satisfies 3–4 frameworks.

- **`examples/dod-contractor/`** — 30-control CMMC Level 2 +
  NIST 800-171 Rev 2 scenario for DoD-contract workflows. Uses
  `CMMC.L2-3.1.1`-style prefixed IDs alongside plain `3.1.1`
  dotted IDs to exercise both conventions in one report. Includes
  a realistic DIBCAC-style gap (SIEM correlation missing).

- **`examples/WALKTHROUGH.md`** — tour document with exact command
  sequences for every v0.3.0 feature, keyed to each scenario.

- **`scripts/demo/generate_snapshot_pair.py`** — regeneration helper
  that rebuilds Meridian v2's `baseline.json` / `pr-branch.json` /
  `pr-diff.md` from the committed inventories. Use it after a
  NIST catalog refresh to keep the README's expected counts in sync.

- **`.github/workflows/evidentia.yml`** — Evidentia dog-
  fooding its own GitHub Action. On every PR touching the Meridian
  v2 inventory or the bundled catalogs, the workflow runs `gap
  analyze` + `gap diff` and posts the result as a PR comment;
  `--fail-on-regression` gates merging. Uses the local `uv sync`
  build so the action runs against whatever's on the PR branch,
  not the last-published PyPI wheel.

### Added — integration tests

- `tests/integration/test_examples/test_examples_smoke.py` — 8 cases
  covering each scenario's `gap analyze` pipeline, the Meridian v2
  `gap diff` every-classification regression guard, CSV inventory
  parse, and config-loader deprecation behavior (legacy meridian
  emits DeprecationWarning on its v0.1.x yaml schema; Meridian v2
  emits no warnings on the v0.2.1 schema).

### Fixed — `_is_open` gap-status filter on in-memory diff path

`evidentia_core.gap_diff._is_open()` used `str(gap.status)` to
compare against `GapStatus.OPEN.value`. On the JSON-roundtrip path
(CLI: `analyze` → save JSON → load JSON → `diff`), Pydantic
coerces the enum to its string value and the comparison works.
On the in-memory path (library users calling `compute_gap_diff()`
directly against freshly-computed `GapAnalysisReport`s with
`use_enum_values=True` active), `gap.status` is still a `GapStatus`
instance and `str(enum)` returns `"GapStatus.OPEN"` rather than
`"open"` — so `_is_open()` returned `False` for every gap and the
diff summary reported all zeros. The v0.3.1 fix normalizes via
`gap.status.value if isinstance(gap.status, GapStatus) else ...`
so both paths work identically. Flagged by the new Meridian v2
every-classification integration test — this bug never surfaced
in v0.3.0 because no test exercised the in-memory path.

### Fixed — Windows console Unicode handling in `gap diff` output

The v0.3.0 Rich console renderer used Unicode glyphs (`✗`, `✓`,
🆕, 📈) that crashed on Windows legacy consoles (cp1252 encoding):
`UnicodeEncodeError: 'charmap' codec can't encode character '\u2717'`.
v0.3.1 uses ASCII-only glyphs in the Rich path (`FAIL` /
`PASS` / section headers without emoji). The markdown and
github-annotation renderers keep their emoji — those target
UTF-8-clean surfaces (PR comments, Actions logs).

### Changed

- **Legacy `examples/meridian-fintech/`** gets a deprecation
  banner at the top of its README pointing at
  `examples/meridian-fintech-v2/`. No files deleted — all existing
  links still work.

### Tests: 384 → **392 passing** (+8)

New integration tests exercise the examples + config-loader
deprecation path end-to-end.

## [0.3.0] - 2026-04-17

The **"compliance-as-code" release.** Two user-facing feature areas plus
deprecation cleanup and a fully-strict mypy CI gate. No breaking API
changes to existing commands; new commands and a removed deprecated
enum.

### Added — PR-level compliance checking: `evidentia gap diff`

Compare two :class:`GapAnalysisReport` snapshots and classify each gap
into one of five states (opened, closed, severity_increased,
severity_decreased, unchanged). Drop-in for CI/CD pipelines: every pull
request can now run `evidentia gap diff --fail-on-regression` to
block merges that make the compliance posture worse.

- New module `evidentia_core.gap_diff` with `compute_gap_diff()`,
  `render_markdown()` (PR-comment-friendly), and
  `render_github_annotations()` (`::error::` / `::warning::` / `::notice::`
  lines that surface inline on the Actions Checks page).
- New models `GapDiff`, `GapDiffEntry`, `GapDiffSummary` (all Pydantic-
  validated and JSON-serializable).
- New CLI: `evidentia gap diff [--base PATH] [--head PATH]
  [--fail-on-regression] [--format console|json|markdown|github]
  [--output PATH]`. When `--base` / `--head` are omitted, auto-picks
  the two most-recent reports from the v0.2.1 gap store.
- **Control-ID normalization in diff**: a gap `AC-2(1)` in base and
  `ac-2.1` in head is correctly recognized as the same gap (uses the
  v0.2.1 normalizer, no false opened+closed pair).
- **Status-aware**: REMEDIATED / ACCEPTED / NOT_APPLICABLE gaps are
  excluded from the diff (they're not "open gaps" to regress on). An
  ACCEPTED gap in base that re-appears OPEN in head counts as a
  regression (acceptance was revoked).
- **GitHub Action scaffolding**: new `docs/github-action/README.md`
  (full setup guide) + `docs/github-action/workflow-example.yml`
  (drop-in `.github/workflows/evidentia.yml` template). The
  companion reusable action `allenfbyrd/evidentia-action` is
  scoped for v0.3.1.

### Added — Plain-English control explanations: `evidentia explain`

Translate authoritative-but-opaque framework control text into
actionable engineer-and-executive language. Every explanation is
cached on disk per (framework, control, model, temperature) tuple —
you pay the LLM cost once per lookup.

- New module `evidentia_ai.explain` with:
  - `PlainEnglishExplanation` Pydantic model (strict schema: plain
    English summary, why-it-matters paragraph, 3-8 what-to-do bullets,
    effort estimate, optional common-misconceptions paragraph).
  - `ExplanationGenerator` — Instructor-backed LLM pipeline on top of
    LiteLLM. Works with any LiteLLM-supported provider
    (OpenAI / Anthropic / Google / Ollama / etc).
  - Disk cache at `<platformdirs-cache>/evidentia/explanations/`
    keyed by SHA-256 of (framework, control, model, temperature).
    Override via `EVIDENTIA_EXPLAIN_CACHE_DIR`.
- New CLI: `evidentia explain control <id> [--framework FW]
  [--model MODEL] [--refresh] [--format panel|markdown|json]
  [--output PATH]`. Pre-flight check warns if no API-key env var
  matches the picked model (e.g., using `claude-*` without
  `ANTHROPIC_API_KEY`).
- Cache management: `evidentia explain cache where` (prints the
  cache directory), `evidentia explain cache clear` (wipes it).
- Reads defaults from `evidentia.yaml` using the v0.2.1 config
  loader (flag > env > yaml > built-in default).

### Changed

- **`FrameworkId` enum removed** from `evidentia_core.models.common`.
  Deprecated in v0.2.0 with a module-level `__getattr__` that emitted
  `DeprecationWarning`; v0.3.0 drops the enum and the getattr hook
  entirely. `ControlMapping.framework` has always been `str`; users
  who were relying on the enum value should use the plain string
  framework ID (e.g., `"nist-800-53-rev5"`) or
  `evidentia_core.catalogs.manifest.load_manifest()` for
  programmatic discovery.
- **mypy CI job flipped from advisory to strict.** v0.2.1 added
  `--strict-optional` as `continue-on-error: true` to avoid blocking
  releases on pre-existing annotation gaps; v0.3.0 fixed those 7
  gaps and dropped the `continue-on-error`. Enabled the
  `pydantic.mypy` plugin in `[tool.mypy]` so every
  `Model.model_validate*()` return type is correctly inferred.
  Added `types-PyYAML` and `pydantic` to the dev dependency group so
  mypy can find them.
- **`evidentia gap analyze`**: no behavior change, but the gap
  store write at the end of each run is now a required dependency
  of `gap diff`'s auto-picker. Unchanged from v0.2.1 users'
  perspective.

### Tests: 352 → **384** passing (+32 new)

- `tests/unit/test_gap_analyzer/test_gap_diff.py` — 16 cases covering
  every diff-status classification, control-ID normalization across
  notation styles, REMEDIATED/ACCEPTED status handling, sort order,
  and both Markdown / GitHub-annotation renderers.
- `tests/unit/test_ai/test_explain.py` — 19 cases covering the
  explanation cache (key determinism, model/temperature sensitivity,
  corruption handling), `ExplanationGenerator` behavior (cache hit
  skips LLM, refresh bypasses cache, echo-field defensive override),
  and the `PlainEnglishExplanation` schema's strict-validation edges.
- `tests/unit/test_models/test_framework_id_deprecation.py` — removed
  (the deprecation path and the enum are both gone).

### Infrastructure / hygiene

- Inter-package dependency pins bumped from `>=0.2.0,<0.3.0` to
  `>=0.3.0,<0.4.0` across all 5 packages.
- `scripts/catalogs/` generator scripts unchanged — v0.2.1 NIST
  bundling is stable.

### Known follow-ups (tracked in `docs/ROADMAP.md`)

- **Reusable `allenfbyrd/evidentia-action`** — the full GitHub
  Action wrapper. v0.3.0 ships the CLI; v0.3.1 will add the one-line
  `uses:` wrapper so users don't need the 80-line workflow in
  `docs/github-action/workflow-example.yml`.
- **PyPI Trusted Publisher (OIDC) migration** — still pending PyPI-
  side UI configuration. v0.3.0 continues using the API token.

## [0.2.1] - 2026-04-16

Correctness and integrity release. Follow-up to the v0.2.0 Phase 1.5
big-bang: fixes bugs an external code audit surfaced, bundles the full
NIST SP 800-53 Rev 5 catalog (1,196 controls + 4 resolved baselines),
adds 221 new tests, and lights up a working `evidentia.yaml`
project-config loader. No breaking API changes — all additions are
either additive (new CLI flags, new config keys) or transparent
(richer data, better defaults).

See `docs/ROADMAP.md` for the v0.3.0+ plan.

### Added

- **Full NIST SP 800-53 Rev 5 catalog** bundled verbatim from the CC0
  `usnistgov/oscal-content` repository at pinned tag `v1.4.0`. Ships as
  `nist-800-53-rev5.json` (1,196 controls across 20 families, including
  all enhancements) plus 4 resolved baseline catalogs:

  | Framework ID                    | Controls (inc. enhancements) | Use case                     |
  |---------------------------------|------------------------------|------------------------------|
  | `nist-800-53-rev5-low`          | 149                          | Low-impact FISMA systems     |
  | `nist-800-53-rev5-moderate`     | 287                          | Most federal / FedRAMP Mod   |
  | `nist-800-53-rev5-high`         | 370                          | High-impact FISMA / FedRAMP High |
  | `nist-800-53-rev5-privacy`      | 102                          | Privacy overlay              |

  Resolution uses the OSCAL profile resolver shipped in v0.2.0 (plus
  the fragment-href back-matter fix described under **Fixed** below).
  New script `scripts/catalogs/fetch_nist_oscal.py` regenerates these
  at release time against a pinned upstream tag.

- **FedRAMP baselines (`fedramp-rev5-low/moderate/high/li-saas`)** now
  carry real NIST 800-53 control text. v0.2.0 shipped these as
  pointer-only catalogs where every description was literally
  "See nist-800-53-rev5 catalog for full control text". v0.2.1 resolves
  each FedRAMP control ID against the bundled NIST catalog and
  substitutes real titles + descriptions (1,008 control descriptions
  replaced; zero unresolved).

- **Hybrid effort estimator** (`GapAnalyzer._estimate_effort`). v0.2.0
  used only a structural complexity score derived from
  `len(enhancements) + len(assessment_objectives)`, which was zero for
  every bundled catalog except the new NIST OSCAL one — meaning every
  gap scored `LOW` and the priority formula silently collapsed to
  `severity × (1 + 0.2 × cross_fw_count)`. The replacement is a
  three-layer cascade: structural score → keyword presence in the
  description → description-length fallback. See
  `docs/architecture/effort-estimation.md` for keyword lists and
  scoring rationale.

- **`evidentia.yaml` project-config loader** (`evidentia/config.py`).
  `evidentia init` has generated this file since v0.1.0 but no
  subcommand read it. v0.2.1 walks CWD → parents looking for the first
  `evidentia.yaml`, validates a strict schema, and applies values
  via precedence: **CLI flag > env var > yaml > built-in default**.
  Honored keys for v0.2.1:

  - `organization` / `system_name` — auto-populates inventory metadata
  - `frameworks:` — default set for `gap analyze`; CLI `--frameworks`
    replaces (does not union)
  - `llm.model` / `llm.temperature` — defaults for `risk generate`;
    overridden by env `EVIDENTIA_LLM_MODEL` / `EVIDENTIA_LLM_TEMPERATURE`

  Legacy v0.2.0 keys (`storage:`, `logging:`, nested `frameworks.default:`)
  are accepted without validation errors; `frameworks.default` triggers
  a deprecation warning pointing at the flattened v0.2.1 shape.
  `${ENV_VAR}` interpolation is supported in any string value.

- **Persistent gap report store** (`evidentia_core/gap_store.py`).
  Every `gap analyze` run writes a canonical snapshot to
  `<platformdirs>/evidentia/gap_store/<hash>.json`. `risk generate
  --gap-id GAP-…` (without `--gaps`) now loads the most-recent report
  from the store automatically. Override location via
  `EVIDENTIA_GAP_STORE_DIR`.

- **`--organization` / `--system-name` CLI flags on `gap analyze`**.
  Override inventory metadata for CSV-sourced runs (which previously
  hardcoded `"Unknown Organization (from CSV)"`) or when the inventory
  file's org name doesn't match the report recipient.

- **Placeholder-catalog warning**. Running `gap analyze` against a
  Tier-C stub catalog (e.g., `soc2-tsc`) now emits a prominent
  `UserWarning` telling users the control text isn't authoritative and
  pointing them at `evidentia catalog import` to load their
  licensed copy.

- **mypy CI job** (`.github/workflows/test.yml`). Runs `mypy --strict-optional`
  against `packages/evidentia-core/src` and
  `packages/evidentia/src`. Advisory-only for v0.2.1 (`continue-on-error`)
  because the existing v0.1.x codebase has some untyped helpers; will be
  tightened in v0.3.0.

- **221 new tests, bringing total from 131 → 352 passing**. New suites:

  - `tests/unit/test_gap_analyzer/test_effort_estimator.py` — 44 cases
    covering structural layer, all keyword substitutions, length fallback,
    regression guard for the v0.2.0 "everything is LOW" bug.
  - `tests/unit/test_gap_analyzer/test_priority_math.py` — 85 cases
    parameterized over every severity × effort × cross-fw-count
    combination, asserting priority matches the documented formula
    exactly.
  - `tests/unit/test_gap_analyzer/test_gap_store.py` — 14 cases for
    the persistent gap-store facility (directory resolution
    precedence, hash-key determinism, roundtrip integrity, latest-by-mtime
    lookup).
  - `tests/unit/test_oscal/test_profile_resolver.py` — 12 cases for
    OSCAL profile resolution edge cases (relative paths, `file://` URIs,
    fragment-href back-matter lookup, JSON-rlink preference,
    include/exclude filters, override IDs, missing-import errors).
  - `tests/unit/test_oscal/test_exporter.py` — 5 cases pinning the
    shape of OSCAL Assessment Results exports.
  - `tests/unit/test_config.py` — 24 cases for the new
    `evidentia.yaml` loader (schema validation, precedence chain,
    legacy-shape warnings, env-var interpolation).
  - `tests/unit/test_models/test_control_id_normalization.py` — 20
    cases covering the NIST-publication style (`AC-2(1)(a)`) vs.
    NIST-OSCAL style (`ac-2.1.a`) normalization added to support the
    bundled NIST catalog.
  - `tests/integration/test_cli/test_catalog_cli.py` — 12 cases for
    the v0.2.0 CLI subcommands (`import`, `where`, `license-info`,
    `remove`, `list --tier`, `list --category`, shadow-resolution,
    duplicate-import behavior, `doctor`, `version`) that previously had
    zero coverage.

- **`docs/ROADMAP.md`** — forward plan for v0.3.0 through v0.6.0+ with
  scope-locked priorities (compliance-as-code diff, plain-English
  explanations, Phase 2 integrations, air-gapped mode, evidence chain
  of custody, etc.).

- **`docs/architecture/effort-estimation.md`** — design doc for the new
  hybrid estimator so future reviewers don't re-derive the keyword
  lists from code.

### Fixed

- **OSCAL profile resolver — back-matter fragment href resolution.**
  v0.2.0's resolver rejected `href: "#<uuid>"` references (raising
  `ProfileResolutionError: Fragment-only hrefs not yet supported`),
  which meant every real-world OSCAL profile (including every NIST
  baseline) couldn't be resolved. v0.2.1 looks up the UUID in the
  profile's `back-matter.resources[].uuid`, walks the first JSON-media
  `rlinks[].href`, and follows it. Falls back to the first non-empty
  rlink when no JSON-flagged entry exists.

- **Dual control-ID convention support.** NIST publications render
  enhancement IDs as `AC-2(1)(a)`; NIST OSCAL renders them as
  `ac-2.1.a`. v0.2.0's `ControlCatalog.get_control()` was strict
  (did a `.upper()`-only lookup), so users typing one style against a
  catalog indexed in the other got `None`. v0.2.1 normalizes both via
  a new `_normalize_control_id()` helper: both
  `catalog.get_control("AC-2(1)(a)")` and
  `catalog.get_control("ac-2.1.a")` resolve to the same control.

- **`evidentia.yaml` is now actually read by subcommands** (see
  **Added** above).

- **`risk generate --gap-id` no longer unconditionally errors.** The
  new gap-store lookup resolves `--gap-id` against the last-saved
  report when `--gaps` is omitted. Provides a clear message
  ("Run `evidentia gap analyze ...` first") when no report exists.

- **CSV organization override.** v0.2.0 hardcoded
  `"Unknown Organization (from CSV)"` in the CSV inventory parser with
  no override path. The new `--organization` / `--system-name` CLI
  flags on `gap analyze` and the corresponding `evidentia.yaml`
  keys resolve this.

### Changed

- **`evidentia init` template** updates the generated
  `evidentia.yaml` to the v0.2.1 schema with commented-out examples
  of every honored key.

- **`litellm` version pin tightened** from `>=1.50` to `>=1.50,<2.0`
  (LiteLLM has historically broken minor-version APIs).

- **`nist-800-53-mod` (the 16-control v0.1.x sample)** kept intact for
  yaml-pin backward compatibility, but renamed in metadata to clearly
  flag it as deprecated and point at `nist-800-53-rev5-moderate` (the
  real 287-control baseline). Will be removed in v0.3.0.

- **Framework count** in `evidentia doctor` grows from 77 → 82 (5
  new NIST catalogs).

### Deferred / known follow-ups

- **PyPI Trusted Publisher (OIDC) migration** — release workflow
  continues to use `PYPI_API_TOKEN` for v0.2.1. Switching without
  configuring a Trusted Publisher on PyPI's admin panel first would
  break the release pipeline. Tracked in `docs/ROADMAP.md`.

- **Full `--strict` mypy** — the advisory-mode `--strict-optional` job
  added in v0.2.1 surfaces existing type-annotation gaps without
  blocking releases. v0.3.0 will clean those up and switch to
  strict-fail.

- **v0.2.0 release-workflow API token rotation** — the v0.2.0 commit
  that removed Claude co-authorship used `git filter-branch`; the
  resulting force-push to `main` has been well-tolerated by PyPI, but
  a future history-rewrite-heavy release should confirm PyPI token
  validity before tagging.

## [0.2.0] - 2026-04-16

**Phase 1.5 big-bang release — exhaustive framework expansion.** Follow-up
to the v0.1.1 legal remediation and v0.1.2 version-reporting truth-up.
Evidentia now ships ~77 bundled frameworks across four redistribution
tiers — a comprehensive GRC catalog library so common GRC workflows work
out of the box without digging.

### Added — Frameworks (77 total; up from 2)

**Tier A — US federal (verbatim public domain, 25 frameworks)**

- NIST family: 800-171 Rev 2 (110 controls), 800-171 Rev 3 (90), 800-172
  enhanced CUI protections (33), Cybersecurity Framework 2.0 (106
  subcategories), AI RMF 1.0 (72), Privacy Framework 1.0 (94), Secure
  Software Development Framework (SSDF) 800-218 (42)
- FedRAMP Rev 5: Low / Moderate / High / LI-SaaS baselines (pointer
  catalogs; full resolution via OSCAL profile resolver)
- CMMC 2.0: Levels 1 / 2 / 3
- HIPAA: Security Rule (45 CFR § 164 Subpart C), Privacy Rule (Subpart E),
  Breach Notification Rule (Subpart D)
- US regulatory: GLBA Safeguards Rule, NY DFS 23 NYCRR 500, NERC CIP v7,
  FDA 21 CFR Part 11, IRS Publication 1075, CMS ARS 5.1, FBI CJIS Security
  Policy v6.0, CISA Cross-Sector Cybersecurity Performance Goals
- Plus the existing 16-control `nist-800-53-mod` sample

**Tier A — International (6 frameworks)**

- UK: NCSC Cyber Assessment Framework 3.2, Cyber Essentials
- Australia: Essential Eight, Information Security Manual (ISM)
- Canada: ITSG-33
- New Zealand: NZISM 3.7

**Tier D — Statutory obligations (21 frameworks; government edicts — not
copyrightable)**

- EU: GDPR, AI Act (Regulation 2024/1689), NIS2 Directive, DORA
- UK: Data Protection Act 2018
- Canada: PIPEDA
- US state privacy laws (15): California CCPA/CPRA, Virginia VCDPA,
  Colorado CPA, Connecticut CTDPA, Utah UCPA, Texas TDPSA, Oregon OCPA,
  Delaware DPDPA, Montana MCDPA, Iowa ICDPA, Florida FDBR, Tennessee TIPA,
  New Hampshire NHPA, Maryland MODPA, Minnesota MNCDPA

**Tier C — Licensed stubs (20 frameworks; copyrighted control text not
bundled — structural numbering + license URLs for user import)**

- ISO/IEC family: 27001:2022 (93 Annex A controls), 27002:2022, 27017:2015,
  27018:2019, 27701:2019, 42001:2023 (AI), 22301:2019 (BC)
- PCI DSS v4.0.1
- HITRUST CSF v11
- COBIT 2019
- SWIFT CSCF v2024
- CIS Controls v8.1 + 5 CIS Benchmarks (AWS, Azure, GCP, Kubernetes, RHEL 9)
- Secure Controls Framework (SCF) 2024
- IEC 62443 (industrial/OT security)
- SOC 2 TSC (retained from v0.1.1)

**Tier B — Threat and vulnerability catalogs (4 frameworks)**

- MITRE ATT&CK Enterprise (41 high-use techniques/sub-techniques across
  all 14 tactics)
- MITRE CWE (Top 25 weaknesses for 2024)
- MITRE CAPEC (10-pattern sample)
- CISA Known Exploited Vulnerabilities (8-CVE sample of notable entries
  including Log4Shell, MOVEit, EternalBlue)

### Added — Architecture foundation

- **Manifest-driven registry**: `data/frameworks.yaml` replaces the three
  v0.1.x parallel sources of truth (`FRAMEWORK_METADATA` dict,
  `framework_files` dict, `FrameworkId` enum). Adding a framework = drop
  JSON + one YAML edit. Regenerate via
  `scripts/catalogs/regenerate_manifest.py`.
- **`ControlCatalog` model expansion**: new optional fields `guidance`,
  `objective`, `examples`, `control_class`, `ordering`, `family_hierarchy`,
  `category`. All additive — existing v0.1.x JSONs continue to parse under
  `extra="forbid"`.
- **Recursive enhancement flattener**: fixes NIST 800-53 Rev 5 3-level ID
  lookup like `AC-2(1)(a)` that v0.1.x silently lost. `catalog.get_control`
  now walks the full enhancement tree.
- **`TechniqueCatalog`, `VulnerabilityCatalog`, `ObligationCatalog` models**
  for non-control catalog types. See `evidentia_core/models/threat.py`
  and `evidentia_core/models/obligation.py`.
- **OSCAL profile resolver** (`evidentia_core/oscal/profile.py`):
  supports `include-controls`, `exclude-controls`, `set-parameter`,
  `alter.add`, `merge`. Enables user-supplied OSCAL profile JSONs via
  `evidentia catalog import --profile profile.json --catalog source.json`.
- **User-import facility**: new CLI commands `catalog import`, `catalog
  where`, `catalog license-info`, `catalog remove`, and `catalog list
  --tier <A|B|C|D> --category <control|technique|vulnerability|obligation>`.
  User-imported catalogs shadow bundled ones of the same ID (via
  `platformdirs`-resolved user directory, overridable by
  `EVIDENTIA_CATALOG_DIR`). A licensed ISO 27001 copy imported by a
  customer replaces the Tier-C stub transparently for all `catalog show` /
  `gap analyze` calls.
- **Tier-partitioned catalog directory layout**: `data/us-federal/`,
  `data/international/`, `data/state-privacy/`, `data/stubs/`,
  `data/threats/`, `data/mappings/`.

### Added — Crosswalks (6 total)

- NIST CSF 2.0 → NIST 800-53 (36 mappings, derived from NIST OLIR)
- FedRAMP Moderate → CMMC Level 2 (32 mappings, from DoD CMMC Assessment
  Guide correlations)
- NIST 800-53 → HIPAA Security Rule (20 mappings, from HHS OCR guidance)
- Virginia VCDPA → California CCPA/CPRA (13 subject-rights mappings)
- ISO/IEC 27001:2022 → NIST 800-53 (23 conceptual parity mappings)
- Existing `nist-800-53-rev5_to_soc2-tsc` crosswalk (17 mappings, retained
  from v0.1.1 with sanitized titles)

### Added — Testing

- 80 new unit tests bringing total from 22 → **131 tests passing**:
  parametric smoke test per bundled framework (77 cases), tier invariants
  (Tier-C must be placeholder, Tier-A must not), OSCAL model validation,
  manifest loader, user-dir resolution, `FrameworkId` deprecation gating,
  recursive enhancement flattener.

### Changed

- `FrameworkId` enum (in `evidentia_core.models.common`) is deprecated
  — emits `DeprecationWarning` on import. Use manifest-driven string IDs
  instead. Will be removed in v0.3.0.
- `evidentia catalog list` now filters by `--tier` / `--category` /
  `--bundled-only` / `--user-only` and shows tier + category columns.
- `evidentia catalog show <fw> <ctrl>` renders
  `[Licensed — see <license_url>]` for Tier-C placeholder controls instead
  of the raw placeholder text.
- `platformdirs>=4.3` added as a `evidentia-core` runtime dependency
  (for user-catalog directory resolution).

### Infrastructure

- `scripts/catalogs/` now hosts compact Python generators (one per
  framework family) plus `regenerate_manifest.py` so `frameworks.yaml` is
  built from what's actually on disk.
- v0.2.1 roadmap: upstream fetch adapters (`scripts/catalogs/upstream/`)
  and GitHub Actions cron workflow (`.github/workflows/catalog-refresh.yml`)
  for auto-detecting upstream drift and opening tracking issues.

## [0.1.2] - 2026-04-16

Version-reporting truth-up patch. Follow-up to v0.1.1. No functional
changes — the installed packages already reported their real versions
to package managers (`pip show`, PyPI metadata); this patch fixes the
version strings that Evidentia itself prints and embeds in
exported artifacts.

### Fixed

- `evidentia version` CLI output reported `"0.1.0"` regardless of
  which version was actually installed, because every package's
  `__version__` was a hardcoded string literal. All five `__init__.py`
  modules now resolve `__version__` from `importlib.metadata` at
  import time — the reported version always matches the installed
  wheel and will never drift again.
- `GapReport.evidentia_version`, `RiskRegister.evidentia_version`,
  and `EvidenceBundle.evidentia_version` all defaulted to `"0.1.0"`.
  They now use a `default_factory` that resolves the live
  `evidentia-core` version, so exported audit artifacts accurately
  record the version that produced them.

### Added

- `evidentia_core.models.common.current_version()` helper that
  returns the installed `evidentia-core` version, used as the
  `default_factory` for all report-stamp fields.

## [0.1.1] - 2026-04-16

Legal remediation + registry truth-up patch. No API breakage — all changes
are additive optional fields on existing models. The **v0.2.0 big-bang
Phase 1.5 release** (exhaustive framework expansion to ~50 frameworks
across four redistribution tiers, plus `evidentia catalog import`
for user-supplied licensed content, plus GitHub Actions refresh CI)
follows this patch.

### Fixed

- **SOC 2 TSC catalog replaced with Tier-C stub.** The v0.1.0 bundled
  `soc2-tsc.json` contained 12 paraphrased AICPA criteria whose titles
  closely mirrored the copyrighted AICPA Trust Services Criteria 2017
  text and embedded references to COSO Internal Control Integrated
  Framework principles. That content is removed. The stub ships 61
  criteria (CC1.1–CC9.2, A1.1–A1.3, C1.1–C1.2, P1.1–P8.1, PI1.1–PI1.5)
  with generic titles ("Common Criteria 6.1" rather than AICPA's full
  phrasing), `placeholder: true` on every entry, and a `license_url`
  pointing to the AICPA download page. `evidentia catalog show
  soc2-tsc CC6.1` now renders `[Licensed content — see license_url for
  authoritative text.]` rather than a paraphrase. v0.2.0 will add
  `evidentia catalog import` so users can load their own licensed
  copy without touching the installed package.
- **Bundled `nist-800-53-rev5_to_soc2-tsc.json` crosswalk** had the same
  AICPA-paraphrase exposure in `target_control_title` fields; those are
  now the generic stub titles matching the stub catalog. The 17
  source↔target mappings themselves are unchanged — the mapping concept
  (e.g., NIST AC-2 relates to SOC 2 CC6.1) is factual and uncopyrightable.
- **Registry no longer advertises 7 framework IDs with no backing data.**
  `FRAMEWORK_METADATA` in v0.1.0 listed 9 frameworks (`nist-800-53-rev5`,
  `nist-800-53-mod`, `nist-800-53-high`, `nist-csf-2.0`, `soc2-tsc`,
  `iso27001-2022`, `cis-controls-v8`, `cmmc-2-level2`, `pci-dss-4`) but
  only 2 had catalog JSON on disk. `evidentia catalog list` produced
  7 "loaded: no" rows — misleading for a GRC tool whose users need to
  trust stated coverage. `FRAMEWORK_METADATA`, the `framework_files`
  dispatch in `loader.py`, and the `FrameworkId` enum are all trimmed
  to the 2 backed frameworks (`nist-800-53-mod`, `soc2-tsc`). `doctor`
  output now reports 2 frameworks, matching reality.
- **README "9 registered frameworks" claim corrected** to "2 bundled"
  with an explicit Tier-A/Tier-C explanation and a pointer to the v0.2.0
  roadmap.

### Added

- Optional fields on `CatalogControl`: `tier` (`"A"` through `"D"`),
  `license_required`, `license_url`, `placeholder`. All default to safe
  values; existing catalog JSONs continue to parse under `extra="forbid"`.
- Optional fields on `ControlCatalog`: same four plus `license_terms`
  (human-readable description of licensing constraints).
- New test `test_load_bundled_soc2_catalog_is_licensed_stub` locks in
  the Tier-C stub shape so a future accidental re-add of paraphrased
  AICPA content trips the test suite.

### Changed

- `FrameworkId` enum in `evidentia_core.models.common` trimmed to
  `NIST_800_53_MOD` and `SOC2_TSC`. Callers using free-form `str`
  framework IDs (via `ControlMapping.framework`) are unaffected. The
  enum itself will be deprecated in v0.2.0 in favor of a
  manifest-driven registry and removed in v0.3.0.

## [0.1.0] - 2026-04-16

Initial release: **Phase 1 MVP** — a working, tested, end-to-end gap analyzer
with AI risk statement generation. Evidentia is an open-source,
Python-first GRC platform that treats compliance as a software problem:
composable libraries, structured data, open standards (OSCAL), and AI only
where language understanding is the bottleneck.

### Added

- **uv workspace monorepo** with 5 packages: `evidentia-core`,
  `evidentia-ai`, `evidentia-collectors`, `evidentia-integrations`,
  and the `evidentia` CLI meta-package
- **Pydantic v2 data models** for controls, catalogs, gaps, risks, evidence,
  and findings
- **OSCAL catalog loader and crosswalk engine** with 9 registered frameworks
  and bundled NIST 800-53 Moderate + SOC 2 TSC catalogs
- **Multi-format inventory parser** supporting YAML, CSV (with fuzzy header
  matching), OSCAL component-definition, and CISO Assistant export formats
- **Gap analyzer** with severity calculation, effort-weighted priority
  scoring, and cross-framework efficiency analysis
- **Four report exporters**: JSON, CSV, Markdown, OSCAL Assessment Results
- **AI Risk Statement Generator** (NIST SP 800-30 Rev 1) using LiteLLM +
  Instructor for provider-agnostic structured LLM output
- **Typer + Rich CLI**: `init`, `catalog` (list/show/crosswalk), `gap analyze`,
  `risk generate`, `doctor`, `version`
- **End-to-end walkthrough sample** (Meridian Financial fintech scenario)
  exercising every feature with 20 controls across two frameworks
- **22 passing pytest tests** covering models, catalogs, crosswalks,
  multi-format parsing, gap scoring, and all four exporters
- **GitHub Actions CI** (pytest matrix on ubuntu/windows/macos + ruff lint)
- **Code of Conduct** (Contributor Covenant v2.1 by reference),
  `CONTRIBUTING.md`, and issue templates

### Known limitations (intentional Phase 1 scope)

- Evidence collectors for AWS, GitHub, Okta, Azure, GCP — planned for Phase 2
- Jira and ServiceNow push integrations — planned for Phase 2
- LLM-based evidence validation — planned for Phase 3
- FastAPI REST server and web UI — planned for Phase 4
- Production-sized OSCAL catalogs: the bundled NIST 800-53 Moderate catalog
  has 16 hand-curated controls for demonstration, not the full ~323 from the
  NIST OSCAL content repo — planned for Phase 1.5

[Unreleased]: https://github.com/allenfbyrd/evidentia/compare/v0.3.1...HEAD
[0.3.1]: https://github.com/allenfbyrd/evidentia/compare/v0.3.0...v0.3.1
[0.3.0]: https://github.com/allenfbyrd/evidentia/compare/v0.2.1...v0.3.0
[0.2.1]: https://github.com/allenfbyrd/evidentia/compare/v0.2.0...v0.2.1
[0.2.0]: https://github.com/allenfbyrd/evidentia/compare/v0.1.2...v0.2.0
[0.1.2]: https://github.com/allenfbyrd/evidentia/compare/v0.1.1...v0.1.2
[0.1.1]: https://github.com/allenfbyrd/evidentia/compare/v0.1.0...v0.1.1
[0.1.0]: https://github.com/allenfbyrd/evidentia/releases/tag/v0.1.0
