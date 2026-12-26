# Your first evidence collection

Gap analysis tells you *what controls a framework expects*. Collectors tell you
*what your real systems actually do* — they pull live configuration from a
source system (GitHub, AWS, Okta, a SQL database, etc.) and emit
`SecurityFinding` records mapped to control families. This guide wires one
collector end-to-end: configure it, run it, inspect the findings, and fold them
into a gap analysis as tamper-evident OSCAL back-matter.

We use the **GitHub** collector because it needs only a personal access token
and a repository you can read — no cloud account required.

## Prerequisites

- Evidentia installed (`pip install evidentia`; verify with `evidentia version`).
- A GitHub repository you can read.
- A GitHub personal access token (classic or fine-grained) with `repo` read
  scope. A token is required for private repos and lifts the API rate limit on
  public ones. (Public repos work without a token, subject to the lower
  unauthenticated rate limit.)

## Step 1 — Configure the token

The GitHub collector reads its token from the `GITHUB_TOKEN` environment
variable by default (you can override with `--token`, but the env var keeps the
secret out of your shell history):

**Bash / Linux / macOS**

```bash
export GITHUB_TOKEN=ghp_your_token_here
```

**PowerShell (Windows)**

```powershell
$env:GITHUB_TOKEN = "ghp_your_token_here"
```

> Evidentia's collectors deliberately prefer environment variables / file paths
> for secrets over CLI value flags, so a token never lands in your shell history
> or a process listing.

## Step 2 — Run the collector

`evidentia collect github` takes a `--repo` in `owner/repo` form and writes the
findings JSON to `--output`. Without `--output` it prints only a summary:

**Bash / Linux / macOS**

```bash
evidentia collect github \
  --repo octocat/Hello-World \
  --output findings.json
```

**PowerShell (Windows)**

```powershell
evidentia collect github `
  --repo octocat/Hello-World `
  --output findings.json
```

The collector inspects branch protection, CODEOWNERS presence, repository
visibility, and (where the token's scope allows) the security posture surface,
then writes a JSON list of `SecurityFinding` objects. It prints a per-severity
and per-source summary to the console and writes the full list to
`findings.json`. A second file, `findings.json.manifest.json`, records what the
run read and whether that was everything:

```
Wrote 3 findings to findings.json
Wrote the run record to findings.json.manifest.json
    GitHub findings
 (octocat/Hello-World) — 3 total
┌──────────┬───────┐
│ Severity │ Count │
├──────────┼───────┤
│ medium   │ 2     │
│ low      │ 1     │
└──────────┴───────┘
    By source
┌────────┬───────┐
│ Source │ Count │
├────────┼───────┤
│ github │ 3     │
└────────┴───────┘
This collection is incomplete: branch protection: [HTTP 404] GET /repos/octocat/Hello-World/branches/master/protection: not found, or the token may not read it
Exiting 4 because evidence is missing. Use --allow-incomplete to exit 0 instead.
```

The last two lines appear because `octocat/Hello-World` is not your repository.
GitHub does not show you its branch protection, so the command says what is
missing and exits with code 4. The findings are saved all the same. Run it on a
repository that you administer, with a token that may read branch protection, and
the two lines are gone. The counts depend on the repository's configuration and
on what the token may read.

[When a run is incomplete](../2-guides/run-collectors.md#when-a-run-is-incomplete)
explains the run record, the exit code and what you can do about a gap.

## Step 3 — Inspect the findings

Each finding carries a `compliance_status` (`pass` / `fail` / `warning` /
`not_applicable` / `unknown`), a `severity`, and one or more `control_mappings`
that tie the observation to NIST SP 800-53 Rev 5 control IDs (with an OLIR
relationship + a per-mapping justification). Open `findings.json` in your editor,
or pretty-print the first record:

**Bash / Linux / macOS**

```bash
python -c "import json,sys; d=json.load(open('findings.json')); print(json.dumps(d[0], indent=2))"
```

**PowerShell (Windows)**

```powershell
python -c "import json,sys; d=json.load(open('findings.json')); print(json.dumps(d[0], indent=2))"
```

A branch-protection finding, for example, maps to access-enforcement controls
and records whether the default branch requires reviews before merge.

## Step 4 — Fold the findings into a gap analysis

The payoff: pass the findings to `evidentia gap analyze` with `--format oscal-ar`
and each finding is embedded in the OSCAL Assessment Results back-matter with a
SHA-256 digest, cross-referenced from observations that share a control ID:

**Bash / Linux / macOS**

```bash
evidentia gap analyze \
  --inventory my-controls.yaml \
  --frameworks nist-800-53-rev5-moderate \
  --findings findings.json \
  --format oscal-ar \
  --output assessment-results.json
```

**PowerShell (Windows)**

```powershell
evidentia gap analyze `
  --inventory my-controls.yaml `
  --frameworks nist-800-53-rev5-moderate `
  --findings findings.json `
  --format oscal-ar `
  --output assessment-results.json
```

When the findings are embedded you will see this on the console:

```
Loaded 3 finding(s) from findings.json for AR evidence embedding.
github-repo-scan run 01KDAGQ4T9V0M3S1Y7Z8XWNR5B: incomplete. branch protection: [HTTP 404] GET /repos/octocat/Hello-World/branches/master/protection: not found, or the token may not read it
Report exported: assessment-results.json (oscal-ar)
The report is written, but some of its evidence is missing. Exiting 4. Use --allow-incomplete to exit 0 instead.
```

The second line comes from the run record, which the command reads from
`findings.json.manifest.json`. This run could not read the branch protection. The
report says so too, in the property `collection-completeness`. For a run that read
everything, the line ends with `complete, 3 finding(s).` and the exit code is 0.
[Whether the evidence is complete](../2-guides/run-gap-analysis.md#whether-the-evidence-is-complete)
explains the rest.

(Don't have an inventory yet? `evidentia init --preset nist-moderate-starter`
scaffolds `evidentia.yaml` + `my-controls.yaml` you can edit — see the
[Quickstart](quickstart.md).)

The findings are now tamper-evident evidence attached to your assessment: an
auditor can recompute the SHA-256 of each back-matter resource and confirm it
matches the embedded digest. `--findings` is honored **only** with
`--format oscal-ar`; passing it with another format prints a note and ignores
the file.

## Step 5 — (Optional) convert findings to OCSF

If your downstream tooling speaks OCSF, convert the same findings file to an
OCSF Compliance Finding bundle (requires the `[ocsf]` extra,
`pip install "evidentia-core[ocsf]"`):

```bash
evidentia collect convert --input findings.json --format ocsf --output findings.ocsf.json
```

See [Guides → Ingest OCSF](../2-guides/ingest-ocsf.md) for the round-trip and
the SIEM-ingest path.

## What's next

- **Run the full gap workflow**: [Guides → Run a gap analysis](../2-guides/run-gap-analysis.md).
- **Try a cloud collector**: `evidentia collect aws` pulls AWS Config + Security
  Hub findings; see the [CLI reference](../4-reference/cli.md) for the full
  collector matrix (Okta, Google Workspace, SQL, Snowflake, Databricks, Vanta,
  Drata, BitSight, SecurityScorecard).
- **Self-assess this repo's open-source posture**: [Guides → OSPS self-assessment](../2-guides/osps-self-assessment.md)
  uses the GitHub collector's OSPS Baseline helpers.

## Troubleshooting

- **`GitHubCollectorError: Could not read repo ...`** — the token cannot see the
  repository (wrong scope, private repo without access, or a typo in
  `--repo owner/repo`). Confirm the token works:

  **Bash / Linux / macOS**

  ```bash
  curl -H "Authorization: Bearer $GITHUB_TOKEN" https://api.github.com/repos/<owner>/<repo>
  ```

  **PowerShell (Windows)**

  ```powershell
  curl.exe -H "Authorization: Bearer $env:GITHUB_TOKEN" https://api.github.com/repos/<owner>/<repo>
  ```

  (In PowerShell, `curl` is an alias for `Invoke-WebRequest`; use `curl.exe` for
  the real cURL, or `Invoke-RestMethod -Uri https://api.github.com/repos/<owner>/<repo> -Headers @{ Authorization = "Bearer $env:GITHUB_TOKEN" }`.)
- **Rate-limit (HTTP 403/429)** — unauthenticated requests are throttled. Set
  `GITHUB_TOKEN` (Step 1) to use the authenticated 5000-req/hour limit.
- **A finding shows `compliance_status: unknown`** — a transient API/5xx error
  on one sub-check. The run still completes; the indeterminate item is flagged
  rather than dropped. Re-run to resolve.
