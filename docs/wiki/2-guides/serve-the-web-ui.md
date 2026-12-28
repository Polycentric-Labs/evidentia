# Serve the local web UI

Evidentia ships a local browser UI — a React single-page app backed by a FastAPI
server — that runs the same gap-analysis engine as the CLI without you leaving
the browser. This guide installs the UI, starts it with `evidentia serve`,
walks the in-browser gap-analysis workflow, and uses the **gap-export control**
to download a report in any of the engine's eight formats. The server binds to
`127.0.0.1` by default, so the whole thing stays on your machine — the same
localhost-only / air-gap posture the CLI reports.

## Prerequisites

- **The `[gui]` extra.** `evidentia serve` lives in the base `evidentia`
  package, but the server it launches (the `evidentia-api` FastAPI app plus the
  bundled `evidentia-ui` frontend) ships in the **`[gui]` optional extra**.
  Without it, `serve` prints an install hint and exits. Install it with:

  ```bash
  pip install "evidentia[gui]"
  # or, for an isolated tool install:
  uv tool install "evidentia[gui]"
  ```

- **(Optional) the `[ocsf]` extra** if you intend to export the two OCSF
  formats. `ocsf` and `ocsf-detection` require the server's `[ocsf]` extra
  (`py-ocsf-models`); the other six formats are always available. Without it the
  export control returns an actionable error for those two formats only — see
  [Got stuck?](#got-stuck).

Confirm the web UI is available before you start:

```bash
evidentia doctor
```

You should see the `evidentia_api` row report **`installed (web UI available)`**.
Add `--check-air-gap` to see the localhost-bind posture spelled out:

```
evidentia doctor --check-air-gap
```

The Air-gap Posture Report lists a **Web UI** row reading
`` `evidentia serve` binds to 127.0.0.1 by default ``.

## Step 1 — Start the server

```bash
evidentia serve
```

By default this binds **`127.0.0.1:8000`** (localhost only), serves the React SPA
at `/` and the REST API at `/api/*`, and auto-opens your browser. It is a
**blocking** process — it runs in the foreground until you press **Ctrl+C**.

Useful flags (run `evidentia serve --help` for the authoritative set):

| Flag | Default | What it does |
| --- | --- | --- |
| `--host` | `127.0.0.1` | Interface to bind. `127.0.0.1` is localhost-only. With `0.0.0.0` other machines can reach the server, and their API requests need a token, so pair it with `--auth-token-file`. |
| `--port`, `-p` | `8000` | Port to serve on. |
| `--no-browser` | off | Don't auto-open a browser on startup (use this for headless / remote / scripted starts). |
| `--security-headers` / `--no-security-headers` | auto | Send defense-in-depth response headers (CSP, X-Frame-Options, X-Content-Type-Options, Referrer-Policy, Permissions-Policy, Strict-Transport-Security). **Auto** = all of them when `--host` is non-loopback, and all but Strict-Transport-Security on localhost. |
| `--auth-token-file` | none | Path to a file holding a bearer token. When set, every `/api/*` route requires `Authorization: Bearer <token>`, also from this machine, and the console [asks for the token](#sign-in). When omitted, only this machine gets in. The liveness probes (`/api/health`, `/api/version`, `/api/openapi.json`, `/api/docs`, `/api/redoc`) stay open either way. |
| `--loopback-role` | `editor` | Role of a browser or program on this machine while neither a token nor a policy file is configured: `deny`, `reader`, `editor` or `admin`. Deleting records and saving the settings need `admin`. |
| `--dev` | off | Permissive CORS for the Vite dev server at `:5173`. For frontend development only. |
| `--reload` | off | Enable uvicorn `--reload` for backend development. |

To start it on a different port without grabbing focus:

```bash
evidentia serve --port 8137 --no-browser
```

Once it's up you can confirm it's live from a second terminal:

**Bash / Linux / macOS**

```bash
curl -s http://127.0.0.1:8000/api/health
```

**PowerShell (Windows)**

```powershell
Invoke-RestMethod -Uri http://127.0.0.1:8000/api/health
# (or, to use the native binary verbatim: curl.exe -s http://127.0.0.1:8000/api/health
#  — in Windows PowerShell 5.1, bare `curl` is an alias for Invoke-WebRequest and
#  won't accept `-s`, so use Invoke-RestMethod or curl.exe.)
```

The health probe returns a small JSON object with `status` `ok` and the running
version, e.g. `{"status":"ok","version":"..."}`. The SPA itself is served at the
root (`http://127.0.0.1:8000/`).

> **Security note.** Without `--auth-token-file` the server lets in this machine
> and nobody else. Keep the default `127.0.0.1` bind for single-operator local
> use. To serve other people, set a token and put a proxy with TLS in front that
> signs them in and adds it. [Air-gapped deployments](https://github.com/Polycentric-Labs/evidentia/blob/main/docs/air-gapped.md#several-people-behind-nginx)
> has a tested nginx configuration. A small team that shares the token can enter it
> in the console instead.
> Air-gapped operators can keep everything local: see
> [Air-gapped install](air-gapped-install.md). For the full standing model (the
> inherited controls, what each console exposes, why signing stays on the CLI,
> and a hardening checklist), see
> [Web console security](../3-concepts/web-console-security.md).

<a name="open-the-ui"></a>

## Step 2 — Open the UI

Browse to **`http://127.0.0.1:8000`** (or whatever `--port` you chose). The app
is a sidebar-driven, multi-console SPA. The left navigation groups every console
under section headers (Analyze, Govern, Connect, Library, Configure); the full
set is below.

<a name="sign-in"></a>

If the server has a token, the console asks for it first. Paste the line from the
token file and press **Sign in**. The console keeps the token in the memory of the
page only, so it asks again after a reload. **Sign out**, in the header, forgets the
token and everything the page had loaded. Behind a proxy that adds the token, the
console does not ask.

| Sidebar item | Route | Purpose |
| --- | --- | --- |
| **Home** | `/` | Welcome + onboarding (upload an inventory or load a sample to get started). |
| _Analyze_ | | |
| **Gap Analyze** | `/gap/analyze` | Run a gap analysis in-browser (the focus of this guide). |
| **Gap Diff** | `/gap/diff` | Compare two saved gap reports (base vs head). |
| **Risk Generate** | `/risk/generate` | Generate AI risk statements. |
| **Risk Quantify** | `/risk/quantify` | FAIR risk quantification. |
| **Explain Control** | `/explain` | Plain-English control help. |
| _Govern_ | | |
| **POA&M** | `/poam` | Plan of Action & Milestones. |
| **Continuous Monitoring** | `/conmon` | Continuous monitoring / cadences. |
| **TPRM** | `/tprm` | Third-party risk management. |
| **Governance** | `/governance` | Challenges, metrics, workflows. |
| **Retention** | `/retention` | Records retention + legal hold. |
| **Evidence** | `/evidence` | WORM evidence store. |
| **Model Risk** | `/model-risk` | SR 11-7 model inventory. |
| **AI Governance** | `/ai-gov` | EU AI Act / NIST AI RMF registry. |
| **OSCAL Verify** | `/oscal` | Verify a signed Assessment Result (read-only; signing stays a CLI / air-gap operation). |
| **Traceability** | `/traceability` | Control ↔ threat matrix. |
| _Connect_ | | |
| **Collect** | `/collect` | Evidence collectors. |
| **Integrations** | `/integrations` | Jira / ServiceNow / BI. |
| _Library_ | | |
| **Dashboard** | `/dashboard` | Saved gap reports from the local gap store. |
| **Frameworks** | `/frameworks` | Browse the bundled catalogs; drill into a framework's detail page (`/frameworks/:id`). |
| **Catalog mgmt** | `/catalog` | Catalog management — import / crosswalk / license. |
| _Configure_ | | |
| **Settings** | `/settings` | Config + LLM + air-gap. |

This guide drives the **Gap Analyze** screen.

## Step 3 — Run a gap analysis in the browser

Open **Gap Analyze** (`/gap/analyze`). The page mirrors the CLI's
`evidentia gap analyze` and saves its result to the local gap store
automatically. Fill the form top to bottom:

1. **1. Inventory** — provide your control inventory one of two ways:
   - **Upload file** — choose a local YAML / JSON / CSV inventory. The browser
     reads the file contents and posts them inline.
   - **Or server path** — type an absolute path the server process can read.
     (Handy for CI / headless / power-user flows. The server restricts this to
     paths inside its working directory for safety; for anything else, upload
     the file instead.)
2. **2. Frameworks** — click one or more framework chips to select them (each
   shows its tier as `(T…)`). At least one is required. Use the **Frameworks**
   browser if you need help picking.
3. **Organization / System name overrides (optional)** — leave blank to inherit
   the values from the inventory.
4. Click **Run analysis**.

The results render in place: total / critical / high gap badges, a **Coverage**
metric, the number of frameworks analyzed, efficiency-opportunity count, and a
full gap table. The report is also persisted to the gap store and shows up on
the **Dashboard**.

The store keeps a report for each version of an uploaded inventory, so you can
compare two of them on the **Gap Diff** screen. Only a second run of the same
content, with the same organization, system name and frameworks, replaces the
stored report. A server path counts by itself, whatever the file contains: the
next run on that path replaces the report. To compare two versions of such a
file, analyze a copy under another name.
The links to Jira issues and ServiceNow records belong to a report and go when it
is replaced, so the next push creates every ticket again
([what to do about it](push-to-integrations.md#when-you-analyze-the-inventory-again)).

> The in-browser run calls `POST /api/gap/analyze`, which invokes the same
> `GapAnalyzer` the CLI uses. The result is the identical
> `GapAnalysisReport` shape — there is no UI-only analysis path.

## Step 4 — Export the report (the gap-export control)

Once results are showing, the **Export format** control sits in the results
header next to the gap-count badges. It is a format dropdown plus a **Download**
button.

Pick a format, click **Download**, and the browser saves the artifact. Under the
hood the control posts the in-memory report to **`POST /api/gap/export`**, which
reuses the CLI's `export_report` emitters (no second serialization
implementation) and streams the bytes back with a
`Content-Disposition: attachment` header so the file downloads directly. The
suggested filename is derived from the report's organization plus a
format-appropriate extension.

The dropdown offers **eight formats** — the exact set the CLI's
`evidentia gap analyze --format` honors:

| Format (dropdown label) | `--format` id | Downloaded as | Notes |
| --- | --- | --- | --- |
| **JSON** | `json` | `.json` | Full report in Evidentia's native schema. |
| **OSCAL AR** | `oscal-ar` | `.oscal.json` | OSCAL Assessment Results. |
| **SARIF** | `sarif` | `.sarif` | SARIF 2.1.0 — load into GitHub code-scanning / CI gates. |
| **OCSF Compliance** | `ocsf` | `.ocsf.json` | OCSF Compliance Finding (class 2003). Requires the `[ocsf]` extra. |
| **OCSF Detection** | `ocsf-detection` | `.ocsf-detection.json` | OCSF Detection Finding (class 2004, SIEM-oriented). Requires the `[ocsf]` extra. |
| **CycloneDX VEX** | `cyclonedx-vex` | `.vex.cdx.json` | CycloneDX 1.6 VEX. |
| **CSV** | `csv` | `.csv` | One row per gap. |
| **Markdown** | `markdown` | `.md` | Human-readable report. |

Selecting a format shows a one-line hint beneath the dropdown describing what it
produces; a failed export surfaces the server's error message inline.

Because every format is the engine's own emitter, an export from the UI is
byte-for-byte what you'd get from the CLI's `evidentia gap analyze --format <id>`
on the same report. The UI sends no collector findings, so an OSCAL AR from here
holds no evidence. To embed some, use the CLI
([Folding in collector findings](run-gap-analysis.md#folding-in-collector-findings)).

## Step 5 — Stop the server

Press **Ctrl+C** in the terminal running `evidentia serve`. If you started it
headless (`--no-browser`) in another shell, stop it by terminating that process
(for example, `kill` the PID, or close the terminal). The server holds no
external state beyond the gap-store files it already wrote.

## What's next

- **Run the same analysis from the CLI**: [Run a gap analysis](run-gap-analysis.md)
  — same engine, same eight `--format` emitters, scriptable.
- **Keep everything offline**: [Air-gapped install](air-gapped-install.md) — the
  `127.0.0.1` bind plus the air-gap posture report make the UI air-gap friendly.
- **Every `serve` and `gap` flag**: [CLI reference](../4-reference/cli.md).
- **Compare reports over time**: use the **Gap Diff** screen (`/gap/diff`) on two
  saved reports. Step 3 says how to keep both.

## Got stuck?

- **`evidentia-api is not installed`** on `evidentia serve` — the `[gui]` extra
  isn't present. Install it: `pip install "evidentia[gui]"` (or
  `uv tool install "evidentia[gui]"`), then re-run. Confirm with
  `evidentia doctor` (the `evidentia_api` row should read
  `installed (web UI available)`).
- **The browser shows "Page not found"** — you've hit a path outside the app's
  routes (a typo or a stale bookmark). Use the left sidebar to reach a console —
  every implemented route is grouped there and listed in
  [Step 2](#open-the-ui).
- **Export fails for `ocsf` / `ocsf-detection`** with an "unavailable / install
  the `[ocsf]` extra" message — those two formats need the server's `[ocsf]`
  extra (`pip install "evidentia-core[ocsf]"`). The other six formats are
  unaffected.
- **`POST /api/gap/export` returns 400** — the request must carry exactly one of
  an inline `report` or a `report_key`, and a supported `format`. The in-browser
  control always sends the current in-memory report, so this surfaces only for
  hand-crafted API calls. With `oscal-ar` a request may also carry `findings` and
  their run records in `collection_manifests`. Any other format refuses them, and
  a run record that does not belong to the findings is refused as well.
- **Port already in use** — pass a different `--port` (for example
  `evidentia serve --port 8137`).
- **`/api/*` returns 401**: with `--auth-token-file`, every `/api/*` route needs
  `Authorization: Bearer <token>` matching the file's contents, also from this
  machine. Without it, the request came from another machine, from the host of a
  container or through a proxy, and the server log says what gave it away. The
  liveness probes `/api/health` and `/api/version` stay open either way.
- **Deleting a record or saving the settings returns 403**: both need the `admin`
  role, and a caller on this machine is an `editor`. Restart with
  `evidentia serve --loopback-role admin`. If you use a policy file, change the
  role there.
- **The console says "The server refused this token"**: the token does not match the
  file, or the file has changed since you signed in. Copy the line again. The server
  reads the file when it starts, so restart it after you change the token.
- **The console says that something "needs https or localhost"**: you opened it over
  plain HTTP from another machine, where the browser does not let it check digests.
  Put a proxy with TLS in front of the server, or do the same work from the command
  line.
- **The console says "This server answers only its own computer"**: no token is
  configured, and the server does not recognize your browser as one on its machine.
  A container is a machine of its own. Start the server with `--auth-token-file`; the
  console then asks for the token. If the server does run on your computer, open the
  console under `localhost` or `127.0.0.1`.
