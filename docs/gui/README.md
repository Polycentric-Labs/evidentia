# Evidentia web console

Evidentia ships a local browser console — a React / Vite / shadcn/ui single-page
app served by the `evidentia-api` FastAPI backend — that drives the same engine
as the CLI without you leaving the browser. It is a sidebar-driven, multi-console
SPA: every CLI workflow that has a UI surface lives behind a left-rail nav item,
grouped under section headers (Analyze, Govern, Connect, Library, Configure).

This is a reference for the console as a whole — what it is, how to launch it,
and a nav-group-by-nav-group tour of every console with a pointer to the
task-focused guide for each. For a step-by-step walkthrough of the gap-analysis
flow specifically (the most common entry point), see
[Serve the local web UI](../wiki/2-guides/serve-the-web-ui.md).

## Install

The console ships as an optional extra on the meta-package:

```bash
# with uv
uv tool install "evidentia[gui]"

# with pip
pip install "evidentia[gui]"
```

The `[gui]` extra pulls in `evidentia-api` (FastAPI + the bundled SPA) alongside
the core CLI. The `evidentia serve` command itself lives in the base `evidentia`
package, but the server it launches is what the extra provides — without it,
`serve` prints an install hint and exits. Everything stays installable from a
single wheel: no separate frontend download, no Node runtime at install time.

A handful of consoles need a further optional extra to reach their full surface
— the two OCSF export formats require the server's `[ocsf]` extra
(`py-ocsf-models`). When it is absent, the relevant control returns an
actionable error for those formats only; every other format and console works
unchanged.

Confirm the console is available before you start:

```bash
evidentia doctor
```

The `evidentia_api` row should report **`installed (web UI available)`**.

## Launch

```bash
evidentia serve
```

By default this:

- Binds uvicorn to **`127.0.0.1:8000`** (localhost only — the console is **not**
  exposed on your network)
- Serves the REST API at `/api/*` and the React SPA at `/`
- Opens `http://127.0.0.1:8000` in your default browser

It is a **blocking** process — it runs in the foreground until you press
**Ctrl+C**.

### Useful flags

Run `evidentia serve --help` for the authoritative set.

| Flag | Default | Purpose |
| --- | --- | --- |
| `--host` | `127.0.0.1` | Interface to bind. `127.0.0.1` is localhost-only. With `0.0.0.0` other machines can reach the server, and their API requests need the token (see [Auth posture](#auth-posture)). |
| `--port`, `-p` | `8000` | TCP port to serve on. |
| `--no-browser` | off | Don't auto-open a browser (use for headless / remote / scripted starts). |
| `--auth-token-file` | none | Path to a file holding a bearer token. When set, every `/api/*` route requires `Authorization: Bearer <token>`, also from this machine, and the console [asks for the token](#sign-in). The liveness probes (`/api/health`, `/api/version`, `/api/openapi.json`, `/api/docs`, `/api/redoc`) stay open. |
| `--loopback-role` | `editor` | Role of a browser or program on this machine while neither a token nor a policy file is configured: `deny`, `reader`, `editor` or `admin`. |
| `--security-headers` / `--no-security-headers` | auto | Send defense-in-depth response headers (CSP, X-Frame-Options, X-Content-Type-Options, Referrer-Policy, Permissions-Policy, HSTS). **Auto** = all of them for a non-loopback host, and all but HSTS on localhost. |
| `--dev` | off | Permissive CORS for the Vite dev server (pairs with `npm run dev` in `packages/evidentia-ui/`). Frontend development only. |
| `--reload` | off | uvicorn auto-reload for backend development. |

To start it on a different port without grabbing browser focus:

```bash
evidentia serve --port 8137 --no-browser
```

Confirm it's live from a second terminal:

```bash
curl -s http://127.0.0.1:8000/api/health
```

The health probe returns a small JSON object — `status` `ok` plus the running
version. The SPA itself is served at the root (`http://127.0.0.1:8000/`).

## The console tour

Browse to **`http://127.0.0.1:8000`**. The left navigation rail groups every
console under section headers. The top item (Home) sits above the groups; the
backend-status card (connection dot, version, air-gap posture, configured model)
lives at the foot of the rail. A header breadcrumb names the active console, and
a theme toggle flips light / dark.

Each console mirrors the corresponding CLI verb and calls the same engine over
`/api/*` — there is no UI-only logic path. Routes below are the ones
`AppLayout`'s nav rail and `App.tsx` actually register.

### Home

| Console | Route | Purpose |
| --- | --- | --- |
| **Home** | `/` | Welcome + onboarding — load a sample scenario or upload an inventory to get started. |

The landing screen is the on-ramp: it seeds a starting inventory (or loads a
bundled sample) so the Analyze consoles have something to work against.

### Analyze

| Console | Route | Purpose | Guide |
| --- | --- | --- | --- |
| **Gap Analyze** | `/gap/analyze` | Run a gap analysis in-browser against one or more frameworks; results persist to the local gap store and carry an export control. | [Serve the web UI](../wiki/2-guides/serve-the-web-ui.md) · [Run a gap analysis](../wiki/2-guides/run-gap-analysis.md) |
| **Gap Diff** | `/gap/diff` | Compare two saved gap reports (base vs head) — opened / closed / severity-shifted / unchanged per gap. | [Run a gap analysis](../wiki/2-guides/run-gap-analysis.md) |
| **Risk Generate** | `/risk/generate` | Stream AI-authored risk statements for the top-priority gaps of a saved report (LLM resolved server-side). | [Generate and quantify risk](../wiki/2-guides/generate-and-quantify-risk.md) |
| **Risk Quantify** | `/risk/quantify` | FAIR risk quantification — loss-event frequency / magnitude into an annualized loss range. | [Generate and quantify risk](../wiki/2-guides/generate-and-quantify-risk.md) |
| **Explain Control** | `/explain` | Plain-English help for any control (what it means, why it matters, what to do); LLM-backed with on-disk caching. | [Explain a control](../wiki/2-guides/explain-controls.md) |

### Govern

| Console | Route | Purpose | Guide |
| --- | --- | --- | --- |
| **POA&M** | `/poam` | Plan of Action & Milestones — track remediation items to closure. | [Manage POA&M items](../wiki/2-guides/manage-poam.md) |
| **Continuous Monitoring** | `/conmon` | Continuous-monitoring cadences and check status. | [Deploy continuous monitoring](../wiki/2-guides/conmon-deployment.md) |
| **TPRM** | `/tprm` | Third-party / vendor risk management. | [Manage third-party risk](../wiki/2-guides/manage-third-party-risk.md) |
| **Governance** | `/governance` | Governance challenges, metrics, and workflows. | [Governance metrics and workflows](../wiki/2-guides/governance-metrics-and-workflows.md) |
| **Retention** | `/retention` | Records-retention metadata, the WORM extend-only lock, legal holds, and the active → preserved → expired → purged lifecycle. | [Manage audit retention](../wiki/2-guides/manage-retention.md) |
| **Evidence** | `/evidence` | The append-only, WORM-enforced evidence store — artifact versioning and lineage. | [Track evidence lineage](../wiki/2-guides/track-evidence-lineage.md) |
| **Model Risk** | `/model-risk` | SR 11-7 model inventory and model-risk metadata. | [Manage model risk](../wiki/2-guides/manage-model-risk.md) |
| **AI Governance** | `/ai-gov` | EU AI Act / NIST AI RMF system registry. | [AI governance](../wiki/2-guides/ai-governance.md) |
| **OSCAL Verify** | `/oscal` | Verify a signed OSCAL Assessment Result you upload (read-only — signing stays a CLI / air-gap operation). | [Sign and verify evidence](../wiki/2-guides/sign-and-verify-evidence.md) |
| **Traceability** | `/traceability` | Control ↔ threat traceability matrix (read-only view; the signed OSCAL Profile is emitted from the CLI). | [Emit a traceability matrix](../wiki/2-guides/emit-traceability-matrix.md) |

### Connect

| Console | Route | Purpose | Guide |
| --- | --- | --- | --- |
| **Collect** | `/collect` | Run evidence collectors against AWS, GitHub, Okta, SQL databases, Snowflake, and more. Credentials stay server-side; the URL-mode collector carries the `--block-private-ips` SSRF guard. **Credentialed — auth-gated** (see below). | [Run evidence collectors](../wiki/2-guides/run-collectors.md) |
| **Integrations** | `/integrations` | Push gaps to Jira / ServiceNow and publish to Tableau / Power BI. Credentials stay server-side, with an external-push confirmation step. **Credentialed — auth-gated** (see below). | [Push to integrations](../wiki/2-guides/push-to-integrations.md) |

### Library

| Console | Route | Purpose | Guide |
| --- | --- | --- | --- |
| **Dashboard** | `/dashboard` | Every saved gap report from the local gap store, with coverage and gap-count summaries; click through to a report. | — |
| **Frameworks** | `/frameworks` | Browse the bundled catalogs (filter by tier / category / free-text); drill into a framework's detail page (`/frameworks/:id`) for its full control list. | [Browse and manage catalogs](../wiki/2-guides/manage-catalogs.md) |
| **Catalog mgmt** | `/catalog` | Catalog management — list, inspect, crosswalk, import, and remove catalogs; the bundled-vs-user-imported split and per-catalog license tiers. | [Browse and manage catalogs](../wiki/2-guides/manage-catalogs.md) |

### Configure

| Console | Route | Purpose |
| --- | --- | --- |
| **Settings** | `/settings` | The project configuration, which you can edit here (saving needs the `admin` role, see [Auth posture](#auth-posture)). It is the file that `evidentia --config FILE serve` names, else the first `evidentia.yaml` in the working directory of the server or above it. Explanations and risk statements use the model and the temperature in it, unless `EVIDENTIA_LLM_MODEL` or `EVIDENTIA_LLM_TEMPERATURE` is set. Also here: per-provider LLM presence badges (booleans and source identifiers only; **the browser never sees a key value**), and the per-subsystem air-gap posture matching `evidentia doctor --check-air-gap`. |

## Auth posture

The server looks at every API request and decides who is calling:

| Caller | What it may do |
| --- | --- |
| A browser or program on this machine, while no token is configured | Read and write as `editor`. Deleting a record and saving the project configuration need `admin`: start the server with `--loopback-role admin` for that. With a [policy file](../wiki/3-concepts/rbac-and-multi-tenancy.md), its `default_role` applies instead. |
| Whoever sends the configured token | Everything, as `admin`. A policy file can give the token's principal, `local-operator`, a smaller role. |
| Everybody else, for example another machine or the host of a container | Nothing. The API answers 401. |

Two parts of the console depend on this:

1. **The `SecurityPostureBanner`.** While no token is configured, a strip across
   the top of the workspace says who can use the server and which role this
   session has. It turns into a warning if the page was opened under a name that
   is not a loopback one: a proxy in between then lets everybody in who can reach
   it. With a token, and in the static demo bundle, there is no strip.

2. **The "Run" and "Push" buttons of Collect and Integrations.** These two
   consoles make outbound calls with the server's credentials, so their buttons
   stay **disabled**, with an inline explanation, until a token is configured.
   The guard sits in the browser. It does not stop a program on this machine from
   calling the same routes with the role above.

To let other machines in, configure a token:

```bash
evidentia serve --auth-token-file /path/to/token --host 0.0.0.0
```

Every `/api/*` route then requires `Authorization: Bearer <token>`, on this
machine too.

### Sign-in

The console asks for the token when the server wants one. Paste the line from the
token file and press **Sign in**. The console keeps the token in the memory of the
page: a reload forgets it, and so does **Sign out** in the header. That suits one
operator, or a small team that shares the token. Over plain HTTP the token crosses
the network unencrypted, and the form says so.

Some parts of the console also do not work over plain HTTP from another machine: the
catalogs `au-ism` and `cisa-scuba`, an imported BSI catalog, the **SCAP** tab and
**Release cadence**. They check digests, and a browser allows that only on a page that
came over https or from `localhost`. The console says so in their place. The command
line has no such limit. The **Copy** buttons of the starter files, on the home page,
select the text there, and you copy it with the keyboard.

For several people, put a proxy with TLS in front that signs them in and adds the
token. The console then asks for nothing.
[Air-gapped deployments](../air-gapped.md#several-people-behind-nginx) has a
tested nginx configuration that keeps Evidentia on `127.0.0.1`. Do not put a
proxy in front of a server without a token, because
[some proxies look like a local program](../air-gapped.md#a-proxy-that-adds-no-token).
[Web console security](../wiki/3-concepts/web-console-security.md#the-sign-in) says
what the console does with the token.

> Keep the default `127.0.0.1` bind if you work alone on one machine. Air-gapped
> operators can keep everything local: see
> [Air-gapped install](../wiki/2-guides/air-gapped-install.md).

## Gap-export control

When a gap analysis finishes on the **Gap Analyze** console, an **Export format**
control sits in the results header next to the gap-count badges — a format
dropdown plus a **Download** button. Pick a format, click **Download**, and the
browser saves the artifact.

Under the hood the control posts the in-memory report to
**`POST /api/gap/export`**, which reuses the CLI's `export_report` emitters (no
second serialization implementation) and streams the bytes back with a
`Content-Disposition: attachment` header. An export from the console is therefore
byte-for-byte what `evidentia gap analyze --format <id>` produces on the same
report. It sends no collector findings, so an OSCAL AR from the console holds no
evidence. An API client can add them in `findings`, with the records of the runs
that collected them in `collection_manifests`. The dropdown offers the same eight
formats the CLI honors:

| Format | `--format` id | Notes |
| --- | --- | --- |
| **JSON** | `json` | Full report in Evidentia's native schema. |
| **OSCAL AR** | `oscal-ar` | OSCAL Assessment Results. |
| **SARIF** | `sarif` | SARIF 2.1.0 — load into GitHub code-scanning / CI gates. |
| **OCSF Compliance** | `ocsf` | OCSF Compliance Finding (class 2003). Requires the `[ocsf]` extra. |
| **OCSF Detection** | `ocsf-detection` | OCSF Detection Finding (class 2004, SIEM-oriented). Requires the `[ocsf]` extra. |
| **CycloneDX VEX** | `cyclonedx-vex` | CycloneDX 1.6 VEX. |
| **CSV** | `csv` | One row per gap. |
| **Markdown** | `markdown` | Human-readable report. |

A failed export surfaces the server's error inline — most often the
`[ocsf]`-extra hint for the two OCSF formats.

## REST API

Every console is powered by the REST API under `/api/*`. FastAPI auto-generates
interactive docs:

- **Swagger UI**: http://127.0.0.1:8000/api/docs
- **ReDoc**: http://127.0.0.1:8000/api/redoc
- **OpenAPI JSON**: http://127.0.0.1:8000/api/openapi.json

See [`architecture.md`](architecture.md) for a per-endpoint reference.

## Accessibility

The console uses [shadcn/ui](https://ui.shadcn.com/) components built on
[Radix UI primitives](https://www.radix-ui.com/), which carry WCAG 2.1 AA
behavior out of the box:

- Keyboard navigation (Tab / Shift+Tab / Enter / Escape) on every interactive
  element
- ARIA labels and live regions on status indicators (the connection state is an
  `aria-live` region)
- Screen-reader announcements for state changes
- Focus management in dialogs and drawers
- Sufficient color contrast in both the light and dark themes (toggle in the
  header)

## Troubleshooting

### "The Evidentia web UI is not bundled in this install" / `evidentia-api is not installed`

The SPA static assets or the API package are missing. Either the `[gui]` extra
isn't present, or you're developing locally without having built the frontend.

- Install the extra: `pip install "evidentia[gui]"` (or
  `uv tool install "evidentia[gui]"`), then re-run. Confirm with
  `evidentia doctor` — the `evidentia_api` row should read
  `installed (web UI available)`.
- Developing locally? Build the frontend once:
  ```bash
  cd packages/evidentia-ui
  npm install
  npm run build
  ```
  Or use `evidentia serve --dev` and run `npm run dev` in a second terminal.

### "Could not reach the backend" / a red "disconnected" badge

- The server isn't running. Start it with `evidentia serve`.
- A firewall / VPN is blocking the port. Try another: `evidentia serve --port 8137`.

### "Page not found"

You've hit a path outside the app's routes (a typo or a stale bookmark). Use the
left sidebar — every implemented console is grouped there.

### Export fails for `ocsf` / `ocsf-detection`

Those two formats need the server's `[ocsf]` extra
(`pip install "evidentia-core[ocsf]"`). The other six formats are unaffected.

### `/api/*` returns 401

- **With `--auth-token-file`**: every `/api/*` route needs
  `Authorization: Bearer <token>` with the contents of the file, also from this
  machine. The console asks for it, see [Sign-in](#sign-in). If it says that it
  has forgotten a token, the server refused that token: compare it with the file,
  and restart the server after you change the file.
- **Without a token**: only this machine gets in. A request from another machine,
  from the host of a container or through a proxy needs one, and the console shows
  "This server answers only its own computer". The server log says what gave the
  request away, for example `the peer is not a loopback address`.

The liveness probes `/api/health` and `/api/version` answer either way.

### Deleting a record or saving the configuration returns 403

Both need the `admin` role, and a caller on this machine is an `editor` unless
you say otherwise. Restart with `evidentia serve --loopback-role admin`. If you
use a policy file, change the role there.

### Collect / Integrations "Run" buttons are disabled

No token is configured, and the console holds these buttons back until there is
one. Start the server with `--auth-token-file` and [sign in](#sign-in).
`evidentia collect` and `evidentia integrations` do the same work from the command
line without a token.

### "SECURITY: binding to ..." warning

You passed `--host 0.0.0.0` (or another non-loopback address). Without a token,
the warning says that the API refuses everybody outside this machine: configure
one with `--auth-token-file`, or bind to `127.0.0.1`. With a token, it reminds you
that plain HTTP sends the token in clear text: put a proxy with TLS in front.

## Developer notes

- Frontend lives in `packages/evidentia-ui/` (Vite + React + TS). Routes are
  registered in `src/App.tsx`; the nav rail, group ordering, and per-console
  labels/descriptions live in `src/components/layout/AppLayout.tsx` (one edit
  adds a console).
- Backend lives in `packages/evidentia-api/` (FastAPI).
- At wheel-build time, the hatchling build hook
  (`packages/evidentia-api/hatch_build.py`) runs `npm run build` in the UI dir
  and copies `dist/*` into the Python package's `static/` directory.
- Set `EVIDENTIA_SKIP_FRONTEND_BUILD=1` to skip the frontend build in CI
  matrices that only test Python code.
- Set `EVIDENTIA_API_OFFLINE=1` / `EVIDENTIA_API_DEV=1` to control the
  subprocess-launched server's mode (used internally by `evidentia serve`).
  `EVIDENTIA_API_CONFIG_FILE` names its configuration file in the same way.
- The console renders its version from the API (`/api/health`) — never hardcode
  a version literal in a `.tsx` file (the frontend guard hard-fails on one).
