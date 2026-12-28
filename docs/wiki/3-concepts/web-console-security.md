# Web console security model

Evidentia's web console (`evidentia serve`) is the React single-page app bundled
into the `evidentia-api` wheel and served by the FastAPI app on **your** host. It
drives the same engine as the CLI, including the actions that mutate local state,
use credentials, reach the network, or verify signed artifacts. This page is the
standing security model for that surface: the controls that protect it, their
default postures, what each console exposes, and how to harden a deployment you
intend to share. It is the console-specific companion to the product-level
[`docs/threat-model.md`](https://github.com/Polycentric-Labs/evidentia/blob/main/docs/threat-model.md),
which it references rather than duplicates.

> **Scope, up front.** This is the **self-hosted operator console** model — the
> attacker is *anything that can reach your API*: another local user, a malicious
> web page making cross-origin or DNS-rebind requests, a compromised browser-side
> dependency, plus operator error (an accidental external push, a runaway LLM
> cost). It is **not** the public-demo model (the static demo bundle ships no
> backend and no credentials). And note up front: without a token the server
> trusts **its own machine and nobody else**. The
> "[Default posture](#default-posture)" section below is the most important part of
> this page.

## Standing controls

Every control here already exists in the server; the console inherits them. The
"Default" column is what you get out of the box; "Harden" is the opt-in that
tightens it.

| Control | What it does | Default | Harden |
|---|---|---|---|
| **API authentication** | `AuthProviderMiddleware` works out who is calling and gates all `/api/*` except liveness probes (`/api/health`, `/api/version`, `/api/openapi.json`, `/api/docs`, `/api/redoc`). | **Same machine only.** Everybody else gets a 401. | Set `EVIDENTIA_API_AUTH_TOKEN_FILE` (or `evidentia serve --auth-token-file`) → every route requires `Authorization: Bearer <token>`, also from the same machine. |
| **RBAC** | Every caller has a role. A route that touches data needs at least `reader`, and `require_role("write"\|"admin")` asks for more where a route needs it. | A caller on the same machine is `editor`. Whoever holds the token is `admin`. | Start with `--loopback-role reader` or `deny`, or point `EVIDENTIA_RBAC_POLICY_FILE` at a policy file. One without a `default_role` denies whoever it does not list (see [RBAC and multi-tenancy](rbac-and-multi-tenancy.md)). |
| **SSRF guard** | `evidentia_core.network_guard` rejects private / loopback / link-local / CGNAT / multicast / reserved targets *before* the request, and pins the validated IP through the connection so a DNS-rebind TOCTOU cannot bypass it. | **Secure** — private targets blocked unless an explicit opt-out is passed. | Leave the default; do not expose `--allow-private-ips` to untrusted form users. |
| **Credentials** | Collectors and integrations read secrets **server-side only** (cloud SDK credential chains, `GITHUB_TOKEN`, config). No secret ever appears in a request body, response body, URL, or log. | Hard rule, always on. | Nothing to do — it cannot be disabled. |
| **CORS** | `CORSMiddleware`; production is **localhost-only**, dev mode (`--dev`) is permissive for the Vite dev server. | Locked to the console origin in production. | Keep the default bind; only use `--dev` for frontend development. |
| **Rate limiting** | `RateLimitMiddleware` bounds request volume. | On. | — |
| **Security headers** | `SecurityHeadersMiddleware` injects CSP, X-Frame-Options, X-Content-Type-Options, Referrer-Policy, HSTS, Permissions-Policy. | **Auto** — on for a non-loopback `--host`, off for localhost. | Force with `--security-headers`. |
| **Offline mode** | Enables configuration checks at supported call sites. Offline AI uses Ollama or a local OpenAI-compatible server. Its transport ignores environment proxies and refuses redirects; unknown per-call routing options are refused. | Off (opt-in). | Set `EVIDENTIA_API_OFFLINE=1` or use `evidentia --offline serve`; keep routing stable and enforce host/container network isolation. The flag is not a process-wide network sandbox. |
| **Audit** | Each request carries the authenticated principal for per-action audit events. A caller without a token has none. | On. | Configure a token, so that the principal has a name. |

## Default posture

Out of the box the server answers its own machine and nobody else. It decides
this for every request from the request itself, so a bind to `0.0.0.0` or a
published container port does not change the answer.

- **A caller on the same machine** has the loopback role. The default, `editor`,
  reads and writes. Deleting records and saving the configuration need `admin`.
  `--loopback-role` or `EVIDENTIA_API_LOOPBACK_ROLE` sets another role. With a
  policy file, its `default_role` applies instead.
- **Everybody else** gets a 401 from every API route that touches data.

A loopback address alone does not make a caller local. The `Host` header has to
name a loopback host, which stops DNS rebinding. A forwarding header, HTTP/1.0, a
foreign `Origin`, or the browser's mark for a cross-site request rules it out.

Some proxies stay invisible. One on the same machine that adds no forwarding
header and sets `Host` to a loopback name looks like a local program, and nginx
does that with a bare `proxy_pass http://127.0.0.1:8000;`. A proxy that passes on
the client's `Host` and a plain TCP forwarder, such as HAProxy in TCP mode,
`socat` or an nginx `stream` block, have the same effect, because the client can
write `Host: localhost`. A server behind any of them needs a token or
`--loopback-role deny`. A policy file overrides that flag: with one, its
`default_role` has to be `deny`. The
[threat model](https://github.com/Polycentric-Labs/evidentia/blob/main/docs/threat-model.md#serve-posture-who-gets-in-t3)
has the full rules and the remaining risk.

The console shows this state in two layers:

1. **A soft, always-visible banner.** The `SecurityPostureBanner` renders a strip
   whenever the server reports `auth_configured = false`, and names
   `EVIDENTIA_API_AUTH_TOKEN_FILE` as the fix. It disappears when a token is
   configured. The static demo bundle shows nothing.
2. **A UI guard on the egress consoles.** The two consoles that use credentials
   and reach the network, **Collect** and **Integrations**, *disable* their run
   and push buttons until a token is set. This is a convenience in the browser,
   **not** a server-side control: a program on the same machine can still call
   `/api/collectors` and `/api/integrations` with the loopback role. Local-store
   and read-only consoles stay usable either way.

Setting `--auth-token-file` clears the banner, enables the buttons and requires the
token on every `/api/*` route, also from the same machine. The console sends no
token itself. For a browser, put an authenticating proxy in front that adds it;
[Air-gapped deployments](https://github.com/Polycentric-Labs/evidentia/blob/main/docs/air-gapped.md#several-people-behind-nginx)
has a tested nginx configuration.

## What each console exposes

Consoles are surfaced according to their blast radius, not uniformly:

- **Local-store CRUD** (Governance, Retention, Evidence, POA&M, TPRM, Model Risk,
  AI Governance, Catalog management, local Continuous-Monitoring state) — full
  create/update/delete in the browser. Destructive and import actions get a
  confirmation step; Evidence is additionally lineage- and actor-gated.
- **LLM-backed** (Risk Generate, Explain Control) — full, with a cost notice, the
  offline fail-closed behavior, and server-side iteration caps. The provider key
  is read server-side; the Settings console shows per-provider presence as a
  boolean only and never echoes a key value.
- **Verify / emit views** (OSCAL Verify, Traceability) — **read-mostly**. You can
  verify a signed Assessment Result and view the Control↔Threat matrix in the
  browser; **signing stays a CLI / air-gap operation** (see below).
- **Credentialed egress** (Collect, Integrations) — full, but gated behind the
  auth requirement above, with the SSRF guard mandatory and private-IP blocking
  on by default in the form, and an explicit confirmation before an irreversible
  external push.

### Why signing stays on the CLI

On the command line, `gap analyze` and `traceability emit` sign with their
`--sign-with-*` options. Signing on the server would require a long-running
process to hold and unlock your GPG key, your key file or your Sigstore identity.
That is a standing key-exposure surface on a network-facing process.
The console therefore surfaces **verification** and **unsigned emit** only;
signing remains an air-gapped CLI operation. This keeps the signing key off the
server process entirely and preserves the air-gap signing story.

## Credentialed-action guarantees

For the high-risk Collect and Integrations paths specifically:

- **Secrets never transit the browser.** Forms send only non-secret parameters
  (region, repo, host, report key, filters). Tokens, passwords, connection
  strings, and signing keys are read server-side and never placed in a request
  body, response body, URL, browser state, or log.
- **Every user-supplied host is SSRF-checked.** The route calls
  `network_guard.enforce_public_host()` and pins the resolved IP through the
  actual connection, defeating DNS-rebind. The request-body publish target (the
  Tableau host) is covered by the same guard. The guard is defense-in-depth that
  shrinks the SSRF blast radius — it is not a substitute for the auth gate.
- **Irreversible actions confirm first.** An external push or a cost-incurring
  LLM run states plainly what will happen and where it goes before it runs.
- **Errors don't leak.** 4xx / 5xx bodies carry no secrets, keyring contents,
  raw provider errors with embedded credentials, or server file paths.
- **No ambient-credential CSRF.** The token is not a cookie, so a page on another
  site cannot send it, and CORS stays locked to the console origin in production.
  Without a token, the server refuses a request that the browser marks as
  cross-site. A proxy that adds the token needs a rule of its own, because the
  browser remembers the login of the proxy: refuse cross-site requests to `/api/`
  there, as the
  [nginx configuration](https://github.com/Polycentric-Labs/evidentia/blob/main/docs/air-gapped.md#several-people-behind-nginx)
  does.

## Hardening checklist for a shared deployment

If you are exposing the console to anyone other than yourself on a single host:

1. **Set `EVIDENTIA_API_AUTH_TOKEN_FILE`** (or `--auth-token-file`). This is
   non-negotiable. Without a token the server refuses other machines, but it cannot
   recognize every proxy.
2. **Put an authenticating proxy with TLS in front of it** that adds the token, and
   refuse cross-site requests there. The console sends no token itself, and plain
   HTTP would show the token to the network.
3. **Set `EVIDENTIA_RBAC_POLICY_FILE`** if the people behind the proxy should not
   be admins. To the server they are one principal, `local-operator`. List it with
   the role it needs. A policy without a `default_role` denies whoever it does not
   list, and a denied principal cannot read anything either.
4. **Keep the default `127.0.0.1` bind**, also behind a proxy on the same machine.
   If you must route the interface, pair `--host` with the token file and let
   `--security-headers` engage (it does so automatically for a non-loopback host).
5. **Leave the SSRF private-IP block on.** Do not advertise `--allow-private-ips`
   to form users.
6. **Consider `--offline`** if the deployment never needs outbound egress; it
   fail-closes collectors, integrations, and Sigstore, routing signing to GPG.
7. **Verify the posture** with `evidentia doctor --check-air-gap`.

## Related reading

- [Serve the local web UI](../2-guides/serve-the-web-ui.md) — the step-by-step
  guide to starting the console, with the `serve` flag table.
- [RBAC and multi-tenancy](rbac-and-multi-tenancy.md) — the identity→role
  decision layer the auth gate feeds.
- [Evidence integrity](evidence-integrity.md) — the signing / verification chain
  the OSCAL Verify console exercises.
- [`docs/threat-model.md`](https://github.com/Polycentric-Labs/evidentia/blob/main/docs/threat-model.md)
  — the product-level external-input surface map this page sits under.
- [Air-gapped install](../2-guides/air-gapped-install.md) — running the console
  with no network egress at all.
