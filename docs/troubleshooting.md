# Troubleshooting

Common issues you'll hit on first install or first run of Evidentia,
with their fixes.

> **Layout**: each entry has the **symptom** as you'd see it, then the
> **why** in one sentence, then the **fix**. Skim by symptom; read the
> "why" only when the fix doesn't immediately solve it.

---

## Install + first-run

### `evidentia: command not found` after `pip install evidentia`

**Symptom**: `pip install evidentia` succeeds, but `evidentia version`
says command not found.

**Why**: the install landed in a Python user-site `bin/` directory
that isn't on your `PATH`.

**Fix**: either (a) install into a virtualenv where the `bin/` is on
`PATH` automatically (recommended), or (b) add the user-site `bin/`
to `PATH`:

```bash
python -m pip install --user evidentia
python -m site --user-base   # prints e.g. /home/you/.local
export PATH="$(python -m site --user-base)/bin:$PATH"
evidentia version
```

### `No such option: --version` when running `evidentia --version`

**Symptom**: `evidentia --version` returns `No such option: --version
Did you mean --verbose?`

**Why**: `version` is a Typer **subcommand**, not a `--version` flag.
The Typer-driven CLI registers `version` alongside `init`, `doctor`,
`serve`, `gap`, `catalog`, `risk`, `explain`, `integrations`,
`collect`, `oscal`. (Fixed in v0.7.4 across the bundled Dockerfile +
CI smoke tests; the source-of-truth CLI was always correct.)

**Fix**:

```bash
evidentia version           # ✅ correct
evidentia --version         # ❌ errors
```

### `Could not find a version that satisfies the requirement evidentia`

**Symptom**: `pip install evidentia` stops with this error, and the line
above it says `Ignored the following versions that require a different
python version`. From a source checkout pip says `Package 'evidentia'
requires a different Python`.

**Why**: Evidentia requires Python 3.12 or later. Every published wheel
declares its range in `requires-python`, so pip skips all of them on
3.11 and older. On a Python that is newer than the last supported one
(see [Prerequisites](wiki/1-getting-started/installation.md#prerequisites))
pip does not stop: it picks v0.10.16, the last release without an upper
limit.

**Fix**: install a supported Python and recreate the virtualenv. On
Windows, `winget install Python.Python.3.12`. On macOS, `brew install
python@3.12`. On Linux, `apt install python3.12` (Ubuntu 24.04+) or
build from source.

```bash
python3.12 -m venv .venv
source .venv/bin/activate    # or .venv/Scripts/activate on Windows
pip install evidentia
```

### `404 Not Found` or `503 spa_not_built` when opening the web UI

**Symptom**: `evidentia serve` starts, but `http://127.0.0.1:8000/`
returns `{"error": "spa_not_built", ...}` (503) or a 404.

**Why**: the React SPA bundle isn't on disk under
`evidentia_api/static/`. Either the install didn't include the
`[gui]` extra, or you installed from a source checkout without
running `npm run build` in `packages/evidentia-ui/`.

**Fix**: re-install with the `[gui]` extra (~50 MB extra; pulls in
the bundled SPA + FastAPI deps):

```bash
pip install --force-reinstall "evidentia[gui]"
```

If you're contributing from a source checkout, run:

```bash
cd packages/evidentia-ui
npm install && npm run build
cd ../..
```

Then `evidentia serve` again. The `--dev` flag (`evidentia serve
--dev`) sets permissive CORS for the Vite dev server on
`http://127.0.0.1:5173` so you can iterate on the UI without a
rebuild.

---

## Sigstore + signing

### `tuf.exceptions.RepositoryError` or TUF metadata fetch failure

**Symptom**: signing an OSCAL AR via `evidentia gap analyze --format
oscal-ar --sign-with-sigstore` fails with a TUF metadata error or a
network timeout against `tuf-repo-cdn`.

**Why**: the Sigstore Python SDK fetches TUF metadata on first run to
verify the Fulcio + Rekor public keys. If your network blocks
`https://tuf-repo-cdn.sigstore.dev/` (corporate proxy, air-gapped
network, FedRAMP High enclave), the fetch fails and signing can't
proceed.

**Fix**: switch to the air-gap GPG path documented in
[`air-gapped.md`](air-gapped.md). Sigstore signing is refused in
air-gap mode, so sign at export time with `evidentia gap analyze
--sign-with-gpg <key>` (no internet required); `evidentia oscal
verify` then accepts either signature type interchangeably:

```bash
evidentia gap analyze -i inventory.yaml --format oscal-ar \
  --sign-with-gpg <fingerprint> -o ar.json
evidentia oscal verify --require-signature ar.json
```

If the network block is transient (corporate proxy with allowlist),
add `tuf-repo-cdn.sigstore.dev` and `rekor.sigstore.dev` to your
proxy allowlist. The first sign call caches the TUF metadata locally
under `~/.local/share/python-tuf/`, so subsequent sign operations
work even with intermittent connectivity.

### `evidentia oscal verify` reports `NOT VERIFIED` and exits 5

**Symptom**: `evidentia oscal verify ar.json` prints `NOT VERIFIED` and
"Nothing was checked, so this says nothing about the document."

**Why**: the document has no embedded evidence and no signature file
beside it, or every check was skipped. Before v0.14.0 the same document
printed `PASS` and exited 0, although nothing had been checked then
either.

**Fix**: give the command something to check. Embed the evidence when
you export the document, sign it, or do both:

```bash
evidentia gap analyze \
  --inventory my-controls.yaml \
  --frameworks nist-800-53-rev5-moderate \
  --findings findings.json \
  --format oscal-ar \
  --output ar.json \
  --sign-with-gpg YOUR_KEY_ID
evidentia oscal verify ar.json --require-signature
```

If the output has a "Skipped checks" list, it names each check that did
not run and the reason. With `--require-signature` a document without a
valid signature is a failure, exit code 3.

---

## Docker container

### Container won't start: `permission denied` on bind mount

**Symptom**: `docker run -v "$PWD:/work"
ghcr.io/polycentric-labs/evidentia:latest gap analyze ...` fails with
`permission denied` when the container tries to write to a bind-mounted
output directory.

**Why**: the Evidentia container runs as uid 65532 (the distroless
non-root `nonroot` user). If the host directory is owned by a
different uid (e.g. root-owned, or your host user is uid 501 on
macOS), the container can read but not write.

**Fix**: chown the host directory to uid 65532 before mounting, or run
with `--user "$(id -u):$(id -g)"` to run the container as your host
user:

```bash
# Option A: chown
sudo chown -R 65532:65532 ./output
docker run -v "$PWD/output:/home/nonroot/reports" \
    ghcr.io/polycentric-labs/evidentia:latest ...

# Option B: run-as host user
docker run --user "$(id -u):$(id -g)" \
    -v "$PWD:/work" -w /work \
    ghcr.io/polycentric-labs/evidentia:latest \
    gap analyze --inventory my-controls.yaml \
    --frameworks nist-800-53-rev5-moderate --output gap-report.json
```

### `Bind for 0.0.0.0:8000 failed: port is already allocated`

**Symptom**: `docker run -p 8000:8000
ghcr.io/polycentric-labs/evidentia:latest` fails with a port-allocation
error.

**Why**: another process is already bound to `8000` on the host.
Common culprits: a previous `evidentia serve` left running, another
FastAPI/uvicorn dev server, or a different container.

**Fix**: bind to a different host port:

```bash
# host 8080 -> container 8000
docker run -p 8080:8000 ghcr.io/polycentric-labs/evidentia:latest
# then open http://127.0.0.1:8080
```

### A container answers `401`, or its console says it answers only its own computer

**Symptom**: the console says "This server answers only its own computer",
and API requests from your own computer get a `401`.

**Why**: since v0.14.0 the API lets in only its own machine unless a token
is configured. For a container, that is the container itself. A request
through a published port comes from outside, even from the same computer.

**Fix**: configure a token file. The threat model has a complete
[`docker run` command](threat-model.md#the-container). What comes next
depends on who needs to get in.

- **Scripts**: send `Authorization: Bearer <token>`.
- **You, or a small team that shares the token**: open the console and
  enter the token when it asks.
- **Several people**: put a proxy in front that signs them in and adds
  the token. See
  [Several people behind nginx](air-gapped.md#several-people-behind-nginx).
- **Only you, on Linux, without a token**: let the container use the
  loopback address of the computer.

  ```bash
  docker run --rm --network host ghcr.io/polycentric-labs/evidentia:latest \
      serve --host 127.0.0.1
  ```

### A pod restarts because the token file `is a symbolic link`

**Symptom**: on Kubernetes the server stops right after it starts, and
its log has `AuthProvider token-file at ... is a symbolic link`.

**Why**: the token comes from a Secret that is mounted as a whole volume.
Kubernetes puts symbolic links into such a volume, and the server refuses
a token file that is one.

**Fix**: mount the token as a single file with `subPath`. The installation
page has [a complete Deployment](wiki/1-getting-started/installation.md#kubernetes).

### Healthcheck reports `unhealthy` even though the API responds

**Symptom**: `docker ps` shows the container as `(unhealthy)`, but
`curl http://127.0.0.1:8000/api/health` returns a healthy response.

**Why**: the health check asks for `http://localhost:8000/api/health`
from inside the container. It fails when nothing answers on port 8000
there. That happens when the server was started on another port, as with
`serve --port 9000`, or when the container runs something else, such as
`conmon watch`.

**Fix**: keep port 8000 inside the container, and choose the port on
your computer with `-p`:

```bash
docker run -p 9000:8000 ghcr.io/polycentric-labs/evidentia:latest
```

For a container that is not meant to serve the API, switch the check off
with `docker run --no-healthcheck`.

An image that you built yourself from a `Dockerfile` older than v0.7.5
has the opposite fault. Its check asks for `/health`, which the web
console answers with its start page, so the container counts as healthy
even when the API is down. Build it again from a current `Dockerfile`.
The published images start at v0.7.5 and never had this fault.

---

## Air-gap mode

For full air-gap setup including offline Sigstore alternatives + GPG
key generation, see [`air-gapped.md`](air-gapped.md). One quick
gotcha:

### `OfflineViolationError` during AI generation

**Symptom**: AI generation refuses a configuration when the CLI uses
`--offline` or the API uses `EVIDENTIA_API_OFFLINE=1`.

**Why**: offline completions require a supported Ollama or OpenAI-compatible local server. The effective endpoint is checked before dispatch. Unknown per-call routing options, aliases, custom transports/callbacks and multimodal message content are refused.

**Fix**: inspect the configuration category in the error:

- Prepare the local server and model files before disconnecting.
- Select its model with `EVIDENTIA_LLM_MODEL`. Use `OLLAMA_API_BASE` for Ollama, `OPENAI_API_BASE` or `OPENAI_BASE_URL` for OpenAI-compatible routes, or `HOSTED_VLLM_API_BASE` for vLLM prefixes. Include the server's API root, such as `/v1`, where required.
- `EVIDENTIA_LLM_API_BASE` does not configure completions. If the server address is missing or not local, `evidentia doctor --check-air-gap` names the variable to set. Check for conflicting explicit bases and, for Ollama, a conflicting global LiteLLM base.
- Configure the final local address if the server returns a redirect. Environment proxies are ignored by the offline transport.
- Migrate in-process vLLM use to a separately running local server for v0.13. See the [deferred qualification work](ROADMAP.md#offline-in-process-inference-follow-up).
- Keep routing stable, restrict the server's own network access, and enforce host/container network isolation. Doctor output is a configuration diagnostic, not proof that every dependency stays offline.

---

## Where else to look

- **Build / packaging issues**: [`docs/release-checklist.md`](release-checklist.md)
  Step 5 (test gate and package build) and Step 5.6 (dry run of the release
  workflow).
- **Sigstore verification deep dive**: [`docs/sigstore-quickstart.md`](sigstore-quickstart.md).
- **Air-gap setup**: [`docs/air-gapped.md`](air-gapped.md).
- **OSCAL conformance / catalog questions**: file an issue with the
  output of `evidentia doctor` attached.

If you hit something that isn't on this page, please open an issue
at <https://github.com/polycentric-labs/evidentia/issues> with the output
of `evidentia doctor` and your platform / Python version.
