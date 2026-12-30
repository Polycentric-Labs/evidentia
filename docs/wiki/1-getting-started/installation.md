# Installation

Evidentia ships as a family of PyPI packages plus a cosign-signed container
image. The `evidentia` meta-package pulls in the CLI and every core subsystem;
optional extras add the web UI, the MCP server, cloud-WORM backends, and
signing/interop dependencies. This page covers each install path, the extras
matrix, the container image, the air-gapped pattern, and the most common
install failures.

## Prerequisites

- Python 3.12, 3.13, 3.14 or 3.15 (`python --version` to check). The test suite
  runs on 3.12, 3.14 and 3.15 for every change, and the container image runs on
  3.13. On 3.15 two extras are still empty: see [Python 3.15](#python-315).
- A virtual environment is strongly recommended (`python -m venv .venv` then
  activate it) so Evidentia's dependencies do not collide with system packages.

## Step 1 — Install from PyPI

The simplest path installs the meta-package, which gives you the `evidentia`
(and `cb` alias) command-line tool plus gap analysis, collectors, risk
statements, and OSCAL emit:

```bash
pip install evidentia
```

Verify the install:

```bash
evidentia version
# → Evidentia v0.14.0
# → Python 3.12.x
```

If `evidentia` is not found on your PATH after install, your environment's
`Scripts/` (Windows) or `bin/` (POSIX) directory is not active — re-activate
your virtualenv, or invoke it as `python -m evidentia.cli.main`.

## Step 2 — (Optional) install extras

Extras are slim by default: the base install excludes the web UI, the MCP
server, the cloud SDKs, and the heavier crypto/interop dependencies so a plain
`pip install evidentia` stays small. Add only what you need.

| Extra | Install | What it adds |
| --- | --- | --- |
| `gui` | `pip install "evidentia[gui]"` | The FastAPI server + bundled React SPA. Then run `evidentia serve`. |
| `mcp` | `pip install "evidentia[mcp]"` | The Model Context Protocol server (`evidentia mcp serve`) for AI clients. |
| `worm-s3` | `pip install "evidentia[worm-s3]"` | AWS S3 Object Lock WORM backend (pulls `boto3`). |
| `worm-azure` | `pip install "evidentia[worm-azure]"` | Azure Immutable Blob WORM backend. |
| `worm-gcs` | `pip install "evidentia[worm-gcs]"` | GCS Bucket Lock WORM backend. |

Some capabilities live on the `evidentia-core` package and are installed by
extras on *that* distribution:

| Extra | Install | What it adds |
| --- | --- | --- |
| `sigstore` | `pip install "evidentia-core[sigstore]"` | Sigstore/Rekor keyless signing (`--sign-with-sigstore`). Not air-gap compatible. |
| `ocsf` | `pip install "evidentia-core[ocsf]"` | OCSF Compliance/Detection Finding interop (the `ocsf` / `ocsf-detection` formats + `evidentia collect ocsf`). |
| `xlsx` | `pip install "evidentia-core[xlsx]"` | Excel (`.xlsx`) output/ingest for the TPRM due-diligence questionnaire generator. |

You can combine extras: `pip install "evidentia[gui,mcp]" "evidentia-core[sigstore,ocsf]"`.

### Python 3.15

Evidentia cannot use two libraries on Python 3.15 yet. The extras that need them
install without an error there, but leave the library out:

| Extra | Library that is left out | What needs Python 3.14 or earlier |
| --- | --- | --- |
| `evidentia-core[ocsf]`, `evidentia-collectors[ocsf]` | `py-ocsf-models` | The `ocsf` and `ocsf-detection` formats of `evidentia gap analyze` and `POST /api/gap/export`; `evidentia collect ocsf` and `POST /api/collectors/ocsf/collect`; `evidentia collect convert` and `POST /api/collectors/convert`; the MCP tool `collect_ocsf` |
| `evidentia-collectors[snowflake]` | `snowflake-connector-python` | `evidentia collect snowflake` and `POST /api/collectors/snowflake/collect` |

`py-ocsf-models` has no release for Python 3.15. Evidentia supports the Snowflake
driver below version 5, and none of those releases has a wheel for Python 3.15.
Installing a newer driver yourself does not help: the collector refuses version 5
and later on every Python version, because from there on the driver bypasses the
protection against DNS rebinding.

`evidentia-collectors[all]` leaves out the same two and installs every other
driver. A feature that needs one of them stops with a message that names the
library.

## Step 3 — (Alternative) install with uv

If you use [uv](https://docs.astral.sh/uv/), add Evidentia to a project:

```bash
uv add evidentia
```

Or install it as a standalone tool (isolated environment, on your PATH):

```bash
uv tool install evidentia
# with extras:
uv tool install "evidentia[gui]"
```

## Step 4 — (Alternative) run the container image

The release workflow publishes a cosign-signed image for `linux/amd64` to
GitHub Container Registry:

```bash
docker pull ghcr.io/polycentric-labs/evidentia:v0.14.0
docker run --rm ghcr.io/polycentric-labs/evidentia:v0.14.0 version
# → Evidentia v0.14.0
# → Python 3.13.x
```

To run a gap analysis against a local inventory, mount your working directory:

```bash
docker run --rm -v "$PWD:/work" -w /work \
  ghcr.io/polycentric-labs/evidentia:v0.14.0 \
  gap analyze --inventory my-controls.yaml \
  --frameworks nist-800-53-rev5-moderate --output gap-report.json
```

On **Windows PowerShell**, use PowerShell's backtick line-continuation instead of the bash `\`, and brace-wrap the bind-mount path as `${PWD}` (PowerShell parses a bare `$PWD:` as a drive-qualified variable, which breaks the mount):

```powershell
docker run --rm -v "${PWD}:/work" -w /work `
  ghcr.io/polycentric-labs/evidentia:v0.14.0 `
  gap analyze --inventory my-controls.yaml `
  --frameworks nist-800-53-rev5-moderate --output gap-report.json
```

The image is keyless-signed via Fulcio + Rekor. Verify it before you trust it,
with cosign 3.1.6 or newer:

**Bash / Linux / macOS**

```bash
cosign verify ghcr.io/polycentric-labs/evidentia:v0.14.0 \
  --new-bundle-format=false \
  --certificate-identity 'https://github.com/Polycentric-Labs/evidentia/.github/workflows/release.yml@refs/tags/v0.14.0' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
# → JSON with "type":"cosign container image signature"
```

**PowerShell (Windows)**

```powershell
cosign verify ghcr.io/polycentric-labs/evidentia:v0.14.0 `
  --new-bundle-format=false `
  --certificate-identity 'https://github.com/Polycentric-Labs/evidentia/.github/workflows/release.yml@refs/tags/v0.14.0' `
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
# → JSON with "type":"cosign container image signature"
```

If the type is `https://slsa.dev/provenance/v1`, cosign checked the build
provenance and not the signature. The reason, and the full artifact-verification
recipes (wheel PEP 740 attestations, SBOM, SLSA provenance), live in
[Project → Verification](../6-project/verification.md).

### Collectors that the image cannot run

The image holds what `evidentia[gui]` installs. These collectors need a library
that is not in it:

| Collector | Extra that brings the library |
| --- | --- |
| `collect retention` for S3 | `evidentia-collectors[retention]` |
| `collect sql` for PostgreSQL, MySQL, SQL Server and Oracle | `evidentia-collectors[sql]` |
| `collect databricks` | `evidentia-collectors[databricks]` |
| `collect snowflake` | `evidentia-collectors[snowflake]` |
| `collect nessus`, `collect greenbone`, `collect scap` | `evidentia-collectors[scan]` |
| `collect registry` for InCommon | `evidentia-collectors[registries]` |
| `collect ocsf`, `collect convert` | `evidentia-core[ocsf]` |

In the container, such a command ends with an error or reports the evidence as
missing. Run these collectors from a pip or uv install:

```bash
pip install evidentia "evidentia-collectors[retention]"
```

### The web console in the container

Without a command, the image starts the API and the web console on port 8000.
Since v0.14.0 a request for data from outside the container needs a token, also
one from a browser on the same computer. Create a token and start the container
with it:

```bash
(umask 077 && openssl rand -base64 32 > evidentia-token)

docker run --rm -p 127.0.0.1:8000:8000 \
  -v "$PWD/evidentia-token:/run/evidentia/token:ro" \
  ghcr.io/polycentric-labs/evidentia:v0.14.0 \
  serve --host 0.0.0.0 --auth-token-file /run/evidentia/token
```

On Linux, let the user of the image read the file first:
`sudo chgrp 65532 evidentia-token && chmod 640 evidentia-token`.

Open <http://127.0.0.1:8000> and enter the line from `evidentia-token` when the
console asks for the API token. The console keeps the token in memory, so it asks
again after a reload. Reports and records go away with the container unless you
mount a volume for them.

That suits one operator, or a small team that shares the token. For several
people, put a proxy with TLS in front that signs them in and adds the token:
[Air-gapped deployments](https://github.com/Polycentric-Labs/evidentia/blob/main/docs/air-gapped.md#several-people-behind-nginx)
has a tested nginx configuration. The
[threat model](https://github.com/Polycentric-Labs/evidentia/blob/main/docs/threat-model.md#the-container)
explains who gets in and why.

### Kubernetes

A request for data from outside the pod needs a token too. Keep it in a Secret:

```bash
(umask 077 && openssl rand -base64 32 > evidentia-token)
kubectl create secret generic evidentia-token --from-file=token=evidentia-token
```

Then mount it as a single file, with `subPath`:

```yaml
apiVersion: apps/v1
kind: Deployment
metadata:
  name: evidentia
spec:
  selector:
    matchLabels:
      app: evidentia
  template:
    metadata:
      labels:
        app: evidentia
    spec:
      securityContext:
        runAsNonRoot: true
        runAsUser: 65532
        runAsGroup: 65532
        fsGroup: 65532           # gives the token file to this group
      containers:
        - name: evidentia
          image: ghcr.io/polycentric-labs/evidentia:v0.14.0
          env:
            - name: EVIDENTIA_API_AUTH_TOKEN_FILE
              value: /run/evidentia/token
          ports:
            - containerPort: 8000
          readinessProbe:
            httpGet:
              path: /api/health  # answers without a token
              port: 8000
          volumeMounts:
            - name: token
              mountPath: /run/evidentia/token
              subPath: token     # the file, not the whole volume
              readOnly: true
      volumes:
        - name: token
          secret:
            secretName: evidentia-token
            defaultMode: 0440    # the group may read the file
```

The files in a mounted Secret volume are symbolic links, and the server does not
start if its token file is one. With `subPath` the container gets the file
itself. That file belongs to root. The image's user, uid and gid 65532, reads it
through the group that `fsGroup` sets.

A `subPath` mount does not follow the Secret. After you change the token, run
`kubectl rollout restart deployment/evidentia`.

The console asks for the token here as well, and several people need a proxy as
described above. Reports and records go away with the pod unless you mount a
volume for them.

## Air-gapped installation

For offline/disconnected environments, pre-stage the wheels in a local
wheelhouse on a connected host and transfer them across the air gap, then
install with `--no-index`. The full offline pattern — wheelhouse build, offline
catalog handling, and the GPG-only signing fallback when Fulcio/Rekor are
unreachable — is documented in [Guides → Air-gapped install](../2-guides/air-gapped-install.md).

## What's next

- [Quickstart](quickstart.md) — from a fresh install to your first OSCAL
  Assessment Results in five minutes.
- [First collection](first-collection.md) — wire your first evidence collector
  end-to-end.

## Troubleshooting

- **`evidentia: command not found`** — the install succeeded but the scripts
  directory is not on your PATH. Re-activate your virtualenv, or run
  `python -m evidentia.cli.main version`.
- **`ERROR: ... requires a different Python`** — Evidentia needs Python 3.12+.
  Check `python --version`; create a virtualenv with a version from the
  [prerequisites](#prerequisites) if your system Python is older or newer.
- **`The 'sigstore' Python package is not installed`**: `--sign-with-sigstore`
  needs the `[sigstore]` extra: `pip install "evidentia-core[sigstore]"`. In
  air-gapped environments use `--sign-with-gpg` instead (Sigstore needs network
  access to Fulcio + Rekor).
- **`OCSF mapping needs the optional 'ocsf' extra`**: install it with
  `pip install "evidentia-core[ocsf]"`. On Python 3.15 that extra is empty: see
  [Python 3.15](#python-315).
- **Resolver conflicts** — install into a clean virtualenv. Evidentia pins
  inter-package versions tightly (e.g. `evidentia-core>=0.10.6,<0.11.0`); mixing
  partial upgrades across the package family can produce unsatisfiable
  resolutions. Upgrade the whole family together: `pip install -U evidentia`.
- **Still stuck?** See the [FAQ](../6-project/faq.md) or open an
  [issue](https://github.com/Polycentric-Labs/evidentia/issues/new/choose).
