# Sigstore quickstart for Evidentia

> Five-minute walkthrough for signing + verifying OSCAL Assessment
> Results documents end-to-end with Sigstore. For the ten-minute
> deep dive on air-gap GPG signing instead, see
> [`docs/air-gapped.md`](air-gapped.md). For the full release-time
> verifier checklist, see [`docs/release-checklist.md`](release-checklist.md)
> Step 9.

---

## Why Sigstore for compliance evidence

Sigstore is a CNCF-graduated project that lets you sign artifacts
*without managing a long-lived signing key*. Instead of holding a
GPG private key for years (and rotating it, and protecting it), you
authenticate to Sigstore's Fulcio CA over OIDC at sign time, get a
short-lived (~10 min) X.509 certificate scoped to your identity, and
sign the artifact with that. The signature + cert + transparency-log
inclusion proof land in a single `.sigstore.json` bundle file.

For Evidentia, that means every OSCAL Assessment Results document
can carry a tamper-evident signature tied to:

- A specific GitHub Actions workflow run, or
- A specific human's verified email, or
- A specific cloud workload identity (GCP / AWS / Azure)

…with no key custody for you to get wrong.

If you cannot reach Fulcio + Rekor (air-gapped networks, classified
enclaves, FedRAMP High deployments behind a one-way diode), use the
GPG path documented in [`docs/air-gapped.md`](air-gapped.md). The
verify command (`evidentia oscal verify`) accepts either signature
type interchangeably.

---

## Install with the sigstore extra

```bash
pip install evidentia "evidentia-core[sigstore]"
# or, as an isolated tool
uv tool install evidentia --with "evidentia-core[sigstore]"
```

The `[sigstore]` extra belongs to the `evidentia-core` package. It
pulls in the `sigstore` Python SDK (maintained by the Sigstore
project). Without it, `--sign-with-sigstore` stops with a
`SigstoreNotAvailableError` that names the package to install, and
`evidentia oscal verify` cannot check a Sigstore bundle.

To check the installation in a pip environment, ask the SDK for its
version:

```bash
python -m sigstore --version
# → sigstore 4.6.0
```

This says nothing about the network. Evidentia contacts Fulcio and
Rekor for the first time when you sign.

---

## End-to-end: sign an AR in CI

The cleanest path is signing during a run that already has an ambient
OIDC identity. `--sign-with-sigstore` finds the identity of GitHub
Actions, Google Cloud, GitLab CI, Buildkite and CircleCI by itself. On
another platform, for example in a cluster on AWS or Azure, request a
token with the audience `sigstore` and pass it in `SIGSTORE_ID_TOKEN`.

In GitHub Actions, the
[gap analysis action](#end-to-end-sign-with-the-gap-analysis-action) can
do it for you. A complete workflow without it:

```yaml
# .github/workflows/compliance.yml
name: compliance

on:
  push:
    branches: [main]

permissions:
  id-token: write     # OIDC token for Fulcio
  contents: read      # actions/checkout

jobs:
  sign:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-python@v5
        with:
          python-version: '3.12'
      - name: Install Evidentia with the Sigstore SDK
        run: pip install evidentia "evidentia-core[sigstore]"
      - name: Write and sign the Assessment Results
        run: |
          evidentia gap analyze \
            --inventory my-controls.yaml \
            --frameworks nist-800-53-rev5-moderate,soc2-tsc \
            --format oscal-ar \
            --output ar.oscal.json \
            --sign-with-sigstore
```

Output:

```
ar.oscal.json
ar.oscal.json.sigstore.json    ← the bundle (cert + signature + Rekor proof)
```

Keep both files, for example with `actions/upload-artifact`.

The bundle is committed to the
[Rekor transparency log](https://search.sigstore.dev/) at sign time
so anyone with the AR can independently retrieve the inclusion proof
later (the bundle's cert + sig are also self-contained).

---

## End-to-end: sign locally

Your own computer has no ambient OIDC identity, and `evidentia` does not
start a login. Get an identity token from the Sigstore SDK first. That
step opens your browser for a login with Google, GitHub or Microsoft.
This is fine for local testing; not appropriate for production audit
pipelines.

```bash
export SIGSTORE_ID_TOKEN="$(python -m sigstore get-identity-token | grep -o 'eyJ.*')"

evidentia gap analyze \
    --inventory examples/meridian-fintech-v2/my-controls.yaml \
    --frameworks nist-800-53-rev5-moderate,soc2-tsc \
    --output ar.oscal.json \
    --format oscal-ar \
    --sign-with-sigstore
```

If you installed Evidentia with `uv tool`, write `uvx sigstore` in place
of `python -m sigstore`. `evidentia` reads the token from
`SIGSTORE_ID_TOKEN`. The token expires soon after the login, so sign
right away. The bundle lands at
`ar.oscal.json.sigstore.json`. Without a token the command writes the
document, then stops with `No OIDC credential detected` and exit code 1.

### Without a browser

On a server, or over SSH, no browser can open. The command then prints a
link and waits:

1. Open the link on any computer and log in. The page shows you a code.
2. Type the code in the terminal that is waiting and press Enter. It does
   not ask for the code, because the shell collects what the command
   prints.

The hidden question would end up in the variable, in front of the token.
The `grep` part of the command removes it. If a browser does open but you
cannot use it, for example a text browser in the terminal, write
`get-identity-token --oauth-force-oob` to get the link.

---

## End-to-end: sign with the gap analysis action

In GitHub Actions the
[gap analysis action](../.github/actions/gap-analysis/README.md) writes the AR
and signs it when you set two inputs. It works from v0.14.0 on.

```yaml
- uses: polycentric-labs/evidentia/.github/actions/gap-analysis@v0.14.0
  with:
    inventory: my-controls.yaml
    frameworks: nist-800-53-rev5-moderate,soc2-tsc
    github-token: ${{ secrets.GITHUB_TOKEN }}
    emit-oscal-ar: 'true'
    emit-sigstore-bundle: 'true'
```

The workflow needs these permissions:

```yaml
permissions:
  contents: read        # check out the repository
  pull-requests: write  # comment on a pull request
  id-token: write       # the identity that Sigstore signs with
```

The files are in the workspace and in the artifact of the run:

```
.evidentia-out/
├── gap-report.json
├── oscal-ar.json
└── oscal-ar.sigstore.json     ← the bundle (cert + signature + Rekor proof)
```

`evidentia oscal verify` looks for the bundle at `oscal-ar.json.sigstore.json`.
Pass `--sigstore-bundle oscal-ar.sigstore.json`, or it finds no signature.

---

## End-to-end: verify

### Opportunistic verification (default)

```bash
evidentia oscal verify ar.oscal.json
```

Checks the SHA-256 digest of every embedded evidence resource, and any
GPG `.asc`, Sigstore `.sigstore.json` or DSSE `.dsse.json` file beside
the AR. The exit code tells you how it went:

| Code | Meaning |
|---|---|
| 0 | At least one check ran, and all of them passed |
| 1 | The file could not be read, or a check could not run |
| 3 | A digest or a signature did not pass |
| 5 | There was nothing to check, or every check was skipped |

[Exit codes](exit-codes.md) has the full table.

An AR whose bundle was removed still passes here if its digests match.
Use the strict form when every AR has to be signed.

### Strict verification (production audit pipelines)

```bash
evidentia oscal verify ar.oscal.json \
    --require-signature \
    --expected-identity 'https://github.com/YOUR-ORG/YOUR-REPO/.github/workflows/compliance.yml@refs/heads/main' \
    --expected-issuer 'https://token.actions.githubusercontent.com'
```

Put in the workflow that signs your documents. Upper and lower case count
in the identity: write the owner and the repository the way GitHub shows
them, for example `Polycentric-Labs` and not `polycentric-labs`.

`--require-signature` fails verification if no detached signature is
present (defense against an attacker stripping the `.sigstore.json`
file). A signature that was only skipped does not count either.
`--expected-identity` + `--expected-issuer` enforce that the
signer was the specific workflow you trust. Without them, the
Sigstore verifier accepts ANY validly-signed bundle from ANY OIDC
issuer (the `UnsafeNoOp` policy). The result then has a warning that
says so, under "Warnings" and, with `--json`, in the list `warnings`.

### Common identity / issuer combinations

| Signing context | `--expected-issuer` | `--expected-identity` |
|---|---|---|
| GitHub Actions workflow | `https://token.actions.githubusercontent.com` | `https://github.com/<org>/<repo>/.github/workflows/<name>.yml@refs/heads/<branch>` |
| Google Cloud Run / Workload Identity | `https://accounts.google.com` | service-account email |
| Kubernetes on AWS (EKS) | `https://oidc.eks.<region>.amazonaws.com/id/<cluster-id>` | `https://kubernetes.io/namespaces/<namespace>/serviceaccounts/<service-account>` |
| Local dev, browser-based OAuth (Google) | `https://accounts.google.com` | your verified email |
| Local dev, browser-based OAuth (GitHub) | `https://github.com/login/oauth` | your verified email |

The exact identity string for any signed AR is reported by
`evidentia oscal verify` even on success — run once without
`--expected-identity` to discover the string, then pin it in your
production verification command.

---

## Air-gap mode

Sigstore signing requires reaching Fulcio + Rekor on the public
internet. In air-gap mode, the signing call refuses with a clear
error. `--offline` is an option of `evidentia` itself, so it goes before
the command:

```bash
evidentia --offline gap analyze \
    --inventory my-controls.yaml \
    --frameworks fedramp-rev5-high \
    --output ar.oscal.json \
    --format oscal-ar \
    --sign-with-sigstore
# → SigstoreAirGapError: Sigstore signing/verification requires network
#   access to Fulcio (issuer) and Rekor (transparency log). Air-gap mode
#   forbids both. Use GPG signing [...] for offline deployments.
```

The command exits 1, and `ar.oscal.json` is there without a signature.
Run it again with `--sign-with-gpg <key-id>` or `--sign-with-key <key>`
in place of `--sign-with-sigstore`. See [`docs/air-gapped.md`](air-gapped.md).

Evidentia does not check a Sigstore bundle in `--offline` mode either,
because the verifier fetches its trust root from the network. `evidentia
--offline oscal verify` lists the bundle under "Skipped checks" and
checks the rest of the document. If the bundle was the only thing to
check, the command exits 5. With `--require-signature` a bundle that was
only skipped is a failure, exit code 3.

For documents that have to be verified without a network, sign with GPG
or with a key (`--sign-with-key`). Pass `--no-check-sigstore` to leave
the bundle out on a connected machine; it is listed the same way.

---

## Troubleshooting

| Symptom | Likely cause | Fix |
|---|---|---|
| `SigstoreNotAvailableError` on sign | `[sigstore]` extra not installed | `pip install "evidentia-core[sigstore]"` |
| `SigstoreSigningError: No OIDC credential detected` on sign | No ambient identity and no `SIGSTORE_ID_TOKEN` | Get a token first, see [sign locally](#end-to-end-sign-locally) |
| Warning "accepts ANY signer" on verify | No `--expected-identity` set | Pin `--expected-identity` + `--expected-issuer` for production verifies |
| `SigstoreAirGapError` on sign | `--offline` set | Use `--sign-with-gpg` or `--sign-with-key` instead |
| The token command prints a link and waits | No browser can open on this computer | Open the link on another computer, then type the code, see [without a browser](#without-a-browser) |
| `SigstoreSigningError: Sigstore signing failed: Identity token is malformed or missing claims` | `SIGSTORE_ID_TOKEN` holds more than the token | Get the token again with the whole command under [sign locally](#end-to-end-sign-locally), including its `grep` part |
| `ConnectionError` against rekor.sigstore.dev | Corporate proxy blocking the public Rekor | Set `HTTPS_PROXY` env var, OR use a Sigstore mirror, OR fall back to GPG |
| Verify fails on a freshly-signed AR | Clock skew between signer and verifier | Confirm both systems' clocks are within Fulcio's 10-min validity window |

---

## What gets signed exactly

The Sigstore signature covers the **bytes of the AR file** as Evidentia
wrote it. Any later change breaks it, even one that only touches spaces
or line endings, so store and send the file unchanged. The AR's
back-matter also embeds a SHA-256 digest of every evidence resource.
Those digests are part of the signed file. The key-based signature
(`--sign-with-key`) works differently: it covers the canonical JSON
content of the document and not its bytes.

If you need to interrogate the bundle directly (e.g., to extract the
Rekor inclusion timestamp for an audit report), the bundle is a
JSON document conforming to the Sigstore Bundle v0.3 protobuf
spec. The relevant fields:

- `verificationMaterial.certificate.rawBytes`: the leaf certificate
- `verificationMaterial.tlogEntries[0].inclusionProof`: Rekor proof
- `verificationMaterial.tlogEntries[0].integratedTime`: Unix
  timestamp the entry landed in Rekor
- `messageSignature.signature`: base64-encoded raw signature

---

## Verifying the published container image

Every release since v0.9.1 has a signed container image at
`ghcr.io/polycentric-labs/evidentia`, except v0.10.12, which went to PyPI only.
Two independent verification paths cover the image: the cosign keyless signature
(PEP 740-equivalent for OCI artifacts) and the SLSA build provenance.
This mirrors the dual-path coverage on the published wheels.

### Cosign keyless verification

Verifies the signature, and that the release workflow made it at the tag you
name. Use cosign 3.1.6 or newer, and replace `vX.Y.Z` with the release you want
to check:

```bash
cosign verify ghcr.io/polycentric-labs/evidentia:vX.Y.Z \
  --new-bundle-format=false \
  --certificate-identity 'https://github.com/Polycentric-Labs/evidentia/.github/workflows/release.yml@refs/tags/vX.Y.Z' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

The JSON output must contain `"type":"cosign container image signature"`. If
the type is `https://slsa.dev/provenance/v1`, cosign checked the build
provenance and not the signature.
[`docs/verification.md`](verification.md#verifying-the-cosign-signed-container)
explains when that happens and why the command needs
`--new-bundle-format=false`. It also has the commands for PowerShell.

Pin to a specific version for reproducibility; use `:latest` only for
development.

### SLSA build provenance verification

Independent of cosign, the same image carries SLSA build provenance
from `actions/attest-build-provenance`, stored under
`https://github.com/polycentric-labs/evidentia/attestations` and resolvable
via:

```bash
gh attestation verify oci://ghcr.io/polycentric-labs/evidentia:vX.Y.Z \
  -R Polycentric-Labs/evidentia
```

This validates the build provenance predicate (workflow run id,
commit SHA, builder identity) for the image digest. The wheels use the
same path, just keyed on the wheel file instead of the OCI digest.
[GitHub documents](https://docs.github.com/en/actions/concepts/security/artifact-attestations)
SLSA v1.0 Build Level 2 for these attestations.

### Pinning by digest for production deployment

Tags are mutable; digests are not. For production GitOps / k8s
manifests, pin to the digest emitted in the GitHub Release notes:

```bash
docker buildx imagetools inspect ghcr.io/polycentric-labs/evidentia:vX.Y.Z
# prints sha256:<64-hex>; copy it into your k8s manifest like so:
#   image: ghcr.io/polycentric-labs/evidentia@sha256:abc123...
```

The installation page has
[a Deployment](wiki/1-getting-started/installation.md#kubernetes) to put it in.

Both `cosign verify` and `gh attestation verify` accept a digest
reference (`@sha256:...`) and verify it identically — the signature
binding is digest-based, not tag-based.

---

## See also

- [`docs/air-gapped.md`](air-gapped.md) — the GPG path for environments
  that cannot reach Fulcio / Rekor
- [`docs/release-checklist.md`](release-checklist.md) Step 9 — the
  release-time verifier checklist (PEP 740 + SLSA provenance + container
  paths covered as of v0.7.5)
- [`docs/enterprise-grade.md`](enterprise-grade.md) BLOCKER B1 / B6 /
  H4 — the enterprise-grade quality bar Sigstore signing closes;
  v0.7.5 flipped L1 (container image distribution) to ✅
- [`docs/troubleshooting.md`](troubleshooting.md) — Sigstore TUF
  fetch failures + air-gap fallback
- [GitHub Container Registry — `evidentia` package](https://github.com/polycentric-labs/evidentia/pkgs/container/evidentia)
- [Sigstore project docs](https://docs.sigstore.dev/)

---

*Last reviewed: v0.7.5 cycle, against Sigstore SDK 4.x + Fulcio v1 +
Rekor v1. The container-image commands were tested again on December 25,
2026, with cosign 3.1.6 and gh 2.89.0.*
