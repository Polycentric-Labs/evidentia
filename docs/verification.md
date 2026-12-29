# Verifying Evidentia release artifacts

Every Evidentia release produces:

- 8 PyPI wheels with PEP 740 attestations
- 1 cosign-signed container image at `ghcr.io/polycentric-labs/evidentia`
- 1 SLSA Provenance v1 attestation per the container
- 1 CycloneDX 1.7 SBOM attached to the GitHub Release

All four can be verified by consumers using standard open-source tooling.
This doc covers the recipes. The last section covers something else: the
OSCAL documents that Evidentia signs for you.

The recipes show where a release comes from. To see whether it also works on
your computer, run the [acceptance kit](acceptance-kit.md).

## Verifying PEP 740 attestations on PyPI wheels

**Bash / Linux / macOS**

```bash
# Install pypi-attestations (one-time)
pip install pypi-attestations

# Verify a single wheel
pypi-attestations verify pypi \
  --repository https://github.com/Polycentric-Labs/evidentia \
  pypi:evidentia_core-0.14.0-py3-none-any.whl

# Expected output:
#   OK: evidentia_core-0.14.0-py3-none-any.whl
```

**PowerShell (Windows)**

```powershell
# Install pypi-attestations (one-time)
pip install pypi-attestations

# Verify a single wheel
pypi-attestations verify pypi `
  --repository https://github.com/Polycentric-Labs/evidentia `
  pypi:evidentia_core-0.14.0-py3-none-any.whl

# Expected output:
#   OK: evidentia_core-0.14.0-py3-none-any.whl
```

Per-release sweep across all 8 packages:

**Bash / Linux / macOS**

```bash
for pkg in evidentia evidentia_ai evidentia_api evidentia_collectors \
           evidentia_core evidentia_eval evidentia_integrations evidentia_mcp; do
  pypi-attestations verify pypi \
    --repository https://github.com/Polycentric-Labs/evidentia \
    "pypi:${pkg}-0.14.0-py3-none-any.whl"
done
```

**PowerShell (Windows)**

```powershell
foreach ($pkg in 'evidentia','evidentia_ai','evidentia_api','evidentia_collectors',
                 'evidentia_core','evidentia_eval','evidentia_integrations','evidentia_mcp') {
  pypi-attestations verify pypi `
    --repository https://github.com/Polycentric-Labs/evidentia `
    "pypi:${pkg}-0.14.0-py3-none-any.whl"
}
```

## Verifying the cosign-signed container

The image carries two signed statements, and each needs its own check: a cosign
signature, covered here, and the build provenance, covered under
[Verifying SLSA Provenance v1](#verifying-slsa-provenance-v1).

Use cosign 3.1.6 or newer. Older versions can report success after checking only
the provenance
([GHSA-8984-84r5-8mvx](https://github.com/sigstore/cosign/security/advisories/GHSA-8984-84r5-8mvx)).
The recipe works for every image at this address, the oldest being v0.9.1.
Images from v0.7.5 to v0.9.0 are at
[an older address](#images-from-v075-to-v090).

**Bash / Linux / macOS**

```bash
# Install cosign (one-time)
# https://docs.sigstore.dev/system_config/installation/

# Verify the container's keyless OIDC signature
cosign verify ghcr.io/polycentric-labs/evidentia:v0.14.0 \
  --new-bundle-format=false \
  --certificate-identity 'https://github.com/Polycentric-Labs/evidentia/.github/workflows/release.yml@refs/tags/v0.14.0' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com

# Expected output: "The cosign claims were validated", and JSON with
#   "type":"cosign container image signature"
```

**PowerShell (Windows)**

```powershell
# Install cosign (one-time)
# https://docs.sigstore.dev/system_config/installation/

# Verify the container's keyless OIDC signature
cosign verify ghcr.io/polycentric-labs/evidentia:v0.14.0 `
  --new-bundle-format=false `
  --certificate-identity 'https://github.com/Polycentric-Labs/evidentia/.github/workflows/release.yml@refs/tags/v0.14.0' `
  --certificate-oidc-issuer https://token.actions.githubusercontent.com

# Expected output: "The cosign claims were validated", and JSON with
#   "type":"cosign container image signature"
```

**Check the `type` in the JSON.** `cosign container image signature` means that
cosign verified the signature. `https://slsa.dev/provenance/v1` means that it
verified the provenance and did not look at the signature. The provenance comes
from the same release workflow and covers the same digest, so such an image is
still tied to this repository, but its signature is unchecked. Update cosign and
run the command again.

**Why `--new-bundle-format=false`?** The signature is stored in cosign's older
format, as a `sha256-<digest>.sig` tag next to the image. The provenance is a
Sigstore bundle. Without the flag, cosign 3 looks only at the bundles of this
image, and 3.1.6 ends with `no matching signatures exist`. With the flag, cosign
warns that it is deprecated, which is expected. cosign 2.6.3 to 2.6.6 accept the
flag but ignore it, so they always return the provenance.

## Verifying the CycloneDX SBOM attached to the Release

**Bash / Linux / macOS**

```bash
# Download the SBOM
gh release download v0.14.0 --pattern 'evidentia-sbom.cdx.json' \
  --repo Polycentric-Labs/evidentia

# Scan for vulnerabilities
osv-scanner scan source -L evidentia-sbom.cdx.json

# Expected output: "No issues found" (or surfaced advisories with severities).
```

**PowerShell (Windows)**

```powershell
# Download the SBOM
gh release download v0.14.0 --pattern 'evidentia-sbom.cdx.json' `
  --repo Polycentric-Labs/evidentia

# Scan for vulnerabilities
osv-scanner scan source -L evidentia-sbom.cdx.json

# Expected output: "No issues found" (or surfaced advisories with severities).
```

## Verifying SLSA Provenance v1

The provenance is a separate attestation that `actions/attest-build-provenance`
writes during the release. It records the workflow, commit and tag that the image
digest was built from. The signature check above does not cover it.

The GitHub CLI verifies it with one command, the same in Bash and PowerShell:

```bash
gh attestation verify oci://ghcr.io/polycentric-labs/evidentia:v0.14.0 -R Polycentric-Labs/evidentia

# Expected output: "Verification succeeded!", and the signer workflow
#   .github/workflows/release.yml at this release's tag.
#   In a script, gh prints nothing and exits 0.
```

cosign can verify the same attestation. Leave out `--new-bundle-format=false`
here, because the provenance is stored as a Sigstore bundle:

**Bash / Linux / macOS**

```bash
cosign verify-attestation ghcr.io/polycentric-labs/evidentia:v0.14.0 \
  --certificate-identity 'https://github.com/Polycentric-Labs/evidentia/.github/workflows/release.yml@refs/tags/v0.14.0' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  --type slsaprovenance1

# Expected output: "The cosign claims were validated", and a JSON envelope
#   with the provenance as its base64 payload
```

**PowerShell (Windows)**

```powershell
cosign verify-attestation ghcr.io/polycentric-labs/evidentia:v0.14.0 `
  --certificate-identity 'https://github.com/Polycentric-Labs/evidentia/.github/workflows/release.yml@refs/tags/v0.14.0' `
  --certificate-oidc-issuer https://token.actions.githubusercontent.com `
  --type slsaprovenance1

# Expected output: "The cosign claims were validated", and a JSON envelope
#   with the provenance as its base64 payload
```

## Images from v0.7.5 to v0.9.0

Until v0.9.0 the project lived at `allenfbyrd/evidentia` on GitHub and published
its images at `ghcr.io/allenfbyrd/evidentia`. They are still there, and anyone
can pull them without a login. Only v0.8.3 never had one.

**That address gets no updates.** Its `latest` tag is v0.9.0 and stays there. For
an image that gets fixes, use `ghcr.io/polycentric-labs/evidentia`.

To check an old image, name the old owner in the address and in the identity. The
rest of the signature command is the same, and so are the cosign version that you
need and the output that you should see.

**Bash / Linux / macOS**

```bash
TAG=v0.9.0   # the release that you want to check

# Verify the signature
cosign verify ghcr.io/allenfbyrd/evidentia:$TAG \
  --new-bundle-format=false \
  --certificate-identity "https://github.com/allenfbyrd/evidentia/.github/workflows/release.yml@refs/tags/$TAG" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com

# Verify the build provenance
gh attestation verify oci://ghcr.io/allenfbyrd/evidentia:$TAG -R allenfbyrd/evidentia --bundle-from-oci
```

**PowerShell (Windows)**

```powershell
$TAG = 'v0.9.0'   # the release that you want to check

# Verify the signature
cosign verify ghcr.io/allenfbyrd/evidentia:$TAG `
  --new-bundle-format=false `
  --certificate-identity "https://github.com/allenfbyrd/evidentia/.github/workflows/release.yml@refs/tags/$TAG" `
  --certificate-oidc-issuer https://token.actions.githubusercontent.com

# Verify the build provenance
gh attestation verify oci://ghcr.io/allenfbyrd/evidentia:$TAG -R allenfbyrd/evidentia --bundle-from-oci
```

**Why `--bundle-from-oci`?** `gh` normally asks GitHub for the provenance. The
repository has moved since these images were built, so GitHub no longer finds
theirs, and `gh` stops with `HTTP 404`. With the option it reads the copy that is
stored next to the image.

## Verifying signed OSCAL documents

`evidentia oscal verify` checks the documents that `gap analyze` and
`traceability emit` write. For the commands, see
[Sign and verify evidence](wiki/2-guides/sign-and-verify-evidence.md).

There are three results. `PASS` means that at least one check ran and every
check passed. `FAIL` means that a digest or a signature did not pass, that a
required signature is missing, or that the document says something about the
completeness of its evidence that the evidence does not show. `NOT VERIFIED` is
never a pass: there was nothing to check, or a check could not run. Checks that
were left out, such as the digest of evidence that is linked and not embedded,
are listed as skipped. The [exit code](exit-codes.md) tells a script which of
these happened.

### Two sets of identifiers

Evidentia names its OSCAL properties and its signing predicate with URIs. They
are names only, and Evidentia never fetches them. Through v0.14 it writes them
on `evidentia.dev`, a domain that belongs to somebody else. v0.15.0 will write
the same paths on `evidentiagrc.com`, which the project owns.

| What it names | Written through v0.14 | Written from v0.15.0 |
|---|---|---|
| Properties in Assessment Results and POA&M documents | `https://evidentia.dev/oscal` | `https://evidentiagrc.com/oscal` |
| Properties in traceability profiles | `https://evidentia.dev/ns/oscal/traceability` | `https://evidentiagrc.com/ns/oscal/traceability` |
| The predicate type of a key signature | `https://evidentia.dev/attestations/oscal-signing/v1` | `https://evidentiagrc.com/attestations/oscal-signing/v1` |

Verifiers from v0.14.0 on accept both predicate types. They compare the value as
a whole string and refuse any other. The old one has no end date, so a document
that an earlier release signed keeps verifying.

A document with embedded run records says in a property whether its evidence is
complete. The verifier reads that property only under one of the two namespaces in
the first row, so with any other `ns` it refuses the document. It does not check
the `ns` of any other property, although a signature covers the value like the
rest of the file.

Upgrade the machines that verify before the machines that sign. A verifier older
than v0.14.0 knows only the `evidentia.dev` predicate type, and it will refuse a
v0.15.0 key signature with `unexpected predicateType`.

If one of your own scripts selects on these strings, for example a `jq` filter on
the `ns` of a property, make it accept both.

## Cross-references

- [`SECURITY.md`](../.github/SECURITY.md) — vulnerability reporting policy
- [`EOL.md`](EOL.md) — version support windows
- [`docs/sigstore-quickstart.md`](sigstore-quickstart.md) — Sigstore introduction
