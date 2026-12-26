# Verifying Evidentia release artifacts

Every Evidentia release produces:

- 8 PyPI wheels with PEP 740 attestations
- 1 cosign-signed container image at `ghcr.io/polycentric-labs/evidentia`
- 1 SLSA Provenance v1 attestation per the container
- 1 CycloneDX 1.7 SBOM attached to the GitHub Release

All four can be verified by consumers using standard open-source tooling.
This doc covers the recipes.

## Verifying PEP 740 attestations on PyPI wheels

**Bash / Linux / macOS**

```bash
# Install pypi-attestations (one-time)
pip install pypi-attestations

# Verify a single wheel
pypi-attestations verify pypi \
  --repository https://github.com/Polycentric-Labs/evidentia \
  pypi:evidentia_core-0.13.3-py3-none-any.whl

# Expected output:
#   OK: evidentia_core-0.13.3-py3-none-any.whl
```

**PowerShell (Windows)**

```powershell
# Install pypi-attestations (one-time)
pip install pypi-attestations

# Verify a single wheel
pypi-attestations verify pypi `
  --repository https://github.com/Polycentric-Labs/evidentia `
  pypi:evidentia_core-0.13.3-py3-none-any.whl

# Expected output:
#   OK: evidentia_core-0.13.3-py3-none-any.whl
```

Per-release sweep across all 8 packages:

**Bash / Linux / macOS**

```bash
for pkg in evidentia evidentia_ai evidentia_api evidentia_collectors \
           evidentia_core evidentia_eval evidentia_integrations evidentia_mcp; do
  pypi-attestations verify pypi \
    --repository https://github.com/Polycentric-Labs/evidentia \
    "pypi:${pkg}-0.13.3-py3-none-any.whl"
done
```

**PowerShell (Windows)**

```powershell
foreach ($pkg in 'evidentia','evidentia_ai','evidentia_api','evidentia_collectors',
                 'evidentia_core','evidentia_eval','evidentia_integrations','evidentia_mcp') {
  pypi-attestations verify pypi `
    --repository https://github.com/Polycentric-Labs/evidentia `
    "pypi:${pkg}-0.13.3-py3-none-any.whl"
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

**Bash / Linux / macOS**

```bash
# Install cosign (one-time)
# https://docs.sigstore.dev/system_config/installation/

# Verify the container's keyless OIDC signature
cosign verify ghcr.io/polycentric-labs/evidentia:v0.13.3 \
  --new-bundle-format=false \
  --certificate-identity 'https://github.com/Polycentric-Labs/evidentia/.github/workflows/release.yml@refs/tags/v0.13.3' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com

# Expected output: "The cosign claims were validated", and JSON with
#   "type":"cosign container image signature"
```

**PowerShell (Windows)**

```powershell
# Install cosign (one-time)
# https://docs.sigstore.dev/system_config/installation/

# Verify the container's keyless OIDC signature
cosign verify ghcr.io/polycentric-labs/evidentia:v0.13.3 `
  --new-bundle-format=false `
  --certificate-identity 'https://github.com/Polycentric-Labs/evidentia/.github/workflows/release.yml@refs/tags/v0.13.3' `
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
gh release download v0.13.3 --pattern 'evidentia-sbom.cdx.json' \
  --repo Polycentric-Labs/evidentia

# Scan for vulnerabilities
osv-scanner scan source -L evidentia-sbom.cdx.json

# Expected output: "No issues found" (or surfaced advisories with severities).
```

**PowerShell (Windows)**

```powershell
# Download the SBOM
gh release download v0.13.3 --pattern 'evidentia-sbom.cdx.json' `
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
gh attestation verify oci://ghcr.io/polycentric-labs/evidentia:v0.13.3 -R Polycentric-Labs/evidentia

# Expected output: "Verification succeeded!", and the signer workflow
#   .github/workflows/release.yml at this release's tag.
#   In a script, gh prints nothing and exits 0.
```

cosign can verify the same attestation. Leave out `--new-bundle-format=false`
here, because the provenance is stored as a Sigstore bundle:

**Bash / Linux / macOS**

```bash
cosign verify-attestation ghcr.io/polycentric-labs/evidentia:v0.13.3 \
  --certificate-identity 'https://github.com/Polycentric-Labs/evidentia/.github/workflows/release.yml@refs/tags/v0.13.3' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  --type slsaprovenance1

# Expected output: "The cosign claims were validated", and a JSON envelope
#   with the provenance as its base64 payload
```

**PowerShell (Windows)**

```powershell
cosign verify-attestation ghcr.io/polycentric-labs/evidentia:v0.13.3 `
  --certificate-identity 'https://github.com/Polycentric-Labs/evidentia/.github/workflows/release.yml@refs/tags/v0.13.3' `
  --certificate-oidc-issuer https://token.actions.githubusercontent.com `
  --type slsaprovenance1

# Expected output: "The cosign claims were validated", and a JSON envelope
#   with the provenance as its base64 payload
```

## Cross-references

- [`SECURITY.md`](../.github/SECURITY.md) — vulnerability reporting policy
- [`EOL.md`](EOL.md) — version support windows
- [`docs/sigstore-quickstart.md`](sigstore-quickstart.md) — Sigstore introduction
