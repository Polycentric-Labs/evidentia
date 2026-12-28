# Quickstart — your first gap analysis in 5 minutes

This guide gets you from a fresh install to a real OSCAL Assessment Results document.

## Prerequisites

- Python 3.12+ (`python --version` to check)
- No prior setup — this quickstart uses `evidentia init` to scaffold a starter control inventory, so you can run end-to-end from a fresh install

## Step 1 — Install (30 seconds)

```bash
pip install evidentia
```

Verify:

```bash
evidentia version
# → Evidentia v0.13.3 / Python 3.12.x
```

## Step 2 — Pick a framework (10 seconds)

```bash
evidentia catalog list --tier=A
```

You'll see the Tier-A frameworks. They are public-domain or openly licensed, so Evidentia may redistribute them. The `Text` column says which ones carry the full control text and which only headings. For this quickstart, we'll use the NIST 800-53 Rev 5 Low baseline (149 controls with their enhancements, small enough to inspect by hand).

## Step 3 — Scaffold an inventory and run gap analysis (60 seconds)

`evidentia gap analyze` is inventory-driven: you give it a file describing the
controls your organization *has* (`--inventory`) and the frameworks to measure
*against* (`--frameworks`). Scaffold a starter inventory — this writes
`evidentia.yaml`, `my-controls.yaml`, and `system-context.yaml` into the current
directory:

```bash
evidentia init --preset nist-moderate-starter
```

Then run the analysis against the Low baseline (`--inventory`, `--frameworks`,
and `--output` are the three flags you need):

```bash
evidentia gap analyze \
  --inventory=my-controls.yaml \
  --frameworks=nist-800-53-rev5-low \
  --output=gap-report.json
```

On **Windows PowerShell**, use PowerShell's backtick line-continuation instead of the bash `\` (or put the whole command on one line):

```powershell
evidentia gap analyze `
  --inventory=my-controls.yaml `
  --frameworks=nist-800-53-rev5-low `
  --output=gap-report.json
```

Evidentia prints a summary table to the console and writes the full report to
`gap-report.json`:

```
                 Gap Analysis Summary
┏━━━━━━━━━━━━━━━━━━━━━━━━━━━━┳━━━━━━━━━━━┓
┃ Metric                     ┃     Value ┃
┡━━━━━━━━━━━━━━━━━━━━━━━━━━━━╇━━━━━━━━━━━┩
│ Total controls required    │       149 │
│ Total gaps                 │       112 │
│ Critical                   │         6 │
│ High                       │        24 │
│ Medium                     │        58 │
│ Low                        │        24 │
│ Coverage                   │     24.8% │
│ Efficiency opportunities   │         3 │
└────────────────────────────┴───────────┘
```

(Counts are illustrative — the starter inventory is intentionally small, so most
Low-baseline controls show up as gaps. Edit `my-controls.yaml` with your real
controls to see your true posture.)

## Step 4 — Emit OSCAL Assessment Results (10 seconds)

**Bash / Linux / macOS**

```bash
evidentia gap analyze \
  --inventory=my-controls.yaml \
  --frameworks=nist-800-53-rev5-low \
  --format=oscal-ar \
  --output=assessment-results.json
```

**PowerShell (Windows)**

```powershell
evidentia gap analyze `
  --inventory=my-controls.yaml `
  --frameworks=nist-800-53-rev5-low `
  --format=oscal-ar `
  --output=assessment-results.json
```

This produces a NIST OSCAL Assessment Results 1.2.1 document. You can check it
with [compliance-trestle](https://github.com/oscal-compass/compliance-trestle),
which only validates documents that were imported into a workspace of its own.
These commands are the same in Bash and PowerShell:

```bash
pip install compliance-trestle
mkdir oscal-check
cd oscal-check
trestle init --local
trestle import -f ../assessment-results.json -o my-ar
trestle validate -t assessment-results -n my-ar
# → VALID: Model ... passed the Validator to confirm the model passes all registered validation tests.
cd ..
```

## Step 5 — Verify the artifact chain (60 seconds)

The wheel you installed has a PEP 740 attestation:

**Bash / Linux / macOS**

```bash
pip install pypi-attestations
pypi-attestations verify pypi \
  --repository https://github.com/Polycentric-Labs/evidentia \
  "pypi:evidentia-0.13.3-py3-none-any.whl"
# → OK: evidentia-0.13.3-py3-none-any.whl
```

**PowerShell (Windows)**

```powershell
pip install pypi-attestations
pypi-attestations verify pypi `
  --repository https://github.com/Polycentric-Labs/evidentia `
  "pypi:evidentia-0.13.3-py3-none-any.whl"
# → OK: evidentia-0.13.3-py3-none-any.whl
```

The container image is cosign-signed (if you used the Docker install path).
Verify it with cosign 3.1.6 or newer:

**Bash / Linux / macOS**

```bash
cosign verify ghcr.io/polycentric-labs/evidentia:v0.13.3 \
  --new-bundle-format=false \
  --certificate-identity 'https://github.com/Polycentric-Labs/evidentia/.github/workflows/release.yml@refs/tags/v0.13.3' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
# → JSON with "type":"cosign container image signature"
```

**PowerShell (Windows)**

```powershell
cosign verify ghcr.io/polycentric-labs/evidentia:v0.13.3 `
  --new-bundle-format=false `
  --certificate-identity 'https://github.com/Polycentric-Labs/evidentia/.github/workflows/release.yml@refs/tags/v0.13.3' `
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
# → JSON with "type":"cosign container image signature"
```

If the type is `https://slsa.dev/provenance/v1`, cosign checked the build
provenance and not the signature. For the reason and the full recipes, see
[Project → Verification](../6-project/verification.md).

## What's next

- **Run against your own controls**: point `--inventory` at your real control inventory (YAML/CSV/JSON). To fold in collected evidence, run a collector (see [first-collection.md](first-collection.md)) and pass `--findings` with `--format oscal-ar`.
- **Wire to a CI gate**: emit SARIF for GitHub Code Scanning ([guide](../2-guides/emit-sarif.md)).
- **Drive from an AI agent**: enable the MCP server ([guide](../2-guides/run-gap-analysis.md)).
- **Add a custom framework**: write your own catalog YAML ([guide](../5-compliance/contributing-a-catalog.md)).

## Got stuck?

- Common issues + fixes: [`6-project/faq.md`](../6-project/faq.md)
- Ask a question or report a bug: [github.com/Polycentric-Labs/evidentia/issues/new/choose](https://github.com/Polycentric-Labs/evidentia/issues/new/choose)
