# Evidence integrity — anti-tamper deployment guidance (v0.8.0)

This doc covers how to deploy Evidentia so the compliance
evidence chain-of-custody is preserved end-to-end. Auditors
+ 3PAOs reviewing your evidence artifacts ask three
questions:

1. Was the evidence collected as captured? (No tampering
   between collection and emit.)
2. Is the audit trail itself tamper-evident? (Append-only
   storage; signing; immutable backups.)
3. Can the evidence be re-derived from primary sources?
   (Reproducible build; pinned dependencies; containerized
   tooling.)

Evidentia provides primitives for all three. This doc names
the primitives, recommends combinations, and surfaces the
trade-offs.

## 1. Evidence-collection integrity

### 1.1 Audit-trail provenance

Every collector emits ECS-structured audit events through
`evidentia_core.audit`:

- `COLLECT_STARTED` / `COLLECT_COMPLETED` framing each run
  with a `run_id` (ULID).
- Per-finding `EVIDENCE_COLLECTED` events tagging the
  collector source-system + identity.
- `COLLECT_FAILED` events when partial collection fires —
  surfaces the gap rather than silently dropping evidence.

The emitted audit records embed `evidentia.run_id` so a
SIEM operator can reconstruct any complete collection run
from the audit log alone (no Evidentia state required).

### 1.2 Collector blind-spots disclosure

Most collectors ship an explicit `BLIND_SPOTS` list naming
what they do NOT cover (e.g., KMS grant chains for AWS
Access Analyzer, control test results for Vanta). GitHub,
Entra ID / Microsoft 365, storage retention, enterprise
retention and incident clocks have no such list. An OSCAL
AR carries the lists only when a Python caller passes them
to `gap_report_to_oscal_ar()` as `blind_spots`. The
`evidentia` command does not do that.

The honesty-by-design posture is a hard requirement for
3PAO + federal SI use — auditors trust documented gaps more
than oversold coverage claims.

### 1.3 Collectors only read unless you ask for a test

The collectors take credentials from the environment or the
driver's own credential chain (GitHub also from `--token`),
read from the source system and emit findings. One test
writes, and it is off by default: with
`--active-write-test` the PostgreSQL and MySQL collectors
also create a temporary table to learn whether their login
can write. Without it they read the login's rights from the
catalog. If the catalog does not answer, the run record says
that the question is not determined, and the run is
incomplete.

The code does not enforce reading only. `BaseSaaSCollector`,
which the Vanta, Drata, BitSight, SecurityScorecard and
Google Workspace collectors share, offers GET requests
only; the other collectors have no common base class. Give
every collector credentials that can only read.

No request body accepts a secret. `collect github` is the
only collector command with an option for one. A value given
there shows in the process list, so prefer the
`GITHUB_TOKEN` variable.

## 2. Tamper-evident audit + emit pipeline

### 2.1 Sigstore-signed OSCAL AR

`evidentia gap analyze --format oscal-ar --sign-with-sigstore`
writes the OSCAL Assessment Results (AR) and signs the file
via Sigstore keyless OIDC. The bundle goes to
`<output>.sigstore.json` beside it. The signature binds the
bytes of that file to a verifiable identity at a specific
timestamp:

- Signing identity: the OIDC issuer (Google, GitHub,
  Microsoft, etc.) the operator authenticated to. The
  certificate ties the signature to an email + auth time.
- Transparency-log entry: every Sigstore signature is
  recorded in the public Rekor transparency log, where an
  auditor can look it up.

The `evidentia oscal verify` verb checks signatures, AR
integrity (per-finding SHA-256), and Sigstore certificate
validity in one call. CI gates can wire `evidentia oscal
verify` against every emitted AR to block tampered
artifacts from publishing. The command exits 3 when a check
fails and 5 when there was nothing to check
([exit codes](exit-codes.md)), so a job that
accepts only 0 also stops an AR that carries neither evidence
nor a signature. Add `--require-signature` if every AR has to
be signed.

### 2.2 Hashed back-matter resources

Each `SecurityFinding` + each collection run record
(`CollectionManifest`) + each `Vendor` (TPRM v0.7.9) +
each `ReasoningTrace` (PRT v0.8.0) embedded in an OSCAL AR
travels with:

- canonical JSON in `back-matter[].resources[].base64.value`.
- SHA-256 hash in `back-matter[].resources[].rlinks[].hashes[]`.
- Cross-reference from any matching observation via
  `relevant-evidence[].href: "#<resource-uuid>"`.

The uuid of an embedded finding is the id of the finding. A
source can report different things under one id, though, for
example a scanner that finds two problems with one plugin on
one port. OSCAL allows a uuid only once in a document, so
findings that share an id each get a uuid made from their
content, and the property `finding-id` holds the id. Both kinds
stay the same when an unchanged source is read again. The
content leaves out the run, its times and
`raw_data.entry_sha256`, the hash of a scan entry: two scans can
find the same and still have different hashes.

Modifying any embedded resource changes its SHA-256 and
fails `evidentia oscal verify` independent of the Sigstore
signature. The dual integrity model (Sigstore-signed
container + per-resource hash) is robust against partial
tampering.

Hashes and signatures show that the evidence was not changed.
They do not show that it is complete. For that, the AR carries
the run records of its findings and the property
`collection-completeness`, which reads `complete`,
`incomplete` or `not-recorded`. See
[Whether the evidence is complete](wiki/2-guides/run-gap-analysis.md#whether-the-evidence-is-complete).
No digest covers a property, so `evidentia oscal verify`
works this one out again from the records and fails when the
AR says something else. Every other property, for example a
severity, is protected by a signature only.

### 2.3 Retention metadata + WORM backends

Evidentia v0.7.11 introduced retention metadata + the
`WORMBackend` ABC. v0.7.12 ships three concrete cloud-WORM
implementations:

- `S3ObjectLockWORM` (`evidentia[worm-s3]`) — S3 Object
  Lock in Compliance or Governance mode.
- `AzureImmutableBlobWORM` (`evidentia[worm-azure]`) —
  Azure Immutable Blob policies (locked or unlocked) +
  legal-hold.
- `GCSBucketLockWORM` (`evidentia[worm-gcs]`) — GCS Bucket
  Lock retention policy + per-object event-based +
  temporary holds.

The cloud-WORM backends provide HARDWARE-enforced
retention — even an operator with full write credentials
cannot delete a record while the lock is in effect.
Auditor-defensible posture for SOX, GLBA, FFIEC,
HIPAA-Security-Rule, and FedRAMP record-retention
requirements.

### 2.4 GDPR Article 17 purge flow

The retention surface includes
`WORMBackend.purge_immediately()` for GDPR right-to-erasure
+ a `transition_lifecycle(force_gdpr_purge=True)` operator
override. Both paths require the underlying record to be
GDPR-shaped (`retention_period_days=0`) AND emit a
`RETENTION_GDPR_PURGE` audit event with the operator
identity + GDPR-request-ref. The purge is the canonical
legal-counsel-defensible artifact for the erasure
execution.

## 3. Reproducibility

### 3.1 Pin everything

- `pyproject.toml` pins inter-package dependencies with
  `>=N,<N+1` ranges. The `bump_version.py` script bumps
  the lower bound atomically every release (closes the
  v0.7.10 propagation race; validated 5 consecutive
  releases through v0.7.16).
- `uv.lock` pins every transitive dependency with hashes.
  CI builds with `uv sync --frozen` so the dep set on the
  release pipeline matches the operator's `pip install`
  set bit-for-bit.
- `docker/requirements.txt` (v0.7.14 P1.5 foundation; flip
  to `pip install --require-hashes` ships in v0.8.1 G4)
  carries SHA-256 hashes for every transitive dep. The
  Dockerfile install line refuses unhashed packages,
  rendering supply-chain attacks via dependency
  confusion / typosquatting non-viable.

### 3.2 SLSA build provenance

Every published wheel, source archive and container image has
signed SLSA build provenance, made in GitHub Actions.
[GitHub documents](https://docs.github.com/en/actions/concepts/security/artifact-attestations)
SLSA v1.0 Build Level 2 for this kind of attestation. The
provenance:

- Ties the artifact's SHA-256 to the GitHub commit SHA + the
  workflow run that built it.
- Is checked with `gh attestation verify`. The PEP 740
  attestation on PyPI is a separate one, which
  `pypi-attestations verify pypi` checks.

### 3.3 Container image cosign-signed

`ghcr.io/polycentric-labs/evidentia:vX.Y.Z` is signed via cosign
keyless OIDC. The signature binds to the same GitHub
identity as the SLSA provenance, but the two are verified
separately. To verify the signature, use cosign 3.1.6 or
newer and replace `vX.Y.Z` with the release you run (v0.9.1
is the oldest image at this address):

```bash
cosign verify ghcr.io/polycentric-labs/evidentia:vX.Y.Z \
  --new-bundle-format=false \
  --certificate-identity 'https://github.com/Polycentric-Labs/evidentia/.github/workflows/release.yml@refs/tags/vX.Y.Z' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

The JSON output must contain
`"type":"cosign container image signature"`. The type
`https://slsa.dev/provenance/v1` means that cosign checked
only the provenance. The
[verification guide](verification.md#verifying-the-cosign-signed-container)
explains why that can happen.

A forged image (or a tampered image distributed via a
compromised registry mirror) fails verification.

## 4. Recommended deployment patterns

### 4.1 SaaS / customer-facing deployment

- Run `evidentia serve` behind a reverse proxy with TLS
  termination + WAF. Bind to localhost; do NOT expose port
  8000 directly.
- Set `--auth-token-file`, and let the proxy sign people in
  and add the token. Without a token the server can take a
  proxy on the same machine for a local program and let
  everybody in. See the
  [tested nginx configuration](air-gapped.md#several-people-behind-nginx).
- Set `EVIDENTIA_API_SECURITY_HEADERS=1` (or pass
  `--security-headers` to `evidentia serve`). On a loopback
  bind this adds Strict-Transport-Security; the other
  security headers are on by default.
- Configure the LLM provider env var for whichever
  models you trust.
- Mount evidence stores on a `worm-s3` / `worm-azure` /
  `worm-gcs` backend; configure retention policy per your
  regulatory regime.
- Run `evidentia gap analyze --format oscal-ar
  --sign-with-sigstore` in the CI/CD pipeline so every
  emitted AR is Sigstore-signed before publish. The
  [Sigstore quickstart](sigstore-quickstart.md#end-to-end-sign-an-ar-in-ci)
  has a complete workflow.
- Subscribe the SIEM to the JSON audit log
  (`--json-logs`) — every event is ECS-8.11 compliant.

### 4.2 Air-gapped / on-prem deployment

- `evidentia --offline serve` enables checks at supported network
  call sites. Enforce isolation with host/container network policy;
  the flag does not intercept every dependency or socket operation.
- For offline AI generation, use Ollama or a local OpenAI-compatible server.
  The dedicated transport ignores environment proxies and refuses redirects.
  Unknown per-call routing extensions are refused. Restrict the server's own
  network access and keep routing stable. See [Air-gapped deployments](air-gapped.md).
- Use the local-filesystem WORM backend for evidence
  retention; back the WORM directory with a hardware
  WORM device or air-gapped tape.
- Sigstore signing is unavailable in offline mode. Sign the
  AR with `--sign-with-key` (a DSSE envelope) or
  `--sign-with-gpg` instead; neither needs a network. The
  embedded SHA-256 hashes cover each resource either way.
- Replace the OIDC-driven LLM provider auth with
  pre-issued static tokens stored in a sealed env vault.

### 4.3 Federal SI / 3PAO deployment

- All §4.1 SaaS recommendations.
- Mount evidence stores on `worm-s3` Compliance mode (NOT
  Governance — Compliance mode prevents even root-user
  override during the retention period).
- Configure retention policy to match the relevant cycle
  cadence: FedRAMP Moderate = 3 years; FedRAMP High = 6
  years; CMMC Level 3 = 6 years; SOC 2 Type II = 1 year
  per period.
- Wire `evidentia eval risk-determinism --fail-on-determinism-rate-below
  0.95` (v0.8.1) into the CI gate so non-deterministic LLM
  output never lands in the audit artifact set. The
  v0.8.0 stub-smoke verb proves the harness is wired but
  doesn't gate on the live LLM.
- Use the v0.8.0 P0.2 PRT (`--emit-trace`) so every AI-
  generated risk statement carries auditor-reviewable
  reasoning chains. v0.8.0 ships stub traces; v0.8.1
  ships the LLM-driven per-claim decomposition.

## 5. Verification commands

After deploying, verify the end-to-end posture:

```bash
# Replace X.Y.Z with the release you run, 0.9.1 or later

# Verify the published wheels (repeat for each package you installed)
pypi-attestations verify pypi \
  --repository https://github.com/Polycentric-Labs/evidentia \
  "pypi:evidentia-X.Y.Z-py3-none-any.whl"

# Verify the container image signature (cosign 3.1.6 or newer).
# The JSON must contain "type":"cosign container image signature"
cosign verify ghcr.io/polycentric-labs/evidentia:vX.Y.Z \
  --new-bundle-format=false \
  --certificate-identity 'https://github.com/Polycentric-Labs/evidentia/.github/workflows/release.yml@refs/tags/vX.Y.Z' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com

# Verify the container image's build provenance
gh attestation verify oci://ghcr.io/polycentric-labs/evidentia:vX.Y.Z \
  -R Polycentric-Labs/evidentia

# Verify a Sigstore-signed AR
evidentia oscal verify path/to/assessment-results.json

# Scan the release's SBOM for known vulnerabilities
gh release download vX.Y.Z --pattern 'evidentia-sbom.cdx.json' \
  --repo Polycentric-Labs/evidentia
osv-scanner scan source -L evidentia-sbom.cdx.json

# Confirm process-wide audit logging is on
evidentia --json-logs doctor

# Smoke-test the determinism harness (v0.8.0 P0.1)
evidentia eval stub-smoke --samples-per-prompt 5

# Confirm the metrics endpoint is scraping (v0.8.0 P1 G3)
# If a token is configured, add: -H "Authorization: Bearer $(cat /path/to/token)"
curl -fs http://127.0.0.1:8000/api/metrics | grep evidentia_app_info

# Confirm the MCP server is reachable (v0.8.0 P0.3)
evidentia mcp doctor
```

All commands should exit 0. Investigate anything else before
you publish audit artifacts. For the `evidentia` commands the
number says what happened: 3 is a check that failed, 5 means
that there was nothing to check, and 1 that the command could
not do its job.

## 6. Threat model alignment

`docs/threat-model.md` (refreshed every minor release per
the pre-release-review v4 G5 gate) enumerates the
adversaries the integrity primitives in this doc defend
against. Operators reviewing this doc should also read the
threat-model and confirm their deployment defends against
the relevant adversary classes.

For the v0.8.0 surface specifically:

- Adversary controlling the source system (cloud account,
  SaaS vendor) — defended by read-only collectors + blind-
  spot disclosure + multi-source corroboration.
- Adversary controlling the operator's workstation —
  defended by Sigstore signing (binds to OIDC, not local
  state) + WORM backups (immutable post-emit).
- Adversary controlling the deployment environment —
  defended by `--offline` air-gap guard + cloud-WORM
  hardware enforcement.
- Adversary controlling the LLM provider — defended by
  the determinism harness (catches non-deterministic
  output) + PRT (surfaces reasoning chain for review) +
  per-output `GenerationContext` (binds to model +
  temperature + prompt_hash).

The defense is layered. No single primitive is sufficient
on its own; the combination provides auditor-defensible
end-to-end integrity.
