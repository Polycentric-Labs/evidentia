# Dockerfile dependency pinning policy

The `Dockerfile` pins its base images by digest and its Python packages by hash.
This page covers the base images first and the packages after that. The sections
marked as history record the approaches that came before.

## Automated container platform and base verification

The container-build and release workflows target `linux/amd64` explicitly.
They check the loaded image architecture before smoke tests, before saving the
release image, and after loading it for publication. Local builds for other
architectures are outside this automated acceptance scope.

The runtime base remains pinned to a DHI index digest. Publisher SBOM and
provenance verification is bound to the selected amd64 child of that index.
For index `ff47bcf5c9a1918cf4ad19368202410a2189c69d902c0637ff4277e1ca3009e4`,
the owner approved Docker's documented public-key verification with
`--verify --skip-tlog` after both strict verification attempts failed to find
the signatures in the transparency log. Verification used the pinned Docker
public key. Both signed subjects identify the selected amd64 child, and the
reviewed index manifest binds that child to the pinned index. This exception
establishes signature verification, not public transparency-log inclusion.
It applies only to that reviewed digest and those attestations. Preserve the
strict failures and repeat the review for a changed digest. See
[Docker's verification guidance](https://docs.docker.com/dhi/how-to/verify/#handle-missing-transparency-log-entries).

On 2026-10-18 the refresh to index
`553f074749f9e189ad2f5d5678dab4b5ae20a0496700b6a48042c2e0de34d331`
(amd64 child `426ddc0fa305…`, arm64 child `4dceb0a4cd8c…`) repeated that review.
Both strict attempts (`docker scout attest get --verify` for the SBOM and the
provenance predicate) failed the same way, with the signature absent from the
transparency log. The public-key path (`--verify --skip-tlog`) passed for both
predicates: cosign claims validated and signatures verified against Docker's
published key, each bound to the amd64 child. The strict failures are retained
with the batch notes. The owner's decision on extending the exception to this
digest is recorded in the v0.13 plan.

On 2026-10-19 the v0.13.1 day-N rebuild refreshed the pin to index
`ae6f4847a4276233c54c31e40f404fb3fc9cf24868ac0d7899bb909309166b31`
(amd64 child `5a833fd5b79c…`, arm64 child `0f9fb247d0e7…`), after the post-publish
rescan of the published v0.13.0 image found six fixable expat advisories in the
base. The SBOM predicate now verifies strictly (`docker scout attest get --verify`
found the signature in the transparency log and validated the cosign claims). The
provenance predicate still fails strict verification with the signature absent
from the transparency log; the public-key path (`--verify --skip-tlog`) passed,
with the claims validated and the signature verified against Docker's published
key, bound to the amd64 child. The reviewed index manifest and all four outputs
are kept with the release batch notes. The exception therefore extends to the
provenance predicate of this digest only; the owner's decision is recorded in the
v0.13.1 release pull request.

On 2026-10-21 the v0.13.2 day-N rebuild refreshed the pin to index
`207a4534771cbfa776ab0fe5484fb5407f429771c35e6800ba5c58c60f97aefd`
(amd64 child `d2e9030d44f4…`, arm64 child `4c4a1098f3a8…`) and moved the
`python:3.13-slim` builder to `98ce6fb13b38…` at its four pin sites. Both DHI
predicates verified strictly (`docker scout attest get --verify` found the SBOM
and the provenance signatures in the transparency log and validated the cosign
claims), so no exception applies to this digest; the public-key path was run as
well and agrees. The reviewed index manifest and the four outputs are kept with
the release batch notes.

On 2026-12-01 the v0.13.3 day-N rebuild refreshed the pin to index
`0a2adb09556ce899dd34c7294b312381163ab72ba9fabc848e7236854f0a7954`
(amd64 child `6dbcb4c67b81…`, arm64 child `9cea0c8007e2…`) and moved the
`python:3.13-slim` builder to `168d3a5d10f2…` at its four pin sites. The SBOM
predicate verifies strictly (`docker scout attest get --verify` found the
signature in the transparency log and validated the cosign claims). The
provenance predicate failed strict verification three times that day, with the
signature absent from the transparency log; the public-key path
(`--verify --skip-tlog`) passed, with the claims validated and the signature
verified against Docker's published key, bound to the amd64 child. The reviewed
index manifest and the outputs are kept with the release batch notes. The
exception therefore extends to the provenance predicate of this digest only; the
owner's decision is recorded in the v0.13.3 release pull request.

On 2026-12-27 the preparation of v0.14.0 refreshed the pin to index
`b64a5ab167339b90dbf354078c3cb6dd597816537cd7969fd436f65b851bd982`
(amd64 child `a05afe5257d4…`, arm64 child `f8d3c79713ce…`) and moved the
`python:3.13-slim` builder to `8ecf205d1da0…` at its four pin sites. The SBOM
and the provenance predicates verify strictly (`docker scout attest get
--verify` found their signatures in the transparency log and validated the
cosign claims), each bound to the amd64 child, so no exception applies to this
digest.

Arm64 publisher verification remains unestablished. A matching metadata subject
does not establish image-layer integrity, runtime compatibility or vulnerability
status. Each base refresh requires fresh tag/index correspondence and the normal
build, architecture, smoke, SBOM and security checks. Image signing and release
publication gates continue to apply.

## How the image installs its packages

Every build installs the list in `docker/requirements.txt` with
`pip install --require-hashes`. pip then refuses a package that is not on the
list, and a file whose hash does not match it. The `Dockerfile` itself names no
Evidentia version. The build argument `INSTALL_SOURCE` decides where the
Evidentia wheels come from:

```dockerfile
# deps-pypi, the default: everything comes from PyPI
COPY docker/requirements.txt /tmp/requirements.txt
RUN /opt/venv/bin/pip install --no-cache-dir --require-hashes -r /tmp/requirements.txt

# deps-local (INSTALL_SOURCE=local): the Evidentia wheels come from docker/wheels/
COPY docker/requirements.txt /tmp/requirements.txt
COPY docker/wheels/ /tmp/wheels/
RUN /opt/venv/bin/pip install --no-cache-dir --require-hashes --find-links /tmp/wheels -r /tmp/requirements.txt
```

This happens in a builder stage, and the finished virtual environment is copied
into the final image. Both stages stay on Python 3.13, although the packages
support newer versions. A newer base is a planned migration, so
[`.github/dependabot.yml`](../.github/dependabot.yml) keeps Dependabot from
proposing one.

| Who builds | `INSTALL_SOURCE` | `docker/requirements.txt` |
|---|---|---|
| `release.yml`, for the image that gets published | `local` | written during the run, for the wheels of the same run |
| `container-build.yml`, the smoke test for changes to the container | `pypi` | written during the run, for the latest final release on PyPI |
| You, with `docker build .` in a checkout | `pypi` | the committed file, see [Refreshing the committed preview](#refreshing-the-committed-preview) |

### What a release does

The `build` job of `release.yml` makes the image before anything is published:

1. It builds the eight wheels twice and stops if the two results differ.
2. It copies the wheels to `docker/wheels/` and writes `docker/requirements.in`:
   `evidentia[gui]` at the version of the release, and a lower limit for each
   package whose older releases have a known advisory.
3. It runs `pip-compile --generate-hashes` in the builder image that the
   `Dockerfile` pins. The hashes of the Evidentia packages are those of the local
   wheels. A final release takes every other package, with its version and
   hashes, from the list of its last candidate, and stops when it would need
   others. A candidate, a release without one and a preflight of a version that
   is out resolve them on PyPI.
4. It scans the resulting list with osv-scanner.
5. It builds the image with `INSTALL_SOURCE=local` and runs the smoke tests.

The jobs that follow publish the same wheels and push the same image. The build
therefore never waits for PyPI, and an image that fails stops the release while
nothing is public yet. The release carries the list as
`evidentia-container-requirements.txt`.

To see the runs of the last releases, and to try a published image:

```bash
gh run list --repo Polycentric-Labs/evidentia --workflow release.yml --limit 3

docker run --rm ghcr.io/polycentric-labs/evidentia:vX.Y.Z version
# → "Evidentia vX.Y.Z"
```

### Refreshing the committed preview

Nothing in the release path reads the committed `docker/requirements.txt`, but
`docker build .` from a checkout installs it and GitHub scans it, so it should not
be left behind. One command rewrites it for the last published release:

```bash
uv run python scripts/check_requirements_drift.py --refresh
```

It resolves `docker/requirements.in` inside the builder image the Dockerfile pins,
with the versions in `uv.lock` as constraints. The container pins are then the
versions the test suite ran against, and the script's comparison reports no drift.
It needs Docker and network access.

Without `--refresh` the script only compares the two files. Pull requests run it in
warning mode, because Dependabot moves `uv.lock` every week and cannot regenerate
this file. Until December 2026 the comparison covered nine named packages, and 31
advisories in two others went unreported by it.

The weekly post-publish rescan fails when a committed pin has a known advisory. A
refresh alone does not fix that: it takes its versions from `uv.lock`, so the pin
stays where it is while the lock still names the affected release. Move the package
in the lock first, either by merging the Dependabot pull request that updates it or
with this command, and then run the refresh above:

```bash
uv lock --upgrade-package <package>
```

### Resolving the list for an unreleased version

`scripts/bump_version.py --to X.Y.Z --regenerate-requirements` builds the wheels
from your working copy and writes `docker/requirements.txt` for them. It is a way
to see the dependency tree before a release. Do not commit the result, because the
wheels of the release get other hashes: a build on Windows and one on Linux do not
give the same bytes.

A release needs none of this. Follow the [release checklist](release-checklist.md),
and `release.yml` writes the list by itself.

## When a PinnedDependencies alert opens

OpenSSF Scorecard reports an install without hashes as a code scanning alert with
the rule `PinnedDependenciesID`. This lists the open alerts:

```bash
gh api 'repos/Polycentric-Labs/evidentia/code-scanning/alerts?state=open&per_page=100' \
  --jq '.[] | {number, rule: .rule.id, file: .most_recent_instance.location.path, line: .most_recent_instance.location.start_line}'
```

For the `Dockerfile` such an alert is a real finding, because every install there
has hashes. Fix the line. Three other files install without hashes on purpose, and
they are why the check scored 9 of 10 on 2026-12-21:

- `.github/workflows/post-publish-smoke.yml` and `post-publish-rescan.yml` install
  a published release the way a user does.
- `.clusterfuzzlite/build.sh` installs the workspace packages for fuzzing. Nothing
  from that build is published.

Their alerts come back under a new number when the line moves. Dismissing one
changes the public repository, so the maintainer has to agree first:

```bash
gh api -X PATCH repos/Polycentric-Labs/evidentia/code-scanning/alerts/<N> \
  -F state=dismissed \
  -F dismissed_reason="won't fix" \
  -F dismissed_comment="<why this install has no hashes>"
```

## Path 2: requirements from PyPI's wheels (v0.8.4 to v0.10.13; history)

In these releases the image was built last, from the wheels that PyPI already
served. v0.10.16 replaced this with the build described above. The install line
was:

```dockerfile
COPY docker/requirements.txt /tmp/requirements.txt
RUN pip install --no-cache-dir --user --require-hashes -r /tmp/requirements.txt
```

The release-time regeneration pipeline at v0.8.4:

1. **release.yml `publish-pypi` job** publishes 7 wheels to PyPI
   with PEP 740 attestations (unchanged from v0.7.0+).
2. **Wait-for-PyPI step** confirms all 7 packages propagated +
   appear in PyPI's simple index.
3. **NEW: Regenerate hash-pinned requirements.txt against PyPI**
   step (added in v0.8.4):
   - Overwrites `docker/requirements.in` to pin
     `evidentia[gui]==<release-version>` (the just-published
     version).
   - Runs `pip install -q pip-tools && pip-compile
     --generate-hashes --no-emit-find-links --output-file=
     docker/requirements.txt docker/requirements.in`.
   - Retry loop (3 attempts × 30s sleeps) catches CDN
     propagation lag between PyPI's index endpoint + the wheel
     files themselves.
4. **Build and push image** step copies the freshly-regenerated
   `docker/requirements.txt` into the container build context;
   `pip install --require-hashes` resolves evidentia[gui] from
   PyPI + verifies the hashes match.

### Why Path 2 works where Path 1 didn't

**Path 1 (v0.8.3 attempted + reverted)**: SOURCE_DATE_EPOCH-
driven `uv build` was supposed to make local pre-tag pip-compile
hash output match release.yml's CI-built wheels. Verified WITHIN
a platform (Windows-to-Windows: 7 wheels matched byte-for-byte).
But uv build is NOT byte-identical across host platforms
(Windows local vs Linux CI runner) even with same
SOURCE_DATE_EPOCH. The pre-tag locally-generated requirements.txt
had Windows-build hashes; CI uploaded Linux-build wheels with
different hashes; pip's `--require-hashes` install failed.

**Path 2 (v0.8.4 to v0.10.13)**: pip-compile ran INSIDE the GitHub
Actions Linux runner AFTER PyPI publish. It downloaded the
just-published wheels from PyPI and computed the SHA256 of the
downloaded bytes. The container's pip install then downloaded
THE SAME wheels from PyPI and verified the same hashes. Both
steps ran in the same Linux environment against the same PyPI
bytes, so there was no cross-platform gap to bridge.

The image could only be built after the release was public, though. If that
build failed, PyPI had a release without an image, as with v0.10.12.

### Scorecard impact

The recurring alerts on the Dockerfile
(#100/#101/#102/#103/#107/#108/#113/#114/#115/#116) ended with
v0.8.4, because an install with `--require-hashes` counts as
pinned.

## v0.8.3.1 hot-fix narrative: Path 1 attempted + reverted (history)

> Why this section exists: the v0.8.3 release attempted G4 Path 1
> (SOURCE_DATE_EPOCH-driven reproducible builds). It failed at
> first-fire. v0.8.3.1 hot-fix reverted to exact-version pinning.
> v0.8.4 ships Path 2 instead. Section preserved so future
> readers can understand why the source-tree contains
> SOURCE_DATE_EPOCH machinery in release.yml + bump_version.py
> that's no longer the canonical hash-matching path (it remains
> as reproducibility-verification infrastructure, separately
> useful from `--require-hashes`).

The v0.8.3 release attempted G4 activation via SOURCE_DATE_EPOCH-
driven reproducible builds (Path 1) but the container build
first-fire FAILED at the `--require-hashes` install: uv build
is NOT byte-identical across host platforms (Windows local
regeneration vs Linux CI build runner) even with the same
SOURCE_DATE_EPOCH. PyPI publish at v0.8.3 succeeded; container
build failed; no image of v0.8.3 was published.
v0.8.3.1 hot-fix reverts the Dockerfile install
line to the v0.8.2 pattern (`evidentia[gui]==X.Y.Z` exact-
version pinning) for one cycle while v0.8.4 designs Path 2.

What did NOT work in v0.8.3:

- Cross-platform reproducibility of `uv build` — Windows local
  + Linux CI produce different wheel bytes even with same
  SOURCE_DATE_EPOCH. The pip-compile-driven hash generation
  was Windows-host-specific; CI's Linux build couldn't match.
- This is a uv / hatchling / Python wheel-format limitation,
  not specific to Evidentia. Other projects targeting full
  reproducibility either (a) build on a single canonical
  platform, or (b) accept post-publish regeneration of the
  hash file from PyPI's actual bytes (which is exactly what
  v0.8.4 G4 Path 2 does).

## Exact-version pinning (v0.7.13 to v0.8.3.1; history)

The `Dockerfile` at the repo root used to pin the `evidentia[gui]`
install to the exact current release version (e.g.,
`evidentia[gui]==0.7.12`), **not** a full hash-pinned requirements
file. This was a deliberate trade-off rather than an oversight.

**Regeneration**: `scripts/bump_version.py --regenerate-requirements
--to A.B.C` updates the pin in `requirements.in` + invokes
`pip-compile`. Run inside the pinned base-image
(`python:3.13-slim@sha256:...`) so platform-specific
transitives (uvloop, etc.) resolve correctly:

```bash
docker run --rm -v "$PWD/docker:/work" -w /work \
  python:3.13-slim@sha256:<base-digest> \
  sh -c "pip install -q pip-tools && pip-compile --generate-hashes \
    --output-file=requirements.txt requirements.in"
```

**Verification**: `docker build -t evidentia:test .` succeeds; the
pip install run inside the build emits the standard
`Successfully installed ...` lines for every package in the
hash-pinned set. A tampered transitive surfaces as
`THESE PACKAGES DO NOT MATCH THE HASHES FROM THE REQUIREMENTS FILE`
+ build failure.

**Scorecard impact**: PinnedDependencies score expected to move from
9/10 → 10/10 on the next scan. The recurring alert pattern
(#100/#101/#102/#103/#107/#108) does not re-fire because the
Dockerfile line no longer matches the alert pattern's regex.

### Why it was an exact version and not hashes

OpenSSF Scorecard's
[`Pinned-Dependencies`](https://github.com/ossf/scorecard/blob/main/docs/checks.md#pinned-dependencies)
check rates `pip install --require-hashes -r requirements.txt` (with
hashes for every transitive dep) as the "fully pinned" target. It
flags exact-version-only installs as partially pinned (score 9/10 in
practice on this repo).

At v0.7.13 the trade-off landed on the exact version because:

1. **PEP 740 attestations cover the integrity story.** Every wheel
   pushed to PyPI from this repo carries a Sigstore-signed PEP 740
   publish attestation. The release-pipeline OIDC binding
   (`polycentric-labs/evidentia/release.yml@refs/tags/v*`) is verifiable via
   `pypi-attestations verify pypi`. A compromised mirror cannot serve
   a tampered `evidentia==0.7.12` wheel without the verification
   failing.
2. **Transitive-hash maintenance burden.** A hash-pinned
   `requirements.txt` covering the full transitive closure (~140
   packages at v0.7.12) needs regeneration on every dependency bump
   from any of the 6 inter-package wheels — multiple times per
   release cycle. Without tooling that regenerates atomically with
   `bump_version.py`, the file rots within days.
3. **Container image already carries an end-to-end signature.** The
   image is cosign-signed (keyless OIDC) and carries a SLSA build
   provenance attestation against its `sha256:` digest. Operators
   verifying the image digest are already confirming that the
   `pip install` produced the expected bytes inside this specific
   immutable image.

### The plan for full hash-pinning, as written for v0.8.0

The v0.8.0 plan reserves G4 (reproducible-build verification — build
twice + `sha256sum dist/*` match). The complementary supply-chain
work that lands alongside is full hash-pinning of the Dockerfile
install:

1. Add a generated `docker/requirements.txt` to the repo, produced by
   `pip-compile --generate-hashes` against `evidentia[gui]==X.Y.Z`
   resolved against the pinned base-image's Python.
2. Wire `scripts/bump_version.py` to regenerate the file atomically
   on every release that touches inter-package pins or the Dockerfile.
3. Switch the Dockerfile `RUN pip install` to
   `pip install --require-hashes -r /tmp/requirements.txt`.
4. Verify Scorecard's `Pinned-Dependencies` score moves from 9/10 to
   10/10 + the Code Scanning alert auto-closes.

This change is non-trivial because of the multi-package workspace —
each release touches 6 wheels and their transitive trees. Folding it
into G4's reproducible-build work keeps the verification scope
coherent.

### The preview at v0.7.14 (2026-05-05)

Steps 1 + 2 above LANDED in v0.7.14:

- **`docker/requirements.txt`** is generated via
  `pip-compile --generate-hashes` against `evidentia[gui]==0.7.13`
  (and bumped on each release via `bump_version.py
  --regenerate-requirements`). 80 packages × 2-N SHA256 hashes per
  package (~2200 lines). Inspectable for operators planning their
  own hash-pinned image builds.
- **`scripts/bump_version.py`** has a new `--regenerate-requirements`
  flag that calls `pip-compile` after the version-bump
  substitutions. Default OFF so routine bumps don't re-resolve
  the transitive closure unless explicitly requested.

Steps 3 + 4 stay deferred to v0.8.0 G4. The v0.7.14 Dockerfile
`RUN pip install --no-cache-dir --user "evidentia[gui]==X.Y.Z"`
line is unchanged. Operators wanting to validate the hash-pin
locally can run:

```bash
docker run --rm -v "$PWD/docker/requirements.txt:/tmp/req.txt" \
  python:3.13-slim \
  pip install --require-hashes -r /tmp/req.txt --dry-run
```

If the dry-run succeeds, the official Dockerfile switch in v0.8.0
G4 will work.

**Why preview vs. ship**: switching the production Dockerfile install
to `--require-hashes` requires that the file format be validated
across all 6 cloud-WORM extras + the [gui] extra + future v0.8.0
extras. v0.7.14 ships the [gui]-only file as the canonical test
case; v0.8.0 G4 validates the full extras matrix + flips the
Dockerfile install line.

## References

- OpenSSF Scorecard checks:
  https://github.com/ossf/scorecard/blob/main/docs/checks.md#pinned-dependencies
- PEP 740 attestation verification:
  https://peps.python.org/pep-0740/
- v0.8.0 reproducible-build target: see `docs/v0.8.0-plan.md` G4

## DHI registry access in CI

Docker requires authentication when pulling Community images from `dhi.io`.
A local `docker login` does not authenticate a GitHub-hosted runner. See
[Docker's DHI usage guide](https://docs.docker.com/dhi/how-to/use/).

Before a container-relevant change is delivered, configure a dedicated Docker
token with public-repository read-only permission. It must have no write,
delete or private-repository access. Store `DHI_USERNAME` and `DHI_READ_TOKEN`
in the repository's GitHub Actions secrets. Store the same two names in its
Dependabot secrets for container-relevant Dependabot pull requests. Enter the
values directly in GitHub; do not add them to source, logs or issue comments.

The container smoke workflow logs in immediately before the image build when
container inputs changed. The release build does the same for its local-wheel
image. Both use the pinned login action, target only `dhi.io`, and enable
logout after the job. Neither step grants image publication permission. A
missing or rejected credential fails the applicable build. Unrelated changes
retain the existing container-relevance skip rule.

GitHub does not provide these secrets to pull requests from forks. A relevant
fork change therefore needs maintainer review and a trusted repository branch
before the authenticated container check can pass. Do not switch to
`pull_request_target`, pass credentials to an untrusted fork, or skip the build
to work around missing access. Authentication does not replace the digest,
platform, signature, SBOM, vulnerability or smoke checks.
