# Documents signed by published releases

Each folder holds one OSCAL Assessment Results document that a published release
of Evidentia exported and signed.

| File | Content |
|---|---|
| `assessment-results.json` | The document, with one synthetic finding embedded |
| `assessment-results.json.dsse.json` | The DSSE envelope with the Ed25519 signature |
| `signer.pub` | The public key that verifies the signature |
| `README.md` | The command that made the three files |

`tests/integration/test_cli/test_released_signatures.py` verifies every folder with
the code of this repository. When that test fails, a signature made by an older
release no longer verifies. Fix the code and leave the files alone: people keep
documents like these and cannot sign them again.

## What these documents do not cover

They carry one kind of signature, a DSSE envelope made with an Ed25519 key.
Nothing here shows that the other kinds keep verifying:

- Sigstore bundles. Signing with Sigstore needs an OIDC identity and adds an entry
  to a public log.
- GPG signatures. Signing with GPG needs the `gpg` program and a keyring.
- DSSE envelopes made with an RSA key.

## Add a release

From the root of the repository, with the new version in both places:

```bash
uv run --isolated --no-project --python 3.12 --with evidentia-core==0.13.3 \
  python -I tests/fixtures/signed_artifacts/sign_with_release.py 0.13.3
```

The script makes the signing key in memory and never writes it to a file. It
refuses to run with another version, or with a copy of evidentia-core that did not
come from the package index. Then add a `README.md` to the new folder and the
folder to `RELEASES` in the test.
