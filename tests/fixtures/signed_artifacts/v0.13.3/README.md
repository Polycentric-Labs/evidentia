# Signed by Evidentia 0.13.3

evidentia-core 0.13.3 from PyPI exported and signed this document on 2026-12-25.
This is the command, run from the root of the repository:

```bash
uv run --isolated --no-project --python 3.12 --with evidentia-core==0.13.3 \
  python -I tests/fixtures/signed_artifacts/sign_with_release.py 0.13.3
```

Running it again replaces the document, the signature and the key.

To verify the document with the code of this repository:

```bash
uv run evidentia oscal verify tests/fixtures/signed_artifacts/v0.13.3/assessment-results.json \
  --verify-key tests/fixtures/signed_artifacts/v0.13.3/signer.pub --require-signature
```

The signing key existed only in the memory of that one process. The
[README above](../README.md) says which kinds of signature are not covered.
