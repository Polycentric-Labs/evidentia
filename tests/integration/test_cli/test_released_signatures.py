"""Signatures that published releases made have to keep verifying.

``tests/fixtures/signed_artifacts/`` holds one document per release, signed by
that release. The other signature tests sign with the code they check, so they
stay green when signer and verifier change together. These do not.
"""

from __future__ import annotations

import hashlib
import json
import shutil
from pathlib import Path
from typing import Any

import pytest
from cryptography.hazmat.primitives import serialization
from evidentia.cli.main import app
from evidentia_core.oscal import dsse
from typer.testing import CliRunner

FIXTURES = Path(__file__).parents[2] / "fixtures" / "signed_artifacts"
RELEASES = ("v0.11.2", "v0.12.1", "v0.13.3")
DOCUMENT = "assessment-results.json"
ENVELOPE = f"{DOCUMENT}.dsse.json"

each_release = pytest.mark.parametrize("release", RELEASES)


def _verify(document: Path, key: Path) -> tuple[int, dict[str, Any]]:
    result = CliRunner().invoke(
        app,
        ["oscal", "verify", str(document), "--verify-key", str(key), "--require-signature", "--json"],
    )
    assert result.exception is None or isinstance(result.exception, SystemExit), result.output
    return result.exit_code, json.loads(result.stdout)


def _statement(release: str) -> dict[str, Any]:
    envelope = dsse.parse_envelope((FIXTURES / release / ENVELOPE).read_text(encoding="utf-8"))
    statement: dict[str, Any] = json.loads(dsse.decode_b64(envelope.payload_b64))
    return statement


@each_release
def test_the_folder_holds_what_the_readme_lists(release: str) -> None:
    """Nothing is missing, and no signing key was left behind."""
    names = {path.name for path in (FIXTURES / release).iterdir()}
    assert names == {"README.md", DOCUMENT, ENVELOPE, "signer.pub"}


@each_release
def test_the_release_signed_it(release: str) -> None:
    statement = _statement(release)
    assert statement["predicateType"] == "https://evidentia.dev/attestations/oscal-signing/v1"
    assert statement["predicate"]["toolVersion"] == release.removeprefix("v")
    document = json.loads((FIXTURES / release / DOCUMENT).read_text(encoding="utf-8"))
    assert document["assessment-results"]["metadata"]["version"] == release.removeprefix("v")


@each_release
def test_its_signature_and_its_evidence_verify(release: str) -> None:
    key = FIXTURES / release / "signer.pub"
    code, payload = _verify(FIXTURES / release / DOCUMENT, key)
    assert (code, payload["status"], payload["errors"]) == (0, "verified", [])
    assert payload["dsse_signature_valid"] is True
    assert payload["dsse_algorithm"] == "ed25519"
    spki = serialization.load_pem_public_key(key.read_bytes()).public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    assert payload["dsse_signer_key_id"] == hashlib.sha256(spki).hexdigest()
    assert [check["valid"] for check in payload["digest_checks"]] == [True]
    assert payload["skipped_checks"] == []


@each_release
@pytest.mark.parametrize("signer", RELEASES)
def test_the_key_of_another_release_does_not_verify_it(release: str, signer: str) -> None:
    code, payload = _verify(FIXTURES / release / DOCUMENT, FIXTURES / signer / "signer.pub")
    assert payload["dsse_signature_valid"] is (signer == release)
    assert (code, payload["status"]) == ((0, "verified") if signer == release else (3, "failed"))


@each_release
def test_a_change_to_the_document_breaks_the_signature(release: str, tmp_path: Path) -> None:
    for name in (DOCUMENT, ENVELOPE):
        shutil.copy(FIXTURES / release / name, tmp_path / name)
    document = json.loads((tmp_path / DOCUMENT).read_text(encoding="utf-8"))
    document["assessment-results"]["metadata"]["title"] += " (edited)"
    (tmp_path / DOCUMENT).write_text(json.dumps(document), encoding="utf-8")
    code, payload = _verify(tmp_path / DOCUMENT, FIXTURES / release / "signer.pub")
    assert (code, payload["dsse_signature_valid"], payload["digests_valid"]) == (3, False, True)
