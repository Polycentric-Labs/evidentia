"""CLI tests for `evidentia oscal verify`."""

from __future__ import annotations

import json as _json

from evidentia.cli.main import app
from typer.testing import CliRunner

runner = CliRunner()


def test_oscal_verify_dsse_json_output(tmp_path):
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from evidentia_core.oscal import keysign

    key = Ed25519PrivateKey.generate()
    priv = tmp_path / "k.key"
    pub = tmp_path / "k.pub"
    priv.write_bytes(
        key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    )
    pub.write_bytes(
        key.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
    )
    ar = tmp_path / "audit.oscal-ar.json"
    ar.write_text(_json.dumps({"assessment-results": {"uuid": "u1"}}), encoding="utf-8")
    keysign.sign_oscal_file(ar, key_path=priv)

    res = runner.invoke(app, ["oscal", "verify", str(ar), "--verify-key", str(pub), "--json"])
    assert res.exit_code == 0, res.output
    payload = _json.loads(res.stdout)
    assert payload["dsse_signature_valid"] is True
    assert payload["dsse_algorithm"] == "ed25519"


def _links(tmp_path, *titles):
    """Write a document whose evidence is linked, so every digest is skipped."""
    digest = {"algorithm": "SHA-256", "value": "0" * 64}
    rlinks = [{"href": "https://example.com/scan.pdf", "hashes": [digest]}]
    resources = [{"uuid": str(n), "title": title, "rlinks": rlinks} for n, title in enumerate(titles)]
    path = tmp_path / "ar.json"
    path.write_text(_json.dumps({"assessment-results": {"back-matter": {"resources": resources}}}), encoding="utf-8")
    return path


def test_text_from_the_document_is_printed_as_it_is(tmp_path, monkeypatch):
    """A title is untrusted: as markup it could hide itself, fake a result or stop the command."""
    monkeypatch.setenv("COLUMNS", "200")
    path = _links(tmp_path, "[green]OK[/green]", "[/unopened]")
    resource = {"uuid": "9", "title": "[/embedded]", "base64": {"value": "e30="}}
    document = _json.loads(path.read_text(encoding="utf-8"))
    document["assessment-results"]["back-matter"]["resources"].append(resource)
    path.write_text(_json.dumps(document), encoding="utf-8")
    res = runner.invoke(app, ["oscal", "verify", str(path)])
    assert res.exit_code == 3, res.output
    for title in ("[green]OK[/green]", "[/unopened]", "[/embedded]"):
        assert title in res.output


def test_a_title_cannot_print_a_line_of_its_own(tmp_path):
    """A line break or a terminal code in a title could put a made-up PASS on the screen."""
    title = "Scan" + chr(10) + "ar.json: PASS" + chr(27) + "[2K"
    path = _links(tmp_path, title)
    document = _json.loads(path.read_text(encoding="utf-8"))
    resource = {"uuid": "9", "title": title, "base64": {"value": "e30="}}
    document["assessment-results"]["back-matter"]["resources"].append(resource)
    path.write_text(_json.dumps(document), encoding="utf-8")
    res = runner.invoke(app, ["oscal", "verify", str(path)])
    assert res.exit_code == 3, res.output
    assert "Scan ar.json: PASS" in res.output
    assert not [line for line in res.output.splitlines() if line.lstrip(" │").startswith("ar.json")]
    assert chr(27) not in res.output


def test_an_object_beside_the_model_is_named(tmp_path, monkeypatch):
    """Exit code 0 holds for the OSCAL model only, so the text has to say what else is in the file."""
    monkeypatch.setenv("COLUMNS", "200")
    path = tmp_path / "ar.json"
    path.write_text(_json.dumps({"assessment-results": {}, "Assessment-Results": {}}), encoding="utf-8")
    res = runner.invoke(app, ["oscal", "verify", str(path)])
    assert res.exit_code == 5, res.output
    (line,) = [line for line in res.output.splitlines() if "Assessment-Results" in line]
    assert "no OSCAL model" in line
    assert "()" not in line


def test_a_title_outside_the_code_page_does_not_stop_the_command(tmp_path, monkeypatch):
    """A pipe on Windows is often cp1252, which does not have every letter of a title."""
    monkeypatch.setenv("COLUMNS", "200")
    path = _links(tmp_path, "Gdańsk [scan]")
    document = _json.loads(path.read_text(encoding="utf-8"))
    resource = {"uuid": "9", "title": "東京 [scan]", "base64": {"value": "e30="}}
    document["assessment-results"]["back-matter"]["resources"].append(resource)
    path.write_text(_json.dumps(document), encoding="utf-8")
    res = CliRunner(charset="cp1252").invoke(app, ["oscal", "verify", str(path)])
    assert res.exit_code == 3, res.exception
    assert r"Digest of Gda\u0144sk [scan]" in res.output
    assert r"\u6771\u4eac [scan]" in res.output


def test_a_long_list_of_skipped_checks_is_cut_in_the_text_only(tmp_path):
    path = _links(tmp_path, *(f"Scan {n:03}" for n in range(30)))
    res = runner.invoke(app, ["oscal", "verify", str(path)])
    assert res.exit_code == 5, res.output
    assert "Scan 019" in res.output
    assert "Scan 020" not in res.output
    assert "10 more" in res.output
    res = runner.invoke(app, ["oscal", "verify", str(path), "--json"])
    assert len(_json.loads(res.stdout)["skipped_checks"]) == 30
