"""TestClient coverage for the read-only ``POST /api/oscal/verify`` endpoint.

Surfaces the CLI-only ``evidentia oscal verify`` integrity check as a
GUI-backing REST endpoint. The endpoint VERIFIES an OSCAL Assessment
Result supplied as inline ``content`` (a JSON string, NOT a server path —
so there is no arbitrary-file-read surface) and reports the structured
outcome: back-matter SHA-256 digests valid? GPG/Sigstore signature
valid? per-check detail. SIGNING stays CLI-only — this endpoint never
signs.

Hermetic: a LOCAL ``FastAPI()`` app includes ONLY the oscal router under
``prefix="/api"`` (the router is NOT registered in
``evidentia_api.app.create_app``, so we cannot reuse the project-wide
``api_client`` fixture). No real Rekor/network is ever hit — the valid /
tampered fixtures are digest-only (no ``.sigstore.json`` on disk) and
the offline test forces ``offline_mode()`` so the Sigstore/Rekor leg is
reported skipped rather than attempted.
"""

from __future__ import annotations

import base64
import json
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
from evidentia_core.models.common import Severity
from evidentia_core.models.finding import SecurityFinding
from evidentia_core.models.gap import (
    ControlGap,
    GapAnalysisReport,
    GapSeverity,
    GapStatus,
    ImplementationEffort,
)
from evidentia_core.network_guard import offline_mode, set_offline
from evidentia_core.oscal.exporter import gap_report_to_oscal_ar
from fastapi.testclient import TestClient
from loopback import loopback_client, router_app
from nested_json import nested_json


@pytest.fixture
def oscal_client() -> Iterator[TestClient]:
    """A local client over an app holding ONLY the oscal router.

    The endpoint is read-only + stateless (it verifies posted content),
    so no store isolation is needed. We still reset offline-mode around
    each test so a forced-offline test cannot leak into the next one.
    """
    set_offline(False)
    from evidentia_api.routers import oscal as oscal_router

    try:
        with loopback_client(router_app(oscal_router.router)) as client:
            yield client
    finally:
        set_offline(False)


# ── fixtures: AR document builders ─────────────────────────────────


def _make_gap(control_id: str = "AC-2") -> ControlGap:
    return ControlGap(
        framework="nist-800-53-mod",
        control_id=control_id,
        control_title=f"{control_id} title",
        control_description="desc",
        gap_severity=GapSeverity.HIGH,
        implementation_status="missing",
        gap_description="not implemented",
        remediation_guidance="implement",
        implementation_effort=ImplementationEffort.MEDIUM,
        priority_score=1.0,
        status=GapStatus.OPEN,
    )


def _make_finding() -> SecurityFinding:
    return SecurityFinding(
        id="22222222-2222-2222-2222-222222222222",
        title="Privileged account lacks MFA",
        description="Root account missing MFA enforcement.",
        severity=Severity.HIGH,
        source_system="aws-config",
        control_ids=["AC-2"],
    )


def _make_report() -> GapAnalysisReport:
    gap = _make_gap("AC-2")
    return GapAnalysisReport(
        organization="TestOrg",
        frameworks_analyzed=["nist-800-53-mod"],
        total_controls_required=1,
        total_controls_in_inventory=0,
        total_gaps=1,
        critical_gaps=0,
        high_gaps=1,
        medium_gaps=0,
        low_gaps=0,
        informational_gaps=0,
        coverage_percentage=0.0,
        gaps=[gap],
        efficiency_opportunities=[],
        prioritized_roadmap=[gap.id],
        inventory_source="test.yaml",
    )


def _valid_ar_doc() -> dict:
    """A clean AR with one hashed back-matter evidence resource."""
    return gap_report_to_oscal_ar(_make_report(), findings=[_make_finding()])


def _tampered_ar_doc() -> dict:
    """A valid AR whose embedded evidence payload was rewritten but the
    stored hash left intact — the classic chain-of-custody attack the
    digest check is meant to detect."""
    doc = _valid_ar_doc()
    resource = doc["assessment-results"]["back-matter"]["resources"][0]
    resource["base64"]["value"] = base64.b64encode(b'{"malicious": "payload"}').decode("ascii")
    return doc


def _damaged_ar_doc() -> dict:
    """A valid AR next to a finding whose embedded content can no longer be read."""
    doc = _valid_ar_doc()
    resources = doc["assessment-results"]["back-matter"]["resources"]
    resources.append({**resources[0], "base64": {"valu": resources[0]["base64"]["value"]}})
    return doc


# ── POST /api/oscal/verify — valid AR ──────────────────────────────


class TestVerifyValidAR:
    def test_valid_ar_digests_pass(self, oscal_client: TestClient) -> None:
        r = oscal_client.post(
            "/api/oscal/verify",
            json={"content": json.dumps(_valid_ar_doc())},
        )
        assert r.status_code == 200, r.text
        body = r.json()
        assert body["overall_valid"] is True
        assert body["digests_valid"] is True
        # One embedded evidence resource → one digest check, valid.
        assert len(body["digest_checks"]) == 1
        assert body["digest_checks"][0]["valid"] is True
        # No signature artifacts supplied → not checked (None).
        assert body["signature_valid"] is None
        assert body["sigstore_signature_valid"] is None

    def test_the_response_says_whether_the_evidence_is_complete(self, oscal_client: TestClient) -> None:
        r = oscal_client.post("/api/oscal/verify", json={"content": json.dumps(_valid_ar_doc())})
        assert r.status_code == 200, r.text
        completeness = r.json()["collection_completeness"]
        # The finding came without a run record, so nobody can say.
        assert completeness["value"] == "not-recorded"
        assert "1 embedded finding(s) came without a run record" in completeness["remarks"]
        assert completeness["problems"] == []

    def test_a_document_without_evidence_has_no_completeness(self, oscal_client: TestClient) -> None:
        document = gap_report_to_oscal_ar(_make_report())
        r = oscal_client.post("/api/oscal/verify", json={"content": json.dumps(document)})
        assert r.status_code == 200, r.text
        assert r.json()["collection_completeness"] is None

    def test_response_does_not_leak_temp_path(self, oscal_client: TestClient) -> None:
        """G-9: the structured result must not echo the server-side temp
        file path back to the client (no filesystem-path leak)."""
        r = oscal_client.post(
            "/api/oscal/verify",
            json={"content": json.dumps(_valid_ar_doc())},
        )
        assert r.status_code == 200, r.text
        blob = r.text
        # The temp filename pattern + common temp roots must be absent.
        assert ".oscal-ar.json" not in blob
        assert "/tmp" not in blob
        assert "Temp" not in blob
        assert "AppData" not in blob


# ── POST /api/oscal/verify — tampered AR ───────────────────────────


class TestVerifyTamperedAR:
    def test_tampered_ar_reports_invalid_but_http_200(self, oscal_client: TestClient) -> None:
        """A tampered AR is a NEGATIVE verdict, not a server error: the
        verification ran successfully and concluded the document is bad,
        so the HTTP status stays 200 and the body carries the failure."""
        r = oscal_client.post(
            "/api/oscal/verify",
            json={"content": json.dumps(_tampered_ar_doc())},
        )
        assert r.status_code == 200, r.text
        body = r.json()
        assert body["overall_valid"] is False
        assert body["digests_valid"] is False
        assert body["digest_checks"][0]["valid"] is False
        assert body["digest_checks"][0]["expected_digest"] != body["digest_checks"][0]["actual_digest"]

    def test_a_changed_completeness_statement_is_invalid(self, oscal_client: TestClient) -> None:
        """No digest covers the property, so the digests alone would let this pass."""
        document = _valid_ar_doc()
        result = document["assessment-results"]["results"][0]
        result["props"][0]["value"] = "complete"
        r = oscal_client.post("/api/oscal/verify", json={"content": json.dumps(document)})
        assert r.status_code == 200, r.text
        body = r.json()
        assert body["status"] == "failed"
        assert body["overall_valid"] is False
        assert body["digests_valid"] is True
        assert body["errors"] == ["Collection completeness mismatch"]
        assert body["collection_completeness"]["value"] == "not-recorded"
        assert body["collection_completeness"]["problems"] == [
            f"the document states complete, the evidence shows not-recorded (result {result['uuid']})"
        ]


# ── POST /api/oscal/verify — bad input ─────────────────────────────


class TestVerifyBadInput:
    def test_unparseable_content_returns_400(self, oscal_client: TestClient) -> None:
        r = oscal_client.post(
            "/api/oscal/verify",
            json={"content": "this is not json {{{"},
        )
        assert r.status_code == 400, r.text
        # Detail is the structured object from evidentia_api.errors;
        # its message must not leak the temp path.
        detail = r.json()["detail"]
        assert detail["error"] == "verification_failed"
        assert "message" in detail
        assert ".oscal-ar.json" not in detail["message"]
        assert "/tmp" not in detail["message"]
        assert "AppData" not in detail["message"]

    @pytest.mark.parametrize(
        "content",
        [
            "[" * 200_000,
            '{"assessment-results": ' * 200_000,
            '{"assessment-results": {"remarks": ' + "7" * 5_000 + "}}",
        ],
        ids=["nested-lists", "nested-objects", "long-number"],
    )
    def test_content_that_python_refuses_to_read_returns_400(self, oscal_client: TestClient, content: str) -> None:
        r = oscal_client.post("/api/oscal/verify", json={"content": content})
        assert r.status_code == 400, r.text
        detail = r.json()["detail"]
        assert detail["error"] == "verification_failed"
        assert detail["message"] == "Content is nested too deeply or holds a number that is too long."

    def test_missing_content_field_returns_422(self, oscal_client: TestClient) -> None:
        """Pydantic body validation (no ``content``) → 422, not 400."""
        r = oscal_client.post("/api/oscal/verify", json={})
        assert r.status_code == 422

    def test_only_one_identity_field_returns_400(self, oscal_client: TestClient) -> None:
        """Both-or-neither (cosign model, F-V109-1): supplying exactly
        one of expected_sigstore_identity / _issuer is a usage error."""
        r = oscal_client.post(
            "/api/oscal/verify",
            json={
                "content": json.dumps(_valid_ar_doc()),
                "expected_sigstore_identity": "ci@example.com",
            },
        )
        assert r.status_code == 400, r.text
        detail = r.json()["detail"]
        assert detail["error"] == "invalid_body"
        assert "message" in detail


# ── POST /api/oscal/verify — offline mode ──────────────────────────


class TestVerifyOffline:
    def test_offline_reports_rekor_skipped(self, oscal_client: TestClient) -> None:
        """In offline/air-gap mode the Sigstore/Rekor (outbound network)
        leg is skipped + clearly reported, while the digest + local-GPG
        checks still run. Digests on a clean AR still pass."""
        with offline_mode():
            r = oscal_client.post(
                "/api/oscal/verify",
                json={"content": json.dumps(_valid_ar_doc())},
            )
        assert r.status_code == 200, r.text
        body = r.json()
        assert body["sigstore_checked"] is False
        assert body["offline"] is True
        # Reason mentions offline so a GUI can render "skipped (offline)".
        assert "offline" in body["sigstore_status"].lower()
        # Digest verification still ran + passed offline.
        assert body["digests_valid"] is True
        assert body["overall_valid"] is True


# ── POST /api/oscal/verify — DSSE inline verification ───────────────


def _sign(folder: Path, content: str) -> dict[str, str]:
    """Sign a document with a key made for this test. Returns the two fields of the request."""
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from evidentia_core.oscal import keysign

    key = Ed25519PrivateKey.generate()
    priv = folder / "k.key"
    priv.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    pub_pem = (
        key.public_key()
        .public_bytes(
            serialization.Encoding.PEM,
            serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        .decode()
    )
    ar = folder / "audit.oscal-ar.json"
    ar.write_text(content, encoding="utf-8")
    dsse_path = keysign.sign_oscal_file(ar, key_path=priv)
    return {"dsse_envelope": dsse_path.read_text(encoding="utf-8"), "verify_public_key": pub_pem}


class TestVerifyDSSEInline:
    def test_oscal_verify_dsse_inline(self, oscal_client: TestClient, tmp_path: Path) -> None:
        """Supplying a DSSE envelope + matching public key returns
        dsse_signature_valid=True and dsse_status='valid'."""
        content = json.dumps({"assessment-results": {"uuid": "u1"}})
        resp = oscal_client.post("/api/oscal/verify", json={"content": content, **_sign(tmp_path, content)})
        assert resp.status_code == 200, resp.text
        body = resp.json()
        assert body["dsse_signature_valid"] is True
        assert body["dsse_status"] == "valid"

    def test_a_name_that_occurs_twice_in_an_object_is_refused(self, oscal_client: TestClient, tmp_path: Path) -> None:
        """Parsing drops the first of the two values, so the signature fits whatever it says."""
        genuine = json.dumps(_valid_ar_doc())
        signed = _sign(tmp_path, genuine)
        changed = genuine.replace('"back-matter":', '"back-matter": {"resources": []}, "back-matter":')
        assert json.loads(changed) == json.loads(genuine)
        for content, status, errors in (
            (genuine, "verified", []),
            (changed, "not_verified", ["Repeated name in an object"]),
        ):
            r = oscal_client.post("/api/oscal/verify", json={"content": content, **signed})
            assert r.status_code == 200, r.text
            assert (r.json()["status"], r.json()["errors"]) == (status, errors)

    def test_content_that_python_cannot_write_out_fails_the_check(
        self, oscal_client: TestClient, tmp_path: Path
    ) -> None:
        """The digest is taken from the document written out again, and that stops earlier than reading."""
        content = f'{{"assessment-results": {{"metadata": {{"title": {nested_json()}}}}}}}'
        signed = _sign(tmp_path, json.dumps({"assessment-results": {"uuid": "u1"}}))
        r = oscal_client.post("/api/oscal/verify", json={"content": content, **signed})
        assert r.status_code == 200, r.text
        body = r.json()
        assert (body["status"], body["dsse_status"]) == ("failed", "invalid")
        assert body["errors"] == ["DSSE verification failed"]

    @pytest.mark.parametrize(
        "payload_type", ["7" * 5_000, json.dumps(chr(0xD800))], ids=["long-number", "half-a-surrogate-pair"]
    )
    def test_an_envelope_that_cannot_be_read_fails_the_check(
        self, oscal_client: TestClient, tmp_path: Path, payload_type: str
    ) -> None:
        content = json.dumps(_valid_ar_doc())
        signed = _sign(tmp_path, content)
        envelope = json.loads(signed["dsse_envelope"])
        signed["dsse_envelope"] = signed["dsse_envelope"].replace(json.dumps(envelope["payloadType"]), payload_type)
        r = oscal_client.post("/api/oscal/verify", json={"content": content, **signed})
        assert r.status_code == 200, r.text
        body = r.json()
        assert (body["status"], body["dsse_status"]) == ("failed", "invalid")
        assert body["errors"] == ["DSSE verification failed"]

    def test_oscal_verify_dsse_envelope_without_key_is_400(self, oscal_client: TestClient) -> None:
        """Both-or-neither: supplying dsse_envelope without verify_public_key
        is a usage error → 400."""
        resp = oscal_client.post(
            "/api/oscal/verify",
            json={"content": "{}", "dsse_envelope": "{}"},
        )
        assert resp.status_code == 400
        assert resp.json()["detail"]["error"] == "invalid_body"

    def test_oscal_verify_dsse_key_without_envelope_is_400(self, oscal_client: TestClient) -> None:
        """Both-or-neither: supplying verify_public_key without dsse_envelope
        is a usage error → 400."""
        resp = oscal_client.post(
            "/api/oscal/verify",
            json={"content": "{}", "verify_public_key": "-----BEGIN PUBLIC KEY-----\n-----END PUBLIC KEY-----\n"},
        )
        assert resp.status_code == 400
        assert resp.json()["detail"]["error"] == "invalid_body"

    def test_no_dsse_returns_not_checked_status(self, oscal_client: TestClient) -> None:
        """When no DSSE fields are supplied the response carries
        dsse_status='not checked (no DSSE envelope)' and
        dsse_signature_valid=None."""
        resp = oscal_client.post(
            "/api/oscal/verify",
            json={"content": json.dumps(_valid_ar_doc())},
        )
        assert resp.status_code == 200, resp.text
        body = resp.json()
        assert body["dsse_signature_valid"] is None
        assert body["dsse_status"] == "not checked (no DSSE envelope)"


# ── POST /api/oscal/verify: status and skipped checks ───────────────


def _linked_ar_doc(*, evidence: bool) -> dict:
    """An AR that stores the digest of evidence it only links to."""
    doc = _valid_ar_doc() if evidence else gap_report_to_oscal_ar(_make_report())
    digest = {"algorithm": "SHA-256", "value": "0" * 64}
    link = {
        "uuid": "33333333-3333-4333-8333-333333333333",
        "title": "Quarterly scan",
        "rlinks": [{"href": "https://example.com/scan.pdf", "hashes": [digest]}],
    }
    doc["assessment-results"].setdefault("back-matter", {"resources": []})["resources"].append(link)
    return doc


class TestVerifyStatus:
    @staticmethod
    def _verify(client: TestClient, document: Any, **body: str) -> dict[str, Any]:
        response = client.post("/api/oscal/verify", json={"content": json.dumps(document), **body})
        assert response.status_code == 200, response.text
        result: dict[str, Any] = response.json()
        return result

    @pytest.mark.parametrize(
        ("document", "status", "valid"),
        [
            pytest.param(_valid_ar_doc(), "verified", True, id="intact"),
            pytest.param(_tampered_ar_doc(), "failed", False, id="rewritten"),
            pytest.param(_damaged_ar_doc(), "failed", False, id="damaged"),
            pytest.param(gap_report_to_oscal_ar(_make_report()), "not_verified", False, id="nothing-to-check"),
            pytest.param({}, "not_verified", False, id="not-oscal"),
        ],
    )
    def test_the_checks_that_ran_decide(
        self, oscal_client: TestClient, document: dict[str, Any], status: str, valid: bool
    ) -> None:
        body = self._verify(oscal_client, document)
        assert (body["status"], body["overall_valid"], body["skipped_checks"]) == (status, valid, [])

    def test_input_that_is_not_oscal_is_named_as_such(self, oscal_client: TestClient) -> None:
        assert self._verify(oscal_client, {"openapi": "3.1.0"})["errors"] == ["Not an OSCAL document"]

    def test_a_document_with_two_models_is_refused(self, oscal_client: TestClient) -> None:
        body = self._verify(oscal_client, {**_valid_ar_doc(), "profile": {"uuid": "u1"}})
        assert (body["status"], body["overall_valid"]) == ("not_verified", False)
        assert body["errors"] == ["Not an OSCAL document"]

    @pytest.mark.parametrize("field", ["title", "uuid"])
    @pytest.mark.parametrize(("evidence", "status"), [(True, "verified"), (False, "not_verified")])
    def test_half_a_surrogate_pair_does_not_break_the_answer(
        self, oscal_client: TestClient, field: str, evidence: bool, status: str
    ) -> None:
        document = _linked_ar_doc(evidence=evidence)
        for resource in document["assessment-results"]["back-matter"]["resources"]:
            resource[field] = chr(0xD800)
        assert self._verify(oscal_client, document)["status"] == status

    @pytest.mark.parametrize(("evidence", "status"), [(True, "verified"), (False, "not_verified")])
    def test_a_link_is_listed_as_skipped(self, oscal_client: TestClient, evidence: bool, status: str) -> None:
        body = self._verify(oscal_client, _linked_ar_doc(evidence=evidence))
        assert body["status"] == status
        (skipped,) = body["skipped_checks"]
        assert (skipped["check"], skipped["title"]) == ("digest", "Quarterly scan")
        assert skipped["resource_uuid"] == "33333333-3333-4333-8333-333333333333"
        assert skipped["reason"]

    @pytest.mark.parametrize("name", ["notes", "Assessment-Results"])
    def test_an_object_beside_the_model_is_listed_as_skipped(self, oscal_client: TestClient, name: str) -> None:
        beside = _tampered_ar_doc()["assessment-results"]
        body = self._verify(oscal_client, {**_valid_ar_doc(), name: beside})
        assert (body["status"], body["errors"]) == ("verified", [])
        (skipped,) = body["skipped_checks"]
        assert (skipped["check"], skipped["title"], skipped["resource_uuid"]) == ("digest", name, "")
        assert "no OSCAL model" in skipped["reason"]

    def test_a_key_that_cannot_be_loaded_leaves_the_document_unverified(self, oscal_client: TestClient) -> None:
        body = self._verify(oscal_client, _valid_ar_doc(), dsse_envelope="{}", verify_public_key="not a key")
        assert (body["status"], body["overall_valid"]) == ("not_verified", False)
        assert [skipped["check"] for skipped in body["skipped_checks"]] == ["dsse"]
        assert body["errors"] == ["DSSE verification failed"]

    def test_no_earlier_field_is_gone(self, oscal_client: TestClient) -> None:
        """The response is a published contract: fields are only ever added."""
        body = self._verify(oscal_client, _valid_ar_doc())
        assert set(body) == {
            "collection_completeness",
            "digest_checks",
            "digests_valid",
            "dsse_algorithm",
            "dsse_signature_valid",
            "dsse_signer_key_id",
            "dsse_status",
            "errors",
            "has_verification_surface",
            "offline",
            "overall_valid",
            "signature_fingerprint",
            "signature_signer",
            "signature_valid",
            "sigstore_checked",
            "sigstore_rekor_log_index",
            "sigstore_signature_valid",
            "sigstore_signer_identity",
            "sigstore_signer_issuer",
            "sigstore_status",
            "warnings",
        } | {"skipped_checks", "status"}


# ── OpenAPI error-status documentation (2026-07-06 convergence) ─────


def test_oscal_error_statuses_documented_in_openapi(
    oscal_client: TestClient,
) -> None:
    """Every status the oscal route deliberately raises is documented
    on the operation's ``responses`` in the OpenAPI schema. The
    hermetic app serves its schema at ``/openapi.json`` (the ``/api``
    prefix applies to the routes, not the schema endpoint)."""
    schema = oscal_client.get("/openapi.json").json()
    expected = [
        ("/api/oscal/verify", "post", ["400"]),
    ]
    for path, method, statuses in expected:
        responses = schema["paths"][path][method]["responses"]
        for status in statuses:
            assert status in responses, (path, method, status)


def test_the_description_explains_the_fields_that_give_the_answer(oscal_client: TestClient) -> None:
    operation = oscal_client.get("/openapi.json").json()["paths"]["/api/oscal/verify"]["post"]
    for field in ("status", "skipped_checks", "collection_completeness"):
        assert f"``{field}``" in operation["description"], field


class TestVerifyErrorScrub:
    def test_errors_carry_no_verifier_detail(self, oscal_client: TestClient, monkeypatch: pytest.MonkeyPatch) -> None:
        """Post-v0.13.0 CodeQL #203 (CWE-209): the API returns the category of each
        verifier error, never the library detail or a server path (G-9)."""
        from evidentia_api.routers import oscal as oscal_router
        from evidentia_core.oscal.verify import VerifyReport

        def fake_verify(ar_path: Path, **kwargs: object) -> VerifyReport:
            report = VerifyReport(ar_path=ar_path)
            report.errors.append("DSSE verification failed: bad signature for key 0xabc (/srv/tmp/ar.dsse.json)")
            report.dsse_signature_valid = False
            return report

        monkeypatch.setattr(oscal_router, "verify_ar_file", fake_verify)
        resp = oscal_client.post("/api/oscal/verify", json={"content": json.dumps(_valid_ar_doc())})
        assert resp.status_code == 200, resp.text
        assert resp.json()["errors"] == ["DSSE verification failed"]
