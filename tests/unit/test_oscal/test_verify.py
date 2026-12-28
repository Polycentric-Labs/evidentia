"""Tests for :mod:`evidentia_core.oscal.verify` (v0.7.0).

Covers the digest-checking half of the verifier (the signature half is
covered by ``test_signing.py`` round-trip tests; ``test_verify_ar_file``
here exercises the orchestration that pulls them together).
"""

from __future__ import annotations

import base64
import json
from dataclasses import asdict
from datetime import date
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
    Milestone,
)
from evidentia_core.models.risk import (
    ImpactRating,
    LikelihoodRating,
    ReasoningTrace,
    RiskLevel,
    RiskStatement,
    TraceClaim,
)
from evidentia_core.models.tprm import CriticalityTier, Vendor, VendorType
from evidentia_core.models.traceability import ControlThreatMapping, TraceabilityMatrix
from evidentia_core.network_guard import offline_mode
from evidentia_core.oscal import keysign, signing
from evidentia_core.oscal import sigstore as sigstore_module
from evidentia_core.oscal.exporter import gap_report_to_oscal_ar
from evidentia_core.oscal.poam_exporter import gap_report_to_oscal_poam
from evidentia_core.oscal.sigstore import SigstoreNotAvailableError, SigstoreVerifyError, SigstoreVerifyResult
from evidentia_core.oscal.traceability_exporter import traceability_matrix_to_oscal_profile
from evidentia_core.oscal.verify import VerifyReport, verify_ar_file, verify_digests

# ── fixtures ─────────────────────────────────────────────────────────────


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


def _make_finding(control_ids: list[str] | None = None) -> SecurityFinding:
    return SecurityFinding(
        id="22222222-2222-2222-2222-222222222222",
        title="Privileged account lacks MFA",
        description="Root account missing MFA enforcement.",
        severity=Severity.HIGH,
        source_system="aws-config",
        control_ids=control_ids or ["AC-2"],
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


# ── verify_digests ───────────────────────────────────────────────────────


def test_verify_digests_all_pass_for_clean_export() -> None:
    """A fresh export with no tampering should re-hash cleanly."""
    ar_doc = gap_report_to_oscal_ar(_make_report(), findings=[_make_finding()])
    checks = verify_digests(ar_doc)
    assert len(checks) == 1
    assert checks[0].valid is True
    assert checks[0].expected_digest == checks[0].actual_digest


def test_verify_digests_detects_tampered_resource_payload() -> None:
    """Re-encode a different payload under the same hash → integrity fails."""
    ar_doc = gap_report_to_oscal_ar(_make_report(), findings=[_make_finding()])
    resource = ar_doc["assessment-results"]["back-matter"]["resources"][0]

    # Tamper: replace the base64 content with something different, but
    # leave the hash value intact. This is the classic attack the feature
    # is meant to detect.
    tampered_content = b'{"malicious": "payload"}'
    resource["base64"]["value"] = base64.b64encode(tampered_content).decode("ascii")

    checks = verify_digests(ar_doc)
    assert len(checks) == 1
    assert checks[0].valid is False
    assert checks[0].expected_digest != checks[0].actual_digest


def test_verify_digests_flags_resource_with_missing_hash() -> None:
    """Embedded content with no hashes[] entry → invalid (silent pass would
    defeat the chain-of-custody claim)."""
    ar_doc = gap_report_to_oscal_ar(_make_report(), findings=[_make_finding()])
    resource = ar_doc["assessment-results"]["back-matter"]["resources"][0]
    resource["rlinks"] = [{"href": "#whatever"}]  # no hashes[]
    checks = verify_digests(ar_doc)
    assert len(checks) == 1
    assert checks[0].valid is False


def test_verify_digests_skips_external_resources_without_base64() -> None:
    """Resources that point at external files have nothing to re-hash
    locally; they should be silently skipped (not flagged)."""
    ar_doc = {
        "assessment-results": {
            "back-matter": {
                "resources": [
                    {
                        "uuid": "external-uuid",
                        "title": "External evidence",
                        "rlinks": [{"href": "https://example.com/evidence.pdf"}],
                        # No base64 block — pure metadata pointer
                    }
                ]
            }
        }
    }
    checks = verify_digests(ar_doc)
    assert checks == []


def test_verify_digests_returns_empty_when_no_back_matter() -> None:
    """An AR with no evidence resources has nothing to check — return []."""
    ar_doc = gap_report_to_oscal_ar(_make_report())  # no findings
    checks = verify_digests(ar_doc)
    assert checks == []


# ── verify_ar_file ───────────────────────────────────────────────────────


def test_verify_ar_file_passes_on_clean_export(tmp_path: Path) -> None:
    ar_doc = gap_report_to_oscal_ar(_make_report(), findings=[_make_finding()])
    ar_path = tmp_path / "audit.json"
    ar_path.write_text(json.dumps(ar_doc), encoding="utf-8")

    report = verify_ar_file(ar_path)
    assert report.overall_valid is True
    assert report.digests_valid is True
    assert report.signature_valid is None  # no sig on disk, none required


def test_verify_ar_file_fails_on_tampered_content(tmp_path: Path) -> None:
    ar_doc = gap_report_to_oscal_ar(_make_report(), findings=[_make_finding()])

    # Tamper the base64 content before writing to disk.
    resource = ar_doc["assessment-results"]["back-matter"]["resources"][0]
    resource["base64"]["value"] = base64.b64encode(b"tampered").decode("ascii")

    ar_path = tmp_path / "audit.json"
    ar_path.write_text(json.dumps(ar_doc), encoding="utf-8")

    report = verify_ar_file(ar_path)
    assert report.overall_valid is False
    assert report.digests_valid is False


def test_verify_ar_file_missing_file_returns_error(tmp_path: Path) -> None:
    report = verify_ar_file(tmp_path / "does-not-exist.json")
    assert report.overall_valid is False
    assert any("not found" in err for err in report.errors)


def test_verify_ar_file_malformed_json_returns_error(tmp_path: Path) -> None:
    path = tmp_path / "garbage.json"
    path.write_text("this is { not valid json", encoding="utf-8")
    report = verify_ar_file(path)
    assert report.overall_valid is False
    assert any("Malformed JSON" in err for err in report.errors)


def test_verify_ar_file_require_signature_without_sig_fails(
    tmp_path: Path,
) -> None:
    """--require-signature turns a missing .asc into a failure."""
    ar_doc = gap_report_to_oscal_ar(_make_report())
    ar_path = tmp_path / "unsigned.json"
    ar_path.write_text(json.dumps(ar_doc), encoding="utf-8")

    report = verify_ar_file(ar_path, require_signature=True)
    assert report.overall_valid is False
    assert report.signature_valid is False
    assert report.sigstore_signature_valid is False


def test_verify_ar_file_no_evidence_no_signature_passes_with_no_surface(
    tmp_path: Path,
) -> None:
    """v0.7.5 R2 regression: a metadata-only AR with no embedded
    evidence + no signatures + ``--require-signature`` unset must
    return overall_valid=True with has_verification_surface=False
    (a "no-op PASS"), not the misleading FAIL it returned pre-v0.7.5.

    Pre-v0.7.5 ``overall_valid`` consulted ``digests_valid`` which
    returned False when ``digest_checks`` was empty, conflating
    "no surface" with "failed surface". The fix decouples the two:
    ``overall_valid`` now uses vacuous-truth semantics on empty
    surfaces, while ``digests_valid`` retains its False-when-empty
    behavior for JSON-consumer back-compat.
    """
    ar_doc = gap_report_to_oscal_ar(_make_report())  # no findings → no evidence
    ar_path = tmp_path / "metadata-only.json"
    ar_path.write_text(json.dumps(ar_doc), encoding="utf-8")

    report = verify_ar_file(ar_path)
    # The fix: was False pre-v0.7.5, must be True post-fix.
    assert report.overall_valid is True
    # New property: distinguishes "no-op PASS" from meaningful PASS.
    assert report.has_verification_surface is False
    # Sanity-check the surface really is empty.
    assert report.digest_checks == []
    assert report.signature_valid is None
    assert report.sigstore_signature_valid is None
    # Back-compat: digests_valid still returns False when empty so JSON
    # consumers reading the boolean don't see an unexpected flip.
    assert report.digests_valid is False


def test_verify_ar_file_no_evidence_with_require_signature_still_fails(
    tmp_path: Path,
) -> None:
    """v0.7.5 R2 reverse case: --require-signature on a metadata-only
    AR must still FAIL, because signature was required and not present.
    The R2 fix only loosens overall_valid for the no-surface + no-
    require-signature case; the require-signature path is unchanged.
    """
    ar_doc = gap_report_to_oscal_ar(_make_report())  # no findings → no evidence
    ar_path = tmp_path / "metadata-only-required.json"
    ar_path.write_text(json.dumps(ar_doc), encoding="utf-8")

    report = verify_ar_file(ar_path, require_signature=True)
    assert report.overall_valid is False
    assert any("Signature required" in err for err in report.errors)


# ── Sigstore integration in verify_ar_file (v0.7.0 Step-4 fix) ──────────


def test_verify_ar_file_no_sigstore_bundle_present(tmp_path: Path) -> None:
    """When no <path>.sigstore.json exists, sigstore_* fields stay None."""
    ar_doc = gap_report_to_oscal_ar(_make_report(), findings=[_make_finding()])
    ar_path = tmp_path / "audit.json"
    ar_path.write_text(json.dumps(ar_doc), encoding="utf-8")

    report = verify_ar_file(ar_path)
    assert report.sigstore_signature_valid is None
    assert report.sigstore_signer_identity is None
    assert report.overall_valid is True  # digests pass; no signatures required


def test_verify_ar_file_sigstore_bundle_present_triggers_verification(tmp_path: Path, monkeypatch) -> None:
    """When <path>.sigstore.json exists, sigstore.verify_file is called and
    the result populates the VerifyReport's sigstore_* fields."""
    from unittest.mock import MagicMock

    from evidentia_core.oscal import sigstore as sigstore_mod
    from evidentia_core.oscal.sigstore import SigstoreVerifyResult

    ar_doc = gap_report_to_oscal_ar(_make_report(), findings=[_make_finding()])
    ar_path = tmp_path / "audit.json"
    ar_path.write_text(json.dumps(ar_doc), encoding="utf-8")
    bundle_path = ar_path.with_suffix(ar_path.suffix + ".sigstore.json")
    bundle_path.write_text('{"fake": "bundle"}', encoding="utf-8")

    fake_result = SigstoreVerifyResult(
        valid=True,
        signer_identity="ci@example.com",
        signer_issuer="https://token.actions.githubusercontent.com",
        rekor_log_index=42,
    )
    mock_verify = MagicMock(return_value=fake_result)
    monkeypatch.setattr(sigstore_mod, "verify_file", mock_verify)

    report = verify_ar_file(ar_path)
    assert mock_verify.call_count == 1
    assert report.sigstore_signature_valid is True
    assert report.sigstore_signer_identity == "ci@example.com"
    assert report.sigstore_signer_issuer == "https://token.actions.githubusercontent.com"
    assert report.sigstore_rekor_log_index == 42
    assert report.overall_valid is True


def test_verify_ar_file_sigstore_invalid_bundle_fails_overall(tmp_path: Path, monkeypatch) -> None:
    """A bundle that exists but verifies as invalid fails overall_valid."""
    from unittest.mock import MagicMock

    from evidentia_core.oscal import sigstore as sigstore_mod
    from evidentia_core.oscal.sigstore import SigstoreVerifyResult

    ar_doc = gap_report_to_oscal_ar(_make_report(), findings=[_make_finding()])
    ar_path = tmp_path / "audit.json"
    ar_path.write_text(json.dumps(ar_doc), encoding="utf-8")
    bundle_path = ar_path.with_suffix(ar_path.suffix + ".sigstore.json")
    bundle_path.write_text('{"fake": "bundle"}', encoding="utf-8")

    bad_result = SigstoreVerifyResult(valid=False, details="signature mismatch")
    monkeypatch.setattr(sigstore_mod, "verify_file", MagicMock(return_value=bad_result))

    report = verify_ar_file(ar_path)
    assert report.sigstore_signature_valid is False
    assert report.overall_valid is False


def test_verify_ar_file_check_sigstore_false_skips_bundle(tmp_path: Path, monkeypatch) -> None:
    """check_sigstore=False skips the bundle even if it's present on disk."""
    from unittest.mock import MagicMock

    from evidentia_core.oscal import sigstore as sigstore_mod

    ar_doc = gap_report_to_oscal_ar(_make_report(), findings=[_make_finding()])
    ar_path = tmp_path / "audit.json"
    ar_path.write_text(json.dumps(ar_doc), encoding="utf-8")
    bundle_path = ar_path.with_suffix(ar_path.suffix + ".sigstore.json")
    bundle_path.write_text('{"fake": "bundle"}', encoding="utf-8")

    mock_verify = MagicMock()
    monkeypatch.setattr(sigstore_mod, "verify_file", mock_verify)

    report = verify_ar_file(ar_path, check_sigstore=False)
    assert mock_verify.call_count == 0
    assert report.sigstore_signature_valid is None


def test_verify_ar_file_sigstore_warns_when_no_expected_identity(tmp_path: Path, monkeypatch) -> None:
    """Bundle present but no expected_identity → warning emitted (UnsafeNoOp)."""
    from unittest.mock import MagicMock

    from evidentia_core.oscal import sigstore as sigstore_mod
    from evidentia_core.oscal.sigstore import SigstoreVerifyResult

    ar_doc = gap_report_to_oscal_ar(_make_report(), findings=[_make_finding()])
    ar_path = tmp_path / "audit.json"
    ar_path.write_text(json.dumps(ar_doc), encoding="utf-8")
    bundle_path = ar_path.with_suffix(ar_path.suffix + ".sigstore.json")
    bundle_path.write_text('{"fake": "bundle"}', encoding="utf-8")

    monkeypatch.setattr(
        sigstore_mod,
        "verify_file",
        MagicMock(return_value=SigstoreVerifyResult(valid=True)),
    )

    report = verify_ar_file(ar_path)
    assert any("UnsafeNoOp" in w for w in report.warnings)


def test_verify_ar_file_require_signature_satisfied_by_sigstore(tmp_path: Path, monkeypatch) -> None:
    """With require_signature=True, a Sigstore bundle alone satisfies the requirement."""
    from unittest.mock import MagicMock

    from evidentia_core.oscal import sigstore as sigstore_mod
    from evidentia_core.oscal.sigstore import SigstoreVerifyResult

    ar_doc = gap_report_to_oscal_ar(_make_report(), findings=[_make_finding()])
    ar_path = tmp_path / "audit.json"
    ar_path.write_text(json.dumps(ar_doc), encoding="utf-8")
    bundle_path = ar_path.with_suffix(ar_path.suffix + ".sigstore.json")
    bundle_path.write_text('{"fake": "bundle"}', encoding="utf-8")

    monkeypatch.setattr(
        sigstore_mod,
        "verify_file",
        MagicMock(
            return_value=SigstoreVerifyResult(
                valid=True,
                signer_identity="ci@example.com",
                signer_issuer="https://token.actions.githubusercontent.com",
            )
        ),
    )

    report = verify_ar_file(ar_path, require_signature=True)
    assert report.overall_valid is True
    assert report.sigstore_signature_valid is True


def test_verify_ar_file_custom_sigstore_bundle_path(tmp_path: Path, monkeypatch) -> None:
    """sigstore_bundle_path overrides the default <path>.sigstore.json."""
    from unittest.mock import MagicMock

    from evidentia_core.oscal import sigstore as sigstore_mod
    from evidentia_core.oscal.sigstore import SigstoreVerifyResult

    ar_doc = gap_report_to_oscal_ar(_make_report(), findings=[_make_finding()])
    ar_path = tmp_path / "audit.json"
    ar_path.write_text(json.dumps(ar_doc), encoding="utf-8")
    custom_bundle = tmp_path / "custom.sigstore.json"
    custom_bundle.write_text('{"fake": "bundle"}', encoding="utf-8")

    monkeypatch.setattr(
        sigstore_mod,
        "verify_file",
        MagicMock(return_value=SigstoreVerifyResult(valid=True)),
    )

    report = verify_ar_file(ar_path, sigstore_bundle_path=custom_bundle)
    assert report.sigstore_signature_valid is True


def test_verify_ar_file_sigstore_with_expected_identity_no_warning(tmp_path: Path, monkeypatch) -> None:
    """When both expected_identity and expected_issuer are set, no UnsafeNoOp warning."""
    from unittest.mock import MagicMock

    from evidentia_core.oscal import sigstore as sigstore_mod
    from evidentia_core.oscal.sigstore import SigstoreVerifyResult

    ar_doc = gap_report_to_oscal_ar(_make_report(), findings=[_make_finding()])
    ar_path = tmp_path / "audit.json"
    ar_path.write_text(json.dumps(ar_doc), encoding="utf-8")
    bundle_path = ar_path.with_suffix(ar_path.suffix + ".sigstore.json")
    bundle_path.write_text('{"fake": "bundle"}', encoding="utf-8")

    monkeypatch.setattr(
        sigstore_mod,
        "verify_file",
        MagicMock(return_value=SigstoreVerifyResult(valid=True)),
    )

    report = verify_ar_file(
        ar_path,
        expected_sigstore_identity="ci@example.com",
        expected_sigstore_issuer="https://token.actions.githubusercontent.com",
    )
    assert not any("UnsafeNoOp" in w for w in report.warnings)


def test_verify_ar_file_sigstore_single_flag_fails_with_report_error(
    tmp_path: Path,
) -> None:
    """F-V109-1: exactly one pinning flag → clean report error, no stack trace.

    ``verify_file`` raises ValueError before touching any Sigstore
    machinery (the guard is a pure usage check), so no mocking is needed
    — the orchestrator must convert it into a report-level FAIL.
    """
    ar_doc = gap_report_to_oscal_ar(_make_report(), findings=[_make_finding()])
    ar_path = tmp_path / "audit.json"
    ar_path.write_text(json.dumps(ar_doc), encoding="utf-8")
    bundle_path = ar_path.with_suffix(ar_path.suffix + ".sigstore.json")
    bundle_path.write_text('{"fake": "bundle"}', encoding="utf-8")

    report = verify_ar_file(ar_path, expected_sigstore_identity="ci@example.com")
    assert report.sigstore_signature_valid is False
    assert report.overall_valid is False
    assert any("provided together" in e for e in report.errors)
    # The misleading any-signer warning must NOT fire on the error path.
    assert not any("UnsafeNoOp" in w for w in report.warnings)


# ── DSSE (cryptography-native) leg in verify_ar_file (Task 7) ────────────


def _signed_ar(tmp_path):  # type: ignore[no-untyped-def]
    """Create a freshly DSSE-signed AR file; return (ar_path, pub_key_path)."""
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    key = Ed25519PrivateKey.generate()
    priv = tmp_path / "k.key"
    pub = tmp_path / "k.pub"
    priv.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    pub.write_bytes(
        key.public_key().public_bytes(
            serialization.Encoding.PEM,
            serialization.PublicFormat.SubjectPublicKeyInfo,
        )
    )
    ar = tmp_path / "audit.oscal-ar.json"
    ar.write_text(json.dumps({"assessment-results": {"uuid": "u1"}}), encoding="utf-8")
    keysign.sign_oscal_file(ar, key_path=priv)
    return ar, pub


def test_verify_ar_file_dsse_pass(tmp_path: Path) -> None:
    """A valid DSSE envelope + matching key → dsse_signature_valid=True + overall_valid=True."""
    ar, pub = _signed_ar(tmp_path)
    report = verify_ar_file(ar, verify_key_path=pub)
    assert report.dsse_signature_valid is True
    assert report.overall_valid is True


def test_verify_ar_file_dsse_present_without_key_is_error(tmp_path: Path) -> None:
    """DSSE envelope present but no verify_key_path → fail-closed: dsse_signature_valid=False."""
    ar, _ = _signed_ar(tmp_path)
    report = verify_ar_file(ar)  # no verify_key_path
    assert report.dsse_signature_valid is False
    assert report.overall_valid is False
    assert any("verify-key" in e for e in report.errors)


def test_require_signature_satisfied_by_dsse(tmp_path: Path) -> None:
    """require_signature=True is satisfied by a valid DSSE envelope alone."""
    ar, pub = _signed_ar(tmp_path)
    report = verify_ar_file(ar, require_signature=True, verify_key_path=pub)
    assert report.overall_valid is True


# ── status: verified, failed or not_verified ─────────────────────────────

LINK_UUID = "33333333-3333-4333-8333-333333333333"
HALF_A_PAIR = chr(0xD800)


def _link(**extra: Any) -> dict[str, Any]:
    """A resource that stores the digest of its evidence and links to the content."""
    return {
        "uuid": LINK_UUID,
        "title": "Quarterly scan",
        "rlinks": [{"href": "https://example.com/scan.pdf", "hashes": [{"algorithm": "SHA-256", "value": "0" * 64}]}],
        **extra,
    }


def _document(folder: Path, *, evidence: bool = True, tampered: bool = False, links: tuple[Any, ...] = ()) -> Path:
    """Write an Assessment Result with or without embedded evidence and links."""
    doc = gap_report_to_oscal_ar(_make_report(), findings=[_make_finding()] if evidence else None)
    resources = doc["assessment-results"].setdefault("back-matter", {"resources": []})["resources"]
    if tampered:
        resources[0]["base64"]["value"] = base64.b64encode(b"rewritten").decode("ascii")
    resources.extend(links)
    path = folder / "ar.json"
    path.write_text(json.dumps(doc), encoding="utf-8")
    return path


def _bundle(document: Path) -> None:
    document.with_suffix(document.suffix + ".sigstore.json").write_text('{"fake": "bundle"}', encoding="utf-8")


def _skipped(report: VerifyReport) -> list[str]:
    return [skipped.check for skipped in report.skipped_checks]


@pytest.mark.parametrize(
    ("document", "status"),
    [
        ({}, "verified"),
        ({"links": (_link(),)}, "verified"),
        ({"tampered": True}, "failed"),
        ({"evidence": False}, "not_verified"),
        ({"evidence": False, "links": (_link(),)}, "not_verified"),
    ],
    ids=["valid-digest", "valid-digest-and-link", "rewritten-evidence", "nothing-to-check", "only-a-link"],
)
def test_the_checks_that_ran_decide_the_status(tmp_path: Path, document: dict[str, Any], status: str) -> None:
    assert verify_ar_file(_document(tmp_path, **document)).status == status


def test_the_digest_of_a_link_is_listed_as_skipped(tmp_path: Path) -> None:
    report = verify_ar_file(_document(tmp_path, links=(_link(),)))
    assert [check.valid for check in report.digest_checks] == [True]
    (skipped,) = report.skipped_checks
    assert (skipped.check, skipped.resource_uuid, skipped.title) == ("digest", LINK_UUID, "Quarterly scan")
    assert "linked" in skipped.reason


def test_a_link_with_another_kind_of_digest_is_listed_too(tmp_path: Path) -> None:
    digest = {"algorithm": "SHA-512", "value": "0" * 128}
    link = _link(rlinks=[{"href": "https://example.com/scan.pdf", "hashes": [digest]}])
    assert _skipped(verify_ar_file(_document(tmp_path, links=(link,)))) == ["digest"]


@pytest.mark.parametrize("other", [{}, {"rlinks": []}], ids=["stored-digest", "no-digest"])
@pytest.mark.parametrize(
    "block",
    [{"filename": "scan.pdf", "valu": "e30="}, {}, {"value": None}, None, "e30=", 7, []],
    ids=["renamed-key", "empty-object", "null-value", "null", "string", "number", "list"],
)
def test_embedded_content_that_cannot_be_read_fails(tmp_path: Path, block: Any, other: dict[str, Any]) -> None:
    """Damage must not turn a digest that would fail into one that is left out."""
    report = verify_ar_file(_document(tmp_path, links=(_link(base64=block, **other),)))
    assert [(check.resource_uuid == LINK_UUID, check.valid) for check in report.digest_checks] == [
        (False, True),
        (True, False),
    ]
    assert report.skipped_checks == []
    assert (report.status, report.overall_valid) == ("failed", False)


def _exported(kind: str) -> dict[str, Any]:
    """A document with one embedded record of the kind that an exporter writes."""
    report = _make_report()
    if kind == "finding":
        return gap_report_to_oscal_ar(report, findings=[_make_finding()])
    if kind == "vendor":
        vendor = Vendor(
            name="Example Vendor",
            type=VendorType.SAAS,
            criticality_tier=CriticalityTier.HIGH,
            relationship_owner="owner@example.com",
            contract_start_date=date(2026, 1, 1),
        )
        return gap_report_to_oscal_ar(report, vendor_inventory=[vendor])
    if kind == "reasoning-trace":
        statement = RiskStatement(
            asset="Example database",
            threat_source="Outsider",
            threat_event="Unauthorized access",
            vulnerability="Accounts without an owner",
            likelihood=LikelihoodRating.MODERATE,
            likelihood_rationale="Synthetic.",
            impact=ImpactRating.HIGH,
            impact_rationale="Synthetic.",
            risk_level=RiskLevel.HIGH,
            risk_description="Synthetic.",
            recommended_controls=["AC-2"],
            remediation_priority=2,
            reasoning_trace=ReasoningTrace(claims=[TraceClaim(claim="Synthetic.", confidence=0.9)]),
        )
        return gap_report_to_oscal_ar(report, risk_statements_with_traces=[statement])
    if kind == "poam":
        report.gaps[0].poam_milestones = [Milestone(target_date="2027-06-30", description="Synthetic")]
        return gap_report_to_oscal_poam(report)
    mapping = ControlThreatMapping(control_id="AC-2", threat_id="T1078", threat_framework="mitre-attack")
    return traceability_matrix_to_oscal_profile(
        TraceabilityMatrix(
            title="Example matrix", catalog_href="catalog.json", framework_id="nist-800-53-rev5", mappings=[mapping]
        )
    )


@pytest.mark.parametrize("kind", ["finding", "vendor", "reasoning-trace", "poam", "traceability"])
def test_embedded_content_that_was_removed_fails(tmp_path: Path, kind: str) -> None:
    """The stored digest points into the document, so this is not evidence that is only linked."""
    document = _exported(kind)
    path = tmp_path / "document.json"
    path.write_text(json.dumps(document), encoding="utf-8")
    assert verify_ar_file(path).status == "verified"

    (model,) = document.values()
    del model["back-matter"]["resources"][0]["base64"]
    path.write_text(json.dumps(document), encoding="utf-8")
    report = verify_ar_file(path)
    assert [check.valid for check in report.digest_checks].count(False) == 1
    assert (report.status, report.skipped_checks) == ("failed", [])


@pytest.mark.parametrize(
    "resource",
    [
        {"uuid": LINK_UUID, "title": "Citation", "rlinks": [{"href": "https://example.com/policy.html"}]},
        {"uuid": LINK_UUID, "title": "Blind spot", "props": []},
        "not a resource",
    ],
)
def test_a_resource_without_a_stored_digest_calls_for_no_check(tmp_path: Path, resource: Any) -> None:
    assert verify_ar_file(_document(tmp_path, links=(resource,))).skipped_checks == []


@pytest.mark.parametrize("decoy", [{"back-matter": {"resources": []}}, {"back-matter": None}])
def test_the_evidence_of_the_model_is_checked_whatever_stands_before_it(tmp_path: Path, decoy: dict[str, Any]) -> None:
    path = _document(tmp_path, tampered=True)
    path.write_text(json.dumps({"notes": decoy, **json.loads(path.read_text(encoding="utf-8"))}), encoding="utf-8")
    assert verify_ar_file(path).status == "failed"


def _model(folder: Path, *, tampered: bool) -> dict[str, Any]:
    document = json.loads(_document(folder, tampered=tampered).read_text(encoding="utf-8"))
    model: dict[str, Any] = document["assessment-results"]
    return model


@pytest.mark.parametrize("tampered", [False, True], ids=["intact", "rewritten"])
@pytest.mark.parametrize("second", ["profile", "assessment-results"])
def test_a_document_with_two_models_is_refused(tmp_path: Path, second: str, tampered: bool) -> None:
    """JSON readers keep one of two equal names, so the verdict would hold for one of the two only."""
    intact = json.dumps(_model(tmp_path, tampered=False))
    other = json.dumps(_model(tmp_path, tampered=tampered))
    path = tmp_path / "ar.json"
    # The model with the name that a reader drops comes first.
    path.write_text(f'{{"{second}": {other}, "assessment-results": {intact}}}', encoding="utf-8")
    report = verify_ar_file(path)
    assert (report.status, report.overall_valid) == ("not_verified", False)
    assert report.errors == [
        f"Not an OSCAL document: more than one OSCAL model at the top level ({second}, assessment-results)"
    ]
    assert report.digest_checks == []


@pytest.mark.parametrize(
    ("name", "shown"),
    [("notes", "notes"), ("Assessment-Results", "Assessment-Results"), ("", ""), (HALF_A_PAIR, "?")],
    ids=["any-name", "model-in-other-letters", "empty", "half-a-surrogate-pair"],
)
@pytest.mark.parametrize("first", [True, False], ids=["before-the-model", "after-the-model"])
def test_an_object_beside_the_model_is_listed_as_skipped(tmp_path: Path, name: str, shown: str, first: bool) -> None:
    """OSCAL has no such object, but another reader may take it for the model. Go ignores the case of a name."""
    beside = {name: _model(tmp_path, tampered=True)}
    path = _document(tmp_path)
    document = json.loads(path.read_text(encoding="utf-8"))
    path.write_text(json.dumps({**beside, **document} if first else {**document, **beside}), encoding="utf-8")
    report = verify_ar_file(path)
    (skipped,) = report.skipped_checks
    assert (skipped.check, skipped.resource_uuid, skipped.title) == ("digest", "", shown)
    assert "no OSCAL model" in skipped.reason
    assert [check.valid for check in report.digest_checks] == [True]
    assert (report.status, report.errors) == ("verified", [])


@pytest.mark.parametrize(
    ("name", "other"),
    [("state", "satisfied"), ("back-matter", {"resources": []})],
    ids=["state-of-a-finding", "evidence"],
)
def test_a_name_that_occurs_twice_in_an_object_is_refused(tmp_path: Path, name: str, other: Any) -> None:
    """Parsing drops the first of the two values, so the digests and the signature fit whatever it says."""
    ar, pub = _signed_ar(tmp_path)
    genuine = _document(tmp_path).read_text(encoding="utf-8")
    ar.write_text(genuine, encoding="utf-8")
    keysign.sign_oscal_file(ar, key_path=tmp_path / "k.key")
    assert verify_ar_file(ar, verify_key_path=pub).status == "verified"

    changed = genuine.replace(f'"{name}":', f'"{name}": {json.dumps(other)}, "{name}":')
    assert changed != genuine
    assert json.loads(changed) == json.loads(genuine)
    ar.write_text(changed, encoding="utf-8")
    report = verify_ar_file(ar, verify_key_path=pub)
    assert (report.status, report.overall_valid) == ("not_verified", False)
    (error,) = report.errors
    assert error.startswith(f"Repeated name in an object: '{name}'")
    assert (report.digest_checks, report.dsse_signature_valid) == ([], None)


@pytest.mark.parametrize("name", [HALF_A_PAIR, ""], ids=["half-a-surrogate-pair", "empty"])
def test_any_repeated_name_is_refused_with_an_error_that_can_be_encoded(tmp_path: Path, name: str) -> None:
    path = _document(tmp_path)
    twice = f"{json.dumps(name)}: 1, {json.dumps(name)}: 2, "
    path.write_text("{" + twice + path.read_text(encoding="utf-8")[1:], encoding="utf-8")
    report = verify_ar_file(path)
    assert report.status == "not_verified"
    (error,) = report.errors
    assert error.encode("utf-8").startswith(b"Repeated name in an object: ")


def test_the_digests_of_every_model_are_checked(tmp_path: Path) -> None:
    """verify_digests takes a parsed document, which nobody may have asked for its root before."""
    document = {
        "assessment-results": _model(tmp_path, tampered=False),
        "profile": _model(tmp_path, tampered=True),
    }
    assert sorted(check.valid for check in verify_digests(document)) == [False, True]


@pytest.mark.parametrize(
    "resource",
    [
        _link(title=HALF_A_PAIR),
        _link(uuid=HALF_A_PAIR),
        _link(title=HALF_A_PAIR, base64={"value": "e30="}),
        _link(uuid=HALF_A_PAIR, base64={"value": "e30="}),
        _link(base64={"value": "e30="}, rlinks=[{"hashes": [{"algorithm": "SHA-256", "value": HALF_A_PAIR}]}]),
        _link(base64={"value": None}, rlinks=[{"hashes": [{"algorithm": "SHA-256", "value": HALF_A_PAIR}]}]),
        _link(
            base64={"value": "e30="},
            props=[{"name": "evidence-digest", "ns": "https://evidentia.dev/oscal", "value": HALF_A_PAIR}],
        ),
    ],
    ids=["link-title", "link-uuid", "title", "uuid", "digest", "digest-of-damaged-content", "repeated-digest"],
)
def test_the_report_can_always_be_encoded(tmp_path: Path, resource: dict[str, Any]) -> None:
    """JSON can hold half of a surrogate pair. An API that returned it would fail on its own answer."""
    report = verify_ar_file(_document(tmp_path, links=(resource,)))
    texts = [
        text
        for entry in [*report.digest_checks, *report.skipped_checks]
        for text in asdict(entry).values()
        if isinstance(text, str)
    ]
    assert "?" in texts
    "".join(texts).encode("utf-8")


# ── input that cannot be verified ────────────────────────────────────────


@pytest.mark.parametrize(
    ("content", "message"),
    [
        (None, "AR file not found"),
        (b"{not json", "Malformed JSON"),
        (b"", "Malformed JSON"),
        (b'{"assessment-results": {"title": "\xff"}}', "Cannot read"),
        (b"[" * 200_000, "Cannot read"),
        (b'{"assessment-results": {"remarks": ' + b"7" * 5_000 + b"}}", "Cannot read"),
        (b"{}", "Not an OSCAL document"),
        (b"[]", "Not an OSCAL document"),
        (b'"assessment-results"', "Not an OSCAL document"),
        (b'{"openapi": "3.1.0", "info": {}}', "Not an OSCAL document"),
        (b'{"assessment-results": []}', "Not an OSCAL document"),
    ],
    ids=[
        "missing",
        "not-json",
        "empty",
        "not-utf8",
        "nested",
        "long-number",
        "no-model",
        "list",
        "string",
        "other-json",
        "no-body",
    ],
)
def test_input_that_is_not_an_oscal_document_is_an_error(tmp_path: Path, content: bytes | None, message: str) -> None:
    path = tmp_path / "ar.json"
    if content is not None:
        path.write_bytes(content)
    report = verify_ar_file(path)
    assert report.status == "not_verified"
    assert report.overall_valid is False
    assert len(report.errors) == 1
    assert report.errors[0].startswith(message)


def test_a_file_the_system_refuses_to_open_is_an_error(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    path = _document(tmp_path)

    def refuse(*args: Any, **kwargs: Any) -> Any:
        raise PermissionError(13, "Permission denied")

    for method in ("read_bytes", "read_text"):
        monkeypatch.setattr(Path, method, refuse)
    report = verify_ar_file(path)
    assert report.status == "not_verified"
    assert report.errors[0].startswith("Cannot read")


@pytest.mark.parametrize(
    "model",
    [
        "assessment-plan",
        "assessment-results",
        "catalog",
        "component-definition",
        "mapping-collection",
        "plan-of-action-and-milestones",
        "profile",
        "system-security-plan",
    ],
)
def test_every_oscal_model_is_accepted(tmp_path: Path, model: str) -> None:
    path = tmp_path / "document.json"
    path.write_text(json.dumps({"$schema": "https://example.com/schema.json", model: {"uuid": "u1"}}), encoding="utf-8")
    report = verify_ar_file(path)
    assert (report.errors, report.status) == ([], "not_verified")
    assert report.skipped_checks == []


# ── signatures: failed, skipped, or not able to run ──────────────────────


def test_a_signature_by_another_key_fails_and_says_why(tmp_path: Path) -> None:
    ar, _ = _signed_ar(tmp_path)
    other = tmp_path / "other"
    other.mkdir()
    _, another_key = _signed_ar(other)
    report = verify_ar_file(ar, verify_key_path=another_key)
    assert (report.dsse_signature_valid, report.status) == (False, "failed")
    assert report.errors[0].startswith("DSSE verification failed: ")
    assert report.skipped_checks == []


def test_an_invalid_sigstore_signature_fails_and_says_why(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    path = _document(tmp_path)
    _bundle(path)
    result = SigstoreVerifyResult(valid=False, details="signature mismatch")
    monkeypatch.setattr(sigstore_module, "verify_file", lambda *a, **k: result)
    report = verify_ar_file(path)
    assert report.status == "failed"
    assert report.errors == ["Sigstore verification failed: signature mismatch"]


def test_an_invalid_gpg_signature_fails_and_says_why(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    path = _document(tmp_path)
    path.with_suffix(".json.asc").write_text("not a signature", encoding="utf-8")
    result = signing.VerifyResult(valid=False, stderr="gpg: Signature made today\ngpg: BAD signature")
    monkeypatch.setattr(signing, "verify_file", lambda *a, **k: result)
    report = verify_ar_file(path)
    assert (report.signature_valid, report.status) == (False, "failed")
    assert report.errors == ["GPG signature verification failed: gpg: Signature made today gpg: BAD signature"]


def test_an_envelope_without_a_key_still_fails(tmp_path: Path) -> None:
    """No trusted key confirms the signature, so the document is refused, not skipped."""
    ar, _ = _signed_ar(tmp_path)
    report = verify_ar_file(ar)
    assert report.status == "failed"
    assert report.skipped_checks == []


def test_a_required_signature_that_is_missing_fails(tmp_path: Path) -> None:
    assert verify_ar_file(_document(tmp_path), require_signature=True).status == "failed"


@pytest.mark.parametrize("evidence", [True, False])
@pytest.mark.parametrize("reason", ["offline", "turned-off"])
def test_a_sigstore_check_that_was_left_out_is_skipped(tmp_path: Path, evidence: bool, reason: str) -> None:
    path = _document(tmp_path, evidence=evidence)
    _bundle(path)
    if reason == "offline":
        with offline_mode():
            report = verify_ar_file(path)
    else:
        report = verify_ar_file(path, check_sigstore=False)
    assert _skipped(report) == ["sigstore"]
    assert ("offline" if reason == "offline" else "turned off") in report.skipped_checks[0].reason
    assert report.sigstore_signature_valid is None
    assert (report.errors, report.warnings) == ([], [])
    assert report.status == ("verified" if evidence else "not_verified")


def test_offline_wins_over_a_missing_sigstore_library(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """An air-gapped host rarely installs the library, and installing it would not help there."""
    path = _document(tmp_path)
    _bundle(path)
    monkeypatch.setattr(sigstore_module, "sigstore_available", lambda: False)
    with offline_mode():
        report = verify_ar_file(path)
    assert (report.errors, _skipped(report), report.status) == ([], ["sigstore"], "verified")


def test_offline_without_a_bundle_lists_nothing(tmp_path: Path) -> None:
    with offline_mode():
        assert verify_ar_file(_document(tmp_path)).skipped_checks == []


def _sigstore_raises(monkeypatch: pytest.MonkeyPatch, error: Exception) -> None:
    def refuse(*args: Any, **kwargs: Any) -> SigstoreVerifyResult:
        raise error

    monkeypatch.setattr(sigstore_module, "verify_file", refuse)


@pytest.mark.parametrize(
    "error", [SigstoreNotAvailableError("not installed"), SigstoreVerifyError("the trust root is unreachable")]
)
def test_a_sigstore_check_that_could_not_run_is_an_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, error: Exception
) -> None:
    path = _document(tmp_path)
    _bundle(path)
    _sigstore_raises(monkeypatch, error)
    report = verify_ar_file(path)
    assert (report.sigstore_signature_valid, report.overall_valid) == (False, False)
    assert str(error) in report.errors[0]
    assert _skipped(report) == ["sigstore"]
    assert report.status == "not_verified"


def test_a_gpg_check_that_could_not_run_is_an_error(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    path = _document(tmp_path)
    path.with_suffix(".json.asc").write_text("a signature", encoding="utf-8")
    monkeypatch.setattr(signing, "gpg_available", lambda: False)
    report = verify_ar_file(path)
    assert (report.signature_valid, report.overall_valid) == (False, False)
    assert _skipped(report) == ["gpg"]
    assert (len(report.errors), report.status) == (1, "not_verified")


def test_a_failed_check_decides_even_when_another_could_not_run(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = _document(tmp_path, tampered=True)
    path.with_suffix(".json.asc").write_text("a signature", encoding="utf-8")
    monkeypatch.setattr(signing, "gpg_available", lambda: False)
    report = verify_ar_file(path)
    assert report.errors
    assert report.status == "failed"


def test_a_key_that_cannot_be_loaded_is_an_error(tmp_path: Path) -> None:
    ar, _ = _signed_ar(tmp_path)
    broken = tmp_path / "broken.pub"
    broken.write_text("not a key", encoding="utf-8")
    report = verify_ar_file(ar, verify_key_path=broken)
    assert (report.dsse_signature_valid, report.overall_valid) == (False, False)
    assert (_skipped(report), report.status) == (["dsse"], "not_verified")


@pytest.mark.parametrize("sigstore", ["offline", "broken"])
def test_the_envelope_is_checked_whatever_happened_to_sigstore(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, sigstore: str
) -> None:
    ar, pub = _signed_ar(tmp_path)
    _bundle(ar)
    if sigstore == "offline":
        with offline_mode():
            report = verify_ar_file(ar, verify_key_path=pub, require_signature=True)
    else:
        _sigstore_raises(monkeypatch, SigstoreVerifyError("the trust root is unreachable"))
        report = verify_ar_file(ar, verify_key_path=pub, require_signature=True)
    assert report.dsse_signature_valid is True
    assert _skipped(report) == ["sigstore"]
    assert report.status == ("verified" if sigstore == "offline" else "not_verified")


@pytest.mark.parametrize("reason", ["offline", "turned-off"])
def test_a_required_signature_that_was_only_skipped_fails(tmp_path: Path, reason: str) -> None:
    """The message must not claim that the bundle beside the document is missing."""
    path = _document(tmp_path)
    _bundle(path)
    if reason == "offline":
        with offline_mode():
            report = verify_ar_file(path, require_signature=True)
    else:
        report = verify_ar_file(path, require_signature=True, check_sigstore=False)
    assert (report.status, report.overall_valid) == ("failed", False)
    assert report.errors == ["Signature required but the only signature found was not checked"]
    assert report.sigstore_signature_valid is None
    assert _skipped(report) == ["sigstore"]


@pytest.mark.parametrize(
    ("request_", "check"),
    [
        ({"verify_key_path": "signer.pub"}, "dsse"),
        (
            {"expected_sigstore_identity": "ci@example.com", "expected_sigstore_issuer": "https://example.com"},
            "sigstore",
        ),
    ],
    ids=["key-without-envelope", "signer-without-bundle"],
)
def test_a_signature_that_was_asked_for_and_not_found_is_listed(
    tmp_path: Path, request_: dict[str, str], check: str
) -> None:
    """A caller who names a signer must see that nothing was compared with it."""
    report = verify_ar_file(_document(tmp_path), **request_)  # type: ignore[arg-type]
    assert (_skipped(report), report.status) == ([check], "verified")


def test_the_reason_of_a_skipped_check_never_carries_a_path_or_library_text(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The REST API returns the reasons unchanged, so they must be fixed sentences."""
    path = _document(tmp_path, links=(_link(),))
    _bundle(path)
    path.with_suffix(".json.asc").write_text("a signature", encoding="utf-8")
    monkeypatch.setattr(signing, "gpg_available", lambda: False)
    _sigstore_raises(monkeypatch, SigstoreVerifyError("library text"))
    report = verify_ar_file(path, verify_key_path=tmp_path / "signer.pub")
    assert sorted(_skipped(report)) == ["digest", "dsse", "gpg", "sigstore"]
    for skipped in report.skipped_checks:
        assert "library text" not in skipped.reason
        assert str(tmp_path) not in skipped.reason
        assert path.name not in skipped.reason
