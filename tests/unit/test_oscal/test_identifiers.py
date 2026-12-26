"""Identifiers written on evidentia.dev and read on both domains.

Evidentia names its OSCAL properties and its signing predicate with URIs on a
domain it does not own. This release still writes those URIs. It reads the same
paths on evidentiagrc.com as well, so that a later release can switch what it
writes without locking out the verifiers people already run.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from evidentia_core import oscal
from evidentia_core.models.common import Severity
from evidentia_core.models.finding import SecurityFinding
from evidentia_core.models.gap import (
    ControlGap,
    GapAnalysisReport,
    GapSeverity,
    ImplementationEffort,
    Milestone,
)
from evidentia_core.models.tprm import CriticalityTier, Vendor, VendorType
from evidentia_core.models.traceability import ControlThreatMapping, TraceabilityMatrix
from evidentia_core.oscal import (
    dsse,
    exporter,
    identifiers,
    keysign,
    poam_exporter,
    traceability_exporter,
    verify,
)

OLD_OSCAL_NS = "https://evidentia.dev/oscal"
OLD_TRACEABILITY_NS = "https://evidentia.dev/ns/oscal/traceability"
OLD_PREDICATE_TYPE = "https://evidentia.dev/attestations/oscal-signing/v1"
NEW_OSCAL_NS = "https://evidentiagrc.com/oscal"
NEW_PREDICATE_TYPE = "https://evidentiagrc.com/attestations/oscal-signing/v1"


def _values_of(document: object, key: str) -> list[object]:
    """Every value stored under ``key`` at any depth of a JSON document."""
    if isinstance(document, dict):
        own = [document[key]] if key in document else []
        return own + [value for child in document.values() for value in _values_of(child, key)]
    if isinstance(document, list):
        return [value for child in document for value in _values_of(child, key)]
    return []


def _report() -> GapAnalysisReport:
    gap = ControlGap(
        framework="nist-800-53-rev5",
        control_id="AC-2",
        control_title="Account Management",
        control_description="Manage system accounts.",
        gap_severity=GapSeverity.HIGH,
        implementation_status="missing",
        gap_description="No automated lifecycle.",
        remediation_guidance="Automate the account lifecycle.",
        implementation_effort=ImplementationEffort.MEDIUM,
        poam_milestones=[Milestone(target_date="2027-06-30", description="Automate offboarding")],
    )
    return GapAnalysisReport(
        organization="Example Org",
        frameworks_analyzed=["nist-800-53-rev5"],
        total_controls_required=10,
        total_controls_in_inventory=9,
        total_gaps=1,
        critical_gaps=0,
        high_gaps=1,
        medium_gaps=0,
        low_gaps=0,
        coverage_percentage=90.0,
        gaps=[gap],
    )


def _assessment_results() -> dict[str, Any]:
    finding = SecurityFinding(
        title="Public bucket",
        description="The bucket allows public reads.",
        severity=Severity.HIGH,
        source_system="example-scanner",
        source_finding_id="bucket-1",
        control_ids=["AC-2"],
    )
    vendor = Vendor(
        name="Example Vendor",
        type=VendorType.SAAS,
        criticality_tier=CriticalityTier.HIGH,
        relationship_owner="owner@example.com",
        region="us-east-1",
        contract_start_date="2026-01-01",
    )
    return exporter.gap_report_to_oscal_ar(
        _report(),
        findings=[finding],
        blind_spots=[{"id": "example", "title": "Not covered", "description": "Not analyzed."}],
        vendor_inventory=[vendor],
    )


def _traceability_profile() -> dict[str, Any]:
    return traceability_exporter.traceability_matrix_to_oscal_profile(
        TraceabilityMatrix(
            title="Example matrix",
            catalog_href="catalog.json",
            framework_id="nist-800-53-rev5",
            mappings=[
                ControlThreatMapping(
                    control_id="AC-2",
                    threat_id="T1078",
                    threat_framework="mitre-attack",
                    threat_name="Valid Accounts",
                )
            ],
        )
    )


def _throwaway_key_pair(folder: Path) -> tuple[Path, Path]:
    """Write a key pair that lives as long as the test does."""
    key = Ed25519PrivateKey.generate()
    private_path = folder / "throwaway"
    private_path.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    public_path = folder / "signer.pub"
    public_path.write_bytes(
        key.public_key().public_bytes(
            serialization.Encoding.PEM,
            serialization.PublicFormat.SubjectPublicKeyInfo,
        )
    )
    return private_path, public_path


class TestThePairs:
    @pytest.mark.parametrize(
        ("pair", "emitted", "also_accepted"),
        [
            (
                identifiers.OSCAL_PROPERTY_NS,
                "https://evidentia.dev/oscal",
                "https://evidentiagrc.com/oscal",
            ),
            (
                identifiers.TRACEABILITY_PROPERTY_NS,
                "https://evidentia.dev/ns/oscal/traceability",
                "https://evidentiagrc.com/ns/oscal/traceability",
            ),
            (
                identifiers.SIGNING_PREDICATE_TYPE,
                "https://evidentia.dev/attestations/oscal-signing/v1",
                "https://evidentiagrc.com/attestations/oscal-signing/v1",
            ),
        ],
    )
    def test_values(self, pair: identifiers.IdentifierPair, emitted: str, also_accepted: str) -> None:
        assert pair.emitted == emitted
        assert pair.also_accepted == also_accepted
        # Exactly these two, compared as whole strings.
        assert tuple(pair) == (emitted, also_accepted)
        assert emitted in pair
        assert also_accepted in pair
        assert "https://evidentiagrc.com" not in pair
        assert f"{also_accepted}/" not in pair

    def test_the_old_constant_stays_importable(self) -> None:
        assert oscal.EVIDENTIA_OSCAL_NS == OLD_OSCAL_NS
        assert exporter.EVIDENTIA_OSCAL_NS == OLD_OSCAL_NS
        assert poam_exporter.EVIDENTIA_OSCAL_NS == OLD_OSCAL_NS


class TestWritersStillEmitTheOldValues:
    """Switching what is written before verifiers can read it would break them."""

    def test_assessment_results(self) -> None:
        namespaces = _values_of(_assessment_results(), "ns")
        assert namespaces
        assert set(namespaces) == {OLD_OSCAL_NS}

    def test_poam(self) -> None:
        namespaces = _values_of(poam_exporter.gap_report_to_oscal_poam(_report()), "ns")
        assert namespaces
        assert set(namespaces) == {OLD_OSCAL_NS}

    def test_traceability_profile(self) -> None:
        namespaces = _values_of(_traceability_profile(), "ns")
        assert namespaces
        assert set(namespaces) == {OLD_TRACEABILITY_NS}

    def test_signing_predicate(self, tmp_path: Path) -> None:
        document = tmp_path / "report.oscal-ar.json"
        document.write_text(json.dumps(_assessment_results()), encoding="utf-8")
        private_key, _ = _throwaway_key_pair(tmp_path)
        envelope = dsse.parse_envelope(
            keysign.sign_oscal_file(document, key_path=private_key).read_text(encoding="utf-8")
        )
        statement = json.loads(dsse.decode_b64(envelope.payload_b64))
        assert statement["predicateType"] == OLD_PREDICATE_TYPE


class TestADocumentWrittenWithTheNewIdentifiers:
    """A later release will write these values. This release has to read them."""

    def test_it_verifies(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        document = tmp_path / "report.oscal-ar.json"
        private_key, public_key = _throwaway_key_pair(tmp_path)
        with monkeypatch.context() as later_release:
            later_release.setattr(exporter, "EVIDENTIA_OSCAL_NS", NEW_OSCAL_NS)
            later_release.setattr(keysign, "_PREDICATE_TYPE", NEW_PREDICATE_TYPE)
            document.write_text(json.dumps(_assessment_results()), encoding="utf-8")
            envelope_path = keysign.sign_oscal_file(document, key_path=private_key)

        assert set(_values_of(json.loads(document.read_text(encoding="utf-8")), "ns")) == {NEW_OSCAL_NS}
        envelope = dsse.parse_envelope(envelope_path.read_text(encoding="utf-8"))
        assert json.loads(dsse.decode_b64(envelope.payload_b64))["predicateType"] == NEW_PREDICATE_TYPE

        report = verify.verify_ar_file(document, require_signature=True, verify_key_path=public_key)
        assert report.errors == []
        assert report.dsse_signature_valid is True
        assert report.digest_checks
        assert report.overall_valid is True
