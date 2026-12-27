"""Tests for the Control↔Threat Traceability Matrix OSCAL profile emitter.

Per the 2026-06-17 representation decision, the matrix is emitted as an OSCAL
*profile* (imports a control catalog; adds one OSCAL ``add`` per mapping —
props on the addition + a bare ``link rel="mitigates"``; threats in
integrity-hashed back-matter resources). These tests pin the profile shape,
schema-conformance through trestle, and the tamper-evident reproducibility
guarantee.
"""

from __future__ import annotations

import base64
import hashlib
import importlib.util
import json
from pathlib import Path
from types import ModuleType

import pytest
from evidentia_core.models.traceability import (
    ControlThreatMapping,
    TraceabilityMatrix,
)
from evidentia_core.oscal import identifiers
from evidentia_core.oscal.traceability_exporter import (
    traceability_matrix_to_oscal_profile,
)
from evidentia_core.oscal.verify import verify_ar_file
from pydantic import ValidationError


def _sample_matrix() -> TraceabilityMatrix:
    return TraceabilityMatrix(
        title="Control-to-Threat Traceability: Demo",
        catalog_href="nist-800-53-rev5-moderate.json",
        framework_id="nist-800-53-rev5-moderate",
        crosswalk_source="self-attested",
        mappings=[
            ControlThreatMapping(
                control_id="AC-2",
                threat_id="T1078",
                threat_framework="mitre-attack",
                threat_name="Valid Accounts",
                relationship="mitigates",
                coverage="partial",
            ),
            ControlThreatMapping(
                control_id="AC-2",
                threat_id="T1098",
                threat_framework="mitre-attack",
                threat_name="Account Manipulation",
            ),
            ControlThreatMapping(
                control_id="SI-2",
                threat_id="CWE-79",
                threat_framework="cwe",
                threat_name="Cross-site Scripting",
                relationship="mitigates",
            ),
        ],
    )


class TestTraceabilityModel:
    def test_control_ids_are_unique_and_order_preserving(self) -> None:
        assert _sample_matrix().control_ids == ["AC-2", "SI-2"]

    def test_conflicting_threat_names_are_rejected(self) -> None:
        # The same (framework, threat_id) with two different names would emit an
        # internally-inconsistent profile (link text vs first-occurrence resource).
        with pytest.raises(ValidationError):
            TraceabilityMatrix(
                title="x",
                catalog_href="cat.json",
                framework_id="f",
                mappings=[
                    ControlThreatMapping(
                        control_id="AC-2",
                        threat_id="T1078",
                        threat_framework="mitre-attack",
                        threat_name="Valid Accounts",
                    ),
                    ControlThreatMapping(
                        control_id="AC-3",
                        threat_id="T1078",
                        threat_framework="mitre-attack",
                        threat_name="A Different Name",
                    ),
                ],
            )


class TestTraceabilityProfileEmitter:
    def test_emits_a_valid_oscal_profile_shape(self) -> None:
        prof = traceability_matrix_to_oscal_profile(_sample_matrix())["profile"]
        assert prof["uuid"]
        assert prof["metadata"]["oscal-version"]
        assert prof["metadata"]["title"] == "Control-to-Threat Traceability: Demo"
        assert prof["imports"][0]["href"] == "nist-800-53-rev5-moderate.json"
        alters = prof["modify"]["alters"]
        assert {a["control-id"] for a in alters} == {"ac-2", "si-2"}

    def test_each_mapping_becomes_an_addition_with_a_bare_link(self) -> None:
        prof = traceability_matrix_to_oscal_profile(_sample_matrix())["profile"]
        ac2 = next(a for a in prof["modify"]["alters"] if a["control-id"] == "ac-2")
        adds = ac2["adds"]
        assert len(adds) == 2  # AC-2 maps two threats -> one addition each
        # OSCAL flag set for `link` (no `props` — that field is schema-invalid
        # on a link; props belong on the addition). Regression guard for C1.
        link_flags = {"href", "rel", "media-type", "resource-fragment", "text"}
        for add in adds:
            link = add["links"][0]
            assert "props" not in link
            assert set(link) <= link_flags
            assert link["rel"] == "mitigates"
            names = {p["name"]: p["value"] for p in add["props"]}
            assert names["threat-id"] in {"T1078", "T1098"}
            assert names["coverage"] in {"partial", "full"}
            assert names["mapping-id"].startswith("urn:uuid:")
            assert names["crosswalk-source"] == "self-attested"

    def test_profile_round_trips_through_trestle(self) -> None:
        """The emitted profile is schema-valid OSCAL per trestle (the OSCAL-Compass
        reference impl, ``Extra.forbid`` on every model). This catches stray fields
        NIST's JSON Schema misses — e.g. props-on-link (F-V1011-C1). Mirrors the AR
        exporter's ``test_ar_round_trips_through_trestle``."""
        trestle_profile = pytest.importorskip("trestle.oscal.profile")
        doc = traceability_matrix_to_oscal_profile(_sample_matrix())
        parsed = trestle_profile.Model.parse_obj(doc)
        assert parsed.profile.uuid == doc["profile"]["uuid"]
        alters = parsed.profile.modify.alters
        assert {a.control_id for a in alters} == {"ac-2", "si-2"}
        # AC-2's two mappings survive as two additions, each with one link.
        ac2 = next(a for a in alters if a.control_id == "ac-2")
        assert len(ac2.adds) == 2
        assert all(len(add.links) == 1 for add in ac2.adds)

    def test_back_matter_threats_are_integrity_hashed(self) -> None:
        prof = traceability_matrix_to_oscal_profile(_sample_matrix())["profile"]
        resources = prof["back-matter"]["resources"]
        assert len(resources) == 3  # three unique threats
        for r in resources:
            h = r["rlinks"][0]["hashes"][0]
            assert h["algorithm"] == "SHA-256"
            decoded = base64.b64decode(r["base64"]["value"])
            assert h["value"] == hashlib.sha256(decoded).hexdigest()

    def test_threat_resources_are_reproducible(self) -> None:
        # Re-emitting the same matrix yields byte-identical back-matter
        # resources (deterministic uuid5 + content hashes) — the tamper-evident
        # reproducibility guarantee. (The profile uuid + last-modified vary.)
        a = traceability_matrix_to_oscal_profile(_sample_matrix())
        b = traceability_matrix_to_oscal_profile(_sample_matrix())
        ka = sorted(a["profile"]["back-matter"]["resources"], key=lambda r: r["uuid"])
        kb = sorted(b["profile"]["back-matter"]["resources"], key=lambda r: r["uuid"])
        assert ka == kb


#: What the published releases derive for ``_sample_matrix``.
_KNOWN_THREAT_UUIDS = {
    "Valid Accounts": "d844570b-d3cc-529c-8a9a-c0eb55b71c76",
    "Account Manipulation": "fa28063f-53bf-554e-838a-528059bcd916",
    "Cross-site Scripting": "b7800334-56a5-53a9-aeb0-d383a0cdd292",
}
_KNOWN_MAPPING_IDS = {
    ("ac-2", "T1078"): "urn:uuid:a5bdfced-3b8c-52f1-9d9f-990bd9624479",
    ("ac-2", "T1098"): "urn:uuid:d131697a-8a3a-557c-8320-d8654a0834d3",
    ("si-2", "CWE-79"): "urn:uuid:17ac40f1-1bc2-5f28-b3c4-923cd4e01b84",
}


def _derived_ids(module: ModuleType) -> tuple[dict[str, str], dict[tuple[str, str], str], set[str]]:
    """Threat UUIDs, mapping ids and property namespaces that ``module`` emits."""
    profile = module.traceability_matrix_to_oscal_profile(_sample_matrix())["profile"]
    resources = profile["back-matter"]["resources"]
    namespaces = {p["ns"] for p in profile["metadata"]["props"]} | {p["ns"] for r in resources for p in r["props"]}
    mappings = {}
    for alter in profile["modify"]["alters"]:
        for add in alter["adds"]:
            values = {p["name"]: p["value"] for p in add["props"]}
            mappings[(alter["control-id"], values["threat-id"])] = values["mapping-id"]
            namespaces |= {p["ns"] for p in add["props"]}
    return {r["title"]: r["uuid"] for r in resources}, mappings, namespaces


class TestDerivedUuidsArePinned:
    """Signed profiles refer to these UUIDs, so they may not change."""

    def test_known_values(self) -> None:
        from evidentia_core.oscal import traceability_exporter

        threats, mappings, _ = _derived_ids(traceability_exporter)
        assert threats == _KNOWN_THREAT_UUIDS
        assert mappings == _KNOWN_MAPPING_IDS

    def test_moving_the_namespace_does_not_move_them(self, monkeypatch: pytest.MonkeyPatch) -> None:
        # Execute a second copy of the exporter with the pair swapped, which is
        # the change a later release makes. The imported module stays untouched.
        pair = identifiers.TRACEABILITY_PROPERTY_NS
        swapped = identifiers.IdentifierPair(emitted=pair.also_accepted, also_accepted=pair.emitted)
        monkeypatch.setattr(identifiers, "TRACEABILITY_PROPERTY_NS", swapped)
        spec = importlib.util.find_spec("evidentia_core.oscal.traceability_exporter")
        assert spec is not None and spec.loader is not None
        moved = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(moved)

        threats, mappings, namespaces = _derived_ids(moved)
        assert namespaces == {"https://evidentiagrc.com/ns/oscal/traceability"}
        assert threats == _KNOWN_THREAT_UUIDS
        assert mappings == _KNOWN_MAPPING_IDS


class TestTraceabilityProfileVerifies:
    """The emitted profile round-trips through the EXISTING `oscal verify`
    (its back-matter digests are checked + tampering is detected) — the reuse
    the labcoat called for, now that verify_digests is model-generic."""

    def test_emitted_profile_digests_verify(self, tmp_path: Path) -> None:
        doc = traceability_matrix_to_oscal_profile(_sample_matrix())
        path = tmp_path / "traceability.profile.json"
        path.write_text(json.dumps(doc), encoding="utf-8")

        report = verify_ar_file(path)
        # The threat resources WERE checked (not skipped as "no back-matter").
        assert report.digest_checks
        assert report.digests_valid
        assert all(c.valid for c in report.digest_checks)

    def test_tampered_back_matter_is_detected(self, tmp_path: Path) -> None:
        doc = traceability_matrix_to_oscal_profile(_sample_matrix())
        # Flip a resource's embedded payload WITHOUT updating its stored hash.
        doc["profile"]["back-matter"]["resources"][0]["base64"]["value"] = base64.b64encode(
            b'{"tampered":true}'
        ).decode("ascii")
        path = tmp_path / "tampered.profile.json"
        path.write_text(json.dumps(doc), encoding="utf-8")

        report = verify_ar_file(path)
        assert not report.digests_valid
