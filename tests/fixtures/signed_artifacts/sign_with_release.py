"""Let a published release export and sign one synthetic document.

Run this in an environment that holds the release from the package index, not in
the one of this repository. The README next to this file has the command.

The signing key is made here, used here and gone when the process ends. A release
reads its key from a file, so this script puts the key object where the release
would load that file. The document, the statement, the encoding and the signature
are the work of the release.
"""

from __future__ import annotations

import argparse
import os
from importlib.metadata import distribution
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from evidentia_core.gap_analyzer.reporter import export_report
from evidentia_core.models.finding import SecurityFinding
from evidentia_core.models.gap import ControlGap, GapAnalysisReport
from evidentia_core.oscal import keysign


def _report() -> GapAnalysisReport:
    gap = ControlGap.model_validate(
        {
            "framework": "nist-800-53-rev5",
            "control_id": "AC-2",
            "control_title": "Account Management",
            "control_description": "Manage system accounts.",
            "gap_severity": "high",
            "implementation_status": "missing",
            "gap_description": "Synthetic gap.",
            "remediation_guidance": "Synthetic guidance.",
            "implementation_effort": "medium",
        }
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


def _finding() -> SecurityFinding:
    return SecurityFinding.model_validate(
        {
            "title": "Synthetic finding",
            "description": "An example account has no owner.",
            "severity": "high",
            "source_system": "example-scanner",
            "source_finding_id": "account-1",
            "control_mappings": [{"framework": "nist-800-53-rev5", "control_id": "AC-2"}],
            "collection_context": {
                "collector_id": "example-scanner",
                "collector_version": "1.0.0",
                "run_id": "example-run",
                "credential_identity": "example-reader",
                "source_system_id": "example-system",
            },
        }
    )


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("release", help="The version that this environment has to hold, such as 0.13.3.")
    release = parser.parse_args().release

    installed = distribution("evidentia-core")
    if installed.version != release:
        parser.error(f"this environment holds evidentia-core {installed.version}, not {release}")
    # Only an install from a path or a URL records where it came from. A checkout
    # carries the version of the last release and is not that release.
    if installed.read_text("direct_url.json") is not None:
        parser.error("this evidentia-core was not installed from the package index")

    folder = Path(__file__).parent / f"v{release}"
    folder.mkdir(exist_ok=True)
    key = Ed25519PrivateKey.generate()
    keysign._load_private_key = lambda _pem: key
    export_report(
        _report(),
        folder / "assessment-results.json",
        "oscal-ar",
        findings=[_finding()],
        key_sign_path=os.devnull,
    )
    (folder / "signer.pub").write_bytes(
        key.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
    )


if __name__ == "__main__":
    main()
