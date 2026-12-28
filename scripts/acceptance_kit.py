#!/usr/bin/env python3
"""Acceptance kit: run the main scenarios of an Evidentia release and report what happened.

    python evidentia-acceptance-kit.py --install 0.14.0

For someone who has no copy of the repository. The kit needs Python 3.12 or
later and nothing else. It never imports Evidentia: it starts the `evidentia`
command the way a user does, in a temporary folder that also holds every store
of the run, and compares the answers with the values that belong to the release.

The guide is docs/acceptance-kit.md. Exit codes, as in docs/exit-codes.md:

    0  every step passed
    3  a step failed
    4  nothing failed, but a step does not apply to this release
    1  the kit could not run, which says nothing about the release
    2  an argument is wrong
"""

from __future__ import annotations

import argparse
import ast
import base64
import collections
import contextlib
import csv
import dataclasses
import getpass
import hashlib
import inspect
import io
import itertools
import json
import math
import os
import platform
import re
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.parse
import urllib.request
import uuid
from collections.abc import Callable, Iterable, Iterator, Mapping, Sequence
from pathlib import Path
from typing import Any

KIT_VERSION = "0.1.0"
REPORT_SCHEMA = 1
MINIMUM_PYTHON = (3, 12)
COMMAND_SECONDS = 900.0

PASSED, COULD_NOT_RUN, FAILED, INCOMPLETE = 0, 1, 3, 4

# What `pip install evidentia` brings.
PACKAGES = (
    "evidentia",
    "evidentia-ai",
    "evidentia-collectors",
    "evidentia-core",
    "evidentia-eval",
    "evidentia-integrations",
)
# Not needed for the scenarios, but named in the report when they are installed.
OPTIONAL_PACKAGES = ("evidentia-api", "evidentia-mcp")
PUBLISHED_IMAGE = "ghcr.io/polycentric-labs/evidentia"
# The report may name these. Every other address can be the operator's own.
PUBLIC_HOSTS = ("files.pythonhosted.org", "ghcr.io", "pypi.org")
# The settings of pip that can name a place without a slash in it.
PIP_PLACES = ("find-links", "index-url", "proxy", "trusted-host")
# What pip reads beside its own settings. Its messages can repeat these too.
PIP_VARIABLES = ("CURL_CA_BUNDLE", "NETRC", "REQUESTS_CA_BUNDLE", "SSL_CERT_DIR", "SSL_CERT_FILE")

# Every place where Evidentia keeps data. The run gets its own, so that it can
# neither read nor change what the operator has.
STORE_FOLDERS = (
    "EVIDENTIA_AI_ACQUISITION_DIR",
    "EVIDENTIA_AI_REGISTRY_DIR",
    "EVIDENTIA_CATALOG_DIR",
    "EVIDENTIA_CHALLENGE_STORE_DIR",
    "EVIDENTIA_EVIDENCE_STORE_DIR",
    "EVIDENTIA_EXPLAIN_CACHE_DIR",
    "EVIDENTIA_GAP_STORE_DIR",
    "EVIDENTIA_METRIC_STORE_DIR",
    "EVIDENTIA_MODEL_STORE_DIR",
    "EVIDENTIA_POAM_STORE_DIR",
    "EVIDENTIA_RETENTION_STORE_DIR",
    "EVIDENTIA_VENDOR_STORE_DIR",
    "EVIDENTIA_WORKFLOW_STORE_DIR",
)
STORE_FILES = (
    "EVIDENTIA_CONMON_ALERT_DEDUP_FILE",
    "EVIDENTIA_CONMON_DAEMON_HISTORY_FILE",
    "EVIDENTIA_CONMON_DAEMON_STATUS_FILE",
    "EVIDENTIA_CONMON_STATE_FILE",
)

# What a program needs to start. Everything else of the operator's environment
# stays out: credentials, proxies and settings of Evidentia or Python.
KEPT_VARIABLES = frozenset(
    {
        "COMSPEC",
        "DYLD_LIBRARY_PATH",
        "LANG",
        "LC_ALL",
        "LC_CTYPE",
        "LD_LIBRARY_PATH",
        "PATH",
        "PATHEXT",
        "PROCESSOR_ARCHITECTURE",
        "PROCESSOR_ARCHITEW6432",
        "SYSTEMDRIVE",
        "SYSTEMROOT",
        "TZ",
        "WINDIR",
    }
)
# A fixed layout, so that a table never cuts off a value the kit compares.
LAYOUT = {"COLUMNS": "200", "NO_COLOR": "1"}

RECORDED = (
    "the operating system, the processor architecture and the Python version",
    "the installer and the version of every Evidentia package",
    "for an environment that the kit made: the SHA-256 of the Evidentia files and the version of every other package",
    "the digest of the container image, if one was tested",
    "the start and end time in UTC, and the version and SHA-256 of this kit",
    "every command with its exit code, its duration and the SHA-256 of what it printed and wrote",
    "the environment variables that the kit sets for these commands",
    "for a step that failed: everything it printed, and a copy of the files it wrote. Private folders and names in "
    "them are replaced, for example by <home>. Read this part before you hand on the report, because the kit cannot "
    "know every private name. The SHA-256 values belong to the output before the replacement",
)
NOT_RECORDED = (
    "your user name and the computer name. A name stays only when it is that of the product, evidentia",
    "the path of your home folder, or any other folder of yours",
    "the values of your environment variables",
    "the address of your own package index or proxy",
    "your own Evidentia data. The kit does not open it",
)

UNKNOWN = "not recorded in the environment"

NOT_COVERED = (
    (4, "POA&M and continuous monitoring"),
    (5, "Evidence collection"),
    (6, "Use without a network"),
    (7, "Upgrade and removed features"),
    (8, "The container"),
)


# The evidence that scenario 3 puts into an OSCAL document.
FINDING = {
    "id": "00000000-0000-4000-8000-000000000001",
    "title": "Example finding of the acceptance kit",
    "description": "Made up. It describes no real system.",
    "severity": "high",
    "source_system": "acceptance-kit",
    "source_finding_id": "example-1",
    "resource_type": "example",
    "resource_id": "example-resource",
    "control_mappings": [
        {
            "framework": "nist-800-53-rev5-moderate",
            "control_id": "AC-2",
            "relationship": "intersects-with",
            "justification": "Account settings are evidence for account management.",
        }
    ],
    "first_observed": "2026-01-01T00:00:00Z",
    "last_observed": "2026-01-01T00:00:00Z",
}


# How the gap analysis rates a control by its status in the inventory. One that is not there counts as not implemented.
# No standard sets this rule, so a match says only that it did not change.
SEVERITIES = {"not_implemented": "critical", "partially_implemented": "high", "planned": "medium"}
# What the reports call the status behind each severity.
GAP_STATUSES = {"critical": "missing", "high": "partial", "medium": "planned"}
# How the SARIF report expresses these severities. SARIF 2.1.0 (3.27.10) has the levels, and the choice is ours.
SARIF_LEVELS = {"critical": "error", "high": "error", "medium": "warning"}
# The counts in the Markdown report. It has no row for informational gaps.
MARKDOWN_COUNTS = {
    "Total Controls Required": "total_controls_required",
    "Controls in Inventory": "total_controls_in_inventory",
    "Total Gaps": "total_gaps",
    "Critical": "critical_gaps",
    "High": "high_gaps",
    "Medium": "medium_gaps",
    "Low": "low_gaps",
    "Coverage": "coverage_percentage",
}


class KitError(Exception):
    """The kit cannot go on. This says nothing about the release."""


class DoesNotStart(KitError):
    """A program is missing or cannot be started. For `evidentia` itself this is a failure of the release."""


@dataclasses.dataclass(frozen=True)
class Lookup:
    """A control of one framework, and the controls it maps to in another, each with the kind of the mapping."""

    source: str
    target: str
    control: str
    maps_to: Mapping[str, str]


def _related(*controls: str) -> dict[str, str]:
    return dict.fromkeys(controls, "related")


@dataclasses.dataclass(frozen=True)
class Expected:
    """What a release answers. A new release gets a set of its own, and the older sets stay as they are.

    Each value has its source or its calculation beside it, or a note that only the bundled data was counted.
    """

    controls: Mapping[str, int]  # of every bundled framework
    control: Mapping[str, str]
    statement: tuple[str, ...]
    crosswalks: tuple[Lookup, ...]
    # The gap analysis: a framework, the controls it requires, and the status of those in the bundled sample inventory.
    gap_framework: str
    required: tuple[str, ...]
    inventory: Mapping[str, str]
    oscal_version: str
    # Exit codes of `evidentia oscal verify`.
    changed_evidence_code: int
    nothing_checked_code: int | None  # None: the release has no answer of its own

    @property
    def gaps(self) -> dict[str, str]:
        """The severity of every control with a gap."""
        statuses = {control: self.inventory.get(control, "not_implemented") for control in self.required}
        return {control: SEVERITIES[status] for control, status in statuses.items() if status != "implemented"}

    @property
    def counts(self) -> dict[str, float]:
        """The counts of the JSON report, by their names there."""
        severities = collections.Counter(self.gaps.values())
        return {
            "total_controls_required": len(self.required),
            "total_controls_in_inventory": len(self.inventory),
            "total_gaps": len(self.gaps),
            **{f"{name}_gaps": severities[name] for name in ("critical", "high", "medium", "low", "informational")},
            "coverage_percentage": round(100 * (1 - len(self.gaps) / len(self.required)), 1),
        }


_CONTROLS = {
    # Counted in the OSCAL files of NIST: github.com/usnistgov/oscal-content, tag v1.6.0. For SP 800-53 these are the
    # controls without their enhancements, and in the catalog itself 24 of them are withdrawn. For the others these are
    # the requirements (SP 800-171), subcategories (AI RMF, CSF) and tasks (SSDF) that are not withdrawn.
    "nist-800-53-rev5": 324,
    "nist-800-53-rev5-low": 131,
    "nist-800-53-rev5-moderate": 177,
    "nist-800-53-rev5-high": 188,
    # The privacy baseline selects 75 controls. It also selects enhancements of AC-3, AU-3, PE-8, PM-5, SA-8 and SC-7,
    # and not these six themselves. The bundled catalog lists the six on purpose, because the place of an enhancement is
    # inside its control.
    "nist-800-53-rev5-privacy": 75 + 6,
    "nist-800-171-r3": 97,
    "nist-ai-rmf-1.0": 72,
    "nist-csf-2.0": 106,
    "nist-ssdf-800-218": 42,
    # Counted in the OSCAL profiles of FedRAMP, enhancements included: github.com/OSCAL-Foundation/fedramp-resources.
    # The key security indicators are those in github.com/FedRAMP/rules, tag CR26.v33.
    "fedramp-rev5-low": 156,
    "fedramp-rev5-moderate": 323,
    "fedramp-rev5-high": 410,
    "fedramp-rev5-li-saas": 156,
    "fedramp-ksi-2026": 46,
    # The rules in the same place that affect providers, at commit 64fa769.
    "fedramp-frr-2026": 179,
    # Counted in github.com/ossf/security-baseline, commit ac6bbec: the requirements for each maturity level.
    "osps-baseline-m1": 25,
    "osps-baseline-m2": 42,
    "osps-baseline-m3": 63,
    # Published sizes: the 110 requirements of SP 800-171 Rev. 2, which are also those of CMMC Level 2, and the 61 trust
    # services criteria.
    "cmmc-2-l2": 110,
    "nist-800-171-r2": 110,
    "soc2-tsc": 61,
    # Only the bundled data as it is. No other source was counted for these, so a match says that nothing changed.
    "aami-sw96": 6,
    "au-essential-8": 8,
    "au-ism": 1143,
    "canada-itsg-33": 17,
    "canada-pipeda": 11,
    "cis-benchmark-aws": 20,
    "cis-benchmark-azure": 20,
    "cis-benchmark-gcp": 20,
    "cis-benchmark-kubernetes": 20,
    "cis-benchmark-rhel9": 20,
    "cis-controls-v8.1": 18,
    "cisa-cpgs": 34,
    "cisa-kev": 8,
    "cisa-scuba": 128,
    "cjis-v6": 24,
    "cjis-v6.1": 324,
    "cmmc-2-l1": 15,
    "cmmc-2-l3": 130,
    "cms-ars-5.1": 19,
    "cms-ars-5.2": 605,
    "cobit-2019": 40,
    "eu-ai-act": 22,
    "eu-dora": 15,
    "eu-gdpr": 30,
    "eu-nis2": 13,
    "fda-21-cfr-pt11": 20,
    "fda-524b-appendix1": 8,
    "ffiec-aio": 104,
    "ffiec-audit": 32,
    "ffiec-business-continuity-management": 54,
    "ffiec-cat": 33,
    "ffiec-development-acquisition-maintenance": 109,
    "ffiec-information-security": 43,
    "ffiec-management": 26,
    "ffiec-operations": 27,
    "ffiec-outsourcing": 30,
    "ffiec-retail-payment-systems": 43,
    "ffiec-supervision-technology-service-providers": 26,
    "ffiec-wholesale-payment-systems": 37,
    "glba-safeguards": 19,
    "hipaa-breach": 8,
    "hipaa-privacy": 16,
    "hipaa-security": 63,
    "hitrust-csf-v11": 95,
    "iec-62443": 8,
    "irs-1075": 22,
    "iso-14971": 7,
    "iso-22301-2019": 7,
    "iso-27001-2022": 93,
    "iso-27002-2022": 93,
    "iso-27017-2015": 7,
    "iso-27018-2019": 25,
    "iso-27701-2019": 49,
    "iso-42001-2023": 38,
    "mitre-attack-enterprise": 41,
    "mitre-capec": 10,
    "mitre-cwe": 25,
    "nerc-cip-v7": 13,
    "nist-800-172": 34,
    "nist-800-53-mod": 16,
    "nist-privacy-framework-1.0": 96,
    "ny-dfs-500": 29,
    "nz-nzism": 23,
    "occ-sr-26-2": 37,
    "pci-dss-4.0.1": 12,
    "scf-2024": 93,
    "swift-cscf-2024": 33,
    "swift-cscf-2026": 32,
    "uk-cyber-essentials": 5,
    "uk-dpa-2018": 7,
    "uk-ncsc-caf-3.2": 14,
    "us-ca-ccpa-cpra": 13,
    "us-co-cpa": 13,
    "us-ct-ctdpa": 13,
    "us-de-dpdpa": 13,
    "us-fl-fdbr": 13,
    "us-ia-icdpa": 13,
    "us-md-mdpa": 13,
    "us-mn-mncdpa": 13,
    "us-mt-mcdpa": 13,
    "us-nh-nhpa": 13,
    "us-or-ocpa": 13,
    "us-tn-tipa": 13,
    "us-tx-tdpsa": 13,
    "us-ut-ucpa": 13,
    "us-va-vcdpa": 13,
}

# One answer of every bundled crosswalk. The two published sources name no kind of mapping. "Related" is our word there.
_CROSSWALKS = (
    # As in github.com/FedRAMP/rules, tag CR26.v33, which names enhancements of these controls.
    Lookup("fedramp-ksi-2026", "nist-800-53-rev5", "KSI-MLA-ALA", _related("AU-12", "AU-6", "SI-11")),
    # As in github.com/ossf/security-baseline, commit ac6bbec, baseline/OSPS-AC.yaml. That file writes PR.A-02 for
    # PR.AA-02, and it names the practices PS.1 and PS.2 for their tasks.
    Lookup("osps-baseline", "eu-cra", "OSPS-AC-01.01", _related("1.2d", "1.2e", "1.2f")),
    Lookup(
        *("osps-baseline", "nist-800-161", "OSPS-AC-01.01"),
        _related("AC-4(21)", "AC-17", "CM-5", "CM-6", "IA-2", "IA-5", "1.2e", "1.2f"),
    ),
    Lookup("osps-baseline", "nist-csf-2.0", "OSPS-AC-01.01", _related("PR.AA-02", "PR.AA-05")),
    Lookup("osps-baseline", "nist-ssdf-800-218", "OSPS-AC-01.01", _related("PO.3.2", "PS.1.1", "PS.2.1")),
    Lookup("osps-baseline", "pci-dss-4.0", "OSPS-AC-01.01", _related("2.2.1", "8.2.1", "8.3.1")),
    # Only the bundled data as it is. These crosswalks are made by hand, so a match says that nothing changed.
    Lookup(
        *("fda-524b-appendix1", "aami-sw96", "524b-scc-4-code-data-execution-integrity"),
        _related("aami-sw96-pa-threat-vuln-asset-analysis", "aami-sw96-pa-security-risk-control"),
    ),
    Lookup(
        *("fda-524b-appendix1", "iso-14971", "524b-scc-4-code-data-execution-integrity"),
        _related("iso-14971-cl5", "iso-14971-cl7"),
    ),
    Lookup("fedramp-rev5-moderate", "cmmc-2-l2", "AC-2", _related("CMMC.L2-3.1.1")),
    Lookup("iso-27001-2022", "nist-800-53-rev5", "A.5.15", {"AC-3": "equivalent"}),
    Lookup(
        *("nist-800-53-rev5", "hipaa-security", "AC-2"),
        {"164.308(a)(4)(ii)(B)": "equivalent", "164.308(a)(4)(ii)(C)": "related"},
    ),
    Lookup("nist-800-53-rev5", "soc2-tsc", "AC-2", _related("CC6.1", "CC6.2")),
    Lookup("nist-ai-rmf-1.0", "eu-ai-act", "GOVERN-1.1", _related("AIA.Art.16")),
    Lookup("nist-ai-rmf-1.0", "iso-42001-2023", "GOVERN-1.2", {"A.2.2": "equivalent", "A.2.3": "related"}),
    Lookup("nist-csf-2.0", "nist-800-53-rev5", "PR.AA-01", _related("IA-2")),
    Lookup("us-va-vcdpa", "us-ca-ccpa-cpra", "VCDPA.ACCESS", {"CCPA.ACCESS": "equivalent"}),
)

# Control AC-2 of SP 800-53 Rev. 5 in the words of NIST, one line for each item. From the catalog of release 5.2.0:
# github.com/usnistgov/oscal-content, tag v1.6.0, nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_catalog.json.
_AC_2 = """\
Define and document the types of accounts allowed and specifically prohibited for use within the system;
Assign account managers;
Require {{ insert: param, ac-02_odp.01 }} for group and role membership;
Specify:
Authorized users of the system;
Group and role membership; and
Access authorizations (i.e., privileges) and {{ insert: param, ac-02_odp.02 }} for each account;
Require approvals by {{ insert: param, ac-02_odp.03 }} for requests to create accounts;
Create, enable, modify, disable, and remove accounts in accordance with {{ insert: param, ac-02_odp.04 }};
Monitor the use of accounts;
Notify account managers and {{ insert: param, ac-02_odp.05 }} within:
{{ insert: param, ac-02_odp.06 }} when accounts are no longer required;
{{ insert: param, ac-02_odp.07 }} when users are terminated or transferred; and
{{ insert: param, ac-02_odp.08 }} when system usage or need-to-know changes for an individual;
Authorize access to the system based on:
A valid access authorization;
Intended system usage; and
{{ insert: param, ac-02_odp.09 }};
Review accounts for compliance with account management requirements {{ insert: param, ac-02_odp.10 }};
Establish and implement a process for changing shared or group account authenticators (if deployed) when \
individuals are removed from the group; and
Align account management processes with personnel termination and transfer processes.
"""

# The controls of the moderate baseline of SP 800-53 Rev. 5, release 5.2.0. From the same place and tag:
# nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_MODERATE-baseline_profile.json.
_MODERATE = """
AC-1 AC-2 AC-2.1 AC-2.2 AC-2.3 AC-2.4 AC-2.5 AC-2.13 AC-3 AC-4 AC-5 AC-6 AC-6.1 AC-6.2 AC-6.5 AC-6.7 AC-6.9 AC-6.10
AC-7 AC-8 AC-11 AC-11.1 AC-12 AC-14 AC-17 AC-17.1 AC-17.2 AC-17.3 AC-17.4 AC-18 AC-18.1 AC-18.3 AC-19 AC-19.5 AC-20
AC-20.1 AC-20.2 AC-21 AC-22 AT-1 AT-2 AT-2.2 AT-2.3 AT-3 AT-4 AU-1 AU-2 AU-3 AU-3.1 AU-4 AU-5 AU-6 AU-6.1 AU-6.3
AU-7 AU-7.1 AU-8 AU-9 AU-9.4 AU-11 AU-12 CA-1 CA-2 CA-2.1 CA-3 CA-5 CA-6 CA-7 CA-7.1 CA-7.4 CA-9 CM-1 CM-2 CM-2.2
CM-2.3 CM-2.7 CM-3 CM-3.2 CM-3.4 CM-4 CM-4.2 CM-5 CM-6 CM-7 CM-7.1 CM-7.2 CM-7.5 CM-8 CM-8.1 CM-8.3 CM-9 CM-10 CM-11
CM-12 CM-12.1 CP-1 CP-2 CP-2.1 CP-2.3 CP-2.8 CP-3 CP-4 CP-4.1 CP-6 CP-6.1 CP-6.3 CP-7 CP-7.1 CP-7.2 CP-7.3 CP-8
CP-8.1 CP-8.2 CP-9 CP-9.1 CP-9.8 CP-10 CP-10.2 IA-1 IA-2 IA-2.1 IA-2.2 IA-2.8 IA-2.12 IA-3 IA-4 IA-4.4 IA-5 IA-5.1
IA-5.2 IA-5.6 IA-6 IA-7 IA-8 IA-8.1 IA-8.2 IA-8.4 IA-11 IA-12 IA-12.2 IA-12.3 IA-12.5 IR-1 IR-2 IR-3 IR-3.2 IR-4
IR-4.1 IR-5 IR-6 IR-6.1 IR-6.3 IR-7 IR-7.1 IR-8 MA-1 MA-2 MA-3 MA-3.1 MA-3.2 MA-3.3 MA-4 MA-5 MA-6 MP-1 MP-2 MP-3
MP-4 MP-5 MP-6 MP-7 PE-1 PE-2 PE-3 PE-4 PE-5 PE-6 PE-6.1 PE-8 PE-9 PE-10 PE-11 PE-12 PE-13 PE-13.1 PE-14 PE-15 PE-16
PE-17 PL-1 PL-2 PL-4 PL-4.1 PL-8 PL-10 PL-11 PS-1 PS-2 PS-3 PS-4 PS-5 PS-6 PS-7 PS-8 PS-9 RA-1 RA-2 RA-3 RA-3.1 RA-5
RA-5.2 RA-5.5 RA-5.11 RA-7 RA-9 SA-1 SA-2 SA-3 SA-4 SA-4.1 SA-4.2 SA-4.9 SA-4.10 SA-5 SA-8 SA-9 SA-9.2 SA-10 SA-11
SA-15 SA-15.3 SA-22 SC-1 SC-2 SC-4 SC-5 SC-7 SC-7.3 SC-7.4 SC-7.5 SC-7.7 SC-7.8 SC-8 SC-8.1 SC-10 SC-12 SC-13 SC-15
SC-17 SC-18 SC-20 SC-21 SC-22 SC-23 SC-28 SC-28.1 SC-39 SI-1 SI-2 SI-2.2 SI-3 SI-4 SI-4.2 SI-4.4 SI-4.5 SI-5 SI-7
SI-7.1 SI-7.7 SI-8 SI-8.2 SI-10 SI-11 SI-12 SI-16 SR-1 SR-2 SR-2.1 SR-3 SR-5 SR-6 SR-8 SR-10 SR-11 SR-11.1 SR-11.2
SR-12
"""

# Every control in packages/evidentia/src/evidentia/examples/sample-inventory.yaml.
_SAMPLE = {
    **dict.fromkeys(("AC-2", "AC-3", "AU-2", "AU-12", "CM-2", "CP-9", "IA-2", "IA-5", "RA-5", "SC-13"), "implemented"),
    **dict.fromkeys(("AC-6", "CM-6", "SC-7"), "partially_implemented"),
    **dict.fromkeys(("AU-6", "CP-10"), "planned"),
    "SI-4": "not_implemented",
}

_V0_13_3 = Expected(
    controls=_CONTROLS,
    # From the same catalog as the text.
    control={"ID": "AC-2", "Title": "Account Management", "Family": "Access Control", "Enhancements": "13"},
    statement=tuple(_AC_2.splitlines()),
    crosswalks=_CROSSWALKS,
    gap_framework="nist-800-53-rev5-moderate",
    # 277 gaps: 272 critical, 3 high and 2 medium. That is a coverage of 3.5 percent.
    required=tuple(_MODERATE.split()),
    inventory=_SAMPLE,
    # The version of github.com/usnistgov/OSCAL that docs/ROADMAP.md settles for the documents.
    oscal_version="1.2.1",
    # Both from docs/exit-codes.md, "Moving from a version before v0.14.0", which has the codes of both releases.
    changed_evidence_code=1,
    nothing_checked_code=None,
)
EXPECTED = {
    "0.13.3": _V0_13_3,
    "0.14.0": dataclasses.replace(
        _V0_13_3,
        # The same count as in _CONTROLS, for tag CR26.v33.
        controls={**_CONTROLS, "fedramp-frr-2026": 177},
        changed_evidence_code=3,
        nothing_checked_code=5,
    ),
}


def choose_set(version: str, asked: str | None, published: bool) -> tuple[str, str]:
    """Return the name of the expected values for a version, and why it is this set."""
    if asked:
        return asked, "named with --expect"
    if not published:
        raise KitError(
            f"This is not a published build. It calls itself {version}, but a build from a checkout keeps the "
            "number of the last release and may already behave differently. Name the release it has to behave "
            f"like with --expect ({', '.join(EXPECTED)})."
        )
    numbers = _release_numbers(version)
    covering = [name for name in EXPECTED if numbers and numbers[:2] == _release_numbers(name)[:2]]
    covering = [name for name in covering if _release_numbers(name) <= numbers]
    if not covering:
        oldest = min(EXPECTED, key=_release_numbers)
        if not numbers:
            advice = "Name the release it has to behave like with --expect."
        elif numbers < _release_numbers(oldest):
            advice = f"No kit has values for a release before {oldest}."
        else:
            advice = "Use the kit that is attached to that release."
        raise KitError(
            f"This kit has no expected values for {version}. It has them for {', '.join(EXPECTED)} and the later "
            f"releases with the same first two numbers. {advice}"
        )
    return max(covering, key=_release_numbers), f"chosen by the version {version}"


def _release_numbers(version: str) -> tuple[int, ...]:
    """X.Y.Z as numbers, also for a candidate X.Y.ZrcN. Empty for anything else."""

    # This file stands alone, so it cannot import scripts/release_version.py. A test compares the two.
    def is_number(text: str) -> bool:
        return text == "0" or (text.isascii() and text.isdecimal() and text[0] != "0")

    release, is_candidate, candidate = version.partition("rc")
    numbers = release.split(".")
    if len(numbers) != 3 or not all(map(is_number, numbers)):
        return ()
    if is_candidate and (candidate == "0" or not is_number(candidate)):
        return ()
    return tuple(map(int, numbers))


# Keeping private data out of the report


class Redactor:
    """Replaces private folders and names in a text."""

    # Console layouts break a long path over two lines and frame both.
    _BREAK = r"(?:[ \t│┃|]*\r?\n[ \t│┃|]*)?"

    def __init__(self) -> None:
        self._folders: dict[str, str] = {}
        self._addresses: dict[str, str] = {}
        self._names: dict[str, str] = {}

    def hide_folder(self, folder: str | Path, label: str, resolve: bool = True) -> None:
        # The second form resolves links and the short names of Windows, such as RUNNER~1.
        for form in (str(folder), *([os.path.realpath(folder)] if resolve else [])):
            form = form.rstrip("\\/")
            if len(form) > 3:
                self._folders.setdefault(form, label)

    def hide_address(self, address: str | None, label: str) -> None:
        self._hide(self._addresses, address, label)

    def hide_name(self, name: str | None, label: str) -> None:
        self._hide(self._names, name, label)

    def _hide(self, words: dict[str, str], word: str | None, label: str) -> None:
        # An account can be named after the product, and the report has to name that.
        if word and word.lower() != "evidentia":
            words.setdefault(word, label)

    def __call__(self, text: str, names: bool = True) -> str:
        """Replace folders and addresses. Names can stay in for a command: its words are those of the kit."""
        rules = [(self._folder_pattern(folder), label) for folder, label in self._longest_first(self._folders)]
        for words in (self._addresses, self._names if names else {}):
            rules += [(self._word_pattern(word), label) for word, label in self._longest_first(words)]
        if not rules:
            return text
        # All at once, because the name of a user can be a word of a label.
        pattern = "|".join(f"({pattern})" for pattern, _ in rules)
        return re.sub(pattern, lambda found: rules[found.lastindex - 1][1], text, flags=re.IGNORECASE)

    @staticmethod
    def _longest_first(places: Mapping[str, str]) -> list[tuple[str, str]]:
        # The work folder is usually inside the home folder.
        return sorted(places.items(), key=lambda place: len(place[0]), reverse=True)

    def _folder_pattern(self, folder: str) -> str:
        letters = [r"[\\/]+" if letter in "\\/" else re.escape(letter) for letter in folder]
        # /tmp or /home can also stand in the middle of another path, and then it is no folder of its own. A letter in
        # front of it may still be an escape such as \n or an option such as -I. A longer folder is hidden everywhere.
        is_short = not re.search(r"[^\\/][\\/]", folder)
        before = r"(?:(?<![A-Za-z0-9\\/])|(?<=[\\-][A-Za-z]))" if is_short else ""
        return before + self._BREAK.join(letters) + "(?![A-Za-z0-9])"

    @staticmethod
    def _word_pattern(word: str) -> str:
        # Not inside a longer word. A path can follow a host name without a space.
        before = "(?<![A-Za-z0-9])" if word[0].isalnum() else ""
        after = "(?![A-Za-z0-9])" if word[-1].isalnum() else ""
        return before + re.escape(word) + after


def redactor_for(root: Path) -> Redactor:
    redact = Redactor()
    redact.hide_folder(root / "work", "<work>")
    redact.hide_folder(root / "venv", "<venv>")
    redact.hide_folder(root, "<kit>")
    redact.hide_folder(tempfile.gettempdir(), "<temp>")
    redact.hide_folder(sys.prefix, "<python>")
    redact.hide_folder(sys.base_prefix, "<python>")
    redact.hide_folder(Path.home(), "<home>")
    redact.hide_folder(Path.cwd(), "<folder>")
    redact.hide_name(platform.node(), "<host>")
    redact.hide_name(platform.node().split(".")[0], "<host>")
    redact.hide_name(os.environ.get("USERDOMAIN"), "<host>")
    redact.hide_name(Path.home().name, "<user>")
    with contextlib.suppress(KeyError, OSError):  # a container user without an entry has no name to hide
        redact.hide_name(getpass.getuser(), "<user>")
    for proxies in urllib.request.getproxies().values():
        for proxy in re.split(r"[\s,]+", proxies):
            hide_place(proxy, redact)
    return redact


def hide_place(place: str, redact: Redactor) -> None:
    """Hide a folder, a host or a web address from the operator's settings, and each part that can stand alone."""
    folder = os.path.expanduser(place)
    if os.path.isabs(folder):
        redact.hide_folder(folder, "<setting>")
        redact.hide_folder(place, "<setting>", resolve=False)  # a message can have the ~ in it
        return
    try:
        address = urllib.parse.urlsplit(place if "://" in place else f"//{place}")
        host = address.hostname or ""
    except ValueError:  # no address
        return
    if address.scheme == "file":
        redact.hide_folder(urllib.request.url2pathname(address.path), "<setting>")
    parts = {host, address.path.rstrip("/"), address.query, address.username or "", address.password or ""}
    parts -= {"/simple", *PUBLIC_HOSTS}  # these say nothing about the operator
    for part in parts | set(map(urllib.parse.unquote, parts)):
        if re.search(r"\w", part):
            redact.hide_address(part, "<address>")


def hide_variables(redact: Redactor) -> None:
    """Hide every folder that a variable of the operator names, because a message of pip or Docker can repeat it."""
    for name, value in os.environ.items():
        # A variable can hold a list. That of the programs has the folders of the system, which are not private.
        for place in {value} if name.upper() == "PATH" else {value, *value.split(os.pathsep)}:
            if os.path.isabs(place):
                redact.hide_folder(place, "<setting>", resolve=False)  # it can be a share that does not answer


def hide_docker_settings(redact: Redactor) -> None:
    """Hide the host and the context that the operator's Docker uses, because its messages repeat them."""
    hide_place(os.environ.get("DOCKER_HOST", ""), redact)
    context = os.environ.get("DOCKER_CONTEXT")
    if context != "default":  # the name that Docker gives, and a common word
        redact.hide_name(context, "<setting>")


def hide_pip_settings(python: Path, folder: Path, redact: Redactor) -> None:
    """Hide the places that the operator's settings of pip name, because its messages repeat them."""
    # The variables on their own as well: pip lists nothing when it cannot read one of its files.
    settings = [(name[4:].lower(), value) for name, value in os.environ.items() if name.upper().startswith("PIP_")]
    listed = execute([str(python), "-I", "-X", "utf8", "-m", "pip", "config", "list"], folder).stdout
    for name, value in re.findall(r"^(\S+?)=(.*)", listed.decode("utf-8", errors="replace"), re.MULTILINE):
        with contextlib.suppress(ValueError, SyntaxError):
            settings.append((name, str(ast.literal_eval(value.strip()))))
    for name, value in settings:
        names_places = name.replace("_", "-").endswith(PIP_PLACES)
        for word in {value, *value.split()}:
            if names_places or "/" in word or "\\" in word:
                hide_place(word, redact)
    for name in PIP_VARIABLES:
        hide_place(os.environ.get(name, ""), redact)


def hide_python(python: Path, redact: Redactor) -> None:
    """Hide where a Python is. When it does not start, it cannot name its own folders."""
    folder = python.parent.parent if python.parent.name.lower() in ("bin", "scripts") else python.parent
    places = [python, folder]
    with contextlib.suppress(OSError):  # only a virtual environment has this file, which names the Python behind it
        settings = (folder / "pyvenv.cfg").read_text(encoding="utf-8", errors="replace")
        places += map(Path, re.findall(r"^home *= *(.*\S)", settings, re.MULTILINE))
    for place in places:
        redact.hide_folder(place, "<python>")


def hide_addresses(text: str) -> str:
    """Replace the web addresses that are not public. That of a private index can name a company, a team or a user."""
    private = set()
    for address in re.finditer(r"(?:(?<=://)|(?<=host='))(?:[^\s/@']+@)?([\w.-]+)(?::\d+)?([^\s'\",]*)", text):
        if address[1] not in PUBLIC_HOSTS:
            private.update(address.group(0, 1, 2))
    # A message also names the host or the path without the rest. The path /simple says nothing.
    for part in sorted(private - {"", "/", "/simple", "/simple/"}, key=len, reverse=True):
        text = text.replace(part, "<address>")
    return text


# Running a command


@dataclasses.dataclass(frozen=True)
class Answer:
    """What one command left behind. The exit code is None when it did not start, or gave no answer in time."""

    exit_code: int | None
    stdout: bytes
    stderr: bytes
    seconds: float
    problem: str | None = None  # why it did not start

    @property
    def started(self) -> bool:
        # Docker and shells answer with 126 or 127 for a command that they cannot start.
        return self.exit_code not in (None, 126, 127)


def execute(
    command: Sequence[str], folder: Path, environment: Mapping[str, str] | None = None, limit: float = COMMAND_SECONDS
) -> Answer:
    start = time.monotonic()
    try:
        done = subprocess.run(
            command, cwd=folder, env=environment, stdin=subprocess.DEVNULL, capture_output=True, timeout=limit
        )
    except subprocess.TimeoutExpired as late:
        return Answer(None, late.stdout or b"", late.stderr or b"", time.monotonic() - start)
    except OSError as error:
        raise DoesNotStart(f"{command[0]} does not start: {error}") from error
    return Answer(done.returncode, done.stdout, done.stderr, time.monotonic() - start)


def child_environment(work: Path, operator: Mapping[str, str], user_base: str) -> dict[str, str]:
    kept = {name: value for name, value in operator.items() if name.upper() in KEPT_VARIABLES}
    return {**kept, **kit_variables(work, user_base)}


def kit_variables(work: Path, user_base: str) -> dict[str, str]:
    home, temporary = str(work / "home"), str(work / "tmp")
    return {
        **dict.fromkeys(("HOME", "USERPROFILE", "APPDATA", "LOCALAPPDATA"), home),
        **dict.fromkeys(("TEMP", "TMP", "TMPDIR"), temporary),
        # `pip install --user` puts packages below the home folder, which has just moved.
        "PYTHONUSERBASE": user_base,
        "PYTHONIOENCODING": "utf-8",
        **LAYOUT,
        **{name: str(work / "stores" / name.lower()) for name in STORE_FOLDERS},
        **{name: str(work / "stores" / f"{name.lower()}.json") for name in STORE_FILES},
    }


# These two also run in the tested Python, which has no copy of this file. That
# is why they import what they use.


def describe_computer() -> dict[str, str]:
    import contextlib
    import platform

    system, release = platform.system(), platform.release()
    if system == "Linux":
        with contextlib.suppress(OSError, KeyError):
            system = platform.freedesktop_os_release()["PRETTY_NAME"]
        system = f"{system}, kernel {release}"
    elif system == "Darwin":
        system = f"macOS {platform.mac_ver()[0]}"
    else:
        system = f"{system} {release} ({platform.version()})"
    return {
        "operating_system": system,
        "architecture": platform.machine(),
        "python": f"{platform.python_implementation()} {platform.python_version()}",
    }


def describe_installation(names: tuple[str, ...]) -> dict[str, object]:
    """Read the metadata of these packages, without importing them."""
    import base64
    import importlib.metadata
    import importlib.util
    import os
    import sys

    found = {}
    for package in importlib.metadata.distributions():
        name = (package.metadata["Name"] or "").lower().replace("_", "-")
        if name in names:
            found.setdefault(name, package)
    main = found.get("evidentia")
    installer = ((main and main.read_text("INSTALLER")) or "").strip()
    try:
        pip = importlib.metadata.version("pip")
    except importlib.metadata.PackageNotFoundError:
        pip = None
    commands = [
        os.path.normpath(file.locate())
        for file in (main and main.files) or []
        if file.stem == "evidentia" and file.parent.name in ("bin", "Scripts")
    ]
    package = importlib.util.find_spec("evidentia") if main else None
    samples = [
        os.path.join(folder, "examples", "sample-inventory.yaml")
        for folder in (package and package.submodule_search_locations) or []
    ]
    sample = next((path for path in samples if os.path.isfile(path)), None)
    return {
        "packages": {name: found[name].version for name in sorted(found)},
        "installer": {"name": installer or None, "version": pip if installer == "pip" else None},
        "from_file": any(package.read_text("direct_url.json") for package in found.values()),
        "command": commands[0] if commands else None,
        "files_listed": bool(main and main.files is not None),
        "sample": base64.b64encode(open(sample, "rb").read()).decode() if sample else None,
        "prefixes": [sys.prefix, sys.base_prefix],
        "work_folder_ready": os.path.isfile("evidentia.yaml") and os.access(".", os.W_OK),
    }


PROBE = "\n\n".join(
    [
        inspect.getsource(describe_computer),
        inspect.getsource(describe_installation),
        f"import json\nnames = {(*PACKAGES, *OPTIONAL_PACKAGES)}",
        "print(json.dumps({**describe_computer(), **describe_installation(names)}))",
    ]
)


class Target:
    """The environment under test: how to start its command and its Python."""

    source = "an environment that was already installed"
    published = True
    version: str | None = None  # the one that was asked for
    files: Sequence[dict[str, str | None]] = ()
    other_packages: Mapping[str, str] | None = None
    container: Mapping[str, str | None] | None = None
    variables: Mapping[str, str] = LAYOUT  # that the kit sets for each command

    def __init__(self, python: str | Path, work: Path) -> None:
        self.python = str(python)
        self.work = work
        self.command: str | None = None
        asked = [self.python, "-P", "-X", "utf8", "-c", "import site; print(site.getuserbase())"]
        user_base = execute(asked, work).stdout.decode("utf-8", errors="replace").strip()
        self.variables = kit_variables(work, user_base)
        self.environment = child_environment(work, os.environ, user_base)

    def ask(self, program: str) -> Answer:
        # -P keeps the current folder off the import path.
        return execute([self.python, "-P", "-c", program], self.work, self.environment)

    def evidentia(self, arguments: Sequence[str]) -> tuple[list[str], Answer]:
        """Run the command. Return it as the report shows it, and its answer."""
        shown = ["evidentia", *arguments]
        if self.command is None:
            return shown, Answer(None, b"", b"", 0.0, "The command evidentia is missing from this installation")
        try:
            return shown, execute([self.command, *arguments], self.work, self.environment)
        except DoesNotStart as error:
            return shown, Answer(None, b"", b"", 0.0, str(error))


class Container(Target):
    """A container image. Each command gets a new container, whose stores go away with it."""

    source = "a container image"

    def __init__(self, image: str, work: Path) -> None:
        self.image = image
        self.work = work
        self.name = f"evidentia-kit-{uuid.uuid4().hex[:8]}"
        self.started = 0

    def ask(self, program: str) -> Answer:
        return self._run(["-P", "-c", program], "--entrypoint", "python")[1]

    def evidentia(self, arguments: Sequence[str]) -> tuple[list[str], Answer]:
        return self._run(arguments)

    def _run(self, arguments: Sequence[str], *options: str) -> tuple[list[str], Answer]:
        self.started += 1
        name = f"{self.name}-{self.started}"
        # The label :z lets the container use the folder where SELinux is active. It does nothing elsewhere.
        folder = ("--volume", f"{self.work}:/work:z", "--workdir", "/work")
        layout = [part for name, value in LAYOUT.items() for part in ("--env", f"{name}={value}")]
        command = ["docker", "run", "--rm", "--name", name, "--pull", "never", "--network", "none", *folder, *layout]
        # The report shows this command. A scenario that passes a token has to give it to the redactor first.
        command += [*options, self.image, *arguments]
        answer = execute(command, self.work)
        if answer.exit_code is None:
            execute(["docker", "rm", "--force", name], self.work)
        if answer.exit_code == 125:
            raise KitError(f"Docker does not start the container: {answer.stderr.decode(errors='replace').strip()}")
        return command, answer


# Steps and scenarios


class Step:
    """One command, what it was expected to do and what it did."""

    def __init__(self, number: str, title: str, command: Sequence[str], answer: Answer, expected_code: int = 0) -> None:
        self.number = number
        self.title = title
        self.command = list(command)
        self.answer = answer
        self.files: dict[str, bytes] = {}
        self.hide: Callable[[str], str] = str
        self.checks: list[dict[str, object]] = []
        self.check("exit code", expected_code, answer.exit_code)

    @property
    def text(self) -> str:
        return self.answer.stdout.decode("utf-8", errors="replace").replace("\r\n", "\n")

    def written(self, name: str) -> str:
        """The content of a file that the command wrote, with its line ends as they are."""
        return self.files.get(name, b"").decode("utf-8", errors="replace")

    @property
    def result(self) -> str:
        return "passed" if all(check["passed"] for check in self.checks) else "failed"

    @property
    def copies(self) -> dict[str, bytes]:
        """The files of a failed step, by the name of their copy beside the report."""
        if self.result != "failed":
            return {}
        return {f"failed-output/{self.number}-{name}": content for name, content in self.files.items()}

    def check(self, name: str, expected: object, actual: object) -> None:
        self.checks.append({"name": name, "expected": expected, "actual": actual, "passed": expected == actual})

    def compare(self, name: str, expected: Iterable[str], actual: Iterable[str]) -> None:
        """Check a long list in any order. The report has the number of entries and those that differ."""
        wanted, found = collections.Counter(expected), collections.Counter(actual)
        self.check(name, [*(wanted - found).elements()], [*(found - wanted).elements()])
        self.checks[-1]["compared"] = wanted.total()

    def check_refusal(self, name: str) -> None:
        """Check that the command said why it stopped. A crash ends with the exit code of a refusal, too."""
        answer = self.text + self.answer.stderr.decode("utf-8", errors="replace")
        # The name alone proves nothing: a command also shows what it is working on.
        reasons = [line for line in answer.splitlines() if name in line and re.search("unknown|not found", line, re.I)]
        self.check(f"a message says that {name} is unknown", True, bool(reasons))
        self.check("the answer is no traceback", True, "Traceback (most recent call last)" not in answer)

    def take(self, file: Path, wanted: bool) -> None:
        """Keep the file that the command was asked to write."""
        if file.is_file():
            self.files[file.name] = file.read_bytes()
        self.check(f"writes {file.name}", wanted, file.name in self.files)

    def record(self, redact: Redactor) -> dict[str, object]:
        answer = self.answer
        record: dict[str, object] = {
            "number": self.number,
            "title": self.title,
            "result": self.result,
            "command": [redact(part, names=False) for part in self.command],
            "exit_code": answer.exit_code,
            "problem": redact(answer.problem) if answer.problem else None,
            "seconds": round(answer.seconds, 3),
            "stdout": fingerprint(answer.stdout),
            "stderr": fingerprint(answer.stderr),
            "files": [{"name": name, **fingerprint(content)} for name, content in self.files.items()],
            # What a failed check found comes from the output.
            "checks": [
                check if check["passed"] else {**check, "actual": redact_strings(check["actual"], redact)}
                for check in self.checks
            ],
        }
        for file, copy in zip(record["files"], self.copies, strict=False):
            file["copy"] = copy
        if self.result == "failed":
            record["output"] = {
                name: redact(self.hide(content.decode("utf-8", errors="replace")))
                for name, content in (("stdout", answer.stdout), ("stderr", answer.stderr))
            }
        return record


@dataclasses.dataclass
class NotApplicable:
    """A step that this release has no answer for. It counts neither as passed nor as failed."""

    number: str
    title: str
    reason: str
    result: str = "not applicable"
    copies: Mapping[str, bytes] = dataclasses.field(default_factory=dict)

    def record(self, redact: Redactor) -> dict[str, object]:
        return {
            "number": self.number,
            "title": self.title,
            "result": self.result,
            "reason": self.reason,
            "command": None,
            "files": [],
            "checks": [],
        }


def redact_strings(value: object, redact: Redactor) -> object:
    if isinstance(value, dict):
        return {name: redact_strings(inner, redact) for name, inner in value.items()}
    if isinstance(value, list):
        return [redact_strings(inner, redact) for inner in value]
    return redact(value) if isinstance(value, str) else value


def fingerprint(content: bytes) -> dict[str, object]:
    return {"bytes": len(content), "sha256": hashlib.sha256(content).hexdigest()}


@dataclasses.dataclass
class Bench:
    """What the scenarios work with."""

    target: Target
    expected: Expected
    tested: Mapping[str, Any]
    sample: bytes | None  # the inventory that Evidentia brings along

    def give(self, name: str, content: bytes) -> str:
        """Put an input file into the work folder and return its name."""
        file = self.target.work / name
        file.write_bytes(content)
        file.chmod(0o644)  # the user of a container image is somebody else
        return name


@dataclasses.dataclass
class Scenario:
    number: int
    title: str
    blocks: str
    play: Callable[[Scenario, Bench], None]
    leaves_out: str | None = None
    steps: list[Step | NotApplicable] = dataclasses.field(default_factory=list)
    finished: bool = False

    def run(self, bench: Bench, title: str, *arguments: str, output: str | None = None, expected_code: int = 0) -> Step:
        if output:
            arguments = (*arguments, "--output", output)
        step = self.add(title, *bench.target.evidentia(arguments), expected_code)
        if output:
            step.take(bench.target.work / output, wanted=expected_code == 0)
        return step

    def add(self, title: str, command: Sequence[str], answer: Answer, expected_code: int = 0) -> Step:
        step = Step(self._next_number(), title, command, answer, expected_code)
        self.steps.append(step)
        return step

    def leave_out(self, title: str, reason: str) -> None:
        self.steps.append(NotApplicable(self._next_number(), title, reason))

    def _next_number(self) -> str:
        return f"{self.number}.{len(self.steps) + 1}"

    @property
    def result(self) -> str:
        if not self.steps:
            return "not run"
        if not self.finished:  # also after a failed step: what stopped the kit may be the reason for that one
            return "not finished"
        results = {step.result for step in self.steps}
        if "failed" in results:
            return "failed"
        return "passed" if results == {"passed"} else "incomplete"

    def record(self, redact: Redactor) -> dict[str, object]:
        return {
            "number": self.number,
            "title": self.title,
            "result": self.result,
            "blocks_a_release_when": self.blocks,
            "leaves_out": self.leaves_out,
            "steps": [step.record(redact) for step in self.steps],
        }


def scenarios() -> list[Scenario]:
    return [
        Scenario(
            0,
            "Installation",
            "its packages exclude each other, the command does not start, it is not the version that was installed, or "
            "a package is missing or belongs to another release",
            installation,
            leaves_out="the versions that pip chooses by itself for the packages that come with evidentia. The kit "
            "asks for those of the same release",
        ),
        Scenario(
            1,
            "Catalogs and crosswalks",
            "a bundled catalog or crosswalk is missing or does not load, a number of controls, the control AC-2, or a "
            "mapping that the kit looks up or its kind is not the one of this release, or a control that does not "
            "exist is accepted or ends in a crash",
            catalogs,
            leaves_out="all of a catalog but its ID and the number of its controls. That includes its name, tier, "
            "category and source, the IDs, titles and texts of its controls, except for AC-2 of SP 800-53, and every "
            "enhancement. Also all controls but one of each crosswalk, and the titles and notes of the mappings",
        ),
        Scenario(
            2,
            "Inventory, gap analysis and report",
            "a gap, its severity, its status or a count is not the one of this release in one of the four formats, or "
            "a framework that does not exist is accepted or ends in a crash",
            gap_analysis,
            leaves_out="all of a report but its counts, the control, severity and status of each gap, and the version "
            "of Evidentia in it. A CSV report names no version. What is left out includes the titles, texts, effort, "
            "priority and value for other frameworks, the roadmap, and the structure of the SARIF file. Also the same "
            "analysis through the API and the web interface",
        ),
        Scenario(
            3,
            "OSCAL export and verification",
            "a finding or the evidence in the document is not the one that went in, its hash is not that of the "
            "evidence, or the verification accepts evidence that was changed or a document without any",
            oscal,
            leaves_out="all of the document but its two versions, its evidence, and the control, severity and state of "
            "each finding. That includes the links between a control and its evidence. Also a signed document, and "
            "loading the document in trestle",
        ),
    ]


def installation(scenario: Scenario, bench: Bench) -> None:
    packages = bench.tested["packages"]
    step = scenario.run(bench, "Start the command and ask for its version", "version")
    printed = re.search(r"^Evidentia v(\S+)", step.text, re.MULTILINE)
    step.check("version that the command prints", packages["evidentia"], printed and printed[1])
    step.check("packages that are missing", [], [name for name in PACKAGES if name not in packages])
    asked = bench.target.version or packages["evidentia"]
    step.check("versions of the installed packages", [asked], sorted(set(packages.values())))
    step.check("the sample inventory is installed", True, bench.sample is not None)


def catalogs(scenario: Scenario, bench: Bench) -> None:
    expected = bench.expected
    step = scenario.run(bench, "List the catalogs", "catalog", "list")
    total = re.search(r"^(\d+) framework\(s\)", step.text, re.MULTILINE)
    listed = table_rows(step.text)
    step.check("total below the list", len(expected.controls), total and int(total[1]))
    step.check("frameworks that do not load", [], [name for name, row in listed if row.get("Loaded") != "yes"])
    step.compare(
        "frameworks and their number of controls",
        (f"{name} {controls}" for name, controls in expected.controls.items()),
        (f"{name} {row.get('Controls')}" for name, row in listed),
    )

    framework, control = "nist-800-53-rev5", expected.control["ID"]
    step = scenario.run(bench, "Show one control", "catalog", "show", framework, "--control", control)
    lines = re.findall(r"^│ (.*?) *│$", step.text, re.MULTILINE)
    shown = dict(line.split(": ", 1) for line in lines if ": " in line)
    step.check("the control", expected.control, {name: shown.get(name) for name in expected.control})
    # The text begins after this line and ends before the next empty one.
    after = itertools.dropwhile(lambda line: line != "Description:", lines)
    text = list(itertools.takewhile(bool, after))[1:]
    numbered = ([f"{number} {line}" for number, line in enumerate(each, 1)] for each in (expected.statement, text))
    step.compare("lines of its text", *numbered)
    step = scenario.run(
        bench,
        "Refuse a control that does not exist",
        *("catalog", "show", framework, "--control", "ZZ-99"),
        expected_code=1,
    )
    step.check_refusal("ZZ-99")

    for lookup in expected.crosswalks:
        step = scenario.run(
            bench,
            f"Look up {lookup.control} of {lookup.source} in {lookup.target}",
            *("catalog", "crosswalk", "--source", lookup.source, "--target", lookup.target),
            *("--control", lookup.control),
        )
        # The kind stands in brackets at the end of the line. The line below it, a note, is not looked at.
        found = re.findall(r"^  -> (\S+)(?:.*\[(.*?)\])?", step.text, re.MULTILINE)
        step.check("controls it maps to, and how", _mapped(lookup.maps_to.items()), _mapped(found))


def _mapped(controls: Iterable[tuple[str, str]]) -> list[str]:
    return [f"{control} {kind}" for control, kind in controls]


def gap_analysis(scenario: Scenario, bench: Bench) -> None:
    if bench.sample is None:
        return  # scenario 0 has failed because of it
    expected = bench.expected
    counts = expected.counts
    version = bench.tested["packages"]["evidentia"]
    analyze = ("gap", "analyze", "--inventory", bench.give("sample-inventory.yaml", bench.sample), "--frameworks")
    known = (*analyze, expected.gap_framework)
    # Each format is compared with the same list, so two that differ cannot both be right.
    title = "gaps with their severity and status"
    severities = expected.gaps.values()
    gaps = [
        f"{expected.gap_framework} {control} {severity} {GAP_STATUSES[severity]}"
        for control, severity in expected.gaps.items()
    ]

    step = scenario.run(bench, "Write the report as JSON", *known, output="gap-report.json")
    report = parsed(step.written("gap-report.json"))
    step.check("version in the report", version, report.get("evidentia_version"))
    step.check("counts", counts, {name: report.get(name) for name in counts})
    # Beside the status of the control, the JSON report has one for the work on the gap. It starts as open.
    listed = objects(report.get("gaps"))
    step.check("gaps that are open", len(listed), sum(gap.get("status") == "open" for gap in listed))
    step.compare(title, gaps, in_one_line(listed))

    step = scenario.run(bench, "Write the report as CSV", *known, "--format", "csv", output="gap-report.csv")
    table = io.StringIO(step.written("gap-report.csv"), newline="")
    rows, readable = [], False
    with contextlib.suppress(csv.Error):
        rows += csv.reader(table)
        readable = True
    step.check("the table can be read", True, readable)
    step.check("empty rows", 0, sum(not row for row in rows))
    header, *rows = [row for row in rows if row] or [[]]
    step.compare(title, gaps, in_one_line(dict(zip(header, row, strict=False)) for row in rows))

    step = scenario.run(bench, "Write the report as SARIF", *known, "--format", "sarif", output="gap-report.sarif")
    runs = objects(parsed(step.written("gap-report.sarif")).get("runs"))
    drivers = [fields(fields(run.get("tool")).get("driver")) for run in runs]
    step.check("version in the report", [version], [driver.get("version") for driver in drivers])
    # A viewer goes by the level.
    with_level = [f"{gap} {SARIF_LEVELS[severity]}" for gap, severity in zip(gaps, severities, strict=True)]
    found = []
    for result in (result for run in runs for result in objects(run.get("results"))):
        framework, _, control = str(result.get("ruleId")).partition("/")
        props = fields(result.get("properties"))
        rating = (props.get("gapSeverity"), props.get("implementationStatus"), result.get("level"))
        found.append(" ".join(map(str, (framework, control, *rating))))
    step.compare(title, with_level, found)

    step = scenario.run(bench, "Write the report as Markdown", *known, "--format", "markdown", output="gap-report.md")
    text = step.written("gap-report.md").replace("\r\n", "\n")
    named = re.search(r"^\*\*Evidentia Version:\*\* (\S+)$", text, re.MULTILINE)
    step.check("version in the report", version, named and named[1])
    table = dict(re.findall(r"^\| (?!\d)([^|]+) \| (\S+) \|$", text, re.MULTILINE))
    wanted = {row: str(counts[name]) for row, name in MARKDOWN_COUNTS.items()}
    wanted["Coverage"] += "%"
    step.check("table of counts", wanted, {row: table.get(row) for row in wanted})
    # A row has its number, the framework, the control with its title, the severity and the status.
    rows = re.findall(r"^\| \d+ \| (\S+) \| (\S+)[^|]* \| (\S+) \| (\S+) \|", text, re.MULTILINE)
    step.compare(title, gaps, map(" ".join, rows))

    step = scenario.run(
        bench,
        "Refuse a framework that does not exist",
        *(*analyze, "no-such-framework"),
        output="no-such-framework.json",
        expected_code=1,
    )
    step.check_refusal("no-such-framework")


def oscal(scenario: Scenario, bench: Bench) -> None:
    if bench.sample is None:
        return  # scenario 0 has failed because of it
    expected = bench.expected
    inventory = bench.give("sample-inventory.yaml", bench.sample)
    finding = bench.give("finding.json", json.dumps([FINDING], indent=2).encode("utf-8"))
    export = ("gap", "analyze", "--inventory", inventory, "--frameworks", expected.gap_framework)
    export = (*export, "--format", "oscal-ar")

    step = scenario.run(
        bench,
        "Export assessment results with one piece of evidence",
        *(*export, "--findings", finding),
        output="assessment.json",
    )
    document = step.written("assessment.json")
    results = fields(parsed(document).get("assessment-results"))
    metadata = fields(results.get("metadata"))
    step.check("OSCAL version", expected.oscal_version, metadata.get("oscal-version"))
    # The version of the document is that of the program that wrote it.
    step.check("version in the document", bench.tested["packages"]["evidentia"], metadata.get("version"))
    gaps = [f"{expected.gap_framework} {control}" for control in expected.gaps]
    with_state = [f"{gap} {severity} not-satisfied" for gap, severity in zip(gaps, expected.gaps.values(), strict=True)]
    step.compare("findings", with_state, assessed_controls(results))
    step.compare("observations", gaps, observed_controls(results))
    evidence = embedded_evidence(results)
    step.check("pieces of evidence", 1, len(evidence))
    for _, content, recorded in evidence:
        step.check("SHA-256 of the evidence", [hashlib.sha256(content).hexdigest()], recorded)
        found = parsed(content.decode("utf-8", errors="replace"))
        step.check("the finding in the evidence", FINDING, with_fields_of(FINDING, found))
    if [recorded == [hashlib.sha256(content).hexdigest()] for _, content, recorded in evidence] != [True]:
        return  # there is nothing that could be verified, or changed

    step = scenario.run(bench, "Verify the document", "oscal", "verify", "assessment.json", "--json")
    step.check("evidence is intact", [True], intact_evidence(step.text))

    value = evidence[0][0]
    middle = document.index(value) + len(value) // 2
    other = "A" if document[middle] != "A" else "B"
    changed = bench.give("changed.json", f"{document[:middle]}{other}{document[middle + 1 :]}".encode())
    step = scenario.run(
        bench,
        "Refuse the document after one byte of its evidence was changed",
        *("oscal", "verify", changed, "--json"),
        expected_code=expected.changed_evidence_code,
    )
    step.check("evidence is intact", [False], intact_evidence(step.text))

    if expected.nothing_checked_code is None:
        scenario.leave_out(
            "Verify a document without evidence",
            "This release has no exit code for a document in which there is nothing to check. It came with 0.14.0.",
        )
        return
    scenario.run(bench, "Export assessment results without evidence", *export, output="no-evidence.json")
    step = scenario.run(
        bench,
        "Do not call a document without evidence verified",
        *("oscal", "verify", "no-evidence.json", "--json"),
        expected_code=expected.nothing_checked_code,
    )
    step.check("evidence is intact", [], intact_evidence(step.text))


def assessed_controls(results: Mapping[str, Any]) -> Iterator[str]:
    """Every finding of an OSCAL document: the framework, the control, the severity and the state."""
    for finding in (each for run in objects(results.get("results")) for each in objects(run.get("findings"))):
        props, target = properties(finding), fields(finding.get("target"))
        state = fields(target.get("status")).get("state")
        yield f"{props.get('framework')} {target.get('target-id')} {props.get('severity')} {state}"


def observed_controls(results: Mapping[str, Any]) -> Iterator[str]:
    for observation in (each for run in objects(results.get("results")) for each in objects(run.get("observations"))):
        props = properties(observation)
        yield f"{props.get('framework')} {props.get('control-id')}"


def properties(entry: Mapping[str, Any]) -> dict[str, Any]:
    return {str(prop.get("name")): prop.get("value") for prop in objects(entry.get("props"))}


def with_fields_of(pattern: object, value: object) -> object:
    """Leave out the fields that the pattern does not have. A release may add some."""
    if isinstance(pattern, dict) and isinstance(value, dict):
        return {name: with_fields_of(inner, value.get(name)) for name, inner in pattern.items()}
    if isinstance(pattern, list) and isinstance(value, list) and len(pattern) == len(value):
        return [with_fields_of(*pair) for pair in zip(pattern, value, strict=True)]
    return value


def embedded_evidence(results: Mapping[str, Any]) -> list[tuple[str, bytes, list[str]]]:
    """Return every piece of evidence: in base64, as it was, and each SHA-256 that the document gives for it."""
    found = []
    for resource in objects(fields(results.get("back-matter")).get("resources")):
        value = fields(resource.get("base64")).get("value")
        if value and isinstance(value, str):
            hashes = [entry for link in objects(resource.get("rlinks")) for entry in objects(link.get("hashes"))]
            recorded = [entry.get("value") for entry in hashes if entry.get("algorithm") == "SHA-256"]
            content = b""
            with contextlib.suppress(ValueError):  # the hash of what cannot be read is a wrong one
                content = base64.b64decode(value, validate=True)
            found.append((value, content, recorded))
    return found


def intact_evidence(answer: str) -> list[bool] | None:
    """Return what `oscal verify --json` found for each piece of evidence."""
    checks = parsed(answer).get("digest_checks")
    return [fields(check).get("valid") for check in checks] if isinstance(checks, list) else None


def in_one_line(gaps: Iterable[Mapping[str, Any]]) -> list[str]:
    names = ("framework", "control_id", "gap_severity", "implementation_status")
    return [" ".join(str(gap.get(name)) for name in names) for gap in gaps]


def parsed(text: str) -> dict[str, Any]:
    """Read a JSON document. One that cannot be read is empty, and the checks after it fail."""
    with contextlib.suppress(ValueError, RecursionError):
        return fields(json.loads(text))
    return {}


# A document can have a value of any type in any place. One of the wrong type is read as empty, so the check fails.


def fields(value: object) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def objects(value: object) -> list[dict[str, Any]]:
    """The entries of a list. One that is no object has no fields, and it still counts."""
    return [fields(entry) for entry in value] if isinstance(value, list) else []


def table_rows(text: str) -> list[tuple[str, dict[str, str]]]:
    """Read a printed table: the first cell of each row, and all its cells by the name of their column."""
    cells = [[cell.strip() for cell in re.split("[│┃]", line)[1:-1]] for line in text.splitlines()]
    cells = [row for row in cells if row]
    # A long name continues on the next line, where the first cell is empty.
    return [(row[0], dict(zip(cells[0], row, strict=False))) for row in cells[1:] if row[0]]


# The report


class Report:
    """Collects the results. It is written also when the kit has to stop early."""

    def __init__(self) -> None:
        self.started = now()
        self.expected: dict[str, str] | None = None
        self.tested: dict[str, object] | None = None
        self.scenarios = scenarios()
        self.problem: str | None = None

    def outcome(self) -> tuple[str, int]:
        if self.problem:
            return "could not run", COULD_NOT_RUN
        results = {scenario.result for scenario in self.scenarios}
        if "failed" in results:
            return "failed", FAILED
        return ("passed", PASSED) if results == {"passed"} else ("incomplete", INCOMPLETE)

    def save_copies(self, folder: Path, redact: Redactor) -> None:
        for step in (step for scenario in self.scenarios for step in scenario.steps):
            for name, content in step.copies.items():
                (folder / name).parent.mkdir(exist_ok=True)
                (folder / name).write_bytes(redact(content.decode("utf-8", errors="replace")).encode("utf-8"))

    def record(self, redact: Redactor) -> dict[str, object]:
        result, exit_code = self.outcome()
        return {
            "schema_version": REPORT_SCHEMA,
            "kit": {"version": KIT_VERSION, "sha256": hashlib.sha256(Path(__file__).read_bytes()).hexdigest()},
            "started": self.started,
            "finished": now(),
            "result": result,
            "exit_code": exit_code,
            "problem": redact(self.problem) if self.problem else None,
            "expected_values": self.expected,
            "tested": self.tested,
            "kit_ran_on": describe_computer(),
            "scenarios": [scenario.record(redact) for scenario in self.scenarios],
            "not_covered": [{"number": number, "title": title} for number, title in NOT_COVERED],
            "recorded": RECORDED,
            "not_recorded": NOT_RECORDED,
        }


def now() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def summarize(report: Mapping[str, Any]) -> str:
    """Write the report for a reader. Everything in it comes from the JSON report."""
    lines = [f"# Evidentia acceptance report: {str(report['result']).upper()}", ""]
    if report["problem"]:
        lines += [str(report["problem"]), "", "The kit did not finish, so this is no verdict about the release.", ""]
    lines += [*_what_was_tested(report), "", "## Scenarios", ""]
    failed, left_out = [], []
    for scenario in report["scenarios"]:
        steps = scenario["steps"]
        good = sum(step["result"] == "passed" for step in steps)
        verdict = scenario["result"].upper() if scenario["result"] == "failed" else scenario["result"]
        count = f" ({good} of {len(steps)} step{'s' * (len(steps) != 1)} passed)" if steps else ""
        lines.append(f"- {scenario['number']} {scenario['title']}: {verdict}{count}")
        if scenario["result"] == "failed" and not report["problem"]:
            lines.append(f"  This scenario blocks a release when {scenario['blocks_a_release_when']}.")
        failed += [step for step in steps if step["result"] == "failed"]
        left_out += [step for step in steps if step["result"] == "not applicable"]
    for step in failed:
        lines += ["", *_failure(step)]
    for step in left_out:
        lines += ["", f"### Step {step['number']} not applicable: {step['title']}", "", step["reason"]]
    lines += ["", "## Not covered by this kit yet", ""]
    lines += [
        f"- {scenario['number']} {scenario['title']}, in part: {scenario['leaves_out']}"
        for scenario in report["scenarios"]
        if scenario["leaves_out"]
    ]
    lines += [f"- {scenario['number']} {scenario['title']}" for scenario in report["not_covered"]]
    lines += ["", "## What this report contains", "", *(f"- {item}" for item in report["recorded"])]
    lines += ["", "Left out:", "", *(f"- {item}" for item in report["not_recorded"])]
    return "\n".join(lines) + "\n"


def _what_was_tested(report: Mapping[str, Any]) -> list[str]:
    kit, tested, expected = report["kit"], report["tested"], report["expected_values"]
    lines = []
    if tested:
        packages = ", ".join(f"{name} {version}" for name, version in tested["packages"].items())
        installer, version = tested["installer"]["name"], tested["installer"]["version"]
        if installer != UNKNOWN:
            installer += f", version {version}" if version == UNKNOWN else f" {version}"
        lines += [f"- Packages: {packages or 'none'}", f"- From: {tested['from']}, installer {installer}"]
        lines += [
            f"- File: {file['name']}, SHA-256 {file['sha256'] or 'not given by the package index'}"
            for file in tested["files"]
        ]
        if tested["container"]:
            lines.append(f"- Image: {tested['container']['image']}, digest {tested['container']['digest']}")
    lines.append(f"- System: {_system(tested or report['kit_ran_on'])}")
    if tested and tested["container"]:
        lines.append(f"- The kit ran on: {_system(report['kit_ran_on'])}")
    if expected:
        lines.append(f"- Compared with: the values of release {expected['release']} ({expected['reason']})")
    lines.append(f"- Kit: {kit['version']}, SHA-256 {kit['sha256']}")
    lines.append(f"- Time: {report['started']} to {report['finished']}")
    return lines


def _system(computer: Mapping[str, str]) -> str:
    return f"{computer['operating_system']}, {computer['architecture']}, {computer['python']}"


def _difference(expected: Any, actual: Any) -> str:
    """What a failed check is about, in one line: the fields that differ, and the start of a long list."""
    if isinstance(expected, dict) and isinstance(actual, dict):
        names = [name for name in expected if expected[name] != actual.get(name)]
        expected, actual = ({name: values.get(name) for name in names} for values in (expected, actual))
    return f"expected {_shortened(expected)}, got {_shortened(actual)}"


def _shortened(value: object) -> str:
    if isinstance(value, list) and len(value) > 5:
        return f"{json.dumps(value[:5])} and {len(value) - 5} more in report.json"
    return json.dumps(value)


def _failure(step: Mapping[str, Any]) -> list[str]:
    lines = [f"### Step {step['number']} failed: {step['title']}", "", f"    {' '.join(step['command'])}", ""]
    if step["problem"]:
        lines.append(f"- {step['problem']}")
    elif step["exit_code"] is None:
        lines.append(f"- no answer after {step['seconds']:.0f} seconds, so the kit stopped the command")
    lines += [
        f"- {check['name']}: {_difference(check['expected'], check['actual'])}"
        for check in step["checks"]
        if not check["passed"]
    ]
    lines += [f"- what it wrote: {file['copy']}" for file in step["files"]]
    printed = "\n".join(filter(None, (part.strip() for part in step["output"].values()))).splitlines()
    if printed:
        lines += ["", "The end of the output (report.json has all of it):", ""]
        lines += [f"    {line}" for line in printed[-20:]]
    return lines


# Putting it together


def read_arguments(argv: Sequence[str] | None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Run the main scenarios of an Evidentia release and write a report of what happened.",
        epilog="The report says what it records and what it leaves out. Guide: docs/acceptance-kit.md",
    )
    what = parser.add_mutually_exclusive_group(required=True)
    what.add_argument("--install", metavar="VERSION", help="install this version into a new environment and test it")
    what.add_argument("--wheels", metavar="FOLDER", type=Path, help="the same with wheel files; needs --expect")
    what.add_argument(
        "--installed",
        metavar="PYTHON",
        nargs="?",
        const=sys.executable,
        help="test what is already installed for this Python, by default the one that runs the kit",
    )
    what.add_argument("--image", help=f"test a container image, such as {PUBLISHED_IMAGE}:v0.14.0; needs Docker")
    parser.add_argument(
        "--expect", metavar="RELEASE", choices=EXPECTED, help="compare with the values of this release (%(choices)s)"
    )
    parser.add_argument("--report-dir", metavar="FOLDER", type=Path, help="a new folder for the report")
    parser.add_argument("--keep-work-folder", action="store_true", help="do not delete the temporary folder")
    arguments = parser.parse_args(argv)

    if arguments.install:
        arguments.install = arguments.install.removeprefix("v")
        if not _release_numbers(arguments.install):
            parser.error(f"{arguments.install} is not a version like 0.14.0 or 0.14.0rc1")
    if arguments.wheels and not arguments.expect:
        parser.error("--wheels needs --expect, because a build keeps the number of the last release")
    if arguments.report_dir is None:
        arguments.report_dir = Path(time.strftime("evidentia-acceptance-%Y%m%dT%H%M%SZ", time.gmtime()))
    if arguments.report_dir.exists():
        parser.error(f"{arguments.report_dir} exists already. Name a new folder, so that no report is overwritten")
    return arguments


def install(arguments: argparse.Namespace, root: Path, scenario: Scenario, redact: Redactor) -> Target | None:
    """Put the release into a new virtual environment. This is the only part that needs a network.

    Without a target the release has failed already: its packages exclude each other.
    """
    if arguments.wheels:
        folder = Path(os.path.abspath(arguments.wheels))
        redact.hide_folder(folder, "<wheels>")
        main, *others = find_wheels(folder)
        versions = {name: wheel.name.split("-")[1] for name, wheel in zip(PACKAGES, (main, *others), strict=True)}
        version, wanted = versions["evidentia"], str(main)
        pins = [f"{name} @ {wheel.as_uri()}" for name, wheel in zip(PACKAGES[1:], others, strict=True)]
    else:
        choose_set(arguments.install, arguments.expect, published=True)  # before a download that takes minutes
        version, wanted = arguments.install, f"evidentia=={arguments.install}"
        versions = dict.fromkeys(PACKAGES, version)
        pins = [f"{name}=={version}" for name in PACKAGES[1:]]
    # pip is asked for one package, as by a user, so a release that does not bring the others is noticed. Without the
    # constraints pip would take the newest of them, which can belong to a later release.
    constraints = root / "constraints.txt"
    constraints.write_text("\n".join(pins) + "\n", encoding="utf-8")

    # -I keeps the settings and packages of the operator's Python out. pip still reads its own, such as the index.
    isolated = ["-I", "-X", "utf8", "-m"]
    python = root / "venv" / ("Scripts/python.exe" if os.name == "nt" else "bin/python")
    pip_report = root / "pip-report.json"
    pip = [*isolated, "pip", "install", "--disable-pip-version-check", "--no-input", "--report", str(pip_report)]
    pip += ["--constraint", str(constraints), wanted]
    require(
        set_up(scenario, "Create a virtual environment", [sys.executable, *isolated, "venv", str(root / "venv")], root)
    )
    hide_pip_settings(python, root, redact)
    step = set_up(scenario, "Install evidentia, with its packages at the same version", [str(python), *pip], root)
    excluded = contradictions(step.text, versions) if step.result == "failed" else []
    if excluded:
        step.check("requirements that exclude each other", [], excluded)
        return None
    require(
        step,
        " The output of pip says why, and the release can be the reason. So can the network, the package index or a "
        "setting of pip.",
    )

    target = Target(python, root / "work")
    target.version = version
    target.source, target.files, target.other_packages = read_pip_report(pip_report)
    if arguments.wheels:
        target.source = "wheel files"
    return target


def open_image(image: str, root: Path, scenario: Scenario, redact: Redactor) -> Target:
    """Find a container image, or download it. Only the download needs a network."""
    hide_docker_settings(redact)
    head, slash, last = image.split("@")[0].rpartition("/")
    repository = head + slash + last.split(":")[0]
    if repository != PUBLISHED_IMAGE:
        redact.hide_address(repository, "<image>")
        redact.hide_address(head.split("/")[0], "<address>")

    inspect_image = ["docker", "image", "inspect", image]
    found = execute(inspect_image, root)
    if found.exit_code != 0:
        require(set_up(scenario, "Download the image", ["docker", "pull", image], root))
        found = execute(inspect_image, root)
    known = dict(name.split("@") for name in json.loads(found.stdout)[0].get("RepoDigests") or [])
    digest = known.get(repository)

    work = root / "work"
    # The image runs as a user of its own, who has to be able to write here. The folder above keeps others out.
    work.chmod(0o777)
    (work / "evidentia.yaml").chmod(0o644)
    target = Container(image, work)
    target.container = {"image": redact(image, names=False), "digest": digest}
    target.published = repository == PUBLISHED_IMAGE and digest is not None
    tag = image.split("@")[0].rpartition(":")[2].removeprefix("v")
    target.version = tag if _release_numbers(tag) else None
    return target


def find_wheels(folder: Path) -> list[Path]:
    wheels = []
    for name in PACKAGES:
        found = sorted(folder.glob(f"{name.replace('-', '_')}-*.whl"))
        if len(found) != 1:
            raise KitError(f"{folder} has to hold exactly one wheel of {name}, and it holds {len(found)}.")
        wheels += found
    return wheels


def set_up(scenario: Scenario, title: str, command: Sequence[str], folder: Path) -> Step:
    """Run a step that brings the release to this computer."""
    step = scenario.add(title, command, execute(command, folder, limit=4 * COMMAND_SECONDS))
    step.hide = hide_addresses
    return step


def require(step: Step, advice: str = "") -> None:
    if step.result == "failed":
        raise KitError(f"Step {step.number} failed ({step.title.lower()}), so there is nothing to test.{advice}")


def contradictions(printed: str, versions: Mapping[str, str]) -> list[str]:
    """Find the requirements of the release in the output of pip that no computer can meet.

    That pip reports a conflict and names a package of the release is not enough. It does the same when the index lacks
    one of the files, or when a constraint of the operator is in the way.
    """
    ranges = {name: [f"=={version}"] for name, version in versions.items()}
    lines: dict[str, list[str]] = {}
    pattern = r"^ +(([\w.-]+)(?:\[.*?\])? (\S+) depends on ([\w.-]+)(?:\[.*?\])?([^;@\n]*).*)$"
    for line, package, version, needed, wanted in re.findall(pattern, printed, re.MULTILINE):
        if versions.get(package) == version:
            ranges.setdefault(needed, []).append(wanted)
            lines.setdefault(needed, []).append(line)
    return [line for needed, found in lines.items() if exclude_each_other(ranges[needed]) for line in found]


def exclude_each_other(ranges: Iterable[str]) -> bool:
    """Say whether no version is in all of these ranges, such as `<0.15.0 and >=0.14.1`.

    A part that the kit cannot read, such as `==0.14.*`, excludes nothing.
    """
    lowest, highest = [], []
    parts = re.findall(r"([<>=~!]+)(\d+(?:\.\d+)*)(?:rc(\d+))?(?![\w.*!+-])", " ".join(ranges))
    for sign, number, candidate in parts:
        release = tuple(map(int, re.sub(r"(\.0+)+$", "", number).split(".")))  # 9.0 is the same as 9
        stage = int(candidate) if candidate else math.inf
        if sign in (">=", ">", "==", "~="):
            lowest.append((release, stage, int(sign == ">")))
        if sign in ("<=", "=="):
            highest.append((release, stage, 0))
        if sign == "<":  # PEP 440: this leaves out the candidates of a final version, too
            highest.append((release, stage if candidate else 0, -1))
    return bool(lowest and highest) and max(lowest) > min(highest)


def read_pip_report(path: Path) -> tuple[str, list[dict[str, str | None]], dict[str, str]]:
    """Return where the packages came from, the files of Evidentia, and the versions of all other packages."""
    entries = {
        entry["metadata"]["name"].lower().replace("_", "-"): entry
        for entry in json.loads(path.read_text(encoding="utf-8"))["install"]
    }
    # A release that does not bring all of its packages fails in scenario 0.
    downloads = [entries.pop(name)["download_info"] for name in PACKAGES if name in entries]
    hosts = {urllib.parse.urlsplit(download["url"]).hostname for download in downloads}
    files = [
        # Only the path has the name of the file. What follows it can be a signature for a private index.
        {
            "name": urllib.parse.urlsplit(download["url"]).path.rsplit("/", 1)[-1],
            # pip repeats the hash that the index gives for the file, which can be another one.
            "sha256": download["archive_info"].get("hashes", {}).get("sha256"),
        }
        for download in downloads
    ]
    source = "PyPI" if hosts == {"files.pythonhosted.org"} else "a package index other than PyPI"
    return source, files, {name: entry["metadata"]["version"] for name, entry in sorted(entries.items())}


def look_at(target: Target, redact: Redactor) -> dict[str, Any]:
    """Ask the tested environment what it is."""
    answer = target.ask(PROBE)
    try:
        found = json.loads(answer.stdout)
    except ValueError:
        raise KitError(f"The tested Python does not answer: {answer.stderr.decode(errors='replace').strip()}") from None
    if target.container is None:
        target.published = not found["from_file"]
        for prefix in found["prefixes"]:
            redact.hide_folder(prefix, "<python>")
    if "evidentia" not in found["packages"]:
        raise KitError(
            "Evidentia is not installed for this Python. With pipx or uv tool, name the Python of that environment: "
            "--installed PATH"
        )
    if not found["work_folder_ready"]:
        raise KitError(
            "The container cannot use the temporary folder of the kit. The Docker engine has to run on this computer, "
            "and has to be allowed to share that folder."
        )
    target.command = found["command"]
    return found


def test(arguments: argparse.Namespace, root: Path, report: Report, redact: Redactor) -> None:
    announce(report.scenarios[0])
    if arguments.installed:
        python = Path(os.path.abspath(shutil.which(arguments.installed) or arguments.installed))
        hide_python(python, redact)
        target = Target(python, root / "work")
    elif arguments.image:
        target = open_image(arguments.image, root, report.scenarios[0], redact)
    else:
        installed = install(arguments, root, report.scenarios[0], redact)
        if installed is None:
            report.scenarios[0].finished = True
            return
        target = installed
    user_base = target.variables.get("PYTHONUSERBASE", "")
    if os.path.isabs(user_base):
        redact.hide_folder(user_base, "<user packages>")
    found = look_at(target, redact)
    sample = base64.b64decode(found["sample"]) if found["sample"] else None
    report.tested = {
        "from": target.source,
        **{name: found[name] for name in ("operating_system", "architecture", "python", "packages")},
        # uv leaves its name in an environment, and no version.
        "installer": {name: value or UNKNOWN for name, value in found["installer"].items()},
        "files": list(target.files),
        "other_packages": target.other_packages,
        "sample_inventory": sample and fingerprint(sample),
        "container": target.container,
        "variables_set_by_the_kit": {name: redact(value, names=False) for name, value in target.variables.items()},
    }
    if target.container is None and not found["files_listed"]:
        raise KitError(
            "This installation of Evidentia has no list of its files, so the kit cannot find its command. Test one "
            "that was made with pip, pipx or uv."
        )
    name, reason = choose_set(found["packages"]["evidentia"], arguments.expect, target.published)
    report.expected = {"release": name, "reason": reason}
    bench = Bench(target, EXPECTED[name], report.tested, sample)
    for scenario in report.scenarios:
        if scenario.number:
            announce(scenario)
        scenario.play(scenario, bench)
        scenario.finished = True
        if not scenario.number and not scenario.steps[-1].answer.started:
            return  # every other command would end in the same way, or keep the operator waiting again


def announce(scenario: Scenario) -> None:
    print(f"{scenario.number} {scenario.title} ...", file=sys.stderr, flush=True)


def show(text: str) -> None:
    """Print, also to a console that does not know every character of an output."""
    encoding = sys.stdout.encoding or "utf-8"
    print(text.encode(encoding, errors="replace").decode(encoding))


def main(argv: Sequence[str] | None = None) -> int:
    if sys.version_info[:2] < MINIMUM_PYTHON:
        print("The kit needs Python {}.{} or later.".format(*MINIMUM_PYTHON), file=sys.stderr)
        return COULD_NOT_RUN
    arguments = read_arguments(argv)
    try:
        arguments.report_dir.mkdir(parents=True)
    except OSError as error:
        print(f"The report folder cannot be made: {error}", file=sys.stderr)
        return COULD_NOT_RUN
    root = Path(tempfile.mkdtemp(prefix="evidentia-kit-")).resolve()
    redact = redactor_for(root)
    report = Report()
    try:
        for folder in ("work", "work/home", "work/tmp", "work/stores"):
            (root / folder).mkdir()
        # Evidentia looks for this file in the current folder and all folders above it.
        (root / "work" / "evidentia.yaml").touch()
        test(arguments, root, report, redact)
    except KitError as error:
        report.problem = str(error)
    except KeyboardInterrupt:
        report.problem = "The run was stopped before its end."
    except Exception as error:  # a mistake in the kit must not cost the operator the report
        report.problem = f"The kit itself failed with {type(error).__name__}: {error}"
    finally:
        if arguments.keep_work_folder:
            print(f"The temporary folder is still there: {root}", file=sys.stderr)
        else:
            shutil.rmtree(root, ignore_errors=True)
    hide_variables(redact)  # at the end, because a folder keeps its first label and that one says more
    record = report.record(redact)
    summary = summarize(record)
    content = json.dumps(record, indent=2, ensure_ascii=False) + "\n"
    # An output can have half a character in it, which UTF-8 has no bytes for.
    for name, text in (("report.json", content), ("summary.md", summary)):
        (arguments.report_dir / name).write_bytes(text.encode("utf-8", errors="backslashreplace"))
    report.save_copies(arguments.report_dir, redact)
    show(summary)
    print(f"The report is in {arguments.report_dir}", file=sys.stderr)
    return report.outcome()[1]


if __name__ == "__main__":
    sys.exit(main())
