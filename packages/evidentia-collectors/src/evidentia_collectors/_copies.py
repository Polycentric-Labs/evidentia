"""Findings that a scan export lists more than once."""

from __future__ import annotations

import xml.etree.ElementTree as ET
from collections.abc import Sequence

from evidentia_core.models.finding import SecurityFinding
from evidentia_core.oscal.digest import digest_json, digest_model

from evidentia_collectors._run_record import RunRecord


def entry_sha256(entry: ET.Element, *, without: str = "") -> str:
    """Hash an entry of an export with everything in it, also what the ingest does not read.

    ``without`` names an attribute of the entry to leave out, such as an id
    that differs between two listings of the same entry.
    """
    # With the number of children, the flat list says as much as the tree. Recursion
    # would fail on an export that nests deeply.
    nodes = [[node.tag, node.attrib, node.text, node.tail, len(node)] for node in entry.iter()]
    attributes = {name: value for name, value in entry.attrib.items() if name != without}
    # The text after the entry belongs to the list around it.
    nodes[0] = [entry.tag, attributes, entry.text, None, len(entry)]
    return digest_json(nodes)


def without_copies(findings: Sequence[SecurityFinding], record: RunRecord, what: str) -> list[SecurityFinding]:
    """Return each finding once, and record a warning that counts the exact copies.

    A document that embeds the findings counts a copy once. If the run counted
    it again, the document would look as if it had lost a finding.

    The findings must hold a hash of their entry (``entry_sha256``). Without it,
    two entries whose difference the finding does not show would pass as copies.
    """
    found = {digest_model(finding): finding for finding in findings}
    if copies := len(findings) - len(found):
        record.warn(f"{what}: {copies} of {len(findings)} gave an exact copy of another finding, which was left out")
    return list(found.values())
