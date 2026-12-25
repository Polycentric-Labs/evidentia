"""Hold the operator guide, ``docs/fedramp-ksi.md``, to the pinned FedRAMP data.

The guide is written by hand. A re-sync can change what FedRAMP requires and
leave the page behind, so the parts that restate the data are checked here.
"""

from __future__ import annotations

import re
from datetime import UTC, datetime
from pathlib import Path

import pytest
import yaml
from evidentia_core.fedramp import (
    build_sdr_document,
    load_frr_catalog,
    load_ksi_catalog,
    validate_sdr_document,
)
from evidentia_core.models.fedramp_ksi import FrrRequirementEntry, KsiStatusDocument

GUIDE = Path(__file__).resolve().parents[3] / "docs" / "fedramp-ksi.md"


def _indicators(force: str, cls: str) -> set[str]:
    """Ids with this force for one class.

    Guidance opens with, for example, "Force: MAY for Class A; MUST for
    Classes B, C, and D." or with "Force: MUST." when no class differs.
    """
    found: set[str] = set()
    for control in load_ksi_catalog().controls:
        sentence = (control.guidance or "").split("\n\n")[0].removeprefix("Force: ")
        for part in sentence.split("; "):
            if part.startswith(force) and cls in (re.findall(r"\b[A-D]\b", part) or "ABCD"):
                found.add(control.id)
    return found


def _template() -> str:
    [block] = re.findall(r"```yaml\n(.*?)```", GUIDE.read_text(encoding="utf-8"), re.DOTALL)
    return str(block)


@pytest.mark.parametrize("cls", ["A", "B", "C", "D"])
def test_class_table_matches_the_catalog(cls: str) -> None:
    guide = GUIDE.read_text(encoding="utf-8")
    row = re.search(rf"^\| {cls} \| (\d+)([^|]*) \| (\d+)([^|]*) \|$", guide, re.MULTILINE)
    assert row, f"the guide has no row for Class {cls}"
    required, required_ids, optional, optional_ids = row.groups()
    for count, cell, force in ((required, required_ids, "MUST"), (optional, optional_ids, "MAY")):
        expected = _indicators(force, cls)
        assert int(count) == len(expected)
        # A cell names all of its indicators or none of them.
        assert set(re.findall(r"`(KSI-[A-Z-]+)`", cell)) in (set(), expected)


def test_template_is_a_valid_status_file() -> None:
    status = KsiStatusDocument.model_validate(yaml.safe_load(_template()))
    document = build_sdr_document(status, last_updated=datetime(2026, 12, 25, tzinfo=UTC))
    assert validate_sdr_document(document) == []


def test_operators_are_told_what_a_partial_implementation_needs() -> None:
    """SDR-CSO-FRR asks for this since CR26.v33. Neither half is enough alone."""
    rule = next(c for c in load_frr_catalog().controls if c.id == "SDR-CSO-FRR")
    assert "partial implementations must include both" in (rule.guidance or "")
    field = FrrRequirementEntry.model_fields["implementation"].description or ""
    for text in (_template(), field):
        assert "partial implementation needs both" in text
