"""The pages that list the bundled cadences list all of them, under their current names."""

from __future__ import annotations

import re
from pathlib import Path

import pytest
from evidentia_core.conmon import BUNDLED_CADENCES

DOCS = Path(__file__).resolve().parents[3] / "docs"


@pytest.mark.parametrize("page", ["conmon-runbook.md", "wiki/2-guides/conmon-deployment.md"])
def test_the_cadence_table_matches_the_code(page: str) -> None:
    sections = re.split(r"^## ", (DOCS / page).read_text(encoding="utf-8"), flags=re.M)
    section = next(text for text in sections if re.match(r"(the )?bundled cadence", text, re.I))
    listed = re.findall(r"^\| `([^`]+)` \| ([^ |]+) \|", section, re.M)

    assert sorted(listed) == sorted((cadence.slug, cadence.framework) for cadence in BUNDLED_CADENCES)
