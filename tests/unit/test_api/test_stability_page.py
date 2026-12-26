"""docs/api-stability.md, section 6, names every address prefix that the API serves."""

from __future__ import annotations

import re
from pathlib import Path

from evidentia_api.app import create_app

PAGE = Path(__file__).resolve().parents[3] / "docs" / "api-stability.md"


def test_section_6_lists_every_prefix_of_the_api() -> None:
    page = PAGE.read_text(encoding="utf-8")
    table = page.split("\n### 6. REST API URIs\n", 1)[1].split("\n**Stability contract**", 1)[0]
    documented = set(re.findall(r"^\| `(/api/[a-z0-9-]+)` \|", table, re.MULTILINE))

    served = {"/".join(path.split("/")[:3]) for path in create_app().openapi()["paths"]}

    assert documented == served
