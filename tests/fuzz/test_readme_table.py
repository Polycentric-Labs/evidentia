"""Keep the harness table in this folder's README complete."""

from __future__ import annotations

import re
from pathlib import Path

HERE = Path(__file__).parent


def test_the_readme_table_lists_every_harness() -> None:
    readme = (HERE / "README.md").read_text(encoding="utf-8")
    listed = re.findall(r"^\| `(fuzz_\w+\.py)` \|", readme, flags=re.MULTILINE)
    assert sorted(listed) == sorted(path.name for path in HERE.glob("fuzz_*.py"))
