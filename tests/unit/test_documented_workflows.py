"""The two copies of the workflow that the GitHub Action guide hands out."""

from __future__ import annotations

import re
from pathlib import Path

import pytest
import yaml

GUIDE = Path(__file__).resolve().parents[2] / "docs" / "github-action"


@pytest.mark.parametrize("source", ["README.md", "workflow-example.yml"])
def test_a_pull_request_looks_for_the_baseline_that_a_push_stores(source: str) -> None:
    text = (GUIDE / source).read_text(encoding="utf-8")
    if source.endswith(".md"):
        blocks = re.findall(r"^```yaml\n(.*?)^```", text, re.M | re.S)
        text = next(block for block in blocks if block.startswith("name:"))
    steps = yaml.safe_load(text)["jobs"]["compliance"]["steps"]
    cache = next(step for step in steps if step.get("id") == "baseline")
    # On a push base_ref is empty, and the branch is in ref_name.
    assert cache["with"]["key"] == "evidentia-baseline-${{ github.base_ref || github.ref_name }}"
