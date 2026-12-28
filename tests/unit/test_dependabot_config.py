"""Which files Dependabot looks at."""

from __future__ import annotations

from glob import glob
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[2]


def test_dependabot_updates_the_actions_that_this_repository_offers() -> None:
    """/ stands for the workflows. Every other folder with an action has to be in the list.

    Dependabot expands the wildcards of ``directories`` with Ruby's Dir.glob, without the leading slash and
    with hidden folders, as this test does. It takes ``directory`` as it is.
    """
    source = yaml.safe_load((ROOT / ".github/dependabot.yml").read_text(encoding="utf-8"))
    [actions] = [entry for entry in source["updates"] if entry["package-ecosystem"] == "github-actions"]
    found = {
        Path(folder).as_posix()
        for pattern in actions.get("directories", [])
        for folder in glob(pattern.strip("/") or ".", root_dir=ROOT, include_hidden=True)
    }

    offered = {file.parent.relative_to(ROOT).as_posix() for file in (ROOT / ".github").rglob("action.y*ml")}
    assert ".github/actions/gap-analysis" in offered
    assert {".", *offered} <= found
