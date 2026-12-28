"""verify-changelog.yml starts when anything that it runs has changed."""

from __future__ import annotations

import ast
import re

import pytest

from ._workflow_step import ROOT, workflow

WORKFLOW = "verify-changelog.yml"


def imported_scripts(script: str) -> set[str]:
    """The files in scripts/ that ``script`` imports, with what those import."""
    found: set[str] = set()
    waiting = [script]
    while waiting:
        tree = ast.parse((ROOT / waiting.pop()).read_text(encoding="utf-8"))
        names = {alias.name for node in ast.walk(tree) if isinstance(node, ast.Import) for alias in node.names}
        names |= {node.module for node in ast.walk(tree) if isinstance(node, ast.ImportFrom) and node.module}
        new = {f"scripts/{name}.py" for name in names if (ROOT / f"scripts/{name}.py").is_file()} - found
        found |= new
        waiting += new
    return found


@pytest.mark.parametrize("event", ["push", "pull_request"])
def test_a_change_to_a_script_that_it_uses_starts_it(event: str) -> None:
    source = workflow(WORKFLOW)
    commands = "\n".join(step.get("run", "") for step in source["jobs"]["verify"]["steps"])
    scripts = set(re.findall(r"\bpython (scripts/\S+\.py)", commands))
    assert len(scripts) == 2, "the search for the scripts of the workflow needs an update"
    for script in sorted(scripts):
        scripts |= imported_scripts(script)
    # YAML 1.1 reads the key "on" as true.
    assert scripts - set(source[True][event]["paths"]) == set()
