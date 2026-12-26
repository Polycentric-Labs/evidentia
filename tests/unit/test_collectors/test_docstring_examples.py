"""The examples in the library docstrings keep the record of the run.

People copy an example. ``collect()`` returns the findings alone, so code that
starts from such an example cannot notice that a run read only a part.
"""

from __future__ import annotations

import ast
import re
from pathlib import Path

import evidentia_collectors

_PACKAGE = Path(evidentia_collectors.__file__).parent
_FINDINGS_ALONE = re.compile(r"^\s*findings\s*=.*\.collect(?:_all)?\(", re.MULTILINE)
_WITH_RECORD = re.compile(r"^\s*findings,\s*manifest\b.*=", re.MULTILINE)


def _docstrings_showing(example: re.Pattern[str]) -> dict[str, str]:
    """Return the docstrings that contain ``example``, by module and name."""
    found = {}
    for path in sorted(_PACKAGE.rglob("*.py")):
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            if not isinstance(node, ast.Module | ast.ClassDef | ast.FunctionDef):
                continue
            text = ast.get_docstring(node) or ""
            if example.search(text):
                found[f"{path.relative_to(_PACKAGE).as_posix()} {getattr(node, 'name', '')}".strip()] = text
    return found


def test_no_example_drops_the_record_of_the_run() -> None:
    assert list(_docstrings_showing(_FINDINGS_ALONE)) == []


def test_every_example_checks_whether_the_run_is_complete() -> None:
    examples = _docstrings_showing(_WITH_RECORD)

    assert "okta/__init__.py" in examples
    assert [place for place, text in examples.items() if "is_complete" not in text] == []
