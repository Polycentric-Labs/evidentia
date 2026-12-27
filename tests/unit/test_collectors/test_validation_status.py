"""The validation table must cover every collector that writes a run record."""

from __future__ import annotations

import ast
from collections.abc import Iterator
from pathlib import Path

import evidentia_collectors
import pytest
from evidentia_collectors.validation import COLLECTOR_VALIDATION, validation_for

_PACKAGE = Path(evidentia_collectors.__file__).parent


def _modules() -> Iterator[tuple[str, ast.Module]]:
    for path in sorted(_PACKAGE.rglob("*.py")):
        yield path.relative_to(_PACKAGE).as_posix(), ast.parse(path.read_text(encoding="utf-8"))


def _text(node: ast.expr | None) -> str | None:
    return node.value if isinstance(node, ast.Constant) and isinstance(node.value, str) else None


def _literal_member(node: ast.expr) -> str | None:
    """The one string in ``Literal["x"]``, also when it is wrapped in ``Annotated``."""
    for child in ast.walk(node):
        if isinstance(child, ast.Subscript) and isinstance(child.value, ast.Name) and child.value.id == "Literal":
            return _text(child.slice)
    return None


def _declared_ids(tree: ast.Module) -> set[str]:
    """Every collector id a module spells out: constant, keyword, dict key or model field."""
    found: set[str | None] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Assign):
            if any(isinstance(target, ast.Name) and target.id == "COLLECTOR_ID" for target in node.targets):
                found.add(_text(node.value))
        elif isinstance(node, ast.keyword):
            if node.arg == "collector_id":
                found.add(_text(node.value))
        elif isinstance(node, ast.Dict):
            for key, value in zip(node.keys, node.values, strict=True):
                if _text(key) == "collector_id":
                    found.add(_text(value))
        elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name) and node.target.id == "collector_id":
            found.add(_literal_member(node.annotation))
    return {value for value in found if value is not None}


def _builds_a_manifest(tree: ast.Module) -> bool:
    return any(
        isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == "CollectionManifest"
        for node in ast.walk(tree)
    )


def test_every_collector_id_in_the_package_has_an_entry() -> None:
    declared = {collector_id for _, tree in _modules() for collector_id in _declared_ids(tree)}

    assert len(declared) >= 25, "the scan found too few collector ids to be trusted"
    assert declared - set(COLLECTOR_VALIDATION) == set()


def test_every_module_that_builds_a_manifest_declares_its_collector_id() -> None:
    """Without a readable id the table test above could not see the collector."""
    unreadable = [name for name, tree in _modules() if _builds_a_manifest(tree) and not _declared_ids(tree)]

    assert unreadable == []


def test_the_table_has_no_entry_for_a_collector_that_does_not_exist() -> None:
    declared = {collector_id for _, tree in _modules() for collector_id in _declared_ids(tree)}

    assert set(COLLECTOR_VALIDATION) - declared == set()


def test_an_unlisted_collector_cannot_get_a_status() -> None:
    with pytest.raises(LookupError, match="no-such-collector"):
        validation_for("no-such-collector")


def test_no_collector_claims_a_live_run_this_repository_does_not_record() -> None:
    """Raise this set only together with the document that records the run."""
    live = {collector_id for collector_id, status in COLLECTOR_VALIDATION.items() if status.basis == "live"}

    assert live == set()
