"""Tests for ``evidentia_core.security.paths.validate_within``."""

from __future__ import annotations

import os
import sys
from pathlib import Path

import pytest
from evidentia_core.security.paths import (
    PathTraversalError,
    validate_within,
)


def test_returns_resolved_path_for_descendant(tmp_path: Path) -> None:
    safe_root = tmp_path
    candidate = safe_root / "report.json"
    candidate.write_text("{}", encoding="utf-8")

    resolved = validate_within(candidate, safe_root)

    assert resolved == candidate.resolve()
    assert resolved.is_file()


def test_returns_resolved_path_for_nested_descendant(tmp_path: Path) -> None:
    safe_root = tmp_path
    nested = safe_root / "a" / "b" / "c.json"
    nested.parent.mkdir(parents=True)
    nested.write_text("{}", encoding="utf-8")

    resolved = validate_within(nested, safe_root)

    assert resolved == nested.resolve()


def test_returns_resolved_path_for_root_itself(tmp_path: Path) -> None:
    resolved = validate_within(tmp_path, tmp_path)

    assert resolved == tmp_path.resolve()


def test_accepts_nonexistent_descendant(tmp_path: Path) -> None:
    """New-file write destinations must validate even before they exist."""
    candidate = tmp_path / "new" / "subdir" / "report.json"
    # parent does not exist; file does not exist
    resolved = validate_within(candidate, tmp_path)
    assert resolved == candidate.resolve()


@pytest.mark.skipif(sys.platform != "win32", reason="Only Windows resolves a path in two steps")
def test_accepts_a_path_whose_folder_appears_during_the_check(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import ntpath

    store = tmp_path / "new" / "store"
    final_name = ntpath._getfinalpathname

    def while_another_writer_starts(path: str) -> str:
        try:
            return final_name(path)
        except OSError:
            store.mkdir(parents=True, exist_ok=True)
            raise

    monkeypatch.setattr(ntpath, "_getfinalpathname", while_another_writer_starts)

    assert str(validate_within(store / "lineage", store)) == str(store / "lineage")


def _resolve_to_extended(monkeypatch: pytest.MonkeyPatch, times: int) -> list[Path]:
    """Let the first ``times`` calls of ``os.path.realpath`` answer in the extended form of Windows."""
    realpath = os.path.realpath
    calls: list[Path] = []

    def extended(path: Path) -> str:
        answer = realpath(path)
        calls.append(path)
        return "\\\\?\\" + answer if len(calls) <= times else answer

    monkeypatch.setattr(os.path, "realpath", extended)
    return calls


def test_asks_again_after_an_extended_answer(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    expected = tmp_path.resolve() / "report.json"
    _resolve_to_extended(monkeypatch, times=1)

    assert validate_within(tmp_path / "report.json", tmp_path) == expected


def test_refuses_a_path_whose_answer_stays_extended(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    candidate = tmp_path / "report.json"
    calls = _resolve_to_extended(monkeypatch, times=3)

    with pytest.raises(PathTraversalError):
        validate_within(candidate, tmp_path)
    assert calls[:3] == [candidate, candidate, candidate]


def test_rejects_dotdot_traversal(tmp_path: Path) -> None:
    safe_root = tmp_path / "store"
    safe_root.mkdir()
    sibling = tmp_path / "outside.json"
    sibling.write_text("secret", encoding="utf-8")
    candidate = safe_root / ".." / "outside.json"

    with pytest.raises(PathTraversalError):
        validate_within(candidate, safe_root)


def test_rejects_absolute_path_outside_root(tmp_path: Path) -> None:
    safe_root = tmp_path / "store"
    safe_root.mkdir()
    elsewhere = tmp_path / "elsewhere.json"
    elsewhere.write_text("x", encoding="utf-8")

    with pytest.raises(PathTraversalError):
        validate_within(elsewhere, safe_root)


@pytest.mark.skipif(
    sys.platform == "win32",
    reason="symlink creation requires elevated privileges on Windows",
)
def test_rejects_symlink_escape(tmp_path: Path) -> None:
    """A symlink inside the safe root that points outside is rejected."""
    safe_root = tmp_path / "store"
    safe_root.mkdir()
    target = tmp_path / "outside.json"
    target.write_text("secret", encoding="utf-8")
    link = safe_root / "trojan.json"
    os.symlink(target, link)

    with pytest.raises(PathTraversalError):
        validate_within(link, safe_root)


@pytest.mark.skipif(sys.platform == "win32", reason="Windows collapses the path before it follows a link")
@pytest.mark.parametrize("tail", ["loop/../out/secret.json", "detour/secret.json"])
def test_rejects_an_escape_behind_a_link_that_leads_back_to_itself(tmp_path: Path, tail: str) -> None:
    store = tmp_path / "store"
    outside = tmp_path / "outside"
    for folder in (store, outside):
        folder.mkdir()
    (outside / "secret.json").write_text("{}", encoding="utf-8")
    os.symlink(store / "loop", store / "loop")
    os.symlink(outside, store / "out")
    os.symlink("loop/../out", store / "detour")

    with pytest.raises(PathTraversalError):
        validate_within(store / tail, store)


@pytest.mark.parametrize("name", ["store-old", "store.json", "stor"])
def test_rejects_a_neighbor_with_a_similar_name(tmp_path: Path, name: str) -> None:
    with pytest.raises(PathTraversalError):
        validate_within(tmp_path / name, tmp_path / "store")


def test_the_top_folder_contains_the_whole_drive(tmp_path: Path) -> None:
    top = Path(tmp_path.anchor)

    assert validate_within(tmp_path / "report.json", top) == tmp_path.resolve() / "report.json"
    assert validate_within(top, top) == top


@pytest.mark.skipif(sys.platform != "win32", reason="Only Windows ignores case")
def test_accepts_the_root_in_another_spelling(tmp_path: Path) -> None:
    """Windows cannot tell the real spelling of a folder that does not exist yet."""
    store = tmp_path.resolve() / "Store"

    assert str(validate_within(tmp_path / "STORE" / "report.json", store)) == str(store / "report.json")
    assert str(validate_within(tmp_path / "STORE", store)) == str(store)


@pytest.mark.skipif(sys.platform == "win32", reason="Windows ignores case")
def test_rejects_another_spelling_where_case_matters(tmp_path: Path) -> None:
    with pytest.raises(PathTraversalError):
        validate_within(tmp_path / "STORE" / "report.json", tmp_path / "store")


def test_path_traversal_error_is_value_error_subclass() -> None:
    """Existing ``except ValueError`` handlers must catch traversal errors."""
    assert issubclass(PathTraversalError, ValueError)


def test_error_message_does_not_echo_candidate(tmp_path: Path) -> None:
    """Avoid reflecting the offending input in the error message."""
    safe_root = tmp_path / "store"
    safe_root.mkdir()
    candidate = safe_root / ".." / "secret-attack-string.json"

    with pytest.raises(PathTraversalError) as excinfo:
        validate_within(candidate, safe_root)

    assert "secret-attack-string" not in str(excinfo.value)
