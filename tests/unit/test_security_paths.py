"""Tests for ``evidentia_core.security.paths.validate_within``."""

from __future__ import annotations

import os
import pkgutil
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


@pytest.mark.skipif(sys.platform == "win32", reason="symlink creation requires elevated privileges on Windows")
def test_follows_a_link_that_stays_inside(tmp_path: Path) -> None:
    store = tmp_path / "store"
    (store / "v1").mkdir(parents=True)
    os.symlink("v1", store / "current")
    os.symlink(store, tmp_path / "link-to-store")

    expected = store.resolve() / "v1" / "report.json"
    assert validate_within(store / "current" / "report.json", store) == expected
    assert validate_within(tmp_path / "link-to-store" / "v1" / "report.json", tmp_path / "link-to-store") == expected


@pytest.mark.skipif(sys.platform == "win32", reason="Windows collapses the path before it follows a link")
@pytest.mark.parametrize("tail", ["loop/../out/secret.json", "detour/secret.json", "loop"])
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


@pytest.mark.skipif(sys.platform == "win32", reason="Windows resolves a path as a whole")
def test_rejects_an_escape_behind_a_step_that_is_too_long(tmp_path: Path) -> None:
    """The system follows links one at a time and never sees the long path that ``realpath`` puts together."""
    store = tmp_path.resolve() / "store"
    store.mkdir()
    secret = tmp_path.resolve() / "secret.json"
    secret.write_text("{}", encoding="utf-8")
    folder, steps = store, "abcdefghijklmnop"
    for step in steps:
        (folder / ("d" * 247)).mkdir()
        (folder / step).symlink_to("d" * 247)
        folder /= step
    (folder / ("l" * 250)).symlink_to("/")
    top, *rest = secret.parts[1:]
    (store / top).symlink_to("/".join([*steps, "l" * 250, *[".."] * (len(steps) + 1), top]))
    candidate = store.joinpath(top, *rest)
    assert candidate.samefile(secret)

    with pytest.raises(PathTraversalError):
        validate_within(candidate, store)


@pytest.mark.skipif(sys.platform != "win32", reason="Only Windows ignores case")
def test_checks_the_path_that_it_returns(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """A folder on Windows can be case-sensitive, and then STORE and store are two folders in it."""
    realpath = os.path.realpath

    def with_a_junction_in_store(path: Path | str) -> str:
        return realpath(str(path).replace("\\store\\out", "\\outside"))

    monkeypatch.setattr(os.path, "realpath", with_a_junction_in_store)

    with pytest.raises(PathTraversalError):
        validate_within(tmp_path / "STORE" / "out" / "secret.json", tmp_path / "store")


def test_rejects_a_nul_character(tmp_path: Path) -> None:
    with pytest.raises(PathTraversalError):
        validate_within(tmp_path / "report\0.json", tmp_path)


@pytest.mark.skipif(sys.platform == "win32", reason="Windows allows it in a file name")
def test_rejects_half_of_a_surrogate_pair(tmp_path: Path) -> None:
    with pytest.raises(PathTraversalError):
        validate_within(tmp_path / "report\ud800.json", tmp_path)


@pytest.mark.skipif(sys.platform != "win32", reason="A letter with a colon names a drive on Windows only")
def test_looks_for_links_below_the_root_only(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """``os.path.join`` drops everything before a name like ``d:notes``."""
    root = os.path.realpath(tmp_path)
    (tmp_path / "a").mkdir()
    # Python 3.12 refuses the path if it is missing. This writes a second stream of the file "d".
    Path(f"{root}/a/d:notes").write_text("", encoding="utf-8")
    asked: list[str] = []

    def islink(path: str) -> bool:
        asked.append(path)
        return False

    monkeypatch.setattr(os.path, "islink", islink)

    validate_within(Path(f"{root}/a/d:notes/b"), tmp_path)

    assert asked == [rf"{root}\a", rf"{root}\a\d:notes", rf"{root}\a\d:notes\b"]


@pytest.mark.parametrize("name", ["store-old", "store.json", "stor"])
def test_rejects_a_neighbor_with_a_similar_name(tmp_path: Path, name: str) -> None:
    with pytest.raises(PathTraversalError):
        validate_within(tmp_path / name, tmp_path / "store")


@pytest.mark.skipif(sys.platform != "win32", reason="Only Windows has shares")
def test_rejects_a_share_with_a_similar_name(monkeypatch: pytest.MonkeyPatch) -> None:
    """Windows gives the name of a share that it can reach without a separator at the end."""
    share = Path(r"\\server\evidence")
    monkeypatch.setattr(os.path, "realpath", lambda path: str(path).rstrip(os.sep))
    monkeypatch.setattr(os.path, "islink", lambda path: False)

    assert validate_within(share / "report.json", share) == share / "report.json"
    monkeypatch.setattr(
        os.path, "realpath", lambda path: str(path).replace("Z:", r"\\server\evidence-old").rstrip(os.sep)
    )
    with pytest.raises(PathTraversalError):
        validate_within(Path(r"Z:\report.json"), share)


@pytest.fixture()
def asked(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    """Collect the paths that the system would be asked about, and ask it nothing."""
    paths: list[str] = []

    def realpath(path: str | Path) -> str:
        paths.append(str(path))
        return os.path.normpath(path)

    monkeypatch.setattr(os.path, "realpath", realpath)
    monkeypatch.setattr(os.path, "islink", lambda path: False)
    return paths


@pytest.mark.skipif(sys.platform != "win32", reason="Only Windows has shares")
def test_accepts_the_share_behind_a_mapped_drive(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(os.path, "realpath", lambda path: str(path).replace("Z:", r"\\server\evidence"))
    monkeypatch.setattr(os.path, "islink", lambda path: False)
    store = Path("Z:/store")
    report = Path(r"\\server\evidence\store\report.json")

    assert validate_within(store / "report.json", store) == report
    assert validate_within(Path(r"\\SERVER\evidence\store\report.json"), store) == report


@pytest.mark.skipif(sys.platform != "win32", reason="Only Windows has shares")
@pytest.mark.parametrize(
    "name",
    [
        r"\\host.example\share\report.json",
        "//host.example/share/report.json",
        r"\/host.example/share\report.json",
        r"\\host.example@8080\share\report.json",
        r"\\?\UNC\host.example\share\report.json",
        "//?/UNC/host.example/share/report.json",
        r"\\.\UNC\host.example\share\report.json",
        r"\??\UNC\host.example\share\report.json",
        r"\\.\pipe\report",
    ],
)
def test_refuses_another_share_without_asking_the_system(name: str, tmp_path: Path, asked: list[str]) -> None:
    """Windows signs in to the host of a share as soon as a program asks about a path there."""
    for candidate in (Path(name), tmp_path / name):
        with pytest.raises(PathTraversalError):
            validate_within(candidate, tmp_path)
    assert [path for path in asked if path[1:3] != ":" + os.sep] == []


@pytest.mark.skipif(sys.platform != "win32", reason="Only Windows has shares")
def test_refuses_a_name_that_windows_cannot_read(
    tmp_path: Path, asked: list[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    """With the current folder on a share, that is one of 32,752 characters. Python 3.12 then returns it as it is."""

    original = pkgutil.resolve_name("ntpath:_getfullpathname")

    def getfullpathname(path: str) -> str:
        if "host.example" in path:
            raise OSError(206, "The filename or extension is too long")
        return str(original(path))

    monkeypatch.setattr("ntpath._getfullpathname", getfullpathname)
    with pytest.raises(PathTraversalError):
        validate_within(Path(r"\??\UNC\host.example\share\report.json"), tmp_path)
    assert [path for path in asked if path[1:3] != ":" + os.sep] == []


@pytest.mark.skipif(sys.platform != "win32", reason="Only Windows has shares")
@pytest.mark.parametrize(
    ("folder", "name"),
    [
        (r"\\server\evidence\store", r"\\server\evidence\store-old\report.json"),
        (r"\\server\evidence\store", r"\\server\evidence\store\..\report.json"),
        (r"\\.\UNC\server\evidence", r"\\.\UNC\host.example\share\report.json"),
        (r"\\?\GLOBALROOT\Device\Mup\server\evidence", r"\\?\GLOBALROOT\Device\Mup\host.example\share\report.json"),
    ],
)
def test_a_path_on_a_share_has_to_name_the_permitted_folder(folder: str, name: str, asked: list[str]) -> None:
    root = Path(folder)
    assert validate_within(root, root) == root
    assert validate_within(root / "report.json", root) == root / "report.json"
    asked.clear()
    with pytest.raises(PathTraversalError):
        validate_within(Path(name), root)
    assert [path for path in asked if not Path(path).is_relative_to(root)] == []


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
