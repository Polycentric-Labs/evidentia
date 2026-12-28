"""Who can read the evidence store, and what EVIDENTIA_EVIDENCE_STORE_MODE changes about it."""

from __future__ import annotations

import os
import stat
import sys
from collections.abc import Callable, Iterator
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest
from evidentia.cli.main import app
from evidentia_core import evidence_store
from evidentia_core.evidence_store import EvidenceStoreModeError, save_evidence, save_evidence_version_one
from evidentia_core.models.evidence import EvidenceArtifact, EvidenceType
from evidentia_core.release_cadence._limits import start_budget
from evidentia_core.release_cadence._store import admit_root, lexical_store_root, prepare_write_root
from typer.testing import CliRunner

VARIABLE = "EVIDENTIA_EVIDENCE_STORE_MODE"
OPERATOR_MODE = 0o1700  # one that the software never sets, so that a change shows
LINEAGE = "00000000-0000-4000-8000-000000000001"

posix_only = pytest.mark.skipif(sys.platform == "win32", reason="Windows has no mode bits for the group")


def _artifact(version: int = 1) -> EvidenceArtifact:
    return EvidenceArtifact(
        id=LINEAGE if version == 1 else f"00000000-0000-4000-8000-00000000000{version}",
        lineage_id=LINEAGE,
        predecessor_id=None if version == 1 else LINEAGE,
        version=version,
        title="Access review",
        evidence_type=EvidenceType.CONFIGURATION,
        source_system="example",
        collected_at=datetime(2026, 12, 1, tzinfo=UTC),
        collected_by="example",
        content={"reviewed": True},
    )


def _create(store: Path) -> Path:
    return save_evidence(_artifact(), store)


def _create_version_one(store: Path) -> Path:
    return save_evidence_version_one(_artifact(), store).path


both_ways = pytest.mark.parametrize("save", [_create, _create_version_one])


def _mode(path: Path) -> int:
    return stat.S_IMODE(path.stat().st_mode)


@pytest.fixture
def umask() -> Iterator[Callable[[int], int]]:
    """Set the umask of the test. An open one must not open the store."""
    before = os.umask(0o022)
    yield os.umask
    os.umask(before)


@pytest.fixture
def shared_store(tmp_path: Path) -> Path:
    """A store folder whose group is not the one that new files get by themselves, where that is possible."""
    store = tmp_path / "store"
    store.mkdir()
    if sys.platform != "win32":
        others = [4242] if os.geteuid() == 0 else [gid for gid in os.getgroups() if gid != os.getegid()]
        if others:
            os.chown(store, -1, others[0])
        os.chmod(store, OPERATOR_MODE)
    return store


@posix_only
@both_ways
@pytest.mark.parametrize("mode", [None, "", "owner"])
def test_only_the_owner_reads_the_evidence_by_default(
    save: Callable[[Path], Path],
    mode: str | None,
    shared_store: Path,
    umask: Callable[[int], int],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    umask(0)
    if mode is not None:
        monkeypatch.setenv(VARIABLE, mode)

    assert _mode(save(shared_store)) == 0o600


@posix_only
@both_ways
@pytest.mark.parametrize("mask", [0, 0o022, 0o077])
def test_a_shared_store_opens_to_its_group_and_to_nobody_else(
    save: Callable[[Path], Path],
    mask: int,
    shared_store: Path,
    umask: Callable[[int], int],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv(VARIABLE, "group")
    umask(mask)

    path = save(shared_store)

    assert (_mode(path), _mode(path.parent)) == (0o640, 0o750)
    assert {path.stat().st_gid, path.parent.stat().st_gid} == {shared_store.stat().st_gid}
    assert _mode(shared_store) == OPERATOR_MODE, "The folder of the store belongs to the operator."
    assert sorted(item.name for item in path.parent.iterdir()) == ["v1.json"]


@posix_only
def test_a_later_version_opens_to_the_group_as_well(shared_store: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv(VARIABLE, "group")
    save_evidence(_artifact(), shared_store)

    path = save_evidence(_artifact(2), shared_store)

    assert (_mode(path), path.stat().st_gid) == (0o640, shared_store.stat().st_gid)


@posix_only
def test_a_new_store_folder_is_closed_to_others(
    tmp_path: Path, umask: Callable[[int], int], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv(VARIABLE, "group")
    umask(0)

    save_evidence(_artifact(), tmp_path / "new" / "store")

    assert _mode(tmp_path / "new" / "store") == 0o750


@posix_only
def test_a_folder_that_passes_its_group_on_keeps_doing_so(shared_store: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """New files and folders then get the group of the store by themselves.

    Linux needs the setgid bit for that and gives it to a new folder. macOS always
    passes the group on and gives a new folder no such bit.
    """
    monkeypatch.setenv(VARIABLE, "group")
    os.chmod(shared_store, 0o2700)
    (shared_store / "by-hand").mkdir()
    bit = _mode(shared_store / "by-hand") & stat.S_ISGID

    folder = save_evidence(_artifact(), shared_store).parent
    (folder / "by-hand").mkdir()

    assert _mode(folder) == 0o750 | bit
    assert (folder / "by-hand").stat().st_gid == shared_store.stat().st_gid


@posix_only
@both_ways
def test_nothing_is_saved_when_the_group_cannot_be_set(
    save: Callable[[Path], Path], shared_store: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def refuse(*args: Any, **options: Any) -> None:
        raise PermissionError("Operation not permitted")

    monkeypatch.setenv(VARIABLE, "group")
    monkeypatch.setattr(evidence_store.os, "chmod", refuse)

    with pytest.raises(EvidenceStoreModeError, match="group") as caught:
        save(shared_store)

    assert str(shared_store) in str(caught.value) and "Nothing was saved" in str(caught.value)
    assert list(shared_store.iterdir()) == []


@posix_only
@both_ways
def test_an_account_outside_the_group_leaves_no_folder(
    save: Callable[[Path], Path], shared_store: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The system takes the setgid bit away from such an account and reports no error."""
    os.chmod(shared_store, 0o2700)
    monkeypatch.setenv(VARIABLE, "group")
    chmod, mkdir = os.chmod, Path.mkdir

    def mkdir_as_on_linux(folder: Path, *args: Any, **options: Any) -> None:
        mkdir(folder, *args, **options)
        chmod(folder, _mode(folder) | stat.S_ISGID)  # macOS does not pass the bit on.

    monkeypatch.setattr(Path, "mkdir", mkdir_as_on_linux)
    monkeypatch.setattr(evidence_store.os, "chmod", lambda path, mode: chmod(path, mode & ~stat.S_ISGID))

    with pytest.raises(EvidenceStoreModeError, match="has to be a member"):
        save(shared_store)

    assert list(shared_store.iterdir()) == []


@posix_only
def test_a_file_that_cannot_be_shared_is_not_published(shared_store: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv(VARIABLE, "group")
    save_evidence(_artifact(), shared_store)

    def refuse(*args: Any, **options: Any) -> None:
        raise PermissionError("Operation not permitted")

    monkeypatch.setattr(evidence_store.os, "chmod", refuse)
    with pytest.raises(EvidenceStoreModeError):
        save_evidence(_artifact(2), shared_store)

    assert [item.name for item in (shared_store / LINEAGE).iterdir()] == ["v1.json"]


@both_ways
@pytest.mark.parametrize("mode", ["everyone", "GROUP", "0644", " "])
def test_an_unknown_mode_is_refused_before_anything_is_written(
    save: Callable[[Path], Path], mode: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv(VARIABLE, mode)

    with pytest.raises(EvidenceStoreModeError, match=VARIABLE) as caught:
        save(tmp_path / "store")

    assert '"owner"' in str(caught.value) and '"group"' in str(caught.value)
    assert not (tmp_path / "store").exists()


def test_the_command_line_says_what_is_wrong_with_the_mode(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv(VARIABLE, "everyone")
    file = tmp_path / "evidence.json"
    file.write_text(_artifact().model_dump_json(), encoding="utf-8")

    result = CliRunner().invoke(app, ["evidence", "save", str(file), "--store-dir", str(tmp_path / "store")])

    assert (result.exit_code, result.stdout) == (1, "")
    assert result.stderr.strip() == (
        f'Error: {VARIABLE} must be "owner" or "group", not {"everyone"!r}. Nothing was saved.'
    )


@pytest.mark.skipif(sys.platform != "win32", reason="only Windows leaves this to the folder")
@both_ways
def test_windows_leaves_the_access_to_the_folder(
    save: Callable[[Path], Path], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv(VARIABLE, "group")

    assert save(tmp_path / "store").is_file()


@posix_only
@pytest.mark.parametrize("tenant", [None, "example"])
def test_release_records_open_to_the_group_of_the_store(
    tenant: str | None, shared_store: Path, umask: Callable[[int], int], monkeypatch: pytest.MonkeyPatch
) -> None:
    """This collector creates the folders of the store itself, and a tenant has one of its own."""
    monkeypatch.setenv(VARIABLE, "group")
    umask(0)
    base = shared_store if tenant else shared_store / "new"
    budget = start_budget()

    root = prepare_write_root(admit_root(lexical_store_root(str(base), tenant=tenant), budget), budget).path

    group = shared_store.stat().st_gid if tenant else root.stat().st_gid
    created = [root, root.parent] if tenant else [root]
    assert [(_mode(folder), folder.stat().st_gid) for folder in created] == [(0o750, group)] * len(created)
    path = save_evidence_version_one(_artifact(), root).path
    assert (_mode(path), path.stat().st_gid) == (0o640, group)
