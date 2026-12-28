"""Unit tests for evidentia_core.security.atomic_write (v0.9.5 P1.5)."""

from __future__ import annotations

import os
import re
import stat
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest.mock import patch

import pytest
from evidentia_core.security import atomic_write_text
from evidentia_core.security.atomic_write import atomic_write_text as direct_import
from evidentia_core.security.atomic_write import read_shared_text

posix_only = pytest.mark.skipif(sys.platform == "win32", reason="Windows has no mode bits for the group")


def _file_of_another_group(folder: Path, mode: int) -> tuple[Path, int]:
    """A file whose group is not the one that a new file gets."""
    path = folder / "state.json"
    path.write_text("old", encoding="utf-8")
    own = path.stat().st_gid
    group = own + 1 if os.geteuid() == 0 else next((other for other in os.getgroups() if other != own), None)
    if group is None:
        pytest.skip("this account is in one group only")
    os.chown(path, -1, group)
    path.chmod(mode)
    return path, group


def _is_temporary(path: Path) -> bool:
    return re.fullmatch(r"\.evidentia-[0-9a-f]{16}\.tmp", path.name) is not None


class TestAtomicWriteBasics:
    def test_writes_content(self, tmp_path: Path) -> None:
        path = tmp_path / "state.json"
        atomic_write_text(path, '{"key": "value"}')
        assert path.read_text(encoding="utf-8") == '{"key": "value"}'

    def test_overwrites_existing_file(self, tmp_path: Path) -> None:
        path = tmp_path / "state.json"
        path.write_text("old content", encoding="utf-8")
        atomic_write_text(path, "new content")
        assert path.read_text(encoding="utf-8") == "new content"

    def test_creates_parent_directory(self, tmp_path: Path) -> None:
        path = tmp_path / "nested" / "subdir" / "state.json"
        assert not path.parent.exists()
        atomic_write_text(path, "content")
        assert path.read_text(encoding="utf-8") == "content"
        assert path.parent.is_dir()

    def test_custom_encoding(self, tmp_path: Path) -> None:
        path = tmp_path / "state.txt"
        atomic_write_text(path, "héllo", encoding="latin-1")
        assert path.read_bytes() == b"h\xe9llo"

    def test_import_via_package_alias(self) -> None:
        """The helper is re-exported from ``evidentia_core.security``
        alongside FileLock + validate_within. Importing via the
        package surface MUST resolve to the same callable as importing
        the module directly."""
        assert atomic_write_text is direct_import


class TestAtomicWriteCleanup:
    def test_removes_orphaned_tmp_on_write_failure(self, tmp_path: Path) -> None:
        """If the .tmp file write fails (e.g., disk full), the .tmp
        file is removed before re-raising — sidecar artifacts don't
        accumulate across failures."""
        path = tmp_path / "state.json"
        # Patch Path.write_text to raise OSError after creating the file.
        original_write_text = Path.write_text

        def failing_write_text(self: Path, *args: object, **kwargs: object) -> int:
            if _is_temporary(self):
                # Create the file, then fail — simulates partial-write
                # disk-full scenario.
                self.touch()
                raise OSError("simulated disk full")
            return original_write_text(self, *args, **kwargs)  # type: ignore[arg-type]

        with (
            patch.object(Path, "write_text", failing_write_text),
            pytest.raises(OSError, match="simulated disk full"),
        ):
            atomic_write_text(path, "content")

        # Both the destination and the .tmp sidecar should be absent.
        assert list(tmp_path.iterdir()) == []

    def test_removes_orphaned_tmp_on_replace_failure(self, tmp_path: Path) -> None:
        """If os.replace fails (e.g., cross-filesystem rename in some
        edge case), the .tmp sidecar is cleaned up."""
        path = tmp_path / "state.json"

        original_replace = Path.replace

        def failing_replace(self: Path, target: Path) -> Path:
            if _is_temporary(self):
                raise OSError("simulated replace failure")
            return original_replace(self, target)

        with (
            patch.object(Path, "replace", failing_replace),
            pytest.raises(OSError, match="simulated replace failure"),
        ):
            atomic_write_text(path, "content")

        assert list(tmp_path.iterdir()) == []

    def test_cleanup_suppresses_secondary_oserror(self, tmp_path: Path) -> None:
        """If the .tmp cleanup itself fails (e.g., already-deleted by
        a parallel cleanup), the secondary OSError is suppressed and
        the original exception propagates."""
        path = tmp_path / "state.json"

        original_write_text = Path.write_text
        original_unlink = Path.unlink

        def failing_write_text(self: Path, *args: object, **kwargs: object) -> int:
            if _is_temporary(self):
                raise OSError("primary failure")
            return original_write_text(self, *args, **kwargs)  # type: ignore[arg-type]

        def failing_unlink(self: Path, missing_ok: bool = False) -> None:
            if _is_temporary(self):
                raise OSError("secondary cleanup failure")
            return original_unlink(self, missing_ok=missing_ok)

        with (
            patch.object(Path, "write_text", failing_write_text),
            patch.object(Path, "unlink", failing_unlink),
            pytest.raises(OSError, match="primary failure"),
        ):
            # Primary exception propagates; secondary is suppressed.
            atomic_write_text(path, "content")


class TestAtomicWriteSemantics:
    def test_no_partial_writes_observable(self, tmp_path: Path) -> None:
        """Under interrupted-write scenarios, a reader sees either
        the old content or the new content, never a partial state.

        This is the core guarantee that the .tmp + os.replace dance
        provides. We model "interruption" by checking that the file
        is never observed missing after the first successful write.
        """
        path = tmp_path / "state.json"
        atomic_write_text(path, "v1")
        # File exists with v1 content
        assert path.read_text(encoding="utf-8") == "v1"
        atomic_write_text(path, "v2")
        # File still exists, now with v2 content
        assert path.exists()
        assert path.read_text(encoding="utf-8") == "v2"

    def test_every_write_has_a_temporary_name_of_its_own(self, tmp_path: Path) -> None:
        """Two writers of the same file must not share the file they prepare.

        The name is next to the destination, hidden, and ends in .tmp, so that
        a listing of ``*.json`` leaves it out and an operator can recognize a
        leftover.
        """
        path = tmp_path / "state.json"
        write_target: list[Path] = []
        original_write_text = Path.write_text

        def spy_write_text(self: Path, *args: object, **kwargs: object) -> int:
            write_target.append(self)
            return original_write_text(self, *args, **kwargs)  # type: ignore[arg-type]

        with patch.object(Path, "write_text", spy_write_text):
            atomic_write_text(path, "content")
            atomic_write_text(path, "content")

        assert len(set(write_target)) == 2
        assert all(_is_temporary(name) and name.parent == tmp_path for name in write_target)
        assert list(tmp_path.iterdir()) == [path]

    def test_an_interrupted_write_leaves_nothing(self, tmp_path: Path) -> None:
        """Names that are never used again would pile up, so every way out removes the file."""
        path = tmp_path / "state.json"

        def interrupt(self: Path, target: Path) -> Path:
            raise KeyboardInterrupt

        with patch.object(Path, "replace", interrupt), pytest.raises(KeyboardInterrupt):
            atomic_write_text(path, "content")

        assert list(tmp_path.iterdir()) == []

    def test_writers_and_readers_at_the_same_time(self, tmp_path: Path) -> None:
        """Every write succeeds, and every read finds one whole version.

        On Windows a file that somebody reads cannot be replaced, and a file
        that is being replaced cannot be opened. Both last only a moment.
        """
        path = tmp_path / "state.json"
        versions = {str(number) * 20_000 for number in range(4)}
        atomic_write_text(path, "0" * 20_000)
        done = threading.Event()

        def read() -> set[str]:
            seen = set()
            while not done.is_set():
                seen.add(read_shared_text(path))
                time.sleep(0.001)
            return seen

        def write(text: str) -> None:
            for _ in range(25):
                atomic_write_text(path, text)

        with ThreadPoolExecutor() as pool:
            readers = [pool.submit(read) for _ in range(3)]
            writers = [pool.submit(write, text) for text in versions]
            try:
                for writer in writers:
                    writer.result()
            finally:
                done.set()
            assert set().union(*(reader.result() for reader in readers)) <= versions
        assert list(tmp_path.iterdir()) == [path]

    @posix_only
    def test_the_umask_decides_who_can_read(self, tmp_path: Path) -> None:
        before = os.umask(0o027)
        try:
            atomic_write_text(tmp_path / "state.json", "content")
        finally:
            os.umask(before)

        assert stat.S_IMODE((tmp_path / "state.json").stat().st_mode) == 0o640

    @posix_only
    @pytest.mark.parametrize("umask", [0o000, 0o022, 0o077])
    @pytest.mark.parametrize("mode", [0o600, 0o640, 0o664])
    def test_a_file_keeps_its_mode(self, mode: int, umask: int, tmp_path: Path) -> None:
        """Somebody who took the file away from the others does not expect that a save gives it back."""
        path = tmp_path / "state.json"
        path.write_text("old", encoding="utf-8")
        path.chmod(mode)
        prepared: list[int] = []
        original_write_text = Path.write_text

        def spy_write_text(self: Path, *args: object, **kwargs: object) -> int:
            written = original_write_text(self, *args, **kwargs)  # type: ignore[arg-type]
            prepared.append(stat.S_IMODE(self.stat().st_mode))
            return written

        before = os.umask(umask)
        try:
            with patch.object(Path, "write_text", spy_write_text):
                atomic_write_text(path, "new")
        finally:
            os.umask(before)

        assert path.read_text(encoding="utf-8") == "new"
        assert stat.S_IMODE(path.stat().st_mode) == mode
        assert len(prepared) == 1 and not prepared[0] & 0o077  # Nobody else reads the content before that.

    @posix_only
    def test_a_file_keeps_its_group(self, tmp_path: Path) -> None:
        path, group = _file_of_another_group(tmp_path, 0o640)

        atomic_write_text(path, "new")

        status = path.stat()
        assert (status.st_gid, stat.S_IMODE(status.st_mode)) == (group, 0o640)

    @posix_only
    @pytest.mark.parametrize(("mode", "expected"), [(0o660, 0o600), (0o664, 0o644), (0o640, 0o600)])
    def test_a_group_that_cannot_be_kept_gives_nothing_to_the_new_one(
        self, mode: int, expected: int, tmp_path: Path
    ) -> None:
        """The group of the writer gets what everybody has, because nobody gave it more."""
        path, group = _file_of_another_group(tmp_path, mode)

        with patch.object(os, "chown", side_effect=PermissionError("not a member of the group")):
            atomic_write_text(path, "new")

        status = path.stat()
        assert path.read_text(encoding="utf-8") == "new"
        assert status.st_gid != group and stat.S_IMODE(status.st_mode) == expected

    @pytest.mark.skipif(sys.platform != "win32", reason="only Windows protects an open file")
    def test_a_file_that_stays_open_is_reported(self, tmp_path: Path) -> None:
        """The wait for a reader ends, and the old content is still there then."""
        path = tmp_path / "state.json"
        atomic_write_text(path, "old")

        with path.open(encoding="utf-8"):
            started = time.monotonic()
            with pytest.raises(PermissionError):
                atomic_write_text(path, "new")
            assert time.monotonic() - started < 10

        assert path.read_text(encoding="utf-8") == "old"
        assert list(tmp_path.iterdir()) == [path]
