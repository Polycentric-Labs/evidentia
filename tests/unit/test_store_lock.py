"""One lock covers the read, the change and the write of a record."""

from __future__ import annotations

import multiprocessing
import os
import stat
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest
from evidentia_core.record_files import LOCK_FILE_NAME, StoreLockError, locked_store
from evidentia_core.security.atomic_write import atomic_write_text
from evidentia_core.security.file_lock import FileLock


def _count_up(store: Path, times: int, timeout: float = 30) -> None:
    for _ in range(times):
        with locked_store(store, timeout_seconds=timeout):
            counter = store / "counter.json"
            atomic_write_text(counter, str(int(counter.read_text(encoding="utf-8")) + 1))


def test_threads_lose_no_change(tmp_path: Path) -> None:
    (tmp_path / "counter.json").write_text("0", encoding="utf-8")

    with ThreadPoolExecutor(max_workers=6) as pool:
        for change in [pool.submit(_count_up, tmp_path, 10) for _ in range(6)]:
            change.result()

    assert (tmp_path / "counter.json").read_text(encoding="utf-8") == "60"


def test_processes_lose_no_change(tmp_path: Path) -> None:
    (tmp_path / "counter.json").write_text("0", encoding="utf-8")

    with multiprocessing.get_context("spawn").Pool(3) as pool:
        pool.starmap(_count_up, [(tmp_path, 10)] * 3)

    assert (tmp_path / "counter.json").read_text(encoding="utf-8") == "30"


def _hold(directory: Path) -> tuple[threading.Thread, threading.Event]:
    """Hold the lock of ``directory`` in another thread until the event is set."""
    held, release = threading.Event(), threading.Event()

    def hold() -> None:
        with FileLock(directory / LOCK_FILE_NAME):
            held.set()
            release.wait(60)

    thread = threading.Thread(target=hold)
    thread.start()
    assert held.wait(30)
    return thread, release


def _take_from_another_thread(store: Path) -> None:
    def take() -> None:
        with locked_store(store, timeout_seconds=0.1):
            pass

    with ThreadPoolExecutor(1) as pool:
        pool.submit(take).result()


def test_a_lock_that_is_taken_is_a_clear_error(tmp_path: Path) -> None:
    store = tmp_path / "poam_store"
    store.mkdir()
    thread, release = _hold(store)
    try:
        started = time.monotonic()
        with pytest.raises(StoreLockError) as caught, locked_store(store, timeout_seconds=0.1):
            pytest.fail("the caller went on without the lock")
        assert time.monotonic() - started < 5
    finally:
        release.set()
        thread.join()

    assert str(store) in str(caught.value)
    assert "Nothing in it was changed" in str(caught.value) and "again" in str(caught.value)
    # The answer of the API does not say where the store is.
    assert str(tmp_path) not in caught.value.public
    assert "poam_store" in caught.value.public


def test_a_lock_file_that_cannot_be_opened_is_the_same_error(tmp_path: Path) -> None:
    (tmp_path / LOCK_FILE_NAME).mkdir()

    with pytest.raises(StoreLockError, match="cannot be locked"), locked_store(tmp_path):
        pytest.fail("the caller went on without the lock")


def test_one_thread_can_take_the_lock_again(tmp_path: Path) -> None:
    """A route holds the lock for the whole change, and the save inside takes it as well."""
    store = tmp_path / "store"
    with locked_store(store, timeout_seconds=0.1):
        with locked_store(store, timeout_seconds=0.1), locked_store(store / ".." / "store", timeout_seconds=0.1):
            pass
        # The inner ones are over, and the lock is still held.
        with pytest.raises(StoreLockError):
            _take_from_another_thread(store)

    _take_from_another_thread(store)


def test_each_store_has_a_lock_of_its_own(tmp_path: Path) -> None:
    with locked_store(tmp_path / "one"):
        _take_from_another_thread(tmp_path / "two")


def test_the_lock_is_free_after_an_error(tmp_path: Path) -> None:
    with pytest.raises(PermissionError, match="inside"), locked_store(tmp_path):
        raise PermissionError("inside")

    _take_from_another_thread(tmp_path)


def test_a_leftover_lock_file_is_harmless(tmp_path: Path) -> None:
    (tmp_path / LOCK_FILE_NAME).touch()

    with locked_store(tmp_path, timeout_seconds=0.1):
        pass

    assert [path.name for path in tmp_path.iterdir()] == [LOCK_FILE_NAME]
    assert (tmp_path / LOCK_FILE_NAME).stat().st_size == 0
    assert list(tmp_path.glob("*.json")) == []


@pytest.mark.skipif(
    sys.platform == "win32" or getattr(os, "geteuid", lambda: 1)() == 0,
    reason="needs mode bits that apply to the caller",
)
def test_the_lock_file_of_another_user_serves_as_well(tmp_path: Path) -> None:
    """Of two users who share a store, only one can write to the lock file."""
    lock = tmp_path / LOCK_FILE_NAME
    lock.touch()
    lock.chmod(0o444)

    with locked_store(tmp_path, timeout_seconds=0.1), pytest.raises(StoreLockError):
        _take_from_another_thread(tmp_path)

    assert stat.S_IMODE(lock.stat().st_mode) == 0o444
