"""Atomic text-file write helper.

``Path.write_text`` empties the file before it writes the new content, so a
crash in between leaves an empty or partial file. :func:`atomic_write_text`
writes a second file next to the first one and then puts it in its place in
one step (``os.replace``). A reader finds the old content or the new one.

Example::

    from evidentia_core.security.atomic_write import atomic_write_text

    atomic_write_text(
        path=state_file,
        data=json.dumps(payload, indent=2, sort_keys=True),
        encoding="utf-8",
    )

Design notes:

- Every write has a temporary name of its own, ``.evidentia-<16 hex
  digits>.tmp`` in the folder of the destination. With one name for all of
  them, a second writer would write into the file that the first one is about
  to put in place. A program that is killed in the middle can leave such a
  file. It is safe to delete while no program of Evidentia is running.

- The helper does not lock. It keeps every version of a file whole, and it
  does not keep two callers from losing one of two changes. A caller that
  reads a file, changes the content and writes it back holds
  :func:`evidentia_core.record_files.locked_store` or a
  :class:`evidentia_core.security.file_lock.FileLock` the whole time.

- A missing parent folder is created. A caller that wants an error instead
  checks before the call.

- On POSIX the new file gets the mode and the group of the one that it
  replaces, and nobody else can read it before that. If the writer cannot give
  it that group, the group that it has instead gets only what everybody has. A
  file that did not exist follows the umask. On Windows, and for access lists
  on POSIX, the new file has what its folder gives to a new file.

- On Windows a file cannot be replaced while another program has it open, and
  it cannot be opened at the moment it is replaced. Both last a moment, so the
  write and :func:`read_shared_text` try again for a short time.
"""

from __future__ import annotations

import contextlib
import os
import secrets
import stat
import sys
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

# How long to wait for another program to close a file. Longer than any read or write of a record.
_IN_USE_SECONDS = 2.0


def while_in_use(action: Callable[[], Any]) -> Any:
    """Run ``action``, and on Windows try again while another program has the file open."""
    deadline = time.monotonic() + _IN_USE_SECONDS
    while True:
        try:
            return action()
        except PermissionError:
            # POSIX has no such state, so there the error means what it says.
            if sys.platform != "win32" or time.monotonic() >= deadline:
                raise
            time.sleep(0.01)


def read_shared_text(path: Path, *, encoding: str = "utf-8") -> str:
    """Read a file that :func:`atomic_write_text` may be replacing right now."""
    text: str = while_in_use(lambda: path.read_text(encoding=encoding))
    return text


def _give_access(path: Path, like: os.stat_result) -> None:
    """Give a file the owner, the group and the mode of another one, as far as this account can."""
    if sys.platform != "win32":
        mode = stat.S_IMODE(like.st_mode) & 0o777
        own = path.stat()
        if own.st_uid != like.st_uid:
            with contextlib.suppress(OSError):  # Only root can.
                os.chown(path, like.st_uid, -1)
        if own.st_gid != like.st_gid:
            try:
                os.chown(path, -1, like.st_gid)
            except OSError:
                mode = mode & ~0o070 | (mode & 0o007) << 3
        # A file system without modes shows the same one for all files, and may refuse to change it.
        if stat.S_IMODE(own.st_mode) != mode:
            path.chmod(mode)


def atomic_write_text(
    path: Path,
    data: str,
    *,
    encoding: str = "utf-8",
) -> None:
    """Atomically write ``data`` to ``path``.

    Args:
        path: Destination file path.
        data: Text content to write.
        encoding: Text encoding for the file write.

    Raises:
        OSError: If the write or the replacement fails (e.g., disk full,
            permission denied, cross-filesystem replace). The destination
            is unchanged then, and the temporary file is gone.
    """
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f".evidentia-{secrets.token_hex(8)}.tmp")
    replaced: os.stat_result | None = None
    if sys.platform != "win32":
        with contextlib.suppress(FileNotFoundError):
            replaced = path.stat()
    try:
        if replaced:
            tmp.touch(mode=0o600, exist_ok=False)
        tmp.write_text(data, encoding=encoding)
        if replaced:
            _give_access(tmp, replaced)
        while_in_use(lambda: tmp.replace(path))
    except BaseException:
        # The name is never used again, so a leftover would stay forever.
        with contextlib.suppress(OSError):
            tmp.unlink(missing_ok=True)
        raise
