"""What the stores that keep one JSON file per record have in common.

**Two writers.** A change of a record is a read, a change and a write. Two
callers that do this at the same time would lose one of the two changes, so
the caller holds :func:`locked_store` from the read to the write::

    with locked_store(get_poam_store_dir()):
        poam = load_poam_by_id(poam_id)
        poam.assigned_to = "someone@example.com"
        save_poam(poam)

The functions that save and delete a record take the same lock themselves. That
is no conflict, because a thread that holds the lock can take it again. A read
needs no lock: every record is replaced in one step.

**The lock file.** Each store has one, ``.evidentia.lock`` in its folder. It is
empty and stays there, and it means nothing by itself: the operating system
holds the lock, and lets it go when the program ends. A backup can leave the
file out. Every program that shares a store has to reach the same folder on a
file system that supports locks.

**File names.** A record is in ``<id>.json``, with the ID in its canonical form
(lower case with hyphens). Python takes other spellings of the same UUID, with
braces, ``urn:uuid:``, upper case or no hyphens, and some stores once used the
text as it came for the name. For those, :class:`RecordFiles` finds a file under
every spelling and updates it where it is. If a record exists twice because of
this, the file that was saved last is the record, and one that cannot be read
does not count. The other file stays on disk until the record is deleted.
"""

from __future__ import annotations

import contextlib
import fnmatch
import logging
import os
import re
import threading
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path
from uuid import UUID

from pydantic import BaseModel

from evidentia_core.schema_version import newer_format_refusal, refuse_to_replace_newer
from evidentia_core.security.atomic_write import atomic_write_text, read_shared_text, while_in_use
from evidentia_core.security.file_lock import FileLock, FileLockTimeout
from evidentia_core.security.paths import PathTraversalError, validate_within

logger = logging.getLogger(__name__)

LOCK_FILE_NAME = ".evidentia.lock"

# A change of a record takes milliseconds, so whoever waits this long meets a program that hangs.
LOCK_TIMEOUT_SECONDS = 5.0


class StoreLockError(RuntimeError):
    """The store could not be locked, so nothing was read or changed.

    The text names the folder of the store. ``public`` names only the last part
    of it, for an answer to somebody who does not own the machine.
    """

    def __init__(self, directory: Path, reason: str) -> None:
        super().__init__(f"The store {directory} {reason}")
        self.public = f"The store {directory.name} {reason}"


class _Held(threading.local):
    """The stores that the current thread has locked."""

    def __init__(self) -> None:
        self.stores: set[str] = set()


_held = _Held()


@contextlib.contextmanager
def locked_store(directory: Path, *, timeout_seconds: float | None = None) -> Iterator[None]:
    """Keep every other thread and process from changing the store in ``directory``.

    Creates the folder if it is missing. Do not hold the lock while a person is
    asked something.

    Raises:
        StoreLockError: Somebody else held the lock for ``timeout_seconds``
            (:data:`LOCK_TIMEOUT_SECONDS` by default), or the lock file cannot be
            opened or locked.
    """
    store = os.path.normcase(os.path.realpath(directory))
    if store in _held.stores:
        yield
        return
    limit = LOCK_TIMEOUT_SECONDS if timeout_seconds is None else timeout_seconds
    lock = FileLock(directory / LOCK_FILE_NAME, timeout_seconds=limit)
    try:
        directory.mkdir(parents=True, exist_ok=True)
        lock.__enter__()
    except FileLockTimeout as error:
        raise StoreLockError(
            directory,
            f"is busy: another program has held its lock for more than {limit:g} seconds. "
            "Nothing in it was changed. Try again.",
        ) from error
    except OSError as error:
        raise StoreLockError(
            directory, f"cannot be locked ({type(error).__name__} at {LOCK_FILE_NAME}). Nothing in it was changed."
        ) from error
    _held.stores.add(store)
    try:
        yield
    finally:
        _held.stores.discard(store)
        lock.__exit__(None, None, None)


@dataclass(frozen=True)
class StoreListing[RecordT]:
    """The records of a store, and the names of the files that hold a record nobody can read."""

    records: list[RecordT]
    unreadable: list[str]


_CANONICAL_NAME = re.compile(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}\.json")


def _canonical(name: str) -> str:
    """The canonical form of a file name that is an ID, and any other name as it is."""
    try:
        return str(UUID(name))
    except ValueError:
        return name


class RecordExistsError(ValueError):
    """A new record has the ID of a stored one."""


class RecordFiles[RecordT: BaseModel]:
    """The files of one store.

    The caller has checked every ID and gives it in its canonical form.

    Args:
        directory: The folder of the store. A read does not create it.
        model: The type of the records.
        what: What to call a file in the log, such as ``"vendor record"``.
        pattern: Which files hold a record.
        old_names: Whether an earlier version used the text of an ID as it came
            for the name of a file. Only then a single record is looked for in
            the whole folder, which takes longer the more records there are.
        outside: What to raise for a file that leads out of the folder.
    """

    def __init__(
        self,
        directory: Path,
        model: type[RecordT],
        what: str,
        *,
        pattern: str = "*.json",
        old_names: bool = False,
        outside: type[Exception] = PathTraversalError,
    ) -> None:
        self.directory = directory
        self._model = model
        self._what = what
        self._pattern = pattern
        self._old_names = old_names
        self._outside = outside

    def _listed(self) -> list[str]:
        try:
            return os.listdir(self.directory)
        except (FileNotFoundError, NotADirectoryError):
            return []

    def _within(self, name: str) -> Path:
        try:
            return validate_within(self.directory / name, self.directory)
        except PathTraversalError as error:
            raise self._outside(f"The file {name} leads out of the store.") from error

    def _files(self, record_id: str) -> list[Path]:
        """The files of a record that are there: the canonical name first, then the names from earlier versions."""
        canonical = f"{record_id}.json"
        if not self._old_names:
            path = self._within(canonical)
            try:
                os.lstat(path)
            except (FileNotFoundError, NotADirectoryError):
                return []
            return [path]
        listed = self._listed()
        old = sorted(
            name
            for name in listed
            # Nearly all names are canonical, and this check is much faster than to parse the ID.
            if not _CANONICAL_NAME.fullmatch(name)
            and name.endswith(".json")
            and _canonical(name.removesuffix(".json")) == record_id
        )
        return [self._within(name) for name in ([canonical] if canonical in listed else []) + old]

    def _read(self, path: Path) -> RecordT:
        return self._model.model_validate_json(read_shared_text(path))

    def _is_later(self, record: RecordT, other: RecordT) -> bool:
        def saved_at(item: RecordT) -> float:
            stamp = getattr(item, "updated_at", None)
            return stamp.timestamp() if stamp else 0.0

        return saved_at(record) > saved_at(other)

    def _latest(self, files: list[Path]) -> tuple[Path, RecordT] | None:
        """Read the files of one record, and return the one that was saved last.

        A file that cannot be read is left out if there is another one. One that a
        later version wrote is not, because the older record would pass for the
        current one.
        """
        latest: tuple[Path, RecordT] | None = None
        problem: Exception | None = None
        for path in files:
            try:
                record = self._read(path)
            except FileNotFoundError:  # Deleted since the folder was read.
                continue
            except (OSError, ValueError) as error:
                if newer_format_refusal(error) is not None:
                    raise
                if len(files) > 1:
                    logger.warning("Skipping malformed %s %s: %s", self._what, path, error)
                problem = problem or error
                continue
            if latest is None or self._is_later(record, latest[1]):
                latest = path, record
        if latest is None and problem is not None:
            raise problem
        return latest

    def load(self, record_id: str) -> RecordT | None:
        """Read a record, or return ``None`` if there is none. Raises an error if no file of it can be read."""
        latest = self._latest(self._files(record_id))
        return latest[1] if latest else None

    def refuse_newer(self, record_id: str) -> None:
        """Raise ``NewerFormatError`` if a later version of Evidentia wrote a file of this record."""
        for path in self._files(record_id):
            refuse_to_replace_newer(path)

    def write(self, record_id: str, record: RecordT, *, new: bool = False) -> Path:
        """Save a record under the lock of the store, and return its file.

        A file with an old name keeps it, and the ID in the record keeps the
        spelling that the caller gives, because other records may refer to it by
        that text. Everywhere else a text ID gets its canonical form, in
        ``record`` as well. With ``new``, a stored record is not replaced.

        Raises:
            RecordExistsError: ``new`` is set, and there is a record with this ID.
            evidentia_core.schema_version.NewerFormatError: A later version of
                Evidentia wrote the file.
            StoreLockError: The store could not be locked.
        """
        with locked_store(self.directory):
            files = self._files(record_id)
            for file in files:
                refuse_to_replace_newer(file)
            if new and files:
                raise RecordExistsError(f"There is already a record with the ID {record_id}.")
            path = files[0] if files else self._within(f"{record_id}.json")
            if len(files) > 1:
                with contextlib.suppress(OSError, ValueError):  # Nobody can read any of them.
                    path = (self._latest(files) or (path,))[0]
            if path.stem == record_id and isinstance(getattr(record, "id", None), str):
                record.id = record_id  # type: ignore[attr-defined]
            atomic_write_text(path, record.model_dump_json(indent=2))
        return path

    def read_all(self) -> StoreListing[RecordT]:
        """Read every record once. A file that cannot be read is named in the answer and in the log."""
        records: dict[str, RecordT] = {}
        unreadable: list[str] = []
        for name in sorted(fnmatch.filter(self._listed(), self._pattern)):
            path = self.directory / name
            try:
                record = self._read(path)
            except Exception as error:
                if isinstance(error, FileNotFoundError) and not os.path.lexists(path):
                    continue  # Deleted since the folder was read.
                logger.warning("Skipping malformed %s %s: %s", self._what, path, error)
                unreadable.append(name)
                continue
            key = _canonical(name.removesuffix(".json"))
            if key not in records or self._is_later(record, records[key]):
                records[key] = record
        return StoreListing(list(records.values()), unreadable)

    def delete(self, record_id: str) -> bool:
        """Delete every file of a record. Returns whether there was one."""
        files = self._files(record_id)
        if not files:
            return False
        deleted = False
        with locked_store(self.directory):
            # A record that somebody deletes and saves again in the meantime has the canonical name.
            for path in {self._within(f"{record_id}.json"), *files}:
                with contextlib.suppress(FileNotFoundError):
                    while_in_use(path.unlink)
                    logger.debug("Deleted %s: %s", self._what, path)
                    deleted = True
        return deleted


__all__ = [
    "LOCK_FILE_NAME",
    "LOCK_TIMEOUT_SECONDS",
    "RecordExistsError",
    "RecordFiles",
    "StoreListing",
    "StoreLockError",
    "locked_store",
]
