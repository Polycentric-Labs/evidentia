"""Record the persisted-data pack with a released version of Evidentia.

Run it with the Python of an environment that holds the release from the
package index, from any directory:

    <environment>/bin/python tests/fixtures/persisted_data/generate/record.py <output directory>

It writes ``<output directory>/<version>/<store>/`` and ``defaults.json`` next to
the stores. The README next to this directory has the complete commands.
"""

from __future__ import annotations

import builtins
import getpass
import importlib.metadata
import io
import json
import logging
import os
import random
import re
import socket
import sys
import tempfile
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import UTC, datetime, timedelta, tzinfo
from enum import Enum
from pathlib import Path
from typing import Any, Literal, get_args, get_origin
from uuid import UUID

import readers
from pydantic import BaseModel

PACK = Path(__file__).resolve().parents[1]
INVENTORY = json.loads((PACK / "inventory.json").read_text(encoding="utf-8"))
CLOCK_START = datetime(2026, 8, 17, 12, 0, 0, 123456, tzinfo=UTC)

_open = io.open


def open_with_line_feeds(
    file: Any,
    mode: str = "r",
    buffering: int = -1,
    encoding: str | None = None,
    errors: str | None = None,
    newline: str | None = None,
    closefd: bool = True,
    opener: Any = None,
) -> Any:
    """Write LF on every platform, so that a recording is the same everywhere.

    The releases open their text files with the line ending of the platform.
    A Windows installation therefore holds CRLF; the tests convert a copy.
    """
    if newline is None and "b" not in mode and set(mode) & set("wax+"):
        newline = "\n"
    return _open(file, mode, buffering, encoding, errors, newline, closefd, opener)


class Clock(datetime):
    """``datetime`` whose ``now`` starts at a fixed time and moves on by one second."""

    ticks = 0

    @classmethod
    def now(cls, tz: tzinfo | None = None) -> datetime:  # type: ignore[override]
        Clock.ticks += 1
        return (CLOCK_START + timedelta(seconds=Clock.ticks)).astimezone(tz or UTC)


def fix_clock_and_ids(store: str) -> None:
    """Start the clock and the ids over for each store, so stores do not depend on each other."""
    from evidentia_api.routers import ai_gov
    from evidentia_core.models import common

    generator = random.Random(store)
    Clock.ticks = 0
    common.datetime = ai_gov.datetime = Clock  # type: ignore[misc]
    common.uuid4 = lambda: UUID(int=generator.getrandbits(128), version=4)


def released_version() -> str:
    """The installed version, which has to be a release from the package index."""
    import evidentia_core

    distribution = importlib.metadata.distribution("evidentia-core")
    if distribution.read_text("direct_url.json") or not Path(evidentia_core.__file__).is_relative_to(sys.prefix):
        raise SystemExit("evidentia-core is not installed from the package index; a recording has to use a release")
    if distribution.version not in INVENTORY["releases"]:
        raise SystemExit(f"inventory.json does not list {distribution.version}; add the release there first")
    return distribution.version


@contextmanager
def isolated(scratch: Path) -> Iterator[None]:
    """Keep the release away from this computer's own stores, settings and files."""
    directory, environment = Path.cwd(), dict(os.environ)
    for variable in environment:
        if variable.startswith("EVIDENTIA_"):
            del os.environ[variable]
    for entry in INVENTORY["stores"]:
        for variable in entry["environment"]:
            # A directory has a default in the user's profile, a file has none.
            if variable.endswith("_DIR"):
                os.environ[variable] = str(scratch / "unused" / variable)
    (scratch / "work").mkdir(exist_ok=True)
    os.chdir(scratch / "work")
    try:
        yield
    finally:
        os.chdir(directory)
        os.environ.clear()
        os.environ.update(environment)


def machine_traces(directory: Path) -> list[str]:
    """Name the files that mention this computer, its user or an absolute path."""
    names = {getpass.getuser(), socket.gethostname(), Path.home().name}
    words = "|".join(re.escape(name) for name in names if len(name) > 2)
    pattern = re.compile(rf"\b(?:{words})\b|\b[A-Z]:[\\/]|/(?:home|Users|tmp|var|root)/", re.IGNORECASE)
    found = []
    for path in sorted(directory.rglob("*")):
        text = path.name if path.is_dir() else f"{path.name}\n{path.read_text(encoding='utf-8')}"
        if match := pattern.search(text):
            found.append(f"{path.relative_to(directory)}: {match.group()!r}")
    return found


def _choices(annotation: Any, field: str) -> Iterator[tuple[str, Any]]:
    """Each value of the enums and literals in a type, with a name for it."""
    annotation = getattr(annotation, "__value__", annotation)
    if isinstance(annotation, type) and issubclass(annotation, Enum):
        yield from ((f"{annotation.__name__}={member.value}", member.value) for member in annotation)
    elif get_origin(annotation) is Literal:
        yield from ((f"{field}={value}", value) for value in get_args(annotation))
    else:
        for argument in get_args(annotation):
            yield from _choices(argument, field)


def _parts(value: Any) -> list[Any]:
    """The single values in a field, however deep they are."""
    if isinstance(value, dict):
        value = [*value, *value.values()]
    if isinstance(value, list | tuple | set | frozenset):
        return [part for item in value for part in _parts(item)]
    return [value.value if isinstance(value, Enum) else value]


def never_used(records: list[BaseModel]) -> list[str]:
    """Name the fields that no record fills in and the enum values that no record has."""
    known: set[str] = set()
    used: set[str] = set()
    waiting = list(records)
    while waiting:
        record = waiting.pop()
        for name, field in type(record).model_fields.items():
            value, label = getattr(record, name), f"{type(record).__name__}.{name}"
            parts = _parts(value)
            waiting += [part for part in parts if isinstance(part, BaseModel)]
            uses = {label: value not in (None, "", [], (), {}) and value != field.default}
            uses |= {choice: meaning in parts for choice, meaning in _choices(field.annotation, label)}
            known |= set(uses)
            used |= {choice for choice, is_used in uses.items() if is_used}
    # An exception for a field also covers the values of that field.
    excused = {name for entry in INVENTORY["not_recorded"] for name in entry["names"]}
    return sorted(name for name in known - used if not {name, name.split("=")[0]} & excused)


def save(path: Path, answer: Any) -> None:
    text = json.dumps(answer, indent=1, ensure_ascii=False, sort_keys=True)
    path.write_text(text + "\n", encoding="utf-8")


def main(output: Path) -> None:
    from writers import WRITERS

    version = released_version()
    target = output.resolve() / version
    target.mkdir(parents=True)
    builtins.open = io.open = open_with_line_feeds  # type: ignore[assignment]
    # The command line keeps a log handler on a stream that its test runner closes.
    logging.raiseExceptions = False
    records: list[BaseModel] = []
    dump = readers.dump

    def remember(model: BaseModel) -> dict[str, Any]:
        records.append(model)
        return dump(model)

    readers.dump = remember
    with tempfile.TemporaryDirectory() as name:
        scratch = Path(name).resolve()
        for entry in INVENTORY["stores"]:
            store = entry["store"]
            if version in entry.get("without_fixture", {}):
                continue
            data = target / store / "data"
            data.mkdir(parents=True)
            with isolated(scratch):
                fix_clock_and_ids(store)
                WRITERS[store](data)
                fix_clock_and_ids(store)
                save(target / store / "expected.json", readers.read(store, data))
            print(f"{version} {store}")
        if names := never_used(records):
            raise SystemExit(
                "No record uses these fields and values. Use them in writers.py, or name them with a reason "
                "under not_recorded in inventory.json:\n" + "\n".join(names)
            )
        save(target / "defaults.json", readers.defaults())
        if traces := machine_traces(target):
            raise SystemExit("The recording names this computer:\n" + "\n".join(traces))


if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit(__doc__)
    main(Path(sys.argv[1]))
