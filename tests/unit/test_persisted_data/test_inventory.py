"""The inventory names every store, and every store has a fixture or a reason."""

from __future__ import annotations

import re
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
import typer

from ._pack import INVENTORY, PACK, RECORDINGS, ROOT, STORES, readers

ENTRIES = [*INVENTORY["stores"], *INVENTORY["not_covered"]]
HINT = (
    "Add it to tests/fixtures/persisted_data/inventory.json: as a store with a fixture or a reason for each release, "
    "or under not_covered with a reason."
)

_VARIABLE = re.compile(r"\bEVIDENTIA_[A-Z0-9_]+_(?:DIR|FILE|PATH|ROOT)\b")
_STORE_MODULE = re.compile(r"(?:^|_)store(?:_|$)")
_WRITES_A_FILE = re.compile(
    r"\.write_(?:text|bytes)\("
    r"|\bopen\((?:[^()]|\([^()]*\))*?[\"'](?:[bt]*[wax][bt+]*|r[bt]*\+[bt]*)[\"']"
    r"|\bO_(?:CREAT|RDWR|WRONLY)\b"
    r"|\bjson\.dump\("
    r"|\b(?:atomic_write_text|mkstemp)\("
    r"|\bos\.(?:rename|replace)\("
    r"|\bsqlite3\.connect\("
)
_WRITE_HELPERS = {"evidentia_core/security/atomic_write.py", "evidentia_core/security/file_lock.py"}

# A command writes to these options.
_WRITTEN = {"--csv", "--emit-findings", "--emit-scr", "--out", "--output"}
# These name a folder. A store of many files is a folder, and its environment variable names it as well.
_FOLDERS = {"--allow-root", "--catalog-dir", "--directory", "--evidence-store", "--gnupghome", "--store-dir"}


def _sources() -> dict[str, str]:
    """Every Python module of the packages, named the way the inventory names it."""
    return {
        path.relative_to(source).as_posix(): path.read_text(encoding="utf-8")
        for source in sorted((ROOT / "packages").glob("*/src"))
        for path in sorted(source.rglob("*.py"))
    }


def _is_reason(text: object) -> bool:
    return isinstance(text, str) and len(text.split()) >= 5 and text.endswith(".")


@pytest.mark.parametrize("version", INVENTORY["releases"])
@pytest.mark.parametrize("store", STORES)
def test_every_store_has_a_fixture_or_a_reason(store: str, version: str) -> None:
    folder = PACK / version / store
    reasons = STORES[store].get("without_fixture", {})
    if version in reasons:
        assert _is_reason(reasons[version]), f"{store}: write down why there is no fixture for {version}"
        assert not folder.exists(), f"{store} has a fixture for {version} and also a reason why it has none"
        return
    assert (folder / "expected.json").is_file(), f"{store} has neither a fixture for {version} nor a reason. {HINT}"
    assert any(path.is_file() and path.stat().st_size for path in (folder / "data").rglob("*"))


def test_every_folder_is_in_the_inventory() -> None:
    recorded = {(path.parent.name, path.name) for path in PACK.glob("[0-9]*/*")}

    assert recorded == {*RECORDINGS, *((version, "defaults.json") for version in INVENTORY["releases"])}


@pytest.mark.parametrize(("version", "store"), RECORDINGS)
def test_every_recorded_file_is_in_the_inventory(version: str, store: str) -> None:
    data = PACK / version / store / "data"
    named = {path for name in STORES[store]["files"] for path in data.glob(name)}
    # Not here: empty lock files, and CSV files, which have no place for a version number.
    recorded = {path for path in data.rglob("*") if path.suffix in {".json", ".jsonl", ".yaml", ".bin"}}

    assert named == recorded, f"Name every file of {store} under files in inventory.json, and no other."


def test_every_store_can_be_read() -> None:
    assert set(readers.READERS) == set(STORES)


def test_everything_left_out_has_a_reason() -> None:
    left_out = [*INVENTORY["not_covered"], *INVENTORY["not_recorded"]]

    assert [entry for entry in left_out if not _is_reason(entry["reason"])] == []


def test_every_storage_variable_is_in_the_inventory() -> None:
    known = {name for entry in ENTRIES for name in entry["environment"]}
    used = {name for text in _sources().values() for name in _VARIABLE.findall(text)}

    assert used - known == set(), HINT
    assert known - used == set(), "The inventory names variables that no package reads."


def test_every_module_that_writes_a_file_is_in_the_inventory() -> None:
    known = {name for entry in ENTRIES for name in entry["modules"]}
    sources = _sources()
    writes_files = {
        name
        for name, text in sources.items()
        if name not in _WRITE_HELPERS and (_STORE_MODULE.search(Path(name).stem) or _WRITES_A_FILE.search(text))
    }

    assert writes_files - known == set(), HINT
    assert known - set(sources) == set(), "The inventory names modules that do not exist."


@pytest.mark.parametrize(
    "line",
    [
        'path.write_text(json.dumps(notes), encoding="utf-8")',
        "(Path.home() / name).write_bytes(content)",
        'with open(folder / str(name), "w", encoding="utf-8") as file:',
        'with path.open("ab") as file:',
        'with path.open(mode="r+") as file:',
        "descriptor = os.open(path, os.O_WRONLY | os.O_CREAT)",
        "json.dump(notes, file)",
        "atomic_write_text(path, text)",
        "os.replace(temporary, path)",
        "connection = sqlite3.connect(path)",
    ],
)
def test_no_way_of_writing_a_file_goes_unnoticed(line: str) -> None:
    assert _WRITES_A_FILE.search(line)


@pytest.mark.parametrize(
    "line",
    [
        'text = path.read_text(encoding="utf-8")',
        "with open(path) as file:",
        'with open(path, "rb") as file:',
        'with path.open("r", encoding="utf-8") as file:',
        "descriptor = os.open(path, os.O_RDONLY)",
        "text = json.dumps(notes)",
    ],
)
def test_reading_a_file_is_not_writing_it(line: str) -> None:
    assert not _WRITES_A_FILE.search(line)


def _command_options() -> dict[str, bool]:
    """Every ``command --option`` and ``command ARGUMENT``, and whether it takes a file to read."""
    from evidentia.cli.main import app

    def walk(command: Any, *words: str) -> Iterator[tuple[str, bool]]:
        for name, child in getattr(command, "commands", {}).items():
            yield from walk(child, *words, name)
        for parameter in command.params:
            name = max(parameter.opts, key=len) if parameter.param_type_name == "option" else parameter.name.upper()
            # Some commands declare the path as text.
            is_path = "Path" in type(parameter.type).__name__ or name == "--input" or name.endswith("-file")
            yield " ".join([*words, name]), is_path and name not in _WRITTEN | _FOLDERS

    return dict(walk(typer.main.get_command(app)))


def test_every_file_that_a_command_reads_is_in_the_inventory() -> None:
    known = {option for entry in ENTRIES for option in entry.get("options", [])}
    options = _command_options()

    assert {option for option, reads_a_file in options.items() if reads_a_file} - known == set(), HINT
    assert known - set(options) == set(), "The inventory names options that no command has."
