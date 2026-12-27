"""A file that says it has a newer format is refused or left out, as ``inventory.json`` says."""

from __future__ import annotations

import asyncio
import json
from pathlib import Path
from typing import Any

import pytest
import yaml
from evidentia.cli.main import app
from evidentia_core.catalogs.user_dir import CatalogStorageError, load_user_manifest
from evidentia_mcp.server import build_server
from typer.testing import CliRunner

from ._pack import INVENTORY, STORES, add_field, copy_store, files, local_client, readers
from .test_unknown_fields import CODES, _lists, _read

LATEST = INVENTORY["releases"][-1]
CASES = [(store, name) for store in STORES for name in STORES[store]["files"]]
VERSIONED = [(store, name) for store, name in CASES if STORES[store]["files"][name]["version_field"]]
UNNUMBERED = [case for case in CASES if case not in VERSIONED]


def _document(path: Path) -> Any:
    text = path.read_text(encoding="utf-8")
    return yaml.safe_load(text)


def _newer(path: Path, field: str | None) -> None:
    """Give the file the number after the one its format has."""
    if field is None:
        add_field(path, "schema_version", 2)
        return
    value = _document(path)
    for part in field.split("."):
        value = value[part]
    # A number, or a name that ends in one, such as "<format>/v1".
    add_field(path, field, value + 1 if isinstance(value, int) else value.removesuffix("1") + "2")


@pytest.mark.parametrize(("store", "name"), CASES)
def test_reading_a_file_with_a_newer_version(
    store: str, name: str, tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    data = copy_store(LATEST, store, tmp_path)
    recorded = readers.read(store, data)
    path = min(data.glob(name))
    entry = STORES[store]["files"][name]
    field = entry["version_field"]
    _newer(path, field)
    changed = files(data)

    answer, error = _read(store, data)

    reaction = entry["newer_version"]
    if reaction == "refused":
        if store == "mcp_client_registry":
            assert "Unsupported CIMD registry version 2" in error
        elif store == "release_cadence":
            # The answer has a closed list of codes, so the reason is in the log.
            assert CODES[store] in error
            record = path.relative_to(data).as_posix()
            assert any(record in message and "Upgrade Evidentia" in message for message in caplog.messages)
        else:
            assert (field or "schema_version") in error and "Upgrade Evidentia" in error
    elif reaction == "skipped":
        assert answer != recorded
        assert any(path.name in message and "schema_version" in message for message in caplog.messages)
    else:
        assert reaction == "ignored"
        assert (answer, error) == (recorded, "")
    assert files(data) == changed, "reading changed the store"


@pytest.mark.parametrize("number", [1, "1.0"])
@pytest.mark.parametrize(("store", "name"), UNNUMBERED)
def test_a_file_that_names_the_first_format_reads_as_before(
    store: str, name: str, number: int | str, tmp_path: Path
) -> None:
    """A later release that starts to write the number can start with 1, and a person may write 1.0."""
    data = copy_store(LATEST, store, tmp_path)
    recorded = readers.read(store, data)
    add_field(min(data.glob(name)), "schema_version", number)

    assert _read(store, data) == (recorded, "")


@pytest.mark.parametrize(("store", "name"), VERSIONED)
def test_reading_a_file_without_its_version(store: str, name: str, tmp_path: Path) -> None:
    data = copy_store(LATEST, store, tmp_path)
    recorded = readers.read(store, data)
    path = min(data.glob(name))
    entry = STORES[store]["files"][name]
    document = _document(path)
    *parents, field = entry["version_field"].split(".")
    target = document
    for parent in parents:
        target = target[parent]
    del target[field]
    path.write_text(json.dumps(document), encoding="utf-8")

    answer, error = _read(store, data)

    if store == "mcp_client_registry":
        # The reader reports only what the file sets.
        del recorded[path.name][field]
    if entry["missing_version"] == "read as 1":
        assert (answer, error) == (recorded, "")
    else:
        assert entry["missing_version"] == "refused"
        assert error


@pytest.mark.parametrize("store", _lists())
def test_a_list_leaves_out_a_newer_record_with_a_warning(
    store: str, tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    records = _lists()[store]
    data = copy_store(LATEST, store, tmp_path)
    recorded = records(data)
    path = min(data.glob("**/*.json"))
    _newer(path, None)

    remaining = records(data)

    assert len(remaining) == len(recorded) - 1
    assert [path.name in message and "Upgrade Evidentia" in message for message in caplog.messages] == [True]


def _state_file(tmp_path: Path) -> Path:
    path = copy_store(LATEST, "conmon_state", tmp_path) / "conmon-state.yaml"
    _newer(path, None)
    return path


@pytest.mark.parametrize("command", ["check", "health"])
def test_the_command_line_reads_a_state_file_that_names_the_first_format(command: str, tmp_path: Path) -> None:
    path = copy_store(LATEST, "conmon_state", tmp_path) / "conmon-state.yaml"
    # A fixed day, on which none of the recorded cycles is overdue.
    arguments = ["conmon", command, "--state-file", str(path), "--today", "2026-01-14"]
    recorded = CliRunner().invoke(app, arguments)
    add_field(path, "schema_version", 1)

    result = CliRunner().invoke(app, arguments)

    assert recorded.exit_code == 0 and "schema_version" not in recorded.output
    assert (result.exit_code, result.output) == (recorded.exit_code, recorded.output)


@pytest.mark.parametrize("command", [["check"], ["health"]])
def test_the_command_line_refuses_a_newer_state_file(command: list[str], tmp_path: Path) -> None:
    result = CliRunner().invoke(app, ["conmon", *command, "--state-file", str(_state_file(tmp_path))])

    assert result.exit_code == 1
    assert "schema_version 2" in result.output and "Upgrade Evidentia" in result.output


def test_the_mcp_tool_refuses_a_newer_state_file(tmp_path: Path) -> None:
    arguments = {"state_file_path": str(_state_file(tmp_path))}

    with pytest.raises(Exception, match=r"schema_version 2.*Upgrade Evidentia"):
        asyncio.run(build_server().call_tool("conmon_check_state", arguments))


def test_the_report_list_leaves_out_a_newer_report(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    data = copy_store(LATEST, "gap_store", tmp_path)
    monkeypatch.setenv("EVIDENTIA_GAP_STORE_DIR", str(data))
    path = min(data.glob("*.json"))
    _newer(path, None)

    listed = local_client().get("/api/gap/reports").json()

    assert [report["key"] for report in listed["reports"]] == sorted(p.stem for p in data.glob("*.json") if p != path)
    assert any(path.name in message and "Upgrade Evidentia" in message for message in caplog.messages)


def test_a_newer_catalog_manifest_keeps_its_code_and_says_why_it_is_refused(tmp_path: Path) -> None:
    data = copy_store(LATEST, "user_catalogs", tmp_path)
    _newer(data / "frameworks.yaml", "version")

    with pytest.raises(CatalogStorageError, match=r"frameworks\.yaml has version 2, .* Upgrade Evidentia") as refusal:
        load_user_manifest(data)

    assert refusal.value.code == "catalog_manifest_invalid"


def test_a_newer_history_line_stays_in_the_file(tmp_path: Path) -> None:
    from evidentia_core.conmon.daemon import append_daemon_history, read_daemon_history

    path = copy_store(LATEST, "conmon_daemon_history", tmp_path) / "daemon-history.jsonl"
    _newer(path, None)
    newer = path.read_text(encoding="utf-8").splitlines()[-1]
    readable = read_daemon_history(path)

    append_daemon_history(path, {"last_poll_outcome": "success"})

    assert newer in path.read_text(encoding="utf-8").splitlines()
    assert read_daemon_history(path) == [*readable, {"last_poll_outcome": "success"}]
