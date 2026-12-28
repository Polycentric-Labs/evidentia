"""The current code reads every recorded store the way the release did."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from ._pack import INVENTORY, PACK, RECORDINGS, copy_store, expected, files, readers, without_new_empty_fields

# These stores are keyed by a cadence slug, and a file from 0.11.2 has the old one.
RENAMED_SLUG = ("occ-2026-13a-model-risk", "occ-2026-13-model-risk")
KEYED_BY_SLUG = {"conmon_state", "conmon_alert_dedup"}

# A series is calculated on reading. v0.14.0 added the days that two intervals can take,
# which for a monthly cadence is 2 * (31 days + 5 days of tolerance) + 1.
TWO_MONTHLY_INTERVALS = 73

pytestmark = pytest.mark.filterwarnings("ignore:.*is deprecated:DeprecationWarning")


def _expected(version: str, store: str) -> Any:
    recorded = expected(version, store)
    if store == "conmon_series":
        assert {series["frequency"] for series in recorded["series"].values()} == {"monthly"}
        for series in recorded["series"].values():
            series["two_intervals_days"] = TWO_MONTHLY_INTERVALS
    if store == "control_inventory_file":
        # v0.14.0 changed one meaning on purpose: these releases took not-applicable in OSCAL for a gap.
        control = recorded["oscal-component.json"]["controls"][3]
        assert (control["id"], control["status"]) == ("EX-4", "not_implemented")
        control["status"] = "not_applicable"
    return json.loads(json.dumps(recorded).replace(*RENAMED_SLUG)) if store in KEYED_BY_SLUG else recorded


def _use_crlf(folder: Path) -> None:
    """Give the files the line endings that the release writes on Windows.

    It saves a WORM copy and a catalog that is stored by its hash as bytes, so
    those two have LF there as well.
    """
    for path in folder.rglob("*"):
        if path.is_file() and path.suffix != ".bin" and path.name != "catalog.json":
            path.write_bytes(path.read_bytes().replace(b"\r\n", b"\n").replace(b"\n", b"\r\n"))


@pytest.mark.parametrize("line_ending", ["LF", "CRLF"])
@pytest.mark.parametrize(("version", "store"), RECORDINGS)
def test_store_reads_as_the_release_read_it(version: str, store: str, line_ending: str, tmp_path: Path) -> None:
    data = copy_store(version, store, tmp_path)
    if line_ending == "CRLF":
        _use_crlf(data)
    before = files(data)
    recorded = _expected(version, store)

    assert without_new_empty_fields(readers.read(store, data), recorded) == recorded
    assert files(data) == before, "reading changed the store"


@pytest.mark.parametrize("version", INVENTORY["releases"])
def test_commands_read_the_system_context_of_the_wizard(version: str, tmp_path: Path) -> None:
    """``evidentia init`` writes ``existing_controls:`` with only a comment under it."""
    from evidentia_ai.risk_statements.templates import SystemContext

    data = copy_store(version, "init_wizard", tmp_path)

    context = SystemContext.from_yaml(data / "system-context.yaml")

    assert readers.dump(context) == expected(version, "init_wizard")["system-context.yaml"]


@pytest.mark.parametrize("version", INVENTORY["releases"])
def test_gap_analyze_reads_the_inventory_of_the_empty_preset(version: str, tmp_path: Path) -> None:
    """The preset ``empty`` writes ``controls:`` with only a comment under it."""
    from evidentia_core.gap_analyzer import load_inventory

    data = copy_store(version, "init_wizard", tmp_path)

    inventory = load_inventory(data / "my-controls-empty.yaml")

    assert (inventory.organization, inventory.controls) == ("Example Corp", [])


@pytest.mark.parametrize("version", INVENTORY["releases"])
def test_a_field_that_a_file_leaves_out_keeps_its_meaning(version: str) -> None:
    recorded = json.loads((PACK / version / "defaults.json").read_text(encoding="utf-8"))
    current = readers.defaults()

    # v0.14.0 changed one meaning on purpose: a role policy without a default_role gave everybody admin and now denies.
    assert recorded["RBACPolicy"].pop("default_role") == "admin"
    recorded["RBACPolicy"]["default_role"] = "deny"

    # A field or a model that a later version added is not in the recording.
    assert {
        model: {name: current.get(model, {}).get(name, "is gone") for name in fields}
        for model, fields in recorded.items()
    } == recorded
