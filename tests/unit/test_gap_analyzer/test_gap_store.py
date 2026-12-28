"""Tests for the v0.2.1 persistent gap store."""

from __future__ import annotations

import hashlib
import stat
import sys
import threading
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

import pytest
from evidentia_core.gap_store import (
    _compute_key,
    get_gap_store_dir,
    list_reports,
    load_latest_report,
    load_report_by_key,
    save_report,
)
from evidentia_core.models.gap import GapAnalysisReport
from evidentia_core.record_files import LOCK_FILE_NAME, StoreLockError, locked_store
from evidentia_core.schema_version import NewerFormatError


def _empty_report(
    organization: str = "Test",
    frameworks: list[str] | None = None,
    source: str | None = "test.yaml",
    system_name: str | None = None,
    inventory_sha256: str | None = None,
) -> GapAnalysisReport:
    return GapAnalysisReport(
        organization=organization,
        system_name=system_name,
        frameworks_analyzed=frameworks or ["nist-800-53-mod"],
        total_controls_required=10,
        total_controls_in_inventory=9,
        total_gaps=0,
        critical_gaps=0,
        high_gaps=0,
        medium_gaps=0,
        low_gaps=0,
        informational_gaps=0,
        coverage_percentage=90.0,
        gaps=[],
        efficiency_opportunities=[],
        prioritized_roadmap=[],
        inventory_source=source,
        inventory_sha256=inventory_sha256,
    )


# -----------------------------------------------------------------------------
# get_gap_store_dir — precedence
# -----------------------------------------------------------------------------


def test_default_store_under_platformdirs(monkeypatch) -> None:
    monkeypatch.delenv("EVIDENTIA_GAP_STORE_DIR", raising=False)
    path = get_gap_store_dir()
    # Platformdirs path includes Evidentia app identifier
    assert "evidentia" in str(path).lower() or "Evidentia" in str(path)


def test_env_var_overrides_default(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setenv("EVIDENTIA_GAP_STORE_DIR", str(tmp_path))
    assert get_gap_store_dir() == tmp_path.resolve()


def test_explicit_override_wins_over_env(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setenv("EVIDENTIA_GAP_STORE_DIR", str(tmp_path / "env"))
    explicit = tmp_path / "explicit"
    assert get_gap_store_dir(explicit) == explicit.resolve()


@pytest.mark.skipif(sys.platform == "win32", reason="Windows has no mode bits for the group")
def test_a_save_keeps_the_mode_of_the_file(tmp_path: Path) -> None:
    path = save_report(_empty_report(), gap_store_dir=tmp_path)
    path.chmod(0o600)
    assert save_report(_empty_report(), gap_store_dir=tmp_path) == path
    assert stat.S_IMODE(path.stat().st_mode) == 0o600


@pytest.mark.skipif(sys.platform != "win32", reason="only Windows refuses to open a file that is being replaced")
def test_a_read_waits_for_a_file_that_is_being_replaced(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    report = _empty_report()
    path = save_report(report, gap_store_dir=tmp_path)
    original = Path.read_text
    refused: list[Path] = []

    def refuse_once(self: Path, *args: Any, **kwargs: Any) -> str:
        if self == path and not refused:
            refused.append(self)
            raise PermissionError(13, "Permission denied", str(self))
        return original(self, *args, **kwargs)

    monkeypatch.setattr(Path, "read_text", refuse_once)
    for read in (lambda: load_latest_report(tmp_path), lambda: load_report_by_key(path.stem, tmp_path)):
        refused.clear()
        assert read() == report
        assert refused == [path]


# -----------------------------------------------------------------------------
# _compute_key — deterministic hashing
# -----------------------------------------------------------------------------


def test_compute_key_is_deterministic() -> None:
    a = _compute_key("/path/to/inv.yaml", "Acme", ["nist-800-53-mod", "soc2-tsc"])
    b = _compute_key("/path/to/inv.yaml", "Acme", ["nist-800-53-mod", "soc2-tsc"])
    assert a == b


def test_compute_key_framework_order_insensitive() -> None:
    """Same frameworks listed in different order produce the same key."""
    a = _compute_key("/inv.yaml", "Acme", ["nist-800-53-mod", "soc2-tsc"])
    b = _compute_key("/inv.yaml", "Acme", ["soc2-tsc", "nist-800-53-mod"])
    assert a == b


def test_compute_key_different_inventory_different_key() -> None:
    a = _compute_key("/inv1.yaml", "Acme", ["nist-800-53-mod"])
    b = _compute_key("/inv2.yaml", "Acme", ["nist-800-53-mod"])
    assert a != b


def test_compute_key_falls_back_to_organization() -> None:
    """When no source_file is available, organization is the basis."""
    a = _compute_key(None, "Acme", ["nist-800-53-mod"])
    b = _compute_key(None, "Acme", ["nist-800-53-mod"])
    assert a == b
    c = _compute_key(None, "DifferentOrg", ["nist-800-53-mod"])
    assert c != a


def test_a_stored_report_keeps_its_key() -> None:
    """A key is a file name in the store, so a report that is saved again must find its file."""

    def name(seed: str) -> str:
        return hashlib.sha256(seed.encode("utf-8")).hexdigest()[:16]

    assert _compute_key("/inv.yaml", "Acme", ["soc2-tsc", "cis"]) == name("/inv.yaml|cis|soc2-tsc")
    assert _compute_key("/inv.yaml", "Acme", ["cis"], "Payroll", "0" * 64) == name("/inv.yaml|cis")
    assert _compute_key(None, "Acme", ["soc2-tsc", "cis"]) == name("Acme|cis|soc2-tsc")


def test_two_systems_of_one_organization_have_two_keys() -> None:
    keys = {_compute_key(None, "Acme", ["cis"], system) for system in (None, "Payroll", "Web Shop")}
    assert len(keys) == 3


def test_two_versions_of_an_uploaded_inventory_have_two_keys() -> None:
    texts = (None, "0" * 64, "1" * 64)
    keys = {_compute_key(None, "Acme", ["cis"], system, text) for system in (None, "Payroll") for text in texts}
    assert len(keys) == 6


def test_the_name_of_a_system_is_not_taken_for_a_framework() -> None:
    assert _compute_key(None, "Acme", ["soc2-tsc"], "cis") != _compute_key(None, "Acme", ["cis", "soc2-tsc"])
    assert _compute_key(None, "Acme", ["cis"], "Pay|roll") != _compute_key(None, "Acme|Pay", ["cis"], "roll")


# -----------------------------------------------------------------------------
# save_report / load_latest_report — round trip
# -----------------------------------------------------------------------------


def test_save_report_creates_file_at_hashed_path(tmp_path: Path) -> None:
    report = _empty_report()
    path = save_report(report, gap_store_dir=tmp_path)
    assert path.exists()
    assert path.parent == tmp_path.resolve()
    assert path.suffix == ".json"
    assert len(path.stem) == 16  # 16-hex-char truncated sha256


def test_save_report_roundtrip_preserves_data(tmp_path: Path) -> None:
    original = _empty_report(organization="Round Trip Org")
    save_report(original, gap_store_dir=tmp_path)
    loaded = load_latest_report(gap_store_dir=tmp_path)
    assert loaded is not None
    assert loaded.organization == "Round Trip Org"


def test_a_save_waits_for_another_program(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    path = save_report(_empty_report(), gap_store_dir=tmp_path)
    before = path.read_bytes()
    monkeypatch.setattr("evidentia_core.record_files.LOCK_TIMEOUT_SECONDS", 0.1)

    with locked_store(tmp_path), ThreadPoolExecutor(1) as other:
        save = other.submit(save_report, _empty_report(), gap_store_dir=tmp_path)
        assert isinstance(save.exception(), StoreLockError)

    assert path.read_bytes() == before
    assert list_reports(gap_store_dir=tmp_path) == [path]


def test_load_latest_returns_none_when_empty(tmp_path: Path) -> None:
    assert load_latest_report(gap_store_dir=tmp_path) is None


def test_load_latest_returns_newest_by_mtime(tmp_path: Path) -> None:
    """With multiple reports, load_latest_report picks the newest."""
    import time

    older = _empty_report(organization="Older")
    newer = _empty_report(
        organization="Newer",
        frameworks=["cis-controls-v8.1"],
    )
    save_report(older, gap_store_dir=tmp_path)
    time.sleep(0.02)  # ensure mtime ordering
    save_report(newer, gap_store_dir=tmp_path)

    loaded = load_latest_report(gap_store_dir=tmp_path)
    assert loaded is not None
    assert loaded.organization == "Newer"


def test_save_same_key_overwrites(tmp_path: Path) -> None:
    """Two saves with the same (inventory, frameworks) overwrite at the same path."""
    r1 = _empty_report(organization="V1")
    r2 = _empty_report(organization="V2")  # same frameworks, same source → same hash
    p1 = save_report(r1, gap_store_dir=tmp_path)
    p2 = save_report(r2, gap_store_dir=tmp_path)
    assert p1 == p2
    loaded = load_latest_report(gap_store_dir=tmp_path)
    assert loaded is not None and loaded.organization == "V2"


def test_a_report_without_a_file_is_saved_again_under_its_key(tmp_path: Path) -> None:
    """The Jira routes load a report, add the issue keys and save it. They know nothing but the report."""
    saved = [
        save_report(_empty_report(source=None, system_name=system, inventory_sha256=text), tmp_path)
        for system in ("Payroll", "Web Shop")
        for text in ("0" * 64, "1" * 64)
    ]
    assert len(set(saved)) == 4
    for path in saved:
        report = load_report_by_key(path.stem, tmp_path)
        assert report is not None
        assert save_report(report, tmp_path) == path


OLD_FRAMEWORK, NEW_FRAMEWORK = "occ-sr-26-02", "occ-sr-26-2"


@pytest.mark.parametrize("others", [[], ["soc2-tsc"]])
@pytest.mark.parametrize("source", ["inv.yaml", None])
def test_a_report_replaces_the_one_under_a_former_framework_id(
    tmp_path: Path, others: list[str], source: str | None
) -> None:
    """An earlier release stored the same analysis under the former ID, and so in another file."""
    former = save_report(_empty_report(frameworks=[*others, OLD_FRAMEWORK], source=source), tmp_path)
    other_inventory = save_report(_empty_report(frameworks=[*others, OLD_FRAMEWORK], source="b.yaml"), tmp_path)
    other_scope = save_report(_empty_report(frameworks=[*others, OLD_FRAMEWORK, "cis"], source=source), tmp_path)

    current = save_report(_empty_report(frameworks=[NEW_FRAMEWORK, *others], source=source), tmp_path)

    assert current != former
    assert set(list_reports(tmp_path)) == {current, other_inventory, other_scope}


def test_an_old_report_that_is_saved_again_replaces_only_itself(tmp_path: Path) -> None:
    current = save_report(_empty_report(frameworks=[NEW_FRAMEWORK]), tmp_path)
    former = save_report(_empty_report(frameworks=[OLD_FRAMEWORK]), tmp_path)
    assert save_report(_empty_report(frameworks=[OLD_FRAMEWORK]), tmp_path) == former
    assert set(list_reports(tmp_path)) == {current, former}


def test_the_report_under_a_former_id_stays_until_the_new_one_is_there(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    former = save_report(_empty_report(frameworks=[OLD_FRAMEWORK]), tmp_path)

    def disk_is_full(*_: object) -> None:
        raise OSError("No space left on device")

    with monkeypatch.context() as patched:
        patched.setattr("evidentia_core.gap_store.atomic_write_text", disk_is_full)
        with pytest.raises(OSError, match="No space left"):
            save_report(_empty_report(frameworks=[NEW_FRAMEWORK]), tmp_path)
    assert list_reports(tmp_path) == [former]

    # A report of a later release is not touched, under whichever ID it is stored.
    former.write_text('{"schema_version": 99}', encoding="utf-8")
    with pytest.raises(NewerFormatError):
        save_report(_empty_report(frameworks=[NEW_FRAMEWORK]), tmp_path)
    assert list_reports(tmp_path) == [former]


def test_a_former_report_that_cannot_be_removed_does_not_stop_the_new_one(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    former = save_report(_empty_report(frameworks=[OLD_FRAMEWORK]), tmp_path)

    def in_use(self: Path, missing_ok: bool = False) -> None:
        raise PermissionError(13, "Permission denied")

    monkeypatch.setattr(Path, "unlink", in_use)
    current = save_report(_empty_report(frameworks=[NEW_FRAMEWORK]), tmp_path)

    assert current.is_file() and former.name in caplog.text


def test_a_save_that_fails_keeps_the_last_report(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    path = save_report(_empty_report(organization="First"), tmp_path)
    write_text = Path.write_text

    def disk_is_full(self: Path, text: str, *args: object, **kwargs: object) -> int:
        write_text(self, text[: len(text) // 2], *args, **kwargs)  # type: ignore[arg-type]
        raise OSError("No space left on device")

    monkeypatch.setattr(Path, "write_text", disk_is_full)
    with pytest.raises(OSError, match="No space left"):
        save_report(_empty_report(organization="Second"), tmp_path)

    kept = load_report_by_key(path.stem, tmp_path)
    assert kept is not None and kept.organization == "First"
    assert {file.name for file in tmp_path.iterdir()} == {path.name, LOCK_FILE_NAME}


def test_a_report_is_saved_while_somebody_reads_it(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """The server does both in threads, and Windows does not replace a file that is open."""
    key = save_report(_empty_report(organization="First"), tmp_path).stem
    is_open, may_go_on = threading.Event(), threading.Event()

    def read_slowly(self: Path, *args: object, **kwargs: object) -> str:
        with self.open(encoding="utf-8") as stream:
            is_open.set()
            may_go_on.wait(timeout=0.5)
            return stream.read()

    with ThreadPoolExecutor(max_workers=2) as pool:
        with monkeypatch.context() as patch:
            patch.setattr(Path, "read_text", read_slowly)
            reader = pool.submit(load_report_by_key, key, tmp_path)
            assert is_open.wait(timeout=10)
        writer = pool.submit(save_report, _empty_report(organization="Second"), tmp_path)
        writer.add_done_callback(lambda _: may_go_on.set())
        seen = reader.result(timeout=10)
        writer.result(timeout=10)

    assert seen is not None and seen.organization == "First"
    now = load_report_by_key(key, tmp_path)
    assert now is not None and now.organization == "Second"


def test_list_reports_newest_first(tmp_path: Path) -> None:
    import time

    for fw in ["cis-controls-v8.1", "nist-800-53-mod", "soc2-tsc"]:
        r = _empty_report(frameworks=[fw])
        save_report(r, gap_store_dir=tmp_path)
        time.sleep(0.02)
    listed = list_reports(gap_store_dir=tmp_path)
    assert len(listed) == 3
    # Newest first
    assert listed[0].stat().st_mtime >= listed[-1].stat().st_mtime


def test_list_reports_empty_dir_returns_empty(tmp_path: Path) -> None:
    """Missing store dir returns empty list, no exception."""
    missing = tmp_path / "nonexistent"
    assert list_reports(gap_store_dir=missing) == []
