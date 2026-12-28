"""A findings file and its run record change together, or a reader finds no record."""

from __future__ import annotations

import errno
import logging
import os
import stat
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest
from evidentia.cli import _collection_io as collection_io
from evidentia.cli._collection_io import OutputError, manifest_path, write_findings
from evidentia_core.audit.provenance import CollectionManifest

OLD = '["findings of an earlier run"]'
NEW = '["findings of this run"]'
MANIFEST = CollectionManifest(
    run_id="synthetic-run",
    collector_id="synthetic",
    collector_version="0.0.0",
    collection_started_at=datetime(2026, 1, 2, 3, 4, 5, tzinfo=UTC),
    collection_finished_at=datetime(2026, 1, 2, 3, 4, 6, tzinfo=UTC),
    source_system_ids=["synthetic:1"],
    total_findings=1,
    is_complete=False,
    incomplete_reason="users: stopped at max_users=1, the source has more",
    truncated=True,
    truncated_by=["max_users"],
)
EARLIER = MANIFEST.model_copy(update={"run_id": "earlier-run"}).model_dump_json()


@pytest.fixture()
def output(tmp_path: Path) -> Path:
    return tmp_path / "findings.json"


@pytest.fixture()
def earlier(output: Path) -> Path:
    """The findings file of an earlier run, with that run's record next to it."""
    output.write_text(OLD, encoding="utf-8")
    manifest_path(output).write_text(EARLIER, encoding="utf-8")
    return output


def _record(output: Path) -> str:
    """Say whose run record a reader finds next to ``output``."""
    path = manifest_path(output)
    if not path.exists():
        return "none"
    if path.read_text(encoding="utf-8") == EARLIER:
        return "earlier"
    assert CollectionManifest.model_validate_json(path.read_text(encoding="utf-8")) == MANIFEST
    return "this run"


def _names(folder: Path) -> list[str]:
    return sorted(path.name for path in folder.iterdir())


def _fail_replacing(monkeypatch: pytest.MonkeyPatch, destination: Path) -> None:
    replace = os.replace

    def refuse(source: Path, target: Path) -> None:
        if Path(target) == destination:
            raise PermissionError(errno.EACCES, os.strerror(errno.EACCES))
        replace(source, target)

    monkeypatch.setattr(collection_io.os, "replace", refuse)


def test_the_record_is_the_output_path_with_a_suffix() -> None:
    assert manifest_path(Path("runs/okta.json")) == Path("runs/okta.json.manifest.json")
    assert manifest_path(Path("findings")) == Path("findings.manifest.json")


def test_both_files_are_written_and_nothing_else_is_left(output: Path) -> None:
    assert write_findings(output, NEW, MANIFEST) == manifest_path(output)
    assert output.read_text(encoding="utf-8") == NEW
    assert _record(output) == "this run"
    assert _names(output.parent) == ["findings.json", "findings.json.manifest.json"]


def _manifest_events(caplog: pytest.LogCaptureFixture) -> list[dict[str, Any]]:
    records = [record.ecs_record for record in caplog.records if hasattr(record, "ecs_record")]
    return [record for record in records if record["event"]["action"].startswith("evidentia.manifest.")]


@pytest.mark.parametrize(
    ("complete", "action", "outcome"),
    [(True, "evidentia.manifest.generated", "success"), (False, "evidentia.manifest.incomplete", "unknown")],
)
def test_a_run_record_leaves_an_event_that_says_whether_the_run_is_complete(
    output: Path, caplog: pytest.LogCaptureFixture, complete: bool, action: str, outcome: str
) -> None:
    caplog.set_level(logging.INFO)
    reason = None if complete else MANIFEST.incomplete_reason
    write_findings(output, NEW, MANIFEST.model_copy(update={"is_complete": complete, "incomplete_reason": reason}))
    (event,) = _manifest_events(caplog)
    assert (event["event"]["action"], event["event"]["outcome"]) == (action, outcome)
    assert event["evidentia"] == {
        "run_id": "synthetic-run",
        "collector": {"id": "synthetic", "version": "0.0.0"},
        "total_findings": 1,
        "document": "findings.json.manifest.json",
    }


def test_findings_without_a_run_record_leave_no_event_about_one(
    earlier: Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.INFO)
    write_findings(earlier, NEW, None)
    _fail_replacing(monkeypatch, manifest_path(earlier))
    with pytest.raises(OutputError):
        write_findings(earlier, NEW, MANIFEST)
    assert _manifest_events(caplog) == []


def test_a_reader_never_finds_new_findings_with_the_record_of_an_earlier_run(
    earlier: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    seen = []
    replace = os.replace

    def observed(source: Path, target: Path) -> None:
        seen.append((earlier.read_text(encoding="utf-8"), _record(earlier)))
        replace(source, target)
        seen.append((earlier.read_text(encoding="utf-8"), _record(earlier)))

    monkeypatch.setattr(collection_io.os, "replace", observed)
    write_findings(earlier, NEW, MANIFEST)
    assert seen == [(OLD, "none"), (NEW, "none"), (NEW, "none"), (NEW, "this run")]


def test_findings_that_have_no_record_remove_the_one_of_an_earlier_run(earlier: Path) -> None:
    assert write_findings(earlier, NEW, None) is None
    assert earlier.read_text(encoding="utf-8") == NEW
    assert _names(earlier.parent) == ["findings.json"]


def test_a_full_disk_leaves_the_earlier_pair_alone(earlier: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    def full(descriptor: int) -> None:
        raise OSError(errno.ENOSPC, os.strerror(errno.ENOSPC))

    monkeypatch.setattr(collection_io.os, "fsync", full)
    with pytest.raises(OutputError, match="could not write findings to"):
        write_findings(earlier, NEW, MANIFEST)
    assert (earlier.read_text(encoding="utf-8"), _record(earlier)) == (OLD, "earlier")
    assert _names(earlier.parent) == ["findings.json", "findings.json.manifest.json"]


def test_a_missing_folder_is_an_error_and_is_not_created(tmp_path: Path) -> None:
    with pytest.raises(OutputError, match=r"could not write findings to .*FileNotFoundError"):
        write_findings(tmp_path / "missing" / "findings.json", NEW, MANIFEST)
    assert _names(tmp_path) == []


def test_a_record_that_cannot_be_removed_keeps_the_new_findings_out(output: Path) -> None:
    output.write_text(OLD, encoding="utf-8")
    manifest_path(output).mkdir()
    with pytest.raises(OutputError, match=r"findings\.json\.manifest\.json"):
        write_findings(output, NEW, MANIFEST)
    assert output.read_text(encoding="utf-8") == OLD
    assert _names(output.parent) == ["findings.json", "findings.json.manifest.json"]


def test_findings_that_cannot_be_replaced_stay_as_they_were(earlier: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _fail_replacing(monkeypatch, earlier)
    with pytest.raises(OutputError, match=r"could not write findings to .*PermissionError"):
        write_findings(earlier, NEW, MANIFEST)
    assert (earlier.read_text(encoding="utf-8"), _record(earlier)) == (OLD, "earlier")
    assert _names(earlier.parent) == ["findings.json", "findings.json.manifest.json"]


def test_an_earlier_record_does_not_come_back_to_the_findings_of_another_run(
    earlier: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def another_run_wins(source: Path, target: Path) -> None:
        earlier.write_text('["findings of another run"]', encoding="utf-8")
        raise PermissionError(errno.EACCES, os.strerror(errno.EACCES))

    monkeypatch.setattr(collection_io.os, "replace", another_run_wins)
    with pytest.raises(OutputError, match=r"could not write findings to .*PermissionError"):
        write_findings(earlier, NEW, MANIFEST)
    assert _names(earlier.parent) == ["findings.json"]


def test_an_earlier_record_that_cannot_be_put_back_is_named(earlier: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _fail_replacing(monkeypatch, earlier)
    rename = os.rename

    def one_way(source: Path, target: Path) -> None:
        if Path(target) == manifest_path(earlier):
            raise PermissionError(errno.EACCES, os.strerror(errno.EACCES))
        rename(source, target)

    monkeypatch.setattr(collection_io.os, "rename", one_way)
    with pytest.raises(OutputError, match=r"could not write findings to .*PermissionError") as caught:
        write_findings(earlier, NEW, MANIFEST)
    assert earlier.read_text(encoding="utf-8") == OLD
    (aside,) = [name for name in _names(earlier.parent) if name != "findings.json"]
    assert aside in str(caught.value)
    assert (earlier.parent / aside).read_text(encoding="utf-8") == EARLIER


def test_the_record_that_another_run_writes_meanwhile_stays(earlier: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    record, rename = manifest_path(earlier), os.rename
    others = EARLIER.replace("earlier-run", "other-run")

    def another_run_writes_its_record(source: Path, target: Path) -> None:
        monkeypatch.setattr(collection_io.os, "rename", rename)
        rename(source, target)
        record.write_text(others, encoding="utf-8")

    monkeypatch.setattr(collection_io.os, "rename", another_run_writes_its_record)
    with collection_io.without_earlier_record(earlier):
        assert record.read_text(encoding="utf-8") == others
    assert record.read_text(encoding="utf-8") == others
    assert _names(earlier.parent) == ["findings.json", "findings.json.manifest.json"]


@pytest.mark.parametrize("moment", ["read", "rename"])
def test_a_record_that_another_run_took_away_first_is_no_error(
    earlier: Path, monkeypatch: pytest.MonkeyPatch, moment: str
) -> None:
    rename, read_bytes = os.rename, Path.read_bytes

    def too_late_to_read(path: Path) -> bytes:
        path.unlink(missing_ok=True)
        return read_bytes(path)

    def too_late_to_rename(source: Path, target: Path) -> None:
        Path(source).unlink()
        rename(source, target)

    if moment == "read":
        monkeypatch.setattr(Path, "read_bytes", too_late_to_read)
    else:
        monkeypatch.setattr(collection_io.os, "rename", too_late_to_rename)
    assert write_findings(earlier, NEW, MANIFEST) == manifest_path(earlier)
    assert (earlier.read_text(encoding="utf-8"), _record(earlier)) == (NEW, "this run")


def test_a_read_only_record_keeps_the_new_findings_out(earlier: Path) -> None:
    manifest_path(earlier).chmod(0o444)
    try:
        with pytest.raises(OutputError, match=r"findings\.json\.manifest\.json.*PermissionError"):
            write_findings(earlier, NEW, MANIFEST)
        assert (earlier.read_text(encoding="utf-8"), _record(earlier)) == (OLD, "earlier")
        assert _names(earlier.parent) == ["findings.json", "findings.json.manifest.json"]
    finally:
        manifest_path(earlier).chmod(0o666)


FOREIGN = {
    "empty": b"",
    "text": b"not JSON",
    "list": b"[]",
    "object": b"{}",
    "no run": b'{"is_complete": true}',
    "nested": b"[" * 100_000,
}


@pytest.mark.parametrize("content", FOREIGN.values(), ids=FOREIGN.keys())
def test_a_file_that_is_no_run_record_is_never_removed(output: Path, content: bytes) -> None:
    output.write_text(OLD, encoding="utf-8")
    manifest_path(output).write_bytes(content)

    with pytest.raises(OutputError, match=r"findings\.json\.manifest\.json is in the way"):
        write_findings(output, NEW, MANIFEST)
    assert output.read_text(encoding="utf-8") == OLD

    assert write_findings(output, NEW, None) is None
    assert output.read_text(encoding="utf-8") == NEW
    assert manifest_path(output).read_bytes() == content
    assert _names(output.parent) == ["findings.json", "findings.json.manifest.json"]


def test_findings_in_another_format_keep_the_record_of_their_run(earlier: Path) -> None:
    assert write_findings(earlier, NEW, None, keep_record=True) is None
    assert (earlier.read_text(encoding="utf-8"), _record(earlier)) == (NEW, "earlier")
    assert _names(earlier.parent) == ["findings.json", "findings.json.manifest.json"]


def test_a_record_that_cannot_be_written_leaves_findings_without_one(
    earlier: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _fail_replacing(monkeypatch, manifest_path(earlier))
    with pytest.raises(OutputError, match="not their run record"):
        write_findings(earlier, NEW, MANIFEST)
    assert (earlier.read_text(encoding="utf-8"), _record(earlier)) == (NEW, "none")
    assert _names(earlier.parent) == ["findings.json"]


def test_a_record_is_withdrawn_when_another_run_took_the_findings_file(
    output: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    replace = os.replace

    def another_run_first(source: Path, target: Path) -> None:
        if Path(target) == manifest_path(output):
            output.write_text('["findings of another run"]', encoding="utf-8")
        replace(source, target)

    monkeypatch.setattr(collection_io.os, "replace", another_run_first)
    with pytest.raises(OutputError, match="another run"):
        write_findings(output, NEW, MANIFEST)
    assert _names(output.parent) == ["findings.json"]


def test_a_symlink_is_written_through_and_no_earlier_record_survives_at_either_name(tmp_path: Path) -> None:
    real = tmp_path / "runs" / "2026-01-02.json"
    real.parent.mkdir()
    real.write_text(OLD, encoding="utf-8")
    manifest_path(real).write_text(EARLIER, encoding="utf-8")
    link = tmp_path / "latest.json"
    link.symlink_to(real)

    assert write_findings(link, NEW, MANIFEST) == manifest_path(link)
    assert link.is_symlink()
    assert real.read_text(encoding="utf-8") == NEW
    assert (_record(link), _record(real)) == ("this run", "none")
    assert _names(real.parent) == ["2026-01-02.json"]


def test_both_files_keep_the_permissions_the_findings_had(output: Path) -> None:
    output.write_text(OLD, encoding="utf-8")
    output.chmod(0o600)
    expected = stat.S_IMODE(output.stat().st_mode)
    write_findings(output, NEW, MANIFEST)
    assert stat.S_IMODE(output.stat().st_mode) == expected
    assert stat.S_IMODE(manifest_path(output).stat().st_mode) == expected


def test_a_read_only_file_is_not_replaced(earlier: Path) -> None:
    earlier.chmod(0o444)
    try:
        with pytest.raises(OutputError, match=r"could not write findings to .*PermissionError"):
            write_findings(earlier, NEW, MANIFEST)
        assert (earlier.read_text(encoding="utf-8"), _record(earlier)) == (OLD, "earlier")
    finally:
        earlier.chmod(0o666)


def test_a_directory_is_an_error(tmp_path: Path) -> None:
    folder = tmp_path / "folder"
    folder.mkdir()
    with pytest.raises(OutputError, match="could not write findings to"):
        write_findings(folder, NEW, MANIFEST)
    assert _names(tmp_path) == ["folder"]


def test_a_device_gets_the_findings_and_no_record(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.chdir(tmp_path)
    assert write_findings(Path(os.devnull), NEW, MANIFEST) is None
    assert _names(tmp_path) == []
