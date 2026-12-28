"""The exit code of every command that scripts and CI jobs branch on, by number.

``docs/exit-codes.md`` publishes these numbers, so a test here that needs a new
number is a change to that contract.
"""

from __future__ import annotations

import asyncio
import json
import re
import sys
from collections.abc import Callable
from datetime import UTC, date, datetime, timedelta
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import evidentia_mcp.server as mcp_server
import pytest
from evidentia.cli.main import app
from evidentia_core.catalogs.registry import FrameworkRegistry
from evidentia_core.models.finding import SecurityFinding
from evidentia_core.models.gap import ControlGap, GapAnalysisReport
from evidentia_core.network_guard import offline_mode
from evidentia_core.oscal import keysign, signing
from evidentia_core.oscal import sigstore as sigstore_module
from evidentia_core.oscal.exporter import gap_report_to_oscal_ar
from evidentia_core.oscal.sigstore import (
    SigstoreAirGapError,
    SigstoreNotAvailableError,
    SigstoreVerifyError,
    SigstoreVerifyResult,
)
from nested_json import nested_json
from typer.testing import CliRunner, Result

_ANSI = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]")
_BOX = re.compile(f"[{chr(0x2500)}-{chr(0x257F)}]")

WEEKLY = "pci-dss-11-6-1-weekly"
MONTHLY = "nist-800-53-rev5-ca7"
TODAY = "2026-05-08"
NOT_A_RATIO = ["-0.1", "1.01", "nan", "inf", "-inf"]


def _plain(text: str) -> str:
    """Undo Rich: no ANSI codes, no box drawing, no line wrapping."""
    return " ".join(_BOX.sub(" ", _ANSI.sub("", text)).split())


def _gap(control_id: str = "AC-2", **extra: Any) -> ControlGap:
    return ControlGap.model_validate(
        {
            "framework": "nist-800-53-rev5",
            "control_id": control_id,
            "control_title": "Account Management",
            "control_description": "Manage system accounts.",
            "gap_severity": "high",
            "implementation_status": "missing",
            "gap_description": "Synthetic gap.",
            "remediation_guidance": "Synthetic guidance.",
            "implementation_effort": "medium",
            **extra,
        }
    )


def _gap_report(path: Path, *gaps: ControlGap, frameworks: tuple[str, ...] = ("nist-800-53-rev5",)) -> str:
    report = GapAnalysisReport(
        organization="Synthetic Co",
        frameworks_analyzed=list(frameworks),
        total_controls_required=10,
        total_controls_in_inventory=10 - len(gaps),
        total_gaps=len(gaps),
        critical_gaps=0,
        high_gaps=len(gaps),
        medium_gaps=0,
        low_gaps=0,
        coverage_percentage=100.0 - 10 * len(gaps),
        gaps=list(gaps),
    )
    path.write_text(report.model_dump_json(), encoding="utf-8")
    return str(path)


@pytest.fixture()
def runner() -> CliRunner:
    return CliRunner()


# conmon


def _state_file(folder: Path, text: str) -> str:
    path = folder / "state.yaml"
    path.write_text(text, encoding="utf-8")
    return str(path)


@pytest.mark.parametrize("command", ["check", "health"])
class TestConmonCycles:
    @pytest.mark.parametrize("output", [[], ["--json"]], ids=["table", "json"])
    @pytest.mark.parametrize(
        ("state", "expected"),
        [
            pytest.param(f"{MONTHLY}: 2026-05-01\n", 0, id="current"),
            pytest.param(f"{MONTHLY}: 2026-04-10\n", 0, id="due-soon"),
            pytest.param(f"{MONTHLY}: 2026-01-01\n", 3, id="overdue"),
            pytest.param(f"{MONTHLY}: 2026-05-01\nno-such-cadence: 2026-05-01\n", 4, id="one-slug-unknown"),
            pytest.param(f"{MONTHLY}: 2026-01-01\nno-such-cadence: 2026-05-01\n", 3, id="overdue-and-unknown"),
            pytest.param("no-such-cadence: 2026-05-01\n", 4, id="every-slug-unknown"),
            pytest.param("", 5, id="empty-file"),
        ],
    )
    def test_the_outcome_decides(
        self, runner: CliRunner, tmp_path: Path, command: str, output: list[str], state: str, expected: int
    ) -> None:
        result = runner.invoke(
            app, ["conmon", command, "--state-file", _state_file(tmp_path, state), "--today", TODAY, *output]
        )
        assert result.exit_code == expected, result.output

    def test_an_unreadable_state_file_is_an_error(self, runner: CliRunner, tmp_path: Path, command: str) -> None:
        state = _state_file(tmp_path, f"{MONTHLY}: not-a-date\n")
        result = runner.invoke(app, ["conmon", command, "--state-file", state, "--today", TODAY])
        assert result.exit_code == 1
        assert isinstance(result.exception, SystemExit), "the command must report the problem, not crash"
        assert "ISO-8601" in _plain(result.output)

    def test_a_state_file_that_is_not_text_is_named(self, runner: CliRunner, tmp_path: Path, command: str) -> None:
        state = tmp_path / "state.yaml"
        state.write_bytes(bytes([0xFF, 0xFE, 0x00]))
        result = runner.invoke(app, ["conmon", command, "--state-file", str(state), "--today", TODAY])
        assert result.exit_code == 1
        assert isinstance(result.exception, SystemExit), "the command must report the problem, not crash"
        assert "state.yaml" in "".join(result.output.split())

    def test_a_malformed_date_is_a_usage_error(self, runner: CliRunner, tmp_path: Path, command: str) -> None:
        state = _state_file(tmp_path, f"{MONTHLY}: 2026-05-01\n")
        result = runner.invoke(app, ["conmon", command, "--state-file", state, "--today", "yesterday"])
        assert result.exit_code == 2
        assert "--today" in _plain(result.output)

    def test_only_unknown_slugs_is_not_an_all_clear(self, runner: CliRunner, tmp_path: Path, command: str) -> None:
        state = _state_file(tmp_path, "no-such-cadence: 2026-05-01\n")
        result = runner.invoke(app, ["conmon", command, "--state-file", state, "--today", TODAY])
        text = _plain(result.output)
        assert result.exit_code == 4
        assert "Nothing was checked" in text
        assert "no-such-cadence" in text
        assert "No CONMON cycles overdue" not in text

    def test_nothing_tracked_is_not_an_all_clear(self, runner: CliRunner, tmp_path: Path, command: str) -> None:
        store = tmp_path / "evidence"
        store.mkdir()
        result = runner.invoke(app, ["conmon", command, "--evidence-store", str(store), "--today", TODAY])
        assert result.exit_code == 5
        assert "Nothing was checked" in _plain(result.output)
        assert "No CONMON cycles overdue" not in _plain(result.output)


def test_conmon_health_for_a_framework_without_cycles_checked_nothing(runner: CliRunner, tmp_path: Path) -> None:
    state = _state_file(tmp_path, f"{MONTHLY}: 2026-01-01\n")
    args = ["conmon", "health", "--state-file", state, "--today", TODAY]
    assert runner.invoke(app, args).exit_code == 3
    assert runner.invoke(app, [*args, "--framework", "pci-dss-v4"]).exit_code == 5


def _save_scan(store: Path, slug: str, collected: datetime, **metadata: Any) -> Path:
    """Put one scan into an evidence store and return its file."""
    from evidentia_core.evidence_store import save_evidence
    from evidentia_core.models.evidence import EvidenceArtifact, EvidenceType

    artifact = EvidenceArtifact.model_validate(
        {
            "title": f"scan for {slug}",
            "evidence_type": EvidenceType.TEST_RESULT,
            "source_system": "nessus",
            "collected_by": "test-runner@example.com",
            "collected_at": collected,
            "content": {"ok": True},
            "metadata": {"cadence_slug": slug, **metadata},
        }
    )
    return save_evidence(artifact, evidence_store_dir=store)


def _add_unknown_field(record: Path, **changes: Any) -> None:
    content = json.loads(record.read_text(encoding="utf-8"))
    record.write_text(json.dumps({**content, "field_of_a_later_release": 1, **changes}), encoding="utf-8")


def _name_in_store(record: Path) -> str:
    return f"{record.parent.name}/{record.name}"


@pytest.mark.parametrize("command", ["check", "health"])
class TestConmonCyclesFromEvidence:
    """A cadence must not drop out of the answer because its evidence cannot be used."""

    LONG_AGO = datetime(2026, 1, 5, 9, tzinfo=UTC)
    CURRENT = datetime(2026, 5, 1, 9, tzinfo=UTC)
    AFTER_TODAY = datetime(2026, 6, 1, 9, tzinfo=UTC)

    UNREADABLE = ("damaged-file", "field-of-a-later-release")
    KINDS = (*UNREADABLE, "incomplete-run", "import-clock", "dated-after-today")

    @pytest.fixture()
    def store(self, tmp_path: Path) -> Path:
        """One cadence that is current, so whatever a test adds decides."""
        store = tmp_path / "evidence"
        _save_scan(store, MONTHLY, self.CURRENT)
        return store

    def _save_unusable(self, store: Path, kind: str) -> Path:
        """Save a weekly scan that cannot date its cadence."""
        metadata: dict[str, Any] = {
            "incomplete-run": {"collection_complete": False},
            "import-clock": {"timestamp_source": "collection_time"},
        }.get(kind, {})
        collected = self.AFTER_TODAY if kind == "dated-after-today" else self.LONG_AGO
        record = _save_scan(store, WEEKLY, collected, **metadata)
        if kind == "damaged-file":
            record.write_text("{", encoding="utf-8")
        elif kind == "field-of-a-later-release":
            _add_unknown_field(record)
        return record

    @staticmethod
    def _run(runner: CliRunner, command: str, store: Path, *extra: str) -> tuple[int, str]:
        result = runner.invoke(app, ["conmon", command, "--evidence-store", str(store), "--today", TODAY, *extra])
        assert result.exception is None or isinstance(result.exception, SystemExit), repr(result.exception)
        return result.exit_code, result.stdout

    def test_the_same_evidence_decides_when_it_can_be_used(self, runner: CliRunner, store: Path, command: str) -> None:
        assert self._run(runner, command, store)[0] == 0
        _save_scan(store, WEEKLY, self.LONG_AGO)
        assert self._run(runner, command, store)[0] == 3

    @pytest.mark.parametrize("kind", KINDS)
    def test_unusable_evidence_is_not_an_all_clear(
        self, runner: CliRunner, store: Path, command: str, kind: str
    ) -> None:
        record = self._save_unusable(store, kind)
        code, output = self._run(runner, command, store)
        text = _plain(output)
        assert code == 4, text
        assert "No CONMON cycles overdue" not in text
        # A damaged file cannot say which cadence it belongs to.
        assert (WEEKLY in text) is (kind != "damaged-file"), text
        assert (_name_in_store(record) in text) is (kind in self.UNREADABLE), text

    @pytest.mark.parametrize("kind", KINDS)
    def test_json_names_what_was_left_out(self, runner: CliRunner, store: Path, command: str, kind: str) -> None:
        record = self._save_unusable(store, kind)
        code, output = self._run(runner, command, store, "--json")
        payload = json.loads(output)
        unreadable = [_name_in_store(record)] if kind in self.UNREADABLE else []
        assert code == 4
        assert payload["unreadable_files"] == unreadable
        assert payload["unreadable_records"] == len(unreadable)
        assert payload["left_out_slugs"] == ([] if kind == "damaged-file" else [WEEKLY])
        assert payload["unknown_slugs"] == []

    @pytest.mark.parametrize("kind", KINDS)
    def test_an_overdue_cycle_comes_first(self, runner: CliRunner, tmp_path: Path, command: str, kind: str) -> None:
        store = tmp_path / "evidence"
        _save_scan(store, MONTHLY, self.LONG_AGO)
        record = self._save_unusable(store, kind)
        code, output = self._run(runner, command, store)
        assert code == 3
        assert (_name_in_store(record) if kind == "damaged-file" else WEEKLY) in _plain(output)

    @pytest.mark.parametrize("kind", KINDS)
    def test_nothing_but_unusable_evidence(self, runner: CliRunner, tmp_path: Path, command: str, kind: str) -> None:
        store = tmp_path / "evidence"
        self._save_unusable(store, kind)
        code, output = self._run(runner, command, store)
        assert code == 4
        assert "Nothing was checked" in _plain(output)
        assert "No CONMON cycles overdue" not in _plain(output)

    def test_a_long_list_of_unreadable_records_is_cut_in_the_text_only(
        self, runner: CliRunner, store: Path, command: str
    ) -> None:
        names = sorted(_name_in_store(self._save_unusable(store, "damaged-file")) for _ in range(22))
        text = _plain(self._run(runner, command, store)[1])
        assert "22 evidence record(s) could not be read" in text
        assert [name in text for name in names] == [True] * 20 + [False] * 2
        assert "and 2 more" in text
        payload = json.loads(self._run(runner, command, store, "--json")[1])
        assert payload["unreadable_files"] == names
        assert payload["unreadable_records"] == 22

    def test_an_older_record_that_counts_still_dates_the_cadence(
        self, runner: CliRunner, store: Path, command: str
    ) -> None:
        _save_scan(store, MONTHLY, datetime(2026, 5, 7, 9, tzinfo=UTC), collection_complete=False)
        code, output = self._run(runner, command, store, "--json")
        assert code == 0
        assert json.loads(output)["left_out_slugs"] == []

    def test_a_recorded_date_replaces_evidence_that_does_not_count(
        self, runner: CliRunner, store: Path, tmp_path: Path, command: str
    ) -> None:
        self._save_unusable(store, "incomplete-run")
        state = _state_file(tmp_path, f"{WEEKLY}: 2026-05-06\n")
        code, output = self._run(runner, command, store, "--state-file", state, "--json")
        assert code == 0
        assert json.loads(output)["left_out_slugs"] == []

    def test_a_recorded_date_does_not_hide_a_record_that_cannot_be_read(
        self, runner: CliRunner, store: Path, tmp_path: Path, command: str
    ) -> None:
        record = self._save_unusable(store, "field-of-a-later-release")
        state = _state_file(tmp_path, f"{WEEKLY}: 2026-05-06\n")
        code, output = self._run(runner, command, store, "--state-file", state, "--json")
        payload = json.loads(output)
        assert code == 4
        assert payload["unreadable_files"] == [_name_in_store(record)]
        assert payload["left_out_slugs"] == []

    @pytest.mark.parametrize(
        ("damaged_version", "expected"),
        [pytest.param(1, 0, id="replaced-version"), pytest.param(2, 4, id="current-version")],
    )
    def test_only_the_current_version_has_to_be_readable(
        self, runner: CliRunner, tmp_path: Path, command: str, damaged_version: int, expected: int
    ) -> None:
        from evidentia_core.evidence_store import load_evidence_version, save_evidence

        store = tmp_path / "evidence"
        lineage = _save_scan(store, MONTHLY, self.CURRENT).parent
        first = load_evidence_version(lineage.name, 1, store)
        assert first is not None
        save_evidence(first.new_version(description="corrected"), evidence_store_dir=store)
        (lineage / f"v{damaged_version}.json").write_text("{", encoding="utf-8")
        code, output = self._run(runner, command, store, "--json")
        assert code == expected
        assert json.loads(output)["unreadable_files"] == ([f"{lineage.name}/v2.json"] if expected else [])

    @pytest.mark.parametrize("complete", [True, False], ids=["unknown-slug", "left-out-slug"])
    def test_a_slug_from_a_record_is_printed_as_text(
        self, runner: CliRunner, store: Path, command: str, complete: bool
    ) -> None:
        _save_scan(store, "[/red]made\x1b[2Jup", self.CURRENT, collection_complete=complete)
        code, output = self._run(runner, command, store)
        assert code == 4
        assert "[/red]made" in output
        assert "\x1b[2J" not in output

    def test_a_scan_of_this_evening_is_not_dated_after_today(
        self, runner: CliRunner, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, command: str
    ) -> None:
        """Evidence is dated in UTC, where the next day begins while it is still evening in the Americas."""

        class LocalDate(date):
            @classmethod
            def today(cls) -> LocalDate:
                yesterday = datetime.now(UTC) - timedelta(days=1)
                return cls(yesterday.year, yesterday.month, yesterday.day)

        monkeypatch.setattr("evidentia.cli.conmon.date", LocalDate)
        store = tmp_path / "evidence"
        _save_scan(store, WEEKLY, datetime.now(UTC))
        result = runner.invoke(app, ["conmon", command, "--evidence-store", str(store), "--json"])
        assert result.exit_code == 0, result.output
        assert json.loads(result.stdout)["left_out_slugs"] == []


def test_conmon_health_names_a_left_out_cadence_of_the_chosen_framework_only(runner: CliRunner, tmp_path: Path) -> None:
    store = tmp_path / "evidence"
    _save_scan(store, MONTHLY, datetime(2026, 5, 1, 9, tzinfo=UTC))
    record = _save_scan(store, WEEKLY, datetime(2026, 5, 6, 9, tzinfo=UTC), collection_complete=False)
    args = ["conmon", "health", "--evidence-store", str(store), "--today", TODAY]
    assert runner.invoke(app, [*args, "--framework", "nist-800-53-rev5"]).exit_code == 0
    assert runner.invoke(app, [*args, "--framework", "pci-dss-v4"]).exit_code == 4
    # Nobody can say for certain which framework an unreadable record belongs to.
    _add_unknown_field(record)
    assert runner.invoke(app, [*args, "--framework", "nist-800-53-rev5"]).exit_code == 4


class TestConmonSeries:
    @staticmethod
    def _store(folder: Path, days: tuple[int, ...]) -> str:
        from evidentia_core.evidence_store import save_evidence
        from evidentia_core.models.evidence import EvidenceArtifact, EvidenceType

        store = folder / "evidence"
        store.mkdir()
        for day in days:
            artifact = EvidenceArtifact.model_validate(
                {
                    "title": f"scan {day}",
                    "evidence_type": EvidenceType.TEST_RESULT,
                    "source_system": "nessus",
                    "collected_by": "test-runner@example.com",
                    "collected_at": datetime(2026, 6, 1, 9, tzinfo=UTC) + timedelta(days=day),
                    "content": {"ok": True},
                    "metadata": {"cadence_slug": WEEKLY},
                }
            )
            save_evidence(artifact, evidence_store_dir=store)
        return str(store)

    @pytest.mark.parametrize("output", [[], ["--json"]], ids=["table", "json"])
    @pytest.mark.parametrize(
        ("days", "verdict", "expected"),
        [
            pytest.param((0, 7, 14, 21), "continuous", 0, id="continuous"),
            pytest.param((0, 7, 21), "gapped", 3, id="gapped"),
            pytest.param((7,), "insufficient", 4, id="one-observation"),
            pytest.param((), "insufficient", 4, id="no-observation"),
        ],
    )
    def test_the_verdict_decides(
        self,
        runner: CliRunner,
        tmp_path: Path,
        output: list[str],
        days: tuple[int, ...],
        verdict: str,
        expected: int,
    ) -> None:
        result = self._run(runner, self._store(tmp_path, days), *output)
        assert verdict in result.output
        assert result.exit_code == expected, result.output

    @staticmethod
    def _run(runner: CliRunner, store: str, *extra: str) -> Result:
        window = ["--since", "2026-06-01", "--until", "2026-06-22"]
        return runner.invoke(app, ["conmon", "series", WEEKLY, "--evidence-store", store, *window, *extra])

    @staticmethod
    def _save_unreadable(store: str, kind: str, slug: str = WEEKLY) -> str:
        """Add a scan of 8 June whose current version cannot be read, and return its name."""
        from evidentia_core.evidence_store import load_evidence_version, save_evidence

        folder = Path(store)
        record = _save_scan(folder, slug, datetime(2026, 6, 8, 9, tzinfo=UTC))
        if kind.startswith("correction"):
            first = load_evidence_version(record.parent.name, 1, folder)
            assert first is not None
            record = save_evidence(first.new_version(description="corrected"), evidence_store_dir=folder)
        if kind.endswith("damaged"):
            record.write_text("{", encoding="utf-8")
        else:
            _add_unknown_field(record)
        return _name_in_store(record)

    @pytest.mark.parametrize("kind", ["damaged", "later-release", "correction-damaged", "correction-later-release"])
    @pytest.mark.parametrize(
        ("days", "verdict", "expected"),
        [
            pytest.param((0, 7, 14, 21), "continuous", 4, id="continuous"),
            pytest.param((0, 21), "gapped", 3, id="gapped"),
            pytest.param((), "insufficient", 4, id="insufficient"),
        ],
    )
    def test_evidence_that_cannot_be_read_is_not_an_all_clear(
        self, runner: CliRunner, tmp_path: Path, days: tuple[int, ...], verdict: str, expected: int, kind: str
    ) -> None:
        store = self._store(tmp_path, days)
        name = self._save_unreadable(store, kind)
        table = self._run(runner, store)
        assert f"verdict: {verdict}" in _plain(table.output)
        assert "1 evidence record(s) could not be read" in _plain(table.output)
        assert name in _plain(table.output)
        assert table.exit_code == expected, table.output
        structured = self._run(runner, store, "--json")
        payload = json.loads(structured.stdout)
        assert payload["series"]["verdict"] == verdict
        assert payload["unreadable_records"] == 1
        assert payload["unreadable_files"] == [name]
        assert "could not be read" in payload["description"]
        assert structured.exit_code == expected

    def test_an_older_version_that_counts_is_not_taken_for_the_current_one(
        self, runner: CliRunner, tmp_path: Path
    ) -> None:
        store = self._store(tmp_path, (0, 14, 21))
        name = self._save_unreadable(store, "correction-later-release")
        table = self._run(runner, store)
        assert "verdict: continuous" in _plain(table.output)
        assert _plain(table.output).count("1*") == 1
        assert "* not the current version" in _plain(table.output)
        payload = json.loads(self._run(runner, store, "--json").stdout)
        assert payload["series"]["verdict"] == "continuous"
        outdated = [o for o in payload["series"]["observations"] if o["newer_version_unreadable"]]
        assert [(f"{o['lineage_id']}/v{o['version'] + 1}.json", o["collected_at"][:10]) for o in outdated] == [
            (name, "2026-06-08")
        ]
        assert len(payload["series"]["observations"]) == 4
        assert "older version" in payload["description"]

    def test_an_unreadable_record_of_another_cadence_does_not_matter(self, runner: CliRunner, tmp_path: Path) -> None:
        store = self._store(tmp_path, (0, 7, 14, 21))
        self._save_unreadable(store, "correction-damaged", slug=MONTHLY)
        self._save_unreadable(store, "later-release", slug=MONTHLY)
        result = self._run(runner, store, "--json")
        payload = json.loads(result.stdout)
        assert (payload["unreadable_records"], payload["unreadable_files"]) == (0, [])
        assert result.exit_code == 0

    def test_a_record_that_left_the_cadence_counts_if_no_version_loads(self, runner: CliRunner, tmp_path: Path) -> None:
        store = self._store(tmp_path, (0, 7, 14, 21))
        name = self._save_unreadable(store, "correction-later-release")
        _add_unknown_field(Path(store, name).with_name("v1.json"))
        _add_unknown_field(Path(store, name), metadata={"cadence_slug": MONTHLY})
        result = self._run(runner, store, "--json")
        payload = json.loads(result.stdout)
        assert payload["series"]["verdict"] == "continuous"
        assert (payload["unreadable_records"], payload["unreadable_files"]) == (1, [name])
        assert result.exit_code == 4

    def test_a_damaged_record_of_another_cadence_does_not_matter_if_no_version_loads(
        self, runner: CliRunner, tmp_path: Path
    ) -> None:
        store = self._store(tmp_path, (0, 7, 14, 21))
        name = self._save_unreadable(store, "correction-damaged", slug=MONTHLY)
        _add_unknown_field(Path(store, name).with_name("v1.json"))
        result = self._run(runner, store, "--json")
        payload = json.loads(result.stdout)
        assert (payload["unreadable_records"], payload["unreadable_files"]) == (0, [])
        assert result.exit_code == 0

    def test_a_long_list_of_unreadable_records_is_cut_in_the_text_only(self, runner: CliRunner, tmp_path: Path) -> None:
        store = self._store(tmp_path, (0, 7, 14, 21))
        names = sorted(self._save_unreadable(store, "damaged") for _ in range(22))
        text = _plain(self._run(runner, store).output)
        assert "22 evidence record(s) could not be read" in text
        assert [name in text for name in names] == [True] * 20 + [False] * 2
        assert "and 2 more" in text
        payload = json.loads(self._run(runner, store, "--json").stdout)
        assert payload["unreadable_files"] == names
        assert payload["unreadable_records"] == 22

    @pytest.mark.parametrize("flag", ["--since", "--until"])
    def test_a_malformed_date_is_a_usage_error(self, runner: CliRunner, tmp_path: Path, flag: str) -> None:
        store = self._store(tmp_path, ())
        result = runner.invoke(app, ["conmon", "series", WEEKLY, "--evidence-store", store, flag, "yesterday"])
        assert result.exit_code == 2
        assert flag in _plain(result.output)


def test_conmon_watch_with_alerting_but_no_dedup_file_is_a_usage_error(
    runner: CliRunner, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("EVIDENTIA_WEBHOOK_SECRET", "synthetic-test-value")
    state = _state_file(tmp_path, f"{MONTHLY}: 2026-05-01\n")
    result = runner.invoke(app, ["conmon", "watch", "--state-file", state, "--webhook-url", "https://1.1.1.1/in"])
    assert result.exit_code == 2
    assert "--alert-dedup-file" in _plain(result.output)


# poam calendar


class TestPoamCalendar:
    OVERDUE = (date(2026, 1, 1), "planned")
    DUE_SOON = (date(2026, 5, 12), "in_progress")
    LATER = (date(2027, 1, 1), "planned")
    CLOSED = (date(2026, 1, 1), "verified")

    @pytest.fixture()
    def store(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
        store = tmp_path / "poam-store"
        monkeypatch.setenv("EVIDENTIA_POAM_STORE_DIR", str(store))
        return store

    @staticmethod
    def _save(*milestones: tuple[date, str]) -> None:
        from evidentia_core.poam_store import save_poam

        save_poam(
            _gap(
                poam_milestones=[
                    {"target_date": due, "description": "work", "status": status} for due, status in milestones
                ]
            )
        )

    @pytest.mark.parametrize("output", [[], ["--json"]], ids=["table", "json"])
    @pytest.mark.parametrize(
        ("milestones", "expected"),
        [
            pytest.param((OVERDUE, LATER), 3, id="overdue"),
            pytest.param((DUE_SOON,), 0, id="due-soon"),
            pytest.param((LATER,), 0, id="later"),
            pytest.param((CLOSED,), 0, id="closed"),
            pytest.param((), 5, id="record-without-milestones"),
        ],
    )
    def test_the_outcome_decides(
        self,
        runner: CliRunner,
        store: Path,
        output: list[str],
        milestones: tuple[tuple[date, str], ...],
        expected: int,
    ) -> None:
        self._save(*milestones)
        result = runner.invoke(app, ["poam", "calendar", "--today", TODAY, *output])
        assert result.exit_code == expected, result.output

    def test_an_empty_store_is_not_an_all_clear(self, runner: CliRunner, store: Path) -> None:
        result = runner.invoke(app, ["poam", "calendar", "--today", TODAY])
        assert result.exit_code == 5
        assert "Nothing was checked" in _plain(result.output)
        assert "No overdue or due-soon milestones" not in _plain(result.output)

    @pytest.mark.parametrize(
        ("milestone", "expected"),
        [
            pytest.param(LATER, 4, id="the-rest-is-on-time"),
            pytest.param(OVERDUE, 3, id="the-rest-is-overdue"),
            pytest.param(None, 4, id="there-is-no-rest"),
        ],
    )
    def test_a_record_that_cannot_be_read_is_reported(
        self, runner: CliRunner, store: Path, milestone: tuple[date, str] | None, expected: int
    ) -> None:
        store.mkdir()
        (store / "broken.json").write_text("{", encoding="utf-8")
        if milestone is not None:
            self._save(milestone)
        table = runner.invoke(app, ["poam", "calendar", "--today", TODAY])
        assert table.exit_code == expected, table.output
        assert "1 POA&M record(s) could not be read" in _plain(table.output)
        assert "the store holds no POA&M milestone" not in _plain(table.output)
        assert "No overdue or due-soon milestones" not in _plain(table.output)
        # What could be read is still summed up, without the all-clear.
        partial = "None of the 1 milestone(s) that were checked is overdue or due soon"
        assert (partial in _plain(table.output)) == (milestone == self.LATER)
        machine = runner.invoke(app, ["poam", "calendar", "--today", TODAY, "--json"])
        assert machine.exit_code == expected
        assert json.loads(machine.stdout)["unreadable_records"] == 1

    def test_a_malformed_date_is_a_usage_error(self, runner: CliRunner, store: Path) -> None:
        self._save(self.LATER)
        result = runner.invoke(app, ["poam", "calendar", "--today", "yesterday"])
        assert result.exit_code == 2
        assert "--today" in _plain(result.output)


# doctor --check-air-gap


class TestAirGapDiagnostic:
    """The variable that the selected provider reads decides, and no other one."""

    LOCAL = "http://127.0.0.1:8000/v1"
    PUBLIC = "https://example.com/v1"

    @pytest.fixture(autouse=True)
    def _nothing_configured(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        for name in (
            "EVIDENTIA_LLM_MODEL",
            "EVIDENTIA_LLM_API_BASE",
            "OLLAMA_API_BASE",
            "OPENAI_API_BASE",
            "OPENAI_BASE_URL",
            "HOSTED_VLLM_API_BASE",
        ):
            monkeypatch.delenv(name, raising=False)
        monkeypatch.chdir(tmp_path)

    @pytest.mark.parametrize(
        ("model", "endpoints", "expected"),
        [
            pytest.param("ollama/synthetic", {}, 0, id="ollama-default"),
            pytest.param("ollama/synthetic", {"OLLAMA_API_BASE": LOCAL}, 0, id="ollama-local"),
            pytest.param("ollama/synthetic", {"OLLAMA_API_BASE": PUBLIC}, 3, id="ollama-public"),
            pytest.param("openai/synthetic", {"OPENAI_API_BASE": LOCAL}, 0, id="openai-local"),
            pytest.param("openai/synthetic", {"OPENAI_API_BASE": PUBLIC}, 3, id="openai-public"),
            pytest.param("openai/synthetic", {"OPENAI_BASE_URL": LOCAL}, 0, id="openai-base-url-local"),
            pytest.param("openai/synthetic", {"OPENAI_BASE_URL": PUBLIC}, 3, id="openai-base-url-public"),
            pytest.param("hosted_vllm/synthetic", {"HOSTED_VLLM_API_BASE": LOCAL}, 0, id="vllm-local"),
            pytest.param("hosted_vllm/synthetic", {"HOSTED_VLLM_API_BASE": PUBLIC}, 3, id="vllm-public"),
            pytest.param("vllm/synthetic", {}, 3, id="vllm-without-a-server"),
            pytest.param("vllm/synthetic", {"OPENAI_API_BASE": LOCAL}, 3, id="server-of-another-provider"),
            pytest.param("openai/synthetic", {"EVIDENTIA_LLM_API_BASE": LOCAL}, 3, id="variable-no-call-reads"),
            pytest.param(
                "openai/synthetic",
                {"EVIDENTIA_LLM_API_BASE": LOCAL, "OPENAI_API_BASE": PUBLIC},
                3,
                id="public-behind-an-unread-variable",
            ),
            pytest.param(None, {}, 3, id="nothing-configured"),
        ],
    )
    def test_the_configuration_decides(
        self,
        runner: CliRunner,
        monkeypatch: pytest.MonkeyPatch,
        model: str | None,
        endpoints: dict[str, str],
        expected: int,
    ) -> None:
        if model is not None:
            monkeypatch.setenv("EVIDENTIA_LLM_MODEL", model)
        for name, value in endpoints.items():
            monkeypatch.setenv(name, value)
        result = runner.invoke(app, ["doctor", "--check-air-gap"])
        assert result.exit_code == expected, result.output
        text = _plain(result.output)
        assert "NOT CHECKED" in text, "telemetry is never checked, and the report has to say so"
        assert ("Review needed: LLM client" in text) == (expected == 3)

    @pytest.mark.parametrize(
        ("in_the_folder", "named", "expected"),
        [
            pytest.param("ollama/synthetic", None, 0, id="folder-local"),
            pytest.param("openai/synthetic", None, 3, id="folder-hosted"),
            pytest.param("ollama/synthetic", "openai/synthetic", 3, id="named-hosted"),
            pytest.param("openai/synthetic", "ollama/synthetic", 0, id="named-local"),
            pytest.param("ollama/synthetic", "", 3, id="named-without-a-model"),
        ],
    )
    def test_the_named_configuration_file_is_the_one_that_is_judged(
        self, runner: CliRunner, tmp_path: Path, in_the_folder: str, named: str | None, expected: int
    ) -> None:
        """Every other command would use the named file, so an answer for the one in the folder is no answer."""

        def configuration(name: str, model: str) -> str:
            path = tmp_path / name
            text = f"organization: Synthetic Co\nllm:\n  model: {model}\n" if model else "organization: Synthetic Co\n"
            path.write_text(text, encoding="utf-8")
            return str(path)

        configuration("evidentia.yaml", in_the_folder)
        options = [] if named is None else ["--config", configuration("named.yaml", named)]
        result = runner.invoke(app, [*options, "doctor", "--check-air-gap"])
        assert result.exit_code == expected, result.output
        assert ("Review needed: LLM client" in _plain(result.output)) == (expected == 3)

    def test_the_plain_diagnostic_does_not_judge(self, runner: CliRunner) -> None:
        assert runner.invoke(app, ["doctor"]).exit_code == 0


# mcp doctor


def _without_the_sdk(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setitem(sys.modules, "mcp.server.mcpserver", None)


def _with_an_empty_registry(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(FrameworkRegistry, "list_frameworks", lambda self: [])


def _with_a_registry_that_does_not_load(monkeypatch: pytest.MonkeyPatch) -> None:
    def broken(self: FrameworkRegistry) -> list[dict[str, str]]:
        raise OSError("the index cannot be read")

    monkeypatch.setattr(FrameworkRegistry, "list_frameworks", broken)


def _without_a_tool(monkeypatch: pytest.MonkeyPatch) -> None:
    server = mcp_server.build_server()
    tools = [tool for tool in asyncio.run(server.list_tools()) if tool.name != "gap_diff"]

    async def list_tools() -> list[Any]:
        return tools

    monkeypatch.setattr(mcp_server, "build_server", lambda: SimpleNamespace(list_tools=list_tools))


def _with_a_server_that_does_not_build(monkeypatch: pytest.MonkeyPatch) -> None:
    def broken() -> None:
        raise RuntimeError("a tool did not register")

    monkeypatch.setattr(mcp_server, "build_server", broken)


class TestMcpDoctor:
    def test_a_server_that_is_ready(self, runner: CliRunner) -> None:
        result = runner.invoke(app, ["mcp", "doctor"])
        assert result.exit_code == 0, result.output
        assert "PASS" in result.stdout

    @pytest.mark.parametrize(
        ("problems", "expected", "reported"),
        [
            pytest.param([_without_a_tool], 3, ["gap_diff"], id="a-tool-is-missing"),
            pytest.param([_with_an_empty_registry], 3, ["is empty"], id="no-framework"),
            pytest.param([_without_the_sdk], 1, ["MCP SDK import failed"], id="no-sdk"),
            pytest.param(
                [_with_a_registry_that_does_not_load],
                1,
                ["the index cannot be read"],
                id="the-registry-does-not-load",
            ),
            pytest.param(
                [_with_a_server_that_does_not_build],
                1,
                ["a tool did not register"],
                id="the-server-does-not-build",
            ),
            pytest.param(
                [_without_a_tool, _with_a_registry_that_does_not_load],
                1,
                ["gap_diff", "the index cannot be read"],
                id="one-check-fails-and-one-cannot-run",
            ),
        ],
    )
    def test_a_failed_check_and_one_that_cannot_run(
        self,
        runner: CliRunner,
        monkeypatch: pytest.MonkeyPatch,
        problems: list[Callable[[pytest.MonkeyPatch], None]],
        expected: int,
        reported: list[str],
    ) -> None:
        for problem in problems:
            problem(monkeypatch)
        result = runner.invoke(app, ["mcp", "doctor"])
        assert result.exit_code == expected, result.output
        assert "FAIL" in result.stderr
        assert "PASS" not in result.output
        assert all(text in result.stderr for text in reported)


# eval


@pytest.fixture()
def _local_eval(monkeypatch: pytest.MonkeyPatch) -> None:
    """On a CI runner the eval commands would try to sign their output."""
    monkeypatch.delenv("GITHUB_ACTIONS", raising=False)


@pytest.mark.usefixtures("_local_eval")
class TestEvalStubSmoke:
    @pytest.mark.parametrize(
        ("rate", "threshold", "expected"),
        [(1.0, "1", 0), (0.9, "0.9", 0), (0.9, "0.91", 3), (0.0, "0", 0)],
        ids=["highest", "reached", "missed", "lowest"],
    )
    def test_the_determinism_rate_decides(
        self, runner: CliRunner, monkeypatch: pytest.MonkeyPatch, rate: float, threshold: str, expected: int
    ) -> None:
        from evidentia_eval import EvalResult

        monkeypatch.setattr(EvalResult, "overall_determinism_rate", property(lambda self: rate))
        result = runner.invoke(app, ["eval", "stub-smoke", "--fail-on-determinism-rate-below", threshold])
        assert result.exit_code == expected, result.output
        assert ("PASS" in result.output) == (expected == 0)

    @pytest.mark.parametrize("threshold", NOT_A_RATIO)
    def test_a_threshold_that_is_not_a_ratio_is_a_usage_error(self, runner: CliRunner, threshold: str) -> None:
        """No rate is below ``nan``, so the gate would pass whatever it measured."""
        result = runner.invoke(app, ["eval", "stub-smoke", "--fail-on-determinism-rate-below", threshold])
        assert result.exit_code == 2, result.output
        assert "Eval run" not in result.output

    def test_a_replay_that_differs_fails(self, runner: CliRunner, monkeypatch: pytest.MonkeyPatch) -> None:
        from evidentia_eval.metrics import ReplayResult

        monkeypatch.setattr(ReplayResult, "equivalent", property(lambda self: False))
        result = runner.invoke(app, ["eval", "stub-smoke"])
        assert result.exit_code == 3, result.output
        assert "PASS" not in result.output

    def test_a_sample_count_below_one_is_a_usage_error(self, runner: CliRunner) -> None:
        result = runner.invoke(app, ["eval", "stub-smoke", "--samples-per-prompt", "0"])
        assert result.exit_code == 2, result.output


@pytest.mark.usefixtures("_local_eval")
class TestEvalRiskDeterminism:
    CLAUSE = "Account management procedures cover provisioning."

    @pytest.fixture()
    def command(self, tmp_path: Path) -> list[str]:
        context = tmp_path / "context.yaml"
        context.write_text(
            "organization: Synthetic Co\n"
            "system_name: Synthetic System\n"
            "system_description: minimal\n"
            "data_classification: [internal]\n"
            "hosting: cloud\n",
            encoding="utf-8",
        )
        gaps = _gap_report(tmp_path / "gaps.json", _gap())
        return ["eval", "risk-determinism", "--context", str(context), "--gaps", gaps, "--model", "synthetic"]

    @staticmethod
    def _generate(monkeypatch: pytest.MonkeyPatch, *descriptions: str) -> None:
        """Replace the model: one description per call, the last one repeats."""
        from evidentia_ai.risk_statements import RiskStatementGenerator
        from evidentia_core.models.risk import RiskStatement

        remaining = list(descriptions)

        def generate(self: object, gap: object, context: object) -> RiskStatement:
            description = remaining.pop(0) if len(remaining) > 1 else remaining[0]
            return RiskStatement.model_validate(
                {
                    "asset": "database",
                    "threat_source": "attacker",
                    "threat_event": "access",
                    "vulnerability": "accounts",
                    "likelihood": "high",
                    "likelihood_rationale": "synthetic",
                    "impact": "high",
                    "impact_rationale": "synthetic",
                    "risk_level": "high",
                    "risk_description": description,
                    "recommended_controls": ["AC-2"],
                    "remediation_priority": 2,
                    "treatment": "mitigate",
                }
            )

        monkeypatch.setattr(RiskStatementGenerator, "generate", generate)

    def _faithfulness(self, monkeypatch: pytest.MonkeyPatch, folder: Path, prompt: str, *claims: str) -> list[str]:
        monkeypatch.setattr("evidentia_eval.claim_extraction.extract_claims", lambda text, **_: list(claims))
        clauses = folder / "clauses.yaml"
        clauses.write_text(f"{prompt}:\n  - {self.CLAUSE}\n", encoding="utf-8")
        return ["--check-faithfulness", "--source-clauses-file", str(clauses)]

    @pytest.mark.parametrize(
        ("outputs", "options", "expected"),
        [
            pytest.param(("same",), ["--samples-per-prompt", "3"], 0, id="stable"),
            pytest.param(("a", "b", "c"), ["--samples-per-prompt", "3"], 3, id="unstable"),
            pytest.param(("same",), ["--samples-per-prompt", "1", "--check-replay"], 0, id="stable-replay"),
            pytest.param(("a", "a", "b"), ["--samples-per-prompt", "2", "--check-replay"], 3, id="unstable-replay"),
        ],
    )
    def test_the_output_decides(
        self,
        runner: CliRunner,
        monkeypatch: pytest.MonkeyPatch,
        command: list[str],
        outputs: tuple[str, ...],
        options: list[str],
        expected: int,
    ) -> None:
        self._generate(monkeypatch, *outputs)
        result = runner.invoke(app, [*command, *options])
        assert result.exit_code == expected, result.output

    def test_one_sample_compares_nothing(
        self, runner: CliRunner, monkeypatch: pytest.MonkeyPatch, command: list[str]
    ) -> None:
        self._generate(monkeypatch, "same")
        result = runner.invoke(app, [*command, "--samples-per-prompt", "1"])
        assert result.exit_code == 5, result.output
        assert "Nothing was checked" in _plain(result.output)
        assert "PASS" not in result.output

    @pytest.mark.parametrize(
        ("claim", "expected"),
        [pytest.param(CLAUSE, 0, id="supported"), pytest.param("Keys are rotated weekly.", 3, id="unsupported")],
    )
    def test_faithfulness_decides(
        self,
        runner: CliRunner,
        monkeypatch: pytest.MonkeyPatch,
        tmp_path: Path,
        command: list[str],
        claim: str,
        expected: int,
    ) -> None:
        self._generate(monkeypatch, "same")
        options = self._faithfulness(monkeypatch, tmp_path, "nist-800-53-rev5:AC-2", claim)
        result = runner.invoke(app, [*command, "--samples-per-prompt", "2", *options])
        assert result.exit_code == expected, result.output

    @pytest.mark.parametrize("samples", ["1", "2"])
    @pytest.mark.parametrize(
        ("prompt", "claims"),
        [
            pytest.param("nist-800-53-rev5:AC-3", (CLAUSE,), id="no-source-clauses"),
            pytest.param("nist-800-53-rev5:AC-2", (), id="no-claims"),
        ],
    )
    def test_a_requested_faithfulness_check_that_scored_nothing_is_incomplete(
        self,
        runner: CliRunner,
        monkeypatch: pytest.MonkeyPatch,
        tmp_path: Path,
        command: list[str],
        prompt: str,
        claims: tuple[str, ...],
        samples: str,
    ) -> None:
        self._generate(monkeypatch, "same")
        options = self._faithfulness(monkeypatch, tmp_path, prompt, *claims)
        result = runner.invoke(app, [*command, "--samples-per-prompt", samples, *options])
        assert result.exit_code == 4, result.output
        assert "Faithfulness was not checked for 1 of 1 prompt(s)" in _plain(result.output)
        assert "PASS" not in result.output

    @pytest.mark.parametrize(
        ("claim", "expected"),
        [pytest.param(CLAUSE, 4, id="supported"), pytest.param("Keys are rotated weekly.", 3, id="unsupported")],
    )
    @pytest.mark.parametrize("samples", ["1", "2"])
    def test_a_gap_without_a_scored_claim_is_named(
        self,
        runner: CliRunner,
        monkeypatch: pytest.MonkeyPatch,
        tmp_path: Path,
        command: list[str],
        samples: str,
        claim: str,
        expected: int,
    ) -> None:
        """One gap that was scored must not stand in for one that was not."""
        _gap_report(tmp_path / "gaps.json", _gap("AC-2"), _gap("AC-3"))
        self._generate(monkeypatch, "same")
        options = self._faithfulness(monkeypatch, tmp_path, "nist-800-53-rev5:AC-2", claim)
        result = runner.invoke(app, [*command, "--samples-per-prompt", samples, *options])
        assert result.exit_code == expected, result.output
        text = _plain(result.output)
        assert "Faithfulness was not checked for 1 of 2 prompt(s)" in text
        assert "nist-800-53-rev5:AC-3" in text
        assert "nist-800-53-rev5:AC-2" not in text
        assert "PASS" not in result.output

    @pytest.mark.parametrize("option", [["--samples-per-prompt", "0"], ["--limit", "-1"]], ids=["samples", "limit"])
    def test_a_value_out_of_range_is_a_usage_error(
        self, runner: CliRunner, monkeypatch: pytest.MonkeyPatch, command: list[str], option: list[str]
    ) -> None:
        self._generate(monkeypatch, "same")
        result = runner.invoke(app, [*command, *option])
        assert result.exit_code == 2, result.output

    @pytest.mark.parametrize("option", ["--fail-on-determinism-rate-below", "--faithfulness-threshold"])
    @pytest.mark.parametrize("threshold", NOT_A_RATIO)
    def test_a_threshold_that_is_not_a_ratio_is_refused_before_the_model_runs(
        self,
        runner: CliRunner,
        monkeypatch: pytest.MonkeyPatch,
        tmp_path: Path,
        command: list[str],
        option: str,
        threshold: str,
    ) -> None:
        self._generate(monkeypatch, "same")
        options = self._faithfulness(monkeypatch, tmp_path, "nist-800-53-rev5:AC-2", self.CLAUSE)
        result = runner.invoke(app, [*command, *options, option, threshold])
        assert result.exit_code == 2, result.output
        assert "total LLM calls" not in _plain(result.output)

    def test_a_report_without_gaps_checked_nothing(self, runner: CliRunner, tmp_path: Path, command: list[str]) -> None:
        _gap_report(tmp_path / "gaps.json")
        assert runner.invoke(app, command).exit_code == 5

    @pytest.mark.parametrize("name", ["gaps.json", "context.yaml", "clauses.yaml"])
    def test_an_unreadable_input_is_an_error(
        self, runner: CliRunner, monkeypatch: pytest.MonkeyPatch, tmp_path: Path, command: list[str], name: str
    ) -> None:
        options = self._faithfulness(monkeypatch, tmp_path, "nist-800-53-rev5:AC-2", self.CLAUSE)
        (tmp_path / name).write_text("- not\n- a mapping\n", encoding="utf-8")
        result = runner.invoke(app, [*command, *options])
        assert result.exit_code == 1, result.output
        assert isinstance(result.exception, SystemExit), "the command must report the problem, not crash"

    def test_a_generator_that_cannot_start_is_an_error(
        self, runner: CliRunner, monkeypatch: pytest.MonkeyPatch, command: list[str]
    ) -> None:
        def refuse(self: object, **options: object) -> None:
            raise ValueError("synthetic")

        monkeypatch.setattr("evidentia_ai.risk_statements.RiskStatementGenerator.__init__", refuse)
        result = runner.invoke(app, command)
        assert result.exit_code == 1
        assert "construction failed" in _plain(result.output)


@pytest.mark.usefixtures("_local_eval")
class TestEvalVerify:
    @pytest.mark.parametrize(
        ("outcome", "expected"),
        [
            pytest.param(SigstoreVerifyResult(valid=True), 0, id="valid"),
            pytest.param(SigstoreVerifyResult(valid=False, details="synthetic"), 3, id="invalid"),
            pytest.param(SigstoreVerifyError("bundle not found"), 1, id="no-bundle"),
            pytest.param(SigstoreNotAvailableError("not installed"), 1, id="library-missing"),
            pytest.param(SigstoreAirGapError("offline"), 5, id="offline"),
            pytest.param(ValueError("provide both flags together"), 2, id="half-an-identity"),
        ],
    )
    def test_the_outcome_decides(
        self,
        runner: CliRunner,
        monkeypatch: pytest.MonkeyPatch,
        tmp_path: Path,
        outcome: SigstoreVerifyResult | Exception,
        expected: int,
    ) -> None:
        def verify(*args: object, **options: object) -> SigstoreVerifyResult:
            if isinstance(outcome, Exception):
                raise outcome
            return outcome

        monkeypatch.setattr("evidentia_eval.signing.verify_eval_result", verify)
        signed = tmp_path / "eval.json"
        signed.write_text("{}", encoding="utf-8")
        assert runner.invoke(app, ["eval", "verify", str(signed)]).exit_code == expected


# gap diff


class TestGapDiff:
    @staticmethod
    def _command(folder: Path, base: list[ControlGap], head: list[ControlGap]) -> list[str]:
        base_report = _gap_report(folder / "base.json", *base)
        head_report = _gap_report(folder / "head.json", *head)
        return ["gap", "diff", "--base", base_report, "--head", head_report]

    @staticmethod
    def _printed(result: Result) -> str:
        """Leave out the identifier and the time of the comparison."""
        return re.sub(r'"(id|generated_at)": "[^"]+"', "", result.stdout)

    @pytest.mark.parametrize(
        ("base", "head", "expected"),
        [
            pytest.param([], [_gap()], 3, id="opened"),
            pytest.param([_gap(gap_severity="low")], [_gap(gap_severity="high")], 3, id="severity-increased"),
            pytest.param([_gap(gap_severity="high")], [_gap(gap_severity="low")], 0, id="severity-decreased"),
            pytest.param([_gap()], [], 0, id="closed"),
            pytest.param([_gap()], [_gap()], 0, id="unchanged"),
            pytest.param([], [], 0, id="no-gaps"),
        ],
    )
    @pytest.mark.parametrize("output_format", ["console", "json", "markdown", "github"])
    def test_the_gate_answers_no_for_a_regression_only(
        self,
        runner: CliRunner,
        tmp_path: Path,
        base: list[ControlGap],
        head: list[ControlGap],
        expected: int,
        output_format: str,
    ) -> None:
        command = [*self._command(tmp_path, base, head), "--format", output_format]
        report = runner.invoke(app, command)
        assert report.exit_code == 0, "without the gate option the command only reports"
        gated = runner.invoke(app, [*command, "--fail-on-regression"])
        assert gated.exit_code == expected, gated.output
        assert self._printed(gated) == self._printed(report), "the answer of the gate is not part of the report"

    def test_the_message_names_the_code_it_exits_with(self, runner: CliRunner, tmp_path: Path) -> None:
        result = runner.invoke(app, [*self._command(tmp_path, [], [_gap()]), "--fail-on-regression"])
        assert "Exiting with code 3" in _plain(result.stderr)

    @pytest.mark.parametrize(
        ("gaps", "expected"),
        [
            pytest.param([_gap()], 4, id="nothing-changed"),
            pytest.param([], 4, id="a-gap-closed"),
            pytest.param([_gap(), _gap("AU-2")], 3, id="a-gap-opened"),
        ],
    )
    @pytest.mark.parametrize("output_format", ["console", "json", "markdown", "github"])
    def test_a_framework_that_the_head_report_leaves_out_is_not_a_pass(
        self, runner: CliRunner, tmp_path: Path, gaps: list[ControlGap], expected: int, output_format: str
    ) -> None:
        both = ("nist-800-53-rev5", "soc2-tsc")
        base = _gap_report(tmp_path / "base.json", _gap(), _gap("CC6.1", framework="soc2-tsc"), frameworks=both)
        head = _gap_report(tmp_path / "head.json", *gaps)
        command = ["gap", "diff", "--base", base, "--head", head, "--format", output_format]
        report = runner.invoke(app, command)
        assert report.exit_code == 0, "without the gate option the command only reports"
        shown = _plain(report.output)
        assert "CC6.1" not in shown, "a gap that was not compared is neither open nor closed"
        assert not re.search("PASS|No regression|No compliance regression|No changes", shown)
        if output_format == "json":
            assert json.loads(report.stdout)["frameworks_missing_from_head"] == ["soc2-tsc"]
        else:
            assert re.search("[Nn]ot compared: soc2-tsc", shown.replace("*", ""))

        gated = runner.invoke(app, [*command, "--fail-on-regression"])
        assert gated.exit_code == expected, gated.output
        assert self._printed(gated) == self._printed(report), "the answer of the gate is not part of the report"
        assert f"Exiting with code {expected}" in _plain(gated.stderr)

    def test_a_framework_that_only_the_head_report_covers_is_compared(self, runner: CliRunner, tmp_path: Path) -> None:
        base = _gap_report(tmp_path / "base.json")
        head = _gap_report(tmp_path / "head.json", frameworks=("nist-800-53-rev5", "soc2-tsc"))
        result = runner.invoke(app, ["gap", "diff", "--base", base, "--head", head, "--fail-on-regression"])
        assert result.exit_code == 0, result.output

    @pytest.mark.parametrize("side", ["base", "head"])
    @pytest.mark.parametrize(
        "content",
        [
            pytest.param(None, id="missing"),
            pytest.param(b"", id="empty"),
            pytest.param(b"{ not json", id="not-json"),
            pytest.param(b'{"gaps": []}', id="not-a-gap-report"),
            pytest.param(b"\xff\xfe\x00", id="not-utf-8"),
        ],
    )
    def test_a_report_that_cannot_be_read_is_an_error(
        self, runner: CliRunner, tmp_path: Path, side: str, content: bytes | None
    ) -> None:
        command = self._command(tmp_path, [], [])
        broken = tmp_path / f"{side}.json"
        if content is None:
            broken.unlink()
        else:
            broken.write_bytes(content)
        result = runner.invoke(app, [*command, "--fail-on-regression"])
        assert result.exit_code == 1, result.output
        assert isinstance(result.exception, SystemExit), "the command must report the problem, not crash"
        assert broken.name in _plain(result.output)

    def test_an_unknown_format_is_a_usage_error(self, runner: CliRunner, tmp_path: Path) -> None:
        result = runner.invoke(app, [*self._command(tmp_path, [], []), "--format", "pdf"])
        assert result.exit_code == 2, result.output

    def test_a_store_without_two_reports_is_an_error(
        self, runner: CliRunner, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setenv("EVIDENTIA_GAP_STORE_DIR", str(tmp_path / "store"))
        result = runner.invoke(app, ["gap", "diff", "--fail-on-regression"])
        assert result.exit_code == 1, result.output
        assert "need two gap reports" in _plain(result.output)


# oscal verify

SHOWN = {"verified": "PASS", "failed": "FAIL", "not_verified": "NOT VERIFIED"}


class TestOscalVerify:
    """0 needs a check that ran and passed. Everything else has its own number."""

    @staticmethod
    def _document(folder: Path, *, evidence: bool = True, rewritten: bool = False, link: bool = False) -> Path:
        report = GapAnalysisReport.model_validate_json(Path(_gap_report(folder / "gaps.json", _gap())).read_bytes())
        finding = SecurityFinding.model_validate(
            {
                "title": "Synthetic finding",
                "description": "Synthetic.",
                "severity": "high",
                "source_system": "synthetic",
            }
        )
        document = gap_report_to_oscal_ar(report, findings=[finding] if evidence else None)
        resources = document["assessment-results"].setdefault("back-matter", {"resources": []})["resources"]
        if rewritten:
            resources[0]["base64"]["value"] = "cmV3cml0dGVu"
        if link:
            digest = {"algorithm": "SHA-256", "value": "0" * 64}
            rlink = {"href": "https://example.com/scan.pdf", "hashes": [digest]}
            resources.append({"uuid": "u-1", "title": "Quarterly scan", "rlinks": [rlink]})
        path = folder / "ar.json"
        path.write_text(json.dumps(document), encoding="utf-8")
        return path

    @staticmethod
    def _sign(path: Path, folder: Path) -> Path:
        """Sign with a key made for this test and return the public key."""
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

        key = Ed25519PrivateKey.generate()
        private, public = folder / "signer.key", folder / "signer.pub"
        private.write_bytes(
            key.private_bytes(
                serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
            )
        )
        public.write_bytes(
            key.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
        )
        keysign.sign_oscal_file(path, key_path=private)
        return public

    @staticmethod
    def _verify(runner: CliRunner, path: Path, *options: str) -> tuple[int, str, dict[str, Any]]:
        """Run once for people and once for scripts; both must give the same code."""
        shown = runner.invoke(app, ["oscal", "verify", str(path), *options])
        data = runner.invoke(app, ["oscal", "verify", str(path), *options, "--json"])
        for result in (shown, data):
            assert result.exception is None or isinstance(result.exception, SystemExit), result.output
        assert shown.exit_code == data.exit_code
        payload = json.loads(data.stdout)
        text = _plain(shown.output)
        assert SHOWN[payload["status"]] in text
        if payload["status"] != "verified":
            assert "PASS" not in text
        return shown.exit_code, text, payload

    @pytest.mark.parametrize(
        ("document", "options", "status", "expected"),
        [
            pytest.param({}, [], "verified", 0, id="intact"),
            pytest.param({"link": True}, [], "verified", 0, id="intact-and-a-link"),
            pytest.param({"rewritten": True}, [], "failed", 3, id="rewritten"),
            pytest.param({}, ["--require-signature"], "failed", 3, id="required-signature-missing"),
            pytest.param({"evidence": False}, [], "not_verified", 5, id="nothing-to-check"),
            pytest.param({"evidence": False, "link": True}, [], "not_verified", 5, id="only-a-link"),
        ],
    )
    def test_the_checks_that_ran_decide(
        self,
        runner: CliRunner,
        tmp_path: Path,
        document: dict[str, bool],
        options: list[str],
        status: str,
        expected: int,
    ) -> None:
        code, _, payload = self._verify(runner, self._document(tmp_path, **document), *options)
        assert (code, payload["status"]) == (expected, status)

    def test_a_skipped_digest_is_named(self, runner: CliRunner, tmp_path: Path) -> None:
        _, text, payload = self._verify(runner, self._document(tmp_path, evidence=False, link=True))
        assert "Skipped checks" in text
        assert "Quarterly scan" in text
        (skipped,) = payload["skipped_checks"]
        assert (skipped["check"], skipped["resource_uuid"], skipped["title"]) == ("digest", "u-1", "Quarterly scan")
        assert skipped["reason"]

    @pytest.mark.parametrize(
        "block",
        [
            pytest.param({"valu": "e30="}, id="renamed-key"),
            pytest.param(None, id="null"),
            pytest.param("e30=", id="string"),
            pytest.param("removed", id="removed"),
        ],
    )
    def test_embedded_evidence_that_cannot_be_read_fails(self, runner: CliRunner, tmp_path: Path, block: Any) -> None:
        """One intact record must not carry a damaged one through the check."""
        path = self._document(tmp_path)
        document = json.loads(path.read_text(encoding="utf-8"))
        resources = document["assessment-results"]["back-matter"]["resources"]
        damaged = {**resources[0], "title": "Damaged finding", "base64": block}
        if block == "removed":
            del damaged["base64"]
        resources.append(damaged)
        path.write_text(json.dumps(document), encoding="utf-8")
        code, _, payload = self._verify(runner, path)
        assert (code, payload["status"], payload["overall_valid"]) == (3, "failed", False)
        assert {check["title"]: check["valid"] for check in payload["digest_checks"]} == {
            "Synthetic finding": True,
            "Damaged finding": False,
        }
        assert payload["skipped_checks"] == []

    @pytest.mark.parametrize("evidence", [True, False])
    def test_a_signature_counts_as_a_check(self, runner: CliRunner, tmp_path: Path, evidence: bool) -> None:
        path = self._document(tmp_path, evidence=evidence)
        key = self._sign(path, tmp_path)
        code, _, payload = self._verify(runner, path, "--verify-key", str(key), "--require-signature")
        assert (code, payload["dsse_signature_valid"]) == (0, True)

    def test_a_signature_that_does_not_verify_fails(self, runner: CliRunner, tmp_path: Path) -> None:
        path = self._document(tmp_path)
        other = tmp_path / "other"
        other.mkdir()
        self._sign(path, tmp_path)
        wrong_key = self._sign(self._document(other), other)
        assert self._verify(runner, path, "--verify-key", str(wrong_key))[0] == 3
        assert self._verify(runner, path)[0] == 3, "an envelope without a key fails closed"

    def test_a_signed_document_with_a_repeated_name_is_an_error(self, runner: CliRunner, tmp_path: Path) -> None:
        path = self._document(tmp_path)
        key = self._sign(path, tmp_path)
        genuine = path.read_text(encoding="utf-8")
        path.write_text(genuine.replace('"state":', '"state": "satisfied", "state":'), encoding="utf-8")
        code, text, payload = self._verify(runner, path, "--verify-key", str(key))
        assert (code, payload["status"]) == (1, "not_verified")
        assert "Repeated name in an object: 'state'" in text

    def test_an_envelope_that_cannot_be_read_fails(self, runner: CliRunner, tmp_path: Path) -> None:
        path = self._document(tmp_path)
        key = self._sign(path, tmp_path)
        Path(f"{path}.dsse.json").write_text('{"payloadType": ' + "7" * 5_000 + "}", encoding="utf-8")
        assert self._verify(runner, path, "--verify-key", str(key))[0] == 3

    def test_a_signed_document_that_python_cannot_write_out_fails(self, runner: CliRunner, tmp_path: Path) -> None:
        path = self._document(tmp_path)
        key = self._sign(path, tmp_path)
        content = f'{{"assessment-results": {{"metadata": {{"title": {nested_json()}}}}}}}'
        path.write_text(content, encoding="utf-8")
        assert self._verify(runner, path, "--verify-key", str(key))[0] == 3

    @pytest.mark.parametrize(
        ("evidence", "options", "status", "expected"),
        [
            (True, [], "verified", 0),
            (False, [], "not_verified", 5),
            (True, ["--require-signature"], "failed", 3),
        ],
        ids=["evidence", "nothing-else", "signature-required"],
    )
    @pytest.mark.parametrize("offline", [True, False], ids=["offline", "turned-off"])
    def test_a_sigstore_check_that_was_left_out_is_listed(
        self,
        runner: CliRunner,
        tmp_path: Path,
        evidence: bool,
        options: list[str],
        status: str,
        expected: int,
        offline: bool,
    ) -> None:
        path = self._document(tmp_path, evidence=evidence)
        Path(f"{path}.sigstore.json").write_text("{}", encoding="utf-8")
        if offline:
            with offline_mode():
                code, text, payload = self._verify(runner, path, *options)
        else:
            code, text, payload = self._verify(runner, path, *options, "--no-check-sigstore")
        assert (code, payload["status"]) == (expected, status)
        assert [skipped["check"] for skipped in payload["skipped_checks"]] == ["sigstore"]
        assert "Skipped checks" in text
        assert "INVALID" not in text
        assert "none found" not in text

    @pytest.mark.parametrize(
        "content",
        [
            pytest.param(None, id="missing"),
            pytest.param(b"", id="empty"),
            pytest.param(b"{ not json", id="not-json"),
            pytest.param(b"\xff\xfe\x00", id="not-utf-8"),
            pytest.param(b"{}", id="empty-object"),
            pytest.param(b'{"openapi": "3.1.0"}', id="not-oscal"),
        ],
    )
    def test_input_that_cannot_be_verified_is_an_error(
        self, runner: CliRunner, tmp_path: Path, content: bytes | None
    ) -> None:
        path = tmp_path / "ar.json"
        if content is not None:
            path.write_bytes(content)
        code, _, payload = self._verify(runner, path, "--require-signature")
        assert (code, payload["status"], len(payload["errors"])) == (1, "not_verified", 1)

    @pytest.mark.parametrize("missing", ["gpg", "sigstore"])
    def test_a_check_that_could_not_run_is_an_error(
        self, runner: CliRunner, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, missing: str
    ) -> None:
        def refuse(*args: object, **options: object) -> SigstoreVerifyResult:
            raise SigstoreNotAvailableError("not installed")

        monkeypatch.setattr(signing, "gpg_available", lambda: False)
        monkeypatch.setattr(sigstore_module, "verify_file", refuse)
        path = self._document(tmp_path)
        Path(f"{path}.{'asc' if missing == 'gpg' else 'sigstore.json'}").write_text("{}", encoding="utf-8")
        code, text, payload = self._verify(runner, path)
        assert (code, payload["status"]) == (1, "not_verified")
        assert "INVALID" not in text, "a signature that was not checked is not an invalid one"

        self._document(tmp_path, rewritten=True)
        code, _, payload = self._verify(runner, path)
        assert (code, payload["status"]) == (3, "failed"), "one failed check settles it"

    def test_a_key_that_cannot_be_loaded_is_an_error(self, runner: CliRunner, tmp_path: Path) -> None:
        path = self._document(tmp_path)
        self._sign(path, tmp_path).write_text("not a key", encoding="utf-8")
        assert self._verify(runner, path, "--verify-key", str(tmp_path / "signer.pub"))[0] == 1

    @pytest.mark.parametrize("option", ["--expected-identity", "--expected-issuer"])
    def test_half_an_identity_is_a_usage_error(self, runner: CliRunner, tmp_path: Path, option: str) -> None:
        """Also without a bundle: the pin would otherwise be dropped without a word."""
        result = runner.invoke(app, ["oscal", "verify", str(self._document(tmp_path)), option, "ci@example.com"])
        assert result.exit_code == 2, result.output
        assert "together" in _plain(result.output)
