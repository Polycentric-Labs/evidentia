"""Unit tests for the v0.9.6 P4 CONMON MCP tools (first-mover wrap).

Tests the 4 new tools registered on the MCP server:

- ``conmon_list_cadences`` — bundled-cadence inventory.
- ``conmon_next_due`` — per-slug next-due computation.
- ``conmon_check_state`` — state-file → overdue / due_soon / current.
- ``conmon_health`` — wrapper around v0.9.5 ``health_from_state_file``.

Tests call the public SDK tool method. The separate protocol tests
exercise connected clients and the server dispatch boundary.
"""

from __future__ import annotations

import asyncio
import re
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from evidentia_core.evidence_store import save_evidence
from evidentia_core.models.evidence import EvidenceArtifact, EvidenceType
from evidentia_core.security.paths import PathTraversalError
from evidentia_mcp.server import EvidentiaMCPServer, build_server
from mcp.server.mcpserver.exceptions import ToolError, UnexpectedToolError
from mcp.types import CallToolResult


def _invoke_tool(server: EvidentiaMCPServer, tool_name: str, **kwargs: Any) -> Any:
    """Call the public SDK method and unpack its structured result."""
    result = asyncio.run(server.call_tool(tool_name, kwargs))
    assert isinstance(result, CallToolResult)
    assert not result.is_error
    payload = result.structured_content
    assert payload is not None
    return payload["result"] if set(payload) == {"result"} else payload


@contextmanager
def _tool_failure(error_type: type[Exception], match: str | None = None) -> Iterator[None]:
    """Check the SDK error wrapper and the original library failure."""
    with pytest.raises(UnexpectedToolError) as captured:
        yield
    cause = captured.value.__cause__
    assert isinstance(cause, error_type)
    if match is not None:
        assert re.search(match, str(cause)) is not None


def _save_artifact(
    store: Path,
    collected: datetime,
    slug: str = "pci-dss-11-6-1-weekly",
    source: str = "nessus",
) -> Path:
    """Save one evidence artifact linked to ``slug`` at ``collected`` and return its file."""
    artifact = EvidenceArtifact.model_validate(
        {
            "title": f"scan {collected.date().isoformat()}",
            "evidence_type": EvidenceType.TEST_RESULT,
            "source_system": source,
            "collected_by": "test-runner@example.com",
            "collected_at": collected,
            "content": {"ok": True},
            "metadata": {"cadence_slug": slug},
        }
    )
    return save_evidence(artifact, evidence_store_dir=store)


# ── conmon_list_cadences ───────────────────────────────────────────


class TestListCadences:
    def test_returns_a_list_of_dicts(self) -> None:
        server = build_server()
        result = _invoke_tool(server, "conmon_list_cadences")
        assert isinstance(result, list)
        assert len(result) > 0
        for entry in result:
            assert isinstance(entry, dict)
            assert "slug" in entry
            assert "framework" in entry
            assert "frequency" in entry

    def test_includes_nist_ca7(self) -> None:
        server = build_server()
        result = _invoke_tool(server, "conmon_list_cadences")
        slugs = {entry["slug"] for entry in result}
        assert "nist-800-53-rev5-ca7" in slugs

    def test_framework_filter(self) -> None:
        server = build_server()
        result = _invoke_tool(
            server,
            "conmon_list_cadences",
            framework="fedramp-rev5-mod",
        )
        if result:
            for entry in result:
                assert entry["framework"] == "fedramp-rev5-mod"

    def test_unknown_framework_returns_empty(self) -> None:
        server = build_server()
        result = _invoke_tool(
            server,
            "conmon_list_cadences",
            framework="not-a-real-framework",
        )
        assert result == []


# ── conmon_next_due ────────────────────────────────────────────────


class TestNextDue:
    def test_happy_path(self) -> None:
        server = build_server()
        result = _invoke_tool(
            server,
            "conmon_next_due",
            slug="nist-800-53-rev5-ca7",
            last_completed="2026-04-01",
        )
        assert result["slug"] == "nist-800-53-rev5-ca7"
        assert result["last_completed"] == "2026-04-01"
        assert "next_due" in result
        # CA-7 monthly cadence → next_due should be after 2026-04-01.
        assert result["next_due"] > "2026-04-01"

    def test_unknown_slug_raises_value_error(self) -> None:
        server = build_server()
        with _tool_failure(ValueError, match="Unknown CONMON cadence"):
            _invoke_tool(
                server,
                "conmon_next_due",
                slug="not-a-real-slug",
                last_completed="2026-04-01",
            )

    def test_bad_date_raises_value_error(self) -> None:
        server = build_server()
        with _tool_failure(ValueError, match="ISO-8601 date"):
            _invoke_tool(
                server,
                "conmon_next_due",
                slug="nist-800-53-rev5-ca7",
                last_completed="not-a-date",
            )

    def test_a_date_without_a_next_cycle_is_refused_with_the_reason(self) -> None:
        with pytest.raises(ToolError, match="the next cycle is after the year 9999"):
            _invoke_tool(build_server(), "conmon_next_due", slug="nist-800-53-rev5-ca7", last_completed="9999-12-31")


# ── conmon_check_state ─────────────────────────────────────────────


@pytest.fixture()
def state_file(tmp_path: Path) -> Path:
    """A state-file with one overdue cadence + one current cadence."""
    p = tmp_path / "state.yaml"
    # CA-7 is monthly; 2025-01-01 → overdue under any 2026 today.
    p.write_text("nist-800-53-rev5-ca7: 2025-01-01\n", encoding="utf-8")
    return p


class TestCheckState:
    def test_returns_attention_buckets(self, state_file: Path) -> None:
        server = build_server()
        result = _invoke_tool(
            server,
            "conmon_check_state",
            state_file_path=str(state_file),
        )
        assert "overdue" in result
        assert "due_soon" in result
        assert "current" in result
        # CA-7 anchored 2025-01-01 → overdue today.
        assert len(result["overdue"]) >= 1

    def test_missing_state_file_raises(self, tmp_path: Path) -> None:
        server = build_server()
        with _tool_failure(FileNotFoundError):
            _invoke_tool(
                server,
                "conmon_check_state",
                state_file_path=str(tmp_path / "does-not-exist.yaml"),
            )

    def test_invalid_yaml_raises_value_error(self, tmp_path: Path) -> None:
        bad = tmp_path / "bad.yaml"
        bad.write_text("not: valid: yaml\n", encoding="utf-8")
        server = build_server()
        with _tool_failure(ValueError):
            _invoke_tool(
                server,
                "conmon_check_state",
                state_file_path=str(bad),
            )

    def test_top_level_list_raises(self, tmp_path: Path) -> None:
        bad = tmp_path / "list.yaml"
        bad.write_text("- entry-1\n- entry-2\n", encoding="utf-8")
        server = build_server()
        with _tool_failure(ValueError, match="mapping"):
            _invoke_tool(
                server,
                "conmon_check_state",
                state_file_path=str(bad),
            )

    def test_unknown_slug_skipped(self, tmp_path: Path) -> None:
        state = tmp_path / "state.yaml"
        state.write_text(
            "not-a-real-cadence: 2026-04-01\nnist-800-53-rev5-ca7: 2026-04-01\n",
            encoding="utf-8",
        )
        server = build_server()
        result = _invoke_tool(
            server,
            "conmon_check_state",
            state_file_path=str(state),
        )
        # An unknown slug is in no bucket, and the answer names it; CA-7 surfaces in one bucket.
        all_slugs = (
            {e["slug"] for e in result["overdue"]}
            | {e["slug"] for e in result["due_soon"]}
            | {e["slug"] for e in result["current"]}
        )
        assert "nist-800-53-rev5-ca7" in all_slugs
        assert "not-a-real-cadence" not in all_slugs
        assert result["unknown_slugs"] == ["not-a-real-cadence"]
        assert result["left_out_slugs"] == []

    def test_a_cadence_without_a_usable_date_is_named(self, tmp_path: Path) -> None:
        state = tmp_path / "state.yaml"
        state.write_text(
            "schema_version: 1\n"
            "pci-dss-11-6-1-weekly: last tuesday\n"
            "fedramp-conmon-poam:\n"
            "2026: 2026-04-01\n"
            "nist-800-53-rev5-ca7: 2025-01-01T09:30:00Z\n",
            encoding="utf-8",
        )
        result = _invoke_tool(build_server(), "conmon_check_state", state_file_path=str(state))
        assert result["left_out_slugs"] == ["pci-dss-11-6-1-weekly", "fedramp-conmon-poam"]
        # The number of the file format is not a cadence.
        assert result["unknown_slugs"] == ["2026"]
        # A time after the date is no reason to leave a cadence out: `conmon check` reads it too.
        assert [entry["slug"] for entry in result["overdue"]] == ["nist-800-53-rev5-ca7"]
        assert result["due_soon"] == result["current"] == []

    @pytest.mark.parametrize("date", ["2026-02-30", "2026-13-01", "2026-02-28 25:00:00", "!!timestamp soon"])
    def test_a_date_that_does_not_exist_leaves_out_its_own_cadence_only(self, tmp_path: Path, date: str) -> None:
        """Without quotes, YAML takes it for a date and refuses the whole file."""
        state = tmp_path / "state.yaml"
        state.write_text(f"pci-dss-11-6-1-weekly: {date}\nnist-800-53-rev5-ca7: 2025-01-01\n", encoding="utf-8")
        result = _invoke_tool(build_server(), "conmon_check_state", state_file_path=str(state))
        assert result["left_out_slugs"] == ["pci-dss-11-6-1-weekly"] and result["unknown_slugs"] == []
        assert [entry["slug"] for entry in result["overdue"]] == ["nist-800-53-rev5-ca7"]

    @pytest.mark.parametrize("value", ["!!bool maybe", '!!int ""'])
    def test_a_value_that_does_not_fit_its_yaml_type_names_the_file_and_the_line(
        self, tmp_path: Path, value: str
    ) -> None:
        state = tmp_path / "state.yaml"
        state.write_text(f"nist-800-53-rev5-ca7: 2025-01-01\npci-dss-11-6-1-weekly: {value}\n", encoding="utf-8")
        with _tool_failure(ValueError, match=r"(?s)Could not parse state file .*state\.yaml: .*line 2, column 24"):
            _invoke_tool(build_server(), "conmon_check_state", state_file_path=str(state))

    @pytest.mark.parametrize("slug", ["pci-dss-11-6-1-weekly", "fedramp-conmon-poam"])
    def test_a_date_without_a_next_cycle_leaves_out_its_own_cadence_only(self, tmp_path: Path, slug: str) -> None:
        """A weekly cadence adds days and a monthly one adds months. Both pass the year 9999."""
        state = tmp_path / "state.yaml"
        state.write_text(f"{slug}: 9999-12-31\nnist-800-53-rev5-ca7: 2025-01-01\n", encoding="utf-8")
        result = _invoke_tool(build_server(), "conmon_check_state", state_file_path=str(state))
        assert result["left_out_slugs"] == [slug] and result["unknown_slugs"] == []
        assert [entry["slug"] for entry in result["overdue"]] == ["nist-800-53-rev5-ca7"]
        assert result["due_soon"] == result["current"] == []

    def test_a_complete_check_leaves_nothing_out(self, state_file: Path) -> None:
        result = _invoke_tool(build_server(), "conmon_check_state", state_file_path=str(state_file))
        assert result["unknown_slugs"] == result["left_out_slugs"] == []

    def test_window_days_respected(self, state_file: Path) -> None:
        server = build_server()
        # Far-future window should bucket the entry as overdue (it
        # is); just confirm no crash.
        result = _invoke_tool(
            server,
            "conmon_check_state",
            state_file_path=str(state_file),
            window_days=365,
        )
        assert result["window_days"] == 365


# ── conmon_health ──────────────────────────────────────────────────


class TestHealth:
    def test_returns_dict_report(self, state_file: Path) -> None:
        server = build_server()
        result = _invoke_tool(
            server,
            "conmon_health",
            state_file_path=str(state_file),
        )
        assert isinstance(result, dict)
        # Health report ships a posture summary; just confirm shape.

    def test_missing_state_file_raises(self, tmp_path: Path) -> None:
        server = build_server()
        with _tool_failure(FileNotFoundError):
            _invoke_tool(
                server,
                "conmon_health",
                state_file_path=str(tmp_path / "missing.yaml"),
            )

    @pytest.mark.parametrize(
        ("value", "reason"),
        [
            ("9999-12-31", r"state\.yaml: .*the next cycle is after the year 9999"),
            ("2025-02-30", r"state\.yaml: .*expected ISO-8601 date"),
        ],
    )
    def test_a_state_file_that_cannot_be_reported_on_is_refused_with_the_reason(
        self, tmp_path: Path, value: str, reason: str
    ) -> None:
        state = tmp_path / "state.yaml"
        state.write_text(f"nist-800-53-rev5-ca7: {value}\n", encoding="utf-8")
        with pytest.raises(ToolError, match=reason) as refusal:
            _invoke_tool(build_server(), "conmon_health", state_file_path=str(state))
        # UnexpectedToolError is a ToolError too, and the client learns nothing from it.
        assert not isinstance(refusal.value, UnexpectedToolError)
        assert str(tmp_path) not in str(refusal.value)


# ── conmon_series (v0.13, V13-01) ───────────────────────────────────


class TestSeries:
    """``conmon_series``: the cadence evidence series MCP tool."""

    def test_continuous_series_happy_path(self, tmp_path: Path) -> None:
        store = tmp_path / "store"
        start = datetime(2026, 6, 1, 9, tzinfo=UTC)
        for i in range(3):
            _save_artifact(store, start + timedelta(days=7 * i))

        server = build_server()
        result = _invoke_tool(
            server,
            "conmon_series",
            slug="pci-dss-11-6-1-weekly",
            evidence_store_dir=str(store),
            since="2026-06-01",
            until="2026-06-15",
        )
        assert result["series"]["slug"] == "pci-dss-11-6-1-weekly"
        assert result["series"]["verdict"] == "continuous"
        assert len(result["series"]["observations"]) == 3
        assert "evidence of cadence" in result["description"]

    def test_gapped_series(self, tmp_path: Path) -> None:
        store = tmp_path / "store"
        start = datetime(2026, 6, 1, 9, tzinfo=UTC)
        for offset in (0, 7, 21):  # day 14 missing -> one gap
            _save_artifact(store, start + timedelta(days=offset))

        server = build_server()
        result = _invoke_tool(
            server,
            "conmon_series",
            slug="pci-dss-11-6-1-weekly",
            evidence_store_dir=str(store),
            since="2026-06-01",
            until="2026-06-22",
        )
        assert result["series"]["verdict"] == "gapped"
        assert len(result["series"]["gaps"]) == 1

    @pytest.mark.parametrize("damaged", [False, True])
    def test_evidence_that_could_not_be_read_is_named(self, tmp_path: Path, damaged: bool) -> None:
        store = tmp_path / "store"
        start = datetime(2026, 6, 1, 9, tzinfo=UTC)
        records = [_save_artifact(store, start + timedelta(days=offset)) for offset in (0, 3, 7, 14)]
        if damaged:
            records[1].write_text("{", encoding="utf-8")
        result = _invoke_tool(
            build_server(),
            "conmon_series",
            slug="pci-dss-11-6-1-weekly",
            evidence_store_dir=str(store),
            since="2026-06-01",
            until="2026-06-15",
        )
        assert result["series"]["verdict"] == "continuous"
        assert result["unreadable_records"] == int(damaged)
        assert result["unreadable_files"] == ([f"{records[1].parent.name}/v1.json"] if damaged else [])
        assert ("could not be read" in result["description"]) is damaged

    def test_default_window_used_when_dates_omitted(self, tmp_path: Path) -> None:
        """No store contents + no explicit dates -> a valid (insufficient) result."""
        store = tmp_path / "store"
        server = build_server()
        result = _invoke_tool(
            server,
            "conmon_series",
            slug="nist-800-53-rev5-ca7",
            evidence_store_dir=str(store),
        )
        assert result["series"]["verdict"] == "insufficient"

    def test_the_window_follows_the_cadence_unless_one_is_given(self, tmp_path: Path) -> None:
        store = tmp_path / "store"
        now = datetime.now(tz=UTC)
        for days in (30, 390, 1000, 1360):
            _save_artifact(store, now - timedelta(days=days), slug="fedramp-conmon-annual")

        def ask(**arguments: Any) -> Any:
            return _invoke_tool(
                build_server(),
                "conmon_series",
                slug="fedramp-conmon-annual",
                evidence_store_dir=str(store),
                **arguments,
            )

        result = ask()
        assert (result["series"]["verdict"], result["series"]["window_basis"]) == ("continuous", "cadence")
        assert "derived from the cadence" in result["description"]
        result = ask(lookback_days=365)
        assert (result["series"]["verdict"], result["series"]["window_basis"]) == ("insufficient", "lookback_days")

        # An end date alone asks about the time before it.
        until = now.date() - timedelta(days=980)
        series = ask(until=until.isoformat())["series"]
        assert (series["verdict"], series["window_basis"]) == ("continuous", "cadence")
        assert series["window_start"][:10] == (until - timedelta(days=743)).isoformat()

    def test_unknown_slug_raises_value_error(self, tmp_path: Path) -> None:
        server = build_server()
        with _tool_failure(ValueError, match="Unknown CONMON cadence"):
            _invoke_tool(
                server,
                "conmon_series",
                slug="not-a-real-slug",
                evidence_store_dir=str(tmp_path),
            )

    def test_bad_date_raises_value_error(self, tmp_path: Path) -> None:
        server = build_server()
        with _tool_failure(ValueError, match="ISO-8601"):
            _invoke_tool(
                server,
                "conmon_series",
                slug="nist-800-53-rev5-ca7",
                evidence_store_dir=str(tmp_path),
                since="not-a-date",
            )

    def test_until_before_since_raises_value_error(self, tmp_path: Path) -> None:
        server = build_server()
        with _tool_failure(ValueError, match="before"):
            _invoke_tool(
                server,
                "conmon_series",
                slug="nist-800-53-rev5-ca7",
                evidence_store_dir=str(tmp_path),
                since="2026-06-15",
                until="2026-06-01",
            )

    def test_allow_root_rejects_path_outside_root(self, tmp_path: Path) -> None:
        safe_root = tmp_path / "safe"
        safe_root.mkdir()
        outside = tmp_path / "outside-store"
        outside.mkdir()

        server = build_server(allow_root=safe_root)
        with _tool_failure(PathTraversalError):
            _invoke_tool(
                server,
                "conmon_series",
                slug="nist-800-53-rev5-ca7",
                evidence_store_dir=str(outside),
            )

    def test_allow_root_accepts_path_inside_root(self, tmp_path: Path) -> None:
        safe_root = tmp_path / "safe"
        safe_root.mkdir()
        store = safe_root / "store"

        server = build_server(allow_root=safe_root)
        result = _invoke_tool(
            server,
            "conmon_series",
            slug="nist-800-53-rev5-ca7",
            evidence_store_dir=str(store),
            since="2026-06-01",
            until="2026-06-15",
        )
        assert result["series"]["verdict"] == "insufficient"

    def test_no_allow_root_accepts_any_path(self, tmp_path: Path) -> None:
        store = tmp_path / "store"
        server = build_server(allow_root=None)
        result = _invoke_tool(
            server,
            "conmon_series",
            slug="nist-800-53-rev5-ca7",
            evidence_store_dir=str(store),
            since="2026-06-01",
            until="2026-06-15",
        )
        assert result["series"]["verdict"] == "insufficient"


# ── tool registration ──────────────────────────────────────────────


class TestToolRegistration:
    def test_all_four_conmon_tools_registered(self) -> None:
        server = build_server()
        registered = {tool.name for tool in asyncio.run(server.list_tools())}
        expected = {
            "conmon_list_cadences",
            "conmon_next_due",
            "conmon_check_state",
            "conmon_health",
            "conmon_series",
        }
        assert expected.issubset(registered), f"Missing CONMON MCP tools: {expected - registered}"

    def test_each_conmon_tool_has_description(self) -> None:
        server = build_server()
        for tool_name in (
            "conmon_list_cadences",
            "conmon_next_due",
            "conmon_check_state",
            "conmon_health",
            "conmon_series",
        ):
            tools = {tool.name: tool for tool in asyncio.run(server.list_tools())}
            tool = tools[tool_name]
            assert tool.description, (
                f"CONMON tool {tool_name!r} has no description; "
                "operators using MCP tool-picker UIs need the "
                "docstring populated."
            )
