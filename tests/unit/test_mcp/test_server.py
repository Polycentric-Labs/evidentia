"""Unit + integration tests for evidentia-mcp (v0.8.0 P0.3).

Three test classes mirroring the three layers of the MCP package:

1. :class:`TestServerBuild` — server construction + tool
   registration (smoke-level; doesn't speak MCP protocol).
2. :class:`TestToolBehavior` — invoke each tool's underlying
   public SDK method and validate its structured result and
   underlying library failures. This is "library-level"
   testing — fast, deterministic, no subprocess.
3. :class:`TestCLI` — Typer CliRunner-driven tests of
   ``evidentia mcp doctor``. The ``serve`` verb is excluded
   (it blocks on stdin); operators validate it via the doctor
   command + an MCP client.
"""

from __future__ import annotations

import asyncio
import json
import re
import sys
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Any

import pytest
from evidentia_core.gap_analyzer.analyzer import GapAnalyzer
from evidentia_core.gap_analyzer.inventory import load_inventory
from evidentia_core.models.control import (
    ControlImplementation,
    ControlInventory,
    ControlStatus,
)
from evidentia_core.security.paths import PathTraversalError
from evidentia_mcp.cli import app as mcp_cli_app
from evidentia_mcp.server import EvidentiaMCPServer, build_server
from mcp.server.mcpserver.exceptions import ToolError, UnexpectedToolError
from mcp.types import CallToolResult
from typer.testing import CliRunner

# ── Test fixtures ──────────────────────────────────────────────────


@pytest.fixture
def tiny_inventory(tmp_path: Path) -> Path:
    """Write a minimal control inventory to disk + return the path."""
    inv = ControlInventory(
        organization="Test Org",
        system_name="test-system",
        controls=[
            ControlImplementation(
                id="AC-2",
                title="Account Management",
                description="Manage information system accounts.",
                status=ControlStatus.IMPLEMENTED,
                frameworks=["nist-800-53-rev5-moderate"],
            ),
            ControlImplementation(
                id="AC-3",
                title="Access Enforcement",
                description="Enforce approved authorizations.",
                status=ControlStatus.PLANNED,
                frameworks=["nist-800-53-rev5-moderate"],
            ),
        ],
    )
    path = tmp_path / "inventory.json"
    path.write_text(inv.model_dump_json(indent=2), encoding="utf-8")
    return path


@pytest.fixture
def tiny_report_paths(tiny_inventory: Path, tmp_path: Path) -> tuple[Path, Path]:
    """Generate two GapAnalysisReport JSON files for diff testing."""
    inventory = load_inventory(tiny_inventory)
    analyzer = GapAnalyzer()
    base_report = analyzer.analyze(
        inventory=inventory,
        frameworks=["nist-800-53-rev5-moderate"],
        show_efficiency=False,
    )
    head_report = analyzer.analyze(
        inventory=inventory,
        frameworks=["nist-800-53-rev5-moderate"],
        show_efficiency=False,
    )
    base_path = tmp_path / "base-report.json"
    head_path = tmp_path / "head-report.json"
    base_path.write_text(base_report.model_dump_json(indent=2), encoding="utf-8")
    head_path.write_text(head_report.model_dump_json(indent=2), encoding="utf-8")
    return base_path, head_path


# ── 1. Server build ────────────────────────────────────────────────


class TestServerBuild:
    def test_build_server_returns_mcp_server_instance(self) -> None:
        from mcp.server.mcpserver import MCPServer

        server = build_server()
        assert isinstance(server, MCPServer)
        assert isinstance(server, EvidentiaMCPServer)

    def test_server_name_is_evidentia(self) -> None:
        server = build_server()
        assert server.name == "evidentia"

    def test_four_core_tools_registered(self) -> None:
        # v0.8.1 F-V08-CR-4: use public list_tools() async API
        # rather than _tool_manager._tools private access.
        server = build_server()
        tools = asyncio.run(server.list_tools())
        registered = {t.name for t in tools}
        assert {
            "list_frameworks",
            "get_control",
            "gap_analyze",
            "gap_diff",
        } <= registered

    def test_verify_signed_artifact_tool_registered(self) -> None:
        """v0.10.4 B3 — verify_signed_artifact is the 13th MCP tool
        (12 from v0.10.2 + this one). Surfaces the supply-chain
        verification moat to AI clients."""
        server = build_server()
        tools = asyncio.run(server.list_tools())
        names = {t.name for t in tools}
        assert "verify_signed_artifact" in names
        # Description is the docstring's first paragraph; assert it
        # mentions both signature kinds the wrapper handles.
        tool = next(t for t in tools if t.name == "verify_signed_artifact")
        assert tool.description is not None
        assert "OSCAL" in tool.description

    def test_each_tool_has_a_description(self) -> None:
        """The SDK renders the docstring as the MCP tool description."""
        # v0.8.1 F-V08-CR-4: public list_tools() API.
        server = build_server()
        tools = asyncio.run(server.list_tools())
        for tool in tools:
            assert tool.description, (
                f"Tool {tool.name!r} is missing a description; the SDK needs the function docstring populated."
            )


# ── 2. Tool behavior ───────────────────────────────────────────────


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


class TestListFrameworks:
    def test_returns_a_list_of_dicts(self) -> None:
        server = build_server()
        result = _invoke_tool(server, "list_frameworks")
        assert isinstance(result, list)
        assert len(result) > 0
        for entry in result:
            assert isinstance(entry, dict)
            for required_key in (
                "id",
                "name",
                "tier",
                "category",
            ):
                assert required_key in entry, f"framework metadata missing key {required_key!r}: {entry}"

    def test_includes_nist_800_53_rev5(self) -> None:
        server = build_server()
        result = _invoke_tool(server, "list_frameworks")
        ids = {entry["id"] for entry in result}
        # nist-800-53-rev5-moderate ships in the bundled catalogs;
        # if this fails, the catalog registry has regressed.
        assert any(fid.startswith("nist-800-53-rev5") for fid in ids)


class TestGetControl:
    def test_returns_known_control(self) -> None:
        server = build_server()
        result = _invoke_tool(
            server,
            "get_control",
            framework_id="nist-800-53-rev5-moderate",
            control_id="AC-1",
        )
        assert isinstance(result, dict)
        assert result["id"] == "AC-1"
        assert "title" in result

    def test_unknown_control_raises_valueerror(self) -> None:
        server = build_server()
        with _tool_failure(ValueError, match="not found"):
            _invoke_tool(
                server,
                "get_control",
                framework_id="nist-800-53-rev5-moderate",
                control_id="ZZ-99999",
            )


class TestGapAnalyze:
    def test_runs_analysis_against_tiny_inventory(self, tiny_inventory: Path) -> None:
        server = build_server()
        result = _invoke_tool(
            server,
            "gap_analyze",
            inventory_path=str(tiny_inventory),
            frameworks=["nist-800-53-rev5-moderate"],
        )
        assert isinstance(result, dict)
        # GapAnalysisReport always carries gaps + frameworks_analyzed fields.
        assert "gaps" in result
        assert "frameworks_analyzed" in result

    @pytest.mark.parametrize("tool", ["gap_analyze", "gap_analyze_sarif"])
    @pytest.mark.parametrize("name", ["does-not-exist.json", "no-such-folder/does-not-exist.json"])
    def test_a_missing_inventory_is_explained_to_the_client(self, tmp_path: Path, tool: str, name: str) -> None:
        with pytest.raises(ToolError) as caught:
            _invoke_tool(build_server(), tool, inventory_path=str(tmp_path / name), frameworks=["soc2-tsc"])
        assert not isinstance(caught.value, UnexpectedToolError)
        assert str(caught.value) == (
            f"Error executing tool {tool}: Cannot read the inventory does-not-exist.json: there is no such file"
        )
        assert isinstance(caught.value.__cause__, ToolError)
        assert isinstance(caught.value.__cause__.__cause__, FileNotFoundError)

    @pytest.mark.parametrize("tool", ["gap_analyze", "gap_analyze_sarif"])
    @pytest.mark.parametrize(
        ("frameworks", "message"),
        [
            (
                ["soc2-tsc", "eu-gdpr"],
                "Framework 'eu-gdpr' is an obligation catalog. A gap analysis compares controls only, so leave this "
                "framework out and choose one whose category is 'control'.",
            ),
            (["nope"], "Unknown framework 'nope'. Available: "),
            ([], "Name at least one framework."),
        ],
        ids=["obligation catalog", "unknown", "none"],
    )
    def test_a_framework_that_cannot_be_used_is_explained_to_the_client(
        self, tiny_inventory: Path, tool: str, frameworks: list[str], message: str
    ) -> None:
        # The SDK passes on the text of a ToolError only. Any other exception
        # reaches the client as "Error executing tool".
        with pytest.raises(ToolError) as caught:
            _invoke_tool(build_server(), tool, inventory_path=str(tiny_inventory), frameworks=frameworks)
        assert not isinstance(caught.value, UnexpectedToolError)
        assert str(caught.value).startswith(f"Error executing tool {tool}: {message}")

    @pytest.mark.parametrize("tool", ["gap_analyze", "gap_analyze_sarif"])
    @pytest.mark.parametrize(
        ("name", "content", "reason"),
        [
            (
                "inventory.yaml",
                b"organization: Example",
                "Invalid Evidentia YAML: expected a mapping with 'controls' key",
            ),
            (
                "inventory.yaml",
                b"controls: [",
                "line 1, column 12: expected the node content, but found '<stream end>'",
            ),
            (
                "inventory.yaml",
                b"organization: E^controls:^- {id: AC-2, tags: private words}",
                "tags: Input should be a valid list",
            ),
            (
                "inventory.yaml",
                b"organization: E^controls:^- {id: !!bool private words}",
                "line 3, column 8: this value is not a valid bool",
            ),
            (
                "inventory.yaml",
                b"organization: E^controls:^- {id: !!timestamp private words}",
                "line 3, column 8: this value is not a valid timestamp",
            ),
            (
                "inventory.yaml",
                b"organization: E^controls:^- {id: !!int private words}",
                "line 3, column 8: this value is not a valid int",
            ),
            ("inventory.yaml", b'controls:^- {id: !!int ""}', "line 2, column 8: this value is not a valid int"),
            ("inventory.json", b"{", "Expecting property name enclosed in double quotes: line 1 column 2 (char 1)"),
            ("inventory.csv", b"a,b^1,2", "CSV must have a control ID column. "),
            ("inventory.yaml", bytes([255, 254]), "it is not UTF-8 text"),
            ("inventory.txt", b"", "Unsupported file extension '.txt'. Supported: .yaml, .yml, .json, .csv"),
        ],
    )
    def test_an_inventory_that_cannot_be_read_is_explained_to_the_client(
        self, tmp_path: Path, tool: str, name: str, content: bytes, reason: str
    ) -> None:
        path = tmp_path / name
        path.write_bytes(content.replace(b"^", bytes([10])))
        with pytest.raises(ToolError) as caught:
            _invoke_tool(build_server(), tool, inventory_path=str(path), frameworks=["soc2-tsc"])
        assert not isinstance(caught.value, UnexpectedToolError)
        assert str(caught.value).startswith(f"Error executing tool {tool}: Cannot read the inventory {name}: {reason}")
        assert "private words" not in str(caught.value) and str(tmp_path) not in str(caught.value)

    @pytest.mark.parametrize("tool", ["gap_analyze", "gap_analyze_sarif"])
    def test_an_inventory_that_the_system_refuses_is_explained_to_the_client(self, tmp_path: Path, tool: str) -> None:
        folder = tmp_path / "folder.yaml"
        folder.mkdir()
        with pytest.raises(ToolError) as caught:
            _invoke_tool(build_server(), tool, inventory_path=str(folder), frameworks=["soc2-tsc"])
        assert not isinstance(caught.value, UnexpectedToolError)
        assert "Cannot read the inventory folder.yaml: " in str(caught.value) and str(tmp_path) not in str(caught.value)

    @pytest.mark.parametrize("tool", ["gap_analyze", "gap_analyze_sarif"])
    def test_a_bug_in_the_loader_is_not_shown_to_the_client(
        self, tiny_inventory: Path, monkeypatch: pytest.MonkeyPatch, tool: str
    ) -> None:
        def broken(path: Path) -> None:
            raise KeyError("a bug")

        monkeypatch.setattr("evidentia_mcp.server.load_inventory", broken)
        with _tool_failure(KeyError, match="a bug"):
            _invoke_tool(build_server(), tool, inventory_path=str(tiny_inventory), frameworks=["soc2-tsc"])

    @pytest.mark.parametrize("tool", ["gap_analyze", "gap_analyze_sarif"])
    def test_a_catalog_of_the_wrong_shape_is_explained_to_the_client(
        self, tiny_inventory: Path, tmp_path: Path, tool: str
    ) -> None:
        folder = tmp_path / "catalogs"
        entry = "{id: mine, name: Mine, version: '1', tier: D, category: control, path: mine.json}"
        (folder / "frameworks.yaml").write_text(f"version: 1\nframeworks:\n- {entry}\n", encoding="utf-8")
        (folder / "mine.json").write_text("{}", encoding="utf-8")
        with pytest.raises(ToolError) as caught:
            _invoke_tool(build_server(), tool, inventory_path=str(tiny_inventory), frameworks=["mine"])
        assert not isinstance(caught.value, UnexpectedToolError)
        assert str(caught.value).startswith(f"Error executing tool {tool}: Framework 'mine' cannot be loaded: ")

    @pytest.mark.parametrize("tool", ["gap_analyze", "gap_analyze_sarif"])
    def test_a_bug_in_the_analysis_is_not_shown_to_the_client(
        self, tiny_inventory: Path, monkeypatch: pytest.MonkeyPatch, tool: str
    ) -> None:
        def broken(*args: object) -> float:
            raise ValueError("a bug")

        monkeypatch.setattr(GapAnalyzer, "_compute_priority", broken)
        with _tool_failure(ValueError, match=r"^a bug$"):
            _invoke_tool(build_server(), tool, inventory_path=str(tiny_inventory), frameworks=["soc2-tsc"])


class TestGapDiff:
    def test_diff_two_reports_returns_dict(self, tiny_report_paths: tuple[Path, Path]) -> None:
        base_path, head_path = tiny_report_paths
        server = build_server()
        result = _invoke_tool(
            server,
            "gap_diff",
            base_report_path=str(base_path),
            head_report_path=str(head_path),
        )
        assert isinstance(result, dict)
        # GapDiff always carries summary + entries fields.
        assert "summary" in result or "entries" in result

    def test_missing_base_raises_filenotfound(
        self,
        tmp_path: Path,
        tiny_report_paths: tuple[Path, Path],
    ) -> None:
        _base, head_path = tiny_report_paths
        server = build_server()
        with _tool_failure(FileNotFoundError, match="Base report"):
            _invoke_tool(
                server,
                "gap_diff",
                base_report_path=str(tmp_path / "nonexistent.json"),
                head_report_path=str(head_path),
            )

    def test_unparseable_report_raises_valueerror(
        self,
        tmp_path: Path,
        tiny_report_paths: tuple[Path, Path],
    ) -> None:
        _base, head_path = tiny_report_paths
        broken = tmp_path / "broken.json"
        broken.write_text(json.dumps({"not": "a-report"}), encoding="utf-8")
        server = build_server()
        with _tool_failure(ValueError, match="cannot be parsed"):
            _invoke_tool(
                server,
                "gap_diff",
                base_report_path=str(broken),
                head_report_path=str(head_path),
            )


class TestVerifySignedArtifact:
    """v0.10.9 F-V109-1/2: identity pinning + flagless-warning surfaces."""

    def test_single_flag_identity_raises_valueerror(self, tmp_path: Path) -> None:
        """Exactly one expected_sigstore_* arg → a clean ValueError
        tool error (the schema can't express both-or-neither), not a
        stack trace from deep inside the verifier."""
        ar_path = tmp_path / "audit.oscal-ar.json"
        ar_path.write_text("{}", encoding="utf-8")
        server = build_server()
        with _tool_failure(ValueError, match="provided together"):
            _invoke_tool(
                server,
                "verify_signed_artifact",
                ar_path=str(ar_path),
                expected_sigstore_identity="ci@example.com",
            )

    def test_single_flag_issuer_raises_valueerror(self, tmp_path: Path) -> None:
        """F-V109-1, other order: a lone issuer is rejected too."""
        ar_path = tmp_path / "audit.oscal-ar.json"
        ar_path.write_text("{}", encoding="utf-8")
        server = build_server()
        with _tool_failure(ValueError, match="provided together"):
            _invoke_tool(
                server,
                "verify_signed_artifact",
                ar_path=str(ar_path),
                expected_sigstore_issuer=("https://token.actions.githubusercontent.com"),
            )

    def test_flagless_verify_surfaces_any_signer_warning(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        """F-V109-2 mirror: flagless verification carries the
        UnsafeNoOp any-signer warning in the result payload's
        ``warnings`` list (MCP has no stderr)."""
        from unittest.mock import MagicMock

        from evidentia_core.oscal import sigstore as sigstore_mod
        from evidentia_core.oscal.sigstore import SigstoreVerifyResult

        ar_path = tmp_path / "audit.oscal-ar.json"
        ar_path.write_text('{"assessment-results": {"uuid": "u1"}}', encoding="utf-8")
        bundle = ar_path.with_suffix(ar_path.suffix + ".sigstore.json")
        bundle.write_text('{"fake": "bundle"}', encoding="utf-8")
        monkeypatch.setattr(
            sigstore_mod,
            "verify_file",
            MagicMock(return_value=SigstoreVerifyResult(valid=True)),
        )

        server = build_server()
        result = _invoke_tool(server, "verify_signed_artifact", ar_path=str(ar_path))
        assert result["sigstore_signature_valid"] is True
        assert any("UnsafeNoOp" in w for w in result["warnings"])

    def test_the_report_says_whether_the_evidence_is_complete(
        self, tiny_report_paths: tuple[Path, Path], tmp_path: Path
    ) -> None:
        from evidentia_core.models.common import Severity
        from evidentia_core.models.finding import SecurityFinding
        from evidentia_core.models.gap import GapAnalysisReport
        from evidentia_core.oscal.exporter import gap_report_to_oscal_ar

        finding = SecurityFinding(title="t", description="d", severity=Severity.HIGH, source_system="okta")
        ar_path = tmp_path / "audit.oscal-ar.json"
        report = GapAnalysisReport.model_validate_json(tiny_report_paths[0].read_bytes())
        ar_path.write_text(json.dumps(gap_report_to_oscal_ar(report, findings=[finding])), encoding="utf-8")

        result = _invoke_tool(build_server(), "verify_signed_artifact", ar_path=str(ar_path), require_signature=False)

        assert result["overall_valid"] is True
        assert result["collection_completeness"]["value"] == "not-recorded"
        assert result["collection_completeness"]["problems"] == []


# ── 2.5 v0.8.2 F-V81-S1 path-input gating ─────────────────────────


class TestGapAnalyzePathGating:
    """v0.8.2 F-V81-S1: file-path input gating via --allow-root.

    Mirrors the existing path-traversal patterns in
    ``tests/unit/test_security_paths.py`` to enforce the same
    rejections at the MCP tool boundary.
    """

    def test_allow_root_none_preserves_v081_behavior(self, tiny_inventory: Path) -> None:
        """No --allow-root → file-path tools accept any readable path
        (backward-compat with v0.8.1 stdio default)."""
        server = build_server(allow_root=None)
        # tiny_inventory lives in pytest's tmp_path; with allow_root=None
        # the gating short-circuits and the call succeeds as before.
        result = _invoke_tool(
            server,
            "gap_analyze",
            inventory_path=str(tiny_inventory),
            frameworks=["nist-800-53-rev5-moderate"],
        )
        assert isinstance(result, dict)
        assert "gaps" in result

    def test_allow_root_accepts_inside(self, tiny_inventory: Path, tmp_path: Path) -> None:
        """Inventory path inside --allow-root → call succeeds."""
        # tiny_inventory is created under tmp_path; bind allow_root to tmp_path.
        server = build_server(allow_root=tmp_path)
        result = _invoke_tool(
            server,
            "gap_analyze",
            inventory_path=str(tiny_inventory),
            frameworks=["nist-800-53-rev5-moderate"],
        )
        assert isinstance(result, dict)
        assert "gaps" in result

    def test_allow_root_rejects_dotdot_traversal(self, tmp_path: Path) -> None:
        """``..`` segments escaping --allow-root → PathTraversalError."""
        safe_root = tmp_path / "store"
        safe_root.mkdir()
        sibling = tmp_path / "outside.json"
        sibling.write_text("{}", encoding="utf-8")
        candidate = safe_root / ".." / "outside.json"

        server = build_server(allow_root=safe_root)
        # PathTraversalError is a ValueError subclass; assert the
        # specific subclass to lock in the contract.
        with _tool_failure(PathTraversalError):
            _invoke_tool(
                server,
                "gap_analyze",
                inventory_path=str(candidate),
                frameworks=["nist-800-53-rev5-moderate"],
            )

    @pytest.mark.parametrize("tool", ["gap_analyze", "gap_analyze_sarif"])
    def test_allow_root_does_not_tell_whether_a_file_outside_exists(self, tmp_path: Path, tool: str) -> None:
        safe_root = tmp_path / "store"
        safe_root.mkdir()
        (tmp_path / "there.json").write_text("{}", encoding="utf-8")
        answers = set()
        for name in ("there.json", "not-there.json"):
            with pytest.raises(UnexpectedToolError) as caught:
                _invoke_tool(
                    build_server(allow_root=safe_root),
                    tool,
                    inventory_path=str(tmp_path / name),
                    frameworks=["soc2-tsc"],
                )
            assert isinstance(caught.value.__cause__, PathTraversalError)
            answers.add(str(caught.value))
        assert answers == {f"Error executing tool {tool}"}

    def test_allow_root_rejects_absolute_outside(self, tmp_path: Path) -> None:
        """Absolute path outside --allow-root → PathTraversalError."""
        safe_root = tmp_path / "store"
        safe_root.mkdir()
        elsewhere = tmp_path / "elsewhere.json"
        elsewhere.write_text("{}", encoding="utf-8")

        server = build_server(allow_root=safe_root)
        with _tool_failure(PathTraversalError):
            _invoke_tool(
                server,
                "gap_analyze",
                inventory_path=str(elsewhere),
                frameworks=["nist-800-53-rev5-moderate"],
            )

    @pytest.mark.skipif(
        sys.platform == "win32",
        reason="symlink creation requires elevated privileges on Windows",
    )
    def test_allow_root_rejects_symlink_escape(self, tmp_path: Path) -> None:
        """Symlink inside --allow-root pointing outside → rejected."""
        import os

        safe_root = tmp_path / "store"
        safe_root.mkdir()
        target = tmp_path / "outside.json"
        target.write_text("{}", encoding="utf-8")
        link = safe_root / "trojan.json"
        os.symlink(target, link)

        server = build_server(allow_root=safe_root)
        with _tool_failure(PathTraversalError):
            _invoke_tool(
                server,
                "gap_analyze",
                inventory_path=str(link),
                frameworks=["nist-800-53-rev5-moderate"],
            )


class TestGapDiffPathGating:
    """v0.8.2 F-V81-S1: gap_diff has 2 path inputs; both must gate."""

    def test_allow_root_rejects_base_outside(
        self,
        tmp_path: Path,
        tiny_report_paths: tuple[Path, Path],
    ) -> None:
        """base_report_path outside --allow-root → PathTraversalError."""
        _base, head_path = tiny_report_paths
        # Bind allow_root to a sub-directory that does NOT contain
        # the existing tiny_report_paths fixture.
        safe_root = tmp_path / "isolated"
        safe_root.mkdir()
        elsewhere = tmp_path / "elsewhere-base.json"
        elsewhere.write_text(json.dumps({}), encoding="utf-8")

        server = build_server(allow_root=safe_root)
        with _tool_failure(PathTraversalError):
            _invoke_tool(
                server,
                "gap_diff",
                base_report_path=str(elsewhere),
                head_report_path=str(head_path),
            )

    def test_allow_root_rejects_head_outside(
        self,
        tmp_path: Path,
        tiny_report_paths: tuple[Path, Path],
    ) -> None:
        """head_report_path outside --allow-root → PathTraversalError."""
        base_path, _head = tiny_report_paths
        safe_root = tmp_path / "isolated"
        safe_root.mkdir()
        elsewhere = tmp_path / "elsewhere-head.json"
        elsewhere.write_text(json.dumps({}), encoding="utf-8")

        server = build_server(allow_root=safe_root)
        with _tool_failure(PathTraversalError):
            _invoke_tool(
                server,
                "gap_diff",
                base_report_path=str(base_path),
                head_report_path=str(elsewhere),
            )


# ── 3. CLI doctor ──────────────────────────────────────────────────


class TestVerifySignedArtifactDSSE:
    """Task-13: verify_signed_artifact DSSE path params (v0.10.15)."""

    def test_verify_signed_artifact_dsse(self, tmp_path: Path) -> None:
        """Sign a real AR on disk and verify via MCP tool with verify_key_path."""
        import json as _json

        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        from evidentia_core.oscal import keysign

        key = Ed25519PrivateKey.generate()
        priv = tmp_path / "k.key"
        pub = tmp_path / "k.pub"
        priv.write_bytes(
            key.private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.PKCS8,
                serialization.NoEncryption(),
            )
        )
        pub.write_bytes(
            key.public_key().public_bytes(
                serialization.Encoding.PEM,
                serialization.PublicFormat.SubjectPublicKeyInfo,
            )
        )
        ar = tmp_path / "audit.oscal-ar.json"
        ar.write_text(
            _json.dumps({"assessment-results": {"uuid": "u1"}}),
            encoding="utf-8",
        )
        keysign.sign_oscal_file(ar, key_path=priv)

        server = build_server()
        result = _invoke_tool(
            server,
            "verify_signed_artifact",
            ar_path=str(ar),
            require_signature=True,
            verify_key_path=str(pub),
        )
        assert result["dsse_signature_valid"] is True
        assert (result["status"], result["skipped_checks"]) == ("verified", [])

        ar.with_name("audit.oscal-ar.json.dsse.json").unlink()
        result = _invoke_tool(server, "verify_signed_artifact", ar_path=str(ar), require_signature=False)
        assert (result["status"], result["overall_valid"]) == ("not_verified", True)


class TestVerifySignedArtifactPathGating:
    """TQ-2: verify_signed_artifact gates verify_key_path + dsse_bundle_path
    through the same allow-root check as the other file-path tools."""

    def test_verify_key_path_outside_allow_root_raises(self, tmp_path: Path) -> None:
        """verify_key_path that resolves outside --allow-root → PathTraversalError."""
        safe_root = tmp_path / "safe"
        safe_root.mkdir()
        ar_path = safe_root / "audit.oscal-ar.json"
        ar_path.write_text("{}", encoding="utf-8")
        # The key lives outside safe_root
        outside_key = tmp_path / "outside.pub"
        outside_key.write_text("dummy", encoding="utf-8")

        server = build_server(allow_root=safe_root)
        with _tool_failure(PathTraversalError):
            _invoke_tool(
                server,
                "verify_signed_artifact",
                ar_path=str(ar_path),
                verify_key_path=str(outside_key),
            )

    def test_dsse_bundle_path_outside_allow_root_raises(self, tmp_path: Path) -> None:
        """dsse_bundle_path that resolves outside --allow-root → PathTraversalError."""
        safe_root = tmp_path / "safe"
        safe_root.mkdir()
        ar_path = safe_root / "audit.oscal-ar.json"
        ar_path.write_text("{}", encoding="utf-8")
        # The bundle lives outside safe_root
        outside_bundle = tmp_path / "outside.dsse.json"
        outside_bundle.write_text("{}", encoding="utf-8")

        server = build_server(allow_root=safe_root)
        with _tool_failure(PathTraversalError):
            _invoke_tool(
                server,
                "verify_signed_artifact",
                ar_path=str(ar_path),
                dsse_bundle_path=str(outside_bundle),
            )


# ── 3. CLI doctor ──────────────────────────────────────────────────


class TestCLI:
    def test_doctor_returns_zero_on_pass(self) -> None:
        runner = CliRunner()
        result = runner.invoke(mcp_cli_app, ["doctor"])
        assert result.exit_code == 0
        assert "PASS" in result.stdout
        assert "MCP SDK" in result.stdout

    def test_serve_with_no_stdio_exits_2(self) -> None:
        """Operators trying to bypass stdio without --transport
        get a clear error pointing at the new flag."""
        # Click 8.2+ always keeps stderr a separate stream and removed the
        # mix_stderr parameter, so result.stderr carries the error message
        # without any CliRunner configuration.
        runner = CliRunner()
        # We pass --no-stdio which the implementation rejects
        # (with a hint to use --transport instead).
        result = runner.invoke(mcp_cli_app, ["serve", "--no-stdio"])
        assert result.exit_code == 2
        # The error message points at --transport.
        assert "--transport" in result.stderr

    def test_serve_help_shows_transport_choices(self) -> None:
        """v0.8.1 P3.1: --transport flag is documented + offers
        stdio/sse/http choices.

        Inspect the Typer command's underlying Click parameter
        metadata directly rather than the rendered help output.
        Help-output rendering goes through Rich and depends on
        terminal-width detection + ANSI styling, both of which
        vary unpredictably across local/CI/OS — checking the
        parameter declarations directly is deterministic.
        """
        from typer.main import get_command

        click_app = get_command(mcp_cli_app)
        # click_app is a group (a TyperGroup under typer 0.26's vendored
        # Click). Duck-type the introspection: typer vendors its own Click, so
        # external-``click`` isinstance checks fail. .get_command(None, name)
        # walks subcommands without constructing a Context.
        assert hasattr(click_app, "get_command")
        serve_cmd = click_app.get_command(None, "serve")  # type: ignore[arg-type]
        assert serve_cmd is not None, "serve subcommand missing"

        opt_flags = {opt for p in serve_cmd.params for opt in p.opts}
        assert "--transport" in opt_flags

        # Locate the transport param + assert its Choice values.
        transport_param = next(p for p in serve_cmd.params if "--transport" in p.opts)
        # Typer renders enum-typed Options as a Click Choice (vendored under
        # typer 0.26); duck-type via .choices rather than isinstance.
        assert hasattr(transport_param.type, "choices")
        choice_values = set(transport_param.type.choices)
        assert {"stdio", "sse", "http"}.issubset(choice_values)

    def test_serve_help_shows_host_port(self) -> None:
        """v0.8.1 P3.1: --host + --port flags are documented."""
        from typer.main import get_command

        click_app = get_command(mcp_cli_app)
        # Duck-type: typer 0.26 vendors its own Click, so an external-``click``
        # isinstance check fails. .get_command(None, name) walks subcommands.
        assert hasattr(click_app, "get_command")
        serve_cmd = click_app.get_command(None, "serve")  # type: ignore[arg-type]
        assert serve_cmd is not None, "serve subcommand missing"

        opt_flags = {opt for p in serve_cmd.params for opt in p.opts}
        assert "--host" in opt_flags
        assert "--port" in opt_flags

    def test_serve_help_shows_allow_root(self) -> None:
        """v0.8.2 F-V81-S1: --allow-root flag is documented."""
        from typer.main import get_command

        click_app = get_command(mcp_cli_app)
        # Duck-type: typer 0.26 vendors its own Click, so an external-``click``
        # isinstance check fails. .get_command(None, name) walks subcommands.
        assert hasattr(click_app, "get_command")
        serve_cmd = click_app.get_command(None, "serve")  # type: ignore[arg-type]
        assert serve_cmd is not None, "serve subcommand missing"

        opt_flags = {opt for p in serve_cmd.params for opt in p.opts}
        assert "--allow-root" in opt_flags


class TestNativeCatalogTool:
    def test_default_server_requires_explicit_native_grant(self):
        from mcp.shared.exceptions import MCPError

        with pytest.raises(MCPError, match="explicit CIMD grant"):
            _invoke_tool(build_server(), "get_catalog_native", framework_id="au-ism", bundle_sha256="0" * 64)

    def test_native_result_and_stale_digest(self, tmp_path, monkeypatch):
        from evidentia_mcp.cimd import CIMDDocument, CIMDRegistry

        monkeypatch.setenv("EVIDENTIA_CATALOG_DIR", str(tmp_path / "catalogs"))
        registry = CIMDRegistry(
            clients={
                "native-reader": CIMDDocument(
                    client_id="native-reader", client_name="Synthetic native reader", scope="get_catalog_native"
                ),
            }
        )
        server = build_server(cimd_registry=registry, default_client_id="native-reader")
        from evidentia_core.catalogs.registry import FrameworkRegistry

        selection = FrameworkRegistry().get_catalog("au-ism").native_source.bundle_sha256
        result = _invoke_tool(server, "get_catalog_native", framework_id="au-ism", bundle_sha256=selection)
        _assert_native_bundle_sources(result)
        with pytest.raises(ToolError, match=r"^Error executing tool get_catalog_native: catalog_generation_changed$"):
            _invoke_tool(server, "get_catalog_native", framework_id="au-ism", bundle_sha256="0" * 64)


def _assert_native_bundle_sources(payload: dict[str, Any]) -> None:
    """Compare transported source bytes with the pinned on-disk publisher inputs."""
    import hashlib

    from evidentia_core.models.open_corpora import NativeBundle

    NativeBundle.model_validate(payload)
    directory = Path(__file__).resolve().parents[3] / (
        "packages/evidentia-core/src/evidentia_core/catalogs/data/sources/au-ism/2026.09.4"
    )
    index = json.loads((directory / "source-index.json").read_text(encoding="utf-8"))
    expected = []
    for source in index["sources"]:
        storage = source["storage"]
        if storage["kind"] == "chunks":
            raw = b"".join(
                json.loads((directory / part["path"]).read_text(encoding="utf-8"))["raw_utf8"].encode("utf-8")
                for part in storage["parts"]
            )
        else:
            raw = (directory / storage["path"]).read_bytes()
        assert len(raw) == source["binding"]["raw_bytes"]
        assert hashlib.sha256(raw).hexdigest() == source["binding"]["raw_sha256"]
        expected.append({"binding": source["binding"], "raw_utf8": raw.decode("utf-8")})
    data = payload["data"]
    assert data["catalog_id"] == "au-ism"
    assert data["profile"] == "au-ism-2026.09.4"
    assert data["documents"] == expected
    compact = json.dumps(data, ensure_ascii=True, allow_nan=False, separators=(",", ":")).encode("utf-8")
    assert hashlib.sha256(b"evidentia.catalog-native.v1\0" + compact).hexdigest() == payload["bundle_sha256"]
