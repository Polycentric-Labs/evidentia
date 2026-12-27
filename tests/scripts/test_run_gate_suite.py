"""Tests for ``scripts/run_gate_suite.py`` (v0.10.8 Phase A-1).

The single-source-of-truth gate runner: a declarative list of named checks
that the tag-time gate, push/PR consistency CI, and the pre-push hook all
call through, so the three surfaces can never diverge (the v0.9.8
gate-fidelity lesson).

These tests pin the declarative contract — the scope sets and the ``--list``
mode — without shelling out to the underlying checks (so they stay fast and
network-free). ``scripts/`` has no ``__init__.py``; the repo root is placed
on ``sys.path`` so it resolves as a PEP 420 namespace package, matching the
``from scripts import …`` import form used across the gate tooling.
"""

from __future__ import annotations

import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from scripts import run_gate_suite as g  # noqa: E402


def test_scopes_are_declarative() -> None:
    full = {c.name for c in g.checks_for_scope("full")}
    consistency = {c.name for c in g.checks_for_scope("consistency")}
    # The staleness guards are the consistency scope and a subset of full.
    # roadmap_currency is the v0.11 cycle-open doc-currency gate (lesson 11).
    assert {
        "version_consistency",
        "docs_health",
        "readme_releases",
        "roadmap_currency",
        "workflow_gate_fidelity",
    } <= consistency
    assert consistency < full
    assert {"pytest", "mypy", "ruff", "ruff_format", "osv", "parity"} <= full
    # parity is full-only (v0.10.9 item D): the tag-time gate hard-blocks a
    # parity regression; the fast consistency scope stays staleness-only.
    assert "parity" not in consistency


def test_only_the_full_scope_enforces_the_dates_of_the_version_limits() -> None:
    """Every pull request runs the consistency scope, and a passed date must not stop one."""
    consistency = {c.name: c.argv for c in g.checks_for_scope("consistency")}
    full = {c.name: c.argv for c in g.checks_for_scope("full")}
    script = ("python", "scripts/check_version_limits.py")
    assert consistency["version_limits"] == full["version_limits"] == script
    assert full["version_limit_dates"] == (*script, "--enforce-dates")
    assert not any("--enforce-dates" in argv for argv in consistency.values())


def test_cli_lists_checks_without_running(capsys) -> None:
    rc = g.main(["--scope", "consistency", "--list"])
    out = capsys.readouterr().out
    assert rc == 0 and "version_consistency" in out


def test_workflow_fidelity_failure_blocks_the_gate_suite(monkeypatch, capsys) -> None:
    calls = []

    def run_check(check):
        calls.append(check.name)
        return 1 if check.name == "workflow_gate_fidelity" else 0

    monkeypatch.setattr(g, "_run_check", run_check)
    assert g.main(["--scope", "consistency"]) == 1
    assert calls == [check.name for check in g.checks_for_scope("consistency")]
    assert "workflow_gate_fidelity" in capsys.readouterr().out


def test_check_runtime_keeps_locked_workspace_and_propagates_failure(monkeypatch) -> None:
    import subprocess

    observed = []

    def run(argv, *, check):
        observed.append((argv, check))
        return subprocess.CompletedProcess(argv, 7)

    monkeypatch.setattr(g.subprocess, "run", run)
    gate = g.Check("workflow_gate_fidelity", ("python", "scripts/check_workflow_gate_fidelity.py"))
    assert g._run_check(gate) == 7
    assert observed == [(["uv", "run", "--locked", "--all-extras", "--all-packages", *gate.argv], False)]
