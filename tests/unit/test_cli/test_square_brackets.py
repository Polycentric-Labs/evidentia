"""The command line prints the name of an extra, square brackets and all.

Rich reads ``[sigstore]`` as a style and drops it, so ``pip install 'evidentia-core[sigstore]'``
reaches the reader as a command that does not install what is missing.
"""

from __future__ import annotations

import ast
import io
import re
import sys
import tomllib
from collections.abc import Iterator
from contextlib import redirect_stdout
from datetime import date
from pathlib import Path
from typing import Any

import pytest
import typer
from click import unstyle
from evidentia.cli._console_text import printable
from evidentia.cli.main import app
from evidentia_core import _python_support
from evidentia_core.models.finding import SecurityFinding
from evidentia_core.models.gap import GapAnalysisReport
from evidentia_core.models.tprm import CriticalityTier, Vendor, VendorType
from evidentia_core.vendor_store import save_vendor
from rich.text import Text
from typer import core, rich_utils
from typer.main import get_command
from typer.testing import CliRunner

ROOT = Path(__file__).resolve().parents[3]


def _commands(command: Any, name: str) -> Iterator[tuple[str, Any]]:
    yield name, command
    for child, below in getattr(command, "commands", {}).items():
        yield from _commands(below, f"{name} {child}")


def _words(text: str) -> str:
    """Leave out colors, line breaks, the frame of a table, and the mark before lines that keep their breaks."""
    return " ".join(re.sub("[│\b]", " ", unstyle(text)).split())


@pytest.mark.parametrize(
    ("rich", "colored"),
    [(True, False), (True, True), (False, False)],
    ids=["plain", "colored", "without-rich"],
)
def test_help_prints_every_word_of_its_text(monkeypatch: pytest.MonkeyPatch, rich: bool, colored: bool) -> None:
    monkeypatch.setenv("COLUMNS", "9999")  # so that no column wraps
    monkeypatch.setattr(core, "HAS_RICH", rich)  # TYPER_USE_RICH=0 turns this off
    monkeypatch.setattr(rich_utils, "FORCE_TERMINAL", colored)  # Typer turns this on in GitHub Actions
    root = get_command(app)
    texts = {
        name: [text for source in (command, *command.params) if (text := getattr(source, "help", None))]
        for name, command in _commands(root, "evidentia")
    }
    root.main(["--help"], standalone_mode=False)  # prepares every help text of the tree
    lost = []
    for name, command in _commands(root, "evidentia"):
        with redirect_stdout(io.StringIO()) as out:
            returned = command.get_help(typer.Context(command, info_name=name, terminal_width=9999))
        printed = _words(out.getvalue() + returned)  # Rich prints the help, and without it the help is returned
        lost += [f"{name}: {_words(text)}" for text in texts[name] if _words(text) not in printed]
    assert sum(map(len, texts.values())) > 700
    assert not lost, "\n".join(lost)
    # The root command adds the escapes, so one in the source would reach the reader as a backslash.
    assert not [text for written in texts.values() for text in written if r"\[" in text]


@pytest.mark.parametrize("rich", [True, False], ids=["with-rich", "without-rich"])
def test_completion_prints_the_name_of_an_extra(monkeypatch: pytest.MonkeyPatch, rich: bool) -> None:
    """Typer sends the texts of shell completion through Rich, also where the help does without it."""
    monkeypatch.setattr(core, "HAS_RICH", rich)
    request = {
        "_EVIDENTIA_COMPLETE": "complete_fish",
        "_TYPER_COMPLETE_FISH_ACTION": "get-args",
        "_TYPER_COMPLETE_ARGS": "evidentia eval risk-determinism --faithfulness-m",
        "COLUMNS": "9999",
    }
    result = CliRunner().invoke(app, env=request, prog_name="evidentia")
    assert "pip install evidentia-ai[eval-faithfulness]" in result.output


def test_a_message_escapes_the_name_of_an_extra() -> None:
    extras = {
        extra
        for path in ROOT.glob("packages/*/pyproject.toml")
        for extra in tomllib.loads(path.read_text(encoding="utf-8"))["project"].get("optional-dependencies", {})
    }
    assert {"aws", "gui", "sigstore"} <= extras
    name = re.compile(rf"(\\?)\[(?:{'|'.join(map(re.escape, extras))})\]")
    read = 0
    bare = []
    for path in sorted((ROOT / "packages/evidentia/src/evidentia/cli").glob("*.py")):
        for call in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            if not isinstance(call, ast.Call) or getattr(call.func, "attr", None) not in {"print", "add_row"}:
                continue
            for part in (part for argument in call.args for part in ast.walk(argument)):
                if isinstance(part, ast.Constant) and isinstance(part.value, str):
                    for found in name.finditer(part.value):
                        read += 1
                        if not found[1]:
                            bare.append(f"{path.name}:{part.lineno}: {found[0]}")
    assert read > 15
    assert not bare, "\n".join(bare)


def test_an_error_keeps_its_brackets_and_its_lines() -> None:
    error = ValueError("2 problems\n  [name] is missing\n  [id] is no number\x1b[2J")
    shown = Text.from_markup(printable(error)).plain
    assert shown == "2 problems\n  |   [name] is missing\n  |   [id] is no number [2J"


@pytest.fixture()
def folder(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """Write the files that the commands below read, and set the passwords that they ask for."""
    monkeypatch.setenv("COLUMNS", "9999")
    monkeypatch.setenv("EVIDENTIA_VENDOR_STORE_DIR", str(tmp_path / "vendors"))
    for name in ("EVIDENTIA_POSTGRES", "EVIDENTIA_MYSQL", "EVIDENTIA_MSSQL", "EVIDENTIA_ORACLE", "SNOWFLAKE"):
        monkeypatch.setenv(f"{name}_PASSWORD", "x")
    for name in ("DATABRICKS_TOKEN", "POWERBI_CLIENT_SECRET"):
        monkeypatch.setenv(name, "x")
    # On a Python that a library does not support yet, the advice is a different one.
    monkeypatch.setattr(_python_support, "_RUNNING", (3, 14))
    vendor = Vendor(
        id="11111111-1111-4111-8111-111111111111",
        name="Synthetic Co",
        type=VendorType.SAAS,
        criticality_tier=CriticalityTier.LOW,
        relationship_owner="owner@example.com",
        contract_start_date=date(2026, 1, 1),
    )
    save_vendor(vendor, tmp_path / "vendors")
    report = GapAnalysisReport(
        organization="Synthetic Co",
        frameworks_analyzed=["nist-800-53-rev5"],
        total_controls_required=0,
        total_controls_in_inventory=0,
        total_gaps=0,
        critical_gaps=0,
        high_gaps=0,
        medium_gaps=0,
        low_gaps=0,
        coverage_percentage=100.0,
        gaps=[],
    )
    (tmp_path / "gaps.json").write_text(report.model_dump_json(), encoding="utf-8")
    finding = SecurityFinding(title="t", description="d", severity="low", source_system="synthetic")
    (tmp_path / "findings.json").write_text(f"[{finding.model_dump_json()}]", encoding="utf-8")
    (tmp_path / "answers.xlsx").write_bytes(b"")
    return tmp_path


_SQL = "collect sql --allow-private-ips --adapter {0} --connection-uri {0}://u@127.0.0.1/d"
_OCSF = "py_ocsf_models.events.findings.activity_id"
_MISSING = [
    ("evidentia_api.cli", "evidentia[gui]", "serve"),
    ("boto3", "evidentia-collectors[aws]", "collect aws"),
    ("psycopg", "evidentia-collectors[sql-postgres]", _SQL.format("postgres")),
    ("pymysql", "evidentia-collectors[sql-mysql]", _SQL.format("mysql")),
    ("pyodbc", "evidentia-collectors[sql-mssql]", _SQL.format("mssql")),
    ("oracledb", "evidentia-collectors[sql-oracle]", _SQL.format("oracle")),
    (
        "databricks.sdk",
        "evidentia-collectors[databricks]",
        "collect databricks --allow-private-ips --workspace-url https://127.0.0.1",
    ),
    (
        "snowflake.connector",
        "evidentia-collectors[snowflake]",
        "collect snowflake --allow-private-ips --account 127.0.0.1 --user u",
    ),
    (_OCSF, "evidentia-core[ocsf]", "collect ocsf --input {root}/tests/fixtures/ocsf/mixed-batch.json"),
    (_OCSF, "evidentia-core[ocsf]", "collect convert --input {folder}/findings.json"),
    (
        "tableauserverclient",
        "evidentia-integrations[tableau]",
        "integrations tableau publish --gaps {folder}/gaps.json --server-url https://127.0.0.1",
    ),
    (
        "msal",
        "evidentia-integrations[powerbi]",
        "integrations powerbi publish --gaps {folder}/gaps.json --workspace-id w --tenant-id t --client-id c",
    ),
    (
        "openpyxl",
        "evidentia-core[xlsx]",
        "tprm dd-questionnaire generate --vendor-id 11111111-1111-4111-8111-111111111111 "
        "--output-format xlsx --output {folder}/questions.xlsx",
    ),
    ("openpyxl", "evidentia-core[xlsx]", "tprm dd-questionnaire ingest --questionnaire {folder}/answers.xlsx"),
    (
        "sigstore",
        "evidentia-core[sigstore]",
        "traceability emit --input {root}/examples/traceability-DEMO-example.yaml "
        "--output {folder}/profile.json --sign-with-sigstore",
    ),
]


@pytest.mark.parametrize(("library", "package", "command"), _MISSING, ids=[row[1] for row in _MISSING])
def test_a_missing_library_prints_the_command_that_installs_it(
    folder: Path, monkeypatch: pytest.MonkeyPatch, library: str, package: str, command: str
) -> None:
    monkeypatch.setitem(sys.modules, library, None)  # None stops the import
    result = CliRunner().invoke(app, [word.format(folder=folder, root=ROOT) for word in command.split()])
    assert result.exit_code == 1, result.output
    assert re.search(rf"pip install ['\"]?{re.escape(package)}", result.output), result.output
