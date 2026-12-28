"""Every collect command says whether its run read everything.

The findings come with their run record, the reasons for an incomplete run go to
stderr, and the exit code is 4 unless ``--allow-incomplete`` accepts the gap.
"""

from __future__ import annotations

import inspect
import json
import os
from collections.abc import Callable
from datetime import UTC, datetime
from importlib import import_module
from pathlib import Path
from typing import Any, ClassVar, Self

import pytest
import typer
from evidentia.cli import _collection_io as collection_io
from evidentia.cli import collect
from evidentia.cli._collection_io import manifest_path
from evidentia.cli.main import app
from evidentia_core.audit.provenance import CollectionManifest
from evidentia_core.models.finding import SecurityFinding
from snowflake_driver import ACCOUNT, USER, FakeSnowflake, install
from typer.testing import CliRunner, Result

REASON = "users: HTTP 403"
STARTED = datetime(2026, 1, 2, 3, 4, 5, tzinfo=UTC)

# Where each command finds its collector, and the least it needs to run.
COMMANDS: dict[str, tuple[str, list[str]]] = {
    "aws": ("evidentia_collectors.aws.AwsCollector", ["aws"]),
    "github": ("evidentia_collectors.github.GitHubCollector", ["github", "--repo", "example/app"]),
    "okta": ("evidentia_collectors.okta.OktaCollector", ["okta", "--org-url", "https://example.okta.com"]),
    "google-workspace": (
        "evidentia_collectors.google_workspace.GoogleWorkspaceCollector",
        ["google-workspace"],
    ),
    **{
        f"sql-{adapter}": (
            f"evidentia_collectors.sql.{adapter}.{name}",
            ["sql", "--adapter", adapter, "--connection-uri", f"{adapter}://reader@db.example.com/app"],
        )
        for adapter, name in {
            "postgres": "PostgresCollector",
            "mysql": "MySQLCollector",
            "sqlite": "SQLiteCollector",
            "mssql": "MSSQLCollector",
            "oracle": "OracleCollector",
        }.items()
    },
    "databricks": (
        "evidentia_collectors.databricks.DatabricksCollector",
        ["databricks", "--workspace-url", "https://example.cloud.databricks.com"],
    ),
    "snowflake": (
        "evidentia_collectors.snowflake.SnowflakeCollector",
        ["snowflake", "--account", "example", "--user", "auditor"],
    ),
    "vanta": ("evidentia_collectors.vanta.VantaCollector", ["vanta"]),
    "drata": ("evidentia_collectors.drata.DrataCollector", ["drata"]),
    "bitsight": ("evidentia_collectors.bitsight.BitSightCollector", ["bitsight"]),
    "securityscorecard": (
        "evidentia_collectors.securityscorecard.SecurityScorecardCollector",
        ["securityscorecard"],
    ),
}

# The options that raise a limit, as ``command: {parameter: where the collector takes it}``.
LIMITS: dict[str, dict[str, str]] = {
    "aws": {"max_findings": "collect_all_v2"},
    "okta": {"max_users": "__init__", "max_mfa_users": "__init__"},
    "google-workspace": {"max_users": "__init__", "max_login_events": "__init__"},
    "snowflake": {"login_history_max_rows": "__init__"},
    "vanta": {"max_vendors": "__init__"},
    "drata": {"max_vendors": "__init__"},
    "bitsight": {"max_companies": "__init__"},
    "securityscorecard": {"max_companies": "__init__"},
}
LIMIT_CASES = [(command, name) for command, names in LIMITS.items() for name in names]


def _finding() -> SecurityFinding:
    return SecurityFinding(
        title="Synthetic finding",
        description="Stands in for what a collector returns.",
        severity="informational",
        source_system="synthetic",
        source_finding_id="synthetic:1",
    )


def _manifest(**changes: Any) -> CollectionManifest:
    return CollectionManifest.model_validate(
        {
            "run_id": "synthetic-run",
            "collector_id": "synthetic",
            "collector_version": "0.0.0",
            "collection_started_at": STARTED,
            "collection_finished_at": STARTED,
            "source_system_ids": ["synthetic:1"],
            "total_findings": 1,
            "is_complete": True,
            **changes,
        }
    )


def _incomplete(**changes: Any) -> CollectionManifest:
    return _manifest(**{"is_complete": False, "incomplete_reason": REASON, "errors": [REASON], **changes})


class _Collector:
    """Stands in for every collector. It offers no ``collect()``, which would drop the run record."""

    region = "us-east-1"
    outcome: ClassVar[tuple[list[SecurityFinding], CollectionManifest]]
    arguments: ClassVar[dict[str, Any]]

    def __init__(self, **kwargs: Any) -> None:
        type(self).arguments = kwargs

    def __enter__(self) -> Self:
        return self

    def __exit__(self, *exc: object) -> None:
        return None

    def test_connection(self) -> dict[str, str]:
        return {"account": "111122223333", "arn": "arn:aws:iam::111122223333:role/reader"}

    def collect_v2(self) -> tuple[list[SecurityFinding], CollectionManifest]:
        return type(self).outcome

    def collect_all_v2(self, **kwargs: Any) -> tuple[list[SecurityFinding], CollectionManifest]:
        type(self).arguments.update(kwargs)
        return type(self).outcome


Run = Callable[..., Result]


@pytest.fixture()
def run(monkeypatch: pytest.MonkeyPatch) -> Run:
    """Run one of ``COMMANDS`` against a collector that returns ``manifest``."""
    for name in (
        "OKTA_API_TOKEN",
        "GOOGLE_WORKSPACE_ACCESS_TOKEN",
        "EVIDENTIA_POSTGRES_PASSWORD",
        "EVIDENTIA_MYSQL_PASSWORD",
        "EVIDENTIA_MSSQL_PASSWORD",
        "EVIDENTIA_ORACLE_PASSWORD",
        "SNOWFLAKE_PASSWORD",
        "VANTA_API_TOKEN",
        "DRATA_API_TOKEN",
        "BITSIGHT_API_TOKEN",
        "SECURITYSCORECARD_API_TOKEN",
    ):
        monkeypatch.setenv(name, "not-a-secret")

    def invoke(command: str, manifest: CollectionManifest, *options: str) -> Result:
        target, arguments = COMMANDS[command]
        monkeypatch.setattr(_Collector, "outcome", ([_finding()], manifest), raising=False)
        monkeypatch.setattr(target, _Collector)
        return CliRunner().invoke(app, ["collect", *arguments, *options])

    return invoke


def _saved(output: Path) -> CollectionManifest:
    return CollectionManifest.model_validate_json(manifest_path(output).read_text(encoding="utf-8"))


def _reasons(result: Result) -> str:
    """Return what went to stderr as one line, because the terminal width may wrap it."""
    return " ".join(result.stderr.split())


@pytest.mark.parametrize("command", COMMANDS)
def test_a_complete_run_exits_0_and_saves_its_record(run: Run, tmp_path: Path, command: str) -> None:
    output = tmp_path / "findings.json"
    result = run(command, _manifest(), "--output", str(output))
    assert result.exit_code == 0, result.output
    assert result.stderr == ""
    assert [finding["title"] for finding in json.loads(output.read_text(encoding="utf-8"))] == ["Synthetic finding"]
    assert _saved(output) == _manifest()


@pytest.mark.parametrize("command", COMMANDS)
def test_an_incomplete_run_still_saves_both_files_and_exits_4(run: Run, tmp_path: Path, command: str) -> None:
    output = tmp_path / "findings.json"
    result = run(command, _incomplete(), "--output", str(output))
    assert result.exit_code == 4, result.output
    assert REASON in _reasons(result) and REASON not in result.stdout
    assert "--allow-incomplete" in _reasons(result)
    assert len(json.loads(output.read_text(encoding="utf-8"))) == 1
    assert _saved(output) == _incomplete()


@pytest.mark.parametrize("command", COMMANDS)
def test_allow_incomplete_exits_0_and_hides_nothing(run: Run, tmp_path: Path, command: str) -> None:
    output = tmp_path / "findings.json"
    result = run(command, _incomplete(), "--allow-incomplete", "--output", str(output))
    assert result.exit_code == 0, result.output
    assert REASON in _reasons(result)
    assert _saved(output) == _incomplete()


def test_without_an_output_file_only_stderr_and_the_exit_code_change(run: Run) -> None:
    complete = run("okta", _manifest())
    incomplete = run("okta", _incomplete())
    assert (complete.exit_code, incomplete.exit_code) == (0, 4)
    assert complete.stderr == "" and REASON in _reasons(incomplete)
    assert incomplete.stdout == complete.stdout != ""


def test_a_run_without_a_reason_still_says_that_it_is_incomplete(run: Run) -> None:
    result = run("okta", _incomplete(incomplete_reason=None))
    assert result.exit_code == 4
    assert "incomplete" in result.stderr


def test_a_reason_cannot_move_the_cursor_or_recolor_the_terminal(run: Run) -> None:
    result = run("okta", _incomplete(incomplete_reason="users:\x1b[2J\x1b[31m denied\r\nnext\u202e\x07"))
    assert "users:" in result.stderr and "denied" in result.stderr
    assert not {"\x1b", "\r", "\u202e", "\x07"} & set(result.stderr)


@pytest.mark.parametrize("command", COMMANDS)
@pytest.mark.parametrize("saved", [True, False])
def test_warnings_are_printed_and_leave_the_exit_code_alone(
    run: Run, tmp_path: Path, command: str, saved: bool
) -> None:
    warnings = ["not read by this collector: audit logs", "policies: the role can list no masking policy"]
    options = ["--output", str(tmp_path / "findings.json")] if saved else []
    result = run(command, _manifest(warnings=warnings), *options)
    assert result.exit_code == 0, result.output
    assert result.stderr.splitlines() == [f"Warning: {warning}" for warning in warnings]


def test_the_reason_of_an_incomplete_run_comes_after_its_warnings(run: Run) -> None:
    result = run("okta", _incomplete(warnings=["a note"]))
    assert result.exit_code == 4
    assert result.stderr.splitlines()[:2] == ["Warning: a note", f"This collection is incomplete: {REASON}"]


def test_a_failed_write_still_prints_the_warnings(run: Run, tmp_path: Path) -> None:
    result = run("okta", _manifest(warnings=["a note"]), "--output", str(tmp_path / "missing" / "findings.json"))
    assert result.exit_code == 1
    assert "Warning: a note\n" in result.stderr


def test_a_warning_cannot_control_the_terminal_either(run: Run) -> None:
    result = run("okta", _manifest(warnings=["users:\x1b[2J\x1b[31m denied\r\nnext\u202e\x07"]))
    assert len(result.stderr.splitlines()) == 1
    assert "users:" in result.stderr and "next" in result.stderr
    assert not {"\x1b", "\r", "\u202e", "\x07"} & set(result.stderr)


@pytest.mark.parametrize(("command", "name"), LIMIT_CASES)
def test_a_warning_about_a_limit_names_its_option(run: Run, command: str, name: str) -> None:
    result = run(command, _manifest(warnings=[f"names: 2 shortened to {name}=10"]))
    assert result.stderr == f"Warning: names: 2 shortened to --{name.replace('_', '-')}=10\n"


def test_a_warning_that_quotes_the_source_keeps_its_words(run: Run) -> None:
    warning = "users: GET /api/v1/users?output=json&max_pages=3 was refused"
    assert run("okta", _manifest(warnings=[warning])).stderr == f"Warning: {warning}\n"


@pytest.mark.parametrize(("command", "name"), LIMIT_CASES)
def test_a_limit_that_was_reached_names_the_option_that_raises_it(run: Run, command: str, name: str) -> None:
    reason = f"items: stopped at {name}=1, the source has more"
    result = run(command, _incomplete(errors=[], incomplete_reason=reason, truncated=True, truncated_by=[name]))
    assert result.exit_code == 4
    assert reason in _reasons(result)
    assert f"--{name.replace('_', '-')} " in _reasons(result)


@pytest.mark.parametrize(("logins", "code"), [(10, 4), (3, 0)], ids=["more-than-the-limit", "exactly-the-limit"])
def test_a_limit_decides_the_exit_code_of_a_real_collector(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, logins: int, code: int
) -> None:
    """From the command to both files, through the Snowflake collector and a driver without an account."""
    install(monkeypatch, FakeSnowflake(logins=logins))
    monkeypatch.setenv("SNOWFLAKE_PASSWORD", "not-a-secret")
    output = tmp_path / "findings.json"
    options = ["--account", ACCOUNT, "--user", USER, "--login-history-max-rows", "3", "--output", str(output)]
    result = CliRunner().invoke(app, ["collect", "snowflake", *options])

    assert result.exit_code == code, result.output
    manifest = _saved(output)
    assert (manifest.is_complete, manifest.errors) == (code == 0, [])
    assert manifest.truncated_by == (["login_history_max_rows"] if code else [])
    assert ("Raise --login-history-max-rows to read more." in _reasons(result)) is bool(code)
    [history] = [count for count in manifest.coverage_counts if count.resource_type == "snowflake-login-history-row"]
    assert history.scanned == 3
    findings = json.loads(output.read_text(encoding="utf-8"))
    assert len(findings) == manifest.total_findings
    assert f"Login activity inventoried for user {USER}" in [finding["title"] for finding in findings]


def test_several_limits_name_every_option(run: Run) -> None:
    manifest = _incomplete(truncated=True, truncated_by=["max_users", "max_mfa_users"])
    text = _reasons(run("okta", manifest))
    assert "--max-users" in text and "--max-mfa-users" in text


@pytest.mark.parametrize(
    ("command", "name"),
    [
        ("google-workspace", "max_users"),
        ("google-workspace", "max_login_events"),
        ("vanta", "max_vendors"),
        ("drata", "max_vendors"),
        ("bitsight", "max_companies"),
        ("securityscorecard", "max_companies"),
    ],
)
def test_an_option_at_its_highest_value_is_not_offered(run: Run, command: str, name: str) -> None:
    manifest, option = _incomplete(truncated=True, truncated_by=[name]), f"--{name.replace('_', '-')}"
    assert f"Raise {option} to read more." in _reasons(run(command, manifest, option, "99999"))
    result = run(command, manifest, option, "100000")
    assert result.exit_code == 4
    assert REASON in _reasons(result) and "Raise" not in result.stderr


def test_a_limit_without_an_option_does_not_invent_one(run: Run) -> None:
    result = run("github", _incomplete(truncated=True, truncated_by=["max_pages"]))
    assert result.exit_code == 4
    assert "--max-pages" not in result.output


@pytest.mark.parametrize(("command", "name"), LIMIT_CASES)
def test_a_limit_option_reaches_the_collector_and_has_its_default(run: Run, command: str, name: str) -> None:
    module, _, class_name = COMMANDS[command][0].rpartition(".")
    method = getattr(getattr(import_module(module), class_name), LIMITS[command][name])
    option = f"--{name.replace('_', '-')}"

    assert run(command, _manifest()).exit_code == 0
    assert _Collector.arguments[name] == inspect.signature(method).parameters[name].default
    assert run(command, _manifest(), option, "7").exit_code == 0
    assert _Collector.arguments[name] == 7


@pytest.mark.parametrize(
    ("command", "option"),
    [("aws", "--max-findings"), ("okta", "--max-mfa-users"), ("snowflake", "--login-history-max-rows")],
)
def test_a_limit_below_one_is_a_usage_error(run: Run, command: str, option: str) -> None:
    assert run(command, _manifest(), option, "0").exit_code == 2


def test_allow_incomplete_does_not_cover_a_failed_run(run: Run, tmp_path: Path) -> None:
    missing = tmp_path / "missing" / "findings.json"
    result = run("okta", _incomplete(), "--allow-incomplete", "--output", str(missing))
    assert result.exit_code == 1
    assert "could not write findings to" in result.output
    assert REASON in _reasons(result)
    assert not missing.parent.exists()


def test_a_record_that_cannot_be_written_exits_1_and_leaves_no_pair(
    run: Run, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    output = tmp_path / "findings.json"
    assert run("okta", _manifest(), "--output", str(output)).exit_code == 0
    replace = os.replace

    def refuse_the_record(source: Path, target: Path) -> None:
        if Path(target) == manifest_path(output):
            raise PermissionError
        replace(source, target)

    monkeypatch.setattr(collection_io.os, "replace", refuse_the_record)
    result = run("okta", _incomplete(), "--allow-incomplete", "--output", str(output))
    assert result.exit_code == 1, result.output
    assert "run record" in result.output and "Traceback" not in result.output
    assert REASON in _reasons(result)
    assert [path.name for path in tmp_path.iterdir()] == ["findings.json"]


def test_a_device_as_output_says_that_there_is_no_record(run: Run, tmp_path: Path) -> None:
    result = run("okta", _incomplete(), "--output", os.devnull)
    assert result.exit_code == 4, result.output
    assert "no run record" in _reasons(result).lower()
    assert REASON in _reasons(result)


def test_the_output_names_both_files(run: Run, tmp_path: Path) -> None:
    result = run("okta", _manifest(), "--output", str(tmp_path / "findings.json"))
    text = "".join(result.stdout.split())
    assert "Wrote1findingsto" in text
    assert "findings.json.manifest.json" in text


# ``ocsf`` refuses a file with anything it cannot read, so there is no partial result to report.
# ``convert`` collects nothing.
WITHOUT_THE_FLAG = {"ocsf", "convert"}


def test_every_collect_command_offers_allow_incomplete() -> None:
    group = typer.main.get_command(collect.app)
    offered = {
        name: any("--allow-incomplete" in parameter.opts for parameter in command.params)
        for name, command in group.commands.items()  # type: ignore[attr-defined]
    }
    assert offered == {name: name not in WITHOUT_THE_FLAG for name in offered}
    assert len(offered) > len(WITHOUT_THE_FLAG)


@pytest.mark.parametrize("command", [name for name in COMMANDS if "postgres" in name or "mysql" in name])
def test_the_test_that_writes_runs_only_with_its_option(run: Run, command: str) -> None:
    assert run(command, _manifest()).exit_code == 0
    assert _Collector.arguments["active_write_test"] is False
    assert run(command, _manifest(), "--active-write-test").exit_code == 0
    assert _Collector.arguments["active_write_test"] is True


@pytest.mark.parametrize("adapter", ["sqlite", "mssql", "oracle"])
def test_an_adapter_without_the_test_refuses_the_option(run: Run, adapter: str) -> None:
    """Otherwise the operator would believe that the test ran."""
    command = next(name for name in COMMANDS if adapter in name)
    result = run(command, _manifest(), "--active-write-test")
    assert result.exit_code == 2
    assert "postgres and mysql only" in _reasons(result)
