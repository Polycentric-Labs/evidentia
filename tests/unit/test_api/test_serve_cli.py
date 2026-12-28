"""``evidentia serve``: what it hands to the server process and what it tells the operator."""

from __future__ import annotations

import logging
import subprocess
import threading
import time
import webbrowser
from pathlib import Path
from typing import Any

import pytest
from evidentia.cli.main import app as cli
from evidentia_api.app import create_app
from evidentia_api.cli import serve
from evidentia_core.security.atomic_write import atomic_write_text
from typer.testing import CliRunner

CONFIG_VARIABLE = "EVIDENTIA_API_CONFIG_FILE"
ROLE_VARIABLE = "EVIDENTIA_API_LOOPBACK_ROLE"
LOOPBACK_BINDS = ["127.0.0.1", "127.0.0.2", "localhost", "::1"]
NETWORK_BINDS = ["0.0.0.0", "::", "192.0.2.10", "evidentia.internal"]


@pytest.fixture(autouse=True)
def _clean_environment(monkeypatch: pytest.MonkeyPatch) -> None:
    for name in (
        *(CONFIG_VARIABLE, ROLE_VARIABLE, "EVIDENTIA_API_AUTH_TOKEN_FILE", "EVIDENTIA_RBAC_POLICY_FILE"),
        *("EVIDENTIA_API_JSON_LOGS", "EVIDENTIA_API_LOG_LEVEL"),
    ):
        monkeypatch.delenv(name, raising=False)


@pytest.fixture
def spawned(monkeypatch: pytest.MonkeyPatch) -> list[dict[str, str]]:
    """Record the environment of every server process instead of starting one."""
    environments: list[dict[str, str]] = []

    class Process:
        def __init__(self, command: list[str], *, env: dict[str, str], **_: Any) -> None:
            environments.append(env)

        def wait(self) -> int:
            return 0

    monkeypatch.setattr(subprocess, "Popen", Process)
    return environments


# -- the loopback role --


@pytest.mark.parametrize("role", ["deny", "reader", "editor", "admin"])
def test_the_flag_reaches_the_server(spawned: list[dict[str, str]], role: str) -> None:
    result = CliRunner().invoke(cli, ["serve", "--no-browser", "--loopback-role", role])
    assert result.exit_code == 0, result.output
    assert [env[ROLE_VARIABLE] for env in spawned] == [role]


def test_the_flag_wins_over_the_variable(spawned: list[dict[str, str]], monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv(ROLE_VARIABLE, "admin")
    assert serve(open_browser=False, loopback_role="reader") == 0
    assert [env[ROLE_VARIABLE] for env in spawned] == ["reader"]


def test_the_variable_alone_is_passed_on(spawned: list[dict[str, str]], monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv(ROLE_VARIABLE, "deny")
    assert serve(open_browser=False) == 0
    assert [env[ROLE_VARIABLE] for env in spawned] == ["deny"]


def test_an_unknown_role_on_the_command_line_starts_nothing(spawned: list[dict[str, str]]) -> None:
    result = CliRunner().invoke(cli, ["serve", "--no-browser", "--loopback-role", "owner"])
    assert result.exit_code == 2
    assert "owner" in result.output
    assert spawned == []


def test_an_unknown_role_in_the_variable_starts_nothing(
    spawned: list[dict[str, str]], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv(ROLE_VARIABLE, "owner")
    result = CliRunner().invoke(cli, ["serve", "--no-browser"])
    assert result.exit_code == 1
    output = " ".join(result.output.split())
    assert f"{ROLE_VARIABLE} is 'owner', which is not one of: deny, reader, editor, admin." in output
    assert spawned == []


# -- the lists of the operator --


@pytest.mark.parametrize(
    ("variable", "value"),
    [
        ("EVIDENTIA_COLLECTOR_ALLOWED_HOSTS", "vantaa=api.example.com"),
        ("EVIDENTIA_COLLECTOR_KEY_DIR", "keys"),
        ("EVIDENTIA_TRUSTED_PROXIES", "proxy.example.com"),
    ],
)
def test_a_list_that_cannot_be_right_starts_nothing(
    spawned: list[dict[str, str]], monkeypatch: pytest.MonkeyPatch, variable: str, value: str
) -> None:
    monkeypatch.setenv(variable, value)
    result = CliRunner().invoke(cli, ["serve", "--no-browser"])
    assert result.exit_code == 1
    assert variable in result.output


def test_an_unknown_mode_of_the_evidence_store_starts_nothing(
    spawned: list[dict[str, str]], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("EVIDENTIA_EVIDENCE_STORE_MODE", "everyone")
    result = CliRunner().invoke(cli, ["serve", "--no-browser"])
    assert result.exit_code == 1
    assert 'EVIDENTIA_EVIDENCE_STORE_MODE must be "owner" or "group"' in " ".join(result.output.split())
    assert "Nothing was saved" not in result.output
    assert spawned == []


# -- the token file --


def test_the_token_file_reaches_the_server(spawned: list[dict[str, str]], tmp_path: Path) -> None:
    token_file = tmp_path / "token"
    token_file.touch()
    result = CliRunner().invoke(cli, ["serve", "--no-browser", "--auth-token-file", str(token_file)])
    assert result.exit_code == 0, result.output
    assert [env["EVIDENTIA_API_AUTH_TOKEN_FILE"] for env in spawned] == [str(token_file)]


# -- the configuration file --


def test_the_named_configuration_reaches_the_server(
    spawned: list[dict[str, str]], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)
    Path("of-this-server.yaml").write_text("organization: Synthetic Co\n", encoding="utf-8")
    result = CliRunner().invoke(cli, ["--config", "of-this-server.yaml", "serve", "--no-browser"])
    assert result.exit_code == 0, result.output
    assert [env.get(CONFIG_VARIABLE) for env in spawned] == [str(tmp_path / "of-this-server.yaml")]


def test_the_server_can_save_the_named_configuration(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """Windows does not replace a file that the launcher still has open."""
    named = tmp_path / "named.yaml"
    named.write_text("organization: Named Co\n", encoding="utf-8")

    class Server:
        def __init__(self, command: list[str], *, env: dict[str, str], **_: Any) -> None:
            atomic_write_text(Path(env[CONFIG_VARIABLE]), "organization: Saved Co\n")

        def wait(self) -> int:
            return 0

    monkeypatch.setattr(subprocess, "Popen", Server)
    result = CliRunner().invoke(cli, ["--config", str(named), "serve", "--no-browser"])
    assert result.exit_code == 0, (result.exception, result.output)
    assert named.read_text(encoding="utf-8") == "organization: Saved Co\n"


def test_without_a_named_configuration_the_server_looks_for_it(
    spawned: list[dict[str, str]], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """So a file that is written after the start counts too."""
    monkeypatch.chdir(tmp_path)
    (tmp_path / "evidentia.yaml").write_text("organization: Synthetic Co\n", encoding="utf-8")
    result = CliRunner().invoke(cli, ["serve", "--no-browser"])
    assert result.exit_code == 0, result.output
    assert [CONFIG_VARIABLE in env for env in spawned] == [False]


# -- the response headers --

HEADERS_VARIABLE = "EVIDENTIA_API_SECURITY_HEADERS"


@pytest.mark.parametrize(
    ("arguments", "inherited", "expected"),
    [
        ([], None, None),
        ([], "1", "1"),
        ([], "0", "0"),
        (["--host", "0.0.0.0"], None, "1"),
        (["--security-headers"], "0", "1"),
        (["--no-security-headers"], None, "0"),
        (["--no-security-headers"], "1", "0"),
        (["--host", "0.0.0.0", "--no-security-headers"], None, "0"),
    ],
)
def test_the_header_choice_reaches_the_server(
    spawned: list[dict[str, str]],
    monkeypatch: pytest.MonkeyPatch,
    arguments: list[str],
    inherited: str | None,
    expected: str | None,
) -> None:
    """Unset means the default of the server: everything but HSTS."""
    if inherited is None:
        monkeypatch.delenv(HEADERS_VARIABLE, raising=False)
    else:
        monkeypatch.setenv(HEADERS_VARIABLE, inherited)
    result = CliRunner().invoke(cli, ["serve", "--no-browser", *arguments])
    assert result.exit_code == 0, result.output
    assert [env.get(HEADERS_VARIABLE) for env in spawned] == [expected]


# -- what the operator reads at startup --


def _access_lines(caplog: pytest.LogCaptureFixture, **arguments: Any) -> list[tuple[str, str]]:
    """Start the server and return the lines that say who gets in."""
    caplog.clear()
    with caplog.at_level(logging.INFO, logger="evidentia_api.cli"):
        assert serve(open_browser=False, security_headers=False, **arguments) == 0
    lines = [(record.levelname, record.getMessage()) for record in caplog.records]
    return [(level, message) for level, message in lines if not message.startswith("Spawning:")]


@pytest.mark.usefixtures("spawned")
@pytest.mark.parametrize("host", NETWORK_BINDS)
@pytest.mark.parametrize("inherited", [None, "", "  "])
def test_a_network_bind_without_a_token_warns_that_requests_will_be_refused(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture, host: str, inherited: str | None
) -> None:
    if inherited is not None:
        monkeypatch.setenv("EVIDENTIA_API_AUTH_TOKEN_FILE", inherited)
    [(level, message)] = _access_lines(caplog, host=host)
    assert level == "WARNING"
    assert host in message
    assert "Unauthenticated requests" in message
    assert "will be refused" in message
    assert "--auth-token-file" in message
    assert "EVIDENTIA_API_AUTH_TOKEN_FILE" in message


@pytest.mark.usefixtures("spawned")
@pytest.mark.parametrize("source", ["argument", "variable"])
def test_a_network_bind_with_a_token_warns_about_plain_http(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture, source: str
) -> None:
    if source == "variable":
        monkeypatch.setenv("EVIDENTIA_API_AUTH_TOKEN_FILE", "token.txt")
        lines = _access_lines(caplog, host="0.0.0.0")
    else:
        lines = _access_lines(caplog, host="0.0.0.0", auth_token_file="token.txt")
    [(level, message)] = lines
    assert level == "WARNING"
    assert "0.0.0.0" in message
    assert "TLS" in message
    assert "will be refused" not in message


@pytest.mark.usefixtures("spawned")
@pytest.mark.parametrize("host", LOOPBACK_BINDS)
@pytest.mark.parametrize("role", ["deny", "reader", "editor", "admin"])
def test_a_loopback_bind_says_which_role_a_local_caller_has(
    caplog: pytest.LogCaptureFixture, host: str, role: str
) -> None:
    [(level, message)] = _access_lines(caplog, host=host, loopback_role=role)
    assert level == "INFO"
    assert f"'{role}'" in message
    assert "--loopback-role" in message


@pytest.mark.usefixtures("spawned")
def test_a_loopback_bind_with_a_policy_file_says_that_the_policy_decides(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    monkeypatch.setenv("EVIDENTIA_RBAC_POLICY_FILE", "policy.yaml")
    [(level, message)] = _access_lines(caplog, loopback_role="admin")
    assert level == "INFO"
    assert "default_role" in message
    assert "admin" not in message
    assert "--loopback-role has no effect" in message


@pytest.mark.usefixtures("spawned")
@pytest.mark.parametrize(
    ("policy", "role", "setting"),
    [
        ("{default_role: reader}", "reader", "default_role"),
        ("{identities: {alice: editor}}", "deny", "default_role"),
        ("{tenants: {acme: {default_role: editor}}, default_tenant: acme}", "editor", "default_role"),
        # A caller without a name belongs to no tenant here, so it gets nothing from acme's default_role.
        ("{tenants: {acme: {default_role: editor}}}", "deny", "default_tenant"),
        ("{tenants: {acme: {default_role: editor}}, default_tenant: globex}", "deny", "default_tenant"),
    ],
)
def test_a_loopback_bind_with_a_policy_file_names_the_role_that_counts_and_the_setting_behind_it(
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
    tmp_path: Path,
    policy: str,
    role: str,
    setting: str,
) -> None:
    path = tmp_path / "policy.yaml"
    path.write_text(policy, encoding="utf-8")
    monkeypatch.setenv("EVIDENTIA_RBAC_POLICY_FILE", str(path))
    [(level, message)] = _access_lines(caplog, loopback_role="admin")
    assert level == "INFO"
    assert f"the role '{role}'" in message
    assert [name for name in ("default_role", "default_tenant") if name in message] == [setting]
    assert "admin" not in message
    assert "--loopback-role has no effect" in message


@pytest.mark.usefixtures("spawned")
def test_a_loopback_bind_with_a_token_names_no_role(caplog: pytest.LogCaptureFixture) -> None:
    # Every caller needs the token then, so there is no local caller to talk about.
    assert _access_lines(caplog, auth_token_file="token.txt") == []


# -- the address that the browser opens --


@pytest.mark.usefixtures("spawned")
@pytest.mark.parametrize(
    ("host", "address"),
    [
        ("127.0.0.1", "http://127.0.0.1:8123"),
        ("localhost", "http://localhost:8123"),
        ("::1", "http://[::1]:8123"),
        ("192.0.2.10", "http://192.0.2.10:8123"),
        # The server does not take a wildcard in the Host header for a loopback name, so it would refuse
        # what the console asks for.
        ("0.0.0.0", "http://127.0.0.1:8123"),
        ("::", "http://[::1]:8123"),
    ],
)
def test_the_browser_opens_an_address_that_works(monkeypatch: pytest.MonkeyPatch, host: str, address: str) -> None:
    opened: list[str] = []
    monkeypatch.setattr(webbrowser, "open", opened.append)
    monkeypatch.setattr(time, "sleep", lambda _seconds: None)
    before = set(threading.enumerate())
    assert serve(host=host, port=8123) == 0
    for thread in set(threading.enumerate()) - before:
        thread.join(timeout=10)
    assert opened == [address]


# -- the log --

JSON_VARIABLE = "EVIDENTIA_API_JSON_LOGS"
LEVEL_VARIABLE = "EVIDENTIA_API_LOG_LEVEL"


@pytest.mark.parametrize(
    ("options", "json_logs", "level"),
    [
        ([], None, None),
        (["--json-logs"], "1", None),
        (["--verbose"], None, "debug"),
        (["--quiet"], None, "error"),
        (["--json-logs", "--verbose"], "1", "debug"),
    ],
)
def test_the_options_for_the_log_reach_the_server(
    spawned: list[dict[str, str]], options: list[str], json_logs: str | None, level: str | None
) -> None:
    result = CliRunner().invoke(cli, [*options, "serve", "--no-browser"])
    assert result.exit_code == 0, result.output
    assert [(env.get(JSON_VARIABLE), env.get(LEVEL_VARIABLE)) for env in spawned] == [(json_logs, level)]


def test_the_variables_for_the_log_are_passed_on_unless_an_option_says_otherwise(
    spawned: list[dict[str, str]], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv(JSON_VARIABLE, "1")
    monkeypatch.setenv(LEVEL_VARIABLE, "warning")
    for options in ([], ["--verbose"]):
        assert CliRunner().invoke(cli, [*options, "serve", "--no-browser"]).exit_code == 0
    assert [(env[JSON_VARIABLE], env[LEVEL_VARIABLE]) for env in spawned] == [("1", "warning"), ("1", "debug")]


def test_a_level_that_does_not_exist_starts_nothing(
    spawned: list[dict[str, str]], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv(LEVEL_VARIABLE, "loud")
    result = CliRunner().invoke(cli, ["serve", "--no-browser"])
    assert result.exit_code == 1
    output = " ".join(result.output.split())
    assert f"{LEVEL_VARIABLE} is 'loud', which is not one of: debug, info, warning, error, critical." in output
    assert spawned == []
    with pytest.raises(ValueError, match=LEVEL_VARIABLE):
        create_app()
