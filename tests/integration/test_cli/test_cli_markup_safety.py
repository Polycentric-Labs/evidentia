"""Identifiers echoed by the CLI are markup-escaped (v0.13.0 review, probe-core LOW)."""

from __future__ import annotations

import sys

import httpx
import pytest
from evidentia.cli import integrations
from evidentia.cli.main import app
from evidentia_integrations.jira import JiraClient, JiraConfig
from typer.testing import CliRunner


@pytest.fixture()
def runner() -> CliRunner:
    return CliRunner()


@pytest.mark.parametrize("verb", ["show", "license-info", "where"])
def test_catalog_verbs_echo_hostile_framework_ids_safely(runner: CliRunner, verb: str) -> None:
    result = runner.invoke(app, ["catalog", verb, "[/x]nope[link=https://evil.example]"])
    assert result.exit_code != 0
    assert "Traceback" not in result.output
    assert "MarkupError" not in result.output


def test_catalog_crosswalk_echoes_hostile_ids_safely(runner: CliRunner) -> None:
    result = runner.invoke(app, ["catalog", "crosswalk", "[/x]src", "AC-2", "--to", "[/y]dst"])
    assert "Traceback" not in result.output
    assert "MarkupError" not in result.output


def test_an_error_of_a_server_cannot_add_a_line_of_the_command(
    runner: CliRunner, monkeypatch: pytest.MonkeyPatch
) -> None:
    message = "Forbidden\n\nJira connection OK\n  project_name: [green]Security[/green]"
    config = JiraConfig(base_url="https://jira.example", email="a@example.com", api_token="unused", project_key="SEC")
    refusal = httpx.MockTransport(lambda _: httpx.Response(403, json={"errorMessages": [message]}))
    client = JiraClient(config, http=httpx.Client(transport=refusal, base_url=config.base_url))
    monkeypatch.setattr(integrations, "_build_client", lambda: client)
    result = runner.invoke(app, ["integrations", "jira", "test"])
    assert result.exit_code == 1
    first, *further = result.output.splitlines()
    assert first.startswith("Jira connection failed: [HTTP 403]")
    assert first.endswith("Forbidden")
    assert [line for line in further if not line.startswith("  |")] == []
    assert "  | Jira connection OK" in further


@pytest.mark.parametrize(
    ("module", "arguments", "package"),
    [
        ("evidentia_collectors.aws", ["collect", "aws"], "evidentia-collectors[aws]"),
        ("evidentia_api.cli", ["serve"], "evidentia[gui]"),
        (
            "evidentia_integrations.powerbi",
            ["integrations", "powerbi", "publish", "--gaps=g", "--workspace-id=w", "--tenant-id=t", "--client-id=c"],
            "evidentia-integrations[powerbi]",
        ),
    ],
)
def test_the_hint_for_a_missing_extra_names_it(
    runner: CliRunner, monkeypatch: pytest.MonkeyPatch, module: str, arguments: list[str], package: str
) -> None:
    monkeypatch.setitem(sys.modules, module, None)  # The import then fails.
    result = runner.invoke(app, arguments)
    assert result.exit_code == 1
    assert f"'{package}'" in "".join(result.output.split())
