"""One table says which role every command and every REST operation needs."""

from __future__ import annotations

from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
import typer
import yaml
from evidentia.cli import _rbac
from evidentia.cli.main import app
from evidentia_core.operations import COMMANDS, OPERATIONS, ROUTES
from evidentia_core.rbac import RBACPolicy, Role
from evidentia_core.rbac.policy import ACTION_MIN_ROLE
from surface import api_operations, checked_actions, leaf_commands
from typer.main import get_command
from typer.testing import CliRunner

PARITY = Path(__file__).parents[2] / "docs" / "cli-gui-parity.yaml"
THREATS = Path(__file__).parents[2] / "examples" / "traceability-DEMO-example.yaml"

# Permission is checked inside the handler, because it depends on the request body.
HANDLER_DECIDES = {"POST /api/collect/release-cadence", "POST /api/conmon/release-series"}


@pytest.fixture(scope="module")
def commands() -> dict[str, Any]:
    return dict(leaf_commands(get_command(app)))


@pytest.fixture(scope="module")
def routes() -> dict[str, list[str]]:
    from evidentia_api.app import create_app

    return dict(api_operations(create_app().routes))


def _give_everybody(monkeypatch: pytest.MonkeyPatch, role: Role) -> None:
    monkeypatch.setattr(_rbac, "get_rbac_policy", lambda: RBACPolicy(default_role=role))
    monkeypatch.setattr(_rbac, "get_rbac_identity", lambda: "someone")


def test_the_table_lists_every_command(commands: dict[str, Any]) -> None:
    assert len(commands) > 100, "the walk found too few commands"
    assert sorted(commands.keys() - COMMANDS.keys()) == [], "a command without a row in evidentia_core.operations"
    assert sorted(COMMANDS.keys() - commands.keys()) == [], "a row for a command that does not exist"


def test_the_table_lists_every_rest_operation(routes: dict[str, list[str]]) -> None:
    assert len(routes) > 130, "the walk found too few operations"
    assert sorted(routes.keys() - ROUTES.keys()) == [], "an operation without a row in evidentia_core.operations"
    assert sorted(ROUTES.keys() - routes.keys()) == [], "a row for an operation that does not exist"


def test_no_command_and_no_operation_has_two_rows() -> None:
    named = [row.command for row in OPERATIONS if row.command]
    assert len(named) == len(set(named)) == len(COMMANDS)
    listed = [route for row in OPERATIONS for route in row.routes]
    assert len(listed) == len(set(listed)) == len(ROUTES)


def test_a_row_without_a_role_says_why() -> None:
    for row in OPERATIONS:
        assert row.command or row.routes, row
        if row.action is None:
            assert len(row.open_because) > 20, row
        else:
            assert row.action in ACTION_MIN_ROLE and not row.open_because, row


def test_every_command_checks_the_role_of_its_row_once(commands: dict[str, Any]) -> None:
    expected = {name: [row.action] if row.action else [] for name, row in COMMANDS.items()}
    assert {name: checked_actions(command) for name, command in commands.items()} == expected


def test_a_role_below_the_one_in_the_table_is_refused(
    commands: dict[str, Any], monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], tmp_path: Path
) -> None:
    """The refusal comes before the command looks at a single argument, so none are given here."""
    monkeypatch.chdir(tmp_path)  # a command that is not refused may write files where it stands
    below = {"read": Role.DENY, "write": Role.READER, "admin": Role.EDITOR}
    for name, row in COMMANDS.items():
        if row.action is None:
            continue
        _give_everybody(monkeypatch, below[row.action])
        command = commands[name]
        with pytest.raises(typer.Exit) as stopped, command.context_class(command).scope():
            command.callback()
        assert stopped.value.exit_code == 77, name
        assert f"action={row.action}" in capsys.readouterr().err, name


def _smoke(folder: Path, *options: str) -> list[str]:
    return ["eval", "stub-smoke", "--output", str(folder / "out.json"), *options]


def _emit(folder: Path, *options: str) -> list[str]:
    return ["traceability", "emit", "--input", str(THREATS), "--output", str(folder / "out.json"), *options]


@pytest.fixture
def signed(monkeypatch: pytest.MonkeyPatch) -> list[Path]:
    """Collect what would go to Sigstore, whose log is public."""
    files: list[Path] = []

    def sign(path: Path, *_: Any, **__: Any) -> Path:
        files.append(path)
        return path.with_suffix(".sigstore.json")

    monkeypatch.setattr("evidentia_eval.signing.sign_file", sign)
    monkeypatch.setattr("evidentia.cli.traceability.sigstore_sign_file", sign)
    for name in ("GITHUB_ACTIONS", "ACTIONS_ID_TOKEN_REQUEST_TOKEN", "ACTIONS_ID_TOKEN_REQUEST_URL"):
        monkeypatch.delenv(name, raising=False)
    return files


@pytest.mark.parametrize(
    ("role", "arguments", "code"),
    [
        (Role.READER, _smoke, 0),
        (Role.READER, lambda folder: _smoke(folder, "--no-sign"), 0),
        # Without a file there is nothing to sign.
        (Role.READER, lambda folder: ["eval", "stub-smoke", "--sign"], 0),
        (Role.READER, lambda folder: _smoke(folder, "--sign"), 77),
        (Role.EDITOR, lambda folder: _smoke(folder, "--sign"), 0),
        (Role.READER, _emit, 0),
        (Role.READER, lambda folder: _emit(folder, "--sign-with-sigstore"), 77),
        (Role.EDITOR, lambda folder: _emit(folder, "--sign-with-sigstore"), 0),
    ],
)
def test_a_signature_in_a_public_log_needs_an_editor(
    role: Role,
    arguments: Callable[[Path], list[str]],
    code: int,
    signed: list[Path],
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    _give_everybody(monkeypatch, role)
    given = arguments(tmp_path)

    done = CliRunner().invoke(app, given)

    assert done.exit_code == code, (done.output, done.exception)
    assert bool(signed) == (role is Role.EDITOR)
    if code == 77:
        assert "action=write" in done.stderr
        assert not (tmp_path / "out.json").exists(), "a refused command has done nothing"


def test_a_signature_that_the_job_makes_on_its_own_needs_an_editor_too(
    signed: list[Path], monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """With a credential in GitHub Actions, `eval stub-smoke` signs without being asked."""
    for name, value in {
        "GITHUB_ACTIONS": "true",
        "ACTIONS_ID_TOKEN_REQUEST_TOKEN": "a" * 16,
        "ACTIONS_ID_TOKEN_REQUEST_URL": "https://token.example.com",
    }.items():
        monkeypatch.setenv(name, value)
    monkeypatch.setattr("evidentia_core.oscal.sigstore.sigstore_available", lambda: True)

    _give_everybody(monkeypatch, Role.READER)
    assert CliRunner().invoke(app, _smoke(tmp_path)).exit_code == 77
    assert signed == []
    assert CliRunner().invoke(app, _smoke(tmp_path, "--no-sign")).exit_code == 0

    _give_everybody(monkeypatch, Role.EDITOR)
    assert CliRunner().invoke(app, _smoke(tmp_path)).exit_code == 0
    assert len(signed) == 1


def test_the_open_commands_run_for_everybody(monkeypatch: pytest.MonkeyPatch) -> None:
    _give_everybody(monkeypatch, Role.DENY)
    assert {name for name, row in COMMANDS.items() if row.action is None} == {
        "serve",
        "version",
        "doctor",
        "mcp doctor",
    }
    assert CliRunner().invoke(app, ["version"]).exit_code == 0
    assert CliRunner().invoke(app, ["poam", "delete", "--help"]).exit_code == 0
    assert CliRunner().invoke(app, ["poam", "list"]).exit_code == 77


def test_a_command_that_nobody_listed_needs_an_administrator(monkeypatch: pytest.MonkeyPatch) -> None:
    from evidentia.cli._operations import guard_commands

    fresh = typer.Typer()
    group = typer.Typer()
    group.command()(lambda: None)
    group.command("made-up")(lambda: typer.echo("ran"))
    fresh.add_typer(group, name="gap")
    guard_commands(fresh)
    _give_everybody(monkeypatch, Role.EDITOR)
    assert CliRunner().invoke(fresh, ["gap", "made-up"]).exit_code == 77
    _give_everybody(monkeypatch, Role.ADMIN)
    assert CliRunner().invoke(fresh, ["gap", "made-up"]).stdout == "ran\n"


def test_guarding_twice_checks_once(commands: dict[str, Any]) -> None:
    from evidentia.cli._operations import guard_commands

    guard_commands(app)
    again = dict(leaf_commands(get_command(app)))
    assert checked_actions(again["poam delete"]) == ["admin"]


def test_a_command_and_its_rest_counterpart_need_the_same_role(routes: dict[str, list[str]]) -> None:
    rows = yaml.safe_load(PARITY.read_text(encoding="utf-8"))["commands"]
    by_route = {route.replace(":path}", "}"): route for route in routes}
    differing = {}
    compared = 0
    for row in rows:
        command = COMMANDS[row["cli"]]
        if row["api"] is None or command.action is None:
            continue
        compared += 1
        route = by_route[row["api"]]
        # An operation without a gate of its own is still closed to a caller who may not read.
        gate = routes[route] or ["read"]
        if gate != [command.action]:
            differing[row["cli"]] = (command.action, gate)
    assert compared > 100
    assert differing == {}


def test_every_rest_operation_asks_for_the_role_of_its_row(routes: dict[str, list[str]]) -> None:
    changing = {route for route, row in ROUTES.items() if row.action in {"write", "admin"}}
    assert {route for route in changing if not routes[route]} == set()
    for route, gates in routes.items():
        expected = ROUTES[route].action
        assert gates == [expected] or (not gates and expected in {"read", None}), (route, gates, expected)
    ungated = {route for route, gates in routes.items() if not gates and not route.startswith("GET ")}
    assert ungated == HANDLER_DECIDES


def test_only_the_probes_are_open_on_the_rest_side() -> None:
    from evidentia_api.auth_middleware import UNAUTHENTICATED_PATHS

    # The schema and its two viewers are plain Starlette routes and no operations.
    viewers = {"/api/openapi.json", "/api/docs", "/api/redoc"}
    assert {route.partition(" ")[2] for route, row in ROUTES.items() if row.action is None} == (
        set(UNAUTHENTICATED_PATHS) - viewers
    )


def test_a_policy_file_that_cannot_be_read_stops_the_command(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from evidentia.cli._rbac_lifecycle import _reset_rbac_cache

    broken = tmp_path / "policy.yaml"
    broken.write_text("identities: [\n", encoding="utf-8")
    try:
        for path in (broken, tmp_path / "missing.yaml"):
            _reset_rbac_cache()
            monkeypatch.setenv("EVIDENTIA_RBAC_POLICY_FILE", str(path))
            result = CliRunner().invoke(app, ["poam", "list"])
            assert result.exit_code == 1, result.output
            assert "EVIDENTIA_RBAC_POLICY_FILE" in result.stderr
            assert result.stdout == ""
            assert CliRunner().invoke(app, ["version"]).exit_code == 0
    finally:
        _reset_rbac_cache()
