"""Decision logic of ``scripts/check_container_access.py``.

A fake engine and a fake server stand in for Docker, so these tests start no
container. The workflows run the script against a real image.
"""

from __future__ import annotations

import importlib.util
import json
import re
import sys
from collections.abc import Callable
from pathlib import Path
from types import ModuleType
from typing import Any

import pytest
import yaml

REPO_ROOT = Path(__file__).resolve().parents[3]
SCRIPT = REPO_ROOT / "scripts" / "check_container_access.py"
IMAGE = "evidentia:test"
PACKAGES = {
    name: f"/opt/venv/lib/python3.13/site-packages/{name}" for name in ("evidentia", "evidentia_api", "evidentia_core")
}

Answer = Callable[[str, str | None], int]


@pytest.fixture(scope="module")
def script() -> ModuleType:
    spec = importlib.util.spec_from_file_location("check_container_access_under_test", SCRIPT)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


class FakeDocker:
    """Answers the commands the script uses and remembers them."""

    def __init__(self, version: str = "0.14.0", running: str = "true") -> None:
        self.version = version
        self.running = running
        self.calls: list[tuple[str, ...]] = []

    def __call__(self, *arguments: str) -> str:
        self.calls.append(arguments)
        match arguments[0]:
            case "run" if "--entrypoint" in arguments:
                return json.dumps({"version": self.version, "packages": PACKAGES})
            case "port":
                return "127.0.0.1:49153"
            case "inspect":
                return self.running
            case "logs":
                return "ModuleNotFoundError: No module named 'something_new'"
        return ""

    def started(self) -> list[tuple[str, ...]]:
        return [call for call in self.calls if call[0] == "run" and "--detach" in call]

    def names(self, command: str) -> list[str]:
        if command == "run":
            return [call[call.index("--name") + 1] for call in self.started()]
        return [call[-1] for call in self.calls if call[0] == command]


def secure(path: str, bearer: str | None) -> int:
    return 200 if path == "/api/health" or bearer else 401


@pytest.fixture
def run(script: ModuleType, monkeypatch: pytest.MonkeyPatch) -> Callable[..., int]:
    """Run the script against a fake engine and a server that answers with ``answer``."""

    def _run(docker: FakeDocker, answer: Answer = secure, *options: str) -> int:
        def status_of(url: str, bearer: str | None = None) -> int:
            address = "http://127.0.0.1:49153"
            assert url.startswith(address)
            return answer(url.removeprefix(address), bearer)

        monkeypatch.setattr(script, "docker", docker)
        monkeypatch.setattr(script, "status_of", status_of)
        monkeypatch.setattr(script.time, "sleep", lambda _seconds: None)
        result = script.main([IMAGE, *options])
        assert isinstance(result, int)
        return result

    return _run


def test_an_image_that_refuses_strangers_passes(run: Callable[..., int], capsys: pytest.CaptureFixture[str]) -> None:
    assert run(FakeDocker()) == 0
    lines = capsys.readouterr().out.splitlines()
    assert lines[1:] == [
        "ok    defaults: GET /api/health without a token: 200, expected 200",
        "ok    defaults: GET /api/poam/items without a token: 401, expected 401",
        "ok    token file: GET /api/health without a token: 200, expected 200",
        "ok    token file: GET /api/poam/items without a token: 401, expected 401",
        "ok    token file: GET /api/poam/items with the token: 200, expected 200",
    ]


@pytest.mark.parametrize(
    ("answer", "failures"),
    [
        pytest.param(
            lambda _path, _bearer: 200,
            [
                "defaults: GET /api/poam/items without a token: 200, expected 401",
                "token file: GET /api/poam/items without a token: 200, expected 401",
            ],
            id="open to everybody",
        ),
        pytest.param(
            lambda path, _bearer: 200 if path == "/api/health" else 401,
            ["token file: GET /api/poam/items with the token: 401, expected 200"],
            id="refuses its own token",
        ),
        pytest.param(
            lambda _path, bearer: 200 if bearer else 401,
            [
                "defaults: GET /api/health without a token: 401, expected 200",
                "token file: GET /api/health without a token: 401, expected 200",
            ],
            id="health is closed",
        ),
        pytest.param(
            lambda path, bearer: 200 if path == "/api/health" else 500 if bearer else 401,
            ["token file: GET /api/poam/items with the token: 500, expected 200"],
            id="the route breaks",
        ),
        pytest.param(
            lambda path, bearer: 200 if path == "/api/health" or bearer else 403,
            [
                "defaults: GET /api/poam/items without a token: 403, expected 401",
                "token file: GET /api/poam/items without a token: 403, expected 401",
            ],
            id="a refusal of the wrong kind",
        ),
    ],
)
def test_every_other_answer_fails(
    run: Callable[..., int], capsys: pytest.CaptureFixture[str], answer: Answer, failures: list[str]
) -> None:
    assert run(FakeDocker(), answer) == 1
    lines = capsys.readouterr().out.splitlines()
    assert [line.removeprefix("FAIL  ") for line in lines if line.startswith("FAIL")] == failures


def test_the_first_container_runs_with_the_defaults_of_the_image(run: Callable[..., int]) -> None:
    docker = FakeDocker()
    run(docker)
    defaults, with_file = docker.started()
    assert defaults[-1] == with_file[-1] == IMAGE, "the image runs its own command"
    assert not {"--env", "--mount", "--entrypoint", "--network"} & set(defaults)
    assert "EVIDENTIA_API_AUTH_TOKEN_FILE=/run/evidentia/token" in with_file
    assert any(option.endswith(",target=/run/evidentia/token,readonly") for option in with_file)


def test_the_requests_come_from_outside_the_container(run: Callable[..., int]) -> None:
    docker = FakeDocker()
    run(docker)
    assert all(call[call.index("--publish") + 1] == "127.0.0.1::8000" for call in docker.started())
    assert "exec" not in {call[0] for call in docker.calls}


def test_the_token_is_never_shown(run: Callable[..., int], capsys: pytest.CaptureFixture[str]) -> None:
    docker = FakeDocker()
    seen: set[str] = set()

    def answer(path: str, bearer: str | None) -> int:
        seen.update({bearer} if bearer else ())
        return secure(path, bearer)

    run(docker, answer)
    assert len(seen) == 1
    (bearer,) = seen
    output = capsys.readouterr()
    assert bearer not in output.out + output.err
    assert not any(bearer in argument for call in docker.calls for argument in call)


def test_both_containers_are_removed(run: Callable[..., int]) -> None:
    docker = FakeDocker()
    run(docker, lambda _path, _bearer: 200)
    assert len(set(docker.names("run"))) == 2
    assert docker.names("rm") == docker.names("run")


def test_a_server_that_does_not_start_fails_and_shows_its_log(
    run: Callable[..., int], capsys: pytest.CaptureFixture[str]
) -> None:
    def refuse(_path: str, _bearer: str | None) -> int:
        raise ConnectionRefusedError

    docker = FakeDocker(running="false")
    assert run(docker, refuse) == 1
    assert "No module named 'something_new'" in capsys.readouterr().err
    assert docker.names("rm") == docker.names("run")


def test_a_server_that_never_answers_is_given_up(
    run: Callable[..., int],
    script: ModuleType,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    clock = iter(range(0, 10_000, 10))
    monkeypatch.setattr(script.time, "monotonic", lambda: next(clock))

    def hang(_path: str, _bearer: str | None) -> int:
        raise TimeoutError

    docker = FakeDocker()
    assert run(docker, hang) == 1
    assert "the server did not start" in capsys.readouterr().err
    assert docker.names("rm") == docker.names("run")


def test_a_failing_engine_fails_the_check(
    script: ModuleType, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr(script.subprocess, "run", lambda *_args, **_options: _Finished(125, "", "no such image"))
    assert script.main([IMAGE]) == 1
    assert "docker run failed: no such image" in capsys.readouterr().err


class _Finished:
    def __init__(self, returncode: int, stdout: str, stderr: str) -> None:
        self.returncode, self.stdout, self.stderr = returncode, stdout, stderr


@pytest.mark.parametrize(
    ("version", "mounted"),
    [("0.13.3", True), ("0.9.9", True), ("0.14.0", False), ("0.14.0rc1", False), ("0.14.1", False), ("1.0.0", False)],
)
def test_the_sources_replace_only_an_older_release(run: Callable[..., int], version: str, mounted: bool) -> None:
    docker = FakeDocker(version=version)
    assert run(docker, secure, "--mount-sources-before", "0.14.0") == 0
    for call in docker.started():
        mounts = {option for option in call if option.endswith("site-packages/evidentia_api,readonly")}
        assert bool(mounts) is mounted


def test_an_older_release_is_checked_as_it_is_without_the_option(run: Callable[..., int]) -> None:
    docker = FakeDocker(version="0.13.3")
    run(docker)
    assert not any("site-packages" in option for call in docker.started() for option in call)


def test_the_sources_cover_every_package_of_the_image(script: ModuleType, tmp_path: Path) -> None:
    for name in PACKAGES:
        folder = tmp_path / "packages" / name.replace("_", "-") / "src" / name
        folder.mkdir(parents=True)
        (folder / "__init__.py").touch()
    options = script.source_mounts(PACKAGES, tmp_path)
    assert options[::2] == ["--mount"] * 3
    for name, option in zip(PACKAGES, options[1::2], strict=True):
        source = tmp_path / "packages" / name.replace("_", "-") / "src" / name
        assert option == f"type=bind,source={source},target={PACKAGES[name]},readonly"


def test_a_package_that_the_checkout_lacks_is_an_error(script: ModuleType, tmp_path: Path) -> None:
    with pytest.raises(script.CheckError, match="evidentia"):
        script.source_mounts(PACKAGES, tmp_path)


def test_a_version_that_cannot_be_read_is_an_error(run: Callable[..., int], capsys: pytest.CaptureFixture[str]) -> None:
    assert run(FakeDocker(version="unknown"), secure, "--mount-sources-before", "0.14.0") == 1
    assert "unknown" in capsys.readouterr().err


def _steps(workflow: str) -> list[dict[str, Any]]:
    text = (REPO_ROOT / ".github" / "workflows" / workflow).read_text(encoding="utf-8")
    steps: list[dict[str, Any]] = yaml.load(text, Loader=yaml.BaseLoader)["jobs"]["build"]["steps"]
    return steps


STEP = "Smoke test access from outside the container"


@pytest.mark.parametrize(
    ("workflow", "after", "before", "step"),
    [
        pytest.param(
            "container-build.yml",
            "Build image (load into local Docker, not pushed)",
            None,
            {
                "name": STEP,
                "if": "steps.relevant.outputs.relevant == 'true'",
                "run": "python scripts/check_container_access.py evidentia:smoke --mount-sources-before 0.14.0",
            },
            id="container-build",
        ),
        pytest.param(
            "release.yml",
            "Build container image from local wheels (load, not pushed)",
            "Save validated image as an artifact",
            {"name": STEP, "run": "python scripts/check_container_access.py evidentia:rc"},
            id="release",
        ),
    ],
)
def test_the_workflow_checks_the_image_it_built(
    workflow: str, after: str, before: str | None, step: dict[str, str]
) -> None:
    steps = _steps(workflow)
    names = [entry.get("name") for entry in steps]
    position = names.index(STEP)
    assert steps[position] == step
    assert names.index(after) < position
    if before is not None:
        assert position < names.index(before)


def test_a_change_to_the_script_runs_the_container_build() -> None:
    (relevance,) = (step["run"] for step in _steps("container-build.yml") if step.get("id") == "relevant")
    (pattern,) = re.findall(r"grep -qE '(\^\([^']+)'; then", relevance)
    assert re.search(pattern, "scripts/check_container_access.py")
    assert not re.search(pattern, "scripts/check_docs_health.py")


class _Response:
    status = 200

    def __enter__(self) -> _Response:
        return self

    def __exit__(self, *_exception: Any) -> None:
        return None


def test_an_error_status_is_an_answer(script: ModuleType, monkeypatch: pytest.MonkeyPatch) -> None:
    requests: list[Any] = []

    class Opener:
        def open(self, request: Any, timeout: float) -> _Response:
            requests.append(request)
            if not request.has_header("Authorization"):
                raise script.urllib.error.HTTPError(request.full_url, 401, "", {}, None)
            return _Response()

    monkeypatch.setattr(script.urllib.request, "build_opener", lambda *_handlers: Opener())
    assert script.status_of("http://127.0.0.1:49153/api/poam/items") == 401
    assert script.status_of("http://127.0.0.1:49153/api/poam/items", "abc") == 200
    assert requests[1].get_header("Authorization") == "Bearer abc"
