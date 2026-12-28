"""The container pins must be compared with the lock package by package, and be refreshable."""

import importlib.util
import re
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

REPO_ROOT = Path(__file__).resolve().parents[2]
SCRIPT = REPO_ROOT / "scripts" / "check_requirements_drift.py"


def _lock_entry(name: str, version: str, source: str = '{ registry = "https://pypi.org/simple" }') -> str:
    return f'[[package]]\nname = "{name}"\nversion = "{version}"\nsource = {source}\n'


def _run(tmp_path: Path, lock_text: str, requirements_text: str, *args: str) -> subprocess.CompletedProcess[str]:
    lock = tmp_path / "uv.lock"
    requirements = tmp_path / "requirements.txt"
    lock.write_text(lock_text, encoding="utf8")
    requirements.write_text(requirements_text, encoding="utf8")
    return subprocess.run(
        [
            sys.executable,
            "-I",
            "-B",
            str(SCRIPT),
            *args,
            "--uv-lock",
            str(lock),
            "--requirements",
            str(requirements),
        ],
        capture_output=True,
        text=True,
        check=False,
    )


@pytest.fixture
def drift():
    """Import the script as a module, for the parts a subprocess cannot reach."""
    spec = importlib.util.spec_from_file_location("check_requirements_drift_under_test", SCRIPT)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.mark.parametrize(
    ("locked", "container", "expected"),
    [("4.13.0", "4.15.1", 1), ("4.15.1", "4.13.0", 1), ("4.15.1", "4.15.1", 0)],
)
def test_strict_default_detects_anyio_drift(tmp_path, locked, container, expected):
    result = _run(tmp_path, _lock_entry("anyio", locked), f"anyio=={container}\n", "--strict")
    assert result.returncode == expected
    assert result.stderr == ""
    assert "anyio" in result.stdout
    if expected:
        assert locked in result.stdout and container in result.stdout
        assert "FAIL: version drift detected" in result.stdout
    else:
        assert "PASS: no version drift detected" in result.stdout


@pytest.mark.parametrize("package", ["filelock", "litellm", "starlette", "a-package-nobody-listed"])
def test_every_shared_package_is_compared_without_being_listed(tmp_path, package):
    """In December 2026 the container file held 30 filelock advisories and one litellm
    advisory while this check passed, because neither name was on its list of nine."""
    result = _run(tmp_path, _lock_entry(package, "2.0.0"), f"{package}==1.0.0 \\\n    --hash=sha256:00\n", "--strict")
    assert result.returncode == 1
    assert f"{package}: DRIFT" in result.stdout


@pytest.mark.parametrize(
    ("lock_name", "pin"),
    [("uvicorn", "uvicorn[standard]"), ("ruamel-yaml", "ruamel.yaml"), ("typing-extensions", "typing_extensions")],
)
def test_pins_with_extras_or_unnormalized_names_are_matched(tmp_path, lock_name, pin):
    result = _run(tmp_path, _lock_entry(lock_name, "2.0.0"), f"{pin}==1.0.0 \\\n    --hash=sha256:00\n", "--strict")
    assert result.returncode == 1
    assert f"{lock_name}: DRIFT" in result.stdout


def test_workspace_packages_are_not_drift(tmp_path):
    """The container installs the last published release; the lock holds the working version."""
    lock = _lock_entry("evidentia-core", "0.14.0", '{ editable = "packages/evidentia-core" }')
    result = _run(
        tmp_path, lock + _lock_entry("anyio", "4.15.1"), "evidentia-core==0.13.3\nanyio==4.15.1\n", "--strict"
    )
    assert result.returncode == 0
    assert "evidentia-core" not in result.stdout


def test_a_pin_the_lock_does_not_hold_is_reported_and_does_not_fail(tmp_path):
    result = _run(tmp_path, _lock_entry("anyio", "4.15.1"), "anyio==4.15.1\nuvloop==0.23.0\n", "--strict")
    assert result.returncode == 0
    assert "uvloop: in requirements (0.23.0) but NOT in uv.lock" in result.stdout


def test_any_version_the_lock_holds_for_a_package_is_accepted(tmp_path):
    """uv.lock lists a package more than once when markers split the resolution."""
    lock = _lock_entry("numpy", "2.4.0") + _lock_entry("numpy", "2.5.5")
    result = _run(tmp_path, lock, "numpy==2.4.0\n", "--strict")
    assert result.returncode == 0


def test_packages_option_narrows_the_comparison(tmp_path):
    lock = _lock_entry("anyio", "4.15.1") + _lock_entry("filelock", "4.3.2")
    result = _run(tmp_path, lock, "anyio==4.15.1\nfilelock==4.2.6\n", "--strict", "--packages", "anyio")
    assert result.returncode == 0
    assert "filelock" not in result.stdout


def test_an_empty_comparison_is_an_error_not_a_pass(tmp_path):
    """A parser that matches nothing must not report that nothing drifted."""
    result = _run(tmp_path, _lock_entry("anyio", "4.15.1"), "# no pins here\n", "--strict")
    assert result.returncode == 2
    assert "PASS" not in result.stdout


def test_drift_message_names_the_refresh_command(tmp_path):
    result = _run(tmp_path, _lock_entry("anyio", "2"), "anyio==1\n")
    assert result.returncode == 0
    assert "WARNING: version drift detected" in result.stdout
    assert "scripts/check_requirements_drift.py --refresh" in result.stdout


class _Recorder:
    """Stand in for subprocess.run: record each command and play the container's part."""

    def __init__(self, compiled: str | None, returncode: int = 0) -> None:
        self.commands: list[list[str]] = []
        self.inputs: dict[str, str] = {}
        self.compiled = compiled
        self.returncode = returncode

    def __call__(self, command, **kwargs):
        self.commands.append(list(command))
        if command[0] == "uv":
            exported = "# exported by uv\nanyio==4.15.1\nfilelock==4.3.2 ; python_version >= '3.12'\n"
            return subprocess.CompletedProcess(command, 0, stdout=exported, stderr="")
        host_dir = Path(command[command.index("--volume") + 1].rsplit(":", 1)[0])
        self.inputs = {p.name: p.read_text(encoding="utf-8") for p in host_dir.iterdir()}
        if self.compiled is not None:
            (host_dir / "requirements.txt").write_text(self.compiled, encoding="utf-8")
        return subprocess.CompletedProcess(command, self.returncode, stdout="", stderr="resolver said no")


@pytest.fixture
def docker_dir(tmp_path):
    folder = tmp_path / "docker"
    folder.mkdir()
    (folder / "requirements.in").write_text("evidentia[gui]==0.13.3\nurllib3>=2.7.0\n", encoding="utf-8")
    (folder / "requirements.txt").write_text("anyio==1\n", encoding="utf-8")
    return folder


def test_refresh_resolves_in_the_pinned_image_against_the_lock(drift, docker_dir, monkeypatch):
    recorder = _Recorder("anyio==4.15.1 \\\n    --hash=sha256:00\n")
    monkeypatch.setattr(drift.subprocess, "run", recorder)
    assert drift.refresh(docker_dir / "requirements.txt") == 0

    export, compile_command = recorder.commands
    assert export[:3] == ["uv", "export", "--locked"]
    image = next(part for part in compile_command if part.startswith("python:"))
    assert f"FROM {image} AS base-builder" in (REPO_ROOT / "Dockerfile").read_text(encoding="utf-8")
    shell = compile_command[-1]
    for flag in ("--generate-hashes", "--upgrade", "--no-emit-find-links", "--constraint=constraints.txt"):
        assert flag in shell
    assert recorder.inputs["requirements.in"].startswith("evidentia[gui]==0.13.3\n")
    assert "#" not in recorder.inputs["constraints.txt"]
    assert "filelock==4.3.2" in recorder.inputs["constraints.txt"]
    written = (docker_dir / "requirements.txt").read_bytes()
    assert written == b"anyio==4.15.1 \\\n    --hash=sha256:00\n"


@pytest.mark.parametrize(
    ("compiled", "returncode"),
    [(None, 1), ("partial==1\n", 1), (None, 0), ("anyio==4.15.1\n", 0)],
    ids=["failed", "failed-with-partial-output", "no-output", "output-without-hashes"],
)
def test_a_failed_refresh_leaves_the_committed_file_alone(drift, docker_dir, monkeypatch, compiled, returncode):
    monkeypatch.setattr(drift.subprocess, "run", _Recorder(compiled, returncode))
    assert drift.refresh(docker_dir / "requirements.txt") == 2
    assert (docker_dir / "requirements.txt").read_text(encoding="utf-8") == "anyio==1\n"


@pytest.mark.parametrize(
    "file", [".github/workflows/container-build.yml", ".github/workflows/release.yml", "scripts/bump_version.py"]
)
def test_refresh_uses_the_pip_tools_release_of_every_other_place(drift, file):
    """Two pip-tools releases can format or resolve the same input differently."""
    text = (REPO_ROOT / file).read_text(encoding="utf-8")
    assert set(re.findall(r"pip install -q pip-tools==([0-9.]+)", text)) == {drift.PIP_TOOLS_VERSION}


def test_the_page_shows_every_install_of_the_dockerfile():
    """The page went on showing one install for months after the Dockerfile had got a second one."""
    page = (REPO_ROOT / "docs" / "dockerfile-pinning.md").read_text(encoding="utf-8")
    [today] = re.findall(r"^## How the image installs its packages\n(.*?)^## ", page, re.MULTILINE | re.DOTALL)
    install = re.compile(r"^(?:COPY docker/|RUN .*pip install ).*$", re.MULTILINE)
    expected = install.findall((REPO_ROOT / "Dockerfile").read_text(encoding="utf-8"))
    assert len(expected) == 5
    assert install.findall(today) == expected


def test_the_weekly_rescan_fails_on_an_advisory_in_the_committed_pins():
    """The script and docs/dockerfile-pinning.md name this scan as the check that fails."""
    path = REPO_ROOT / ".github" / "workflows" / "post-publish-rescan.yml"
    jobs = yaml.safe_load(path.read_text(encoding="utf-8"))["jobs"].values()
    [job] = [job for job in jobs if any("--lockfile docker/requirements.txt" in s.get("run", "") for s in job["steps"])]
    *before, scan = job["steps"]
    command = " ".join(line.rstrip("\\") for line in scan["run"].splitlines() if not line.startswith("#"))
    assert " ".join(command.split()) == (
        "osv-scanner scan source --config osv-scanner.toml --lockfile docker/requirements.txt"
    )
    # No other step's failure can skip the scan, and nothing swallows its result.
    assert [step["name"].split(" (")[0] for step in before] == ["Checkout", "Install osv-scanner"]
    assert {"needs", "if", "continue-on-error"}.isdisjoint(job.keys() | scan.keys())
