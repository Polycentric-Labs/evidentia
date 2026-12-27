"""The fuzz build runs on an older Python, so pip must choose the dependency releases for it."""

from __future__ import annotations

import importlib.util
import subprocess
from pathlib import Path

import pytest
from evidentia_core._python_support import missing_release
from packaging.requirements import Requirement
from packaging.utils import canonicalize_name

FUZZ_BUILD = Path(__file__).resolve().parents[3] / ".clusterfuzzlite"
PACKAGES = ["evidentia-core[ocsf]", "evidentia-collectors"]


@pytest.fixture
def script():
    spec = importlib.util.spec_from_file_location("fuzz_install_requirements", FUZZ_BUILD / "install_requirements.py")
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.fixture
def fixed_metadata(monkeypatch, script):
    metadata = {
        "evidentia-core": [
            "jsonschema>=4.23",
            'tomli>=2; python_version < "3"',
            'py-ocsf-models>=0.9.0; extra == "ocsf"',
            'openpyxl>=3.1; extra == "xlsx"',
        ],
        "evidentia-collectors": ["Evidentia_Core>=0.13", "httpcore==1.0.9"],
    }
    # importlib.metadata accepts any spelling of a name, so the stand-in does too.
    monkeypatch.setattr(script, "requires", lambda name: metadata[canonicalize_name(name)])
    return metadata


def _pip(
    monkeypatch, script, *, without_release: tuple[str, ...] = (), index_down: bool = False, install_status: int = 1
) -> list[list[str]]:
    """Replace pip: the install returns the given status, and a probe prints what pip prints in that case."""
    calls: list[list[str]] = []

    def run(command, **_options):
        calls.append(command)
        if "--dry-run" not in command:
            return subprocess.CompletedProcess(command, install_status)
        requirement = command[-1]
        errors = []
        if requirement in without_release:
            skipped = "2026.12.2 Requires-Python >=3.12"
            errors.append(f"Ignored the following versions that require a different python version: {skipped}")
        if requirement in without_release or index_down:
            errors.append(
                f"Could not find a version that satisfies the requirement {requirement} (from versions: none)"
            )
            errors.append(f"No matching distribution found for {requirement}")
        stderr = "".join(f"ERROR: {error}\n" for error in errors)
        return subprocess.CompletedProcess(command, int(bool(errors)), "", stderr)

    monkeypatch.setattr(script.subprocess, "run", run)
    return calls


def test_the_named_extra_and_the_markers_decide(script, fixed_metadata):
    assert script.third_party_requirements(["evidentia-core[ocsf]"]) == ["jsonschema>=4.23", "py-ocsf-models>=0.9.0"]
    assert script.third_party_requirements(["evidentia-core"]) == ["jsonschema>=4.23"]


def test_our_own_packages_are_left_out(script, fixed_metadata):
    assert script.third_party_requirements(PACKAGES) == [
        "httpcore==1.0.9",
        "jsonschema>=4.23",
        "py-ocsf-models>=0.9.0",
    ]


def test_an_extra_that_one_of_our_packages_asks_of_another_is_kept(script, fixed_metadata):
    fixed_metadata["evidentia-collectors"] = ["evidentia-core[xlsx]>=0.13"]
    assert "openpyxl>=3.1" in script.third_party_requirements(PACKAGES)


def test_the_real_packages_give_their_requirements(script):
    names = {Requirement(line).name for line in script.third_party_requirements(PACKAGES)}
    assert {"jsonschema", "httpcore"} <= names
    assert ("py-ocsf-models" in names) == (missing_release("py-ocsf-models") is None)
    assert "sigstore" not in names, "an extra nobody named was installed"
    assert not {name for name in names if name.startswith("evidentia")}


def test_pip_resolves_without_the_flag(monkeypatch, script, fixed_metadata):
    calls = _pip(monkeypatch, script, install_status=0)
    assert script.main(PACKAGES) == 0
    assert [call[4:] for call in calls] == [["httpcore==1.0.9", "jsonschema>=4.23", "py-ocsf-models>=0.9.0"]]


def test_a_requirement_without_a_release_is_named(monkeypatch, script, fixed_metadata, capsys):
    _pip(monkeypatch, script, without_release=("httpcore==1.0.9",))
    assert script.main(PACKAGES) == 1
    message = capsys.readouterr().err
    assert "pip finds no release for Python 3." in message
    assert "httpcore==1.0.9" in message
    assert "jsonschema" not in message


@pytest.mark.parametrize("index_down", [False, True], ids=["index-answers", "index-down"])
def test_another_failure_blames_no_requirement(monkeypatch, script, fixed_metadata, capsys, index_down):
    """Without an index pip finds no release of anything, which says nothing about the Python version."""
    _pip(monkeypatch, script, index_down=index_down)
    assert script.main(PACKAGES) == 1
    message = capsys.readouterr().err
    assert "Its output is above" in message
    assert "no release" not in message


def test_the_build_script_keeps_the_flag_away_from_dependencies():
    """On December 25, 2026 the flag made pip pick an rpds-py release that had dropped Python 3.11."""
    build = (FUZZ_BUILD / "build.sh").read_text(encoding="utf-8").replace("\\\n", " ")
    commands = [line for line in build.splitlines() if not line.lstrip().startswith("#")]
    flagged = [line for line in commands if "--ignore-requires-python" in line]
    assert len(flagged) == 1
    assert "--no-deps" in flagged[0]
    assert any("install_requirements.py" in line and '"evidentia-core[ocsf]"' in line for line in commands)
