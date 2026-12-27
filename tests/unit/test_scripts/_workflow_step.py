"""Run the script of a workflow step the way the Ubuntu runner does.

The script comes out of the YAML, so a test covers the text that will run. Commands that reach a
registry, an index or an API are replaced by stand-ins, which are Bash bodies given by the test. A
command without a stand-in stops the step.
"""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import sys
from collections.abc import Mapping
from dataclasses import dataclass
from functools import cache
from pathlib import Path
from typing import Any

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[3]

_EXPRESSION = re.compile(r"\$\{\{\s*(.*?)\s*\}\}")
_ARGUMENT, _CALL = "\x1f", "\x1e"
_NEVER_FOR_REAL = ("cosign", "curl", "docker", "gh", "git", "npm", "osv-scanner", "pip", "uv", "uvx")
_DEFAULT_TOOLS = {
    **{name: 'echo "no stand-in for this command" >&2; exit 97' for name in _NEVER_FOR_REAL},
    "python": 'exec "$STEP_PYTHON" "$@"',
    "python3": 'exec "$STEP_PYTHON" "$@"',
    "sleep": ":",
}


@dataclass(frozen=True)
class Outcome:
    """What a step left behind."""

    returncode: int
    log: str
    outputs: dict[str, str]
    calls: list[list[str]]

    def calls_of(self, *command: str) -> list[list[str]]:
        """The arguments after ``command`` for each call that starts with it."""
        size = len(command)
        return [call[size:] for call in self.calls if tuple(call[:size]) == command]


@cache
def workflow(name: str) -> dict[str, Any]:
    return yaml.safe_load((ROOT / ".github/workflows" / name).read_text(encoding="utf-8"))


def find_step(name: str, job: str, step_name: str) -> dict[str, Any]:
    """The only step of the job whose name starts with ``step_name``."""
    steps = workflow(name)["jobs"][job]["steps"]
    [found] = [step for step in steps if step.get("name", "").startswith(step_name)]
    return found


@cache
def _bash() -> str | None:
    """The Bash that stands for the runner's, which has version 5 and the GNU tools."""
    if sys.platform.startswith("linux"):
        bash = shutil.which("bash")
        assert bash is not None, "Linux has to run these steps"
        return bash
    if sys.platform == "win32":
        # The bash.exe in System32 is the WSL launcher and cannot read these paths.
        for folder in filter(None, (os.environ.get("PROGRAMFILES"), os.environ.get("LOCALAPPDATA"))):
            for inside in ("Git", "Programs/Git"):
                if (bash_exe := Path(folder) / inside / "usr/bin/bash.exe").is_file():
                    return str(bash_exe)
    return None


def _need_bash() -> str:
    bash = _bash()
    if bash is None:
        pytest.skip(
            "Git Bash is not installed"
            if sys.platform == "win32"
            else "these steps run on Ubuntu, and this system has Bash 3.2 and the BSD tools"
        )
    return bash


def _options(source: Mapping[str, Any], job: Mapping[str, Any], step: Mapping[str, Any]) -> list[str]:
    """The options that GitHub passes to Bash. Only an explicit ``shell: bash`` turns pipefail on."""
    levels = (step, job.get("defaults", {}).get("run", {}), source.get("defaults", {}).get("run", {}))
    shell = next((level["shell"] for level in levels if "shell" in level), None)
    assert shell in (None, "bash"), f"unexpected shell {shell}"
    return ["-e"] if shell is None else ["--noprofile", "--norc", "-e", "-o", "pipefail"]


def _write_tools(folder: Path, tools: Mapping[str, str], script: str) -> None:
    record = r"""{ printf '%s\x1f' "${0##*/}" "$@"; printf '\x1e'; } >> "$STEP_CALLS" """
    for tool, body in {**_DEFAULT_TOOLS, **tools}.items():
        if tool in tools or re.search(rf"\b{re.escape(tool)}\b", script):
            target = folder / tool
            target.write_text(f"#!/usr/bin/env bash\n{record}\n{body}\n", encoding="utf-8", newline="\n")
            target.chmod(0o755)


def run_step(
    root: Path,
    name: str,
    job: str,
    step_name: str,
    *,
    given: Mapping[str, str] | None = None,
    runner: Mapping[str, str] | None = None,
    tools: Mapping[str, str] | None = None,
) -> Outcome:
    """Run one step in ``root/work``.

    ``given`` has a value for each ``${{ expression }}`` that the step uses, ``runner`` the
    variables that GitHub sets itself, and ``tools`` the stand-ins.
    """
    source = workflow(name)
    job_source = source["jobs"][job]
    step = find_step(name, job, step_name)
    bash = _need_bash()

    def fill(text: object) -> str:
        return _EXPRESSION.sub(lambda match: (given or {})[match[1]], str(text))

    work, temp, bin_dir = (root / part for part in ("work", "temp", "bin"))
    for folder in (work, temp, bin_dir):
        folder.mkdir(parents=True, exist_ok=True)
    files = {key: temp / key.lower() for key in ("GITHUB_OUTPUT", "GITHUB_ENV", "GITHUB_STEP_SUMMARY", "STEP_CALLS")}
    for path in files.values():
        path.write_text("", encoding="utf-8")

    environment = {
        key: os.environ[key]
        for key in ("PATH", "SystemRoot", "WINDIR", "COMSPEC", "PATHEXT", "TEMP", "TMP", "HOME", "USERPROFILE")
        if key in os.environ
    }
    environment.update(
        {
            "LANG": "C.UTF-8",
            "PYTHONIOENCODING": "utf-8",
            "RUNNER_TEMP": temp.as_posix(),
            "STEP_PYTHON": Path(sys.executable).as_posix(),
            **{key: path.as_posix() for key, path in files.items()},
            **(runner or {}),
        }
    )
    for level in (source, job_source, step):
        environment.update({key: fill(value) for key, value in level.get("env", {}).items()})

    script = fill(step["run"])
    _write_tools(bin_dir, tools or {}, script)
    first = bin_dir.as_posix()
    if sys.platform == "win32":
        # PATH is colon-separated for Git Bash, and Windows does not list the tools of Git Bash.
        first = f"/{first[0].lower()}{first[2:]}:/usr/bin"
    step_file = temp / "step.sh"
    step_file.write_text(f"PATH='{first}':\"$PATH\"\n{script}", encoding="utf-8", newline="\n")
    done = subprocess.run(
        [bash, *_options(source, job_source, step), step_file.as_posix()],
        cwd=work,
        env=environment,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        check=False,
        timeout=120,
    )
    recorded = files["STEP_CALLS"].read_text(encoding="utf-8").split(_CALL)[:-1]
    outputs = files["GITHUB_OUTPUT"].read_text(encoding="utf-8").splitlines()
    return Outcome(
        returncode=done.returncode,
        log=done.stdout.decode("utf-8", "replace"),
        outputs=dict(line.split("=", 1) for line in outputs),
        calls=[call.split(_ARGUMENT)[:-1] for call in recorded],
    )
