"""``scripts/run_osv_scan.py`` promises to scan the SBOM that the release publishes."""

from __future__ import annotations

import shlex
import subprocess
import sys
from pathlib import Path

import pytest

from ._workflow_step import ROOT, find_step

if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from scripts import run_osv_scan


def without_output_and_interpreter(words: list[str]) -> list[str]:
    output = words.index("-o")
    return words[:output] + words[output + 2 : -1]


@pytest.mark.parametrize(
    ("workflow", "job", "step"),
    [
        ("release.yml", "build", "Generate CycloneDX SBOM"),
        ("post-publish-rescan.yml", "pypi-rescan", "Build a CycloneDX SBOM"),
    ],
)
def test_every_sbom_comes_from_the_same_command(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, workflow: str, job: str, step: str
) -> None:
    """Another version or another option could list other components than the release does."""
    calls: list[list[str]] = []

    def record(command: list[str], check: bool) -> subprocess.CompletedProcess[str]:
        calls.append(command)
        return subprocess.CompletedProcess(command, 0)

    monkeypatch.setattr(subprocess, "run", record)
    assert run_osv_scan.generate_sbom(tmp_path / "a.json")
    [command] = calls
    assert command[:3] == ["uvx", "--from", f"cyclonedx-bom=={run_osv_scan.CYCLONEDX_BOM_VERSION}"]
    assert command[-1] == sys.executable

    script = find_step(workflow, job, step)["run"].replace("\\\n", " ")
    [line] = [line for line in script.splitlines() if line.startswith("uvx ")]
    assert without_output_and_interpreter(shlex.split(line)) == without_output_and_interpreter(command)
