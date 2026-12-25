"""Keep the weekly recipe workflow in step with the commands that the project publishes."""

import json
import re
import shlex
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[3]
WORKFLOW = ".github/workflows/verify-recipes.yml"
SIGNATURE = "cosign container image signature"
PROVENANCE = "https://slsa.dev/provenance/v1"


def read(name: str) -> str:
    return (ROOT / name).read_text(encoding="utf-8")


def script(step_name: str) -> str:
    """Return the script of the only step whose name starts with `step_name`."""
    steps = yaml.safe_load(read(WORKFLOW))["jobs"]["verify-published-recipes"]["steps"]
    [found] = [step["run"] for step in steps if step["name"].startswith(step_name)]
    return found


def cosign(subcommand: str, text: str) -> list[str]:
    """Return the arguments of the first such command on our image, with the tag as a placeholder."""
    match = re.search(rf'cosign {subcommand} "?ghcr\.io/polycentric-labs/evidentia:(?:.*\\\n)+.*', text)
    assert match, f"no cosign {subcommand} command"
    published, _, _ = match.group().partition(">")
    args = shlex.split(published.replace("\\\n", " "))
    return [re.sub(r"\$\{TAG\}|__TAG__|v\d+\.\d+\.\d+", "<tag>", arg) for arg in args]


@pytest.mark.parametrize(
    ("types", "accepted"),
    [
        ([SIGNATURE], True),
        ([PROVENANCE], False),
        ([SIGNATURE, PROVENANCE], False),
        ([], False),
    ],
)
def test_only_the_image_signature_passes(tmp_path: Path, types: list[str], accepted: bool) -> None:
    """cosign has exited 0 with nothing but the build provenance (GHSA-8984-84r5-8mvx)."""
    [check] = re.findall(r"^python3 - <<'PY'\n(.*?)^PY$", script("Recipe 2 "), re.MULTILINE | re.DOTALL)
    payloads = [{"critical": {"type": kind}} for kind in types]
    (tmp_path / "cosign-verify.json").write_text(json.dumps(payloads), encoding="utf-8")
    result = subprocess.run([sys.executable, "-c", check], cwd=tmp_path, capture_output=True, text=True, check=False)
    assert (result.returncode == 0) is accepted, result.stderr
    assert accepted or "::error::cosign verify returned" in result.stderr


def test_the_workflow_runs_the_published_cosign_commands() -> None:
    page = read("docs/verification.md")
    signature = cosign("verify", script("Recipe 2 "))
    assert signature == cosign("verify", page)
    assert signature == cosign("verify", read(".github/workflows/release.yml"))
    assert cosign("verify-attestation", script("Recipe 3 ")) == cosign("verify-attestation", page)


def test_every_token_that_the_workflow_requires_is_published() -> None:
    lines = script("Assert docs still publish").splitlines()
    required = [shlex.split(line)[1:] for line in lines if line.startswith("require ")]
    assert required
    assert [(name, token) for name, token in required if token not in read(name)] == []
