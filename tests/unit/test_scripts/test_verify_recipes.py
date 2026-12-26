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
PAGE = "docs/verification.md"
SIGNATURE = "cosign container image signature"
PROVENANCE = "https://slsa.dev/provenance/v1"
# How each shell continues a command on the next line.
CONTINUATION = {"bash": "\\\n", "powershell": "`\n"}


def read(name: str) -> str:
    return (ROOT / name).read_text(encoding="utf-8")


def script(step_name: str) -> str:
    """Return the script of the only step whose name starts with `step_name`."""
    steps = yaml.safe_load(read(WORKFLOW))["jobs"]["verify-published-recipes"]["steps"]
    [found] = [step["run"] for step in steps if step["name"].startswith(step_name)]
    return found


def cosign(subcommand: str, text: str, shell: str = "bash") -> list[str]:
    """Return the arguments of the only such command on our image, with the tag as a placeholder."""
    joined = text.replace(CONTINUATION[shell], " ")
    [command] = re.findall(rf'cosign {subcommand} "?ghcr\.io/polycentric-labs/evidentia:[^\n>]*', joined)
    return [re.sub(r"\$\{TAG\}|__TAG__|v\d+\.\d+\.\d+", "<tag>", arg) for arg in shlex.split(command)]


def published(subcommand: str) -> list[tuple[str, list[str]]]:
    """Return the shell and the arguments of every such command on the page."""
    blocks = re.findall(r"^```(\w*)\n(.*?)^```$", read(PAGE), re.MULTILINE | re.DOTALL)
    return [(shell, cosign(subcommand, block, shell)) for shell, block in blocks if f"cosign {subcommand} " in block]


def required() -> list[tuple[str, str]]:
    """Return the file and the token of every check in the drift guard."""
    lines = script("Assert docs still publish").splitlines()
    return [(name, token) for _, name, token in (shlex.split(line) for line in lines if line.startswith("require "))]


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


@pytest.mark.parametrize(("subcommand", "step"), [("verify", "Recipe 2 "), ("verify-attestation", "Recipe 3 ")])
def test_the_workflow_runs_the_published_cosign_commands(subcommand: str, step: str) -> None:
    tested = cosign(subcommand, script(step))
    assert published(subcommand) == [("bash", tested), ("powershell", tested)]


def test_the_release_body_gives_the_same_signature_command() -> None:
    assert cosign("verify", read(".github/workflows/release.yml")) == cosign("verify", script("Recipe 2 "))


def test_every_token_that_the_workflow_requires_is_published() -> None:
    assert required()
    assert [(name, token) for name, token in required() if token not in read(name)] == []


@pytest.mark.parametrize("continuation", CONTINUATION.values(), ids=CONTINUATION)
def test_the_guard_notices_a_command_without_the_flag(continuation: str) -> None:
    """The prose explains the flag, so its name stays on the page when a command loses it."""
    page = read(PAGE)
    changed = page.replace(f"  --new-bundle-format=false {continuation}", "")
    assert changed != page
    assert [token for name, token in required() if name == PAGE and token not in changed]
