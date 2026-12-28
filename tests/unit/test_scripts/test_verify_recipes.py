"""Keep the weekly recipe workflow in step with the commands that the project publishes."""

import json
import re
import shlex
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

from ._workflow_step import Outcome, run_step

ROOT = Path(__file__).resolve().parents[3]
WORKFLOW = ".github/workflows/verify-recipes.yml"
PAGE = "docs/verification.md"
SIGNATURE = "cosign container image signature"
PROVENANCE = "https://slsa.dev/provenance/v1"
IMAGE = "ghcr.io/polycentric-labs/evidentia"
# The address of the images from v0.7.5 to v0.9.0, before the repository moved to the organization.
OLD_IMAGE = "ghcr.io/allenfbyrd/evidentia"
# How each shell continues a command on the next line.
CONTINUATION = {"bash": "\\\n", "powershell": "`\n"}


def read(name: str) -> str:
    return (ROOT / name).read_text(encoding="utf-8")


def script(step_name: str) -> str:
    """Return the script of the only step whose name starts with `step_name`."""
    steps = yaml.safe_load(read(WORKFLOW))["jobs"]["verify-published-recipes"]["steps"]
    [found] = [step["run"] for step in steps if step["name"].startswith(step_name)]
    return found


def cosign(subcommand: str, text: str, shell: str = "bash", image: str = IMAGE) -> list[str]:
    """Return the arguments of the only such command on `image`, with the tag as a placeholder."""
    joined = text.replace(CONTINUATION[shell], " ")
    [command] = re.findall(rf'cosign {subcommand} "?{re.escape(image)}:[^\n>]*', joined)
    return [re.sub(r"\$\{TAG\}|\$TAG|__TAG__|v\d+\.\d+\.\d+", "<tag>", arg) for arg in shlex.split(command)]


def published(subcommand: str, image: str = IMAGE) -> list[tuple[str, list[str]]]:
    """Return the shell and the arguments of every such command on the page.

    A block that does not name the old address has to hold the command for the current one.
    """
    blocks = [
        (shell, block)
        for shell, block in re.findall(r"^```(\w*)\n(.*?)^```$", read(PAGE), re.MULTILINE | re.DOTALL)
        if f"cosign {subcommand} " in block and (OLD_IMAGE in block) is (image == OLD_IMAGE)
    ]
    return [(shell, cosign(subcommand, block, shell, image)) for shell, block in blocks]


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


def test_an_old_image_takes_the_same_command_with_the_old_owner() -> None:
    owner = re.compile("polycentric-labs(?=/evidentia)", re.IGNORECASE)
    expected = [owner.sub("allenfbyrd", arg) for arg in cosign("verify", script("Recipe 2 "))]
    assert published("verify", OLD_IMAGE) == [("bash", expected), ("powershell", expected)]


def test_the_provenance_of_an_old_image_is_read_from_the_registry() -> None:
    """GitHub answers 404 for these attestations since the move, so gh needs the copy beside the image."""
    command = f"gh attestation verify oci://{OLD_IMAGE}:$TAG -R allenfbyrd/evidentia --bundle-from-oci"
    assert read(PAGE).splitlines().count(command) == len(CONTINUATION)


def test_the_page_says_that_the_old_address_gets_no_updates() -> None:
    [section] = re.findall(r"^## Images from v0\.7\.5 to v0\.9\.0\n(.*?)^## ", read(PAGE), re.MULTILINE | re.DOTALL)
    assert "gets no updates" in section
    assert IMAGE in section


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


def resolve(root: Path, asked_for: str = "", latest: str = "v0.13.3") -> Outcome:
    gh = f"""
        [ "$1 $3 $4" = "api --jq .tag_name" ] || exit 98
        case "$2" in
          repos/Polycentric-Labs/evidentia/releases/latest) echo {latest} ;;
          repos/Polycentric-Labs/evidentia/releases/tags/v0.13.2) echo v0.13.2 ;;
          repos/Polycentric-Labs/evidentia/releases/tags/v0.14.0rc1) echo v0.14.0rc1 ;;
          *) echo "gh: Not Found (HTTP 404)" >&2; exit 1 ;;
        esac
    """
    given = {"secrets.GITHUB_TOKEN": "a-token", "github.event.inputs.version": asked_for}
    runner = {"GITHUB_REPOSITORY": "Polycentric-Labs/evidentia"}
    return run_step(
        root, "verify-recipes.yml", "verify-published-recipes", "Resolve", given=given, runner=runner, tools={"gh": gh}
    )


def test_the_weekly_run_takes_the_latest_release(tmp_path: Path) -> None:
    outcome = resolve(tmp_path)
    assert outcome.returncode == 0, outcome.log
    assert outcome.outputs == {"tag": "v0.13.3", "version": "0.13.3"}


def test_the_weekly_run_refuses_a_candidate_as_the_latest_release(tmp_path: Path) -> None:
    outcome = resolve(tmp_path, latest="v0.14.0rc1")
    assert outcome.returncode != 0
    assert "::error::" in outcome.log
    assert outcome.outputs == {}


@pytest.mark.parametrize("version", ["0.13.2", "0.14.0rc1"])
def test_a_dispatch_takes_the_version_that_it_names(tmp_path: Path, version: str) -> None:
    outcome = resolve(tmp_path, version)
    assert outcome.returncode == 0, outcome.log
    assert outcome.outputs == {"tag": f"v{version}", "version": version}


@pytest.mark.parametrize("version", ["9.9.9", "v0.13.2", "0.14.0-rc.1"])
def test_a_dispatch_for_a_version_without_a_release_fails(tmp_path: Path, version: str) -> None:
    outcome = resolve(tmp_path, version)
    assert outcome.returncode != 0
    assert "Not Found" in outcome.log
    assert outcome.outputs == {}
