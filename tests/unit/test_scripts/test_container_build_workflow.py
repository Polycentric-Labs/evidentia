"""container-build.yml builds the latest final release, also while a candidate is newer, and tests that image."""

from __future__ import annotations

import json
import re
from pathlib import Path

import pytest

from ._releases import siblings
from ._workflow_step import ROOT, Outcome, find_step, run_step

CONTAINER = "container-build.yml"

# PyPI's answer for numpy on 2026-12-25, shortened.
SAVED = ROOT / "tests/fixtures/pypi/numpy.json"

ANSWER_WITH_THE_SAVED_FILE = """
import os, urllib.request

def urlopen(url, timeout):
    assert url == "https://pypi.org/pypi/evidentia/json"
    return open(os.environ["SAVED"], "rb")

urllib.request.urlopen = urlopen
"""


def test_a_newer_candidate_does_not_become_the_built_version(tmp_path: Path) -> None:
    releases = json.loads(SAVED.read_text(encoding="utf-8"))["releases"]
    assert max(releases, key=lambda version: releases[version][0]["upload_time_iso_8601"]) == "2.6.0rc1"

    outcome = run_step(
        tmp_path,
        CONTAINER,
        "build",
        "Determine latest published",
        runner={"SAVED": str(SAVED), "PRELUDE": ANSWER_WITH_THE_SAVED_FILE},
        tools={"python3": '[ "$1" = -c ] || exit 98; exec "$STEP_PYTHON" -c "${PRELUDE}${2}"'},
    )
    assert outcome.returncode == 0, outcome.log
    assert outcome.outputs == {"version": "2.5.5"}


def wait_for_pypi(root: Path, version: str, listed: str, sleep: str = ":") -> Outcome:
    pip = f"""
        [ "$1 $2" = "index versions" ] || exit 98
        echo "${{@: -1}} ({listed.partition(",")[0]})"
        echo "Available versions: {listed}"
    """
    given = {"steps.pin.outputs.version": version}
    return run_step(root, CONTAINER, "build", "Wait for PyPI", given=given, tools={"pip": pip, "sleep": sleep})


def test_the_wait_covers_each_package_of_the_image(tmp_path: Path) -> None:
    """The image holds evidentia[gui], so the metadata of the workspace says which packages those are."""
    compiled = find_step(CONTAINER, "build", "Regenerate hash-pinned")["run"]
    assert re.findall(r"evidentia\[(.*?)\]==%s", compiled) == ["gui"]

    outcome = wait_for_pypi(tmp_path, "0.14.1", listed="0.14.10, 0.14.1, 0.14.0")
    assert outcome.returncode == 0, outcome.log
    asked = [call[-1] for call in outcome.calls_of("pip", "index", "versions")]
    assert sorted(asked) == sorted({"evidentia", *siblings("gui")})


@pytest.mark.parametrize(
    ("version", "listed"),
    [("0.14.1", "0.14.10, 0.14.0"), ("0.14.1", "10.14.1, 0.14.0"), ("0.14.0", "0.14.0rc1, 0.13.3")],
)
def test_a_similar_version_does_not_end_the_wait(tmp_path: Path, version: str, listed: str) -> None:
    outcome = wait_for_pypi(tmp_path, version, listed, sleep="exit 75")  # one attempt is enough
    assert outcome.returncode == 75, outcome.log
    assert "evidentia attempt 1/30: not yet propagated" in outcome.log


def run_the_built_image(root: Path, version: str, reported: str) -> Outcome:
    docker = f"""
        case "$1" in
          image) echo linux/amd64 ;;
          run) echo "Evidentia v{reported}"; echo "Python 3.13.18" ;;
          *) exit 98 ;;
        esac
    """
    step, given = "Smoke test \u2014 `evidentia version`", {"steps.pin.outputs.version": version}
    return run_step(root, CONTAINER, "build", step, given=given, tools={"docker": docker})


def test_the_built_image_has_to_report_the_version_that_was_asked_for(tmp_path: Path) -> None:
    outcome = run_the_built_image(tmp_path, "0.14.1", "0.14.1")
    assert outcome.returncode == 0, outcome.log
    assert outcome.calls_of("docker", "run") == [["--rm", "evidentia:smoke", "version"]]


@pytest.mark.parametrize(
    ("version", "reported"), [("0.14.1", "0.13.3"), ("0.14.1", "0.14.10"), ("0.14.0", "0.14.0rc1"), ("0.14.1", "")]
)
def test_a_built_image_with_another_version_fails(tmp_path: Path, version: str, reported: str) -> None:
    outcome = run_the_built_image(tmp_path, version, reported)
    assert outcome.returncode != 0
    assert f"::error::image version does not match {version}" in outcome.log
