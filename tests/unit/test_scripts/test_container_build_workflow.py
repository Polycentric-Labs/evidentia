"""container-build.yml builds the latest final release, also while a candidate is newer."""

from __future__ import annotations

import json
from pathlib import Path

from ._workflow_step import ROOT, run_step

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
        "container-build.yml",
        "build",
        "Determine latest published",
        runner={"SAVED": str(SAVED), "PRELUDE": ANSWER_WITH_THE_SAVED_FILE},
        tools={"python3": '[ "$1" = -c ] || exit 98; exec "$STEP_PYTHON" -c "${PRELUDE}${2}"'},
    )
    assert outcome.returncode == 0, outcome.log
    assert outcome.outputs == {"version": "2.5.5"}
