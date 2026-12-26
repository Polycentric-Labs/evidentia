"""The exit-code vocabulary is a contract: scripts and CI jobs branch on it."""

from __future__ import annotations

import pytest
from evidentia_core.exit_codes import ExitCode, most_important


def test_every_code_keeps_its_published_number() -> None:
    assert {code.name: int(code) for code in ExitCode} == {
        "OK": 0,
        "ERROR": 1,
        "USAGE": 2,
        "GATE_FAILED": 3,
        "INCOMPLETE": 4,
        "NOT_VERIFIED": 5,
        "PERMISSION_DENIED": 77,
    }


def test_codes_stay_clear_of_the_ranges_shells_reserve() -> None:
    # 126 to 165 and 255 carry shell and signal meanings, so a script could
    # not tell ours from "command not found" or "killed".
    assert all(0 <= int(code) <= 125 for code in ExitCode)


@pytest.mark.parametrize(
    ("codes", "expected"),
    [
        ([], ExitCode.OK),
        ([ExitCode.OK, ExitCode.OK], ExitCode.OK),
        ([ExitCode.INCOMPLETE, ExitCode.OK], ExitCode.INCOMPLETE),
        ([ExitCode.NOT_VERIFIED, ExitCode.INCOMPLETE], ExitCode.INCOMPLETE),
        ([ExitCode.INCOMPLETE, ExitCode.GATE_FAILED], ExitCode.GATE_FAILED),
        ([ExitCode.NOT_VERIFIED, ExitCode.GATE_FAILED], ExitCode.GATE_FAILED),
        ([ExitCode.GATE_FAILED, ExitCode.ERROR], ExitCode.ERROR),
        ([ExitCode.ERROR, ExitCode.USAGE], ExitCode.USAGE),
        ([ExitCode.USAGE, ExitCode.PERMISSION_DENIED], ExitCode.PERMISSION_DENIED),
    ],
)
def test_the_most_important_code_wins(codes: list[ExitCode], expected: ExitCode) -> None:
    assert most_important(codes) is expected
    assert most_important(list(reversed(codes))) is expected


def test_every_code_has_a_place_in_the_precedence_order() -> None:
    for code in ExitCode:
        assert most_important([code]) is code
