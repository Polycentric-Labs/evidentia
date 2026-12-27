"""The verdict on the share of users with MFA holds whatever the unknown users turn out to be."""

from __future__ import annotations

from itertools import product

from evidentia_collectors._mfa_share import REQUIRED_SHARE, judge_share
from evidentia_core.models.finding import ComplianceStatus


def _possible_results(
    enrolled: int, without: int, unknown: int, perhaps_enrolled: int, perhaps_without: int
) -> set[ComplianceStatus]:
    """The result for each way in which the unknown answers can come out."""
    results = set()
    for with_mfa, active_enrolled, active_without in product(
        range(unknown + 1), range(perhaps_enrolled + 1), range(perhaps_without + 1)
    ):
        have_it = enrolled + with_mfa + active_enrolled
        active = enrolled + without + unknown + active_enrolled + active_without
        if active:
            results.add(ComplianceStatus.PASS if have_it / active >= REQUIRED_SHARE else ComplianceStatus.FAIL)
    return results


def test_a_verdict_holds_in_every_case_that_the_answers_leave_open() -> None:
    seen = set()
    for enrolled, without, unknown, perhaps_enrolled, perhaps_without in product(
        (0, 1, 18, 19, 40), (0, 1, 2), (0, 1, 2), (0, 1, 40), (0, 1, 2)
    ):
        numbers = (enrolled, without, unknown, perhaps_enrolled, perhaps_without)
        possible = _possible_results(*numbers)
        known_active = enrolled + without + unknown
        expected = possible.pop() if known_active and len(possible) == 1 else ComplianceStatus.UNKNOWN

        verdict = judge_share(
            enrolled,
            without,
            unknown,
            more_users=False,
            perhaps_enrolled=perhaps_enrolled,
            perhaps_without=perhaps_without,
        )

        assert verdict.compliance_status == expected, numbers
        seen.add(expected)
    assert seen == {ComplianceStatus.PASS, ComplianceStatus.FAIL, ComplianceStatus.UNKNOWN}
