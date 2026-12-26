"""What the share of users with multi-factor authentication says when some users are unknown."""

from __future__ import annotations

from dataclasses import dataclass

from evidentia_core.models.common import Severity
from evidentia_core.models.finding import ComplianceStatus, FindingStatus

REQUIRED_SHARE = 0.95
"""The share of active users with MFA below which the IA-2 check fails."""


@dataclass(frozen=True)
class MfaVerdict:
    severity: Severity
    status: FindingStatus
    compliance_status: ComplianceStatus

    @property
    def is_open(self) -> bool:
        return self.compliance_status == ComplianceStatus.UNKNOWN

    def title(self, check: str, counted: str, gap: str) -> str:
        """Word the finding's title. ``gap`` says why users may be missing, or is empty."""
        return f"{check}{' not determined' if self.is_open else ''}: {', '.join(filter(None, (counted, gap)))}"


PASSED = MfaVerdict(Severity.INFORMATIONAL, FindingStatus.RESOLVED, ComplianceStatus.PASS)
NOT_DETERMINED = MfaVerdict(Severity.MEDIUM, FindingStatus.ACTIVE, ComplianceStatus.UNKNOWN)


def failed(severity: Severity) -> MfaVerdict:
    return MfaVerdict(severity, FindingStatus.ACTIVE, ComplianceStatus.FAIL)


def judge_share(enrolled: int, without: int, unknown: int, *, more_users: bool) -> MfaVerdict:
    """Judge the share of active users who have MFA.

    The unknown users must not be able to change the result: a pass holds when
    none of them has MFA, and a failure when all of them do. ``more_users``
    says that the list was cut short. Nobody knows how many users are missing
    then, so the check cannot pass, but it fails when the listed users do.
    """
    active = enrolled + without + unknown
    if active and (enrolled + unknown) / active < REQUIRED_SHARE:
        return failed(Severity.HIGH if enrolled / (enrolled + without) < 0.80 else Severity.MEDIUM)
    if active and enrolled / active >= REQUIRED_SHARE and not more_users:
        return PASSED
    return NOT_DETERMINED
