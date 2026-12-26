"""What server settings say about a control when some of them could not be read."""

from __future__ import annotations

from collections.abc import Collection
from dataclasses import dataclass

from evidentia_core.models.common import Severity
from evidentia_core.models.finding import ComplianceStatus, FindingStatus


@dataclass(frozen=True)
class SettingsVerdict:
    state: str
    """Two or three words for the finding's title."""

    details: str
    """Gaps and unread settings as sentences for the description, or empty."""

    severity: Severity
    status: FindingStatus
    compliance_status: ComplianceStatus


def judge_settings(gaps: Collection[str], unread: Collection[str], *, severity: Severity) -> SettingsVerdict:
    """Judge a control by the gaps that were found and the deciding settings that were not read.

    A proven gap fails the control. Without one, an unread setting leaves the
    control undetermined: it must not pass on a value nobody saw.
    """
    details = "Gaps: " + ", ".join(gaps) + ". " if gaps else ""
    if unread:
        details += "Could not be read: " + ", ".join(unread) + ". "
    if gaps:
        return SettingsVerdict("gaps detected", details, severity, FindingStatus.ACTIVE, ComplianceStatus.FAIL)
    if unread:
        return SettingsVerdict("not determined", details, Severity.LOW, FindingStatus.ACTIVE, ComplianceStatus.UNKNOWN)
    return SettingsVerdict(
        "baseline OK", details, Severity.INFORMATIONAL, FindingStatus.RESOLVED, ComplianceStatus.PASS
    )
