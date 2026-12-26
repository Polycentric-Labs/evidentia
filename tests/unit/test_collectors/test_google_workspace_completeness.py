"""A Google Workspace run judges the users it saw, and says when others may be missing.

The answers follow Google's published API descriptions. Google's own samples
read ``users`` and ``items`` as lists that may be absent, so an answer without
one only means "nothing" when its ``kind`` says what it is.
"""

from __future__ import annotations

from datetime import timedelta
from typing import Any

import httpx
import pytest
from evidentia_collectors.google_workspace import GoogleWorkspaceCollector
from evidentia_core.audit import CollectionManifest
from evidentia_core.models.common import Severity, utc_now
from evidentia_core.models.finding import ComplianceStatus, FindingStatus, SecurityFinding

from .test_collection_limits import assert_complete, assert_lost_the_thread, assert_truncated

NOW = utc_now()
EPOCH = "1970-01-01T00:00:00.000Z"
NO_USERS = {"kind": "admin#directory#users"}
NO_EVENTS = {"kind": "admin#reports#activities"}
FOREIGN = {
    "empty object": {},
    "error object": {"error": {"code": 403, "message": "Not Authorized"}},
    "another kind": {"kind": "admin#directory#groups", "groups": []},
    "odd kind": {"kind": ["admin#directory#users", "admin#reports#activities"]},
}


def _ago(days: int) -> str:
    return (NOW - timedelta(days=days)).strftime("%Y-%m-%dT%H:%M:%S.000Z")


def _user(number: int, **changes: Any) -> dict[str, Any]:
    """An active super admin with 2-Step Verification who signed in yesterday."""
    return {
        "id": f"u{number}",
        "primaryEmail": f"user{number}@example.com",
        "suspended": False,
        "archived": False,
        "isAdmin": True,
        "isDelegatedAdmin": False,
        "isEnrolledIn2Sv": True,
        "isEnforcedIn2Sv": True,
        "lastLoginTime": _ago(1),
        "creationTime": _ago(500),
        **changes,
    }


def _collect(
    users: list[Any], events: list[Any] | None = None, **options: Any
) -> tuple[dict[str, SecurityFinding], CollectionManifest]:
    """Run the collector on these answers, in order, and key its findings by check."""
    user_pages, event_pages = iter(users), iter(events or [NO_EVENTS])

    def answer(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/applications/login"):
            return httpx.Response(200, json=next(event_pages))
        if request.url.params["maxResults"] == "1":  # the connection probe
            return httpx.Response(200, json={"users": []})
        return httpx.Response(200, json=next(user_pages))

    client = httpx.Client(base_url="https://admin.googleapis.com", transport=httpx.MockTransport(answer))
    with client:
        findings, manifest = GoogleWorkspaceCollector(client=client, now=NOW, **options).collect_v2()
    return {str(finding.source_finding_id).split(":")[0]: finding for finding in findings}, manifest


def assert_not_determined(finding: SecurityFinding) -> None:
    assert finding.compliance_status == ComplianceStatus.UNKNOWN
    assert finding.status == FindingStatus.ACTIVE
    assert finding.severity == Severity.MEDIUM
    assert "not determined" in finding.title


def _facts(finding: SecurityFinding) -> dict[str, Any]:
    assert finding.raw_data is not None
    return finding.raw_data


def test_a_healthy_account_is_complete() -> None:
    findings, manifest = _collect([{"users": [_user(1), _user(2, isAdmin=False)]}])

    assert_complete(manifest)
    for check in ("admin-2sv", "2sv-enrollment"):
        assert findings[check].compliance_status == ComplianceStatus.PASS
        assert findings[check].status == FindingStatus.RESOLVED
    assert "incomplete" not in findings["admin-2sv"].title


# ── The user list ──────────────────────────────────────────────────


@pytest.mark.parametrize(
    "body",
    [*FOREIGN.values(), {"users": None}, {"users": {}}],
    ids=[*FOREIGN, "null", "object"],
)
def test_an_answer_without_a_user_list_is_not_an_empty_directory(body: dict[str, Any]) -> None:
    findings, manifest = _collect([body])

    assert_lost_the_thread(manifest, "users: the Directory API answered without a list of users")
    for check in ("admin-2sv", "2sv-enrollment"):
        assert_not_determined(findings[check])
        assert "user list incomplete" in findings[check].title
    assert _facts(findings["user-inventory"])["truncated"] is True


def test_a_lost_list_keeps_the_users_of_the_pages_before_it() -> None:
    findings, manifest = _collect([{"users": [_user(1)], "nextPageToken": "2"}, {}])

    assert_lost_the_thread(manifest, "users: the Directory API answered without a list of users")
    assert _facts(findings["user-inventory"])["total"] == 1
    for check in ("admin-2sv", "2sv-enrollment"):
        assert_not_determined(findings[check])


@pytest.mark.parametrize("last", [{"users": []}, NO_USERS], ids=["empty list", "left out"])
def test_an_empty_last_page_ends_the_list(last: dict[str, Any]) -> None:
    findings, manifest = _collect([{"users": [_user(1)], "nextPageToken": "2"}, last])

    assert_complete(manifest)
    assert findings["admin-2sv"].compliance_status == ComplianceStatus.PASS


@pytest.mark.parametrize(
    "body",
    [
        NO_USERS,
        {"users": []},
        {"users": [_user(1, isAdmin=False)]},
        {"users": [_user(1, isAdmin=False), _user(2, suspended=True)]},
    ],
    ids=["list left out", "nobody", "ordinary user", "suspended super admin"],
)
def test_a_list_without_an_active_super_admin_does_not_show_everyone(body: dict[str, Any]) -> None:
    """Every account has one, so the token cannot see all users."""
    findings, manifest = _collect([body])

    assert_lost_the_thread(manifest, "active super admin")
    assert "no active super admin seen, user list incomplete" in findings["admin-2sv"].title
    for check in ("admin-2sv", "2sv-enrollment"):
        assert_not_determined(findings[check])
    assert _facts(findings["user-inventory"])["truncated"] is True


def test_users_that_are_no_objects_leave_the_checks_open() -> None:
    findings, manifest = _collect([{"users": ["x", _user(1)]}])

    assert_lost_the_thread(manifest, "users: 1 of 2 entries were not JSON objects")
    for check in ("admin-2sv", "2sv-enrollment"):
        assert_not_determined(findings[check])


# ── A user list that was cut short ─────────────────────────────────


def test_a_limit_that_hides_super_admins_is_not_a_pass() -> None:
    """Five of the six super admins have no 2-Step Verification, and the limit reads the sixth."""
    users = [_user(1), *(_user(n, isEnrolledIn2Sv=False) for n in range(2, 7))]
    findings, manifest = _collect([{"users": users}], max_users=1)

    assert_truncated(manifest, "max_users", 1)
    for check in ("admin-2sv", "2sv-enrollment"):
        assert_not_determined(findings[check])
        assert findings[check].title.endswith("user list cut short at max_users=1")
        assert "user list cut short at max_users=1" in findings[check].description
        assert _facts(findings[check])["truncated"] is True


def test_users_without_2sv_still_fail_a_list_that_was_cut_short() -> None:
    users = [_user(n, isEnrolledIn2Sv=n > 2) for n in range(1, 7)]
    findings, _ = _collect([{"users": users}], max_users=3)

    for check in ("admin-2sv", "2sv-enrollment"):
        assert findings[check].compliance_status == ComplianceStatus.FAIL
        assert findings[check].severity == Severity.HIGH
        assert "cut short at max_users=3" in findings[check].title


def test_a_list_that_ended_in_a_repeated_token_leaves_the_checks_open() -> None:
    page = {"users": [_user(1)], "nextPageToken": "same"}
    findings, manifest = _collect([page, page])

    assert_lost_the_thread(manifest, "next page")
    for check in ("admin-2sv", "2sv-enrollment"):
        assert_not_determined(findings[check])
        assert findings[check].title.endswith("user list incomplete")


# ── Times that nobody can read ─────────────────────────────────────


@pytest.mark.parametrize(
    "times",
    [
        {"lastLoginTime": "yesterday"},
        {"lastLoginTime": 1767225600},
        {"lastLoginTime": EPOCH, "creationTime": "yesterday"},
        {"lastLoginTime": EPOCH, "creationTime": None},
    ],
    ids=["last sign-in", "number", "creation", "no creation"],
)
def test_a_time_nobody_can_read_is_recorded(times: dict[str, Any]) -> None:
    """The account may be inactive for years. Nobody can tell."""
    users = [_user(1), _user(2, **times), _user(3, **times), _user(4, suspended=True, **times)]
    findings, manifest = _collect([{"users": users}])

    assert_lost_the_thread(manifest, "inactive accounts: 2 of 3 active users")
    assert "inactive-accounts" not in findings


def test_only_a_missing_or_zero_sign_in_time_means_never() -> None:
    times = [EPOCH, "", None, "yesterday", _ago(1)]
    findings, _ = _collect([{"users": [_user(n, lastLoginTime=time) for n, time in enumerate(times)]}])

    assert _facts(findings["user-inventory"])["never_signed_in"] == 3


def test_a_time_without_a_zone_counts_as_utc() -> None:
    old, recent = "2020-01-01T00:00:00", _ago(1).removesuffix(".000Z")
    findings, manifest = _collect([{"users": [_user(1, lastLoginTime=recent), _user(2, lastLoginTime=old)]}])

    assert_complete(manifest)
    assert _facts(findings["inactive-accounts"])["count"] == 1


# ── The login events ───────────────────────────────────────────────

EVENT = {"actor": {"email": "user1@example.com"}, "events": [{"name": "suspicious_login"}]}


@pytest.mark.parametrize("kind", ["admin#reports#activities", "reports#activities"])
def test_google_leaves_the_list_out_when_nobody_signed_in(kind: str) -> None:
    """The API description gives the second form of the kind in words and the first as the value."""
    findings, manifest = _collect([{"users": [_user(1)]}], [{"kind": kind}])

    assert_complete(manifest)
    assert _facts(findings["login-activity"])["events_scanned"] == 0


@pytest.mark.parametrize(
    "body",
    [*FOREIGN.values(), {"items": None}, {"items": {}}],
    ids=[*FOREIGN, "null", "object"],
)
def test_an_answer_without_login_events_is_not_a_quiet_month(body: dict[str, Any]) -> None:
    findings, manifest = _collect([{"users": [_user(1)]}], [body])

    assert_lost_the_thread(manifest, "login-activity: the Reports API answered without a list of events")
    assert "login-activity" not in findings


def test_lost_login_events_keep_the_ones_read_before_them() -> None:
    findings, manifest = _collect([{"users": [_user(1)]}], [{"items": [EVENT], "nextPageToken": "2"}, {}])

    assert_lost_the_thread(manifest, "login-activity: the Reports API answered without a list of events")
    assert _facts(findings["login-activity"])["suspicious"] == 1
    assert _facts(findings["login-activity"])["truncated"] is True


def test_login_events_that_are_no_objects_are_counted() -> None:
    findings, manifest = _collect([{"users": [_user(1)]}], [{"items": [EVENT, "x", None]}])

    assert_lost_the_thread(manifest, "login-activity: 2 of 3 entries were not JSON objects")
    assert _facts(findings["login-activity"])["events_scanned"] == 1
    assert _facts(findings["login-activity"])["truncated"] is True
