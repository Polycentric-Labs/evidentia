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


# ── A yes or no that is missing ────────────────────────────────────

LEFT_OUT = object()
UNREADABLE = [LEFT_OUT, None, "true", 1]
UNREADABLE_IDS = ["left out", "null", "text", "number"]


def _user_with(flag: str, value: Any, number: int = 2, **changes: Any) -> dict[str, Any]:
    user = {**_user(number, **changes), flag: value}
    if value is LEFT_OUT:
        del user[flag]
    return user


@pytest.mark.parametrize("value", UNREADABLE, ids=UNREADABLE_IDS)
def test_a_user_without_an_answer_is_neither_enrolled_nor_not(value: Any) -> None:
    """Google sends a false as it sends a true, so a missing flag is no "no"."""
    findings, manifest = _collect([{"users": [_user(1), _user_with("isEnrolledIn2Sv", value)]}])

    assert_lost_the_thread(manifest, "users: 1 of 2 active users have no readable isEnrolledIn2Sv")
    for check in ("admin-2sv", "2sv-enrollment"):
        assert_not_determined(findings[check])
        assert "1 unknown" in findings[check].title
    admins, everyone = _facts(findings["admin-2sv"]), _facts(findings["2sv-enrollment"])
    assert (admins["super_admins"], admins["super_admins_without_2sv"], admins["super_admins_unknown"]) == (2, 0, 1)
    assert admins["sample_without_2sv"] == []
    assert (everyone["active_users"], everyone["enrolled"], everyone["unknown"]) == (2, 1, 1)
    assert everyone["enrollment_rate"] == 1.0


def test_a_known_no_still_fails_next_to_a_missing_answer() -> None:
    users = [_user(1, isEnrolledIn2Sv=False), _user_with("isEnrolledIn2Sv", LEFT_OUT)]
    findings, _ = _collect([{"users": users}])

    assert findings["admin-2sv"].compliance_status == ComplianceStatus.FAIL
    assert "1 of 2 active super admin(s) not enrolled, 1 unknown" in findings["admin-2sv"].title
    assert _facts(findings["admin-2sv"])["sample_without_2sv"] == ["user1@example.com"]
    # With the other user it could be one of two, and that is too few as well.
    assert findings["2sv-enrollment"].compliance_status == ComplianceStatus.FAIL


def test_a_missing_answer_that_cannot_change_the_result_leaves_the_pass() -> None:
    everyone = [_user(1), *(_user(n, isAdmin=False) for n in range(3, 101))]
    findings, manifest = _collect([{"users": [*everyone, _user_with("isEnrolledIn2Sv", LEFT_OUT, isAdmin=False)]}])

    assert_lost_the_thread(manifest, "users: 1 of 100 active users have no readable isEnrolledIn2Sv")
    for check in ("admin-2sv", "2sv-enrollment"):
        assert findings[check].compliance_status == ComplianceStatus.PASS
    assert "99/99 known active users (100.0%), 1 unknown" in findings["2sv-enrollment"].title


@pytest.mark.parametrize("value", UNREADABLE, ids=UNREADABLE_IDS)
def test_an_account_that_may_be_a_super_admin_leaves_the_check_open(value: Any) -> None:
    findings, manifest = _collect([{"users": [_user(1), _user_with("isAdmin", value, isEnrolledIn2Sv=False)]}])

    assert_lost_the_thread(manifest, "users: 1 of 2 listed users have no readable isAdmin")
    assert_not_determined(findings["admin-2sv"])
    assert _facts(findings["admin-2sv"])["super_admins_unknown"] == 1


def test_a_possible_super_admin_with_2sv_changes_nothing() -> None:
    findings, _ = _collect([{"users": [_user(1), _user_with("isAdmin", LEFT_OUT)]}])

    assert findings["admin-2sv"].compliance_status == ComplianceStatus.PASS


@pytest.mark.parametrize("enrolled", [True, False], ids=["enrolled", "not enrolled"])
def test_a_list_that_never_says_who_is_an_admin_does_not_blame_the_token(enrolled: bool) -> None:
    findings, manifest = _collect([{"users": [_user_with("isAdmin", LEFT_OUT, isEnrolledIn2Sv=enrolled)]}])

    assert_lost_the_thread(manifest, "users: 1 of 1 listed users have no readable isAdmin")
    assert_not_determined(findings["admin-2sv"])
    assert "no active super admin seen" in findings["admin-2sv"].title
    assert findings["admin-2sv"].title.endswith("user list may be incomplete")


@pytest.mark.parametrize(
    "users",
    [
        [_user_with("isAdmin", LEFT_OUT, 1), _user(2, isAdmin=False)],
        [_user_with("isAdmin", LEFT_OUT, 1), _user_with("isAdmin", LEFT_OUT, 2)],
        [_user_with("isAdmin", None, 1)],
    ],
    ids=["one unknown", "all unknown", "null"],
)
def test_no_check_passes_while_no_super_admin_is_known(users: list[dict[str, Any]]) -> None:
    """Everyone listed is enrolled. If none of them is the super admin, others are missing from the list."""
    findings, _ = _collect([{"users": users}])

    for check in ("admin-2sv", "2sv-enrollment"):
        assert_not_determined(findings[check])
        assert findings[check].title.endswith("user list may be incomplete")
        assert _facts(findings[check])["truncated"] is True
    assert _facts(findings["user-inventory"])["truncated"] is True


def test_a_suspended_account_is_not_the_missing_super_admin() -> None:
    """Every account has an active one, so an unknown among the suspended users explains nothing."""
    users = [_user(1, isAdmin=False), _user_with("isAdmin", LEFT_OUT, suspended=True)]
    findings, manifest = _collect([{"users": users}])

    assert "users: no active super admin among the 2 listed" in (manifest.incomplete_reason or "")
    for check in ("admin-2sv", "2sv-enrollment"):
        assert_not_determined(findings[check])
        assert findings[check].title.endswith("user list incomplete")


@pytest.mark.parametrize("suspended", [False, True], ids=["active", "suspended"])
@pytest.mark.parametrize("value", [*UNREADABLE, "false"], ids=[*UNREADABLE_IDS, "text that says no"])
@pytest.mark.parametrize(
    ("flag", "super_admins", "delegated_admins"),
    [
        ("isAdmin", "1 super admin(s) (1 unknown)", "0 delegated admin(s)"),
        ("isDelegatedAdmin", "2 super admin(s)", "0 delegated admin(s) (1 unknown)"),
    ],
)
def test_an_account_without_a_readable_role_is_counted_apart(
    flag: str, super_admins: str, delegated_admins: str, value: Any, suspended: bool
) -> None:
    """Both findings count every account, so a suspended one needs an answer too."""
    findings, manifest = _collect([{"users": [_user(1), _user_with(flag, value, suspended=suspended)]}])

    assert_lost_the_thread(manifest, f"users: 1 of 2 listed users have no readable {flag}")
    accounts, inventory = findings["admin-accounts"], findings["user-inventory"]
    assert accounts.title == f"Google Workspace admin accounts: {super_admins}, {delegated_admins}"
    assert f"including {super_admins} and {delegated_admins}." in inventory.description
    unknown = {"super_admins_unknown": int(flag == "isAdmin"), "delegated_admins_unknown": int(flag != "isAdmin")}
    for finding in (accounts, inventory):
        assert _facts(finding)["super_admins"] == 2 - unknown["super_admins_unknown"]
        assert _facts(finding)["delegated_admins"] == 0
        assert {key: _facts(finding)[key] for key in unknown} == unknown
    assert f"no readable {flag} for 1 account(s), so there may be more" in accounts.description
    assert ("user2@example.com" in _facts(accounts)["sample_super_admins"]) is (flag != "isAdmin")
    assert _facts(accounts)["sample_delegated_admins"] == []


def test_known_roles_leave_nothing_unknown() -> None:
    users = [_user(1), _user(2, isAdmin=False, isDelegatedAdmin=True), _user(3, isAdmin=False)]
    findings, manifest = _collect([{"users": users}])

    assert_complete(manifest)
    accounts, inventory = findings["admin-accounts"], findings["user-inventory"]
    assert accounts.title == "Google Workspace admin accounts: 1 super admin(s), 1 delegated admin(s)"
    assert "there may be more" not in accounts.description
    for finding in (accounts, inventory):
        assert "unknown" not in finding.description
        assert (_facts(finding)["super_admins_unknown"], _facts(finding)["delegated_admins_unknown"]) == (0, 0)


@pytest.mark.parametrize("value", UNREADABLE, ids=UNREADABLE_IDS)
def test_a_missing_enforcement_is_not_counted_as_missing(value: Any) -> None:
    users = [_user(1), _user_with("isEnforcedIn2Sv", value), _user(3, isEnforcedIn2Sv=False)]
    findings, manifest = _collect([{"users": users}])

    assert_lost_the_thread(manifest, "users: 1 of 3 active users have no readable isEnforcedIn2Sv")
    admins, everyone = findings["admin-2sv"], findings["2sv-enrollment"]
    assert _facts(admins)["super_admins_not_enforced"] == 1
    assert _facts(admins)["super_admins_enforcement_unknown"] == 1
    assert "; 1 do not have isEnforcedIn2Sv set (1 unknown)." in admins.description
    assert (_facts(everyone)["enforced"], _facts(everyone)["enforcement_unknown"]) == (1, 1)
    assert _facts(everyone)["enforcement_rate"] == 0.5
    assert "; 1 have isEnforcedIn2Sv set (1 unknown)." in everyone.description
    for check in ("admin-2sv", "2sv-enrollment"):
        assert findings[check].compliance_status == ComplianceStatus.PASS


def test_an_enforcement_that_nobody_can_read_is_no_rate() -> None:
    findings, _ = _collect([{"users": [_user_with("isEnforcedIn2Sv", LEFT_OUT, 1)]}])

    admins, everyone = findings["admin-2sv"], findings["2sv-enrollment"]
    assert "; 0 do not have isEnforcedIn2Sv set (1 unknown)." in admins.description
    assert _facts(admins)["super_admins_enforcement_unknown"] == 1
    assert "; 0 have isEnforcedIn2Sv set (1 unknown)." in everyone.description
    assert (_facts(everyone)["enforcement_unknown"], _facts(everyone)["enforcement_rate"]) == (1, None)


@pytest.mark.parametrize(("enforced", "unknown"), [(False, 1), (True, 0)], ids=["not enforced", "enforced"])
@pytest.mark.parametrize("flag", ["isAdmin", "suspended"])
def test_the_enforcement_of_an_account_that_may_be_a_super_admin_counts(
    flag: str, enforced: bool, unknown: int
) -> None:
    """If it is one, it may add to the super admins without enforcement."""
    findings, _ = _collect([{"users": [_user(1), _user_with(flag, LEFT_OUT, isEnforcedIn2Sv=enforced)]}])

    admins = findings["admin-2sv"]
    assert admins.compliance_status == ComplianceStatus.PASS
    assert _facts(admins)["super_admins_not_enforced"] == 0
    assert _facts(admins)["super_admins_enforcement_unknown"] == unknown
    assert ("0 do not have isEnforcedIn2Sv set (1 unknown)" in admins.description) is bool(unknown)


def test_a_known_enforcement_leaves_nothing_unknown() -> None:
    findings, manifest = _collect([{"users": [_user(1), _user(2, isEnforcedIn2Sv=False)]}])

    assert_complete(manifest)
    admins, everyone = findings["admin-2sv"], findings["2sv-enrollment"]
    assert "; 1 do not have isEnforcedIn2Sv set." in admins.description
    assert "; 1 have isEnforcedIn2Sv set." in everyone.description
    assert _facts(admins)["super_admins_enforcement_unknown"] == _facts(everyone)["enforcement_unknown"] == 0


def test_a_suspended_user_needs_no_answers() -> None:
    _, manifest = _collect([{"users": [_user(1), _user_with("isEnrolledIn2Sv", LEFT_OUT, suspended=True)]}])

    assert_complete(manifest)


# ── An account that may be suspended or archived ───────────────────


@pytest.mark.parametrize("value", [*UNREADABLE, "false"], ids=[*UNREADABLE_IDS, "text that says no"])
@pytest.mark.parametrize(
    ("flag", "counts"),
    [
        ("suspended", "1 active (1 unknown), 0 suspended (1 unknown), 0 archived"),
        ("archived", "1 active (1 unknown), 0 suspended, 0 archived (1 unknown)"),
    ],
)
def test_an_account_without_a_readable_state_is_counted_apart(flag: str, counts: str, value: Any) -> None:
    """Google sends both flags for every account, so a missing one is no "no"."""
    findings, manifest = _collect([{"users": [_user(1), _user_with(flag, value)]}])

    assert_lost_the_thread(manifest, f"users: 1 of 2 listed users have no readable {flag}")
    inventory = findings["user-inventory"]
    assert inventory.title == f"Google Workspace user inventory: 2 total, {counts}"
    assert "For 1 account(s) nobody can tell whether they are active" in inventory.description
    facts = _facts(inventory)
    assert (facts["active"], facts["suspended"], facts["archived"]) == (1, 0, 0)
    unknown = (facts["active_unknown"], facts["suspended_unknown"], facts["archived_unknown"])
    assert unknown == (1, int(flag == "suspended"), int(flag == "archived"))


def test_a_known_state_leaves_nothing_unknown() -> None:
    users = [_user(1), _user(2, suspended=True), _user(3, archived=True)]
    findings, manifest = _collect([{"users": users}])

    assert_complete(manifest)
    inventory = findings["user-inventory"]
    assert inventory.title == "Google Workspace user inventory: 3 total, 1 active, 1 suspended, 1 archived"
    assert "nobody can tell" not in inventory.description
    for count in ("active_unknown", "suspended_unknown", "archived_unknown"):
        assert _facts(inventory)[count] == 0


def test_a_suspended_account_is_not_active_whatever_else_is_missing() -> None:
    users = [_user(1), _user_with("archived", LEFT_OUT, suspended=True, isEnrolledIn2Sv=False)]
    findings, manifest = _collect([{"users": users}])

    assert_lost_the_thread(manifest, "users: 1 of 2 listed users have no readable archived")
    assert findings["user-inventory"].title.endswith("2 total, 1 active, 1 suspended, 0 archived (1 unknown)")
    for check in ("admin-2sv", "2sv-enrollment"):
        assert findings[check].compliance_status == ComplianceStatus.PASS
        assert "unknown" not in findings[check].title


@pytest.mark.parametrize("value", [*UNREADABLE, "false"], ids=[*UNREADABLE_IDS, "text that says no"])
@pytest.mark.parametrize("flag", ["suspended", "archived"])
def test_an_account_that_may_be_active_leaves_the_checks_open(flag: str, value: Any) -> None:
    """A super admin without 2-Step Verification fails both checks if active, and neither if not."""
    findings, _ = _collect([{"users": [_user(1), _user_with(flag, value, isEnrolledIn2Sv=False)]}])

    for check in ("admin-2sv", "2sv-enrollment"):
        assert_not_determined(findings[check])
        assert findings[check].title.endswith(", 1 unknown")
        assert "suspended or archived" in findings[check].description
    admins, everyone = _facts(findings["admin-2sv"]), _facts(findings["2sv-enrollment"])
    assert (admins["super_admins"], admins["super_admins_without_2sv"], admins["super_admins_unknown"]) == (1, 0, 1)
    assert (everyone["active_users"], everyone["active_unknown"], everyone["enrolled"]) == (1, 1, 1)
    assert "1/1 known active users (100.0%)" in findings["2sv-enrollment"].title


def test_an_ordinary_account_that_may_be_active_only_opens_the_share() -> None:
    findings, _ = _collect(
        [{"users": [_user(1), _user_with("suspended", LEFT_OUT, isAdmin=False, isEnrolledIn2Sv=False)]}]
    )

    assert findings["admin-2sv"].compliance_status == ComplianceStatus.PASS
    assert_not_determined(findings["2sv-enrollment"])


def test_an_account_that_may_be_active_with_2sv_changes_no_pass() -> None:
    findings, manifest = _collect([{"users": [_user(1), _user_with("suspended", LEFT_OUT)]}])

    assert_lost_the_thread(manifest, "users: 1 of 2 listed users have no readable suspended")
    for check in ("admin-2sv", "2sv-enrollment"):
        assert findings[check].compliance_status == ComplianceStatus.PASS
    assert "1/1 known active users (100.0%), 1 unknown" in findings["2sv-enrollment"].title


@pytest.mark.parametrize(
    ("enrolled", "status"),
    [(False, ComplianceStatus.FAIL), (True, ComplianceStatus.UNKNOWN)],
    ids=["without 2sv", "with 2sv"],
)
def test_accounts_that_may_be_active_can_lift_a_share_that_is_too_low(enrolled: bool, status: ComplianceStatus) -> None:
    """One of two is too few. With another forty that have it, 41 of 42 are enough."""
    known = [_user(1), _user(2, isAdmin=False, isEnrolledIn2Sv=False)]
    perhaps = [_user_with("suspended", LEFT_OUT, n, isAdmin=False, isEnrolledIn2Sv=enrolled) for n in range(3, 43)]
    findings, _ = _collect([{"users": [*known, *perhaps]}])

    assert findings["2sv-enrollment"].compliance_status == status
    assert "1/2 known active users (50.0%), 40 unknown" in findings["2sv-enrollment"].title


@pytest.mark.parametrize("enrolled", [True, False], ids=["enrolled", "not enrolled"])
def test_the_only_super_admin_may_be_one_that_is_active(enrolled: bool) -> None:
    """Then the list may be whole, so nothing shows that the token cannot see all users."""
    users = [_user(1, isAdmin=False), _user_with("suspended", LEFT_OUT, isEnrolledIn2Sv=enrolled)]
    findings, manifest = _collect([{"users": users}])

    assert_lost_the_thread(manifest, "users: 1 of 2 listed users have no readable suspended")
    assert "no active super admin seen" in findings["admin-2sv"].title
    for check in ("admin-2sv", "2sv-enrollment"):
        assert_not_determined(findings[check])
        assert findings[check].title.endswith("user list may be incomplete")


def test_an_old_sign_in_of_an_account_that_may_be_active_is_recorded() -> None:
    """A suspended account is not an inactive one, and nobody can tell which it is."""
    users = [_user(1), _user_with("suspended", LEFT_OUT, lastLoginTime=_ago(400))]
    findings, manifest = _collect([{"users": users}])

    assert "inactive-accounts" not in findings
    assert manifest.errors == [
        "users: 1 of 2 listed users have no readable suspended, so nobody can tell whether it is true",
        (
            "inactive accounts: nobody can tell whether 1 of 2 listed users are inactive, "
            "because they have no readable suspended or archived"
        ),
    ]


def test_the_inactive_accounts_name_the_ones_that_may_count() -> None:
    old = {"lastLoginTime": _ago(400)}
    users = [_user(1), _user(2, **old), _user_with("archived", None, 3, **old), _user(4, lastLoginTime="yesterday")]
    findings, _ = _collect([{"users": users}])

    finding = findings["inactive-accounts"]
    assert (_facts(finding)["count"], _facts(finding)["unknown"]) == (1, 2)
    assert finding.title.endswith("1 active account(s) inactive past 90 days, 2 unknown")
    assert "For 2 more nobody can tell, because Google sent no readable state or time." in finding.description
    assert _facts(finding)["sample_inactive"] == ["user2@example.com"]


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
    assert _facts(findings["inactive-accounts"])["unknown"] == 0
    assert "unknown" not in findings["inactive-accounts"].title


# ── The login events ───────────────────────────────────────────────

EVENT = {"actor": {"email": "user1@example.com"}, "events": [{"name": "suspicious_login"}]}
NORMAL = {**EVENT, "events": [{"name": "login_success"}]}


def assert_open_without_a_suspicious_event(finding: SecurityFinding) -> None:
    assert (finding.compliance_status, finding.status) == (ComplianceStatus.UNKNOWN, FindingStatus.ACTIVE)
    assert "0 suspicious" in finding.title
    assert _facts(finding)["suspicious"] == 0
    assert _facts(finding)["truncated"] is True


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
    finding = findings["login-activity"]
    assert finding.title.endswith("1 event(s) over 30 days, 1 suspicious, 2 more not read")
    assert (finding.compliance_status, finding.status) == (ComplianceStatus.WARNING, FindingStatus.ACTIVE)
    assert _facts(finding)["events_scanned"] == 1
    assert _facts(finding)["not_read"] == 2
    assert _facts(finding)["truncated"] is True


@pytest.mark.parametrize("lost", [[None, None, None], ["x"], [["x"], 1]], ids=["null", "text", "list and number"])
def test_entries_that_are_no_objects_keep_the_login_finding_open(lost: list[Any]) -> None:
    """The one entry that can be read is a normal login. Nobody can tell about the others."""
    findings, manifest = _collect([{"users": [_user(1)]}], [{"items": [NORMAL, *lost]}])

    count = len(lost)
    assert_lost_the_thread(manifest, f"login-activity: {count} of {count + 1} entries were not JSON objects")
    finding = findings["login-activity"]
    assert_open_without_a_suspicious_event(finding)
    assert finding.title.endswith(f"1 event(s) over 30 days, 0 suspicious, {count} more not read")
    sentence = f"{count} more event(s) were not JSON objects, so nobody can tell whether they were suspicious."
    assert sentence in finding.description
    assert (_facts(finding)["events_scanned"], _facts(finding)["not_read"]) == (1, count)
    assert _facts(finding)["unreadable"] == 0


def test_the_entries_lost_on_every_page_are_added_up() -> None:
    pages = [{"items": [NORMAL, None], "nextPageToken": "2"}, {"items": ["x", NORMAL, 1]}]
    findings, _ = _collect([{"users": [_user(1)]}], pages)

    finding = findings["login-activity"]
    assert_open_without_a_suspicious_event(finding)
    assert finding.title.endswith("2 event(s) over 30 days, 0 suspicious, 3 more not read")
    assert _facts(finding)["not_read"] == 3


def test_a_feed_of_entries_that_are_no_objects_is_not_a_quiet_month() -> None:
    findings, manifest = _collect([{"users": [_user(1)]}], [{"items": [None, None]}])

    assert_lost_the_thread(manifest, "login-activity: 2 of 2 entries were not JSON objects")
    finding = findings["login-activity"]
    assert_open_without_a_suspicious_event(finding)
    assert finding.title.endswith("0 event(s) over 30 days, 0 suspicious, 2 more not read")


def test_a_login_list_that_was_cut_short_keeps_the_finding_open() -> None:
    """The entry behind the limit may be the suspicious one."""
    findings, manifest = _collect([{"users": [_user(1)]}], [{"items": [NORMAL, NORMAL, EVENT]}], max_login_events=2)

    assert_truncated(manifest, "max_login_events", 2)
    finding = findings["login-activity"]
    assert_open_without_a_suspicious_event(finding)
    assert finding.title.endswith("0 suspicious, event list cut short at max_login_events=2")
    assert "There may be more: event list cut short at max_login_events=2." in finding.description
    assert _facts(finding)["not_read"] == 0


@pytest.mark.parametrize("last", [{"items": [NORMAL], "nextPageToken": "2"}, {}], ids=["same token", "no list"])
def test_a_login_list_that_lost_its_end_keeps_the_finding_open(last: dict[str, Any]) -> None:
    findings, manifest = _collect([{"users": [_user(1)]}], [{"items": [NORMAL], "nextPageToken": "2"}, last])

    assert manifest.is_complete is False
    finding = findings["login-activity"]
    assert_open_without_a_suspicious_event(finding)
    assert finding.title.endswith("0 suspicious, event list incomplete")
    assert "There may be more: event list incomplete." in finding.description


def test_a_login_list_can_have_more_than_one_gap() -> None:
    odd = [{**NORMAL, "events": "x"}, {**NORMAL, "actor": "x"}, None]
    findings, _ = _collect([{"users": [_user(1)]}], [{"items": [NORMAL, *odd, EVENT]}], max_login_events=3)

    finding = findings["login-activity"]
    assert_open_without_a_suspicious_event(finding)
    assert finding.title.endswith(
        "3 event(s) over 30 days, 0 suspicious, 1 unreadable, 1 more not read, 1 without a readable actor, "
        "event list cut short at max_login_events=3"
    )


@pytest.mark.parametrize(
    "events",
    [LEFT_OUT, None, "suspicious_login", {"name": "suspicious_login"}, ["suspicious_login"], [{}], [{"name": ["x"]}]],
    ids=["left out", "null", "text", "object", "no object inside", "no name", "odd name"],
)
def test_an_entry_whose_events_cannot_be_read_is_counted(events: Any) -> None:
    """It may have been a suspicious login. Nobody can tell."""
    odd = {**EVENT, "events": events}
    if events is LEFT_OUT:
        del odd["events"]
    findings, manifest = _collect([{"users": [_user(1)]}], [{"items": [EVENT, odd]}])

    assert_lost_the_thread(manifest, "login-activity: 1 of 2 entries have an event without a readable name")
    finding = findings["login-activity"]
    facts = _facts(finding)
    assert (facts["events_scanned"], facts["suspicious"], facts["truncated"]) == (2, 1, True)
    assert facts["unreadable"] == 1
    assert finding.title.endswith("2 event(s) over 30 days, 1 suspicious, 1 unreadable")
    assert (finding.compliance_status, finding.status) == (ComplianceStatus.WARNING, FindingStatus.ACTIVE)


@pytest.mark.parametrize("readable", [[], [NORMAL]], ids=["nothing readable", "a normal login"])
def test_unreadable_events_keep_the_login_finding_open(readable: list[dict[str, Any]]) -> None:
    """None of the readable ones is suspicious, and nobody can tell about the others."""
    entries = [{**EVENT, "events": "x"}, {**EVENT, "events": None}, *readable]
    findings, _ = _collect([{"users": [_user(1)]}], [{"items": entries}])

    finding = findings["login-activity"]
    assert finding.title.endswith(f"{len(entries)} event(s) over 30 days, 0 suspicious, 2 unreadable")
    assert "2 event(s) have no readable name, so nobody can tell whether they were suspicious." in finding.description
    assert (finding.compliance_status, finding.status) == (ComplianceStatus.UNKNOWN, FindingStatus.ACTIVE)
    assert (_facts(finding)["suspicious"], _facts(finding)["unreadable"]) == (0, 2)


def test_readable_events_that_are_all_normal_close_the_login_finding() -> None:
    findings, manifest = _collect([{"users": [_user(1)]}], [{"items": [NORMAL]}])

    assert_complete(manifest)
    finding = findings["login-activity"]
    assert finding.title.endswith("1 event(s) over 30 days, 0 suspicious")
    assert finding.description.endswith("should be reviewed first.")
    assert (finding.compliance_status, finding.status) == (ComplianceStatus.UNKNOWN, FindingStatus.RESOLVED)
    for count in ("unreadable", "not_read", "actors_unknown"):
        assert _facts(finding)[count] == 0
    assert _facts(finding)["truncated"] is False


def test_the_readable_events_of_an_entry_are_kept() -> None:
    odd = {**EVENT, "events": [{"name": "login_failure"}, "x", {"name": "suspicious_login"}]}
    findings, _ = _collect([{"users": [_user(1)]}], [{"items": [odd]}])

    assert _facts(findings["login-activity"])["by_event"] == {"login_failure": 1, "suspicious_login": 1}
    assert _facts(findings["login-activity"])["unreadable"] == 1


@pytest.mark.parametrize(
    "actor",
    ["user2@example.com", ["user2@example.com"], {"email": ["user2@example.com"]}],
    ids=["text", "list", "odd address"],
)
def test_an_actor_that_cannot_be_read_is_counted(actor: Any) -> None:
    findings, manifest = _collect([{"users": [_user(1)]}], [{"items": [EVENT, {**EVENT, "actor": actor}]}])

    assert_lost_the_thread(manifest, "login-activity: 1 of 2 entries have no readable actor")
    facts = _facts(findings["login-activity"])
    assert (facts["distinct_actors"], facts["suspicious"], facts["truncated"]) == (1, 2, True)
    assert facts["actors_unknown"] == 1


def test_an_actor_that_cannot_be_read_keeps_the_login_finding_open() -> None:
    """Who signed in is what a reviewer of the logins needs to know."""
    findings, _ = _collect([{"users": [_user(1)]}], [{"items": [NORMAL, {**NORMAL, "actor": "x"}]}])

    finding = findings["login-activity"]
    assert_open_without_a_suspicious_event(finding)
    assert finding.title.endswith("2 event(s) over 30 days, 0 suspicious, 1 without a readable actor")
    assert "1 event(s) have no readable actor, so there may be more actors." in finding.description


@pytest.mark.parametrize("actor", [{}, {"callerType": "USER"}, None], ids=["empty", "no address", "null"])
def test_a_login_may_have_no_address(actor: Any) -> None:
    """Google documents that an actor can come without one."""
    findings, manifest = _collect([{"users": [_user(1)]}], [{"items": [EVENT, {**EVENT, "actor": actor}]}])

    assert_complete(manifest)
    assert _facts(findings["login-activity"])["distinct_actors"] == 1
