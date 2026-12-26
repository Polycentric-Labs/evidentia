"""An Okta run reads every user, factor, admin and rule, or says which it could not read.

The fake below answers the way Okta's published API description does: lists
arrive in pages, admin assignees sit under ``value`` with the next page linked
in the body, and a policy only links to its rules.
"""

from __future__ import annotations

from collections import Counter
from typing import Any

import httpx
import pytest
from evidentia_collectors.okta import BLIND_SPOTS, OktaCollector, OktaCollectorError
from evidentia_core.audit import CollectionManifest
from evidentia_core.models.common import deterministic_finding_id, utc_now
from evidentia_core.models.finding import ComplianceStatus, FindingStatus, SecurityFinding, Severity

from .test_collection_limits import assert_complete, assert_lost_the_thread, assert_truncated

ENROLLED = [{"id": "factor", "status": "ACTIVE"}]
NOT_ENROLLED: list[Any] = []
PENDING = [{"id": "factor", "status": "PENDING_ACTIVATION"}]
RULES = "/api/v1/policies/sign-on/rules"


def _users(count: int, *, first: int = 1, status: str = "ACTIVE") -> list[dict[str, Any]]:
    seen = utc_now().isoformat()
    return [{"id": f"u{n}", "status": status, "lastLogin": seen} for n in range(first, first + count)]


def _rule(**signon: Any) -> dict[str, Any]:
    require = {"access": "ALLOW", "requireFactor": True, "factorPromptMode": "ALWAYS"}
    return {"id": "rule", "status": "ACTIVE", "actions": {"signon": {**require, **signon}}}


class FakeOkta:
    """Serves each path from a list of pages. An integer page is an HTTP error."""

    def __init__(self, pages: dict[str, list[Any]] | None = None, factors: dict[str, Any] | None = None) -> None:
        strong = {"complexity": {"minLength": 14}, "age": {"maxAgeDays": 365}, "lockout": {"maxAttempts": 5}}
        self.pages: dict[str, list[Any]] = {
            "/api/v1/org": [{"subdomain": "test-org"}],
            "/api/v1/users": [_users(1)],
            "/api/v1/iam/assignees/users": [{"value": [{"id": "u1"}]}],
            "PASSWORD": [[{"id": "password", "status": "ACTIVE", "settings": {"password": strong}}]],
            "OKTA_SIGN_ON": [[{"id": "sign-on", "status": "ACTIVE"}]],
            RULES: [[_rule()]],
            **(pages or {}),
        }
        self.factors = factors or {}
        self.asked: Counter[str] = Counter()

    def __call__(self, request: httpx.Request) -> httpx.Response:
        path, query = request.url.path, request.url.params
        self.asked[path] += 1
        if path.endswith("/factors"):
            body = self.factors.get(path.split("/")[-2], ENROLLED)
            return httpx.Response(body) if isinstance(body, int) else httpx.Response(200, json=body)

        number = int(query.get("after", 0))
        pages = self.pages[query.get("type", path)]
        body = pages[number]
        if isinstance(body, int):
            return httpx.Response(body)
        if number + 1 == len(pages):
            return httpx.Response(200, json=body)
        after = httpx.QueryParams({**query, "after": number + 1})
        link = f"https://test-org.okta.example{path}?{after}"
        if isinstance(body, dict):
            return httpx.Response(200, json={**body, "_links": {"next": {"href": link}}})
        return httpx.Response(200, json=body, headers={"link": f'<{link}>; rel="next"'})

    def collect(self, **options: Any) -> tuple[list[SecurityFinding], CollectionManifest]:
        base_url = "https://test-org.okta.example"
        with httpx.Client(base_url=base_url, transport=httpx.MockTransport(self)) as client:
            return OktaCollector(client=client, **options).collect_v2()


def _one(findings: list[SecurityFinding], kind: str) -> SecurityFinding:
    [finding] = [f for f in findings if (f.source_finding_id or "").startswith(f"{kind}:")]
    return finding


def _facts(findings: list[SecurityFinding], kind: str) -> dict[str, Any]:
    raw_data = _one(findings, kind).raw_data
    assert raw_data is not None
    return raw_data


# ── Users ──────────────────────────────────────────────────────────


def test_a_healthy_org_is_complete() -> None:
    findings, manifest = FakeOkta().collect()

    assert_complete(manifest)
    assert {f.compliance_status for f in findings} == {ComplianceStatus.PASS, ComplianceStatus.UNKNOWN}


@pytest.mark.parametrize("sizes", [(3,), (2, 1)], ids=["inside a page", "another page waiting"])
def test_the_user_limit_is_a_truncation(sizes: tuple[int, ...]) -> None:
    findings, manifest = FakeOkta({"/api/v1/users": [_users(size) for size in sizes]}).collect(max_users=2)

    assert_truncated(manifest, "max_users", 2)
    assert _facts(findings, "user-inventory")["total_users"] == 2
    assert _facts(findings, "user-inventory")["result_capped"] is True


def test_exactly_as_many_users_as_the_limit_is_complete() -> None:
    findings, manifest = FakeOkta({"/api/v1/users": [_users(1), _users(1, first=2)]}).collect(max_users=2)

    assert_complete(manifest)
    assert _facts(findings, "user-inventory")["result_capped"] is False


@pytest.mark.parametrize("option", ["max_users", "max_mfa_users"])
def test_a_limit_that_reads_nothing_is_refused(option: str) -> None:
    with pytest.raises(OktaCollectorError, match=f"{option} must be at least 1"):
        FakeOkta().collect(**{option: 0})


def test_one_run_lists_the_users_once() -> None:
    okta = FakeOkta({"/api/v1/users": [_users(1), _users(1, first=2)]})
    okta.collect()

    assert okta.asked["/api/v1/users"] == 2


def test_a_repeated_link_ends_the_read_with_an_error() -> None:
    def answer(request: httpx.Request) -> httpx.Response:
        if request.url.path != "/api/v1/users":
            return FakeOkta()(request)
        link = "https://test-org.okta.example/api/v1/users?after=same"
        return httpx.Response(200, json=_users(1), headers={"link": f'<{link}>; rel="next"'})

    with httpx.Client(base_url="https://test-org.okta.example", transport=httpx.MockTransport(answer)) as client:
        findings, manifest = OktaCollector(client=client).collect_v2()

    assert_lost_the_thread(manifest, "next page")
    assert not [f for f in findings if "user inventory" in f.title]


def test_an_unknown_answer_is_not_an_empty_user_list() -> None:
    _, manifest = FakeOkta({"/api/v1/users": [{"users": []}]}).collect()

    assert_lost_the_thread(manifest, "/api/v1/users")


@pytest.mark.parametrize("last_login", ["yesterday", "", {"at": "yesterday"}], ids=["words", "empty", "object"])
def test_a_sign_in_time_nobody_can_read_is_recorded(last_login: Any) -> None:
    """The user is neither inactive nor known to be in use."""
    odd = [{**user, "lastLogin": last_login} for user in _users(2, first=2) + _users(1, first=4, status="SUSPENDED")]
    findings, manifest = FakeOkta({"/api/v1/users": [_users(1) + odd]}).collect()

    assert_lost_the_thread(manifest, "inactive accounts: 2 of 3 active users")
    assert not [f for f in findings if "inactive accounts" in f.title]


def test_the_missing_deprovisioned_users_are_announced() -> None:
    _, manifest = FakeOkta().collect()
    assert manifest.warnings == ["users: Okta leaves deprovisioned users out of this list, so they were not read"]

    _, manifest = FakeOkta({"/api/v1/users": [_users(1) + _users(1, first=2, status="DEPROVISIONED")]}).collect()
    assert manifest.warnings == []


# ── Admins, policies and rules ─────────────────────────────────────


def test_admins_on_every_page_are_counted() -> None:
    pages = [{"value": [{"id": f"admin-{page}-{n}"} for n in range(4)]} for page in range(2)]
    findings, manifest = FakeOkta({"/api/v1/iam/assignees/users": pages}).collect()

    assert_complete(manifest)
    assert _facts(findings, "admin-accounts")["admin_count"] == 8
    assert _one(findings, "admin-accounts").compliance_status == ComplianceStatus.WARNING


@pytest.mark.parametrize("pages", [[403], [{"users": []}], [{"value": []}, 403]], ids=["refused", "unknown", "page 2"])
def test_unread_admins_are_unknown_and_recorded(pages: list[Any]) -> None:
    findings, manifest = FakeOkta({"/api/v1/iam/assignees/users": pages}).collect()

    assert_lost_the_thread(manifest, "/api/v1/iam/assignees/users")
    assert _one(findings, "admin-accounts").compliance_status == ComplianceStatus.UNKNOWN
    assert _facts(findings, "admin-accounts")["admin_count"] is None


def test_policies_on_every_page_are_read() -> None:
    retired = {"id": "old", "status": "INACTIVE"}
    pages = {kind: [[retired], *FakeOkta().pages[kind]] for kind in ("PASSWORD", "OKTA_SIGN_ON")}
    findings, manifest = FakeOkta(pages).collect()

    assert_complete(manifest)
    assert _one(findings, "password-policy").compliance_status == ComplianceStatus.PASS
    assert _one(findings, "sign-on-policy").compliance_status == ComplianceStatus.PASS
    assert {c.resource_type: c.scanned for c in manifest.coverage_counts}["okta-policy"] == 4


def test_the_rules_a_policy_links_to_are_read() -> None:
    pages = {RULES: [[_rule()], [_rule(requireFactor=False), _rule(factorPromptMode=None)]]}
    findings, manifest = FakeOkta(pages).collect()

    assert_complete(manifest)
    assert _facts(findings, "sign-on-policy") == {"active_policy_count": 1, "total_rules": 3, "rules_with_mfa": 1}
    assert _one(findings, "sign-on-policy").compliance_status == ComplianceStatus.FAIL


def test_rules_that_let_nobody_in_do_not_need_mfa() -> None:
    closed = [_rule(access="DENY", requireFactor=False), {**_rule(requireFactor=False), "status": "INACTIVE"}]
    findings, _ = FakeOkta({RULES: [[_rule(), *closed]]}).collect()

    assert _facts(findings, "sign-on-policy")["total_rules"] == 1
    assert _one(findings, "sign-on-policy").compliance_status == ComplianceStatus.PASS


def test_unread_rules_are_not_a_pass() -> None:
    findings, manifest = FakeOkta({RULES: [403]}).collect()

    assert_lost_the_thread(manifest, RULES)
    assert not [f for f in findings if "sign-on policies" in f.title]


def test_no_rules_at_all_is_unknown() -> None:
    findings, manifest = FakeOkta({RULES: [[]]}).collect()

    assert_complete(manifest)
    assert _one(findings, "sign-on-policy").compliance_status == ComplianceStatus.UNKNOWN
    assert _one(findings, "sign-on-policy").status == FindingStatus.ACTIVE


# ── Entries that are no objects ────────────────────────────────────

PASSWORD_POLICY, SIGN_ON_POLICY = (FakeOkta().pages[kind][0][0] for kind in ("PASSWORD", "OKTA_SIGN_ON"))


@pytest.mark.parametrize("odd", ["x", None, ["u1"]], ids=["text", "null", "list"])
def test_an_admin_entry_that_is_no_object_is_not_an_admin(odd: Any) -> None:
    findings, manifest = FakeOkta({"/api/v1/iam/assignees/users": [{"value": [{"id": "u1"}, odd]}]}).collect()

    assert_lost_the_thread(manifest, "admin assignments: 1 of 2 entries were not JSON objects")
    assert _one(findings, "admin-accounts").compliance_status == ComplianceStatus.UNKNOWN
    assert _facts(findings, "admin-accounts")["admin_count"] is None


@pytest.mark.parametrize(
    ("pages", "what", "lost"),
    [
        ({"/api/v1/users": [[*_users(1), "x"]]}, "users", ("user-inventory", "mfa-enrollment")),
        ({"PASSWORD": [[PASSWORD_POLICY, "x"]]}, "password policies", ("password-policy",)),
        ({"OKTA_SIGN_ON": [[SIGN_ON_POLICY, "x"]]}, "sign-on policies", ("sign-on-policy",)),
        ({RULES: [[_rule(), "x"]]}, "sign-on policy rules", ("sign-on-policy",)),
        (
            {"OKTA_SIGN_ON": [[{**SIGN_ON_POLICY, "rules": [_rule(), "x"]}]]},
            "sign-on policy rules",
            ("sign-on-policy",),
        ),
    ],
    ids=["users", "password policies", "sign-on policies", "rules", "rules inside the policy"],
)
def test_a_check_does_not_take_a_part_of_its_list_for_all_of_it(
    pages: dict[str, list[Any]], what: str, lost: tuple[str, ...]
) -> None:
    findings, manifest = FakeOkta(pages).collect()

    assert_lost_the_thread(manifest, f"{what}: 1 of 2 entries were not JSON objects")
    assert not [f for f in findings if (f.source_finding_id or "").startswith(lost)]


def test_factors_that_are_no_objects_leave_one_user_unknown() -> None:
    findings, manifest = FakeOkta({"/api/v1/users": [_users(3)]}, {"u2": [*ENROLLED, "x"]}).collect()

    facts = _facts(findings, "mfa-enrollment")
    assert (facts["users_with_factors"], facts["users_without_factors"], facts["users_unknown"]) == (2, 0, 1)
    assert_lost_the_thread(manifest, "MFA factors: unknown for 1 of 3 active users")


# ── MFA enrollment ─────────────────────────────────────────────────


def _mfa_facts(findings: list[SecurityFinding]) -> dict[str, Any]:
    wanted = ("sample_size", "users_with_factors", "users_without_factors", "users_unknown", "enrollment_rate")
    facts = _facts(findings, "mfa-enrollment")
    return {name: facts[name] for name in wanted}


def test_every_active_user_is_checked() -> None:
    pages = [_users(60), _users(60, first=61), _users(30, first=121) + _users(5, first=151, status="SUSPENDED")]
    factors = {f"u{n}": NOT_ENROLLED for n in range(101, 156)}
    findings, manifest = FakeOkta({"/api/v1/users": pages}, factors).collect()

    assert_complete(manifest)
    assert _mfa_facts(findings) == {
        "sample_size": 150,
        "users_with_factors": 100,
        "users_without_factors": 50,
        "users_unknown": 0,
        "enrollment_rate": 0.6667,
    }
    finding = _one(findings, "mfa-enrollment")
    assert (finding.compliance_status, finding.severity) == (ComplianceStatus.FAIL, Severity.HIGH)


def test_a_failed_lookup_is_unknown_and_not_a_user_without_mfa() -> None:
    factors = {"u20": 403, "u21": 404, "u22": {"error": "?"}}
    findings, manifest = FakeOkta({"/api/v1/users": [[*_users(22), {"status": "ACTIVE"}]]}, factors).collect()

    assert _mfa_facts(findings) == {
        "sample_size": 23,
        "users_with_factors": 19,
        "users_without_factors": 0,
        "users_unknown": 4,
        "enrollment_rate": 1.0,
    }
    assert "4 unknown" in _one(findings, "mfa-enrollment").title
    assert_lost_the_thread(manifest, "MFA factors: unknown for 4 of 23 active users")
    assert "HTTP 403" in manifest.errors[0]
    assert "HTTP 404" in manifest.errors[0]
    mfa = next(c for c in manifest.coverage_counts if c.resource_type == "okta-mfa-sample")
    assert (mfa.scanned, mfa.matched_filter, mfa.collected) == (23, 23, 19)


def test_a_started_enrollment_is_no_mfa() -> None:
    """Okta asks for an activation to complete it, so these users sign in without the factor."""
    factors = {"u1": PENDING, "u2": PENDING, "u3": [*PENDING, *ENROLLED], "u4": NOT_ENROLLED}
    findings, manifest = FakeOkta({"/api/v1/users": [_users(5)]}, factors).collect()

    assert_complete(manifest)
    assert _mfa_facts(findings) == {
        "sample_size": 5,
        "users_with_factors": 2,
        "users_without_factors": 3,
        "users_unknown": 0,
        "enrollment_rate": 0.4,
    }
    assert _facts(findings, "mfa-enrollment")["users_enrollment_not_finished"] == 2
    finding = _one(findings, "mfa-enrollment")
    assert (finding.compliance_status, finding.severity) == (ComplianceStatus.FAIL, Severity.HIGH)
    assert finding.title == "Okta MFA enrollment: 2/5 active users (40.0%), enrollment not finished for 2"
    assert "Without one: 3, of whom 2 started an enrollment without finishing it" in finding.description


def test_nobody_with_an_open_enrollment_is_said_so() -> None:
    findings, _ = FakeOkta().collect()

    assert _facts(findings, "mfa-enrollment")["users_enrollment_not_finished"] == 0
    assert "not finished" not in _one(findings, "mfa-enrollment").title


@pytest.mark.parametrize("state", ["DISABLED", "EXPIRED", "INACTIVE", "NOT_SETUP"])
def test_a_factor_that_cannot_be_used_is_no_mfa(state: str) -> None:
    findings, manifest = FakeOkta(factors={"u1": [{"id": "factor", "status": state}]}).collect()

    assert_complete(manifest)
    assert _mfa_facts(findings)["users_without_factors"] == 1
    assert _facts(findings, "mfa-enrollment")["users_enrollment_not_finished"] == 0


@pytest.mark.parametrize("state", ["ENROLLED", "A_STATE_FROM_LATER", None])
def test_a_factor_state_okta_does_not_explain_leaves_the_user_unknown(state: str | None) -> None:
    unclear = {"id": "factor", "status": state}
    findings, manifest = FakeOkta(
        {"/api/v1/users": [_users(3)]}, {"u1": [*PENDING, unclear], "u2": [unclear, *ENROLLED]}
    ).collect()

    facts = _mfa_facts(findings)
    assert (facts["users_with_factors"], facts["users_without_factors"], facts["users_unknown"]) == (2, 0, 1)
    assert_lost_the_thread(manifest, f"unknown for 1 of 3 active users (1 with a factor in state {state})")


def test_the_blind_spot_does_not_call_a_pending_factor_enrolled() -> None:
    [spot] = [s for s in BLIND_SPOTS if s["id"] == "EVIDENTIA-OKTA-USER-MFA-FACTOR-LIFECYCLE"]

    assert "counts as without MFA" in spot["description"]
    assert "reported as enrolled" not in spot["description"]


def test_the_rate_leaves_the_unknown_users_out() -> None:
    factors = {"u1": NOT_ENROLLED, "u2": 403, "u3": 403}
    findings, _ = FakeOkta({"/api/v1/users": [_users(4)]}, factors).collect()

    assert _mfa_facts(findings)["enrollment_rate"] == 0.5
    assert _one(findings, "mfa-enrollment").compliance_status == ComplianceStatus.FAIL


def test_when_nothing_is_known_the_status_is_unknown() -> None:
    findings, manifest = FakeOkta({"/api/v1/users": [_users(2)]}, {"u1": 403, "u2": 403}).collect()

    finding = _one(findings, "mfa-enrollment")
    assert finding.compliance_status == ComplianceStatus.UNKNOWN
    assert finding.status == FindingStatus.ACTIVE
    assert _mfa_facts(findings)["enrollment_rate"] is None
    assert_lost_the_thread(manifest, "unknown for 2 of 2 active users")


def _verdict(findings: list[SecurityFinding]) -> tuple[ComplianceStatus, FindingStatus]:
    finding = _one(findings, "mfa-enrollment")
    assert ("not determined" in finding.title) is (finding.compliance_status == ComplianceStatus.UNKNOWN)
    return finding.compliance_status, finding.status


def test_one_answer_does_not_speak_for_249_users_nobody_could_check(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("EVIDENTIA_TEST_MODE", "1")
    pages = [_users(200), _users(50, first=201)]
    findings, manifest = FakeOkta({"/api/v1/users": pages}, {f"u{n}": 500 for n in range(2, 251)}).collect()

    assert _verdict(findings) == (ComplianceStatus.UNKNOWN, FindingStatus.ACTIVE)
    assert "1/1 known active users (100.0%), 249 unknown" in _one(findings, "mfa-enrollment").title
    assert _mfa_facts(findings)["users_unknown"] == 249
    assert_lost_the_thread(manifest, "unknown for 249 of 250 active users")


@pytest.mark.parametrize(
    ("enrolled", "without", "unknown", "status"),
    [
        (95, 0, 5, ComplianceStatus.PASS),
        (94, 0, 6, ComplianceStatus.UNKNOWN),
        (94, 1, 5, ComplianceStatus.UNKNOWN),
        (0, 1, 19, ComplianceStatus.UNKNOWN),
        (0, 1, 18, ComplianceStatus.FAIL),
        (90, 6, 4, ComplianceStatus.FAIL),
    ],
)
def test_unknown_users_must_not_be_able_to_change_the_result(
    enrolled: int, without: int, unknown: int, status: ComplianceStatus
) -> None:
    """A pass holds when none of them has MFA, and a failure when all of them do."""
    refused = enrolled + without + 1
    factors = {
        **{f"u{n}": NOT_ENROLLED for n in range(enrolled + 1, refused)},
        **{f"u{n}": 403 for n in range(refused, refused + unknown)},
    }
    findings, _ = FakeOkta({"/api/v1/users": [_users(enrolled + without + unknown)]}, factors).collect()

    assert _verdict(findings)[0] == status
    assert _mfa_facts(findings)["users_unknown"] == unknown


@pytest.mark.parametrize("limit", ["max_users", "max_mfa_users"])
def test_a_limit_that_hides_users_leaves_the_mfa_check_open(limit: str) -> None:
    findings, manifest = FakeOkta({"/api/v1/users": [_users(250)]}).collect(**{limit: 100})

    assert_truncated(manifest, limit, 100)
    assert _verdict(findings) == (ComplianceStatus.UNKNOWN, FindingStatus.ACTIVE)
    finding = _one(findings, "mfa-enrollment")
    assert finding.title.endswith(f"cut short at {limit}=100")
    assert f"cut short at {limit}=100" in finding.description


def test_both_limits_are_named_in_the_mfa_finding() -> None:
    findings, _ = FakeOkta({"/api/v1/users": [_users(250)]}).collect(max_users=200, max_mfa_users=100)

    assert "cut short at max_users=200 and max_mfa_users=100" in _one(findings, "mfa-enrollment").title


def test_a_limit_that_leaves_out_a_few_users_can_still_pass() -> None:
    """Without the two who were not asked it is still 98 of 100. After max_users nobody knows how many follow."""
    pages = {"/api/v1/users": [_users(100)]}
    findings, _ = FakeOkta(pages).collect(max_mfa_users=98)
    assert _verdict(findings) == (ComplianceStatus.PASS, FindingStatus.RESOLVED)

    findings, _ = FakeOkta(pages).collect(max_users=98)
    assert _verdict(findings) == (ComplianceStatus.UNKNOWN, FindingStatus.ACTIVE)


@pytest.mark.parametrize("limit", ["max_users", "max_mfa_users"])
def test_users_without_mfa_still_fail_a_list_that_was_cut_short(limit: str) -> None:
    factors = {f"u{n}": NOT_ENROLLED for n in range(1, 51)}
    findings, _ = FakeOkta({"/api/v1/users": [_users(120)]}, factors).collect(**{limit: 100})

    assert _verdict(findings) == (ComplianceStatus.FAIL, FindingStatus.ACTIVE)
    assert f"cut short at {limit}=100" in _one(findings, "mfa-enrollment").title


def test_an_org_without_active_users_is_unknown_and_complete() -> None:
    findings, manifest = FakeOkta({"/api/v1/users": [_users(2, status="SUSPENDED")]}).collect()

    assert_complete(manifest)
    assert _one(findings, "mfa-enrollment").compliance_status == ComplianceStatus.UNKNOWN


def test_the_mfa_limit_is_a_truncation() -> None:
    okta = FakeOkta({"/api/v1/users": [_users(3)]})
    findings, manifest = okta.collect(max_mfa_users=2)

    assert_truncated(manifest, "max_mfa_users", 2)
    assert _mfa_facts(findings)["sample_size"] == 2
    assert _facts(findings, "user-inventory")["total_users"] == 3
    assert okta.asked["/api/v1/users/u3/factors"] == 0


def test_exactly_as_many_active_users_as_the_mfa_limit_is_complete() -> None:
    _, manifest = FakeOkta({"/api/v1/users": [_users(2) + _users(1, first=3, status="SUSPENDED")]}).collect(
        max_mfa_users=2
    )

    assert_complete(manifest)


def test_the_check_stops_asking_when_okta_stops_answering(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("EVIDENTIA_TEST_MODE", "1")
    okta = FakeOkta({"/api/v1/users": [_users(10)]}, {f"u{n}": 429 for n in range(2, 11)})
    findings, manifest = okta.collect()

    # Three users, five attempts each, and nobody after them.
    assert [okta.asked[f"/api/v1/users/u{n}/factors"] for n in range(1, 7)] == [1, 5, 5, 5, 0, 0]
    assert _mfa_facts(findings)["users_unknown"] == 9
    assert_lost_the_thread(manifest, "unknown for 9 of 10 active users")


def test_one_answer_starts_the_count_of_failures_again(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("EVIDENTIA_TEST_MODE", "1")
    okta = FakeOkta({"/api/v1/users": [_users(6)]}, {"u1": 500, "u2": 500, "u4": 500, "u5": 500})
    findings, _ = okta.collect()

    assert _mfa_facts(findings)["users_with_factors"] == 2
    assert _mfa_facts(findings)["users_unknown"] == 4


@pytest.mark.parametrize(
    "factors",
    [{}, {"u1": NOT_ENROLLED}, {"u1": PENDING}, {"u1": 403}],
    ids=["enrolled", "not enrolled", "not finished", "unknown"],
)
def test_the_finding_keeps_its_id(factors: dict[str, Any]) -> None:
    findings, _ = FakeOkta(factors=factors).collect()

    assert _one(findings, "mfa-enrollment").id == deterministic_finding_id("okta", "mfa-enrollment:okta:unknown")


def test_a_rate_limited_lookup_waits_for_the_reset(monkeypatch: pytest.MonkeyPatch) -> None:
    waits: list[float] = []
    monkeypatch.setattr("tenacity.nap.time.sleep", waits.append)
    okta = FakeOkta()

    def answer(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/factors") and not waits:
            headers = {"Date": "Fri, 25 Dec 2026 12:00:00 GMT", "X-Rate-Limit-Reset": "1798200040"}
            return httpx.Response(429, headers=headers)
        return okta(request)

    with httpx.Client(base_url="https://test-org.okta.example", transport=httpx.MockTransport(answer)) as client:
        _, manifest = OktaCollector(client=client).collect_v2()

    assert waits == [41.0]
    assert_complete(manifest)
