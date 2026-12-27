"""GitHub collector tests — httpx.MockTransport-backed.

Covers:
- Visibility finding (public vs private)
- Branch protection present vs missing
- Individual protection rules (review, status checks, enforce_admins)
- Rulesets, which protect a branch without a classic protection rule
- CODEOWNERS present (any of three locations) vs missing
- API error handling
"""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

import httpx
import pytest
from evidentia_collectors.github import (
    DependabotCollector,
    DependabotCollectorError,
    GitHubApiError,
    GitHubClient,
    GitHubCollector,
    GitHubCollectorError,
)
from evidentia_core.models.common import Severity
from evidentia_core.models.finding import ComplianceStatus, FindingStatus, SecurityFinding

# ── Fixtures ─────────────────────────────────────────────────────────────


def _make_collector(handler: Callable[[httpx.Request], httpx.Response]) -> GitHubCollector:
    """Build a collector wired to an httpx MockTransport."""
    http = httpx.Client(
        base_url="https://api.github.com",
        transport=httpx.MockTransport(handler),
        headers={"Accept": "application/vnd.github+json"},
    )
    client = GitHubClient(http=http)
    return GitHubCollector(owner="acme", repo="platform", client=client)


# A request with one of these names would ask about something else.
_NOT_A_REPOSITORY = [
    "acme/platform/../other",
    "acme/x/../../../user",
    "../orgs/acme",
    "acme/..",
    "acme/.",
    "acme/platform?page=2",
    "acme/platform#x",
    "acme/platform/pulls",
    "acme/plat form",
    "acme/platform\n",
]


def _absent(req: httpx.Request) -> httpx.Response:
    """GitHub's answer where nothing is: no ruleset applies, and any other path does not exist."""
    if req.url.path == "/repos/acme/platform/rules/branches/main":
        return httpx.Response(200, json=[])
    return httpx.Response(404, json={"message": "Not Found"})


def _unprotected() -> httpx.Response:
    return httpx.Response(404, json={"message": "Branch not protected"})


def _repo(private: bool = True, default_branch: str = "main") -> dict[str, Any]:
    return {
        "name": "platform",
        "full_name": "acme/platform",
        "private": private,
        "visibility": "private" if private else "public",
        "default_branch": default_branch,
    }


def _protection_full() -> dict[str, Any]:
    """A fully-configured protection object."""
    return {
        "required_pull_request_reviews": {
            "required_approving_review_count": 2,
            "dismiss_stale_reviews": True,
        },
        "required_status_checks": {
            "strict": True,
            "contexts": ["ci/tests", "ci/lint"],
        },
        "enforce_admins": {"enabled": True},
    }


# ── Visibility ───────────────────────────────────────────────────────────


class TestVisibility:
    def test_private_repo_resolved_finding(self) -> None:
        def handler(req: httpx.Request) -> httpx.Response:
            if req.url.path == "/repos/acme/platform":
                return httpx.Response(200, json=_repo(private=True))
            if req.url.path.endswith("/protection"):
                return httpx.Response(200, json=_protection_full())
            if "/contents/" in req.url.path:
                # CODEOWNERS at .github
                if req.url.path.endswith(".github/CODEOWNERS"):
                    return httpx.Response(200, json={"path": ".github/CODEOWNERS"})
                return _absent(req)
            return _absent(req)

        with _make_collector(handler) as c:
            findings = c.collect()

        visibility = next(f for f in findings if f.source_finding_id == "acme/platform:visibility")
        assert visibility.severity == Severity.INFORMATIONAL
        assert visibility.status == FindingStatus.RESOLVED
        assert "AC-3" in visibility.control_ids
        assert "private" in visibility.description.lower()

    def test_public_repo_active_finding(self) -> None:
        def handler(req: httpx.Request) -> httpx.Response:
            if req.url.path == "/repos/acme/platform":
                return httpx.Response(200, json=_repo(private=False))
            if req.url.path.endswith("/protection"):
                return httpx.Response(200, json=_protection_full())
            return _absent(req)

        with _make_collector(handler) as c:
            findings = c.collect()

        visibility = next(f for f in findings if f.source_finding_id == "acme/platform:visibility")
        assert visibility.severity == Severity.MEDIUM
        assert visibility.status == FindingStatus.ACTIVE


# ── Branch protection ────────────────────────────────────────────────────


class TestBranchProtection:
    @pytest.mark.parametrize(
        ("branch", "in_the_address"),
        [
            pytest.param("feature/x", "feature%2Fx", id="slash"),
            # Without the escape, these two ask about the branches "release" and "main1".
            pytest.param("release#1", "release%231", id="number-sign"),
            pytest.param("main%31", "main%2531", id="percent-sign"),
        ],
    )
    def test_asks_about_the_default_branch_whatever_its_name(self, branch: str, in_the_address: str) -> None:
        asked: list[str] = []

        def handler(req: httpx.Request) -> httpx.Response:
            asked.append(req.url.raw_path.decode().partition("?")[0])
            if req.url.path == "/repos/acme/platform":
                return httpx.Response(200, json=_repo(default_branch=branch))
            if req.url.path.endswith("/protection"):
                return httpx.Response(200, json=_protection_full())
            return httpx.Response(200, json=[])

        with _make_collector(handler) as c:
            c.collect()

        assert f"/repos/acme/platform/branches/{in_the_address}/protection" in asked
        assert f"/repos/acme/platform/rules/branches/{in_the_address}" in asked

    def test_unprotected_default_branch_is_high_severity(self) -> None:
        def handler(req: httpx.Request) -> httpx.Response:
            if req.url.path == "/repos/acme/platform":
                return httpx.Response(200, json=_repo())
            if req.url.path.endswith("/protection"):
                return _unprotected()
            return _absent(req)

        with _make_collector(handler) as c:
            findings = c.collect()

        prot = next(f for f in findings if "unprotected" in (f.source_finding_id or ""))
        assert prot.severity == Severity.HIGH
        assert set(prot.control_ids) >= {"SA-11", "CM-3"}

    def test_protected_branch_emits_three_sub_findings(self) -> None:
        def handler(req: httpx.Request) -> httpx.Response:
            if req.url.path == "/repos/acme/platform":
                return httpx.Response(200, json=_repo())
            if req.url.path.endswith("/protection"):
                return httpx.Response(200, json=_protection_full())
            return _absent(req)

        with _make_collector(handler) as c:
            findings = c.collect()

        rule_ids = {f.source_finding_id for f in findings if f.source_finding_id}
        assert "acme/platform:main:pr_review" in rule_ids
        assert "acme/platform:main:status_checks" in rule_ids
        assert "acme/platform:main:enforce_admins" in rule_ids

        pr_review = next(f for f in findings if f.source_finding_id == "acme/platform:main:pr_review")
        assert pr_review.status == FindingStatus.RESOLVED

    def test_zero_reviewers_emits_high_severity_finding(self) -> None:
        def handler(req: httpx.Request) -> httpx.Response:
            if req.url.path == "/repos/acme/platform":
                return httpx.Response(200, json=_repo())
            if req.url.path.endswith("/protection"):
                return httpx.Response(
                    200,
                    json={
                        "required_pull_request_reviews": {"required_approving_review_count": 0},
                        "required_status_checks": {"contexts": ["ci/tests"]},
                        "enforce_admins": {"enabled": True},
                    },
                )
            return _absent(req)

        with _make_collector(handler) as c:
            findings = c.collect()

        pr_review = next(f for f in findings if f.source_finding_id == "acme/platform:main:pr_review")
        assert pr_review.severity == Severity.HIGH
        assert pr_review.status == FindingStatus.ACTIVE


# ── Rulesets ─────────────────────────────────────────────────────────────


def _review_rule(approvals: int) -> dict[str, Any]:
    return {"type": "pull_request", "parameters": {"required_approving_review_count": approvals}}


def _check_rule(*contexts: str) -> dict[str, Any]:
    checks = [{"context": context, "integration_id": 15368} for context in contexts]
    return {"type": "required_status_checks", "parameters": {"required_status_checks": checks}}


def _workflow_rule(*workflows: tuple[int, str]) -> dict[str, Any]:
    files = [{"repository_id": repository, "path": path, "ref": "refs/heads/main"} for repository, path in workflows]
    return {"type": "workflows", "parameters": {"do_not_enforce_on_create": False, "workflows": files}}


def _branch_findings(
    rules: list[list[dict[str, Any]]], *, classic: dict[str, Any] | None = None
) -> dict[str, SecurityFinding]:
    """Collect the findings about the default branch. ``rules`` holds one list per page."""

    def handler(req: httpx.Request) -> httpx.Response:
        if req.url.path == "/repos/acme/platform":
            return httpx.Response(200, json=_repo())
        if req.url.path.endswith("/protection"):
            return _unprotected() if classic is None else httpx.Response(200, json=classic)
        if req.url.path.endswith("/rules/branches/main"):
            page = int(req.url.params.get("page", "1"))
            link = f'<https://api.github.com{req.url.path}?per_page=100&page={page + 1}>; rel="next"'
            return httpx.Response(200, json=rules[page - 1], headers={"Link": link} if page < len(rules) else {})
        return _absent(req)

    with _make_collector(handler) as c:
        return {
            str(f.source_finding_id).rsplit(":", 1)[-1]: f for f in c.collect() if f.resource_type == "GitHub::Branch"
        }


class TestRulesets:
    def test_a_branch_that_only_a_ruleset_protects_is_not_unprotected(self) -> None:
        findings = _branch_findings([[{"type": "deletion"}, _review_rule(1), _check_rule("ci/tests", "ci/lint")]])

        assert sorted(findings) == ["pr_review", "ruleset_bypass", "status_checks"]
        assert findings["pr_review"].compliance_status == ComplianceStatus.PASS
        assert findings["pr_review"].description == "1 approving review(s) required before merge."
        assert findings["status_checks"].compliance_status == ComplianceStatus.PASS
        assert findings["status_checks"].description == "2 required check(s): ci/tests, ci/lint"
        assert findings["status_checks"].raw_data == {"rulesets": [_check_rule("ci/tests", "ci/lint")["parameters"]]}

    @pytest.mark.parametrize(
        "classic", [None, {"enforce_admins": {"enabled": True}}], ids=["ruleset-alone", "with-a-protection-rule"]
    )
    def test_who_may_bypass_a_ruleset_is_not_known(self, classic: dict[str, Any] | None) -> None:
        """GitHub shows the bypass list only to a token that may edit the ruleset."""
        rules = [{**_review_rule(1), "ruleset_id": 7}, {"type": "deletion", "ruleset_id": 5}]
        finding = _branch_findings([rules], classic=classic)["ruleset_bypass"]

        assert finding.compliance_status == ComplianceStatus.UNKNOWN
        assert finding.severity == Severity.LOW
        assert finding.status == FindingStatus.ACTIVE
        assert "is not known" in finding.title
        assert finding.raw_data == {"ruleset_ids": [5, 7]}

    @pytest.mark.parametrize(
        ("enforced", "status", "title", "description"),
        [
            (True, ComplianceStatus.PASS, "disabled", "Admins cannot bypass the branch protection rule."),
            (False, ComplianceStatus.FAIL, "allowed", "Admins can bypass the branch protection rule."),
        ],
        ids=["enforced", "not-enforced"],
    )
    def test_the_admin_setting_speaks_only_for_the_rule_that_has_it(
        self, enforced: bool, status: ComplianceStatus, title: str, description: str
    ) -> None:
        finding = _branch_findings([[_review_rule(2)]], classic={"enforce_admins": {"enabled": enforced}})[
            "enforce_admins"
        ]

        assert finding.compliance_status == status
        assert finding.title == f"Admin bypass of the branch protection rule {title} on 'main'"
        assert finding.description == description

    def test_without_a_ruleset_the_admin_setting_speaks_for_the_whole_branch(self) -> None:
        findings = _branch_findings([[]], classic={"enforce_admins": {"enabled": True}})

        assert sorted(findings) == ["enforce_admins", "pr_review", "status_checks"]
        assert findings["enforce_admins"].title == "Admin bypass disabled on 'main'"
        assert findings["enforce_admins"].description == "Admins cannot bypass branch protection."

    def test_a_ruleset_without_reviews_and_checks_fails_both(self) -> None:
        findings = _branch_findings([[{"type": "deletion"}, {"type": "non_fast_forward"}, _review_rule(0)]])

        assert findings["pr_review"].compliance_status == ComplianceStatus.FAIL
        assert findings["status_checks"].compliance_status == ComplianceStatus.FAIL
        assert "unprotected" not in findings

    def test_the_strictest_of_all_rules_counts(self) -> None:
        classic = {
            "required_pull_request_reviews": {"required_approving_review_count": 1},
            "required_status_checks": {"contexts": ["ci/tests"]},
            "enforce_admins": {"enabled": True},
        }

        findings = _branch_findings([[_review_rule(2), _check_rule("ci/tests", "ci/lint")]], classic=classic)

        assert findings["pr_review"].description == "2 approving review(s) required before merge."
        assert findings["status_checks"].description == "2 required check(s): ci/tests, ci/lint"
        assert findings["enforce_admins"].compliance_status == ComplianceStatus.PASS

    def test_a_required_workflow_is_a_required_check(self) -> None:
        rule = _workflow_rule((42, ".github/workflows/ci.yml"))
        finding = _branch_findings([[rule]])["status_checks"]

        assert finding.compliance_status == ComplianceStatus.PASS
        assert finding.title == "Status checks required on 'main'"
        assert finding.description == "1 required check(s): workflow .github/workflows/ci.yml of repository 42"
        assert finding.raw_data == {"rulesets": [rule["parameters"]]}

    def test_required_workflows_are_counted_with_the_other_checks(self) -> None:
        """Two rulesets may name the same workflow, and two repositories may use the same path."""
        workflows = [
            _workflow_rule((42, ".github/workflows/ci.yml")),
            _workflow_rule((42, ".github/workflows/ci.yml"), (43, ".github/workflows/ci.yml")),
        ]
        finding = _branch_findings([[*workflows, _check_rule("ci/lint")]])["status_checks"]

        assert finding.description == (
            "3 required check(s): ci/lint, workflow .github/workflows/ci.yml of repository 42, "
            "workflow .github/workflows/ci.yml of repository 43"
        )

    def test_rules_from_a_later_page_count(self) -> None:
        findings = _branch_findings([[{"type": "deletion"}], [_review_rule(1)]])

        assert findings["pr_review"].compliance_status == ComplianceStatus.PASS

    def test_a_branch_without_any_rule_is_unprotected(self) -> None:
        findings = _branch_findings([[]])

        assert list(findings) == ["unprotected"]
        assert findings["unprotected"].compliance_status == ComplianceStatus.FAIL
        assert "ruleset" in findings["unprotected"].description


# ── CODEOWNERS ───────────────────────────────────────────────────────────


class TestCodeowners:
    @pytest.mark.parametrize(
        "present_path",
        [".github/CODEOWNERS", "docs/CODEOWNERS", "CODEOWNERS"],
    )
    def test_present_at_any_canonical_path(self, present_path: str) -> None:
        def handler(req: httpx.Request) -> httpx.Response:
            if req.url.path == "/repos/acme/platform":
                return httpx.Response(200, json=_repo())
            if req.url.path.endswith("/protection"):
                return httpx.Response(200, json=_protection_full())
            if "/contents/" in req.url.path:
                if req.url.path.endswith(present_path):
                    return httpx.Response(200, json={"path": present_path})
                return _absent(req)
            return _absent(req)

        with _make_collector(handler) as c:
            findings = c.collect()

        co = next(f for f in findings if f.source_finding_id == "acme/platform:codeowners")
        assert co.status == FindingStatus.RESOLVED
        assert co.severity == Severity.INFORMATIONAL
        assert "SA-11" in co.control_ids

    def test_missing_codeowners_yields_medium_severity(self) -> None:
        def handler(req: httpx.Request) -> httpx.Response:
            if req.url.path == "/repos/acme/platform":
                return httpx.Response(200, json=_repo())
            if req.url.path.endswith("/protection"):
                return httpx.Response(200, json=_protection_full())
            return _absent(req)  # no CODEOWNERS anywhere

        with _make_collector(handler) as c:
            findings = c.collect()

        co = next(f for f in findings if f.source_finding_id == "acme/platform:codeowners-missing")
        assert co.severity == Severity.MEDIUM
        assert co.status == FindingStatus.ACTIVE


# ── Repo-read errors ─────────────────────────────────────────────────────


class TestRepoReadErrors:
    def test_repo_404_raises_collector_error(self) -> None:
        def handler(req: httpx.Request) -> httpx.Response:
            return httpx.Response(404, json={"message": "Not Found"})

        with pytest.raises(Exception) as excinfo, _make_collector(handler) as c:
            c.collect()

        assert "Could not read repo" in str(excinfo.value)

    def test_constructor_rejects_empty_slug(self) -> None:
        with pytest.raises(Exception, match="owner \\+ repo"):
            GitHubCollector(owner="", repo="", token="x")

    @pytest.mark.parametrize("name", _NOT_A_REPOSITORY)
    def test_constructor_rejects_a_name_that_leads_elsewhere(self, name: str) -> None:
        owner, repo = name.split("/", 1)
        with pytest.raises(GitHubCollectorError, match="is not a repository name that GitHub allows"):
            GitHubCollector(owner=owner, repo=repo, token="x")
        with pytest.raises(DependabotCollectorError, match="is not a repository name that GitHub allows"):
            DependabotCollector(owner=owner, repo=repo, token="x")

    @pytest.mark.parametrize("name", _NOT_A_REPOSITORY)
    def test_client_asks_nothing_about_a_name_that_leads_elsewhere(self, name: str) -> None:
        """The OSPS checks get a client and a name, without a collector that looks at the name first."""
        owner, repo = name.split("/", 1)
        asked: list[httpx.Request] = []

        def handler(req: httpx.Request) -> httpx.Response:
            asked.append(req)
            return httpx.Response(200, json=[])

        client = GitHubClient(http=httpx.Client(transport=httpx.MockTransport(handler)))
        for call in (
            client.get_repo,
            lambda owner, repo: client.get_branch_protection(owner, repo, "main"),
            lambda owner, repo: client.get_branch_rules(owner, repo, "main"),
            lambda owner, repo: client.get_contents(owner, repo, "README.md"),
            client.list_releases,
            client.are_vulnerability_alerts_enabled,
            client.is_code_scanning_enabled,
            client.list_security_advisories,
        ):
            with pytest.raises(ValueError, match="is not a repository name that GitHub allows"):
                call(owner, repo)
        assert asked == []

    @pytest.mark.parametrize("name", ["acme/.github", "acme-inc/platform.wiki", "octo_acme/a", "Acme/_x-1", "0/..."])
    def test_constructor_accepts_the_names_that_github_allows(self, name: str) -> None:
        owner, repo = name.split("/", 1)
        client = _client(httpx.Response(200))  # A client of its own would look up api.github.com.
        assert GitHubCollector(owner=owner, repo=repo, client=client).slug == name
        assert DependabotCollector(owner=owner, repo=repo, client=client).slug == name

    def test_api_error_does_not_leak_token(self) -> None:
        """The GitHubApiError must not carry the Authorization header value."""

        def handler(_: httpx.Request) -> httpx.Response:
            return httpx.Response(401, json={"message": "Bad credentials"})

        http = httpx.Client(
            base_url="https://api.github.com",
            transport=httpx.MockTransport(handler),
            headers={"Authorization": "Bearer ghp_MUST_NOT_APPEAR_IN_ERROR"},
        )
        client = GitHubClient(http=http)

        with pytest.raises(GitHubApiError) as excinfo:
            client.get_repo("acme", "platform")

        assert "MUST_NOT_APPEAR" not in str(excinfo.value)


# ── The client: only GitHub can say that something is not there ──────────


def _client(answer: httpx.Response) -> GitHubClient:
    transport = httpx.MockTransport(lambda _: answer)
    return GitHubClient(http=httpx.Client(base_url="https://api.github.com", transport=transport))


def test_a_directory_is_there() -> None:
    """The license texts of a repository can be a folder. GitHub lists its files."""
    files = [{"name": "MIT.txt", "type": "file"}]

    assert _client(httpx.Response(200, json=files)).get_contents("acme", "platform", "LICENSES") == {"_raw": files}


def test_asks_for_the_file_whatever_its_name() -> None:
    asked: list[str] = []

    def handler(req: httpx.Request) -> httpx.Response:
        asked.append(req.url.raw_path.decode())
        return httpx.Response(200, json={"type": "file"})

    client = GitHubClient(http=httpx.Client(base_url="https://api.github.com", transport=httpx.MockTransport(handler)))
    client.get_contents("acme", "platform", "docs/C# 100%.md")
    with pytest.raises(ValueError, match=r"cannot contain '\.\.'"):
        client.get_contents("acme", "platform", "docs/../../../other/contents/README.md")

    assert asked == ["/repos/acme/platform/contents/docs/C%23%20100%25.md"]


@pytest.mark.parametrize(
    "answer",
    [httpx.Response(200, html="<html>Please sign in</html>"), httpx.Response(404, text="404 page not found")],
    ids=["sign-in-page", "gateway"],
)
def test_a_foreign_answer_does_not_mean_that_there_are_no_releases(answer: httpx.Response) -> None:
    with pytest.raises(GitHubApiError):
        _client(answer).list_releases("acme", "platform")


def test_an_error_carries_the_reason_that_github_gave() -> None:
    with pytest.raises(GitHubApiError) as excinfo:
        _client(httpx.Response(403, json={"message": "API rate limit exceeded"})).get_repo("acme", "platform")

    assert excinfo.value.api_message == "API rate limit exceeded"
    assert str(excinfo.value) == "[HTTP 403] GET /repos/acme/platform"


# ── v0.10.0: compliance_status + OCSF round-trip ─────────────────────────


def _full_handler(*, private: bool = True, codeowners: bool = True) -> Callable[[httpx.Request], httpx.Response]:
    """A handler serving a repo + full protection + (optional) CODEOWNERS."""

    def handler(req: httpx.Request) -> httpx.Response:
        if req.url.path == "/repos/acme/platform":
            return httpx.Response(200, json=_repo(private=private))
        if req.url.path.endswith("/protection"):
            return httpx.Response(200, json=_protection_full())
        if "/contents/" in req.url.path:
            if codeowners and req.url.path.endswith(".github/CODEOWNERS"):
                return httpx.Response(200, json={"path": ".github/CODEOWNERS"})
            return _absent(req)
        return _absent(req)

    return handler


def test_private_repo_compliance_status_is_pass() -> None:
    with _make_collector(_full_handler(private=True)) as c:
        findings = c.collect()
    vis = next(f for f in findings if f.source_finding_id == "acme/platform:visibility")
    assert vis.compliance_status == ComplianceStatus.PASS


def test_public_repo_compliance_status_is_warning() -> None:
    with _make_collector(_full_handler(private=False)) as c:
        findings = c.collect()
    vis = next(f for f in findings if f.source_finding_id == "acme/platform:visibility")
    assert vis.compliance_status == ComplianceStatus.WARNING


def test_protected_branch_subfinding_compliance_status_is_pass() -> None:
    with _make_collector(_full_handler()) as c:
        findings = c.collect()
    pr_review = next(f for f in findings if f.source_finding_id == "acme/platform:main:pr_review")
    assert pr_review.compliance_status == ComplianceStatus.PASS


def test_missing_codeowners_compliance_status_is_fail() -> None:
    with _make_collector(_full_handler(codeowners=False)) as c:
        findings = c.collect()
    co = next(f for f in findings if f.source_finding_id == "acme/platform:codeowners-missing")
    assert co.compliance_status == ComplianceStatus.FAIL


def test_github_findings_ocsf_round_trip() -> None:
    pytest.importorskip("py_ocsf_models")
    from evidentia_core.ocsf import finding_from_ocsf, finding_to_ocsf

    with _make_collector(_full_handler()) as c:
        findings = c.collect()
    assert findings
    for f in findings:
        assert finding_from_ocsf(finding_to_ocsf(f)) == f
