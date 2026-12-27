"""A limit that stops a collection early has to show in its run record.

The rule is the same for every source. Stopping at a limit while the source
has more makes the run incomplete, names the limit and gives a reason. Reading
everything, even when that is exactly as many items as the limit allows, is
complete. Losing the thread of a list (a repeated cursor, a refused link, a
shape nobody knows) is an error, not a limit.
"""

from __future__ import annotations

from collections.abc import Callable, Iterator
from dataclasses import dataclass
from typing import Any
from unittest.mock import MagicMock

import httpx
import pytest
from evidentia_collectors.aws import AwsCollector
from evidentia_collectors.bitsight import BitSightCollector
from evidentia_collectors.drata import DrataCollector
from evidentia_collectors.github import DependabotCollector, DependabotCollectorError, GitHubClient, GitHubCollector
from evidentia_collectors.google_workspace import GoogleWorkspaceCollector
from evidentia_collectors.securityscorecard import SecurityScorecardCollector
from evidentia_collectors.vanta import VantaCollector
from evidentia_core.audit import CollectionManifest
from evidentia_core.models.common import utc_now
from evidentia_core.models.finding import ComplianceStatus, SecurityFinding
from evidentia_core.plugins.collectors import SaaSAuthError

Collected = tuple[list[SecurityFinding], CollectionManifest]


def assert_truncated(manifest: CollectionManifest, limit: str, value: int) -> None:
    assert manifest.truncated is True
    assert manifest.truncated_by == [limit]
    assert manifest.is_complete is False
    assert f"{limit}={value}" in (manifest.incomplete_reason or "")
    assert manifest.errors == []


def assert_complete(manifest: CollectionManifest) -> None:
    assert manifest.is_complete is True
    assert manifest.incomplete_reason is None
    assert manifest.truncated is False
    assert manifest.truncated_by == []
    assert manifest.errors == []


def assert_lost_the_thread(manifest: CollectionManifest, words: str) -> None:
    assert manifest.is_complete is False
    assert manifest.truncated is False
    assert manifest.truncated_by == []
    assert words in (manifest.incomplete_reason or "")
    assert manifest.errors == [manifest.incomplete_reason]


# ── Vendor lists that arrive in pages ──────────────────────────────


def _client(base_url: str, bodies: list[Any], seen: list[httpx.Request]) -> httpx.Client:
    """An httpx client that answers with ``bodies`` in order and keeps the requests.

    A body that is a response goes out as it is, and one that is an exception is raised.
    """

    def answer(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        body = bodies[len(seen) - 1]
        if isinstance(body, Exception):
            raise body
        return body if isinstance(body, httpx.Response) else httpx.Response(200, json=body)

    return httpx.Client(base_url=base_url, transport=httpx.MockTransport(answer))


@dataclass(frozen=True)
class PagedSource:
    limit: str
    resource_type: str
    body: Callable[[list[dict[str, Any]], int, int], dict[str, Any]]
    collector: Callable[..., Any]
    base_url: str
    extra: dict[str, Any]

    def collect(self, bodies: list[Any], limit: int) -> tuple[list[SecurityFinding], CollectionManifest, int]:
        seen: list[httpx.Request] = []
        with _client(self.base_url, bodies, seen) as client:
            findings, manifest = self.collector(client=client, **{self.limit: limit}, **self.extra).collect_v2()
        return findings, manifest, len(seen)

    def pages(self, *sizes: int) -> list[dict[str, Any]]:
        """One body per size. Every page but the last says that another follows."""
        items = iter(range(sum(sizes)))
        return [
            self.body([_item(next(items)) for _ in range(size)], number, len(sizes))
            for number, size in enumerate(sizes, start=1)
        ]


def _item(number: int) -> dict[str, Any]:
    name = f"vendor-{number}"
    # Vanta documents the first of the two risk fields, Drata the second.
    risk = {"inherentRiskLevel": "LOW", "risk": "LOW"}
    return {"id": name, "guid": name, "domain": f"{name}.example", "name": name, **risk}


def _vanta_page(items: list[dict[str, Any]], page_info: Any) -> dict[str, Any]:
    return {"results": {"data": items, "pageInfo": page_info}}


def _vanta_body(items: list[dict[str, Any]], page: int, pages: int) -> dict[str, Any]:
    more = page < pages
    return _vanta_page(items, {"hasNextPage": more, "endCursor": f"cursor-{page}" if more else None})


def _drata_body(items: list[dict[str, Any]], page: int, pages: int) -> dict[str, Any]:
    return {"data": items, "pagination": {"cursor": f"cursor-{page}" if page < pages else None}}


def _bitsight_body(items: list[dict[str, Any]], page: int, pages: int) -> dict[str, Any]:
    more = f"https://api.bitsighttech.com/portfolio?offset={page}" if page < pages else None
    return {"results": items, "next": more}


def _securityscorecard_body(items: list[dict[str, Any]], page: int, pages: int) -> dict[str, Any]:
    return {"entries": items, "page": page, "page_count": pages}


VANTA = PagedSource("max_vendors", "vanta-vendor", _vanta_body, VantaCollector, "https://api.vanta.com", {})
DRATA = PagedSource("max_vendors", "drata-vendor", _drata_body, DrataCollector, "https://public-api.drata.com", {})
BITSIGHT = PagedSource(
    "max_companies", "bitsight-company", _bitsight_body, BitSightCollector, "https://api.bitsighttech.com", {}
)
SECURITYSCORECARD = PagedSource(
    "max_companies",
    "securityscorecard-company",
    _securityscorecard_body,
    SecurityScorecardCollector,
    "https://api.securityscorecard.io",
    {"portfolio_id": "portfolio-1"},
)

paged = pytest.mark.parametrize(
    "source",
    [
        pytest.param(VANTA, id="vanta"),
        pytest.param(DRATA, id="drata"),
        pytest.param(BITSIGHT, id="bitsight"),
        pytest.param(SECURITYSCORECARD, id="securityscorecard"),
    ],
)


def _collected(findings: list[SecurityFinding], source: PagedSource) -> int:
    return len({f.resource_id for f in findings if f.resource_type == source.resource_type})


@paged
def test_a_limit_inside_a_page_is_a_truncation(source: PagedSource) -> None:
    findings, manifest, _ = source.collect(source.pages(3), limit=2)

    assert _collected(findings, source) == 2
    assert_truncated(manifest, source.limit, 2)


@paged
def test_a_limit_with_another_page_waiting_is_a_truncation(source: PagedSource) -> None:
    findings, manifest, requests = source.collect(source.pages(2, 1), limit=2)

    assert _collected(findings, source) == 2
    assert_truncated(manifest, source.limit, 2)
    assert requests == 1


@paged
def test_exactly_as_many_items_as_the_limit_is_complete(source: PagedSource) -> None:
    findings, manifest, _ = source.collect(source.pages(1, 1), limit=2)

    assert _collected(findings, source) == 2
    assert_complete(manifest)


@paged
def test_a_limit_nobody_reached_is_complete(source: PagedSource) -> None:
    findings, manifest, requests = source.collect(source.pages(2, 2, 1), limit=50)

    assert _collected(findings, source) == 5
    assert_complete(manifest)
    assert requests == 3


@paged
def test_a_truncated_run_records_the_validation_status_too(source: PagedSource) -> None:
    _, manifest, _ = source.collect(source.pages(3), limit=1)

    assert manifest.validation is not None
    assert manifest.validation.basis == "fixture"


@paged
@pytest.mark.parametrize(
    "body",
    [
        pytest.param({}, id="empty-object"),
        pytest.param({"message": "Your trial has ended"}, id="message"),
        pytest.param({"items": [_item(1)]}, id="another-key"),
        pytest.param({"results": None}, id="null"),
        pytest.param({"results": {"items": [_item(1)]}}, id="another-key-inside"),
    ],
)
def test_an_answer_without_the_list_is_not_an_empty_list(source: PagedSource, body: dict[str, Any]) -> None:
    findings, manifest, _ = source.collect([body], limit=50)

    assert findings == []
    assert_lost_the_thread(manifest, "list")


@paged
def test_entries_that_are_no_objects_are_counted(source: PagedSource) -> None:
    entries: list[Any] = [_item(1), "vendor-2", _item(3), None]
    findings, manifest, _ = source.collect([source.body(entries[:2], 1, 2), source.body(entries[2:], 2, 2)], limit=50)

    assert _collected(findings, source) == 2
    assert_lost_the_thread(manifest, "2 of 4 entries were not JSON objects")
    assert [(count.scanned, count.collected) for count in manifest.coverage_counts] == [(2, 2)]


@paged
@pytest.mark.parametrize(
    ("failure", "words"),
    [
        pytest.param(httpx.Response(502), "HTTP 502", id="out-of-service"),
        pytest.param(httpx.Response(429), "HTTP 429", id="too-many-requests"),
        pytest.param(httpx.Response(401), "HTTP 401", id="token-expired"),
        pytest.param(httpx.Response(200, text="<html>Sign in</html>"), "non-JSON", id="page-of-a-proxy"),
        pytest.param(httpx.ReadTimeout("slow"), "timeout", id="no-answer"),
        pytest.param({"message": "Your trial has ended"}, "list", id="another-shape"),
    ],
)
def test_the_pages_read_before_a_failure_are_kept(source: PagedSource, failure: Any, words: str) -> None:
    first, _ = source.pages(2, 1)
    findings, manifest, requests = source.collect([first, failure], limit=50)

    assert requests == 2
    assert _collected(findings, source) == 2
    assert_lost_the_thread(manifest, words)
    assert [(count.scanned, count.collected) for count in manifest.coverage_counts] == [(2, 2)]
    assert manifest.total_findings == len(findings)


@paged
@pytest.mark.parametrize("status", [401, 403])
def test_a_token_that_is_refused_at_once_ends_in_an_error(source: PagedSource, status: int) -> None:
    with pytest.raises(SaaSAuthError, match=f"HTTP {status}"):
        source.collect([httpx.Response(status)], limit=50)


@pytest.mark.parametrize(
    ("source", "unread"),
    [
        pytest.param(VANTA, "control tests, ongoing monitoring events", id="vanta"),
        pytest.param(DRATA, "control tests, ongoing monitoring events", id="drata"),
        pytest.param(BITSIGHT, "factor scores, historical ratings", id="bitsight"),
        pytest.param(SECURITYSCORECARD, "factor scores, historical grades", id="securityscorecard"),
    ],
)
def test_a_category_nobody_read_is_not_reported_as_read_and_empty(source: PagedSource, unread: str) -> None:
    _, manifest, _ = source.collect(source.pages(1), limit=50)

    assert manifest.empty_categories == []
    assert manifest.warnings == [f"not read by this collector: {unread}"]


@pytest.mark.parametrize(
    "page_info",
    [
        pytest.param({"hasNextPage": True}, id="no-cursor"),
        pytest.param({"hasNextPage": True, "endCursor": 7}, id="cursor-is-not-text"),
        pytest.param(["hasNextPage"], id="page-info-is-not-an-object"),
    ],
)
def test_vanta_says_when_it_cannot_ask_for_the_next_page(page_info: Any) -> None:
    findings, manifest, _ = VANTA.collect([_vanta_page([_item(1)], page_info)], limit=50)

    assert _collected(findings, VANTA) == 1
    assert_lost_the_thread(manifest, "next page")


def test_vanta_names_the_limit_even_when_the_paging_details_are_unknown() -> None:
    findings, manifest, _ = VANTA.collect([_vanta_page([_item(1), _item(2)], ["?"])], limit=1)

    assert _collected(findings, VANTA) == 1
    assert_truncated(manifest, "max_vendors", 1)


def test_vanta_says_when_the_cursor_repeats() -> None:
    page = _vanta_page([_item(1)], {"hasNextPage": True, "endCursor": "same"})
    _, manifest, requests = VANTA.collect([page, page], limit=50)

    assert requests == 2
    assert_lost_the_thread(manifest, "next page")


def _drata_cursor(where: str, cursor: str) -> dict[str, Any]:
    """Put a cursor where Drata documents it, or where another answer may have it."""
    block, _, field = where.rpartition(".")
    return {block: {field: cursor}} if block else {field: cursor}


drata_cursors = pytest.mark.parametrize(
    "where",
    ["pagination.cursor", "nextPageToken", "next_page_token", "pageInfo.endCursor", "page_info.end_cursor"],
)


@drata_cursors
def test_drata_asks_for_the_page_that_a_cursor_names(where: str) -> None:
    seen: list[httpx.Request] = []
    bodies = [{"data": [_item(1)], **_drata_cursor(where, "next")}, DRATA.body([_item(2)], 2, 2)]
    with _client(DRATA.base_url, bodies, seen) as client:
        findings, manifest = DrataCollector(client=client).collect_v2()

    assert [request.url.params.get("cursor") for request in seen] == [None, "next"]
    assert _collected(findings, DRATA) == 2
    assert_complete(manifest)


@drata_cursors
def test_drata_says_when_the_cursor_repeats(where: str) -> None:
    page = {"data": [_item(1)], **_drata_cursor(where, "same")}
    _, manifest, requests = DRATA.collect([page, page], limit=50)

    assert requests == 2
    assert_lost_the_thread(manifest, "next page")


@pytest.mark.parametrize(
    "paging",
    [
        pytest.param({"pagination": {"cursor": 7}}, id="cursor-is-not-text"),
        pytest.param({"pagination": ["abc"]}, id="list"),
        pytest.param({"pagination": "abc"}, id="text"),
        pytest.param({"pagination": {"page": 1, "pages": 5}}, id="no-cursor"),
        pytest.param({"pageInfo": ["abc"]}, id="list-in-another-place"),
    ],
)
def test_drata_says_when_it_cannot_ask_for_the_next_page(paging: dict[str, Any]) -> None:
    findings, manifest, requests = DRATA.collect([{"data": [_item(1)], **paging}], limit=50)

    assert requests == 1
    assert _collected(findings, DRATA) == 1
    assert_lost_the_thread(manifest, "next page")


def test_drata_names_the_limit_even_when_the_paging_details_are_unknown() -> None:
    findings, manifest, _ = DRATA.collect([{"data": [_item(1), _item(2)], "pagination": ["?"]}], limit=1)

    assert _collected(findings, DRATA) == 1
    assert_truncated(manifest, "max_vendors", 1)


@pytest.mark.parametrize(
    ("body", "read", "reported"),
    [
        pytest.param({"data": [_item(1)], "pagination": {"cursor": None, "totalCount": 300}}, 1, 300, id="pagination"),
        pytest.param({"data": [_item(1), _item(2)], "total": 9}, 2, 9, id="total"),
        pytest.param({"data": [_item(1)], "totalCount": 4}, 1, 4, id="totalCount"),
    ],
)
def test_drata_says_when_the_source_reports_more_than_it_sent(body: dict[str, Any], read: int, reported: int) -> None:
    _, manifest, _ = DRATA.collect([body], limit=50)

    assert_lost_the_thread(manifest, f"read {read} of {reported}")


def test_drata_holds_the_total_of_the_first_page_against_the_whole_list() -> None:
    first = {"data": [_item(1), _item(2)], "pagination": {"cursor": "next", "totalCount": 5}}
    findings, manifest, _ = DRATA.collect([first, DRATA.body([_item(3)], 2, 2)], limit=50)

    assert _collected(findings, DRATA) == 3
    assert_lost_the_thread(manifest, "read 3 of 5")


@pytest.mark.parametrize(
    "link",
    [
        pytest.param("https://elsewhere.example/portfolio?offset=1", id="another-host"),
        pytest.param("http://api.bitsighttech.com/portfolio?offset=1", id="clear-text"),
    ],
)
def test_bitsight_says_when_it_refuses_the_next_page(link: str) -> None:
    findings, manifest, requests = BITSIGHT.collect([{"results": [_item(1)], "next": link}], limit=50)

    assert _collected(findings, BITSIGHT) == 1
    assert requests == 1
    assert_lost_the_thread(manifest, "next page")


def test_bitsight_says_when_the_source_reports_more_than_it_sent() -> None:
    _, manifest, _ = BITSIGHT.collect([{"results": [_item(1)], "next": None, "count": 3}], limit=50)

    assert_lost_the_thread(manifest, "read 1 of 3")


def test_securityscorecard_says_when_a_promised_page_is_empty() -> None:
    bodies = [_securityscorecard_body([_item(1)], 1, 3), _securityscorecard_body([], 2, 3)]
    _, manifest, requests = SECURITYSCORECARD.collect(bodies, limit=50)

    assert requests == 2
    assert_lost_the_thread(manifest, "page 2 of 3")


def test_securityscorecard_says_when_the_source_reports_more_than_it_sent() -> None:
    _, manifest, _ = SECURITYSCORECARD.collect([{"entries": [_item(1)], "total": 12}], limit=50)

    assert_lost_the_thread(manifest, "read 1 of 12")


def test_securityscorecard_says_when_it_read_one_portfolio_of_several() -> None:
    several = PagedSource(
        SECURITYSCORECARD.limit,
        SECURITYSCORECARD.resource_type,
        SECURITYSCORECARD.body,
        SECURITYSCORECARD.collector,
        SECURITYSCORECARD.base_url,
        {},
    )
    portfolios = {"entries": [{"id": "first", "name": "First"}, {"id": "second", "name": "Second"}]}
    findings, manifest, _ = several.collect([portfolios, *several.pages(1)], limit=50)

    assert _collected(findings, several) == 1
    assert_lost_the_thread(manifest, "1 of 2 portfolios")
    assert "portfolio_id" in (manifest.incomplete_reason or "")


# ── AWS Security Hub ───────────────────────────────────────────────


def _security_hub(pages: Iterator[dict[str, Any]]) -> AwsCollector:
    """A collector whose Security Hub client pages through ``pages``. It has no STS client."""
    client = MagicMock()
    client.get_paginator.return_value.paginate.return_value = pages
    return AwsCollector(region="us-east-1", _clients={"securityhub": client})


def _hub_page(count: int, *, more: bool = False) -> dict[str, Any]:
    findings = [{"Id": f"finding-{n}", "Title": "A finding", "Description": "Text"} for n in range(count)]
    return {"Findings": findings, **({"NextToken": "next"} if more else {})}


def test_security_hub_names_the_limit_it_stopped_at() -> None:
    findings, manifest = _security_hub(iter([_hub_page(3)])).collect_all_v2(include_config=False, max_findings=2)

    assert len(findings) == 2
    assert_truncated(manifest, "max_findings", 2)
    assert manifest.filters_applied["max_findings"] == 2


def test_security_hub_stops_before_it_asks_for_a_page_it_would_drop() -> None:
    asked: list[int] = []

    def pages() -> Iterator[dict[str, Any]]:
        for number in (1, 2):
            asked.append(number)
            yield _hub_page(2, more=number == 1)

    findings, manifest = _security_hub(pages()).collect_all_v2(include_config=False, max_findings=2)

    assert len(findings) == 2
    assert asked == [1]
    assert_truncated(manifest, "max_findings", 2)


def test_security_hub_with_exactly_the_limit_is_complete() -> None:
    findings, manifest = _security_hub(iter([_hub_page(1, more=True), _hub_page(1)])).collect_all_v2(
        include_config=False, max_findings=2
    )

    assert len(findings) == 2
    assert_complete(manifest)


def test_security_hub_says_so_when_the_default_limit_is_reached() -> None:
    findings, manifest = _security_hub(iter([_hub_page(1001)])).collect_all_v2(include_config=False)

    assert len(findings) == 1000
    assert_truncated(manifest, "max_findings", 1000)


@pytest.mark.parametrize("limit", [0, -1])
def test_security_hub_refuses_a_limit_that_reads_nothing(limit: int) -> None:
    with pytest.raises(ValueError, match="max_findings"):
        _security_hub(iter([])).collect_all_v2(include_config=False, max_findings=limit)


def test_an_unknown_aws_identity_is_a_warning() -> None:
    _, manifest = _security_hub(iter([_hub_page(1)])).collect_all_v2(include_config=False)

    assert_complete(manifest)
    assert any("GetCallerIdentity" in warning for warning in manifest.warnings)


# ── Google Workspace ───────────────────────────────────────────────


def _google(users: list[dict[str, Any]], events: list[dict[str, Any]], **options: Any) -> Collected:
    """Answer the directory and the login-event requests from the two lists, in order."""
    user_pages, event_pages = iter(users), iter(events)

    def answer(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/applications/login"):
            return httpx.Response(200, json=next(event_pages))
        if request.url.params["maxResults"] == "1":  # the connection probe
            return httpx.Response(200, json={"users": []})
        return httpx.Response(200, json=next(user_pages))

    client = httpx.Client(base_url="https://admin.googleapis.com", transport=httpx.MockTransport(answer))
    with client:
        return GoogleWorkspaceCollector(client=client, **options).collect_v2()


def _google_page(key: str, count: int, token: str | None = None) -> dict[str, Any]:
    seen = utc_now().isoformat()
    state = {"suspended": False, "archived": False, "isEnrolledIn2Sv": True, "isEnforcedIn2Sv": True}
    user = {"isAdmin": True, "isDelegatedAdmin": False, **state, "lastLoginTime": seen, "creationTime": seen}
    entry = user if key == "users" else {"events": [{"name": "login_success"}]}
    items = [{"id": f"{key}-{n}", **entry} for n in range(count)]
    return {key: items, **({"nextPageToken": token} if token else {})}


def _google_lists(key: str, pages: list[dict[str, Any]]) -> dict[str, list[dict[str, Any]]]:
    """Put ``pages`` on the list under test and one short page on the other."""
    lists = {"users": [_google_page("users", 1)], "events": [_google_page("items", 1)]}
    lists["events" if key == "items" else "users"] = pages
    return lists


google_lists = pytest.mark.parametrize(
    ("key", "limit"),
    [pytest.param("users", "max_users", id="users"), pytest.param("items", "max_login_events", id="events")],
)


@google_lists
def test_google_names_the_limit_it_stopped_at(key: str, limit: str) -> None:
    _, manifest = _google(**_google_lists(key, [_google_page(key, 2, "next")]), **{limit: 2})

    assert_truncated(manifest, limit, 2)


@google_lists
def test_google_with_exactly_the_limit_over_two_pages_is_complete(key: str, limit: str) -> None:
    findings, manifest = _google(
        **_google_lists(key, [_google_page(key, 1, "next"), _google_page(key, 1)]), **{limit: 2}
    )

    assert_complete(manifest)
    assert not any(f.raw_data.get("truncated") for f in findings if f.raw_data)


@google_lists
def test_google_says_when_the_page_token_repeats(key: str, limit: str) -> None:
    pages = [_google_page(key, 1, "same"), _google_page(key, 1, "same")]
    _, manifest = _google(**_google_lists(key, pages), **{limit: 50})

    assert_lost_the_thread(manifest, "next page")


def test_google_names_both_limits() -> None:
    _, manifest = _google([_google_page("users", 2)], [_google_page("items", 3)], max_users=1, max_login_events=2)

    assert manifest.truncated_by == ["max_users", "max_login_events"]
    assert "max_users=1" in (manifest.incomplete_reason or "")
    assert "max_login_events=2" in (manifest.incomplete_reason or "")


def test_google_does_not_report_login_events_nobody_read_as_empty() -> None:
    _, manifest = _google([_google_page("users", 1)], [], login_window_days=0)

    assert_complete(manifest)
    assert manifest.empty_categories == []
    assert manifest.warnings == ["login events were not read because login_window_days is 0"]


# ── GitHub repository ──────────────────────────────────────────────

_REPO = "/repos/acme/platform"
_PROTECTION = f"{_REPO}/branches/main/protection"
_RULES = f"{_REPO}/rules/branches/main"
_PROTECTED = httpx.Response(200, json={"enforce_admins": {"enabled": True}})
_UNPROTECTED = httpx.Response(404, json={"message": "Branch not protected"})
_NOT_FOUND = httpx.Response(404, json={"message": "Not Found"})
_OWNED = httpx.Response(200, json={"path": "CODEOWNERS"})

# Answers that GitHub did not write. They say nothing about the repository.
_FOREIGN_ANSWERS = [
    pytest.param(httpx.Response(200, html="<html>Please sign in</html>"), id="sign-in-page"),
    pytest.param(httpx.Response(200, text='{"required_pull_request_reviews": {"requ'), id="cut-off"),
    pytest.param(httpx.Response(200, text="null"), id="null"),
    pytest.param(httpx.Response(404, text="404 page not found"), id="gateway"),
]


def _github_client(answer: Callable[[httpx.Request], httpx.Response]) -> GitHubClient:
    transport = httpx.MockTransport(answer)
    return GitHubClient(http=httpx.Client(base_url="https://api.github.com", transport=transport))


def _github(answers: dict[str, httpx.Response]) -> tuple[dict[str, SecurityFinding], CollectionManifest]:
    """Scan one repository. A path without an answer does not exist, and no ruleset applies."""
    known = {
        _REPO: httpx.Response(200, json={"private": True, "default_branch": "main"}),
        _RULES: httpx.Response(200, json=[]),
        **answers,
    }
    client = _github_client(lambda request: known.get(request.url.path, _NOT_FOUND))
    findings, manifest = GitHubCollector(owner="acme", repo="platform", client=client).collect_v2()
    return {str(finding.source_finding_id): finding for finding in findings}, manifest


def _branch_count(manifest: CollectionManifest) -> tuple[int, int, int]:
    (count,) = [c for c in manifest.coverage_counts if c.resource_type == "github-branch-protection"]
    return count.scanned, count.matched_filter, count.collected


def test_github_with_every_read_answered_is_complete() -> None:
    findings, manifest = _github({_PROTECTION: _PROTECTED, f"{_REPO}/contents/CODEOWNERS": _OWNED})

    assert_complete(manifest)
    assert manifest.warnings == []
    assert _branch_count(manifest) == (1, 1, 3)
    assert manifest.validation is not None
    assert manifest.validation.basis == "fixture"
    assert findings["acme/platform:codeowners"].compliance_status == ComplianceStatus.PASS


@pytest.mark.parametrize(
    "answer",
    [
        pytest.param(httpx.Response(500), id="server-error"),
        pytest.param(httpx.Response(403, json={"message": "Must have admin rights to Repository."}), id="forbidden"),
        # GitHub's answer when the token may not see the rules. For an
        # unprotected branch it says "Branch not protected" instead.
        pytest.param(_NOT_FOUND, id="hidden"),
        pytest.param(
            httpx.Response(
                404, json={"documentation_url": "https://docs.github.com/" + "x" * 200, "message": "Not Found"}
            ),
            id="hidden-behind-a-long-link",
        ),
        pytest.param(httpx.Response(404, json={"message": "Branch not found"}), id="no-such-branch"),
        pytest.param(httpx.Response(200, json=[{"enforce_admins": {"enabled": True}}]), id="list"),
        *_FOREIGN_ANSWERS,
    ],
)
def test_github_says_when_branch_protection_could_not_be_read(answer: httpx.Response) -> None:
    findings, manifest = _github({_PROTECTION: answer, f"{_REPO}/contents/CODEOWNERS": _OWNED})

    assert_lost_the_thread(manifest, "branch protection")
    assert findings["acme/platform:main:protection-error"].compliance_status == ComplianceStatus.UNKNOWN
    assert [key for key in findings if ":main:" in key] == ["acme/platform:main:protection-error"]
    assert _branch_count(manifest) == (0, 0, 1)


@pytest.mark.parametrize(
    "answer",
    [
        pytest.param(httpx.Response(500), id="server-error"),
        pytest.param(_NOT_FOUND, id="not-found"),
        pytest.param(httpx.Response(200, json={"message": "Not a list"}), id="object"),
        pytest.param(httpx.Response(200, json=["deletion"]), id="names"),
        *_FOREIGN_ANSWERS,
    ],
)
def test_github_does_not_call_a_branch_unprotected_without_the_rulesets(answer: httpx.Response) -> None:
    findings, manifest = _github({_PROTECTION: _UNPROTECTED, _RULES: answer, f"{_REPO}/contents/CODEOWNERS": _OWNED})

    assert_lost_the_thread(manifest, f"branch protection: [HTTP {answer.status_code}] GET {_RULES}")
    assert [key for key in findings if ":main:" in key] == ["acme/platform:main:protection-error"]
    assert _branch_count(manifest) == (0, 0, 1)


def test_github_reads_an_unprotected_branch_as_a_failed_control() -> None:
    findings, manifest = _github({_PROTECTION: _UNPROTECTED, f"{_REPO}/contents/CODEOWNERS": _OWNED})

    assert_complete(manifest)
    assert findings["acme/platform:main:unprotected"].compliance_status == ComplianceStatus.FAIL
    assert _branch_count(manifest) == (1, 1, 1)


def test_github_says_what_it_leaves_out_of_a_ruleset() -> None:
    judged = ["pull_request", "required_status_checks", "workflows"]
    rules = [{"type": name} for name in ["non_fast_forward", *judged, "code_scanning", "code_scanning"]]
    answers = {_PROTECTION: _UNPROTECTED, _RULES: httpx.Response(200, json=rules)}
    _, manifest = _github({**answers, f"{_REPO}/contents/CODEOWNERS": _OWNED})

    assert_complete(manifest)
    assert manifest.warnings == [
        "rulesets: who may bypass them is not read",
        "rulesets: this collector does not judge rules of the type code_scanning, non_fast_forward",
    ]


def test_github_with_only_rules_that_it_judges_names_no_other() -> None:
    rules = httpx.Response(200, json=[{"type": "pull_request"}])
    _, manifest = _github({_PROTECTION: _UNPROTECTED, _RULES: rules, f"{_REPO}/contents/CODEOWNERS": _OWNED})

    assert_complete(manifest)
    assert manifest.warnings == ["rulesets: who may bypass them is not read"]


@pytest.mark.parametrize("answer", [pytest.param(httpx.Response(502), id="server-error"), *_FOREIGN_ANSWERS])
def test_github_does_not_call_codeowners_missing_after_a_failed_read(answer: httpx.Response) -> None:
    findings, manifest = _github({_PROTECTION: _PROTECTED, f"{_REPO}/contents/docs/CODEOWNERS": answer})

    assert_lost_the_thread(manifest, "docs/CODEOWNERS")
    assert findings["acme/platform:codeowners-error"].compliance_status == ComplianceStatus.UNKNOWN
    assert "acme/platform:codeowners-missing" not in findings


def test_github_needs_only_one_codeowners_file() -> None:
    findings, manifest = _github(
        {
            _PROTECTION: _PROTECTED,
            f"{_REPO}/contents/.github/CODEOWNERS": httpx.Response(502),
            f"{_REPO}/contents/CODEOWNERS": _OWNED,
        }
    )

    assert_complete(manifest)
    assert findings["acme/platform:codeowners"].compliance_status == ComplianceStatus.PASS


# ── GitHub Dependabot alerts ───────────────────────────────────────


def _alerts(*numbers: int) -> list[dict[str, Any]]:
    seen = "2025-04-01T00:00:00Z"
    return [{"number": number, "state": "open", "created_at": seen, "updated_at": seen} for number in numbers]


def _dependabot(pages: list[Any], *, cursors: list[str] | None = None, **options: Any) -> tuple[Collected, list[str]]:
    """Read alert pages the way GitHub serves them.

    The next page is named by a cursor in the ``Link`` header, and a request
    with a ``page`` parameter is refused.
    """
    names = cursors or [f"cursor-{number}" for number in range(1, len(pages))]
    asked: list[str] = []

    def answer(request: httpx.Request) -> httpx.Response:
        if "page" in request.url.params:
            message = "Pagination using the `page` parameter is not supported."
            return httpx.Response(400, json={"message": message})
        number = len(asked)
        asked.append(request.url.params.get("after", ""))
        body = pages[number]
        if isinstance(body, httpx.Response):
            return body
        link = '<https://api.github.com/repositories/1/dependabot/alerts?per_page=100&after={}>; rel="next"'
        headers = {"Link": link.format(names[number])} if number < len(names) else {}
        return httpx.Response(200, json=body, headers=headers)

    collector = DependabotCollector(owner="acme", repo="platform", client=_github_client(answer), **options)
    return collector.collect_v2(), asked


def test_dependabot_follows_the_cursor_to_the_last_page() -> None:
    (findings, manifest), asked = _dependabot([_alerts(3), _alerts(2), _alerts(1)])

    assert [finding.source_finding_id for finding in findings] == ["3", "2", "1"]
    assert asked == ["", "cursor-1", "cursor-2"]
    assert_complete(manifest)


def test_dependabot_names_the_page_limit_it_stopped_at() -> None:
    (findings, manifest), asked = _dependabot([_alerts(3), _alerts(2), _alerts(1)], max_pages=2)

    assert len(findings) == 2
    assert len(asked) == 2
    assert_truncated(manifest, "max_pages", 2)


def test_dependabot_with_exactly_as_many_pages_as_the_limit_is_complete() -> None:
    (findings, manifest), _ = _dependabot([_alerts(3), _alerts(2)], max_pages=2)

    assert len(findings) == 2
    assert_complete(manifest)


def test_dependabot_says_when_the_cursor_repeats() -> None:
    pages = [_alerts(3), _alerts(2), _alerts(1)]
    (findings, manifest), asked = _dependabot(pages, cursors=["cursor-1", "cursor-1", "cursor-1"])

    assert len(findings) == 2
    assert asked == ["", "cursor-1"]
    assert_lost_the_thread(manifest, "repeated")


@pytest.mark.parametrize("body", [{"message": "moved"}, None, ["not an alert"]])
def test_dependabot_does_not_read_an_unknown_answer_as_no_alerts(body: Any) -> None:
    (findings, manifest), _ = _dependabot([body])

    assert findings == []
    assert manifest.empty_categories == []
    assert_lost_the_thread(manifest, "alerts")


def test_dependabot_keeps_the_pages_it_read_before_a_failure() -> None:
    (findings, manifest), _ = _dependabot([_alerts(2), httpx.Response(502)])

    assert [finding.source_finding_id for finding in findings] == ["2"]
    assert_lost_the_thread(manifest, "HTTP 502")


def test_dependabot_with_no_alerts_attests_an_empty_list() -> None:
    (findings, manifest), _ = _dependabot([[]])

    assert findings == []
    assert manifest.empty_categories == ["github-dependabot-alerts"]
    assert_complete(manifest)


@pytest.mark.parametrize("limit", [0, -1])
def test_dependabot_refuses_a_limit_that_reads_nothing(limit: int) -> None:
    with pytest.raises(DependabotCollectorError, match="max_pages"):
        DependabotCollector(owner="acme", repo="platform", client=MagicMock(), max_pages=limit)
