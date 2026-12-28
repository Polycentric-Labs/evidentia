"""No client sends a request that carries a credential to a host that another server named.

A server can name one in a redirect or in the link to the next page. The clients of the vendors' SDKs follow
redirects by themselves, so their tests record what reaches the transport.
"""

from __future__ import annotations

import io
import json
from collections.abc import Callable
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import httpx
import pytest
from evidentia_collectors.bitsight import BitSightCollector
from evidentia_collectors.github.client import GitHubApiError, GitHubClient
from evidentia_collectors.okta import OktaCollector, OktaQueryError
from evidentia_collectors.snowflake import SnowflakeCollector
from evidentia_collectors.vanta import VantaCollector
from evidentia_core.plugins.collectors import SaaSQueryError
from evidentia_integrations.jira.client import JiraClient
from evidentia_integrations.jira.config import JiraConfig
from evidentia_integrations.servicenow.client import ServiceNowClient
from evidentia_integrations.servicenow.config import ServiceNowConfig

SECRET = "made-up-" + "a" * 16
VENDOR = "api.vanta.com"
ELSEWHERE = "elsewhere.example.net"

Answer = tuple[int, dict[str, str], Any]


# ── httpx clients ──────────────────────────────────────────────────


def _vanta(answer: httpx.Response, seen: list[str]) -> VantaCollector:
    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(str(request.url))
        return answer

    client = httpx.Client(transport=httpx.MockTransport(handler), base_url="https://api.vanta.com")
    return VantaCollector(client=client)


@pytest.mark.parametrize(
    "link",
    [
        f"https://{ELSEWHERE}/v1/vendors?cursor=2",
        "http://api.vanta.com/v1/vendors?cursor=2",
        f"https://{VENDOR}:8443/v1/vendors",
        f"https://api.vanta.com@{ELSEWHERE}/v1/vendors",
    ],
)
def test_the_shared_client_does_not_follow_a_link_to_another_origin(link: str) -> None:
    seen: list[str] = []
    with pytest.raises(SaaSQueryError, match="another address"):
        _vanta(httpx.Response(200, json={}), seen)._get(link)
    assert seen == []


@pytest.mark.parametrize("link", ["/v1/vendors", "https://api.vanta.com/v1/vendors"])
def test_the_shared_client_follows_a_link_on_its_own_origin(link: str) -> None:
    seen: list[str] = []
    assert _vanta(httpx.Response(200, json={"a": 1}), seen)._get(link) == {"a": 1}
    assert seen == ["https://api.vanta.com/v1/vendors"]


#: Where a redirect leads, and how the message names it. urllib raises a ValueError for the last three.
REDIRECTS = [
    (f"https://{ELSEWHERE}/x", ELSEWHERE),
    (f"https://a[@{ELSEWHERE}/", "no single reading"),
    (f"https://[{ELSEWHERE}/", "no single reading"),
    (f"https://a\u2100@{ELSEWHERE}/", "no single reading"),
]


@pytest.mark.parametrize(("location", "named"), REDIRECTS)
def test_the_shared_client_says_that_the_answer_was_a_redirect(location: str, named: str) -> None:
    seen: list[str] = []
    answer = httpx.Response(302, headers={b"location": location.encode()}, json={"results": []})
    with pytest.raises(SaaSQueryError, match=f"HTTP 302.*{named}") as error:
        _vanta(answer, seen)._get("/v1/vendors")
    assert error.value.status_code == 302
    assert seen == ["https://api.vanta.com/v1/vendors"]


UNREADABLE = [f"https://a[@{ELSEWHERE}/portfolio?cursor=2", f"https://[{ELSEWHERE}/portfolio?cursor=2"]
"""urllib raises an error for these instead of naming a host."""


@pytest.mark.parametrize("link", UNREADABLE)
def test_bitsight_keeps_its_page_if_the_link_to_the_next_one_cannot_be_read(link: str) -> None:
    seen: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request.url.host)
        return httpx.Response(200, json={"results": [{"guid": "c1", "name": "Acme", "rating": 720}], "next": link})

    client = httpx.Client(transport=httpx.MockTransport(handler), base_url="https://api.bitsighttech.com")
    findings, manifest = BitSightCollector(client=client).collect_v2()
    assert findings
    assert not manifest.is_complete
    assert "the link to the next page cannot be read" in str(manifest.errors)
    assert set(seen) == {"api.bitsighttech.com"}


@pytest.mark.parametrize("link", UNREADABLE)
def test_github_says_that_the_link_to_the_next_page_cannot_be_read(link: str) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, headers={"link": f'<{link}>; rel="next"'}, json=[])

    client = httpx.Client(transport=httpx.MockTransport(handler), base_url="https://api.github.com")
    with pytest.raises(GitHubApiError, match="link to the next page cannot be read"):
        GitHubClient(http=client).request_page("/repos/o/r/dependabot/alerts")


@pytest.mark.parametrize(("location", "named"), REDIRECTS)
def test_okta_and_github_say_that_the_answer_was_a_redirect(location: str, named: str) -> None:
    seen: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request.url.host)
        return httpx.Response(302, headers={b"location": location.encode()}, json=[{"id": "1"}])

    okta = httpx.Client(transport=httpx.MockTransport(handler), base_url="https://acme.okta.com")
    with pytest.raises(OktaQueryError, match=f"HTTP 302.*{named}") as error:
        OktaCollector(client=okta)._api_get("/api/v1/users")
    assert error.value.status_code == 302
    github = httpx.Client(transport=httpx.MockTransport(handler), base_url="https://api.github.com")
    with pytest.raises(GitHubApiError, match=f"HTTP 302.*{named}"):
        GitHubClient(http=github).request("GET", "/repos/o/r")
    assert seen == ["acme.okta.com", "api.github.com"]


def test_the_httpx_clients_follow_no_redirect() -> None:
    vanta = VantaCollector(api_token=SECRET, block_private_ips=False)._ensure_client()
    bitsight = BitSightCollector(api_token=SECRET, block_private_ips=False)._ensure_client()
    okta = OktaCollector(org_url="https://acme.okta.com", api_token=SECRET, block_private_ips=False)._ensure_client()
    github = GitHubClient(token=SECRET, block_private_ips=False)._http
    jira = JiraClient(
        JiraConfig(base_url="https://acme.atlassian.net", email="a@example.com", api_token=SECRET, project_key="SEC")
    )._http
    servicenow = ServiceNowClient(
        ServiceNowConfig(instance_url="https://acme.service-now.com", user="reader", password=SECRET)
    )._http
    for client in (vanta, bitsight, okta, github, jira, servicenow):
        assert client.follow_redirects is False
        client.close()


# ── SDKs that use requests ─────────────────────────────────────────


@pytest.fixture
def transport(monkeypatch: pytest.MonkeyPatch) -> tuple[list[str], list[Callable[[str], Answer]]]:
    """Answers in place of the network. Returns the URLs that were requested and a slot for the answers."""
    requests = pytest.importorskip("requests")
    seen: list[str] = []
    answers: list[Callable[[str], Answer]] = []

    def send(_: Any, request: Any, **__: Any) -> Any:
        seen.append(request.url)
        status, headers, body = answers[0](request.url)
        response = requests.Response()
        response.status_code = status
        response.headers.update(headers)
        response.url = request.url
        response.request = request
        response.raw = io.BytesIO(json.dumps(body).encode())
        return response

    monkeypatch.setattr(requests.adapters.HTTPAdapter, "send", send)
    return seen, answers


def _hosts(seen: list[str]) -> set[str | None]:
    return {urlsplit(url).hostname for url in seen}


def test_a_tableau_sign_in_stays_on_the_server(
    transport: tuple[list[str], list[Callable[[str], Answer]]], monkeypatch: pytest.MonkeyPatch
) -> None:
    pytest.importorskip("tableauserverclient")
    from evidentia_integrations.tableau.client import TableauAuthError, TableauClient
    from evidentia_integrations.tableau.config import TableauConfig

    seen, answers = transport
    answers.append(lambda _: (307, {"location": f"https://{ELSEWHERE}/api/3.20/auth/signin"}, {}))
    monkeypatch.setenv("TABLEAU_PAT_NAME", "reader")
    monkeypatch.setenv("TABLEAU_PAT_SECRET", SECRET)
    client = TableauClient(TableauConfig(server_url="https://tableau.example.com"))
    with pytest.raises(TableauAuthError, match=ELSEWHERE):
        client._signin()
    assert _hosts(seen) == {"tableau.example.com"}


def test_the_databricks_client_stays_on_the_workspace(
    transport: tuple[list[str], list[Callable[[str], Answer]]], monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    pytest.importorskip("databricks.sdk")
    from evidentia_collectors.databricks import DatabricksAuthError, DatabricksCollector

    seen, answers = transport
    answers.append(lambda _: (307, {"location": f"https://{ELSEWHERE}/"}, {}))
    monkeypatch.setenv("DATABRICKS_TOKEN", SECRET)
    monkeypatch.setenv("DATABRICKS_CONFIG_FILE", str(tmp_path / "none"))
    collector = DatabricksCollector(host="https://acme.cloud.databricks.com", block_private_ips=False)
    with pytest.raises(DatabricksAuthError, match=ELSEWHERE):
        collector.test_connection()
    assert _hosts(seen) == {"acme.cloud.databricks.com"}


def test_the_sign_in_for_power_bi_stays_at_microsoft(
    transport: tuple[list[str], list[Callable[[str], Answer]]], monkeypatch: pytest.MonkeyPatch
) -> None:
    pytest.importorskip("msal")
    from evidentia_integrations.powerbi.client import PowerBIAuthError, PowerBIClient
    from evidentia_integrations.powerbi.config import PowerBIConfig

    home = "https://login.microsoftonline.com/tenant"

    def answer(url: str) -> Answer:
        if url.partition("?")[0].endswith("openid-configuration"):
            endpoints = {"authorization_endpoint": f"{home}/authorize", "token_endpoint": f"{home}/token"}
            return 200, {}, {**endpoints, "issuer": f"{home}/v2.0"}
        return 307, {"location": f"https://{ELSEWHERE}/token"}, {}

    seen, answers = transport
    answers.append(answer)
    monkeypatch.setenv("POWERBI_CLIENT_SECRET", SECRET)
    client = PowerBIClient(PowerBIConfig(workspace_id="w", tenant_id="tenant", client_id="c"))
    with pytest.raises(PowerBIAuthError):
        client._signin()
    assert f"{home}/token" in seen
    assert _hosts(seen) == {"login.microsoftonline.com"}


# ── Snowflake ──────────────────────────────────────────────────────


@pytest.mark.parametrize(
    ("account", "host"),
    [
        ("acme", "acme.snowflakecomputing.com"),
        ("org-acme", "org-acme.snowflakecomputing.com"),
        ("acme.eu-central-1", "acme.eu-central-1.snowflakecomputing.com"),
        ("acme.cn-northwest-1", "acme.cn-northwest-1.snowflakecomputing.cn"),
    ],
)
def test_the_guard_looks_at_the_host_that_the_snowflake_driver_uses(account: str, host: str) -> None:
    pytest.importorskip("snowflake.connector")
    from snowflake.connector.util_text import construct_hostname

    assert construct_hostname(None, account) == host
    assert SnowflakeCollector(account=account, user="reader", password=SECRET)._account_host() == host
