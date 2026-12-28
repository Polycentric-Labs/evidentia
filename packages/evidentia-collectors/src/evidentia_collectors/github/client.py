"""httpx-based GitHub REST client — minimal surface for evidence collection.

It covers these endpoints:

- ``GET /repos/{owner}/{repo}`` — repo metadata (default branch, visibility)
- ``GET /repos/{owner}/{repo}/branches/{branch}/protection``: branch
  protection rules (404 if not protected)
- ``GET /repos/{owner}/{repo}/rules/branches/{branch}``: the rules that
  rulesets of the repository or the organization apply to the branch
- ``GET /repos/{owner}/{repo}/contents/{path}`` — test CODEOWNERS
  existence at ``.github/CODEOWNERS``, ``docs/CODEOWNERS``, or root

All methods are synchronous. An async client lands in v0.5.1 along
with the multi-repo batch collector.

Credentials are per-call via the ``Authorization`` header; the client
never logs the token value. A ``GitHubApiError`` exception wraps
non-2xx responses with the response status + reason phrase, never the
outbound headers.
"""

from __future__ import annotations

import logging
import re
from typing import Any
from urllib.parse import parse_qsl, quote, urlsplit

import httpx

logger = logging.getLogger(__name__)

# What GitHub allows as the name of an owner or a repository. Any other text could take a
# request somewhere else in the API: "x/../../../user" as the repository asks for /user.
REPOSITORY_NAME = r"(?!\.{1,2}\Z)[A-Za-z0-9._-]+"

# What GitHub says when a feature is off. The status does not settle it, because a
# token that may not look gets the same one, with "Not Found", "Resource not
# accessible by integration" or "You are not authorized to read code scanning alerts."
_ALERTS_OFF = re.compile("Vulnerability alerts are disabled")
# The last one is the answer for a repository that no scan has reported on.
_CODE_SCANNING_OFF = re.compile(
    "(Code|Advanced) Security must be enabled|Code scanning is not enabled|no analysis found", re.IGNORECASE
)


def _repository(owner: str, repo: str) -> str:
    """The address of a repository in the API. Raises ``ValueError`` for a name that GitHub does not allow."""
    if not re.fullmatch(REPOSITORY_NAME, owner) or not re.fullmatch(REPOSITORY_NAME, repo):
        raise ValueError("'owner/repo' is not a repository name that GitHub allows.")
    return f"/repos/{owner}/{repo}"


class GitHubApiError(Exception):
    """Raised when GitHub refuses a request, or answers with something else than it documents.

    ``api_message`` is the reason that GitHub gave. The error page of a proxy
    has none.
    """

    def __init__(
        self,
        message: str,
        *,
        status_code: int,
        body_excerpt: str | None = None,
        api_message: str | None = None,
    ) -> None:
        self.status_code = status_code
        self.body_excerpt = body_excerpt
        self.api_message = api_message
        super().__init__(f"[HTTP {status_code}] {message}")


class GitHubClient:
    """Minimal GitHub REST client backed by httpx.

    Usage::

        with GitHubClient(token="ghp_...") as gh:
            repo = gh.get_repo("polycentric-labs", "evidentia")
            protection = gh.get_branch_protection("polycentric-labs", "evidentia", "main")

    A method that takes ``owner`` and ``repo`` raises ``ValueError`` for a name
    that GitHub does not allow, and sends no request.
    """

    BASE_URL = "https://api.github.com"
    API_VERSION = "2022-11-28"

    def __init__(
        self,
        *,
        token: str | None = None,
        http: httpx.Client | None = None,
        base_url: str | None = None,
        block_private_ips: bool = True,
    ) -> None:
        headers: dict[str, str] = {
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": self.API_VERSION,
            "User-Agent": "evidentia-collectors",
        }
        if token:
            headers["Authorization"] = f"Bearer {token}"

        effective_base_url = base_url or self.BASE_URL
        # F-V1010-S1: the host + validated public IPs so the request path
        # can PIN resolution through the connection (httpx re-resolves the
        # hostname when it opens a socket — a DNS-rebind between validation
        # and connection would otherwise bypass the guard). Empty for an
        # injected `http` client (the caller owns its destination).
        self._pinned_host: str = ""
        self._pinned_ips: list[str] = []
        # SECURE-BY-DEFAULT (threat-model T2): when the client owns its
        # own httpx.Client (no injected `http`), refuse a base_url that
        # resolves to a private / loopback / link-local / metadata
        # address before binding it. The default api.github.com is
        # public so this is a no-op for the common path; a GitHub
        # Enterprise base_url pointed at an internal host must opt out
        # via block_private_ips=False (--allow-private-ips on the CLI).
        # An injected `http` client skips the check — the caller owns it.
        if http is None:
            from evidentia_core.network_guard import (
                SSRFBlockedError,
                _extract_host,
                enforce_public_host,
            )

            try:
                self._pinned_ips = enforce_public_host(
                    effective_base_url,
                    subsystem="github-repo-scan",
                    block_private=block_private_ips,
                )
            except SSRFBlockedError as exc:
                raise GitHubApiError(str(exc), status_code=0) from exc
            self._pinned_host = _extract_host(effective_base_url)

        self._http = http or httpx.Client(
            base_url=effective_base_url,
            headers=headers,
            timeout=20.0,
        )

    def close(self) -> None:
        self._http.close()

    def __enter__(self) -> GitHubClient:
        return self

    def __exit__(self, *_: object) -> None:
        self.close()

    def _pinned_request(
        self,
        method: str,
        path: str,
        *,
        params: dict[str, Any] | None = None,
    ) -> httpx.Response:
        """Issue an httpx request with the validated resolution pinned.

        F-V1010-S1: httpx re-resolves the hostname when it opens a
        connection, so a DNS-rebind between the constructor's
        ``enforce_public_host`` validation and this request could
        otherwise reach a private address. The pin forces the
        connection lookup to the IPs already classified as public; it
        is a no-op when ``_pinned_ips`` is empty (injected client /
        opt-out), so SNI / Host / cert verification stay on the
        hostname.
        """
        from evidentia_core.network_guard import pin_resolved_host

        with pin_resolved_host(self._pinned_host, self._pinned_ips):
            return self._http.request(method, path, params=params)

    def _send(self, method: str, path: str, params: dict[str, Any] | None = None) -> httpx.Response:
        """Issue a request; translate everything but a 2xx answer into :class:`GitHubApiError`."""
        from evidentia_core.security.egress import redirect_origin

        try:
            response = self._pinned_request(method, path, params=params)
        except httpx.HTTPError as e:
            raise GitHubApiError(f"GitHub request failed: {e}", status_code=0) from e
        if 200 <= response.status_code < 300:
            return response
        try:
            refusal = response.json()
        except ValueError:
            refusal = None
        moved = redirect_origin(response)
        raise GitHubApiError(
            f"{method.upper()} {path}" + (f": a redirect to {moved}, which was not followed" if moved else ""),
            status_code=response.status_code,
            body_excerpt=response.text[:200],
            api_message=str(refusal["message"]) if isinstance(refusal, dict) and refusal.get("message") else None,
        )

    def _request(self, method: str, path: str) -> dict[str, Any]:
        """Issue a request that GitHub answers with one JSON object; any other answer raises."""
        body = self.request(method, path)
        if not isinstance(body, dict):
            raise GitHubApiError(f"{method.upper()} {path}: expected a JSON object", status_code=200)
        return body

    def request(
        self,
        method: str,
        path: str,
        *,
        params: dict[str, Any] | None = None,
        expected_status: set[int] | None = None,
    ) -> Any:
        """Issue a request; return the decoded JSON body as-is.

        Added in v0.7.0 for endpoints that return JSON arrays (e.g.,
        GitHub's Dependabot alerts endpoint at
        ``/repos/{owner}/{repo}/dependabot/alerts``). The pre-existing
        :meth:`_request` only handled dict responses; this method
        returns whatever httpx decodes (list or dict) and honors
        ``params`` for query-string pagination.

        ``expected_status`` lets callers treat specific non-2xx codes
        (e.g. 404 for "not found, that's informative") as signal: those
        return ``None`` instead of raising, as does a 204. The code alone is
        not enough, because a proxy has 404 pages too. GitHub gives a reason
        with every refusal, and only such an answer is about the repository.
        """
        try:
            response = self._send(method, path, params)
        except GitHubApiError as e:
            if e.api_message and expected_status and e.status_code in expected_status:
                return None
            raise
        if response.status_code == 204:
            return None
        try:
            body = response.json()
        except ValueError:
            body = None
        if body is None:
            raise GitHubApiError(
                f"{method.upper()} {path}: expected JSON data",
                status_code=response.status_code,
                body_excerpt=response.text[:200],
            )
        return body

    def request_page(
        self,
        path: str,
        *,
        params: dict[str, Any] | None = None,
    ) -> tuple[Any, dict[str, str] | None]:
        """Return one page of a list and the query of the next page.

        The query is ``None`` on the last page. GitHub names the next page in
        the ``Link`` header, and only the query of that link is used, so a
        page never comes from another path or host.
        """
        response = self._send("GET", path, params)
        try:
            body = response.json()
        except ValueError:
            body = None
        link = response.links.get("next", {}).get("url")
        try:
            return body, dict(parse_qsl(urlsplit(link).query)) if link else None
        except ValueError as e:
            raise GitHubApiError(
                f"GET {path}: the link to the next page cannot be read", status_code=response.status_code
            ) from e

    # ── High-level operations ───────────────────────────────────────

    def get_repo(self, owner: str, repo: str) -> dict[str, Any]:
        """Return repo metadata (default branch, visibility, pushed_at, etc)."""
        return self._request("GET", _repository(owner, repo))

    def get_branch_protection(self, owner: str, repo: str, branch: str) -> dict[str, Any] | None:
        """Return branch protection rules, or ``None`` if branch is unprotected.

        A failed request raises :class:`GitHubApiError`. That includes a 404 with
        any other message than "Branch not protected": GitHub answers 404 for
        a branch that does not exist too, and to a token that may not read
        the rules.

        A ruleset can protect the branch without any of these rules. Ask
        :meth:`get_branch_rules` as well before calling it unprotected.
        """
        # The name can contain "#" or "%", which mean something else in an address.
        path = f"{_repository(owner, repo)}/branches/{quote(branch, safe='')}/protection"
        try:
            return self._request("GET", path)
        except GitHubApiError as e:
            if e.status_code != 404:
                raise
            if e.api_message == "Branch not protected":
                return None
            raise _with_reason(path, e) from e

    def get_branch_rules(self, owner: str, repo: str, branch: str) -> list[dict[str, Any]]:
        """Return every active rule that a ruleset applies to a branch.

        Rulesets of the organization count too. Any token that may see the
        repository can read them. A failed request raises :class:`GitHubApiError`.
        """
        path = f"{_repository(owner, repo)}/rules/branches/{quote(branch, safe='')}"
        rules: list[dict[str, Any]] = []
        asked: list[dict[str, Any]] = []
        query: dict[str, Any] | None = {"per_page": 100}
        while query is not None:
            if query in asked:
                raise GitHubApiError(f"GET {path}: GitHub repeated a page", status_code=200)
            asked.append(query)
            page, query = self.request_page(path, params=query)
            if not isinstance(page, list) or not all(isinstance(rule, dict) for rule in page):
                raise GitHubApiError(f"GET {path}: expected a list of rules", status_code=200)
            rules.extend(page)
        return rules

    def get_contents(self, owner: str, repo: str, path: str) -> dict[str, Any] | None:
        """Return file contents metadata or ``None`` if the path doesn't exist.

        GitHub answers with a list of files for a directory. It comes back
        under the key ``_raw``. A ``path`` with ``..`` in it raises
        ``ValueError``, because it could lead out of the repository.
        """
        if ".." in path.split("/"):
            raise ValueError("The path of a file in a repository cannot contain '..'.")
        address = f"{_repository(owner, repo)}/contents/{quote(path)}"
        body = self.request("GET", address, expected_status={404})
        return {"_raw": body} if isinstance(body, list) else body

    # ── v0.10.6 additive surface (OSPS extension) ───────────────────

    def list_releases(self, owner: str, repo: str) -> list[dict[str, Any]]:
        """Return the repository's releases list.

        Added v0.10.6 for the OSPS-BR-06.01 (signed/attested releases)
        helper in ``evidentia_collectors.github.osps``. Returns an empty
        list on 404 (repo has no releases yet) rather than raising,
        which lets the helper map "no releases" to
        :class:`ComplianceStatus.NOT_APPLICABLE`.

        GitHub paginates releases at 30/page by default. The helper
        callsite only needs the most recent N releases (where the
        signing convention is verified), so we read the first page only;
        upgrade to cursor pagination if a future callsite needs more.
        """
        response = self.request(
            "GET",
            f"{_repository(owner, repo)}/releases",
            params={"per_page": 30},
            expected_status={404},
        )
        if not isinstance(response, list):
            return []
        return [item for item in response if isinstance(item, dict)]

    def are_vulnerability_alerts_enabled(self, owner: str, repo: str) -> bool:
        """Return whether Dependabot vulnerability alerts are enabled.

        GitHub answers 204 when they are, and 404 with a message that says so
        when they are not. A token without admin rights on the repository gets
        a 404 too. Every answer that does not settle the question raises
        :class:`GitHubApiError`.
        """
        path = f"{_repository(owner, repo)}/vulnerability-alerts"
        try:
            response = self._send("GET", path)
        except GitHubApiError as e:
            if e.status_code not in (403, 404):
                raise
            if _ALERTS_OFF.search(e.api_message or ""):
                return False
            raise _with_reason(path, e) from e
        if response.status_code != 204:
            raise GitHubApiError(f"GET {path}: expected no content", status_code=response.status_code)
        return True

    def is_code_scanning_enabled(self, owner: str, repo: str) -> bool:
        """Return whether GitHub holds code scanning results for the repository.

        False means that GitHub says code scanning is off, or that no scan has
        reported anything yet. A token that may not read the alerts gets a 403
        or a 404 as well. Every answer that does not settle the question raises
        :class:`GitHubApiError`.
        """
        path = f"{_repository(owner, repo)}/code-scanning/alerts"
        try:
            alerts = self.request("GET", path, params={"per_page": 1})
        except GitHubApiError as e:
            if e.status_code not in (403, 404):
                raise
            if _CODE_SCANNING_OFF.search(e.api_message or ""):
                return False
            raise _with_reason(path, e) from e
        if not isinstance(alerts, list):
            raise GitHubApiError(f"GET {path}: expected a list of alerts", status_code=200)
        return True

    def list_security_advisories(self, owner: str, repo: str) -> list[dict[str, Any]]:
        """Return published repository security advisories.

        Added v0.10.6 for the OSPS-VM-04.01 helper. The endpoint
        ``GET /repos/{owner}/{repo}/security-advisories`` returns the
        list of repository-level GHSAs (private + public depending on
        token scope). A 404 (advisories feature unavailable on the
        plan or repo) returns an empty list, which the helper interprets
        as "no advisories yet, but the feature surface is intact" — we
        leave the PASS/FAIL judgement to the helper.
        """
        response = self.request(
            "GET",
            f"{_repository(owner, repo)}/security-advisories",
            params={"per_page": 30},
            expected_status={404},
        )
        if not isinstance(response, list):
            return []
        return [item for item in response if isinstance(item, dict)]


def _with_reason(path: str, refusal: GitHubApiError) -> GitHubApiError:
    """Return the refusal with the reason in its text, for an answer that leaves a question open."""
    reason = refusal.api_message or "the answer did not come from GitHub"
    if reason == "Not Found":
        reason = "not found, or the token may not read it"
    return GitHubApiError(
        f"GET {path}: {reason}",
        status_code=refusal.status_code,
        body_excerpt=refusal.body_excerpt,
        api_message=refusal.api_message,
    )
