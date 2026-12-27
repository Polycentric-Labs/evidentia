"""GitHub evidence collector for Evidentia.

Pulls branch protection + CODEOWNERS presence from a GitHub repository
and maps each finding to NIST 800-53 controls in the SA / CM / IA
families.

Zero extra-dep install: the collector uses ``httpx`` (already required
by ``evidentia-collectors``) rather than the optional ``pygithub``
SDK. Users who want ``pygithub`` for custom workflows can still install
it via the ``[github]`` extra.

Public surface::

    from evidentia_collectors.github import GitHubCollector

    collector = GitHubCollector(
        owner="polycentric-labs",
        repo="evidentia",
        token=os.environ["GITHUB_TOKEN"],
    )
    findings, manifest = collector.collect_v2()
    if not manifest.is_complete:
        print(manifest.incomplete_reason)

``collect()`` returns the findings alone, without the record of what the
run could not read.

Credentials:
- ``GITHUB_TOKEN`` env var (personal access token or GITHUB_TOKEN from
  an Actions workflow).
- Required scopes: ``repo`` for private repos, nothing for public
  repos (unauthenticated rate-limited calls still work).
- Only a token with admin access to the repository can read branch
  protection. With any other token the run is incomplete and says so.
"""

from evidentia_collectors.github.client import GitHubApiError, GitHubClient
from evidentia_collectors.github.collector import (
    GitHubCollector,
    GitHubCollectorError,
)
from evidentia_collectors.github.dependabot import (
    DEFAULT_DISMISSAL_POLICY,
    DependabotCollector,
    DependabotCollectorError,
    DismissalVerdict,
)

__all__ = [
    "DEFAULT_DISMISSAL_POLICY",
    "DependabotCollector",
    "DependabotCollectorError",
    "DismissalVerdict",
    "GitHubApiError",
    "GitHubClient",
    "GitHubCollector",
    "GitHubCollectorError",
]
