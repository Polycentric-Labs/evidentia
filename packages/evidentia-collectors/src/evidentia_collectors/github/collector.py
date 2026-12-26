"""GitHub evidence collector.

Assembles :class:`SecurityFinding` instances from three observations:
branch protection, CODEOWNERS presence, and repository visibility.
Branch protection means both kinds that GitHub has: the rules of the branch
itself, and the rulesets that apply to it.

v0.7.0 enterprise-grade refactor:

- Every inline control mapping converted to an OLIR-typed
  :class:`ControlMapping` with per-entry justification.
- Every emitted :class:`SecurityFinding` carries a
  :class:`CollectionContext`.
- ``collect_v2`` returns ``(findings, manifest)`` for completeness
  attestation. Pre-v0.7.0 ``collect() -> list[SecurityFinding]``
  preserved for backward compat, plus a new ``dry_run=True`` flag.
- Structured log events at ``evidentia.collect.*`` for audit trail.
"""

from __future__ import annotations

import re
from typing import Any

from evidentia_core.audit import (
    CollectionContext,
    CollectionManifest,
    CoverageCount,
    EventAction,
    EventCategory,
    EventOutcome,
    EventType,
    get_logger,
    new_run_id,
)
from evidentia_core.models.common import (
    ControlMapping,
    OLIRRelationship,
    Severity,
    current_version,
    utc_now,
)
from evidentia_core.models.finding import (
    ComplianceStatus,
    FindingStatus,
    SecurityFinding,
)

from evidentia_collectors._run_record import RunRecord
from evidentia_collectors.github._branch_rules import parameters, required_checks
from evidentia_collectors.github.client import (
    REPOSITORY_NAME,
    GitHubApiError,
    GitHubClient,
)

_log = get_logger("evidentia.collectors.github")

COLLECTOR_ID = "github-repo-scan"

# The types of ruleset rules that one of the checks below reads.
_JUDGED_RULES = {"pull_request", "required_status_checks", "workflows"}


def _mapping(
    control_id: str,
    relationship: OLIRRelationship,
    justification: str,
) -> ControlMapping:
    return ControlMapping(
        framework="nist-800-53-rev5",
        control_id=control_id,
        relationship=relationship,
        justification=justification,
    )


# OLIR-typed control mapping tables. Each rule's classification is
# spot-checked against NIST SP 800-53 Rev 5 control families and the
# specific GitHub feature's security role.

_VISIBILITY_MAPPINGS = [
    _mapping(
        "AC-3",
        OLIRRelationship.INTERSECTS_WITH,
        "Repository visibility (private vs public) is one axis of "
        "AC-3 Access Enforcement — intersects with AC-3 but doesn't "
        "subsume it.",
    ),
    _mapping(
        "AC-6",
        OLIRRelationship.INTERSECTS_WITH,
        "Private visibility constrains who can read source — one aspect of AC-6 Least Privilege.",
    ),
]

_BRANCH_UNPROTECTED_MAPPINGS = [
    _mapping(
        "SA-11",
        OLIRRelationship.SUBSET_OF,
        "SA-11 Developer Security Testing — branch protection is the gate that forces review; missing it = SA-11 gap.",
    ),
    _mapping(
        "CM-2",
        OLIRRelationship.INTERSECTS_WITH,
        "CM-2 Baseline Configuration — protected branches are the "
        "baseline; unprotected branch means no enforced baseline.",
    ),
    _mapping(
        "CM-3",
        OLIRRelationship.SUBSET_OF,
        "CM-3 Configuration Change Control — unprotected branch bypasses change-control review entirely.",
    ),
    _mapping(
        "AC-3",
        OLIRRelationship.SUBSET_OF,
        "AC-3 Access Enforcement — protection rules ARE the "
        "enforcement; without them, any write-access principal can "
        "push directly.",
    ),
]

_BRANCH_READ_ERROR_MAPPINGS = [
    _mapping(
        "SA-11",
        OLIRRelationship.RELATED_TO,
        "Unable to verify branch protection posture — SA-11 evidence indeterminate.",
    ),
    _mapping(
        "CM-3",
        OLIRRelationship.RELATED_TO,
        "Configuration Change Control verification failed — audit-review should treat as 'unknown state'.",
    ),
]

_PR_REVIEW_MAPPINGS = [
    _mapping(
        "SA-11",
        OLIRRelationship.SUBSET_OF,
        "SA-11 Developer Security Testing — required PR review is a "
        "concrete implementation of peer review before merge.",
    ),
    _mapping(
        "AC-3",
        OLIRRelationship.SUBSET_OF,
        "AC-3 Access Enforcement — PR review gate ensures only approved changes land on the protected branch.",
    ),
]

_STATUS_CHECK_MAPPINGS = [
    _mapping(
        "SA-11",
        OLIRRelationship.SUBSET_OF,
        "SA-11 — required status checks enforce automated test/SAST/dependency-scan gates before merge.",
    ),
    _mapping(
        "SI-2",
        OLIRRelationship.INTERSECTS_WITH,
        "SI-2 Flaw Remediation — status checks often include "
        "vulnerability scans; blocking merge on failures enforces "
        "timely remediation.",
    ),
]

_ENFORCE_ADMINS_MAPPINGS = [
    _mapping(
        "AC-6",
        OLIRRelationship.SUBSET_OF,
        "AC-6 Least Privilege — enforce_admins=true means admin privileges don't include 'skip review'.",
    ),
    _mapping(
        "CM-3",
        OLIRRelationship.SUBSET_OF,
        "CM-3 Configuration Change Control — closes the admin-bypass loophole that defeats CM-3.",
    ),
]

_CODEOWNERS_MAPPINGS = [
    _mapping(
        "SA-11",
        OLIRRelationship.SUBSET_OF,
        "SA-11 Developer Security Testing — CODEOWNERS enforces reviewer selection.",
    ),
    _mapping(
        "AC-3",
        OLIRRelationship.SUBSET_OF,
        "AC-3 Access Enforcement — CODEOWNERS constrains who can approve changes to specific file paths.",
    ),
]


class GitHubCollectorError(Exception):
    """Raised for collector-level failures — missing token, missing repo, etc."""


class GitHubCollector:
    """Collect evidence findings from a single GitHub repository."""

    def __init__(
        self,
        *,
        owner: str,
        repo: str,
        token: str | None = None,
        client: GitHubClient | None = None,
        base_url: str | None = None,
        block_private_ips: bool = True,
    ) -> None:
        if not owner or not repo:
            raise GitHubCollectorError("GitHubCollector requires non-empty owner + repo.")
        if not re.fullmatch(REPOSITORY_NAME, owner) or not re.fullmatch(REPOSITORY_NAME, repo):
            raise GitHubCollectorError(f"{owner + '/' + repo!r} is not a repository name that GitHub allows.")
        self.owner = owner
        self.repo = repo
        # SECURE-BY-DEFAULT (threat-model T2): the default api.github.com
        # is public; a GitHub Enterprise base_url is the SSRF surface, so
        # the SSRF guard runs in GitHubClient's constructor (default-on).
        # Opt out via block_private_ips=False (--allow-private-ips CLI).
        self._client = client or GitHubClient(
            token=token,
            base_url=base_url,
            block_private_ips=block_private_ips,
        )
        self._owns_client = client is None

    def close(self) -> None:
        if self._owns_client:
            self._client.close()

    def __enter__(self) -> GitHubCollector:
        return self

    def __exit__(self, *_: object) -> None:
        self.close()

    @property
    def slug(self) -> str:
        return f"{self.owner}/{self.repo}"

    def _build_context(self, run_id: str) -> CollectionContext:
        """Build a CollectionContext for this run."""
        return CollectionContext(
            collector_id=COLLECTOR_ID,
            collector_version=current_version(),
            run_id=run_id,
            credential_identity=f"github-token:scope:{self.slug}",
            source_system_id=f"github:{self.slug}",
            filter_applied={"repo": self.slug},
        )

    # ── High-level orchestration ────────────────────────────────────

    def collect(self, *, dry_run: bool = False) -> list[SecurityFinding]:
        """Run every sub-check and return the merged findings list.

        Backward-compatible v0.6 API. v0.7.0 callers wanting the
        completeness manifest should use :meth:`collect_v2`.

        v0.7.0 adds ``dry_run=True`` to preview scope without API calls.
        """
        if dry_run:
            _log.info(
                action=EventAction.COLLECT_STARTED,
                message=(f"GitHub dry-run for {self.slug} — would collect: visibility, branch protection, CODEOWNERS"),
                category=[EventCategory.CONFIGURATION],
                types=[EventType.INFO],
                evidentia={"dry_run": True, "repo": self.slug},
            )
            return []
        findings, _manifest = self.collect_v2()
        return findings

    def collect_v2(
        self,
    ) -> tuple[list[SecurityFinding], CollectionManifest]:
        """Enterprise-grade v0.7.0 orchestrator."""
        run_id = new_run_id()
        started_at = utc_now()
        context = self._build_context(run_id)

        record = RunRecord()
        findings: list[SecurityFinding] = []

        with _log.scope(
            trace_id=run_id,
            user={
                "id": context.credential_identity,
                "domain": "github.com",
            },
            evidentia={
                "run_id": run_id,
                "collector": {
                    "id": COLLECTOR_ID,
                    "version": current_version(),
                },
                "repo": self.slug,
            },
        ):
            _log.info(
                action=EventAction.COLLECT_STARTED,
                message=f"GitHub collection starting for {self.slug}",
                category=[EventCategory.CONFIGURATION],
                types=[EventType.START],
            )

            try:
                repo_meta = self._client.get_repo(self.owner, self.repo)
            except GitHubApiError as e:
                _log.error(
                    action=EventAction.COLLECT_FAILED,
                    outcome=EventOutcome.FAILURE,
                    message=f"Could not read repo {self.slug}: {e}",
                    error={"type": "GitHubApiError", "message": str(e)},
                )
                raise GitHubCollectorError(f"Could not read repo {self.slug}: {e}") from e

            findings.extend(self._visibility_finding(repo_meta, context))
            branch_findings, branches_read = self._branch_protection_findings(repo_meta, context, record)
            findings.extend(branch_findings)
            findings.extend(self._codeowners_finding(context, record))

            _log.info(
                action=EventAction.COLLECT_COMPLETED,
                outcome=EventOutcome.SUCCESS if record.is_complete else EventOutcome.FAILURE,
                message=(f"GitHub collection completed: {len(findings)} findings"),
                category=[EventCategory.CONFIGURATION],
                types=[EventType.END],
                evidentia={"findings_count": len(findings)},
            )

        manifest = CollectionManifest(
            run_id=run_id,
            collector_id=COLLECTOR_ID,
            collector_version=current_version(),
            collection_started_at=started_at,
            collection_finished_at=utc_now(),
            source_system_ids=[f"github:{self.slug}"],
            filters_applied={"repo": self.slug},
            coverage_counts=[
                CoverageCount(
                    resource_type="github-repository",
                    scanned=1,
                    matched_filter=1,
                    collected=1,
                ),
                CoverageCount(
                    resource_type="github-branch-protection",
                    scanned=branches_read,
                    matched_filter=branches_read,
                    collected=len(branch_findings),
                ),
            ],
            total_findings=len(findings),
            **record.manifest_fields(COLLECTOR_ID),
        )
        return findings, manifest

    # ── Sub-checks ──────────────────────────────────────────────────

    def _visibility_finding(self, repo_meta: dict[str, Any], context: CollectionContext) -> list[SecurityFinding]:
        is_private = bool(repo_meta.get("private", False))
        visibility = str(repo_meta.get("visibility", "unknown"))

        if is_private:
            return [
                SecurityFinding(
                    title=f"GitHub repo {self.slug} is private",
                    description=(
                        f"Repository {self.slug} visibility is {visibility!r}. Source code is not publicly accessible."
                    ),
                    severity=Severity.INFORMATIONAL,
                    status=FindingStatus.RESOLVED,
                    # v0.10.0: a private repo satisfies the visibility
                    # access-control posture this finding evidences.
                    compliance_status=ComplianceStatus.PASS,
                    source_system="github",
                    source_finding_id=f"{self.slug}:visibility",
                    resource_type="GitHub::Repository",
                    resource_id=self.slug,
                    control_mappings=_VISIBILITY_MAPPINGS,
                    collection_context=context,
                    raw_data={"visibility": visibility, "private": is_private},
                )
            ]
        return [
            SecurityFinding(
                title=f"GitHub repo {self.slug} is public",
                description=(
                    f"Repository {self.slug} is publicly visible. "
                    "Verify this matches the organization's open-source "
                    "policy."
                ),
                severity=Severity.MEDIUM,
                status=FindingStatus.ACTIVE,
                # v0.10.0: a public repo is not a hard failure, but
                # warrants review against the org's open-source policy.
                compliance_status=ComplianceStatus.WARNING,
                source_system="github",
                source_finding_id=f"{self.slug}:visibility",
                resource_type="GitHub::Repository",
                resource_id=self.slug,
                control_mappings=_VISIBILITY_MAPPINGS,
                collection_context=context,
                raw_data={"visibility": visibility, "private": is_private},
            )
        ]

    def _branch_protection_findings(
        self, repo_meta: dict[str, Any], context: CollectionContext, record: RunRecord
    ) -> tuple[list[SecurityFinding], int]:
        """Judge the default branch, and return the findings and how many branches could be read."""
        default_branch = str(repo_meta.get("default_branch") or "main")
        try:
            protection = self._client.get_branch_protection(self.owner, self.repo, default_branch)
            rules = self._client.get_branch_rules(self.owner, self.repo, default_branch)
        except GitHubApiError as e:
            record.error(f"branch protection: {e}")
            return [
                SecurityFinding(
                    title=f"Could not read branch protection for {self.slug}@{default_branch}",
                    description=str(e),
                    severity=Severity.LOW,
                    status=FindingStatus.ACTIVE,
                    # v0.10.0: branch-protection state could not be read
                    # — the check result is indeterminate, not failed.
                    compliance_status=ComplianceStatus.UNKNOWN,
                    source_system="github",
                    source_finding_id=f"{self.slug}:{default_branch}:protection-error",
                    resource_type="GitHub::Branch",
                    resource_id=f"{self.slug}:{default_branch}",
                    control_mappings=_BRANCH_READ_ERROR_MAPPINGS,
                    collection_context=context,
                )
            ], 0

        if protection is None and not rules:
            return [
                SecurityFinding(
                    title=(f"Default branch {default_branch!r} in {self.slug} has no branch protection"),
                    description=(
                        "Neither a branch protection rule nor an active "
                        "ruleset applies to the default branch. Anyone with "
                        "write access can push directly, bypassing PR review."
                    ),
                    severity=Severity.HIGH,
                    status=FindingStatus.ACTIVE,
                    # v0.10.0: no branch protection on the default branch
                    # is a failed access-enforcement / change-control check.
                    compliance_status=ComplianceStatus.FAIL,
                    source_system="github",
                    source_finding_id=f"{self.slug}:{default_branch}:unprotected",
                    resource_type="GitHub::Branch",
                    resource_id=f"{self.slug}:{default_branch}",
                    control_mappings=_BRANCH_UNPROTECTED_MAPPINGS,
                    collection_context=context,
                )
            ], 1

        findings: list[SecurityFinding] = []
        if rules:
            record.warn("rulesets: who may bypass them is not read")
        if others := sorted({str(rule.get("type")) for rule in rules} - _JUDGED_RULES):
            record.warn(f"rulesets: this collector does not judge rules of the type {', '.join(others)}")

        # GitHub applies every rule that matches the branch, so the strictest one counts.
        pr_review = (protection or {}).get("required_pull_request_reviews") or {}
        review_rules = parameters(rules, "pull_request")
        reviewers = max(int(rule.get("required_approving_review_count") or 0) for rule in [pr_review, *review_rules])
        findings.append(
            _finding(
                slug=self.slug,
                branch=default_branch,
                rule="pr_review",
                title=f"PR review required on {default_branch!r}"
                if reviewers > 0
                else f"PR review NOT required on {default_branch!r}",
                description=(
                    f"{reviewers} approving review(s) required before merge."
                    if reviewers > 0
                    else "No approving reviews required."
                ),
                severity=Severity.INFORMATIONAL if reviewers > 0 else Severity.HIGH,
                status=FindingStatus.RESOLVED if reviewers > 0 else FindingStatus.ACTIVE,
                compliance_status=ComplianceStatus.PASS if reviewers > 0 else ComplianceStatus.FAIL,
                control_mappings=_PR_REVIEW_MAPPINGS,
                collection_context=context,
                raw=_with_rulesets(pr_review, review_rules),
            )
        )

        status_checks = (protection or {}).get("required_status_checks") or {}
        check_rules = [*parameters(rules, "required_status_checks"), *parameters(rules, "workflows")]
        contexts = required_checks(protection, rules)
        findings.append(
            _finding(
                slug=self.slug,
                branch=default_branch,
                rule="status_checks",
                title=f"Status checks required on {default_branch!r}"
                if contexts
                else f"No required status checks on {default_branch!r}",
                description=(
                    f"{len(contexts)} required check(s): {', '.join(contexts[:5])}{'...' if len(contexts) > 5 else ''}"
                    if contexts
                    else "No required status checks. CI can be bypassed."
                ),
                severity=Severity.INFORMATIONAL if contexts else Severity.MEDIUM,
                status=FindingStatus.RESOLVED if contexts else FindingStatus.ACTIVE,
                compliance_status=ComplianceStatus.PASS if contexts else ComplianceStatus.FAIL,
                control_mappings=_STATUS_CHECK_MAPPINGS,
                collection_context=context,
                raw=_with_rulesets(status_checks, check_rules),
            )
        )

        if protection is not None:
            enforce_admins = bool((protection.get("enforce_admins") or {}).get("enabled", False))
            state = "disabled" if enforce_admins else "allowed"
            if rules:
                # Every ruleset has its own bypass list, and this setting does not reach it.
                title = f"Admin bypass of the branch protection rule {state} on {default_branch!r}"
                description = f"Admins {'cannot' if enforce_admins else 'can'} bypass the branch protection rule."
            else:
                title = f"Admin bypass {state} on {default_branch!r}"
                description = (
                    "Admins cannot bypass branch protection."
                    if enforce_admins
                    else "Admins can bypass branch protection rules."
                )
            findings.append(
                _finding(
                    slug=self.slug,
                    branch=default_branch,
                    rule="enforce_admins",
                    title=title,
                    description=description,
                    severity=Severity.INFORMATIONAL if enforce_admins else Severity.MEDIUM,
                    status=FindingStatus.RESOLVED if enforce_admins else FindingStatus.ACTIVE,
                    compliance_status=ComplianceStatus.PASS if enforce_admins else ComplianceStatus.FAIL,
                    control_mappings=_ENFORCE_ADMINS_MAPPINGS,
                    collection_context=context,
                    raw={"enforce_admins": enforce_admins},
                )
            )

        if rules:
            findings.append(
                _finding(
                    slug=self.slug,
                    branch=default_branch,
                    rule="ruleset_bypass",
                    title=f"Who may bypass the rulesets on {default_branch!r} is not known",
                    description=(
                        "GitHub shows the bypass list of a ruleset only to a token that may edit "
                        "the ruleset, so the collector does not read it."
                    ),
                    severity=Severity.LOW,
                    status=FindingStatus.ACTIVE,
                    compliance_status=ComplianceStatus.UNKNOWN,
                    control_mappings=_ENFORCE_ADMINS_MAPPINGS,
                    collection_context=context,
                    raw={"ruleset_ids": sorted({rule["ruleset_id"] for rule in rules if "ruleset_id" in rule})},
                )
            )

        return findings, 1

    def _codeowners_finding(self, context: CollectionContext, record: RunRecord) -> list[SecurityFinding]:
        unread: list[str] = []
        for path in (".github/CODEOWNERS", "docs/CODEOWNERS", "CODEOWNERS"):
            try:
                content = self._client.get_contents(self.owner, self.repo, path)
            except GitHubApiError as e:
                unread.append(f"{path} ({e})")
                continue
            if content is not None:
                return [
                    SecurityFinding(
                        title=f"CODEOWNERS present in {self.slug}",
                        description=(f"Code review ownership defined at {path!r}."),
                        severity=Severity.INFORMATIONAL,
                        status=FindingStatus.RESOLVED,
                        # v0.10.0: a present CODEOWNERS file satisfies
                        # the reviewer-ownership check.
                        compliance_status=ComplianceStatus.PASS,
                        source_system="github",
                        source_finding_id=f"{self.slug}:codeowners",
                        resource_type="GitHub::Repository",
                        resource_id=self.slug,
                        control_mappings=_CODEOWNERS_MAPPINGS,
                        collection_context=context,
                        raw_data={"path": path},
                    )
                ]
        if unread:
            reason = f"could not read {', '.join(unread)}"
            record.error(f"CODEOWNERS: {reason}")
            return [
                SecurityFinding(
                    title=f"Could not tell whether {self.slug} has a CODEOWNERS file",
                    description=f"No CODEOWNERS file was found, and the collector {reason}.",
                    severity=Severity.LOW,
                    status=FindingStatus.ACTIVE,
                    compliance_status=ComplianceStatus.UNKNOWN,
                    source_system="github",
                    source_finding_id=f"{self.slug}:codeowners-error",
                    resource_type="GitHub::Repository",
                    resource_id=self.slug,
                    control_mappings=_CODEOWNERS_MAPPINGS,
                    collection_context=context,
                )
            ]
        return [
            SecurityFinding(
                title=f"CODEOWNERS missing in {self.slug}",
                description=("No CODEOWNERS file found. Code review ownership is implicit rather than enforced."),
                severity=Severity.MEDIUM,
                status=FindingStatus.ACTIVE,
                # v0.10.0: a missing CODEOWNERS file is a failed
                # reviewer-ownership check.
                compliance_status=ComplianceStatus.FAIL,
                source_system="github",
                source_finding_id=f"{self.slug}:codeowners-missing",
                resource_type="GitHub::Repository",
                resource_id=self.slug,
                control_mappings=_CODEOWNERS_MAPPINGS,
                collection_context=context,
            )
        ]


def _with_rulesets(classic: dict[str, Any], rulesets: list[dict[str, Any]]) -> dict[str, Any]:
    return {**classic, "rulesets": rulesets} if rulesets else classic


def _finding(
    *,
    slug: str,
    branch: str,
    rule: str,
    title: str,
    description: str,
    severity: Severity,
    status: FindingStatus,
    compliance_status: ComplianceStatus,
    control_mappings: list[ControlMapping],
    collection_context: CollectionContext,
    raw: Any,
) -> SecurityFinding:
    return SecurityFinding(
        title=title[:200],
        description=description[:2000],
        severity=severity,
        status=status,
        compliance_status=compliance_status,
        source_system="github",
        source_finding_id=f"{slug}:{branch}:{rule}",
        resource_type="GitHub::Branch",
        resource_id=f"{slug}:{branch}",
        control_mappings=control_mappings,
        collection_context=collection_context,
        raw_data=raw,
    )
