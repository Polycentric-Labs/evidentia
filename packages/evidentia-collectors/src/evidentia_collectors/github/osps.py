"""GitHub-collector populate helpers for the OSPS Baseline.

This module ships ~15 ``populate_osps_*`` helpers, one per automatable
OSPS Baseline control that GitHub's REST API can observe directly. Each
helper takes a :class:`GitHubClient` plus ``(owner, repo)`` and returns
a single :class:`SecurityFinding` carrying:

- ``compliance_status``: PASS / FAIL / WARNING / NOT_APPLICABLE / UNKNOWN
  per the v0.10.0 OCSF-alignment contract.
- ``control_mappings``: one :class:`ControlMapping` against
  ``framework="osps-baseline"`` plus (where natural) one or more
  cross-walk mappings against NIST SP 800-53 Rev 5 control families.
- ``source_finding_id``: deterministic
  ``osps-<id>:<owner>/<repo>[:<scope>]`` pattern, which lets the
  v0.10.5 P10 :class:`SecurityFinding._derive_deterministic_id`
  validator derive a stable UUID5 ``id`` across re-runs.

Coverage as of v0.10.6 (16 controls):

- **Access Control**: ``OSPS-AC-03.01`` (default-branch protection),
  ``OSPS-AC-03.02`` (deletion guard).
- **Build & Release**: ``OSPS-BR-06.01`` (release signatures /
  attestations on release assets).
- **Documentation**: ``OSPS-DO-02.01`` (defect-reporting mechanism
  via ``has_issues``).
- **Governance**: ``OSPS-GV-03.01`` (CONTRIBUTING guide).
- **Legal**: ``OSPS-LE-02.01`` (OSI/FSF-recognized license),
  ``OSPS-LE-03.01`` (LICENSE in well-known location).
- **Quality**: ``OSPS-QA-01.01`` + ``OSPS-QA-01.02`` (public source +
  public change history), ``OSPS-QA-02.01`` (dependency manifest),
  ``OSPS-QA-03.01`` (required status checks).
- **Vulnerability Management**: ``OSPS-VM-02.01`` (SECURITY.md),
  ``OSPS-VM-03.01`` (private-vulnerability-reporting),
  ``OSPS-VM-04.01`` (security-advisories surface),
  ``OSPS-VM-05.03`` (Dependabot SCA active),
  ``OSPS-VM-06.02`` (code-scanning / SAST active).

**OSPS-VM-05 overlap with dependabot.py.** This module's
``populate_osps_vm_05_03`` emits a **posture finding** (the control
itself is in place, observable via the ``vulnerability-alerts``
endpoint). It is intentionally complementary to the existing
:class:`~evidentia_collectors.github.dependabot.DependabotCollector`,
which emits one finding per CVE alert (the underlying advisories). The
two are emitted at different granularities, both with valid
:class:`ComplianceStatus` against different OSPS bands —
``populate_osps_vm_05_03`` against OSPS-VM-05 (the control), and
``DependabotCollector`` against the per-CVE evidence chain (mapped to
SI-2 / RA-5 / SR-3 etc.). Neither subsumes the other; they are wired
side-by-side in any future composite collector.

**Error handling contract.** Helpers wrap their GitHub calls in
``try/except GitHubApiError`` blocks. A transport or 5xx failure on the
inner call returns a finding with
:class:`ComplianceStatus.UNKNOWN` — operators get a complete run with
the indeterminate items flagged, rather than an aborted run with no
evidence. The branch controls (AC-03.01, AC-03.02, QA-03.01) have two
sources, the branch protection rule and the rulesets. When one of them
cannot be read, they still pass if the other meets the control.
Endpoint-specific 404s (e.g., branch-not-protected) are
**signal**, not errors, and the underlying ``GitHubClient`` methods
already return ``None`` / empty list in those cases. The same asymmetry
applies to the multi-path file probes (CONTRIBUTING / LICENSE /
dependency-manifest / SECURITY.md): :func:`_file_present_at_any`
distinguishes a clean all-404 (the file is genuinely **absent** → FAIL)
from an all-/any-5xx failure with no hit (we **don't know** → UNKNOWN);
the latter must not masquerade as a definitive absence.

A 403 or 404 is not always an answer. GitHub sends the same status to a
token that may not look, so for the branch protection rule, Dependabot
alerts and code scanning only the message counts. Without one that
settles the question, the control is UNKNOWN.

An ``owner`` or ``repo`` that GitHub does not allow as a name is a mistake
in the call and says nothing about a control. It raises ``ValueError``, and
no request goes out.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
from typing import Any

from evidentia_core.audit.provenance import CollectionContext
from evidentia_core.models.common import (
    ControlMapping,
    OLIRRelationship,
    Severity,
    current_version,
    new_id,
)
from evidentia_core.models.finding import (
    ComplianceStatus,
    FindingStatus,
    SecurityFinding,
)

from evidentia_collectors._run_record import listed
from evidentia_collectors.github._branch_rules import required_checks
from evidentia_collectors.github.client import (
    GitHubApiError,
    GitHubClient,
)

COLLECTOR_ID = "github-osps"

# ─── OSI / FSF SPDX allow-list (subset of widely recognized) ───────────
#
# Per OSPS-LE-02.01 the license MUST meet the OSI Open Source Definition
# or the FSF Free Software Definition. We use a conservative allow-list
# of SPDX identifiers below — every entry here is on BOTH the OSI
# approved list and the FSF Free/libre list at the v0.10.6 ship date.
# An unknown SPDX id is mapped to ComplianceStatus.WARNING (rather than
# FAIL): the upstream catalog list is large and evolves, so a manual
# review is the honest verdict on the unrecognized case.
_OSI_FSF_RECOGNIZED_SPDX: frozenset[str] = frozenset(
    {
        "Apache-2.0",
        "MIT",
        "BSD-2-Clause",
        "BSD-3-Clause",
        "BSD-3-Clause-Clear",
        "GPL-2.0-only",
        "GPL-2.0-or-later",
        "GPL-3.0-only",
        "GPL-3.0-or-later",
        "LGPL-2.1-only",
        "LGPL-2.1-or-later",
        "LGPL-3.0-only",
        "LGPL-3.0-or-later",
        "AGPL-3.0-only",
        "AGPL-3.0-or-later",
        "MPL-2.0",
        "EPL-2.0",
        "ISC",
        "Unlicense",
        "CC0-1.0",
        "Zlib",
        "Artistic-2.0",
        "BSL-1.0",
        # GitHub's `license.spdx_id` for "Apache-2.0" sometimes returns
        # the short "apache-2.0" form; the comparison below is case-
        # insensitive but we also normalize via .upper() in the helper.
    }
)


# ─── Coverage registry ────────────────────────────────────────────────


#: Maps OSPS control id → the populate helper that emits its finding.
#: Tests assert this stays in sync with the actual helpers; consumers
#: can iterate the table to enumerate the v0.10.6 OSPS surface.
OSPS_COVERAGE: dict[str, str] = {
    "OSPS-AC-03.01": "populate_osps_ac_03_01",
    "OSPS-AC-03.02": "populate_osps_ac_03_02",
    "OSPS-BR-06.01": "populate_osps_br_06_01",
    "OSPS-DO-02.01": "populate_osps_do_02_01",
    "OSPS-GV-03.01": "populate_osps_gv_03_01",
    "OSPS-LE-02.01": "populate_osps_le_02_01",
    "OSPS-LE-03.01": "populate_osps_le_03_01",
    "OSPS-QA-01.01": "populate_osps_qa_01_01",
    "OSPS-QA-01.02": "populate_osps_qa_01_02",
    "OSPS-QA-02.01": "populate_osps_qa_02_01",
    "OSPS-QA-03.01": "populate_osps_qa_03_01",
    "OSPS-VM-02.01": "populate_osps_vm_02_01",
    "OSPS-VM-03.01": "populate_osps_vm_03_01",
    "OSPS-VM-04.01": "populate_osps_vm_04_01",
    "OSPS-VM-05.03": "populate_osps_vm_05_03",
    "OSPS-VM-06.02": "populate_osps_vm_06_02",
}


# ─── Common building blocks ───────────────────────────────────────────


def _osps_mapping(
    control_id: str,
    justification: str,
    relationship: OLIRRelationship = OLIRRelationship.SUBSET_OF,
) -> ControlMapping:
    """Build a ControlMapping pointing at the OSPS Baseline catalog."""
    return ControlMapping(
        framework="osps-baseline",
        control_id=control_id,
        relationship=relationship,
        justification=justification,
    )


def _nist_53_mapping(
    control_id: str,
    justification: str,
    relationship: OLIRRelationship = OLIRRelationship.INTERSECTS_WITH,
) -> ControlMapping:
    """Build a NIST SP 800-53 Rev 5 cross-walk mapping."""
    return ControlMapping(
        framework="nist-800-53-rev5",
        control_id=control_id,
        relationship=relationship,
        justification=justification,
    )


def _build_context(owner: str, repo: str) -> CollectionContext:
    """Synthesize a CollectionContext for an OSPS-helper invocation."""
    slug = f"{owner}/{repo}"
    return CollectionContext(
        collector_id=COLLECTOR_ID,
        collector_version=current_version(),
        run_id=new_id(),
        credential_identity=f"github-token:scope:{slug}",
        source_system_id=f"github:{slug}",
        filter_applied={"repo": slug, "framework": "osps-baseline"},
    )


def _severity_for(status: ComplianceStatus) -> Severity:
    """Pick a sensible Severity per compliance status.

    PASS / NOT_APPLICABLE → INFORMATIONAL (the control is satisfied or
    doesn't apply; no operator action). FAIL → MEDIUM (the operator
    needs to act, but OSPS-Baseline-M1 controls are the floor, not the
    ceiling — HIGH is reserved for evidence-of-exposure findings).
    WARNING → LOW. UNKNOWN → LOW (the run is incomplete on this axis;
    the operator should re-attempt with sufficient API permissions).
    """
    if status is ComplianceStatus.PASS:
        return Severity.INFORMATIONAL
    if status is ComplianceStatus.NOT_APPLICABLE:
        return Severity.INFORMATIONAL
    if status is ComplianceStatus.FAIL:
        return Severity.MEDIUM
    return Severity.LOW


def _make_finding(
    *,
    owner: str,
    repo: str,
    control_id: str,
    scope: str | None,
    title: str,
    description: str,
    status: ComplianceStatus,
    mappings: list[ControlMapping],
    raw: Any | None = None,
    remediation: str | None = None,
) -> SecurityFinding:
    """Assemble a SecurityFinding with the OSPS-helper conventions."""
    slug = f"{owner}/{repo}"
    suffix = f":{scope}" if scope else ""
    finding_status = (
        FindingStatus.RESOLVED
        if status is ComplianceStatus.PASS or status is ComplianceStatus.NOT_APPLICABLE
        else FindingStatus.ACTIVE
    )
    return SecurityFinding(
        title=title[:200],
        description=description[:2000],
        severity=_severity_for(status),
        status=finding_status,
        compliance_status=status,
        remediation=remediation,
        source_system="github",
        source_finding_id=f"{control_id.lower()}:{slug}{suffix}",
        resource_type="GitHub::Repository",
        resource_id=slug,
        control_mappings=mappings,
        collection_context=_build_context(owner, repo),
        raw_data=raw,
    )


def _unknown_finding(
    *,
    owner: str,
    repo: str,
    control_id: str,
    reason: str,
    error: BaseException,
    justification: str,
    scope: str | None = None,
) -> SecurityFinding:
    """Assemble the ``ComplianceStatus.UNKNOWN`` "indeterminate" finding.

    Centralizes the ~identical UNKNOWN-branch boilerplate that every
    ``populate_osps_*`` helper emits when a GitHub call fails: a transport
    or 5xx error means "we don't know", not PASS and not FAIL (see the
    module-docstring error-handling contract).

    Field derivation matches the prior inline construction exactly:

    - ``title`` → ``"{control_id} indeterminate for {owner}/{repo}"``,
      with an ``"@{scope}"`` suffix appended iff ``scope`` is set (the
      branch-scoped probes carry the default branch; repo-level probes
      pass ``scope=None``).
    - ``description`` → ``"{reason}: {error}"`` — ``reason`` is the
      per-callsite diagnostic prefix (e.g. ``"Branch-protection probe
      failed"``) and ``error`` is the caught exception, whose ``str``
      carries the ``[HTTP <code>] ...`` detail.
    - one OSPS-Baseline :class:`ControlMapping` carrying the per-callsite
      ``justification`` under the ``RELATED_TO`` relationship (the
      indeterminate verdict is a weaker claim than a SUBSET_OF mapping).

    ``reason`` and ``justification`` are passed per callsite rather than
    derived so the distinct diagnostic strings the helpers use are
    preserved verbatim — flattening them would lose operator signal.
    """
    suffix = f"@{scope}" if scope else ""
    return _make_finding(
        owner=owner,
        repo=repo,
        control_id=control_id,
        scope=scope,
        title=f"{control_id} indeterminate for {owner}/{repo}{suffix}",
        description=f"{reason}: {error}",
        status=ComplianceStatus.UNKNOWN,
        mappings=[
            _osps_mapping(
                control_id,
                justification,
                relationship=OLIRRelationship.RELATED_TO,
            ),
        ],
    )


class _FileProbeOutcome(Enum):
    """Tristate verdict for a multi-path file-existence probe."""

    #: A candidate path returned 200 — the file is present.
    PRESENT = "present"
    #: Every candidate returned a clean 404 — the file is absent.
    ABSENT = "absent"
    #: At least one candidate failed with a 5xx / network error and no
    #: candidate was found — we genuinely don't know whether the file
    #: exists (the failed probe could have held it).
    INDETERMINATE = "indeterminate"


@dataclass(frozen=True)
class _FileProbeResult:
    """Result of :func:`_file_present_at_any`.

    Carries the tristate ``outcome`` plus the found ``path`` (set iff
    ``outcome`` is :attr:`_FileProbeOutcome.PRESENT`) and the last probe
    ``error`` (set iff ``outcome`` is
    :attr:`_FileProbeOutcome.INDETERMINATE`, for the UNKNOWN finding's
    description).
    """

    outcome: _FileProbeOutcome
    path: str | None = None
    error: GitHubApiError | None = None


def _file_present_at_any(
    client: GitHubClient,
    owner: str,
    repo: str,
    candidate_paths: tuple[str, ...],
) -> _FileProbeResult:
    """Probe ``candidate_paths`` and return a tristate presence verdict.

    Tries each path via :meth:`GitHubClient.get_contents`, which returns
    ``None`` on a 404 (the path is genuinely absent) and raises
    :class:`GitHubApiError` on a 5xx / network failure. The verdict is:

    - :attr:`_FileProbeOutcome.PRESENT` — a candidate returned a non-None
      body (HTTP 200). The matching ``path`` is carried on the result and
      short-circuits the remaining probes.
    - :attr:`_FileProbeOutcome.ABSENT` — *every* candidate returned a
      clean 404 (``None``). The file is honestly absent at all paths.
    - :attr:`_FileProbeOutcome.INDETERMINATE` — no candidate was found
      **and** at least one probe failed with a 5xx / network error. A
      server error is "we don't know", not "absent": the failed probe
      could have held the file. The last such error is carried on the
      result so the caller can surface a
      :class:`ComplianceStatus.UNKNOWN` finding instead of a dishonest
      FAIL (v0.10.6 C6 reviewer Important #2).
    """
    last_error: GitHubApiError | None = None
    for path in candidate_paths:
        try:
            result = client.get_contents(owner, repo, path)
        except GitHubApiError as e:
            last_error = e
            continue
        if result is not None:
            return _FileProbeResult(outcome=_FileProbeOutcome.PRESENT, path=path)
    if last_error is not None:
        return _FileProbeResult(outcome=_FileProbeOutcome.INDETERMINATE, error=last_error)
    return _FileProbeResult(outcome=_FileProbeOutcome.ABSENT)


def _read_branch_rules(
    client: GitHubClient, owner: str, repo: str, branch: str
) -> tuple[dict[str, Any] | None, list[dict[str, Any]], GitHubApiError | None]:
    """Return the branch protection rule, the rules of the rulesets, and the first error.

    GitHub applies both kinds together, so one of them can meet a control
    while the other could not be read. To call a control failed takes both.
    """
    protection: dict[str, Any] | None = None
    rules: list[dict[str, Any]] = []
    error: GitHubApiError | None = None
    try:
        protection = client.get_branch_protection(owner, repo, branch)
    except GitHubApiError as e:
        error = e
    try:
        rules = client.get_branch_rules(owner, repo, branch)
    except GitHubApiError as e:
        error = error or e
    return protection, rules, error


def _with_unread(raw: dict[str, Any], error: GitHubApiError | None) -> dict[str, Any]:
    """Add to the evidence of a control which of its two sources could not be read."""
    return raw if error is None else {**raw, "not_read": str(error)}


#: The types of ruleset rules that reject a direct commit whatever it contains.
#: Others, such as required status checks, accept a commit that meets them.
_NO_DIRECT_COMMITS = ("pull_request", "merge_queue", "update", "workflows")


def _named(actors: dict[str, Any] | None) -> list[str]:
    """Name the users, teams and apps that a setting of a branch protection rule lists."""
    kinds = (("user", "login"), ("team", "slug"), ("app", "slug"))
    return [
        f"{kind} {actor.get(key) or actor.get('name') or 'without a readable name'}"
        for kind, key in kinds
        for actor in (actors or {}).get(f"{kind}s") or []
    ]


def _classic_rule_on_direct_commits(protection: dict[str, Any] | None) -> tuple[list[str], list[str]]:
    """Return the settings of a branch protection rule against direct commits, and who may push them all the same.

    A rule turns direct commits away when it asks for a pull request, locks the
    branch, or limits who may push without naming anybody. Those it names push
    directly, unless it asks for a pull request as well.
    """
    rule = protection or {}
    # GitHub sends the lock as a switch, and leaves the other two out when they are off.
    reviews, limit = rule.get("required_pull_request_reviews"), rule.get("restrictions")
    locked = bool((rule.get("lock_branch") or {}).get("enabled"))
    may_push = _named(limit)
    nobody_may_push = limit is not None and not may_push
    in_use = {
        "required_pull_request_reviews": reviews is not None,
        "restrictions": nobody_may_push,
        "lock_branch": locked,
    }
    settings = [name for name, counts in in_use.items() if counts]

    if locked or nobody_may_push:
        exceptions = []
    elif reviews is not None:
        exceptions = _named(reviews.get("bypass_pull_request_allowances"))
        if may_push:
            # Whoever skips the pull request still has to be allowed to push, by name or through a team.
            exceptions = [name if name in may_push else f"{name} (if also allowed to push)" for name in exceptions]
    else:
        exceptions = may_push
    # By default, a rule does not bind administrators.
    if (rule.get("enforce_admins") or {}).get("enabled") is not True:
        exempt = ["administrators", "custom roles that may bypass the rule"]
    elif not locked and reviews is None:
        # A limit on who may push never stops an administrator.
        exempt = ["administrators"]
    else:
        exempt = []
    return settings, ([*exempt, *exceptions] if settings or may_push else [])


# ─── Helpers ───────────────────────────────────────────────────────────


def populate_osps_ac_03_01(client: GitHubClient, owner: str, repo: str) -> SecurityFinding:
    """OSPS-AC-03.01 — Prevent direct modification of the primary branch.

    PASS iff the branch protection rule of the default branch has a setting,
    or a ruleset has a rule for it, that rejects direct commits. A protection
    rule can except administrators and the people on a bypass list. The finding
    then names them. A ruleset has a bypass list as well, but GitHub's answer
    does not show it. A finding that rests on a ruleset says so.
    FAIL iff GitHub has neither for the branch. A protection rule alone is not
    enough: one that only asks for status checks or signed commits accepts a
    direct push of a commit that meets it, and one that only limits who may
    push accepts it from everyone it names.
    UNKNOWN if a failed API call leaves that open.
    """
    try:
        repo_meta = client.get_repo(owner, repo)
    except GitHubApiError as e:
        return _unknown_finding(
            owner=owner,
            repo=repo,
            control_id="OSPS-AC-03.01",
            reason="Could not read repo metadata",
            error=e,
            justification=("Default-branch protection cannot be evaluated — repo metadata read failed."),
        )

    default_branch = str(repo_meta.get("default_branch") or "main")

    protection, rules, error = _read_branch_rules(client, owner, repo, default_branch)
    rule_types = sorted({str(rule.get("type")) for rule in rules})
    blocking = [rule_type for rule_type in rule_types if rule_type in _NO_DIRECT_COMMITS]
    settings, exceptions = _classic_rule_on_direct_commits(protection)
    raw = {
        "default_branch": default_branch,
        "protection_keys": sorted(protection or {}),
        "protection_exceptions": exceptions,
        "ruleset_rules": rule_types,
        "ruleset_exceptions": (
            ["whoever may bypass the ruleset (GitHub's answer does not show who)"] if blocking else []
        ),
    }

    if not settings and not blocking:
        if error is not None:
            return _unknown_finding(
                owner=owner,
                repo=repo,
                control_id="OSPS-AC-03.01",
                scope=default_branch,
                reason="Branch-protection probe failed",
                error=error,
                justification="Branch-protection state could not be read.",
            )
        classic = (
            "GitHub has no branch protection rule for the branch"
            if protection is None
            else "The branch protection rule for the branch lets direct commits through: it asks for no pull request, "
            f"{'names' if exceptions else 'does not limit'} who may push and does not lock the branch (the API does "
            "not show whether it asks for a merge queue)"
        )
        return _make_finding(
            owner=owner,
            repo=repo,
            control_id="OSPS-AC-03.01",
            scope=default_branch,
            title=(f"OSPS-AC-03.01 FAIL: {default_branch!r} open to direct commits in {owner}/{repo}"),
            description=(
                "OSPS-AC-03.01 requires an enforcement mechanism that "
                "prevents direct modification of the primary branch. "
                f"{classic}, and "
                "no ruleset applies a rule to it that keeps direct commits "
                f"out ({', '.join(_NO_DIRECT_COMMITS)})."
                + (f" These may push directly: {listed(exceptions)}." if exceptions else "")
            ),
            status=ComplianceStatus.FAIL,
            mappings=[
                _osps_mapping(
                    "OSPS-AC-03.01",
                    "Primary branch lacks a branch-protection rule or ruleset "
                    "that would meet the OSPS-AC-03.01 evidence requirement.",
                ),
                _nist_53_mapping(
                    "AC-3",
                    "Branch-protection rules ARE the AC-3 Access Enforcement mechanism on the source-of-truth.",
                    relationship=OLIRRelationship.SUBSET_OF,
                ),
                _nist_53_mapping(
                    "CM-3",
                    "A branch that accepts direct commits bypasses change-control review.",
                    relationship=OLIRRelationship.SUBSET_OF,
                ),
            ],
            raw=raw,
            remediation=(
                "Require a pull request before merging into the default branch, "
                f"at https://github.com/{owner}/{repo}/settings/branches"
            ),
        )

    if settings and not exceptions:
        # GitHub enforces both kinds together, so nobody gets past this rule, whatever the rulesets allow.
        limits = ""
        mechanism = (
            f"The branch protection rule keeps direct commits off the default branch {default_branch!r} "
            f"(settings: {', '.join(settings)})."
        )
        verdict = "OSPS-AC-03.01 evidence is satisfied; review the specific rules separately."
    elif blocking:
        limits = ", with possible exceptions"
        mechanism = (
            f"Rulesets keep direct commits off the default branch {default_branch!r} (rules: {', '.join(blocking)}). "
            "GitHub's answer does not show who may bypass a ruleset."
        )
        if exceptions:
            mechanism += (
                " The branch protection rule lets these push directly unless a ruleset binds them: "
                f"{listed(exceptions)}."
            )
        verdict = (
            "OSPS-AC-03.01 evidence is satisfied for everyone else; look up the bypass list in the settings "
            "of each ruleset."
        )
    else:
        limits = ", with exceptions"
        # The protection rule was read, so an error can only come from the rulesets.
        these = "The rulesets could not be read. Unless one of them prevents it, these" if error else "These"
        mechanism = (
            f"The branch protection rule limits direct commits to the default branch {default_branch!r} "
            f"(settings: {', '.join(settings)}). {these} may still push directly: {listed(exceptions)}."
        )
        verdict = "OSPS-AC-03.01 evidence is satisfied for everyone else; check that each exception is intended."
    return _make_finding(
        owner=owner,
        repo=repo,
        control_id="OSPS-AC-03.01",
        scope=default_branch,
        title=f"OSPS-AC-03.01 PASS: {default_branch!r} protected in {owner}/{repo}{limits}",
        description=f"{mechanism} {verdict}",
        status=ComplianceStatus.PASS,
        mappings=[
            _osps_mapping(
                "OSPS-AC-03.01",
                "The GitHub REST API shows a setting or rule against direct commits to the default branch.",
            ),
            _nist_53_mapping(
                "AC-3",
                "AC-3 Access Enforcement satisfied via branch-protection.",
                relationship=OLIRRelationship.SUBSET_OF,
            ),
        ],
        raw=_with_unread(raw, error),
    )


def populate_osps_ac_03_02(client: GitHubClient, owner: str, repo: str) -> SecurityFinding:
    """OSPS-AC-03.02 — Branch deletion requires explicit intent.

    PASS iff a ruleset has a ``deletion`` rule for the branch, or branch
    protection exists AND ``allow_deletions.enabled`` is falsy (deletion is
    gated). FAIL if neither holds. UNKNOWN if a failed API call leaves that
    open.
    """
    try:
        repo_meta = client.get_repo(owner, repo)
    except GitHubApiError as e:
        return _unknown_finding(
            owner=owner,
            repo=repo,
            control_id="OSPS-AC-03.02",
            reason="Could not read repo metadata",
            error=e,
            justification="Repo metadata read failed.",
        )

    default_branch = str(repo_meta.get("default_branch") or "main")

    protection, rules, error = _read_branch_rules(client, owner, repo, default_branch)
    deletion_rule = any(rule.get("type") == "deletion" for rule in rules)
    allow_deletions = (protection or {}).get("allow_deletions") or {}
    deletion_enabled = bool(allow_deletions.get("enabled", False))
    guarded = deletion_rule or (protection is not None and not deletion_enabled)

    if not guarded and error is not None:
        return _unknown_finding(
            owner=owner,
            repo=repo,
            control_id="OSPS-AC-03.02",
            scope=default_branch,
            reason="Branch-protection probe failed",
            error=error,
            justification="Branch-protection state could not be read.",
        )

    if not guarded and protection is None:
        return _make_finding(
            owner=owner,
            repo=repo,
            control_id="OSPS-AC-03.02",
            scope=default_branch,
            title=(f"OSPS-AC-03.02 FAIL: deletion guard absent on {default_branch!r} in {owner}/{repo}"),
            description=(
                "OSPS-AC-03.02 requires the VCS to treat primary-branch "
                "deletion as a sensitive action. With no branch protection "
                "rule and no deletion rule in a ruleset, the deletion guard "
                "is absent."
            ),
            status=ComplianceStatus.FAIL,
            mappings=[
                _osps_mapping(
                    "OSPS-AC-03.02",
                    "Primary branch lacks protection; deletion is not guarded.",
                ),
            ],
        )

    status = ComplianceStatus.PASS if guarded else ComplianceStatus.FAIL
    title_verb = "PASS" if status is ComplianceStatus.PASS else "FAIL"
    evidence = (
        "A ruleset has a deletion rule for the branch."
        if deletion_rule
        else f"allow_deletions.enabled = {deletion_enabled!r}."
    )
    return _make_finding(
        owner=owner,
        repo=repo,
        control_id="OSPS-AC-03.02",
        scope=default_branch,
        title=(f"OSPS-AC-03.02 {title_verb}: deletion-guard on {owner}/{repo}@{default_branch}"),
        description=(
            f"{evidence} "
            f"OSPS-AC-03.02 evidence is {'satisfied' if status is ComplianceStatus.PASS else 'NOT satisfied'}."
        ),
        status=status,
        mappings=[
            _osps_mapping(
                "OSPS-AC-03.02",
                "Branch-protection.allow_deletions and the rulesets inspected.",
            ),
        ],
        raw=_with_unread(
            {
                "allow_deletions": deletion_enabled if protection is not None else None,
                "deletion_rule": deletion_rule,
            },
            error,
        ),
    )


def populate_osps_br_06_01(client: GitHubClient, owner: str, repo: str) -> SecurityFinding:
    """OSPS-BR-06.01 — Releases signed or attested.

    PASS iff at least one release has an asset whose name carries a
    signature/attestation extension (``.sig``, ``.asc``, ``.intoto``,
    ``.intoto.jsonl``, ``.sigstore``, ``.cdx.json`` with attestation
    suffix, etc.). FAIL if releases exist but none are signed.
    NOT_APPLICABLE if no releases have been cut yet.
    """
    try:
        releases = client.list_releases(owner, repo)
    except GitHubApiError as e:
        return _unknown_finding(
            owner=owner,
            repo=repo,
            control_id="OSPS-BR-06.01",
            reason="Releases API call failed",
            error=e,
            justification="Could not enumerate releases.",
        )

    if not releases:
        return _make_finding(
            owner=owner,
            repo=repo,
            control_id="OSPS-BR-06.01",
            scope=None,
            title=f"OSPS-BR-06.01 NOT_APPLICABLE: {owner}/{repo} has no releases",
            description=(
                "OSPS-BR-06.01 evaluates the signing posture of official "
                "releases. The repo has zero releases — the control does "
                "not yet apply. Re-evaluate after the first tagged release."
            ),
            status=ComplianceStatus.NOT_APPLICABLE,
            mappings=[
                _osps_mapping(
                    "OSPS-BR-06.01",
                    "No official releases yet — control inapplicable.",
                    relationship=OLIRRelationship.RELATED_TO,
                ),
            ],
        )

    sig_extensions = (
        ".sig",
        ".asc",
        ".sigstore",
        ".intoto",
        ".intoto.jsonl",
        ".pem",
        ".bundle",
        ".attestation",
    )
    signed_tags: list[str] = []
    for release in releases:
        assets = release.get("assets") or []
        if not isinstance(assets, list):
            continue
        for asset in assets:
            if not isinstance(asset, dict):
                continue
            name = str(asset.get("name") or "").lower()
            if any(name.endswith(ext) for ext in sig_extensions):
                signed_tags.append(str(release.get("tag_name") or ""))
                break

    if signed_tags:
        return _make_finding(
            owner=owner,
            repo=repo,
            control_id="OSPS-BR-06.01",
            scope=None,
            title=(f"OSPS-BR-06.01 PASS: signed/attested release assets in {owner}/{repo}"),
            description=(
                f"{len(signed_tags)} of {len(releases)} recent releases "
                "carry signature or attestation assets (.sig / .asc / "
                ".intoto / .sigstore / .bundle). OSPS-BR-06.01 evidence "
                "is satisfied for those releases."
            ),
            status=ComplianceStatus.PASS,
            mappings=[
                _osps_mapping(
                    "OSPS-BR-06.01",
                    "Release assets carry cryptographic signatures or attestations.",
                ),
                _nist_53_mapping(
                    "SI-7",
                    "SI-7 Software, Firmware, and Information Integrity "
                    "— signed releases evidence integrity verification.",
                    relationship=OLIRRelationship.INTERSECTS_WITH,
                ),
            ],
            raw={"signed_tags": signed_tags[:10], "release_count": len(releases)},
        )

    return _make_finding(
        owner=owner,
        repo=repo,
        control_id="OSPS-BR-06.01",
        scope=None,
        title=(f"OSPS-BR-06.01 FAIL: no signed release assets in {owner}/{repo}"),
        description=(
            f"Inspected {len(releases)} releases; none carry a signature "
            "or attestation asset extension (.sig / .asc / .intoto / "
            ".sigstore). OSPS-BR-06.01 requires releases to be signed "
            "or accounted for in a signed manifest."
        ),
        status=ComplianceStatus.FAIL,
        mappings=[
            _osps_mapping(
                "OSPS-BR-06.01",
                "No signature / attestation assets attached to any release.",
            ),
        ],
        remediation=(
            "Add Sigstore signatures, GPG signatures, or SLSA "
            "provenance attestations to release assets. See "
            "docs/verification.md (OSPS-DO-03)."
        ),
    )


def populate_osps_do_02_01(client: GitHubClient, owner: str, repo: str) -> SecurityFinding:
    """OSPS-DO-02.01 — Defect-reporting mechanism documented/available.

    PASS iff ``has_issues=true`` on the repo metadata (GitHub Issues is
    the OSPS-recommended default defect tracker). FAIL otherwise.
    A future cycle could refine PASS by also checking for an explicit
    SUPPORT.md / ISSUE_TEMPLATE; this v0.10.6 helper sticks to the
    binary signal.
    """
    try:
        repo_meta = client.get_repo(owner, repo)
    except GitHubApiError as e:
        return _unknown_finding(
            owner=owner,
            repo=repo,
            control_id="OSPS-DO-02.01",
            reason="Repo metadata probe failed",
            error=e,
            justification="Could not read repo metadata.",
        )

    has_issues = bool(repo_meta.get("has_issues", False))
    status = ComplianceStatus.PASS if has_issues else ComplianceStatus.FAIL
    verb = "PASS" if has_issues else "FAIL"
    return _make_finding(
        owner=owner,
        repo=repo,
        control_id="OSPS-DO-02.01",
        scope=None,
        title=f"OSPS-DO-02.01 {verb}: defect-reporting in {owner}/{repo}",
        description=(
            f"has_issues = {has_issues}. OSPS-DO-02.01 requires the "
            "project to provide a defect-reporting mechanism; GitHub "
            "Issues is the OSPS-recommended default."
        ),
        status=status,
        mappings=[
            _osps_mapping(
                "OSPS-DO-02.01",
                "GitHub Issues presence is the defect-reporting evidence.",
            ),
        ],
        raw={"has_issues": has_issues},
    )


def populate_osps_gv_03_01(client: GitHubClient, owner: str, repo: str) -> SecurityFinding:
    """OSPS-GV-03.01 — Contribution guide published.

    PASS iff CONTRIBUTING(.md|.rst) is present at one of the well-known
    locations. FAIL otherwise.
    """
    candidate_paths = (
        "CONTRIBUTING.md",
        ".github/CONTRIBUTING.md",
        "docs/CONTRIBUTING.md",
        "CONTRIBUTING.rst",
        "CONTRIBUTING",
    )
    probe = _file_present_at_any(client, owner, repo, candidate_paths)
    if probe.outcome is _FileProbeOutcome.PRESENT:
        return _make_finding(
            owner=owner,
            repo=repo,
            control_id="OSPS-GV-03.01",
            scope=None,
            title=(f"OSPS-GV-03.01 PASS: CONTRIBUTING present at {probe.path!r} in {owner}/{repo}"),
            description=("Contribution guide located. OSPS-GV-03.01 evidence satisfied."),
            status=ComplianceStatus.PASS,
            mappings=[
                _osps_mapping(
                    "OSPS-GV-03.01",
                    "CONTRIBUTING file present at a well-known path.",
                ),
            ],
            raw={"path": probe.path},
        )
    if probe.outcome is _FileProbeOutcome.INDETERMINATE:
        return _unknown_finding(
            owner=owner,
            repo=repo,
            control_id="OSPS-GV-03.01",
            reason="CONTRIBUTING probe failed",
            error=probe.error or GitHubApiError("probe failed", status_code=0),
            justification="Contribution-guide presence could not be read.",
        )
    return _make_finding(
        owner=owner,
        repo=repo,
        control_id="OSPS-GV-03.01",
        scope=None,
        title=f"OSPS-GV-03.01 FAIL: no CONTRIBUTING in {owner}/{repo}",
        description=("Probed candidate paths " + ", ".join(repr(p) for p in candidate_paths) + "; none found."),
        status=ComplianceStatus.FAIL,
        mappings=[
            _osps_mapping(
                "OSPS-GV-03.01",
                "Contribution guide missing.",
            ),
        ],
        remediation="Add a CONTRIBUTING.md describing the contribution process.",
    )


def populate_osps_le_02_01(client: GitHubClient, owner: str, repo: str) -> SecurityFinding:
    """OSPS-LE-02.01 — License meets OSI/FSF definition.

    PASS iff the repo's ``license.spdx_id`` (as detected by GitHub's
    licensee-backed scanner) is in the conservative OSI/FSF allow-list.
    WARNING if some SPDX id is present but not on the allow-list (the
    operator should verify manually). FAIL if no license is detected.
    """
    try:
        repo_meta = client.get_repo(owner, repo)
    except GitHubApiError as e:
        return _unknown_finding(
            owner=owner,
            repo=repo,
            control_id="OSPS-LE-02.01",
            reason="Repo metadata probe failed",
            error=e,
            justification="Could not read repo metadata.",
        )

    license_obj = repo_meta.get("license") or {}
    spdx_id = license_obj.get("spdx_id") if isinstance(license_obj, dict) else None
    if not spdx_id:
        return _make_finding(
            owner=owner,
            repo=repo,
            control_id="OSPS-LE-02.01",
            scope=None,
            title=f"OSPS-LE-02.01 FAIL: no license detected in {owner}/{repo}",
            description=(
                "GitHub's license scanner did not return an SPDX id. "
                "OSPS-LE-02.01 requires an OSI- or FSF-recognized "
                "license."
            ),
            status=ComplianceStatus.FAIL,
            mappings=[
                _osps_mapping(
                    "OSPS-LE-02.01",
                    "No license detected on the repository.",
                ),
            ],
            remediation=(
                "Add a LICENSE file containing an OSI-approved license (e.g., Apache-2.0, MIT, BSD-3-Clause)."
            ),
        )

    spdx_str = str(spdx_id)
    # Case-insensitive lookup against the allow-list.
    recognized = any(spdx_str.lower() == approved.lower() for approved in _OSI_FSF_RECOGNIZED_SPDX)
    if recognized:
        return _make_finding(
            owner=owner,
            repo=repo,
            control_id="OSPS-LE-02.01",
            scope=None,
            title=(f"OSPS-LE-02.01 PASS: {spdx_str} on {owner}/{repo} is OSI/FSF-recognized"),
            description=(
                f"Detected SPDX license {spdx_str!r}. Recognized by both "
                "the OSI Open Source Definition allow-list and the FSF "
                "Free Software Definition."
            ),
            status=ComplianceStatus.PASS,
            mappings=[
                _osps_mapping(
                    "OSPS-LE-02.01",
                    f"SPDX id {spdx_str!r} is on the OSI/FSF allow-list.",
                ),
            ],
            raw={"spdx_id": spdx_str},
        )

    return _make_finding(
        owner=owner,
        repo=repo,
        control_id="OSPS-LE-02.01",
        scope=None,
        title=(f"OSPS-LE-02.01 WARNING: {spdx_str} on {owner}/{repo} needs manual OSI/FSF verification"),
        description=(
            f"Detected SPDX license {spdx_str!r}. Not on the bundled "
            "OSI/FSF allow-list; verify the license is OSI-approved or "
            "FSF-Free, or correct the SPDX identifier in LICENSE."
        ),
        status=ComplianceStatus.WARNING,
        mappings=[
            _osps_mapping(
                "OSPS-LE-02.01",
                f"SPDX id {spdx_str!r} requires manual verification.",
            ),
        ],
        raw={"spdx_id": spdx_str},
    )


def populate_osps_le_03_01(client: GitHubClient, owner: str, repo: str) -> SecurityFinding:
    """OSPS-LE-03.01 — LICENSE in well-known location.

    PASS iff one of (LICENSE, LICENSE.md, LICENSE.txt, COPYING,
    COPYING.md, LICENSES/, LICENSE/) is present at the repository root.
    """
    candidate_paths = (
        "LICENSE",
        "LICENSE.md",
        "LICENSE.txt",
        "COPYING",
        "COPYING.md",
        "LICENSE.rst",
        "LICENSES",
    )
    probe = _file_present_at_any(client, owner, repo, candidate_paths)
    if probe.outcome is _FileProbeOutcome.PRESENT:
        return _make_finding(
            owner=owner,
            repo=repo,
            control_id="OSPS-LE-03.01",
            scope=None,
            title=(f"OSPS-LE-03.01 PASS: license file at {probe.path!r} in {owner}/{repo}"),
            description=(f"LICENSE in the well-known location {probe.path!r}."),
            status=ComplianceStatus.PASS,
            mappings=[
                _osps_mapping(
                    "OSPS-LE-03.01",
                    "License file at a well-known location.",
                ),
            ],
            raw={"path": probe.path},
        )

    if probe.outcome is _FileProbeOutcome.INDETERMINATE:
        return _unknown_finding(
            owner=owner,
            repo=repo,
            control_id="OSPS-LE-03.01",
            reason="LICENSE-file probe failed",
            error=probe.error or GitHubApiError("probe failed", status_code=0),
            justification="License-file presence could not be read.",
        )

    return _make_finding(
        owner=owner,
        repo=repo,
        control_id="OSPS-LE-03.01",
        scope=None,
        title=f"OSPS-LE-03.01 FAIL: no license file at any known path in {owner}/{repo}",
        description=("Probed candidate paths " + ", ".join(repr(p) for p in candidate_paths) + "; none found."),
        status=ComplianceStatus.FAIL,
        mappings=[
            _osps_mapping(
                "OSPS-LE-03.01",
                "No license file at a recognized path.",
            ),
        ],
        remediation="Add a LICENSE file at the repository root.",
    )


def populate_osps_qa_01_01(client: GitHubClient, owner: str, repo: str) -> SecurityFinding:
    """OSPS-QA-01.01 — Source code repository publicly readable.

    PASS iff the repository's ``private`` field is ``false``. FAIL if
    ``true`` (the source is not publicly readable, which OSPS-QA-01.01
    requires for community-of-trust).
    """
    try:
        repo_meta = client.get_repo(owner, repo)
    except GitHubApiError as e:
        return _unknown_finding(
            owner=owner,
            repo=repo,
            control_id="OSPS-QA-01.01",
            reason="Repo metadata probe failed",
            error=e,
            justification="Could not read repo metadata.",
        )
    private = bool(repo_meta.get("private", False))
    status = ComplianceStatus.PASS if not private else ComplianceStatus.FAIL
    verb = "PASS" if status is ComplianceStatus.PASS else "FAIL"
    return _make_finding(
        owner=owner,
        repo=repo,
        control_id="OSPS-QA-01.01",
        scope=None,
        title=f"OSPS-QA-01.01 {verb}: {owner}/{repo} publicly readable",
        description=(
            f"private = {private!r}. "
            f"OSPS-QA-01.01 requires the source-code repository to be "
            f"publicly readable at a static URL."
        ),
        status=status,
        mappings=[
            _osps_mapping(
                "OSPS-QA-01.01",
                "Repo visibility inspected via the GitHub API.",
            ),
        ],
        raw={"private": private},
    )


def populate_osps_qa_01_02(client: GitHubClient, owner: str, repo: str) -> SecurityFinding:
    """OSPS-QA-01.02 — Public commit history.

    PASS iff the repo is public (commits are publicly readable in any
    public GitHub repo). FAIL if private. This is intentionally close
    to OSPS-QA-01.01 — both depend on visibility, but the two evidence
    requirements are distinct in the upstream Baseline.
    """
    try:
        repo_meta = client.get_repo(owner, repo)
    except GitHubApiError as e:
        return _unknown_finding(
            owner=owner,
            repo=repo,
            control_id="OSPS-QA-01.02",
            reason="Repo metadata probe failed",
            error=e,
            justification="Could not read repo metadata.",
        )
    private = bool(repo_meta.get("private", False))
    status = ComplianceStatus.PASS if not private else ComplianceStatus.FAIL
    verb = "PASS" if status is ComplianceStatus.PASS else "FAIL"
    return _make_finding(
        owner=owner,
        repo=repo,
        control_id="OSPS-QA-01.02",
        scope=None,
        title=f"OSPS-QA-01.02 {verb}: commit history visibility in {owner}/{repo}",
        description=(
            f"private = {private!r}. Public commit history is implicit for any GitHub repo with private=false."
        ),
        status=status,
        mappings=[
            _osps_mapping(
                "OSPS-QA-01.02",
                "Public commit history follows from repo visibility.",
            ),
        ],
        raw={"private": private},
    )


def populate_osps_qa_02_01(client: GitHubClient, owner: str, repo: str) -> SecurityFinding:
    """OSPS-QA-02.01 — Dependency manifest present.

    PASS iff any common dependency manifest (``pyproject.toml``,
    ``requirements.txt``, ``package.json``, ``Cargo.toml``, ``go.mod``,
    ``pom.xml``, ``Gemfile``, ``composer.json``, ``mix.exs``) is present
    at the repo root. FAIL otherwise.
    """
    candidate_paths = (
        "pyproject.toml",
        "requirements.txt",
        "package.json",
        "Cargo.toml",
        "go.mod",
        "pom.xml",
        "build.gradle",
        "build.gradle.kts",
        "Gemfile",
        "composer.json",
        "mix.exs",
        "Pipfile",
        "uv.lock",
    )
    probe = _file_present_at_any(client, owner, repo, candidate_paths)
    if probe.outcome is _FileProbeOutcome.PRESENT:
        return _make_finding(
            owner=owner,
            repo=repo,
            control_id="OSPS-QA-02.01",
            scope=None,
            title=(f"OSPS-QA-02.01 PASS: dependency manifest {probe.path!r} in {owner}/{repo}"),
            description=(
                f"Detected dependency manifest at {probe.path!r}; OSPS-QA-02.01 "
                "evidence is satisfied for direct dependencies."
            ),
            status=ComplianceStatus.PASS,
            mappings=[
                _osps_mapping(
                    "OSPS-QA-02.01",
                    "Dependency manifest present at repo root.",
                ),
            ],
            raw={"path": probe.path},
        )

    if probe.outcome is _FileProbeOutcome.INDETERMINATE:
        return _unknown_finding(
            owner=owner,
            repo=repo,
            control_id="OSPS-QA-02.01",
            reason="Dependency-manifest probe failed",
            error=probe.error or GitHubApiError("probe failed", status_code=0),
            justification="Dependency-manifest presence could not be read.",
        )

    return _make_finding(
        owner=owner,
        repo=repo,
        control_id="OSPS-QA-02.01",
        scope=None,
        title=(f"OSPS-QA-02.01 FAIL: no dependency manifest in {owner}/{repo}"),
        description=(
            "Probed common dependency manifest paths; none found. "
            "OSPS-QA-02.01 requires a manifest accounting for direct "
            "language dependencies."
        ),
        status=ComplianceStatus.FAIL,
        mappings=[
            _osps_mapping(
                "OSPS-QA-02.01",
                "No standard dependency manifest detected.",
            ),
        ],
        remediation=("Add the ecosystem-standard manifest (e.g., pyproject.toml, package.json) at the repo root."),
    )


def populate_osps_qa_03_01(client: GitHubClient, owner: str, repo: str) -> SecurityFinding:
    """OSPS-QA-03.01 — Status checks on primary branch.

    PASS iff branch protection or a ruleset on the default branch lists at
    least one required status-check context or workflow. FAIL otherwise.
    UNKNOWN if a failed API call leaves that open.
    """
    try:
        repo_meta = client.get_repo(owner, repo)
    except GitHubApiError as e:
        return _unknown_finding(
            owner=owner,
            repo=repo,
            control_id="OSPS-QA-03.01",
            reason="Repo metadata probe failed",
            error=e,
            justification="Could not read repo metadata.",
        )
    default_branch = str(repo_meta.get("default_branch") or "main")

    protection, rules, error = _read_branch_rules(client, owner, repo, default_branch)
    contexts = required_checks(protection, rules)

    if contexts:
        count = f"{'at least ' if error is not None else ''}{len(contexts)}"
        return _make_finding(
            owner=owner,
            repo=repo,
            control_id="OSPS-QA-03.01",
            scope=default_branch,
            title=(f"OSPS-QA-03.01 PASS: {count} required status check(s) on {owner}/{repo}@{default_branch}"),
            description=(
                f"Required status-check contexts: {', '.join(contexts[:5])}{'...' if len(contexts) > 5 else ''}."
            ),
            status=ComplianceStatus.PASS,
            mappings=[
                _osps_mapping(
                    "OSPS-QA-03.01",
                    "Required status checks enforced on the default branch.",
                ),
                _nist_53_mapping(
                    "SA-11",
                    "SA-11 Developer Security Testing — status checks enforce automated test/SAST gates before merge.",
                    relationship=OLIRRelationship.SUBSET_OF,
                ),
            ],
            raw=_with_unread({"contexts": contexts}, error),
        )

    if error is not None:
        return _unknown_finding(
            owner=owner,
            repo=repo,
            control_id="OSPS-QA-03.01",
            scope=default_branch,
            reason="Branch-protection probe failed",
            error=error,
            justification="Branch-protection state could not be read.",
        )

    return _make_finding(
        owner=owner,
        repo=repo,
        control_id="OSPS-QA-03.01",
        scope=default_branch,
        title=(f"OSPS-QA-03.01 FAIL: no required status checks on {owner}/{repo}@{default_branch}"),
        description=(
            "OSPS-QA-03.01 requires that automated status checks pass "
            "or be explicitly bypassed before a commit can land on the "
            "primary branch. No required checks were detected."
        ),
        status=ComplianceStatus.FAIL,
        mappings=[
            _osps_mapping(
                "OSPS-QA-03.01",
                "No required status checks configured on primary branch.",
            ),
        ],
        remediation=("Add at least one required status check to the default branch's protection rules."),
    )


def populate_osps_vm_02_01(client: GitHubClient, owner: str, repo: str) -> SecurityFinding:
    """OSPS-VM-02.01 — SECURITY.md / security contacts published."""
    candidate_paths = (
        "SECURITY.md",
        ".github/SECURITY.md",
        "docs/SECURITY.md",
        "SECURITY.rst",
        "SECURITY",
    )
    probe = _file_present_at_any(client, owner, repo, candidate_paths)
    if probe.outcome is _FileProbeOutcome.PRESENT:
        return _make_finding(
            owner=owner,
            repo=repo,
            control_id="OSPS-VM-02.01",
            scope=None,
            title=(f"OSPS-VM-02.01 PASS: security contacts at {probe.path!r} in {owner}/{repo}"),
            description=("Security contacts file located at a well-known path."),
            status=ComplianceStatus.PASS,
            mappings=[
                _osps_mapping(
                    "OSPS-VM-02.01",
                    "SECURITY.md / equivalent file present.",
                ),
                _nist_53_mapping(
                    "IR-6",
                    "IR-6 Incident Reporting — SECURITY.md is the external reporting entry point.",
                    relationship=OLIRRelationship.INTERSECTS_WITH,
                ),
            ],
            raw={"path": probe.path},
        )
    if probe.outcome is _FileProbeOutcome.INDETERMINATE:
        return _unknown_finding(
            owner=owner,
            repo=repo,
            control_id="OSPS-VM-02.01",
            reason="SECURITY-contacts probe failed",
            error=probe.error or GitHubApiError("probe failed", status_code=0),
            justification="Security-contacts file presence could not be read.",
        )
    return _make_finding(
        owner=owner,
        repo=repo,
        control_id="OSPS-VM-02.01",
        scope=None,
        title=f"OSPS-VM-02.01 FAIL: no SECURITY contacts file in {owner}/{repo}",
        description=(
            "OSPS-VM-02.01 requires the project documentation to contain "
            "security contacts. No SECURITY.md / .github/SECURITY.md / "
            "docs/SECURITY.md detected."
        ),
        status=ComplianceStatus.FAIL,
        mappings=[
            _osps_mapping(
                "OSPS-VM-02.01",
                "Security contacts file missing.",
            ),
        ],
        remediation="Add SECURITY.md with security contacts + disclosure policy.",
    )


def populate_osps_vm_03_01(client: GitHubClient, owner: str, repo: str) -> SecurityFinding:
    """OSPS-VM-03.01 — Private vulnerability reporting enabled."""
    try:
        repo_meta = client.get_repo(owner, repo)
    except GitHubApiError as e:
        return _unknown_finding(
            owner=owner,
            repo=repo,
            control_id="OSPS-VM-03.01",
            reason="Repo metadata probe failed",
            error=e,
            justification="Could not read repo metadata.",
        )

    saa = repo_meta.get("security_and_analysis") or {}
    pvr = saa.get("private_vulnerability_reporting") or {}
    pvr_status = str(pvr.get("status") or "").lower()
    enabled = pvr_status == "enabled"
    status = ComplianceStatus.PASS if enabled else ComplianceStatus.FAIL
    verb = "PASS" if enabled else "FAIL"
    return _make_finding(
        owner=owner,
        repo=repo,
        control_id="OSPS-VM-03.01",
        scope=None,
        title=(f"OSPS-VM-03.01 {verb}: private vulnerability reporting in {owner}/{repo}"),
        description=(
            f"security_and_analysis.private_vulnerability_reporting.status "
            f"= {pvr_status!r}. OSPS-VM-03.01 requires a private "
            "reporting channel directly to project security contacts."
        ),
        status=status,
        mappings=[
            _osps_mapping(
                "OSPS-VM-03.01",
                "Private-vulnerability-reporting flag inspected.",
            ),
            _nist_53_mapping(
                "IR-6",
                "IR-6 Incident Reporting — private vulnerability reporting is the confidential pre-disclosure channel.",
                relationship=OLIRRelationship.INTERSECTS_WITH,
            ),
        ],
        raw={"private_vulnerability_reporting": pvr_status or "unset"},
        remediation=(
            None if enabled else "Enable Private Vulnerability Reporting in the repo's Settings → Security & analysis."
        ),
    )


def populate_osps_vm_04_01(client: GitHubClient, owner: str, repo: str) -> SecurityFinding:
    """OSPS-VM-04.01 — Discovered vulnerabilities publicly published.

    NOT_APPLICABLE if the repo is private (the upstream control
    is about public projects). PASS if the security-advisories endpoint
    is reachable (the mechanism is in place; the advisory log may be
    empty if no vulns have been disclosed yet). FAIL otherwise.
    """
    try:
        repo_meta = client.get_repo(owner, repo)
    except GitHubApiError as e:
        return _unknown_finding(
            owner=owner,
            repo=repo,
            control_id="OSPS-VM-04.01",
            reason="Repo metadata probe failed",
            error=e,
            justification="Could not read repo metadata.",
        )

    if bool(repo_meta.get("private", False)):
        return _make_finding(
            owner=owner,
            repo=repo,
            control_id="OSPS-VM-04.01",
            scope=None,
            title=(f"OSPS-VM-04.01 NOT_APPLICABLE: {owner}/{repo} is private"),
            description=(
                "OSPS-VM-04.01 evaluates the public-disclosure mechanism. "
                "Private repos do not have a public-publish surface; the "
                "control does not apply."
            ),
            status=ComplianceStatus.NOT_APPLICABLE,
            mappings=[
                _osps_mapping(
                    "OSPS-VM-04.01",
                    "Private repo — no public-publish surface required.",
                    relationship=OLIRRelationship.RELATED_TO,
                ),
            ],
        )

    try:
        advisories = client.list_security_advisories(owner, repo)
    except GitHubApiError as e:
        return _unknown_finding(
            owner=owner,
            repo=repo,
            control_id="OSPS-VM-04.01",
            reason="security-advisories probe failed",
            error=e,
            justification="Could not enumerate security advisories.",
        )

    # PASS even on empty-list: the surface exists. No advisories yet is
    # an honest state; OSPS-VM-04 evaluates the mechanism, not the count.
    return _make_finding(
        owner=owner,
        repo=repo,
        control_id="OSPS-VM-04.01",
        scope=None,
        title=(
            f"OSPS-VM-04.01 PASS: security-advisories surface reachable "
            f"on {owner}/{repo} ({len(advisories)} advisories)"
        ),
        description=(
            "GitHub Security Advisories endpoint reachable. "
            f"{len(advisories)} advisor{'y' if len(advisories) == 1 else 'ies'} "
            "published. The OSPS-VM-04.01 public-publish mechanism is "
            "in place."
        ),
        status=ComplianceStatus.PASS,
        mappings=[
            _osps_mapping(
                "OSPS-VM-04.01",
                "Public-advisories endpoint reachable.",
            ),
        ],
        raw={"advisory_count": len(advisories)},
    )


def populate_osps_vm_05_03(client: GitHubClient, owner: str, repo: str) -> SecurityFinding:
    """OSPS-VM-05.03 — Dependency SCA active on changes.

    Posture-level finding: is Dependabot's vulnerability-alerts
    surface enabled on the repo? The per-CVE evidence chain (one
    finding per advisory) is emitted by the existing
    :class:`~evidentia_collectors.github.dependabot.DependabotCollector`;
    that collector and this helper are intentionally complementary,
    not duplicative. This helper answers "is the control mechanism in
    place?"; the collector answers "what does the mechanism currently
    report?".
    """
    try:
        enabled = client.are_vulnerability_alerts_enabled(owner, repo)
    except GitHubApiError as e:
        return _unknown_finding(
            owner=owner,
            repo=repo,
            control_id="OSPS-VM-05.03",
            reason="vulnerability-alerts probe failed",
            error=e,
            justification="Could not probe Dependabot status.",
        )

    status = ComplianceStatus.PASS if enabled else ComplianceStatus.FAIL
    verb = "PASS" if enabled else "FAIL"
    return _make_finding(
        owner=owner,
        repo=repo,
        control_id="OSPS-VM-05.03",
        scope=None,
        title=(f"OSPS-VM-05.03 {verb}: Dependabot SCA on {owner}/{repo} ({'enabled' if enabled else 'disabled'})"),
        description=(
            "Dependabot vulnerability alerts mechanism = "
            f"{'enabled' if enabled else 'disabled'}. "
            "OSPS-VM-05.03 requires automated evaluation of changes "
            "against a documented dependency-vulnerability policy."
        ),
        status=status,
        mappings=[
            _osps_mapping(
                "OSPS-VM-05.03",
                "Dependabot vulnerability-alerts presence inspected via the /repos/{o}/{r}/vulnerability-alerts probe.",
            ),
            _nist_53_mapping(
                "RA-5",
                "RA-5 Vulnerability Monitoring and Scanning — Dependabot "
                "provides continuous dependency vulnerability monitoring.",
                relationship=OLIRRelationship.SUBSET_OF,
            ),
            _nist_53_mapping(
                "SI-2",
                "SI-2 Flaw Remediation — Dependabot alerts directly evidence known flaws in third-party dependencies.",
                relationship=OLIRRelationship.INTERSECTS_WITH,
            ),
        ],
        raw={"vulnerability_alerts_enabled": enabled},
        remediation=(None if enabled else "Enable Dependabot alerts in Settings → Security & analysis."),
    )


_NO_CODE_SCANNING = (
    "GitHub says that code scanning is off for the repository, or that no scan has reported results for it yet."
)


def populate_osps_vm_06_02(client: GitHubClient, owner: str, repo: str) -> SecurityFinding:
    """OSPS-VM-06.02: Code scanning (SAST) on changes.

    PASS iff GitHub holds code scanning results for the repository. FAIL iff
    it says that code scanning is off, or that no scan has reported anything
    yet. UNKNOWN for any other answer, such as the one for a token that may
    not read the alerts.
    """
    try:
        enabled = client.is_code_scanning_enabled(owner, repo)
    except GitHubApiError as e:
        return _unknown_finding(
            owner=owner,
            repo=repo,
            control_id="OSPS-VM-06.02",
            reason="code-scanning probe failed",
            error=e,
            justification="Could not probe code-scanning status.",
        )

    status = ComplianceStatus.PASS if enabled else ComplianceStatus.FAIL
    verb = "PASS" if enabled else "FAIL"
    return _make_finding(
        owner=owner,
        repo=repo,
        control_id="OSPS-VM-06.02",
        scope=None,
        title=(
            f"OSPS-VM-06.02 {verb}: code scanning on {owner}/{repo} "
            f"({'enabled' if enabled else 'off, or no results yet'})"
        ),
        description=(
            f"{'GitHub holds code scanning results for the repository.' if enabled else _NO_CODE_SCANNING} "
            "OSPS-VM-06.02 requires automated SAST against changes."
        ),
        status=status,
        mappings=[
            _osps_mapping(
                "OSPS-VM-06.02",
                "Code-scanning state inspected via the /repos/{o}/{r}/code-scanning/alerts probe.",
            ),
            _nist_53_mapping(
                "SA-11",
                "SA-11 Developer Security Testing — code scanning is the automated SAST gate enforced before merge.",
                relationship=OLIRRelationship.SUBSET_OF,
            ),
        ],
        raw={"code_scanning_enabled": enabled},
        remediation=(
            None
            if enabled
            else "Enable Code Scanning (CodeQL default setup or a custom workflow) in Settings → Security & analysis."
        ),
    )


__all__ = [
    "COLLECTOR_ID",
    "OSPS_COVERAGE",
    "populate_osps_ac_03_01",
    "populate_osps_ac_03_02",
    "populate_osps_br_06_01",
    "populate_osps_do_02_01",
    "populate_osps_gv_03_01",
    "populate_osps_le_02_01",
    "populate_osps_le_03_01",
    "populate_osps_qa_01_01",
    "populate_osps_qa_01_02",
    "populate_osps_qa_02_01",
    "populate_osps_qa_03_01",
    "populate_osps_vm_02_01",
    "populate_osps_vm_03_01",
    "populate_osps_vm_04_01",
    "populate_osps_vm_05_03",
    "populate_osps_vm_06_02",
]
