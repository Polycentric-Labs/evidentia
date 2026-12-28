"""AWS collector — orchestrates Config + Security Hub evidence pulls.

Requires the ``[aws]`` extra (``pip install 'evidentia-collectors[aws]'``).
Uses the standard AWS SDK credential chain — environment variables,
``~/.aws/credentials``, or (inside EC2/Lambda) the instance profile.

v0.7.0 enterprise-grade refactor (checklist items B3, B10, H5, H6, H9):

- **B3 (no silent failures):** the pre-v0.7.0 ``except Exception:
  logger.exception(...)`` block in ``collect_all`` is replaced by typed
  catches with structured log emission — auditors see every collection
  error as a discrete ECS event rather than a generic stack trace.
- **B10 (bounded retry):** boto3 API calls go through
  :func:`~evidentia_core.audit.retry.with_retry` with exponential
  backoff + jitter. Retries emit ``evidentia.collect.retry`` events.
- **H5 (provenance on every finding):** each :class:`SecurityFinding`
  carries a :class:`CollectionContext` built from the STS caller
  identity + collection run ID.
- **H6 (no silent failures):** ``collect_all_v2`` returns a tuple
  (findings, manifest) where the manifest documents any errors.
- **H9 (structured logs):** every collection emits
  ``evidentia.collect.started``, ``evidentia.collect.completed``,
  ``evidentia.collect.failed`` events with ECS fields.
"""

from __future__ import annotations

from collections import defaultdict
from datetime import datetime
from typing import TYPE_CHECKING, Any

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
    with_retry,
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

from evidentia_collectors._run_record import RunRecord, listed
from evidentia_collectors.aws.mapping import (
    map_config_rule_to_control_mappings,
    map_security_hub_control_to_control_mappings,
)

if TYPE_CHECKING:  # pragma: no cover
    pass


_log = get_logger("evidentia.collectors.aws")

COLLECTOR_ID_CONFIG = "aws-config"
COLLECTOR_ID_SECURITY_HUB = "aws-security-hub"

DEFAULT_MAX_FINDINGS = 1000
"""How many Security Hub findings one run reads unless told otherwise."""

# The most names DescribeConfigRuleEvaluationStatus accepts.
_MAX_RULES_PER_STATUS_CALL = 25


class AwsCollectorError(Exception):
    """Raised for collector-level failures (missing creds, missing region, etc)."""


class AwsCollector:
    """AWS evidence collector.

    One instance per AWS account + region. Credentials come from the
    standard boto3 chain; no Evidentia-specific auth knob.

    Usage::

        collector = AwsCollector(region="us-east-1")
        findings, manifest = collector.collect_all_v2()
        if not manifest.is_complete:
            print(manifest.incomplete_reason)
    """

    def __init__(
        self,
        *,
        region: str | None = None,
        profile: str | None = None,
        _clients: dict[str, Any] | None = None,
    ) -> None:
        if _clients is not None:
            self._clients = _clients
            self._session: Any | None = None
            self._region = region or "us-east-1"
            return

        try:
            import boto3
        except ImportError as e:  # pragma: no cover
            raise AwsCollectorError(
                "boto3 is not installed. Install the collectors AWS extra: `pip install 'evidentia-collectors[aws]'`."
            ) from e

        self._session = boto3.Session(region_name=region, profile_name=profile)
        self._region = region or self._session.region_name or "us-east-1"
        self._clients = {}

    def _client(self, service: str) -> Any:
        if service not in self._clients:
            if self._session is None:
                raise AwsCollectorError(
                    f"No boto3 client available for {service!r}; pass _clients to the constructor when mocking."
                )
            self._clients[service] = self._session.client(service)
        return self._clients[service]

    @property
    def region(self) -> str:
        return self._region

    # ── test_connection ──────────────────────────────────────────────

    @with_retry(max_attempts=3, retry_on=(ConnectionError, TimeoutError))
    def _call_sts_get_caller_identity(self) -> dict[str, Any]:
        """Retryable wrapper around ``sts:GetCallerIdentity``."""
        result: dict[str, Any] = self._client("sts").get_caller_identity()
        return result

    def test_connection(self) -> dict[str, str]:
        """Verify credentials + return caller identity.

        v0.7.0: transient errors retry up to 3 times with backoff.
        """
        try:
            identity = self._call_sts_get_caller_identity()
        except (ConnectionError, TimeoutError) as e:
            raise AwsCollectorError(f"AWS STS connection failed after retries: {e}") from e
        except Exception as e:
            # boto3 ClientError/BotoCoreError/NoCredentialsError are not
            # in retry_on (programmer/config errors — retrying won't help).
            raise AwsCollectorError(f"AWS connection failed: {e}") from e
        return {
            "account": str(identity.get("Account", "")),
            "arn": str(identity.get("Arn", "")),
            "user_id": str(identity.get("UserId", "")),
            "region": self._region,
        }

    # ── CollectionContext helpers ────────────────────────────────────

    def _build_context(
        self,
        *,
        collector_id: str,
        run_id: str,
        credential_identity: str,
        source_system_id: str,
        filter_applied: dict[str, Any] | None = None,
    ) -> CollectionContext:
        return CollectionContext(
            collector_id=collector_id,
            collector_version=current_version(),
            run_id=run_id,
            credential_identity=credential_identity,
            source_system_id=source_system_id,
            filter_applied=filter_applied or {},
        )

    # ── AWS Config ──────────────────────────────────────────────────

    def collect_config_findings(self, context: CollectionContext | None = None) -> list[SecurityFinding]:
        """Return non-compliant AWS Config rule evaluations as findings.

        When ``context`` is None, the SecurityFinding default
        (synthetic-legacy) is used. v0.7.0 collectors should pass a
        real CollectionContext.

        A list cannot say which rules gave no result. Use
        :meth:`collect_all_v2`, whose manifest can.
        """
        findings, _rule_counts = self._config_findings(context, RunRecord())
        return findings

    def _config_findings(
        self, context: CollectionContext | None, record: RunRecord
    ) -> tuple[list[SecurityFinding], list[CoverageCount]]:
        """Return the findings and one count of rules for each result Config gave."""
        client = self._client("config")
        findings: list[SecurityFinding] = []
        rules: defaultdict[str, list[str]] = defaultdict(list)
        without_details: list[str] = []

        paginator = client.get_paginator("describe_compliance_by_config_rule")
        for page in paginator.paginate():
            for rule in page.get("ComplianceByConfigRules", []):
                if not isinstance(rule, dict):
                    continue
                rule_name = str(rule.get("ConfigRuleName", ""))
                result = str((rule.get("Compliance") or {}).get("ComplianceType") or "UNKNOWN")
                rules[result].append(rule_name)
                if result != "NON_COMPLIANT":
                    continue
                rule_findings = self._config_rule_findings(client, rule_name, context)
                if not rule_findings:
                    without_details.append(rule_name)
                findings.extend(rule_findings)

        if not rules:
            record.warn(f"aws-config: there is no rule in {self._region}, so AWS Config checked nothing there")
        if without_details:
            record.error(
                f"aws-config: {len(without_details)} rule(s) are NON_COMPLIANT, but AWS Config listed no resource "
                f"for them: {listed(without_details)}"
            )
        if "INSUFFICIENT_DATA" in rules:
            self._explain_missing_results(client, rules["INSUFFICIENT_DATA"], record)
        known = {"COMPLIANT", "NON_COMPLIANT", "INSUFFICIENT_DATA"}
        if unknown := [name for result, names in rules.items() if result not in known for name in names]:
            record.error(
                f"aws-config: {len(unknown)} rule(s) came without a result that this collector knows: {listed(unknown)}"
            )

        return findings, [
            CoverageCount(
                resource_type=f"aws-config-rule-{result.lower().replace('_', '-')}",
                scanned=len(names),
                matched_filter=len(names) if result == "NON_COMPLIANT" else 0,
                collected=len(names) - len(without_details) if result == "NON_COMPLIANT" else 0,
            )
            for result, names in rules.items()
        ]

    def _explain_missing_results(self, client: Any, names: list[str], record: RunRecord) -> None:
        """Say whether rules without a result are a gap.

        AWS Config answers INSUFFICIENT_DATA for a rule that never ran or that
        fails, but also for one that ran and found nothing in its scope. Most
        accounts have some of the last kind, and those hide nothing.
        """
        evaluated: set[str] = set()
        try:
            paginator = client.get_paginator("describe_config_rule_evaluation_status")
            for start in range(0, len(names), _MAX_RULES_PER_STATUS_CALL):
                for page in paginator.paginate(ConfigRuleNames=names[start : start + _MAX_RULES_PER_STATUS_CALL]):
                    evaluated.update(
                        str(status.get("ConfigRuleName"))
                        for status in page.get("ConfigRulesEvaluationStatus", [])
                        if _last_evaluation_succeeded(status)
                    )
        except Exception as e:
            record.error(
                f"aws-config: {len(names)} rule(s) have no result, and the reason is unknown because "
                f"DescribeConfigRuleEvaluationStatus failed ({type(e).__name__}: {e}): {listed(names)}"
            )
            return
        if silent := [name for name in names if name not in evaluated]:
            record.error(
                f"aws-config: {len(silent)} rule(s) have no result, and AWS Config does not report that their "
                f"last run succeeded: {listed(silent)}"
            )
        if idle := [name for name in names if name in evaluated]:
            record.warn(f"aws-config: {len(idle)} rule(s) ran and found nothing in their scope: {listed(idle)}")

    def _config_rule_findings(
        self,
        client: Any,
        rule_name: str,
        context: CollectionContext | None,
    ) -> list[SecurityFinding]:
        """Expand a non-compliant Config rule into per-resource findings."""
        out: list[SecurityFinding] = []
        # v0.7.0: OLIR-typed ControlMappings with authoritative per-rule
        # justification citing FSBP/CIS sources.
        control_mappings = map_config_rule_to_control_mappings(rule_name)

        paginator = client.get_paginator("get_compliance_details_by_config_rule")
        for page in paginator.paginate(
            ConfigRuleName=rule_name,
            ComplianceTypes=["NON_COMPLIANT"],
        ):
            for result in page.get("EvaluationResults", []):
                if not isinstance(result, dict):
                    continue
                ident = (result.get("EvaluationResultIdentifier") or {}).get("EvaluationResultQualifier") or {}
                resource_type = str(ident.get("ResourceType") or "")
                resource_id = str(ident.get("ResourceId") or "")
                annotation = str(result.get("Annotation") or "")
                recorded = result.get("ResultRecordedTime")

                title = f"AWS Config: {rule_name} non-compliant"
                description = (
                    annotation or f"Resource {resource_id} ({resource_type}) is not compliant with rule {rule_name}."
                )

                finding_kwargs: dict[str, Any] = {
                    "title": title[:200],
                    "description": description[:2000],
                    "severity": Severity.MEDIUM,
                    "status": FindingStatus.ACTIVE,
                    # v0.10.0: a non-compliant Config rule evaluation
                    # is, by definition, a failed control check.
                    "compliance_status": ComplianceStatus.FAIL,
                    "source_system": "aws-config",
                    "source_finding_id": f"{rule_name}:{resource_id}",
                    "resource_type": resource_type or None,
                    "resource_id": resource_id or None,
                    "resource_region": self._region,
                    "control_mappings": control_mappings,
                    "raw_data": {
                        "rule_name": rule_name,
                        "result": _jsonify(result),
                    },
                    "first_observed": _to_datetime(recorded),
                    "last_observed": _to_datetime(recorded),
                }
                if context is not None:
                    finding_kwargs["collection_context"] = context
                out.append(SecurityFinding(**finding_kwargs))
        return out

    # ── Security Hub ────────────────────────────────────────────────

    def collect_security_hub_findings(
        self,
        *,
        workflow_status: list[str] | None = None,
        max_findings: int = DEFAULT_MAX_FINDINGS,
        context: CollectionContext | None = None,
    ) -> list[SecurityFinding]:
        """Return at most ``max_findings`` Security Hub findings.

        A list cannot say that it was cut short. Use
        :meth:`collect_all_v2`, whose manifest can.
        """
        return self._security_hub_findings(workflow_status, max_findings, context, RunRecord())

    def _security_hub_findings(
        self,
        workflow_status: list[str] | None,
        max_findings: int,
        context: CollectionContext | None,
        record: RunRecord,
    ) -> list[SecurityFinding]:
        client = self._client("securityhub")
        filters: dict[str, Any] = {
            "WorkflowStatus": [{"Value": s, "Comparison": "EQUALS"} for s in (workflow_status or ["NEW", "NOTIFIED"])],
            "RecordState": [{"Value": "ACTIVE", "Comparison": "EQUALS"}],
        }

        raw_findings: list[dict[str, Any]] = []
        paginator = client.get_paginator("get_findings")
        for page in paginator.paginate(Filters=filters):
            raw_findings.extend(raw for raw in page.get("Findings", []) if isinstance(raw, dict))
            more = bool(page.get("NextToken"))
            if record.reached("max_findings", max_findings, len(raw_findings), more=more, what="aws-security-hub"):
                break

        return [self._security_hub_finding(raw, context) for raw in raw_findings[:max_findings]]

    def _security_hub_finding(
        self,
        raw: dict[str, Any],
        context: CollectionContext | None,
    ) -> SecurityFinding:
        """Convert a single Security Hub finding dict to a SecurityFinding."""
        title = str(raw.get("Title") or "")[:200]
        description = str(raw.get("Description") or "")[:2000]
        severity_label = str((raw.get("Severity") or {}).get("Label") or "MEDIUM").lower()
        severity = _severity_from_label(severity_label)
        source_id = str(raw.get("Id") or "")

        resources = raw.get("Resources") or []
        first_resource = resources[0] if resources else {}
        resource_id = str(first_resource.get("Id") or "")
        resource_type = str(first_resource.get("Type") or "")
        region = str(first_resource.get("Region") or self._region)

        # v0.7.0: build OLIR-typed ControlMappings. Prefer Security Hub's
        # ``Compliance.RelatedRequirements`` when it carries NIST 800-53
        # refs — that IS the authoritative SUBSET_OF mapping per AWS.
        compliance = raw.get("Compliance") or {}
        related = [str(r) for r in (compliance.get("RelatedRequirements") or []) if isinstance(r, str)]
        if any(r.startswith("NIST.800-53") for r in related):
            nist_ids = [_extract_nist_id(r) for r in related if r.startswith("NIST.800-53")]
            control_mappings = [
                ControlMapping(
                    framework="nist-800-53-rev5",
                    control_id=cid,
                    relationship=OLIRRelationship.SUBSET_OF,
                    justification=(
                        f"AWS Security Hub Compliance.RelatedRequirements "
                        f"field cites {cid}. Security Hub's Related "
                        "Requirements are the authoritative subset-of "
                        "mapping per AWS documentation."
                    ),
                )
                for cid in nist_ids
                if cid
            ]
        else:
            generator_id = str(compliance.get("SecurityControlId") or raw.get("GeneratorId") or "")
            control_mappings = map_security_hub_control_to_control_mappings(generator_id)

        product_fields = raw.get("ProductFields") or {}
        account = str(raw.get("AwsAccountId") or product_fields.get("aws/securityhub/awsAccountId") or "")

        # v0.10.0: OCSF compliance status from Security Hub's
        # Compliance.Status, plus remediation text from the finding's
        # Remediation.Recommendation block when the source supplies it.
        sh_status = str(compliance.get("Status") or "").upper()
        compliance_status = {
            "PASSED": ComplianceStatus.PASS,
            "FAILED": ComplianceStatus.FAIL,
            "WARNING": ComplianceStatus.WARNING,
            "NOT_AVAILABLE": ComplianceStatus.UNKNOWN,
        }.get(sh_status, ComplianceStatus.FAIL)
        recommendation = (raw.get("Remediation") or {}).get("Recommendation") or {}
        remediation = str(recommendation.get("Text") or "") or None

        finding_kwargs: dict[str, Any] = {
            "title": title,
            "description": description,
            "severity": severity,
            "status": FindingStatus.ACTIVE
            if str((raw.get("Workflow") or {}).get("Status") or "NEW") != "RESOLVED"
            else FindingStatus.RESOLVED,
            "compliance_status": compliance_status,
            "remediation": remediation,
            "source_system": "aws-security-hub",
            "source_finding_id": source_id,
            "resource_type": resource_type or None,
            "resource_id": resource_id or None,
            "resource_region": region,
            "resource_account": account or None,
            "control_mappings": control_mappings,
            "raw_data": _jsonify(raw),
            "first_observed": _to_datetime(raw.get("FirstObservedAt")) or _to_datetime(raw.get("CreatedAt")),
            "last_observed": _to_datetime(raw.get("LastObservedAt")) or _to_datetime(raw.get("UpdatedAt")),
        }
        if context is not None:
            finding_kwargs["collection_context"] = context
        return SecurityFinding(**finding_kwargs)

    # ── Orchestration ───────────────────────────────────────────────

    def collect_all(
        self,
        *,
        include_config: bool = True,
        include_security_hub: bool = True,
        max_findings: int = DEFAULT_MAX_FINDINGS,
        dry_run: bool = False,
    ) -> list[SecurityFinding]:
        """Run every sub-collector and return a merged list.

        Returns only findings, so it cannot say that a sub-collector
        failed or stopped at ``max_findings``. :meth:`collect_all_v2`
        returns the manifest that does.

        Parameters
        ----------
        dry_run:
            v0.7.0 addition. When True, logs what *would* be collected
            and returns an empty list without issuing source-system
            API calls. Useful for previewing scope before committing
            to a collection run.
        """
        if dry_run:
            self._emit_dry_run_events(
                include_config=include_config,
                include_security_hub=include_security_hub,
            )
            return []
        findings, _manifest = self.collect_all_v2(
            include_config=include_config,
            include_security_hub=include_security_hub,
            max_findings=max_findings,
        )
        return findings

    def collect_all_v2(
        self,
        *,
        include_config: bool = True,
        include_security_hub: bool = True,
        max_findings: int = DEFAULT_MAX_FINDINGS,
    ) -> tuple[list[SecurityFinding], CollectionManifest]:
        """Run every sub-collector and return ``(findings, manifest)``.

        The manifest documents coverage, completeness, and any errors
        encountered. Empty-set attestation for categories that were
        scanned but returned no findings (checklist item B5).

        ``max_findings`` limits Security Hub. When it has more, the
        manifest marks the run truncated.
        """
        if max_findings < 1:
            raise ValueError(f"max_findings must be 1 or more; got {max_findings}")
        record = RunRecord()
        run_id = new_run_id()
        started_at = utc_now()
        try:
            identity = self.test_connection()
            credential_identity = identity["arn"]
            account_id = identity["account"]
        except AwsCollectorError as e:
            # STS might be unreachable (e.g., permissions-restricted
            # environment that allows only the target services) or
            # mocked out of test fixtures. Fall back to a clearly-marked
            # "unknown" identity so collection still proceeds with real
            # provenance on the ``source_system_id`` axis.
            _log.warning(
                action=EventAction.AUTH_CREDENTIAL_FAILED,
                outcome=EventOutcome.FAILURE,
                message=(
                    "STS caller identity lookup failed; using "
                    "'unknown-identity' placeholder for collector "
                    "provenance. Verify sts:GetCallerIdentity "
                    "permission for audit-grade identity tracking."
                ),
                error={"type": type(e).__name__, "message": str(e)},
            )
            credential_identity = "aws:unknown-identity"
            account_id = "unknown"
            record.warn("sts:GetCallerIdentity failed, so the account and the identity of this run are unknown")
        source_system_id = f"aws-account:{account_id}:{self._region}"

        findings: list[SecurityFinding] = []
        empty_categories: list[str] = []
        coverage_counts: list[CoverageCount] = []

        with _log.scope(
            trace_id=run_id,
            user={"id": credential_identity, "domain": "aws"},
            cloud={
                "provider": "aws",
                "account": {"id": account_id},
                "region": self._region,
            },
            evidentia={
                "run_id": run_id,
                "collector": {"id": "aws", "version": current_version()},
            },
        ):
            if account_id != "unknown":
                _log.info(
                    action=EventAction.AUTH_CREDENTIAL_RESOLVED,
                    message=f"AWS credentials belong to {credential_identity}",
                    category=[EventCategory.IAM],
                    types=[EventType.INFO],
                )
            _log.info(
                action=EventAction.COLLECT_STARTED,
                message=(f"AWS collection starting in account {account_id} region {self._region}"),
                category=[EventCategory.CONFIGURATION],
                types=[EventType.START],
            )

            if include_config:
                context = self._build_context(
                    collector_id=COLLECTOR_ID_CONFIG,
                    run_id=run_id,
                    credential_identity=credential_identity,
                    source_system_id=source_system_id,
                    filter_applied={"compliance_type": "NON_COMPLIANT"},
                )
                try:
                    config_findings, rule_counts = self._config_findings(context, record)
                    findings.extend(config_findings)
                    coverage_counts.append(
                        CoverageCount(
                            resource_type="aws-config-rule-evaluation",
                            scanned=len(config_findings),
                            matched_filter=len(config_findings),
                            collected=len(config_findings),
                        )
                    )
                    coverage_counts.extend(rule_counts)
                    # No findings from rules that never ran is not the same as nothing to find.
                    if rule_counts and not config_findings and not record.errors:
                        empty_categories.append("aws-config-non-compliant")
                        _log.info(
                            action=EventAction.MANIFEST_EMPTY_SET_ATTESTED,
                            message=("AWS Config: zero non-compliant rule evaluations (attested empty)"),
                        )
                except (ConnectionError, TimeoutError) as e:
                    record.error(f"aws-config: transient error: {e}")
                    _log.error(
                        action=EventAction.COLLECT_FAILED,
                        outcome=EventOutcome.FAILURE,
                        message=f"AWS Config collector failed (transient): {e}",
                        error={"type": type(e).__name__, "message": str(e)},
                    )
                except Exception as e:
                    # Typed catch replaces pre-v0.7.0 bare except.
                    record.error(f"aws-config: {type(e).__name__}: {e}")
                    _log.error(
                        action=EventAction.COLLECT_FAILED,
                        outcome=EventOutcome.FAILURE,
                        message=f"AWS Config collector failed: {e}",
                        error={"type": type(e).__name__, "message": str(e)},
                    )

            if include_security_hub:
                context = self._build_context(
                    collector_id=COLLECTOR_ID_SECURITY_HUB,
                    run_id=run_id,
                    credential_identity=credential_identity,
                    source_system_id=source_system_id,
                    filter_applied={
                        "workflow_status": ["NEW", "NOTIFIED"],
                        "record_state": "ACTIVE",
                    },
                )
                try:
                    sh_findings = self._security_hub_findings(None, max_findings, context, record)
                    findings.extend(sh_findings)
                    coverage_counts.append(
                        CoverageCount(
                            resource_type="aws-security-hub-finding",
                            scanned=len(sh_findings),
                            matched_filter=len(sh_findings),
                            collected=len(sh_findings),
                        )
                    )
                    if not sh_findings:
                        empty_categories.append("aws-security-hub-active")
                        _log.info(
                            action=EventAction.MANIFEST_EMPTY_SET_ATTESTED,
                            message=("Security Hub: zero active findings (attested empty)"),
                        )
                except (ConnectionError, TimeoutError) as e:
                    record.error(f"aws-security-hub: transient error: {e}")
                    _log.error(
                        action=EventAction.COLLECT_FAILED,
                        outcome=EventOutcome.FAILURE,
                        message=f"Security Hub collector failed (transient): {e}",
                        error={"type": type(e).__name__, "message": str(e)},
                    )
                except Exception as e:
                    record.error(f"aws-security-hub: {type(e).__name__}: {e}")
                    _log.error(
                        action=EventAction.COLLECT_FAILED,
                        outcome=EventOutcome.FAILURE,
                        message=f"Security Hub collector failed: {e}",
                        error={"type": type(e).__name__, "message": str(e)},
                    )

            filters_applied: dict[str, Any] = {
                "region": self._region,
                "include_config": include_config,
                "include_security_hub": include_security_hub,
            }
            if include_security_hub:
                filters_applied["max_findings"] = max_findings
            manifest = CollectionManifest(
                run_id=run_id,
                collector_id="aws",
                collector_version=current_version(),
                collection_started_at=started_at,
                collection_finished_at=utc_now(),
                source_system_ids=[source_system_id],
                filters_applied=filters_applied,
                coverage_counts=coverage_counts,
                total_findings=len(findings),
                empty_categories=empty_categories,
                **record.manifest_fields("aws"),
            )

            _log.info(
                action=EventAction.COLLECT_COMPLETED,
                outcome=EventOutcome.SUCCESS if manifest.is_complete else EventOutcome.FAILURE,
                message=(f"AWS collection completed: {len(findings)} findings, {len(record.errors)} errors"),
                category=[EventCategory.CONFIGURATION],
                types=[EventType.END],
                evidentia={"findings_count": len(findings)},
            )

        return findings, manifest

    def _emit_dry_run_events(self, *, include_config: bool, include_security_hub: bool) -> None:
        """Log what would be collected without actually collecting."""
        _log.info(
            action=EventAction.COLLECT_STARTED,
            message=(
                f"AWS dry-run in region {self._region} — would collect from: "
                f"{'Config' if include_config else ''}"
                f"{', ' if include_config and include_security_hub else ''}"
                f"{'Security Hub' if include_security_hub else ''}"
            ),
            category=[EventCategory.CONFIGURATION],
            types=[EventType.INFO],
            evidentia={
                "dry_run": True,
                "include_config": include_config,
                "include_security_hub": include_security_hub,
            },
        )


# ── helpers ──────────────────────────────────────────────────────────────


def _last_evaluation_succeeded(status: dict[str, Any]) -> bool:
    succeeded = status.get("LastSuccessfulEvaluationTime")
    failures = (status.get("LastFailedEvaluationTime"), status.get("LastFailedInvocationTime"))
    return succeeded is not None and all(failed is None or failed <= succeeded for failed in failures)


def _severity_from_label(label: str) -> Severity:
    lookup = {
        "critical": Severity.CRITICAL,
        "high": Severity.HIGH,
        "medium": Severity.MEDIUM,
        "low": Severity.LOW,
        "informational": Severity.INFORMATIONAL,
    }
    return lookup.get(label.lower(), Severity.MEDIUM)


def _extract_nist_id(related: str) -> str:
    parts = related.strip().split()
    return parts[-1] if len(parts) >= 2 else ""


def _jsonify(value: Any) -> Any:
    if isinstance(value, dict):
        return {k: _jsonify(v) for k, v in value.items()}
    if isinstance(value, list):
        return [_jsonify(v) for v in value]
    if isinstance(value, datetime):
        return value.isoformat()
    return value


def _to_datetime(value: Any) -> datetime:
    if isinstance(value, datetime):
        return value
    if isinstance(value, str):
        try:
            return datetime.fromisoformat(value.replace("Z", "+00:00"))
        except ValueError:
            pass
    from datetime import UTC

    return datetime.now(UTC)
