"""AWS Config reports on rules, and a rule can stay silent.

Only NON_COMPLIANT rules turn into findings. A region without findings looks
healthy when every rule passed, and it looks just the same when no rule ever
ran. The run record has to tell the two apart.
"""

from __future__ import annotations

import logging
from datetime import UTC, datetime, timedelta
from typing import Any
from unittest.mock import MagicMock

import pytest
from botocore.exceptions import ClientError
from evidentia_collectors.aws import AwsCollector
from evidentia_core.audit import CollectionManifest
from evidentia_core.models.finding import SecurityFinding
from evidentia_core.oscal.collection_runs import match_collection_runs

from .test_collection_limits import assert_complete, assert_lost_the_thread

NOON = datetime(2026, 12, 24, 12, 0, tzinfo=UTC)
EVALUATED = {"LastSuccessfulInvocationTime": NOON, "LastSuccessfulEvaluationTime": NOON}
EMPTY = "aws-config-non-compliant"


class _Config:
    """An AWS Config client that answers the three calls of the collector.

    ``resources`` gives the failed resources of a rule as (type, id), or a number of buckets.
    """

    def __init__(
        self,
        rules: dict[str, str | None],
        *,
        resources: dict[str, int | list[tuple[str, str]]] | None = None,
        status: dict[str, dict[str, Any]] | Exception | None = None,
    ) -> None:
        self._rules = rules
        self._resources = resources or {}
        self._status = status or {}
        self.asked_status_of: list[list[str]] = []

    def get_paginator(self, name: str) -> MagicMock:
        paginator = MagicMock()
        paginator.paginate.side_effect = getattr(self, f"_{name}")
        return paginator

    def _describe_compliance_by_config_rule(self) -> list[dict[str, Any]]:
        return [
            {
                "ComplianceByConfigRules": [
                    {"ConfigRuleName": name, **({"Compliance": {"ComplianceType": value}} if value else {})}
                    for name, value in self._rules.items()
                ]
            }
        ]

    def _get_compliance_details_by_config_rule(self, **request: Any) -> list[dict[str, Any]]:
        failed = self._resources.get(request["ConfigRuleName"], 0)
        if isinstance(failed, int):
            failed = [("AWS::S3::Bucket", f"bucket-{n}") for n in range(failed)]
        qualifiers = [{"ResourceType": kind, "ResourceId": name} for kind, name in failed]
        return [
            {
                "EvaluationResults": [
                    {"EvaluationResultIdentifier": {"EvaluationResultQualifier": qualifier}} for qualifier in qualifiers
                ]
            }
        ]

    def _describe_config_rule_evaluation_status(self, **request: Any) -> list[dict[str, Any]]:
        self.asked_status_of.append(request["ConfigRuleNames"])
        if isinstance(self._status, Exception):
            raise self._status
        return [
            {
                "ConfigRulesEvaluationStatus": [
                    {"ConfigRuleName": name, **self._status.get(name, {})} for name in request["ConfigRuleNames"]
                ]
            }
        ]


def _collect(config: _Config) -> tuple[list[SecurityFinding], CollectionManifest]:
    collector = AwsCollector(region="us-east-1", _clients={"config": config})
    return collector.collect_all_v2(include_security_hub=False)


def _rule_counts(manifest: CollectionManifest) -> dict[str, tuple[int, int, int]]:
    return {
        count.resource_type.removeprefix("aws-config-rule-"): (count.scanned, count.matched_filter, count.collected)
        for count in manifest.coverage_counts
        if count.resource_type != "aws-config-rule-evaluation"
    }


def test_the_principal_of_the_run_is_recorded_before_it_reads_anything(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.INFO)
    arn = "arn:aws:sts::111122223333:assumed-role/reader/session"
    identity = {"account": "111122223333", "arn": arn, "user_id": "u", "region": "us-east-1"}
    monkeypatch.setattr(AwsCollector, "test_connection", lambda self: identity)

    _collect(_Config({"a": "COMPLIANT"}))

    records = [record.ecs_record for record in caplog.records if hasattr(record, "ecs_record")]
    assert [record["event"]["action"] for record in records[:2]] == [
        "evidentia.auth.credential_resolved",
        "evidentia.collect.started",
    ]
    assert records[0]["user"] == {"id": arn, "domain": "aws"}
    assert records[0]["trace"] == records[1]["trace"]


def test_rules_that_all_passed_are_attested_as_empty() -> None:
    findings, manifest = _collect(_Config({"a": "COMPLIANT", "b": "COMPLIANT"}))

    assert findings == []
    assert_complete(manifest)
    assert manifest.empty_categories == [EMPTY]
    assert _rule_counts(manifest) == {"compliant": (2, 0, 0)}


def test_the_rules_are_counted_by_their_result() -> None:
    rules = {"a": "COMPLIANT", "b": "NON_COMPLIANT", "c": "NON_COMPLIANT"}

    findings, manifest = _collect(_Config(rules, resources={"b": 2, "c": 1}))

    assert len(findings) == 3
    assert_complete(manifest)
    assert manifest.empty_categories == []
    assert _rule_counts(manifest) == {"compliant": (1, 0, 0), "non-compliant": (2, 2, 2)}


def test_two_resources_of_one_name_still_give_a_complete_run() -> None:
    """The two findings share an id, which names the rule and the resource, not the type."""
    failed = [("AWS::S3::Bucket", "terraform-state"), ("AWS::DynamoDB::Table", "terraform-state")]

    findings, manifest = _collect(_Config({"required-tags": "NON_COMPLIANT"}, resources={"required-tags": failed}))

    assert_complete(manifest)
    assert [finding.resource_type for finding in findings] == ["AWS::S3::Bucket", "AWS::DynamoDB::Table"]
    assert findings[0].id == findings[1].id
    [run] = match_collection_runs(findings, [manifest]).values()
    assert run.shortfall is None
    assert run.completeness == "complete"


@pytest.mark.parametrize(
    "status",
    [
        pytest.param({}, id="never-invoked"),
        pytest.param({"LastSuccessfulInvocationTime": NOON}, id="no-evaluation-came-back"),
        pytest.param({**EVALUATED, "LastFailedEvaluationTime": NOON + timedelta(hours=1)}, id="evaluation-fails-now"),
        pytest.param({**EVALUATED, "LastFailedInvocationTime": NOON + timedelta(hours=1)}, id="invocation-fails-now"),
    ],
)
def test_rules_that_never_gave_a_result_make_the_run_incomplete(status: dict[str, Any]) -> None:
    names = ["root-mfa", "s3-public", "cloudtrail-on"]

    findings, manifest = _collect(
        _Config(dict.fromkeys(names, "INSUFFICIENT_DATA"), status=dict.fromkeys(names, status))
    )

    assert findings == []
    assert_lost_the_thread(manifest, "aws-config: 3 rule(s) have no result")
    assert "root-mfa, s3-public, cloudtrail-on" in manifest.errors[0]
    assert manifest.empty_categories == []
    assert _rule_counts(manifest) == {"insufficient-data": (3, 0, 0)}


def test_a_rule_with_nothing_in_its_scope_is_named_and_not_a_gap() -> None:
    """Config calls this INSUFFICIENT_DATA too, although the rule did run."""
    config = _Config({"a": "COMPLIANT", "efs-encrypted": "INSUFFICIENT_DATA"}, status={"efs-encrypted": EVALUATED})

    _, manifest = _collect(config)

    assert_complete(manifest)
    assert manifest.empty_categories == [EMPTY]
    assert any("nothing in their scope: efs-encrypted" in warning for warning in manifest.warnings)
    assert config.asked_status_of == [["efs-encrypted"]]


def test_a_failure_before_the_last_good_evaluation_is_over() -> None:
    status = {**EVALUATED, "LastFailedEvaluationTime": NOON - timedelta(days=1)}

    _, manifest = _collect(_Config({"efs-encrypted": "INSUFFICIENT_DATA"}, status={"efs-encrypted": status}))

    assert_complete(manifest)


def test_rules_stay_unexplained_when_their_status_cannot_be_read() -> None:
    denied = ClientError(
        {"Error": {"Code": "AccessDeniedException", "Message": "not authorized"}}, "DescribeConfigRuleEvaluationStatus"
    )
    rules = {"a": "NON_COMPLIANT", "b": "INSUFFICIENT_DATA"}

    findings, manifest = _collect(_Config(rules, resources={"a": 1}, status=denied))

    assert len(findings) == 1
    assert_lost_the_thread(manifest, "aws-config: 1 rule(s) have no result")
    assert "DescribeConfigRuleEvaluationStatus" in manifest.errors[0]
    assert "AccessDeniedException" in manifest.errors[0]


def test_the_status_is_asked_for_in_groups_that_config_accepts() -> None:
    names = [f"rule-{n}" for n in range(30)]
    config = _Config(dict.fromkeys(names, "INSUFFICIENT_DATA"), status=dict.fromkeys(names, EVALUATED))

    _, manifest = _collect(config)

    assert config.asked_status_of == [names[:25], names[25:]]
    assert_complete(manifest)


def test_a_long_list_of_rules_is_cut_short() -> None:
    names = [f"rule-{n}" for n in range(30)]

    _, manifest = _collect(_Config(dict.fromkeys(names, "INSUFFICIENT_DATA")))

    assert "30 rule(s)" in manifest.errors[0]
    assert "rule-0, rule-1, rule-2, rule-3, rule-4 and 25 more" in manifest.errors[0]


@pytest.mark.parametrize("value", [None, "NOT_APPLICABLE", "SOMETHING_NEW"])
def test_a_rule_without_a_known_result_is_an_error(value: str | None) -> None:
    findings, manifest = _collect(_Config({"a": "COMPLIANT", "odd": value}))

    assert findings == []
    assert_lost_the_thread(manifest, "aws-config: 1 rule(s) came without a result that this collector knows: odd")
    assert manifest.empty_categories == []


def test_a_failed_rule_without_a_resource_is_an_error() -> None:
    findings, manifest = _collect(_Config({"s3-public": "NON_COMPLIANT", "b": "NON_COMPLIANT"}, resources={"b": 1}))

    assert len(findings) == 1
    assert_lost_the_thread(manifest, "aws-config: 1 rule(s) are NON_COMPLIANT")
    assert "s3-public" in manifest.errors[0]
    assert _rule_counts(manifest) == {"non-compliant": (2, 2, 1)}


def test_a_region_without_rules_was_not_checked_by_config() -> None:
    findings, manifest = _collect(_Config({}))

    assert findings == []
    assert_complete(manifest)
    assert manifest.empty_categories == []
    assert any("no rule in us-east-1" in warning for warning in manifest.warnings)


def test_the_record_names_the_sources_that_were_asked() -> None:
    _, manifest = _collect(_Config({"a": "COMPLIANT"}))

    assert manifest.filters_applied == {"region": "us-east-1", "include_config": True, "include_security_hub": False}
