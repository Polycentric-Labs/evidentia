"""The manifest must say whether a limit of the collector cut the run short."""

from __future__ import annotations

import json
from typing import Any

import pytest
from evidentia_collectors.entra_m365 import _contracts as c

from ._ledger_support import event, reading, start

_LIMITS = ["page_limit", "item_limit", "byte_limit", "response_limit", "capability_budget", "run_budget"]


def _finish(ctx: Any, *reads: Any) -> Any:
    done = []
    for read in reads:
        source = read.finish_source()
        findings = [
            ctx.make_finding(
                source,
                "sign-in-observation",
                source_id=record.source_id,
                raw_data={
                    "conditional_access_status": "unknown",
                    "authentication_requirement": "unknown",
                    "conditional_access_detail": "available",
                },
            )
            for record in source.records
        ]
        done.append(ctx.finish_read(source, findings=findings))
    return ctx.build_result(done)


def _load(data: dict[str, Any]) -> Any:
    return c.EntraM365CollectResult.model_validate_json(json.dumps(data))


def _stopped_by(code: str) -> Any:
    ctx, _request, _clock = start()
    read = reading(ctx)
    read.add_diagnostic(code)
    return _finish(ctx, read)


def test_the_page_limit_marks_the_run_truncated() -> None:
    ctx, _request, _clock = start(max_pages=1)
    read = reading(ctx)
    assert not read.admit_page([event("one")], continuation=True)

    manifest = _finish(ctx, read).manifest

    assert (manifest.is_complete, manifest.truncated, manifest.truncated_by) == (False, True, ["page_limit"])
    assert manifest.incomplete_reason == "sign-ins:page_limit"


def test_the_item_limit_marks_the_run_truncated() -> None:
    ctx, _request, _clock = start(max_items=1)
    read = reading(ctx)
    assert not read.admit_page([event("one"), event("two")], continuation=False)

    manifest = _finish(ctx, read).manifest

    assert (manifest.is_complete, manifest.truncated, manifest.truncated_by) == (False, True, ["item_limit"])


@pytest.mark.parametrize("code", _LIMITS)
def test_every_limit_of_the_collector_counts_as_one(code: str) -> None:
    manifest = _stopped_by(code).manifest

    assert (manifest.is_complete, manifest.truncated, manifest.truncated_by) == (False, True, [code])


def test_two_limits_are_named_once_each_in_a_fixed_order() -> None:
    ctx, _request, _clock = start(("sign-ins", "defender-alerts", "defender-incidents"))
    reads = []
    for name, code in (
        ("sign-ins", "run_budget"),
        ("defender-alerts", "page_limit"),
        ("defender-incidents", "run_budget"),
    ):
        read = reading(ctx, name)
        read.add_diagnostic(code)
        reads.append(read)

    assert _finish(ctx, *reads).manifest.truncated_by == ["page_limit", "run_budget"]


@pytest.mark.parametrize("code", ["permission_denied", "retry_exhausted", "retry_after_budget", "invalid_record"])
def test_a_failed_read_is_incomplete_but_not_truncated(code: str) -> None:
    manifest = _stopped_by(code).manifest

    assert (manifest.is_complete, manifest.truncated, manifest.truncated_by) == (False, False, [])


def test_a_complete_run_says_that_no_limit_was_reached() -> None:
    ctx, _request, _clock = start()
    read = reading(ctx)
    assert read.admit_page([event("one")], continuation=False)

    manifest = _finish(ctx, read).manifest

    assert (manifest.is_complete, manifest.truncated, manifest.truncated_by) == (True, False, [])
    assert manifest.validation is not None and manifest.validation.basis == "fixture"


@pytest.mark.parametrize(
    ("claim", "error"),
    [
        ({"truncated": False, "truncated_by": []}, "invalid_manifest_truncation"),
        ({"truncated": True, "truncated_by": ["item_limit"]}, "invalid_manifest_truncation"),
        ({"truncated": "true", "truncated_by": ["page_limit"]}, "invalid_manifest_types"),
    ],
)
def test_a_manifest_that_contradicts_the_limits_is_refused(claim: dict[str, Any], error: str) -> None:
    data = json.loads(_stopped_by("page_limit").model_dump_json())
    data["manifest"].update(claim)

    with pytest.raises(ValueError, match=error):
        _load(data)


def test_a_failed_read_cannot_claim_a_truncation() -> None:
    data = json.loads(_stopped_by("permission_denied").model_dump_json())
    data["manifest"].update(truncated=True, truncated_by=["page_limit"])

    with pytest.raises(ValueError, match="invalid_manifest_truncation"):
        _load(data)


def test_a_result_stored_before_these_fields_still_loads() -> None:
    data = json.loads(_stopped_by("page_limit").model_dump_json())
    for key in ("truncated", "truncated_by", "validation"):
        del data["manifest"][key]

    manifest = _load(data).manifest

    assert (manifest.truncated, manifest.truncated_by, manifest.validation) == (None, [], None)
    assert manifest.is_complete is False
