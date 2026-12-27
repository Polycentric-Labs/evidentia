"""The verifier works out again whether the evidence of a document is complete.

A document states it in properties, which no digest covers. These tests change
a document the way somebody would who wants a partial collection to look whole,
and expect the embedded run records to contradict it.
"""

from __future__ import annotations

import base64
import copy
import json
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
from evidentia_core.oscal.collection_runs import CollectionRun, EmbeddedFinding
from evidentia_core.oscal.digest import digest_bytes, format_digest
from evidentia_core.oscal.exporter import gap_report_to_oscal_ar
from evidentia_core.oscal.verify import VerifyReport, verify_ar_file
from nested_json import nested_json

from .test_collection_runs import (
    RUN_A,
    RUN_B,
    _findings,
    _manifest,
    _prop,
    _records,
    _report,
    _resources,
    _result,
    _silent_about_limits,
    _truncated,
    _with_one_id,
)
from .test_malformed_input_robustness import BAD_VALUES, _mutate

STATEMENT = "collection-completeness"
RUN_NAME = "collection-run-id"
PREFIX = "Collection completeness mismatch: "


def _document(**record: Any) -> dict[str, Any]:
    """One finding of a run that stopped at a limit, with the record of that run."""
    return gap_report_to_oscal_ar(
        _report(), findings=_findings(RUN_A), collection_manifests=[_truncated(RUN_A, **record)]
    )


def _verify(tmp_path: Path, document: Any) -> VerifyReport:
    return _verify_text(tmp_path, json.dumps(document))


def _verify_text(tmp_path: Path, document: str) -> VerifyReport:
    path = tmp_path / "assessment-results.json"
    path.write_text(document, encoding="utf-8")
    return verify_ar_file(path)


def _holder(document: dict[str, Any], place: str) -> dict[str, Any]:
    """Return the part of the document that makes the statement."""
    [record] = _records(document)
    [finding] = [resource for resource in _resources(document).values() if resource is not record]
    return {"result": _result(document), "run record": record, "finding": finding}[place]


def _place(document: dict[str, Any], place: str) -> str:
    return f"{place} {_holder(document, place)['uuid']}"


def _state_as(holder: dict[str, Any], value: Any) -> None:
    prop = _prop(holder, STATEMENT)
    assert prop is not None
    prop["value"] = value


def _drop(holder: dict[str, Any], *names: str) -> None:
    holder["props"] = [prop for prop in holder["props"] if prop["name"] not in names]


def _remove_records(document: dict[str, Any]) -> None:
    back_matter = document["assessment-results"]["back-matter"]
    gone = _records(document)
    back_matter["resources"] = [resource for resource in back_matter["resources"] if resource not in gone]


def _store(resource: dict[str, Any], content: Any) -> None:
    """Embed other content with digests that fit it."""
    _store_text(resource, json.dumps(content, sort_keys=True, separators=(",", ":")))


def _store_text(resource: dict[str, Any], content: str) -> None:
    payload = content.encode("utf-8")
    resource["base64"]["value"] = base64.b64encode(payload).decode("ascii")
    resource["rlinks"][0]["hashes"][0]["value"] = digest_bytes(payload)
    digest = _prop(resource, "evidence-digest")
    assert digest is not None
    digest["value"] = format_digest(digest_bytes(payload))


def _content(resource: dict[str, Any]) -> dict[str, Any]:
    content: dict[str, Any] = json.loads(base64.b64decode(resource["base64"]["value"]))
    return content


# ── an untouched document ────────────────────────────────────────────────


def _exports() -> Iterator[Any]:
    [kept, _lost] = _findings(RUN_A, 2)
    yield pytest.param(_findings(RUN_A), [_manifest(RUN_A)], "complete", id="complete")
    yield pytest.param(_findings(RUN_A), [_truncated(RUN_A)], "incomplete", id="cut-short")
    yield pytest.param(_findings(RUN_A), [_manifest(RUN_A, errors=["users: 403"])], "incomplete", id="errors")
    yield pytest.param(_findings(RUN_A), [_silent_about_limits(RUN_A)], "not-recorded", id="silent-about-limits")
    closed = _silent_about_limits(RUN_A, collector_id="public-registry")
    yield pytest.param(_findings(RUN_A), [closed], "complete", id="closed-result")
    yield pytest.param(_findings(RUN_A), [], "not-recorded", id="no-record")
    yield pytest.param(
        [*_findings(RUN_A), *_findings(RUN_B)], [_manifest(RUN_A)], "not-recorded", id="one-record-for-two-runs"
    )
    yield pytest.param([kept, kept], [_manifest(RUN_A, total_findings=2)], "incomplete", id="copy-for-a-lost-finding")
    shared = _with_one_id(RUN_A)
    yield pytest.param(shared, [_manifest(RUN_A, total_findings=2)], "complete", id="one-id-for-two")
    yield pytest.param([*shared, shared[0]], [_manifest(RUN_A, total_findings=3)], "incomplete", id="and-a-copy")
    yield pytest.param([], [_manifest(RUN_A, total_findings=0)], "complete", id="nothing-found")
    yield pytest.param([], [_truncated(RUN_A, total_findings=0)], "incomplete", id="nothing-readable")
    # A property value has no line break, so the exporter writes this run id differently.
    yield pytest.param(_findings("run\n1"), [_manifest("run\n1")], "complete", id="run-id-on-two-lines")


@pytest.mark.parametrize(("findings", "manifests", "value"), list(_exports()))
def test_an_exported_document_agrees_with_its_evidence(
    tmp_path: Path, findings: Any, manifests: Any, value: str
) -> None:
    document = gap_report_to_oscal_ar(_report(), findings=findings, collection_manifests=manifests)

    report = _verify(tmp_path, document)

    assert report.errors == []
    assert report.overall_valid
    stated = _prop(_result(document), STATEMENT)
    check = report.collection_completeness
    assert stated is not None
    assert check is not None
    assert (check.value, check.remarks, check.problems) == (value, stated["remarks"], [])
    assert stated["value"] == value


@pytest.mark.parametrize("reported", [pytest.param(50, id="complete"), pytest.param(51, id="one-is-missing")])
def test_a_run_is_counted_once_and_not_again_for_each_finding(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, reported: int
) -> None:
    """Every finding states the answer for its run, so a document with 10,000 findings asks for it 10,000 times."""
    compared = 0
    plain_hash = EmbeddedFinding.__hash__

    def counting_hash(finding: EmbeddedFinding) -> int:
        nonlocal compared
        compared += 1
        return plain_hash(finding)

    monkeypatch.setattr(EmbeddedFinding, "__hash__", counting_hash)

    document = gap_report_to_oscal_ar(
        _report(), findings=_findings(RUN_A, 50), collection_manifests=[_manifest(RUN_A, total_findings=reported)]
    )
    by_exporter, compared = compared, 0
    assert _verify(tmp_path, document).overall_valid

    # Once to count the findings, and once more to look for copies when the number is wrong.
    assert 50 <= by_exporter <= 100
    assert 50 <= compared <= 100


def test_the_name_of_a_run_is_worked_out_once() -> None:
    """A document can name one run thousands of times, and the run id can fill most of the document."""
    run = CollectionRun(manifest=_manifest("run\n1"), findings=())
    name = run.stated_run_id
    assert name == "run 1"
    assert run.stated_run_id is name


def test_a_document_of_an_earlier_release_verifies_as_not_recorded(tmp_path: Path) -> None:
    """Releases up to v0.13 embedded findings and stated nothing about their run."""
    document = gap_report_to_oscal_ar(_report(), findings=_findings(RUN_A))
    del _result(document)["props"]
    for resource in _resources(document).values():
        _drop(resource, STATEMENT)

    report = _verify(tmp_path, document)

    assert report.errors == []
    assert report.overall_valid
    assert report.collection_completeness is not None
    assert report.collection_completeness.value == "not-recorded"
    assert "1 embedded finding(s) came without a run record" in report.collection_completeness.remarks


@pytest.mark.parametrize(
    "document",
    [
        pytest.param(gap_report_to_oscal_ar(_report()), id="no-evidence"),
        pytest.param({"plan-of-action-and-milestones": {"uuid": "u1"}}, id="another-oscal-model"),
        pytest.param([], id="not-an-object"),
    ],
)
def test_nothing_is_said_where_there_is_no_collector_evidence(tmp_path: Path, document: Any) -> None:
    assert _verify(tmp_path, document).collection_completeness is None


def test_a_statement_with_the_namespace_of_a_later_release_is_read(tmp_path: Path) -> None:
    later = json.loads(json.dumps(_document()).replace("https://evidentia.dev/oscal", "https://evidentiagrc.com/oscal"))
    assert _verify(tmp_path, later).overall_valid

    _state_as(_holder(later, "result"), "complete")
    assert not _verify(tmp_path, later).overall_valid


def test_a_property_of_another_tool_is_left_alone(tmp_path: Path) -> None:
    document = _document()
    for place in ("result", "run record", "finding"):
        _holder(document, place)["props"].append({"name": STATEMENT, "ns": "https://example.com", "value": "complete"})

    assert _verify(tmp_path, document).errors == []


def test_a_record_of_a_later_release_can_still_be_judged(tmp_path: Path) -> None:
    document = _document()
    record = _holder(document, "run record")
    content = _content(record)
    content["coverage_counts"] = [
        {"resource_type": "user", "scanned": 1, "matched_filter": 1, "collected": 1, "new": 1}
    ]
    _store(record, {**content, "validation": {"basis": "partner"}, "a_later_field": [1]})

    report = _verify(tmp_path, document)

    assert report.errors == []
    assert report.collection_completeness is not None
    assert report.collection_completeness.value == "incomplete"


# ── a statement that was changed or removed ──────────────────────────────


@pytest.mark.parametrize("place", ["result", "run record", "finding"])
def test_a_changed_statement_is_noticed(tmp_path: Path, place: str) -> None:
    document = _document()
    _state_as(_holder(document, place), "complete")

    report = _verify(tmp_path, document)

    # Every digest still fits, which is why the digests alone are not enough.
    assert report.digests_valid
    assert not report.overall_valid
    # A failed check, and not one that could not run: a caller has to tell the two apart.
    assert report.status == "failed"
    assert report.errors == [
        f"{PREFIX}the document states complete, the evidence shows incomplete ({_place(document, place)})"
    ]
    assert report.collection_completeness is not None
    assert report.collection_completeness.value == "incomplete"
    assert "stopped at max_users=10000" in report.collection_completeness.remarks


def test_a_document_changed_everywhere_is_one_problem(tmp_path: Path) -> None:
    document = _document()
    places = ("result", "run record", "finding")
    for place in places:
        _state_as(_holder(document, place), "complete")

    report = _verify(tmp_path, document)

    [error] = report.errors
    named = {_place(document, place) for place in places}
    assert set(error.partition(" (")[2].rstrip(")").split(", ")) == named


def test_a_long_list_of_places_is_cut_short(tmp_path: Path) -> None:
    document = gap_report_to_oscal_ar(
        _report(), findings=_findings(RUN_A, 5), collection_manifests=[_truncated(RUN_A, total_findings=5)]
    )
    changed = [resource for resource in _resources(document).values() if resource["title"].startswith("User")]
    for finding in changed:
        _state_as(finding, "complete")

    [error] = _verify(tmp_path, document).errors

    first = ", ".join(f"finding {finding['uuid']}" for finding in changed[:3])
    assert error.endswith(f"({first} and 2 more)")


@pytest.mark.parametrize("place", ["result", "run record", "finding"])
def test_a_missing_statement_is_noticed(tmp_path: Path, place: str) -> None:
    document = _document()
    _drop(_holder(document, place), STATEMENT)

    report = _verify(tmp_path, document)

    assert not report.overall_valid
    assert report.errors == [
        f"{PREFIX}the document states nothing, the evidence shows incomplete ({_place(document, place)})"
    ]


def test_a_second_statement_is_noticed(tmp_path: Path) -> None:
    """A reader who takes the first of two properties must not get another answer than the verifier."""
    document = _document()
    statement = _prop(_result(document), STATEMENT)
    assert statement is not None
    _result(document)["props"].insert(0, {**statement, "value": "complete"})

    assert not _verify(tmp_path, document).overall_valid


@pytest.mark.parametrize("value", ["Complete", "", None, ["complete"], {"a": 1}, 7])
def test_a_value_that_does_not_exist_is_noticed(tmp_path: Path, value: Any) -> None:
    document = _document()
    _state_as(_result(document), value)

    [error] = _verify(tmp_path, document).errors

    assert "states something unknown, the evidence shows incomplete" in error


# ── a record that was removed ────────────────────────────────────────────


def test_complete_is_not_believed_without_a_record(tmp_path: Path) -> None:
    document = gap_report_to_oscal_ar(_report(), findings=_findings(RUN_A), collection_manifests=[_manifest(RUN_A)])
    finding = _holder(document, "finding")
    _remove_records(document)
    _drop(finding, RUN_NAME)

    report = _verify(tmp_path, document)

    assert not report.overall_valid
    assert report.errors == [
        f"{PREFIX}the document states complete, the evidence shows not-recorded "
        f"(result {_result(document)['uuid']}, finding {finding['uuid']})"
    ]


def test_a_named_run_needs_its_record(tmp_path: Path) -> None:
    """The values were made to fit the document without the record, but the finding still names its run."""
    document = _document()
    finding = _holder(document, "finding")
    _remove_records(document)
    for holder in (_result(document), finding):
        _state_as(holder, "not-recorded")

    report = _verify(tmp_path, document)

    assert not report.overall_valid
    assert report.errors == [f"{PREFIX}the record of the named run is not in the document (finding {finding['uuid']})"]


def test_a_finding_must_name_the_run_it_came_from(tmp_path: Path) -> None:
    document = _document()
    finding = _holder(document, "finding")
    run_name = _prop(finding, RUN_NAME)
    assert run_name is not None
    run_name["value"] = RUN_B
    wrong = _verify(tmp_path, document)
    _drop(finding, RUN_NAME)
    missing = _verify(tmp_path, document)

    assert wrong.errors == [f"{PREFIX}the named run is not the one in the content (finding {finding['uuid']})"]
    assert missing.errors == [
        f"{PREFIX}the run is not named, although its record is in the document (finding {finding['uuid']})"
    ]


def test_a_statement_without_any_evidence_is_noticed(tmp_path: Path) -> None:
    document = _document()
    del document["assessment-results"]["back-matter"]

    report = _verify(tmp_path, document)

    assert not report.overall_valid
    [error] = report.errors
    assert "the document states incomplete, the evidence shows nothing" in error
    assert report.collection_completeness is not None
    assert report.collection_completeness.value == "not-recorded"


def test_a_statement_about_something_else_is_noticed(tmp_path: Path) -> None:
    """Without this, a record whose content was swapped would keep a statement that nothing backs."""
    document = _document(total_findings=1)
    record = _holder(document, "run record")
    _store(record, {"note": "not a run record"})

    report = _verify(tmp_path, document)

    assert not report.overall_valid
    assert any(f"the evidence shows nothing (resource {record['uuid']})" in error for error in report.errors)


# ── content that cannot be used ──────────────────────────────────────────


@pytest.mark.parametrize(
    "change",
    [
        pytest.param({"total_findings": "many"}, id="wrong-type"),
        pytest.param({"run_id": ""}, id="no-run"),
        pytest.param({"is_complete": None}, id="completeness-empty"),
    ],
)
def test_a_record_that_cannot_be_read_is_a_problem(tmp_path: Path, change: dict[str, Any]) -> None:
    document = _document()
    record = _holder(document, "run record")
    _store(record, {**_content(record), **change})

    report = _verify(tmp_path, document)

    assert not report.overall_valid
    assert f"{PREFIX}a run record cannot be read (run record {record['uuid']})" in report.errors


def test_a_record_without_is_complete_is_not_filled_in(tmp_path: Path) -> None:
    """The model defaults to true, and the verifier must not make that claim for the record."""
    document = gap_report_to_oscal_ar(_report(), findings=_findings(RUN_A), collection_manifests=[_manifest(RUN_A)])
    record = _holder(document, "run record")
    content = _content(record)
    del content["is_complete"]
    _store(record, content)

    assert f"{PREFIX}a run record cannot be read (run record {record['uuid']})" in _verify(tmp_path, document).errors


def test_two_records_of_one_run_must_be_the_same(tmp_path: Path) -> None:
    document = _document()
    record = _holder(document, "run record")
    resources = document["assessment-results"]["back-matter"]["resources"]
    resources.append(copy.deepcopy(record))
    assert _verify(tmp_path, document).errors == []

    whole = {"is_complete": True, "incomplete_reason": None, "truncated": False, "truncated_by": []}
    _store(resources[-1], {**_content(record), **whole})
    assert any("two different records of one run" in error for error in _verify(tmp_path, document).errors)


def test_content_that_fails_its_digest_shows_nothing(tmp_path: Path) -> None:
    """The changed record says complete, and the verifier must not pass that on."""
    document = _document()
    record = _holder(document, "run record")
    changed = {**_content(record), "is_complete": True, "truncated": False, "incomplete_reason": None}
    record["base64"]["value"] = base64.b64encode(json.dumps(changed).encode("utf-8")).decode("ascii")

    report = _verify(tmp_path, document)

    assert not report.overall_valid
    assert report.collection_completeness is None


def test_a_problem_quotes_nothing_from_the_document(tmp_path: Path) -> None:
    """Callers print these lines to a terminal and return them from an API."""
    document = _document()
    finding = _holder(document, "finding")
    finding["uuid"] = "\x1b[2J[bold]/etc/passwd"
    _state_as(finding, "\x1b[2J[bold]")

    assert _verify(tmp_path, document).errors == [
        f"{PREFIX}the document states something unknown, the evidence shows incomplete (finding without a valid uuid)"
    ]


def test_remarks_can_always_be_encoded(tmp_path: Path) -> None:
    """JSON can hold half of a surrogate pair. An API that returned it would fail on its own answer."""
    document = _document(total_findings=2)
    finding = _holder(document, "finding")
    _store(finding, {**_content(finding), "id": chr(0xD800)})
    document["assessment-results"]["back-matter"]["resources"].append(copy.deepcopy(finding))

    check = _verify(tmp_path, document).collection_completeness

    assert check is not None
    assert "given more than once: ?" in check.remarks
    check.remarks.encode("utf-8")


def _positions(node: Any, path: tuple[Any, ...] = ()) -> Iterator[tuple[Any, ...]]:
    items = node.items() if isinstance(node, dict) else enumerate(node) if isinstance(node, list) else ()
    for key, child in items:
        yield (*path, key)
        yield from _positions(child, (*path, key))


@pytest.mark.parametrize("bad", BAD_VALUES, ids=lambda value: type(value).__name__)
def test_a_malformed_document_never_raises(tmp_path: Path, bad: Any) -> None:
    document = _document()
    for path in _positions(document):
        assert isinstance(_verify(tmp_path, _mutate(document, path, bad)), VerifyReport), path


@pytest.mark.parametrize("place", ["run record", "finding"])
@pytest.mark.parametrize("bad", BAD_VALUES, ids=lambda value: type(value).__name__)
def test_malformed_content_never_raises(tmp_path: Path, place: str, bad: Any) -> None:
    content = _content(_holder(_document(), place))
    for path in [(), *_positions(content)]:
        document = _document()
        _store(_holder(document, place), _mutate(content, path, bad) if path else bad)
        assert isinstance(_verify(tmp_path, document), VerifyReport), path


def test_deeply_nested_content_never_raises(tmp_path: Path) -> None:
    document = _document()
    record = _holder(document, "run record")
    payload = b"[" * 200_000
    record["base64"]["value"] = base64.b64encode(payload).decode("ascii")
    record["rlinks"][0]["hashes"][0]["value"] = digest_bytes(payload)
    _drop(record, "evidence-digest")

    assert not _verify(tmp_path, document).overall_valid


def _with_nested(value: Any) -> str:
    """Write the value out with nested JSON in the place of the text "nested"."""
    return json.dumps(value).replace('"nested"', nested_json())


def test_a_value_that_python_cannot_print_never_raises(tmp_path: Path) -> None:
    """Python reads nested JSON that some of its versions can no longer turn into text."""
    document = _document()
    digest = {"algorithm": "SHA-256", "value": "0" * 64}
    link = {"uuid": "u1", "title": "Linked", "rlinks": [{"href": "https://example.com/a", "hashes": [digest]}]}
    document["assessment-results"]["back-matter"]["resources"].append(link)
    for path in _positions(document):
        text = _with_nested(_mutate(document, path, "nested"))
        assert isinstance(_verify_text(tmp_path, text), VerifyReport), path


@pytest.mark.parametrize("place", ["run record", "finding"])
def test_content_that_python_cannot_print_never_raises(tmp_path: Path, place: str) -> None:
    content = _content(_holder(_document(), place))
    for path in _positions(content):
        document = _document()
        _store_text(_holder(document, place), _with_nested(_mutate(content, path, "nested")))
        assert isinstance(_verify(tmp_path, document), VerifyReport), path


# ── the digest that a property repeats ───────────────────────────────────


@pytest.mark.parametrize("value", [format_digest("0" * 64), "sha256:", "none", None, 7])
def test_a_digest_property_must_fit_the_content(tmp_path: Path, value: Any) -> None:
    document = _document()
    finding = _holder(document, "finding")
    digest = _prop(finding, "evidence-digest")
    assert digest is not None
    digest["value"] = value

    report = _verify(tmp_path, document)

    assert not report.overall_valid
    valid = {check.resource_uuid: check.valid for check in report.digest_checks}
    assert valid == {finding["uuid"]: False, _holder(document, "run record")["uuid"]: True}


def test_a_document_without_the_digest_property_has_the_standard_one(tmp_path: Path) -> None:
    document = _document()
    for resource in _resources(document).values():
        _drop(resource, "evidence-digest")

    assert _verify(tmp_path, document).overall_valid
