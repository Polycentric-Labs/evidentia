"""Check what an Assessment Results document says about the completeness of its evidence.

The exporter states in properties whether the embedded evidence is everything
that the collection runs set out to read. No digest covers a property. The
statement follows from the embedded run records and findings, though, and
digests do cover those: :func:`check_completeness` applies the rule of
:mod:`evidentia_core.oscal.collection_runs` to them again and compares.

This cannot show that a run record was removed together with everything that
points to it. What is left then reads like a document that was exported without
the record, and only a signature tells the two apart.
"""

from __future__ import annotations

import base64
import json
import re
from collections import defaultdict
from dataclasses import dataclass, field
from typing import Any, Literal

from pydantic import ValidationError

from evidentia_core.audit.provenance import CollectionManifest
from evidentia_core.oscal.collection_runs import (
    COMPLETE,
    INCOMPLETE,
    NOT_RECORDED,
    CollectionRun,
    EmbeddedFinding,
    whole_result_completeness,
)
from evidentia_core.oscal.digest import digest_bytes

# ``ns`` of the properties that Evidentia writes. A later release writes the second one.
_NAMESPACES = ("https://evidentia.dev/oscal", "https://evidentiagrc.com/oscal")
_STATEMENT = "collection-completeness"
_RUN_NAME = "collection-run-id"

# The rule reads neither, and their models refuse what a later release may add to
# them. A record of that release can still be judged without them.
_NOT_READ = frozenset({"coverage_counts", "validation"})
_RECORD_KEYS = frozenset({"run_id", "collector_id", "collection_started_at"})
_VALUES = (COMPLETE, INCOMPLETE, NOT_RECORDED)

_PLACES_SHOWN = 3
_UUID = re.compile(r"[0-9a-fA-F]{8}(-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}")


@dataclass
class CompletenessCheck:
    """What the embedded evidence shows, and where the document says something else.

    ``value`` is ``complete``, ``incomplete`` or ``not-recorded``, and
    ``remarks`` gives the reason. Both are worked out from the run records and
    findings in the document. An empty ``problems`` means that the document
    states the same.
    """

    value: str
    remarks: str
    problems: list[str] = field(default_factory=list)

    @property
    def valid(self) -> bool:
        return not self.problems


@dataclass(frozen=True)
class _Resource:
    """A back-matter resource with the content it embeds."""

    kind: Literal["finding", "run record", "resource"]
    holder: dict[str, Any]
    content: dict[str, Any]
    run_id: str

    @property
    def place(self) -> str:
        return _place(self.kind, self.holder)

    @property
    def stored(self) -> Any:
        return self.holder["base64"]["value"]

    @property
    def digest(self) -> str:
        """Of the content, as the exporter counts findings by it."""
        return digest_bytes(base64.b64decode(self.stored))


class _Problems:
    """Collects problems and the places of each.

    The text has fixed words and valid uuids only, because callers print it to
    a terminal and return it from an API.
    """

    def __init__(self) -> None:
        self._places: defaultdict[str, list[str]] = defaultdict(list)

    def add(self, problem: str, place: str) -> None:
        self._places[problem].append(place)

    def lines(self) -> list[str]:
        lines = []
        for problem, places in self._places.items():
            more = f" and {len(places) - _PLACES_SHOWN} more" if len(places) > _PLACES_SHOWN else ""
            lines.append(f"{problem} ({', '.join(places[:_PLACES_SHOWN])}{more})")
        return lines


def check_completeness(ar_doc: Any) -> CompletenessCheck | None:
    """Work out from the embedded evidence whether it is complete, and compare the statements.

    Returns None for a document without collector evidence, unless it makes a
    statement about it anyway. The digests of the embedded content must have
    been checked before. Never raises on parsed JSON, whatever its shape.
    """
    body = ar_doc.get("assessment-results") if isinstance(ar_doc, dict) else None
    if not isinstance(body, dict):
        return None
    results = _objects(body.get("results"))
    back_matter = body.get("back-matter")
    resources = [_read(r) for r in _objects(back_matter.get("resources"))] if isinstance(back_matter, dict) else []
    findings = [resource for resource in resources if resource.kind == "finding"]
    records = [resource for resource in resources if resource.kind == "run record"]
    speaks = bool(records) or any(
        property_values(holder, name)
        for holder in [*results, *(resource.holder for resource in resources)]
        for name in (_STATEMENT, _RUN_NAME)
    )
    if not findings and not speaks:
        return None

    problems = _Problems()
    runs = _runs(records, findings, problems)
    unrecorded = sum(1 for finding in findings if finding.run_id not in runs)
    if findings or runs:
        value, remarks = whole_result_completeness(list(runs.values()), unrecorded)
    else:
        value, remarks = NOT_RECORDED, "Not recorded: this document embeds no collector evidence that can be read."
    # A document of a release that recorded nothing makes no claim to check.
    if speaks:
        _compare_results(results, value if findings or runs else None, problems)
        for resource in resources:
            _compare_resource(resource, runs, problems)
    return CompletenessCheck(value, remarks, problems.lines())


def property_values(holder: dict[str, Any], name: str) -> list[Any]:
    """Return the values of an Evidentia property. An exporter writes one at most."""
    return [
        prop.get("value")
        for prop in _objects(holder.get("props"))
        if prop.get("name") == name and prop.get("ns") in _NAMESPACES
    ]


def writable_text(value: Any) -> str:
    """Return a value from a document as text that a caller can write out again.

    JSON can hold half of a surrogate pair, and UTF-8 has no form for that. It
    can also be nested deeper than ``str`` goes, although Python could read it.
    """
    try:
        text = str(value)
    except RecursionError:
        return "(nested too deeply)"
    return text.encode("utf-8", "replace").decode("utf-8")


def _objects(value: Any) -> list[dict[str, Any]]:
    """Return the JSON objects of an array, and nothing for a value of another type."""
    return [item for item in value if isinstance(item, dict)] if isinstance(value, list) else []


def _read(resource: dict[str, Any]) -> _Resource:
    content = _embedded_json(resource)
    if isinstance(content, dict):
        context = content.get("collection_context")
        if isinstance(context, dict):
            return _Resource("finding", resource, content, writable_text(context.get("run_id") or ""))
        if content.keys() >= _RECORD_KEYS:
            return _Resource("run record", resource, content, writable_text(content["run_id"] or ""))
    return _Resource("resource", resource, {}, "")


def _embedded_json(resource: dict[str, Any]) -> Any:
    block = resource.get("base64")
    value = block.get("value") if isinstance(block, dict) else None
    if not isinstance(value, str):
        return None
    try:
        return json.loads(base64.b64decode(value, validate=True))
    except (ValueError, RecursionError):
        return None


def _runs(records: list[_Resource], findings: list[_Resource], problems: _Problems) -> dict[str, CollectionRun]:
    embedded: defaultdict[str, list[EmbeddedFinding]] = defaultdict(list)
    for finding in findings:
        embedded[finding.run_id].append(EmbeddedFinding(writable_text(finding.content.get("id")), finding.digest))
    runs: dict[str, CollectionRun] = {}
    stored: dict[str, Any] = {}
    for record in records:
        manifest = _manifest(record)
        if manifest is None:
            problems.add("a run record cannot be read", record.place)
        elif stored.setdefault(record.run_id, record.stored) != record.stored:
            problems.add("two different records of one run", record.place)
        else:
            runs[record.run_id] = CollectionRun(manifest, tuple(embedded[record.run_id]))
    return runs


def _manifest(record: _Resource) -> CollectionManifest | None:
    # The model defaults is_complete to true, and silence must not become that claim.
    if not record.run_id or "is_complete" not in record.content:
        return None
    known = CollectionManifest.model_fields.keys() - _NOT_READ
    try:
        return CollectionManifest.model_validate({k: v for k, v in record.content.items() if k in known})
    except ValidationError:
        return None


def _compare_results(results: list[dict[str, Any]], shown: str | None, problems: _Problems) -> None:
    # An exporter writes one result. If another tool added one, it need not make a statement.
    speaking = [result for result in results if property_values(result, _STATEMENT)]
    for result in speaking or results[:1] or [{}]:
        _compare_statement(result, shown, _place("result", result), problems)


def _compare_resource(resource: _Resource, runs: dict[str, CollectionRun], problems: _Problems) -> None:
    run = runs.get(resource.run_id)
    if resource.kind == "run record" and run is None:
        return  # Unreadable, which is a problem already.
    shown = None if resource.kind == "resource" else run.completeness if run else NOT_RECORDED
    _compare_statement(resource.holder, shown, resource.place, problems)

    names = property_values(resource.holder, _RUN_NAME)
    if run is None:
        if names:
            problems.add("the record of the named run is not in the document", resource.place)
    elif not names:
        problems.add("the run is not named, although its record is in the document", resource.place)
    elif any(name != run.stated_run_id for name in names):
        problems.add("the named run is not the one in the content", resource.place)


def _compare_statement(holder: dict[str, Any], shown: str | None, place: str, problems: _Problems) -> None:
    right = shown or "nothing"
    stated = [value if value in _VALUES else "something unknown" for value in property_values(holder, _STATEMENT)]
    for said in stated or ["nothing"]:
        if said != right:
            problems.add(f"the document states {said}, the evidence shows {right}", place)


def _place(kind: str, holder: dict[str, Any]) -> str:
    uuid = holder.get("uuid")
    return f"{kind} {uuid}" if isinstance(uuid, str) and _UUID.fullmatch(uuid) else f"{kind} without a valid uuid"
