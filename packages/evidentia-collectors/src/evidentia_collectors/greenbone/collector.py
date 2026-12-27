"""Greenbone GMP report XML ingestion (v0.13 V13-05 second half).

Parses a Greenbone Community Edition (OpenVAS) GMP report export (the
``<report>`` XML document that the Greenbone web UI writes when you
download a scan report) into ``SecurityFinding`` records, a
``CollectionManifest``, and one scan-report ``EvidenceArtifact`` that
feeds ``evidentia conmon series``. No network access: the input is
always a local file or an already-in-memory XML string, matching the
design's "free and self-hostable, no network access in tests" framing
for this item (``docs/designs/cadence-assertion-layer-design.md``
section 2.6). This is the second of the two file-ingest collectors that
item describes; ``evidentia_collectors.nessus`` is the first and this
module deliberately mirrors its shape.

The GMP report document is either a wrapping ``<report id=... format_id=...
extension="xml">`` around an inner ``<report id=...>`` (the shape of a
download), or a bare inner ``<report>`` on its own; both are accepted.
``gvm-cli`` prints the whole ``<get_reports_response>`` instead. That is
refused, so the ``<report>`` has to be taken out of it first.

XML is parsed with ``defusedxml`` (via the shared
:mod:`evidentia_collectors._xml` loader) so external entities and entity
expansion (XXE / billion-laughs) are refused before any element is read;
input is capped at 50 MB, mirroring the Nessus and OCSF ingests' own cap.
Requires the optional ``scan`` extra:
``pip install 'evidentia-collectors[scan]'``.

Trust boundary: a Greenbone report is third-party input (the scanner, not
Evidentia, produced it). Every ``SecurityFinding`` this module emits gets
its ``id`` from :func:`evidentia_core.models.common.
deterministic_finding_id` via ``source_system`` + ``source_finding_id``;
the collector never sets ``id`` directly, so nothing in the XML can
forge a finding identity (see ``docs/collector-idempotency-audit.md``
section 4).
"""

from __future__ import annotations

import math
import xml.etree.ElementTree as ET
from collections import Counter
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from evidentia_core.audit import (
    CollectionContext,
    CollectionManifest,
    CoverageCount,
    EventAction,
    EventOutcome,
    get_logger,
    new_run_id,
)
from evidentia_core.conmon.series import (
    CADENCE_SLUG_METADATA_KEY,
    COLLECTION_COMPLETE_METADATA_KEY,
    TIMESTAMP_SOURCE_COLLECTION_TIME,
    TIMESTAMP_SOURCE_METADATA_KEY,
    TIMESTAMP_SOURCE_RECORD,
)
from evidentia_core.models.common import current_version, enum_value, utc_now
from evidentia_core.models.evidence import EvidenceArtifact, EvidenceType
from evidentia_core.models.finding import SecurityFinding

from evidentia_collectors._copies import entry_sha256, without_copies
from evidentia_collectors._paths import is_reserved_device_name
from evidentia_collectors._run_record import RunRecord
from evidentia_collectors._xml import parse_defused_xml
from evidentia_collectors.greenbone.mapping import (
    VULNERABILITY_SCAN_MAPPINGS,
    greenbone_severity_is_readable,
    greenbone_severity_to_severity,
)

__all__ = [
    "BLIND_SPOTS",
    "COLLECTOR_ID",
    "DEFAULT_CADENCE_SLUG",
    "GreenboneIngestError",
    "GreenboneResult",
    "ParsedReport",
    "collect_greenbone_file",
    "collect_greenbone_text",
    "parse_greenbone",
]

COLLECTOR_ID = "greenbone-file"

# The bundled cadence a scan-report artifact is assumed to satisfy when the
# caller doesn't name one. A real, registered cadence (evidentia_core.conmon
# .calendar.BUNDLED_CADENCES): FedRAMP ConMon monthly vulnerability scans.
DEFAULT_CADENCE_SLUG = "fedramp-conmon-scans"

# Mirrors the Nessus and OCSF ingests' 50 MB cap. A Greenbone report is
# untrusted third-party input; the cap bounds both memory use and
# defusedxml parse time before any element is read.
_MAX_INPUT_BYTES = 50 * 1024 * 1024

BLIND_SPOTS: list[dict[str, str]] = [
    {
        "id": "EVIDENTIA-GREENBONE-UNAUTHENTICATED-SCAN",
        "title": "Unauthenticated scans see less than credentialed ones",
        "description": (
            "A Greenbone scan run without host credentials relies on "
            "network-visible banners and responses; it cannot enumerate "
            "installed packages, local patch levels, or configuration "
            "files the way a credentialed (authenticated) scan can. The "
            "report carries no marker distinguishing which mode produced "
            "it. Operators should track scan-config authentication "
            "settings out of band."
        ),
    },
    {
        "id": "EVIDENTIA-GREENBONE-SCOPE-LIMITED-TO-TARGETS",
        "title": "Hosts outside the configured target list are absent",
        "description": (
            "The report contains exactly the hosts the scan's target list "
            "named. A host that exists on the network but was never in "
            "scope produces no <result> entries and is silently absent "
            "from both the findings and the coverage counts; this "
            "ingest cannot detect an under-scoped target list."
        ),
    },
    {
        "id": "EVIDENTIA-GREENBONE-QOD-BELOW-THRESHOLD-HIDDEN",
        "title": "Results below the report's QoD threshold are hidden",
        "description": (
            "Greenbone's Quality of Detection (QoD) score reflects how "
            "confident the detection method was in a positive match. A "
            "report generated with a QoD filter (for example, only "
            "results at 70% confidence or above) never includes results "
            "under that floor; this ingest sees only what the report "
            "already chose to include, not the full result set the scan "
            "engine produced. When the report counts what its filter left "
            "out, the manifest carries that number, not the results."
        ),
    },
    {
        "id": "EVIDENTIA-GREENBONE-FEED-AGE",
        "title": "NVT feed staleness is not in the export",
        "description": (
            "The GMP report XML does not carry the NVT feed's publish or "
            "sync date. A scan run against a months-stale feed looks "
            "identical, on the wire, to one run the day an NVT shipped; "
            "operators should verify feed currency in the scanner itself, "
            "not from this export."
        ),
    },
]


_log = get_logger("evidentia.collectors.greenbone")


class GreenboneIngestError(RuntimeError):
    """Raised when Greenbone ingestion cannot proceed.

    Common causes: malformed XML, a forbidden entity / external
    reference construct (XXE / entity-expansion refusal via
    ``defusedxml``), a root element other than ``report``, an oversized
    input (over the 50 MB cap), or an unreadable file.
    """


@dataclass(frozen=True)
class GreenboneResult:
    """One ``<result>``: a single NVT match against one host."""

    result_id: str
    host_ip: str
    hostname: str | None
    port: str
    nvt_oid: str
    nvt_name: str
    nvt_family: str
    cvss_base: float | None
    cvss_base_vector: str
    summary: str
    solution: str
    solution_type: str
    cve: list[str] = field(default_factory=list)
    threat: str = ""
    severity: float | None = None
    qod: int | None = None
    description: str = ""
    entry_sha256: str = ""


@dataclass(frozen=True)
class ParsedReport:
    """The result of parsing a Greenbone GMP report XML export.

    Deliberately decoupled from ``SecurityFinding`` construction so the
    XML-parsing step is unit-testable on its own (shape, timestamps,
    entity refusal) without touching the finding-mapping rules.

    The fields after ``results`` are what the report says about itself. They
    are ``None`` when it does not say.
    """

    task_name: str
    report_id: str
    scan_start: datetime | None
    scan_end: datetime | None
    results: list[GreenboneResult]
    scan_run_status: str | None = None
    has_results_section: bool = True
    page_start: int = 1
    page_size: int | None = None
    results_full: int | None = None
    results_filtered: int | None = None
    hosts_reported: int | None = None
    scan_errors: int = 0
    is_delta: bool = False
    filter_term: str = ""


def _parse_iso_timestamp(raw: str | None) -> datetime | None:
    """Parse a Greenbone ``<scan_start>``/``<scan_end>`` ISO-8601 timestamp.

    Returns ``None`` (never raises) when ``raw`` is empty/``None`` or
    doesn't parse as ISO-8601; the caller supplies the fallback. A naive
    (timezone-less) timestamp is assumed UTC; an explicit offset is
    converted to UTC.
    """
    if raw is None:
        return None
    text = raw.strip()
    if not text:
        return None
    try:
        parsed = datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=UTC)
    return parsed.astimezone(UTC)


def _child_text(element: ET.Element | None, tag: str) -> str:
    """Return the stripped text of ``element``'s first ``tag`` child, or ``""``."""
    if element is None:
        return ""
    child = element.find(tag)
    if child is None or child.text is None:
        return ""
    return child.text.strip()


def _whole_number(raw: str | None) -> int | None:
    """Return ``raw`` as an ``int``, or ``None`` when it is absent or no number."""
    try:
        return int(raw) if raw else None
    except ValueError:
        return None


def _score(raw: str) -> float | None:
    """Return a severity or base score, or ``None`` when it is absent or no number."""
    try:
        value = float(raw)
    except ValueError:
        return None
    return value if math.isfinite(value) else None


def _parse_nvt_tags(raw: str) -> dict[str, str]:
    """Parse an NVT ``<tags>`` string: pipe-separated ``key=value`` pairs.

    For example ``"cvss_base_vector=AV:N/AC:L|summary=...|solution=..."``.
    A segment with no ``=`` is skipped rather than raising: an
    unexpected tag shape from a third-party export shouldn't abort the
    whole ingest. Splits each segment on the FIRST ``=`` only, so a value
    that itself contains ``=`` (unlikely, but not impossible) survives
    intact.
    """
    if not raw:
        return {}
    tags: dict[str, str] = {}
    for segment in raw.split("|"):
        if "=" not in segment:
            continue
        key, _, value = segment.partition("=")
        key = key.strip()
        if key:
            tags[key] = value
    return tags


def parse_greenbone(xml_bytes: bytes) -> ParsedReport:
    """Parse Greenbone GMP report XML bytes into a :class:`ParsedReport`.

    Uses the shared :func:`evidentia_collectors._xml.parse_defused_xml`
    loader, so a DOCTYPE with an ``<!ENTITY`` declaration or an external
    (SYSTEM/PUBLIC) reference raises before any element is read,
    refusing XXE and entity-expansion (billion-laughs) payloads.

    Accepts either the wrapping ``<report id=... format_id=...
    extension="xml">`` around an inner ``<report id=...>``, or a bare
    inner ``<report>`` on its own (no wrapper). Raises
    :class:`GreenboneIngestError` on any parse failure, a refused
    construct, or a root element other than ``report``.
    """
    root = parse_defused_xml(xml_bytes, error_cls=GreenboneIngestError)

    if root.tag != "report":
        raise GreenboneIngestError(f"unsupported root element {root.tag!r}; expected 'report'")

    inner = root.find("report")
    if inner is None:
        inner = root  # bare inner-report form: no outer wrapper present

    report_id = inner.get("id") or root.get("id") or "unknown"

    task_el = inner.find("task")
    task_name = _child_text(task_el, "name")
    # An audit counts its results by compliance status instead of severity.
    count_el = inner.find("result_count")
    if count_el is None:
        count_el = inner.find("compliance_count")

    scan_start = _parse_iso_timestamp(_child_text(inner, "scan_start") or None)
    scan_end = _parse_iso_timestamp(_child_text(inner, "scan_end") or None)

    results: list[GreenboneResult] = []
    page_start = page_size = None
    results_el = inner.find("results")
    if results_el is not None:
        page_start, page_size = _whole_number(results_el.get("start")), _whole_number(results_el.get("max"))
        for result_el in results_el.findall("result"):
            host_el = result_el.find("host")
            host_ip = (host_el.text or "").strip() if host_el is not None and host_el.text else ""
            hostname: str | None = None
            if host_el is not None:
                hostname_el = host_el.find("hostname")
                if hostname_el is not None and hostname_el.text and hostname_el.text.strip():
                    hostname = hostname_el.text.strip()

            nvt_el = result_el.find("nvt")
            nvt_oid = (nvt_el.get("oid") or "") if nvt_el is not None else ""
            nvt_name = _child_text(nvt_el, "name")
            nvt_family = _child_text(nvt_el, "family")
            tags = _parse_nvt_tags(_child_text(nvt_el, "tags"))

            cve_list: list[str] = []
            if nvt_el is not None:
                refs_el = nvt_el.find("refs")
                if refs_el is not None:
                    cve_list = [
                        ref_el.get("id", "")
                        for ref_el in refs_el.findall("ref")
                        if (ref_el.get("type") or "").lower() == "cve" and ref_el.get("id")
                    ]

            results.append(
                GreenboneResult(
                    result_id=result_el.get("id") or "",
                    host_ip=host_ip,
                    hostname=hostname,
                    port=_child_text(result_el, "port"),
                    nvt_oid=nvt_oid,
                    nvt_name=nvt_name,
                    nvt_family=nvt_family,
                    cvss_base=_score(_child_text(nvt_el, "cvss_base")),
                    cvss_base_vector=tags.get("cvss_base_vector", ""),
                    summary=tags.get("summary", ""),
                    solution=tags.get("solution", ""),
                    solution_type=tags.get("solution_type", ""),
                    cve=cve_list,
                    threat=_child_text(result_el, "threat"),
                    severity=_score(_child_text(result_el, "severity")),
                    qod=_whole_number(_child_text(result_el.find("qod"), "value")),
                    description=_child_text(result_el, "description"),
                    # A result listed twice can have two ids.
                    entry_sha256=entry_sha256(result_el, without="id"),
                )
            )

    return ParsedReport(
        task_name=task_name,
        report_id=report_id,
        scan_start=scan_start,
        scan_end=scan_end,
        results=results,
        scan_run_status=_child_text(inner, "scan_run_status") or None,
        has_results_section=results_el is not None,
        page_start=page_start or 1,
        # max="-1" means that no page limit was applied.
        page_size=page_size if page_size is not None and page_size > 0 else None,
        results_full=_whole_number(_child_text(count_el, "full")),
        results_filtered=_whole_number(_child_text(count_el, "filtered")),
        hosts_reported=_whole_number(_child_text(inner.find("hosts"), "count")),
        scan_errors=_whole_number(_child_text(inner.find("errors"), "count")) or 0,
        is_delta=inner.find("delta") is not None,
        filter_term=_child_text(inner.find("filters"), "term"),
    )


def _note_gaps(record: RunRecord, parsed: ParsedReport) -> None:
    """Record what the report says is missing from it."""
    if parsed.scan_end is None:
        record.error("report has no <scan_end> timestamp")
    if parsed.scan_run_status not in (None, "Done"):
        # A stopped or interrupted scan gets an end time as well.
        record.error(f"the scan did not finish: the report gives its status as {parsed.scan_run_status!r}")
    if parsed.scan_errors > 0:
        record.error(f"the scanner reported {parsed.scan_errors} error(s): some checks did not run")
    if parsed.hosts_reported == 0 and not parsed.results:
        record.error("the report names no scanned host")
    if parsed.is_delta:
        record.error("the report compares two scans (a delta report), so it does not list one scan in full")

    if not parsed.has_results_section:
        record.error("the report has no <results> section: export it with details")
    else:
        _note_missing_results(record, parsed)

    if parsed.results_full is not None and parsed.results_filtered is not None:
        left_out = parsed.results_full - parsed.results_filtered
        if left_out > 0:
            record.warn(f"the report's own filter left out {left_out} of {parsed.results_full} results")

    unreadable = sum(not greenbone_severity_is_readable(r.severity, r.threat) for r in parsed.results)
    if unreadable:
        record.error(f"results: {unreadable} without a readable severity, recorded as informational")


def _note_missing_results(record: RunRecord, parsed: ParsedReport) -> None:
    """Compare the listed results with the page and the total the report states."""
    read, total, rows = len(parsed.results), parsed.results_filtered, parsed.page_size
    missing = parsed.page_start - 1 if total is None else total - read
    if missing > 0 and rows is not None:
        of_total = "" if total is None else f" of {total}"
        record.truncated("rows", f"results: read {read}{of_total}, stopped at rows={rows}, the source has more")
    elif missing > 0 and parsed.page_start > 1:
        record.truncated("first", f"results: started at first={parsed.page_start}, the source has more")
    elif total is None and rows is not None and read >= rows:
        record.error(f"results: read {read} at the page limit rows={rows}, and the report does not say how many exist")
    else:
        record.expect(total, read, "results")


def _ran_to_its_end(parsed: ParsedReport) -> bool:
    """Whether the report shows a finished scan, however little of it is listed.

    gvmd stores a scan that could not start as done, with an end time and one
    error, so an end time alone is not enough.
    """
    if parsed.scan_end is None or parsed.scan_run_status not in (None, "Done"):
        return False
    if parsed.results or parsed.hosts_reported:
        return True
    return parsed.hosts_reported is None and parsed.scan_errors <= 0


def _description_text(result: GreenboneResult) -> str:
    return result.summary or result.description or "(no description provided by the scan)"


def _build_finding(
    result: GreenboneResult,
    *,
    context: CollectionContext,
    collected_at: datetime,
    description_max_chars: int,
) -> SecurityFinding:
    """Map one :class:`GreenboneResult` to a :class:`SecurityFinding`.

    ``id`` is never set directly: ``source_system`` + ``source_finding_id``
    drive :func:`evidentia_core.models.common.deterministic_finding_id` via
    the model's own ``@model_validator``, so re-ingesting an unchanged
    report reproduces the same finding identities.
    """
    host_label = result.hostname or result.host_ip
    description_source = _description_text(result)
    raw_data: dict[str, Any] = {
        "family": result.nvt_family,
        "cvss_base": result.cvss_base,
        "cvss_base_vector": result.cvss_base_vector,
        "qod": result.qod,
        "cve": result.cve,
        "solution_type": result.solution_type,
        # The summary describes the check, this says what it found on the host.
        "result_description": result.description[:description_max_chars],
        "entry_sha256": result.entry_sha256,
    }
    if len(description_source) > description_max_chars:
        raw_data["description_full_length"] = len(description_source)
    if len(result.description) > description_max_chars:
        raw_data["result_description_full_length"] = len(result.description)
    return SecurityFinding(
        title=f"{result.nvt_name} on {host_label}:{result.port}",
        description=description_source[:description_max_chars],
        remediation=result.solution or None,
        severity=greenbone_severity_to_severity(result.severity, result.threat),
        source_system="greenbone",
        # The vhost name is part of the identity: two results that share
        # host_ip, NVT and port but differ by hostname are two findings
        # (v0.13.0 review, CWE-694).
        source_finding_id=(
            f"{context.source_system_id}:{result.host_ip}:{result.hostname or ''}:{result.nvt_oid}:{result.port}"
        ),
        resource_type="host",
        resource_id=result.host_ip,
        control_mappings=list(VULNERABILITY_SCAN_MAPPINGS),
        collection_context=context.model_copy(update={"collected_at": collected_at}),
        raw_data=raw_data,
        first_observed=collected_at,
        last_observed=collected_at,
    )


def _collect_from_bytes(
    raw: bytes,
    *,
    cadence_slug: str | None,
    description_max_chars: int,
) -> tuple[list[SecurityFinding], CollectionManifest, EvidenceArtifact]:
    """Shared body of :func:`collect_greenbone_file` / :func:`collect_greenbone_text`."""
    if len(raw) > _MAX_INPUT_BYTES:
        raise GreenboneIngestError(f"input exceeds the {_MAX_INPUT_BYTES}-byte cap ({len(raw)} bytes)")

    _log.info(
        action=EventAction.COLLECT_STARTED,
        message="Greenbone report ingest started",
        evidentia={"collector_id": COLLECTOR_ID, "input_bytes": len(raw)},
    )
    try:
        parsed = parse_greenbone(raw)
    except GreenboneIngestError as exc:
        _log.warning(
            action=EventAction.COLLECT_FAILED,
            outcome=EventOutcome.FAILURE,
            message="Greenbone report ingest failed",
            evidentia={"collector_id": COLLECTOR_ID, "error": type(exc).__name__},
        )
        raise
    run_id = new_run_id()
    now = utc_now()
    resolved_cadence_slug = cadence_slug or DEFAULT_CADENCE_SLUG

    context = CollectionContext(
        collector_id=COLLECTOR_ID,
        collector_version=current_version(),
        run_id=run_id,
        credential_identity="file",
        source_system_id=parsed.report_id,
    )

    # Report-level collected_at (unlike Nessus, which has a HOST_END per
    # host): scan_end when present, else scan_start, else now. The last
    # tier gets a manifest warning since the report carries no reliable
    # completion timestamp at all.
    record = RunRecord()
    timestamp_source = TIMESTAMP_SOURCE_RECORD
    if parsed.scan_end is not None:
        collected_at = parsed.scan_end
    elif parsed.scan_start is not None:
        collected_at = parsed.scan_start
        record.warn("report missing <scan_end>; used <scan_start> as a fallback timestamp")
    else:
        collected_at = now
        timestamp_source = TIMESTAMP_SOURCE_COLLECTION_TIME
        record.warn("report missing both <scan_end> and <scan_start>; used the collection time as a fallback")

    findings = without_copies(
        [
            _build_finding(
                result,
                context=context,
                collected_at=collected_at,
                description_max_chars=description_max_chars,
            )
            for result in parsed.results
        ],
        record,
        "results",
    )

    _note_gaps(record, parsed)
    shortened = sum(
        max(len(_description_text(result)), len(result.description)) > description_max_chars
        for result in parsed.results
    )
    if shortened:
        record.warn(f"results: {shortened} description(s) shortened to description_max_chars={description_max_chars}")

    hosts_with_results = len({result.host_ip for result in parsed.results if result.host_ip})
    hosts_scanned = max(parsed.hosts_reported or 0, hosts_with_results)
    coverage = [
        CoverageCount(
            resource_type="host",
            scanned=hosts_scanned,
            matched_filter=hosts_with_results,
            collected=hosts_with_results,
        )
    ]
    results_filtered = max(parsed.results_filtered or 0, len(parsed.results))
    results_full = max(parsed.results_full or 0, results_filtered)
    if parsed.has_results_section or results_full:
        coverage.append(
            CoverageCount(
                resource_type="result",
                scanned=results_full,
                matched_filter=results_filtered,
                collected=len(findings),
            )
        )

    manifest = CollectionManifest(
        run_id=run_id,
        collector_id=COLLECTOR_ID,
        collector_version=current_version(),
        collection_started_at=now,
        collection_finished_at=now,
        source_system_ids=[parsed.report_id],
        filters_applied={"report_filter": parsed.filter_term} if parsed.filter_term else {},
        coverage_counts=coverage,
        total_findings=len(findings),
        empty_categories=["results"] if parsed.has_results_section and not results_full else [],
        **record.manifest_fields(COLLECTOR_ID),
    )

    results_by_severity = dict(Counter(enum_value(finding.severity) for finding in findings))

    artifact = EvidenceArtifact(
        title=f"Greenbone scan report: {parsed.task_name or parsed.report_id}",
        description=(f"Greenbone vulnerability scan of {hosts_scanned} host(s), {len(findings)} finding(s)."),
        evidence_type=EvidenceType.TEST_RESULT,
        source_system="greenbone",
        collected_by=COLLECTOR_ID,
        collected_at=collected_at,
        content={
            "task_name": parsed.task_name,
            "report_id": parsed.report_id,
            "hosts_scanned": hosts_scanned,
            "results_by_severity": results_by_severity,
            "scan_start": (parsed.scan_start.isoformat() if parsed.scan_start else None),
            "scan_end": (parsed.scan_end.isoformat() if parsed.scan_end else None),
            "run_id": run_id,
            "is_complete": manifest.is_complete,
            "incomplete_reason": manifest.incomplete_reason,
        },
        content_format="json",
        metadata={
            CADENCE_SLUG_METADATA_KEY: resolved_cadence_slug,
            # Cadence provenance (v0.13.0 review H5): the series layer only
            # counts a finished scan whose timestamp came from the report. A
            # page limit or a check that timed out does not undo the scan;
            # the manifest reports those.
            TIMESTAMP_SOURCE_METADATA_KEY: timestamp_source,
            COLLECTION_COMPLETE_METADATA_KEY: _ran_to_its_end(parsed),
            "scanner": "greenbone",
            "report_id": parsed.report_id,
            "task_name": parsed.task_name,
            "run_id": run_id,
        },
        tags=["vulnerability-scan", "greenbone"],
        control_mappings=list(VULNERABILITY_SCAN_MAPPINGS),
    )
    artifact.compute_hash()
    _log.info(
        action=EventAction.COLLECT_COMPLETED,
        outcome=EventOutcome.SUCCESS,
        message="Greenbone report ingest completed",
        evidentia={
            "collector_id": COLLECTOR_ID,
            "run_id": run_id,
            "findings": len(findings),
            "is_complete": manifest.is_complete,
            "cadence_slug": resolved_cadence_slug,
        },
    )

    return findings, manifest, artifact


def collect_greenbone_file(
    path: str | Path,
    *,
    cadence_slug: str | None = None,
    description_max_chars: int = 4000,
) -> tuple[list[SecurityFinding], CollectionManifest, EvidenceArtifact]:
    """Read a Greenbone GMP report XML file and convert it.

    Returns ``(findings, manifest, artifact)``; see the module
    docstring. Raises :class:`GreenboneIngestError` on an unreadable
    file, an oversized file (over 50 MB), or any parse/mapping failure.
    """
    file_path = Path(path)
    if is_reserved_device_name(file_path):
        raise GreenboneIngestError(f"{file_path} names a reserved device, not a scan export")
    try:
        size = file_path.stat().st_size
    except OSError as exc:
        raise GreenboneIngestError(f"could not stat Greenbone report file {file_path}: {exc}") from exc
    if size > _MAX_INPUT_BYTES:
        raise GreenboneIngestError(f"{file_path} exceeds the {_MAX_INPUT_BYTES}-byte cap ({size} bytes)")
    try:
        raw = file_path.read_bytes()
    except OSError as exc:
        raise GreenboneIngestError(f"could not read Greenbone report file {file_path}: {exc}") from exc
    return _collect_from_bytes(
        raw,
        cadence_slug=cadence_slug,
        description_max_chars=description_max_chars,
    )


def collect_greenbone_text(
    xml_text: str,
    *,
    source_name: str,
    cadence_slug: str | None = None,
    description_max_chars: int = 4000,
) -> tuple[list[SecurityFinding], CollectionManifest, EvidenceArtifact]:
    """Convert an in-memory Greenbone GMP report XML string (e.g. an API request body).

    ``source_name`` is used only in the size-cap error message (there is
    no file path to report). Returns ``(findings, manifest, artifact)``;
    raises :class:`GreenboneIngestError` on an oversized payload or any
    parse/mapping failure.
    """
    try:
        raw = xml_text.encode("utf-8")
    except UnicodeEncodeError as exc:
        raise GreenboneIngestError(
            f"{source_name} is not valid UTF-8 text (unpaired surrogate at offset {exc.start})"
        ) from exc
    if len(raw) > _MAX_INPUT_BYTES:
        raise GreenboneIngestError(f"{source_name} exceeds the {_MAX_INPUT_BYTES}-byte cap ({len(raw)} bytes)")
    return _collect_from_bytes(
        raw,
        cadence_slug=cadence_slug,
        description_max_chars=description_max_chars,
    )
