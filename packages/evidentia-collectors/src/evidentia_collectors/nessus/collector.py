"""Nessus v2 XML scan-export ingestion (v0.13 V13-05 first half).

Parses a Nessus v2 (``.nessus``) scan-export XML document, the file
Nessus Essentials / Professional / Tenable.sc write when you export a
scan, into ``SecurityFinding`` records, a ``CollectionManifest``, and
one scan-report ``EvidenceArtifact`` that feeds ``evidentia conmon
series``. No network access: the input is always a local file or an
already-in-memory XML string, matching the design's "free and
self-hostable, no network access in tests" framing for this item
(``docs/designs/cadence-assertion-layer-design.md`` section 2.6).

XML is parsed with ``defusedxml`` so external entities and entity
expansion (XXE / billion-laughs) are refused before any element is
read; input is capped at 50 MB, mirroring the OCSF ingest's own cap
(:mod:`evidentia_collectors.ocsf.collector`). Requires the optional
``scan`` extra: ``pip install 'evidentia-collectors[scan]'``.

Trust boundary: a Nessus export is third-party input (the scanner, not
Evidentia, produced it). Every ``SecurityFinding`` this module emits
gets its ``id`` from :func:`evidentia_core.models.common.
deterministic_finding_id` via ``source_system`` + ``source_finding_id``;
the collector never sets ``id`` directly, so nothing in the XML can
forge a finding identity (see ``docs/collector-idempotency-audit.md``
section 4).
"""

from __future__ import annotations

import re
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
from evidentia_core.oscal.digest import digest_json

from evidentia_collectors._copies import entry_sha256, without_copies
from evidentia_collectors._paths import is_reserved_device_name
from evidentia_collectors._run_record import RunRecord
from evidentia_collectors._xml import parse_defused_xml
from evidentia_collectors.nessus.mapping import (
    VULNERABILITY_SCAN_MAPPINGS,
    nessus_severity_to_severity,
)

__all__ = [
    "BLIND_SPOTS",
    "COLLECTOR_ID",
    "DEFAULT_CADENCE_SLUG",
    "NessusHost",
    "NessusIngestError",
    "NessusReportItem",
    "ParsedScan",
    "collect_nessus_file",
    "collect_nessus_text",
    "parse_nessus",
]

COLLECTOR_ID = "nessus-file"

# The bundled cadence a scan-report artifact is assumed to satisfy when the
# caller doesn't name one. A real, registered cadence (evidentia_core.conmon
# .calendar.BUNDLED_CADENCES). FedRAMP ConMon monthly vulnerability scans.
DEFAULT_CADENCE_SLUG = "fedramp-conmon-scans"

# Mirrors the OCSF ingest's 50 MB cap (evidentia_collectors.ocsf.collector).
# A Nessus export is untrusted third-party input; the cap bounds both memory
# use and defusedxml parse time before any element is read.
_MAX_INPUT_BYTES = 50 * 1024 * 1024

# Nessus writes HOST_START / HOST_END as ctime()-style strings, e.g.
# "Tue Sep  1 10:22:31 2026": note the double space before a single-digit
# day. Collapsing repeated whitespace before strptime handles that padding
# without a custom format string per day-of-month width.
_TIMESTAMP_FORMAT = "%a %b %d %H:%M:%S %Y"
_WHITESPACE_RE = re.compile(r"\s+")

# What an item can lack without losing its place in the findings, and what the
# finding shows instead.
_ITEM_PROBLEMS = {
    "severity": "without a readable severity, recorded as informational",
    "severity_range": "with a severity outside 0 to 4, recorded as the nearest level",
    "port": "without a readable port, recorded as port 0",
}

BLIND_SPOTS: list[dict[str, str]] = [
    {
        "id": "EVIDENTIA-NESSUS-UNAUTHENTICATED-SCAN",
        "title": "Unauthenticated scans see less than credentialed ones",
        "description": (
            "A Nessus scan run without host credentials relies on "
            "network-visible banners and responses; it cannot enumerate "
            "installed packages, local patch levels, or configuration "
            "files the way a credentialed (authenticated) scan can. The "
            "export carries no marker distinguishing which mode produced "
            "it: operators should track scan-policy configuration "
            "out of band."
        ),
    },
    {
        "id": "EVIDENTIA-NESSUS-SCOPE-LIMITED-TO-TARGETS",
        "title": "Hosts outside the configured scan targets are absent",
        "description": (
            "The export contains exactly the hosts the scan policy "
            "targeted. A host that exists on the network but was never "
            "in scope produces no ReportHost entry and is silently "
            "absent from both the findings and the coverage counts; "
            "this ingest cannot detect an under-scoped target list."
        ),
    },
    {
        "id": "EVIDENTIA-NESSUS-PLUGIN-FEED-AGE",
        "title": "Plugin-feed staleness is not in the export",
        "description": (
            "Nessus v2 XML does not carry the plugin feed's publish or "
            "sync date. A scan run against a months-stale plugin feed "
            "looks identical, on the wire, to one run the day a plugin "
            "shipped: operators should verify feed currency in the "
            "scanner itself, not from this export."
        ),
    },
    {
        "id": "EVIDENTIA-NESSUS-PARTIAL-SCAN-COMPLETES",
        "title": "A partial scan still produces a report",
        "description": (
            "A scan that times out, loses network connectivity mid-run, "
            "or is manually stopped still exports whatever ReportHost / "
            "ReportItem data it collected before the interruption. The "
            "manifest's is_complete flag reflects only what THIS export "
            "shows: hosts without a parseable HOST_END timestamp and items "
            "without a readable severity or port. It does not say whether "
            "the scan covered everything the policy intended."
        ),
    },
]


_log = get_logger("evidentia.collectors.nessus")


class NessusIngestError(RuntimeError):
    """Raised when Nessus ingestion cannot proceed.

    Common causes: malformed XML, a forbidden entity / external
    reference construct (XXE / entity-expansion refusal via
    ``defusedxml``), a root element other than
    ``NessusClientData_v2``, an oversized input (over the 50 MB cap),
    or an unreadable file.
    """


@dataclass(frozen=True)
class NessusHost:
    """One ``<ReportHost>``: its name, resolved IP, and scan timestamps.

    ``host_start`` / ``host_end`` are ``None`` when the ``HOST_START`` /
    ``HOST_END`` tag was absent or failed to parse (see
    :func:`_parse_nessus_timestamp`): the caller decides the fallback,
    keeping this parse step pure and independently testable.
    """

    name: str
    host_ip: str | None
    host_start: datetime | None
    host_end: datetime | None


@dataclass(frozen=True)
class NessusReportItem:
    """One ``<ReportItem>``: a single plugin result against one host.

    ``entry_sha256`` covers the item and what its ``<ReportHost>`` says about
    the host. ``host_end`` comes from there too, see :class:`NessusHost`.
    """

    host_name: str
    host_ip: str | None
    port: int
    protocol: str
    svc_name: str
    severity: int
    plugin_id: str
    plugin_name: str
    plugin_family: str
    synopsis: str
    description: str
    plugin_output: str
    risk_factor: str
    cve: list[str] = field(default_factory=list)
    cvss3_base_score: float | None = None
    solution: str = ""
    problems: tuple[str, ...] = ()
    entry_sha256: str = ""
    host_end: datetime | None = None


@dataclass(frozen=True)
class ParsedScan:
    """The result of parsing a Nessus v2 XML export.

    Deliberately decoupled from ``SecurityFinding`` construction so the
    XML-parsing step is unit-testable on its own (shape, timestamps,
    entity refusal) without touching the finding-mapping rules.
    """

    report_name: str
    hosts: list[NessusHost]
    items: list[NessusReportItem]
    earliest_host_start: datetime | None
    latest_host_end: datetime | None


def _parse_nessus_timestamp(raw: str | None) -> datetime | None:
    """Parse a Nessus ``HOST_START`` / ``HOST_END`` ctime-style string.

    Nessus writes these as ``time.ctime()``-style text, e.g.
    ``"Tue Sep  1 10:22:31 2026"`` (a double space pads a single-digit
    day). Collapsing repeated whitespace before ``strptime`` absorbs
    that padding. Returns ``None`` (never raises) when ``raw`` is
    empty/``None`` or doesn't match; the caller supplies the
    now/warning fallback.
    """
    if raw is None:
        return None
    collapsed = _WHITESPACE_RE.sub(" ", raw.strip())
    if not collapsed:
        return None
    try:
        parsed = datetime.strptime(collapsed, _TIMESTAMP_FORMAT)
    except ValueError:
        return None
    return parsed.replace(tzinfo=UTC)


def _child_text(element: ET.Element, tag: str) -> str:
    """Return the stripped text of ``element``'s first ``tag`` child, or ``""``."""
    child = element.find(tag)
    if child is None or child.text is None:
        return ""
    return child.text.strip()


def _int_attribute(element: ET.Element, name: str, problems: list[str]) -> int:
    """Return an attribute as a number, or 0 and a note in ``problems``."""
    try:
        return int(element.get(name) or "")
    except ValueError:
        problems.append(name)
        return 0


def parse_nessus(xml_bytes: bytes) -> ParsedScan:
    """Parse Nessus v2 XML bytes into a :class:`ParsedScan`.

    Uses ``defusedxml.ElementTree`` so a DOCTYPE with an ``<!ENTITY``
    declaration or an external (SYSTEM/PUBLIC) reference raises before
    any element is read: refusing XXE and entity-expansion (billion-
    laughs) payloads. Raises :class:`NessusIngestError` on any parse
    failure, a refused construct, or a root element other than
    ``NessusClientData_v2``.
    """
    root = parse_defused_xml(xml_bytes, error_cls=NessusIngestError)

    if root.tag != "NessusClientData_v2":
        raise NessusIngestError(f"unsupported root element {root.tag!r}; expected 'NessusClientData_v2'")

    hosts: list[NessusHost] = []
    items: list[NessusReportItem] = []
    report_name = "unknown"

    for report_el in root.findall("Report"):
        report_name = report_el.get("name") or report_name
        for host_el in report_el.findall("ReportHost"):
            host_name = host_el.get("name") or "unknown-host"
            tags: dict[str, str] = {}
            props_el = host_el.find("HostProperties")
            if props_el is not None:
                for tag_el in props_el.findall("tag"):
                    tag_name = tag_el.get("name")
                    if tag_name:
                        tags[tag_name] = (tag_el.text or "").strip()
            host_ip = tags.get("host-ip") or None
            host_start = _parse_nessus_timestamp(tags.get("HOST_START"))
            host_end = _parse_nessus_timestamp(tags.get("HOST_END"))
            hosts.append(
                NessusHost(
                    name=host_name,
                    host_ip=host_ip,
                    host_start=host_start,
                    host_end=host_end,
                )
            )
            # Two scans of a host, or two hosts with one name, have a block each. An item
            # repeats another only if the two blocks say the same about the host.
            block = [host_el.attrib, *(entry_sha256(child) for child in host_el if child.tag != "ReportItem")]

            for item_el in host_el.findall("ReportItem"):
                cve_list = [
                    cve_el.text.strip() for cve_el in item_el.findall("cve") if cve_el.text and cve_el.text.strip()
                ]
                cvss3_raw = _child_text(item_el, "cvss3_base_score")
                cvss3_score: float | None
                try:
                    cvss3_score = float(cvss3_raw) if cvss3_raw else None
                except ValueError:
                    cvss3_score = None
                problems: list[str] = []
                port = _int_attribute(item_el, "port", problems)
                severity = _int_attribute(item_el, "severity", problems)
                if not 0 <= severity <= 4:
                    problems.append("severity_range")

                items.append(
                    NessusReportItem(
                        host_name=host_name,
                        host_ip=host_ip,
                        port=port,
                        protocol=item_el.get("protocol") or "",
                        svc_name=item_el.get("svc_name") or "",
                        severity=severity,
                        plugin_id=item_el.get("pluginID") or "",
                        plugin_name=item_el.get("pluginName") or "",
                        plugin_family=item_el.get("pluginFamily") or "",
                        synopsis=_child_text(item_el, "synopsis"),
                        description=_child_text(item_el, "description"),
                        plugin_output=_child_text(item_el, "plugin_output"),
                        risk_factor=_child_text(item_el, "risk_factor"),
                        cve=cve_list,
                        cvss3_base_score=cvss3_score,
                        solution=_child_text(item_el, "solution"),
                        problems=tuple(problems),
                        entry_sha256=digest_json([block, entry_sha256(item_el)]),
                        host_end=host_end,
                    )
                )

    valid_starts = [h.host_start for h in hosts if h.host_start is not None]
    valid_ends = [h.host_end for h in hosts if h.host_end is not None]
    return ParsedScan(
        report_name=report_name,
        hosts=hosts,
        items=items,
        earliest_host_start=min(valid_starts) if valid_starts else None,
        latest_host_end=max(valid_ends) if valid_ends else None,
    )


def _build_finding(
    item: NessusReportItem,
    *,
    context: CollectionContext,
    collected_at: datetime,
    plugin_output_max_chars: int,
) -> SecurityFinding:
    """Map one :class:`NessusReportItem` to a :class:`SecurityFinding`.

    ``id`` is never set directly: ``source_system`` + ``source_finding_id``
    drive :func:`evidentia_core.models.common.deterministic_finding_id` via
    the model's own ``@model_validator``, so re-ingesting an unchanged
    export reproduces the same finding identities.
    """
    description_parts = [part for part in (item.synopsis, item.description) if part]
    description = "\n\n".join(description_parts) or "(no description provided by the plugin)"
    trimmed_output = item.plugin_output[:plugin_output_max_chars] if item.plugin_output else ""
    raw_data: dict[str, Any] = {
        "plugin_family": item.plugin_family,
        "risk_factor": item.risk_factor,
        "cve": item.cve,
        "cvss3_base_score": item.cvss3_base_score,
        "plugin_output": trimmed_output,
        "entry_sha256": item.entry_sha256,
    }
    if len(item.plugin_output) > plugin_output_max_chars:
        raw_data["plugin_output_full_length"] = len(item.plugin_output)
    return SecurityFinding(
        title=f"{item.plugin_name} on {item.host_name}:{item.port}/{item.protocol}",
        description=description,
        remediation=item.solution or None,
        severity=nessus_severity_to_severity(item.severity),
        source_system="nessus",
        source_finding_id=(f"{context.source_system_id}:{item.host_name}:{item.plugin_id}:{item.port}/{item.protocol}"),
        resource_type="host",
        resource_id=item.host_ip or item.host_name,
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
    plugin_output_max_chars: int,
) -> tuple[list[SecurityFinding], CollectionManifest, EvidenceArtifact]:
    """Shared body of :func:`collect_nessus_file` / :func:`collect_nessus_text`."""
    if len(raw) > _MAX_INPUT_BYTES:
        raise NessusIngestError(f"input exceeds the {_MAX_INPUT_BYTES}-byte cap ({len(raw)} bytes)")

    _log.info(
        action=EventAction.COLLECT_STARTED,
        message="Nessus export ingest started",
        evidentia={"collector_id": COLLECTOR_ID, "input_bytes": len(raw)},
    )
    try:
        parsed = parse_nessus(raw)
    except NessusIngestError as exc:
        _log.warning(
            action=EventAction.COLLECT_FAILED,
            outcome=EventOutcome.FAILURE,
            message="Nessus export ingest failed",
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
        source_system_id=parsed.report_name,
    )

    record = RunRecord()
    findings = without_copies(
        [
            _build_finding(
                item,
                context=context,
                collected_at=item.host_end or now,
                plugin_output_max_chars=plugin_output_max_chars,
            )
            for item in parsed.items
        ],
        record,
        "report items",
    )

    hosts_missing_end = [host.name for host in parsed.hosts if host.host_end is None]
    if hosts_missing_end:
        record.warn(
            "host(s) missing or unparseable HOST_END; used the collection "
            f"time as a fallback: {', '.join(hosts_missing_end)}"
        )
        record.error(f"{len(hosts_missing_end)} of {len(parsed.hosts)} host(s) had no parseable HOST_END timestamp")
    elif not parsed.hosts:
        # A zero-host export proves nothing ran against anything; it is
        # stored, but it must not satisfy a cadence interval.
        record.warn("report contains no hosts; recorded as an incomplete run")
        record.error("report contains no hosts")
    problem_counts = Counter(problem for item in parsed.items for problem in item.problems)
    for problem, text in _ITEM_PROBLEMS.items():
        if problem_counts[problem]:
            record.error(f"report items: {problem_counts[problem]} {text}")
    shortened = sum(len(item.plugin_output) > plugin_output_max_chars for item in parsed.items)
    if shortened:
        record.warn(
            f"report items: {shortened} plugin output(s) shortened to plugin_output_max_chars={plugin_output_max_chars}"
        )
    empty_categories = ["report_items"] if parsed.hosts and not parsed.items else []

    manifest = CollectionManifest(
        run_id=run_id,
        collector_id=COLLECTOR_ID,
        collector_version=current_version(),
        collection_started_at=now,
        collection_finished_at=now,
        source_system_ids=[parsed.report_name],
        filters_applied={},
        coverage_counts=[
            CoverageCount(
                resource_type="host",
                scanned=len(parsed.hosts),
                matched_filter=len(parsed.hosts),
                collected=len(parsed.hosts),
            ),
            CoverageCount(
                resource_type="report_item",
                scanned=len(parsed.items),
                matched_filter=len(parsed.items),
                collected=len(findings),
            ),
        ],
        total_findings=len(findings),
        empty_categories=empty_categories,
        **record.manifest_fields(COLLECTOR_ID),
    )

    items_by_severity = dict(Counter(enum_value(finding.severity) for finding in findings))
    artifact_collected_at = parsed.latest_host_end or now

    artifact = EvidenceArtifact(
        title=f"Nessus scan report: {parsed.report_name}",
        description=(f"Nessus vulnerability scan of {len(parsed.hosts)} host(s), {len(findings)} finding(s)."),
        evidence_type=EvidenceType.TEST_RESULT,
        source_system="nessus",
        collected_by=COLLECTOR_ID,
        collected_at=artifact_collected_at,
        content={
            "report_name": parsed.report_name,
            "hosts_scanned": len(parsed.hosts),
            "items_by_severity": items_by_severity,
            "scan_start": (parsed.earliest_host_start.isoformat() if parsed.earliest_host_start else None),
            "scan_end": (parsed.latest_host_end.isoformat() if parsed.latest_host_end else None),
            "run_id": run_id,
            "is_complete": manifest.is_complete,
            "incomplete_reason": manifest.incomplete_reason,
        },
        content_format="json",
        metadata={
            CADENCE_SLUG_METADATA_KEY: resolved_cadence_slug,
            # Cadence provenance (v0.13.0 review H5): the series layer only
            # counts an observation whose timestamp came from the export
            # and whose export shows a completed scan (at least one host
            # reached HOST_END). Partial host coverage is reported in the
            # manifest (is_complete, warnings) and does not void the scan.
            TIMESTAMP_SOURCE_METADATA_KEY: (
                TIMESTAMP_SOURCE_RECORD if parsed.latest_host_end is not None else TIMESTAMP_SOURCE_COLLECTION_TIME
            ),
            COLLECTION_COMPLETE_METADATA_KEY: parsed.latest_host_end is not None,
            "scanner": "nessus",
            "report_name": parsed.report_name,
            "run_id": run_id,
        },
        tags=["vulnerability-scan", "nessus"],
        control_mappings=list(VULNERABILITY_SCAN_MAPPINGS),
    )
    artifact.compute_hash()
    _log.info(
        action=EventAction.COLLECT_COMPLETED,
        outcome=EventOutcome.SUCCESS,
        message="Nessus export ingest completed",
        evidentia={
            "collector_id": COLLECTOR_ID,
            "run_id": run_id,
            "findings": len(findings),
            "is_complete": manifest.is_complete,
            "cadence_slug": resolved_cadence_slug,
        },
    )

    return findings, manifest, artifact


def collect_nessus_file(
    path: str | Path,
    *,
    cadence_slug: str | None = None,
    plugin_output_max_chars: int = 4000,
) -> tuple[list[SecurityFinding], CollectionManifest, EvidenceArtifact]:
    """Read a Nessus v2 ``.nessus`` XML file and convert it.

    Returns ``(findings, manifest, artifact)``: see the module
    docstring. Raises :class:`NessusIngestError` on an unreadable file,
    an oversized file (over 50 MB), or any parse/mapping failure.
    """
    file_path = Path(path)
    if is_reserved_device_name(file_path):
        raise NessusIngestError(f"{file_path} names a reserved device, not a scan export")
    try:
        size = file_path.stat().st_size
    except OSError as exc:
        raise NessusIngestError(f"could not stat Nessus file {file_path}: {exc}") from exc
    if size > _MAX_INPUT_BYTES:
        raise NessusIngestError(f"{file_path} exceeds the {_MAX_INPUT_BYTES}-byte cap ({size} bytes)")
    try:
        raw = file_path.read_bytes()
    except OSError as exc:
        raise NessusIngestError(f"could not read Nessus file {file_path}: {exc}") from exc
    return _collect_from_bytes(
        raw,
        cadence_slug=cadence_slug,
        plugin_output_max_chars=plugin_output_max_chars,
    )


def collect_nessus_text(
    xml_text: str,
    *,
    source_name: str,
    cadence_slug: str | None = None,
    plugin_output_max_chars: int = 4000,
) -> tuple[list[SecurityFinding], CollectionManifest, EvidenceArtifact]:
    """Convert an in-memory Nessus v2 XML string (e.g. an API request body).

    ``source_name`` is used only in the size-cap error message (there is
    no file path to report). Returns ``(findings, manifest, artifact)``;
    raises :class:`NessusIngestError` on an oversized payload or any
    parse/mapping failure.
    """
    try:
        raw = xml_text.encode("utf-8")
    except UnicodeEncodeError as exc:
        raise NessusIngestError(
            f"{source_name} is not valid UTF-8 text (unpaired surrogate at offset {exc.start})"
        ) from exc
    if len(raw) > _MAX_INPUT_BYTES:
        raise NessusIngestError(f"{source_name} exceeds the {_MAX_INPUT_BYTES}-byte cap ({len(raw)} bytes)")
    return _collect_from_bytes(
        raw,
        cadence_slug=cadence_slug,
        plugin_output_max_chars=plugin_output_max_chars,
    )
