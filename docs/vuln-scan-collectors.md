# Vulnerability-scan collectors

> *Status: Nessus and Greenbone both ship in v0.13 (V13-05, first and second
> half of the same item).*

File-ingest collectors for vulnerability-scanner exports. Unlike the
credentialed collectors (AWS, Okta, the SQL adapters, …), these read an
already-produced scan report: a file on disk or an in-memory XML string,
and never make an outbound network call. Per the
[cadence-assertion-layer design](designs/cadence-assertion-layer-design.md)
section 2.6, a file-import collector does not raise the README's
credentialed-collector count (see `scripts/check_doc_counts.py`'s
`_NON_COLLECTOR_INGEST`); it is an importer, not an evidence-collection
agent.

## Nessus (`collect nessus`)

Parses a Nessus v2 (`.nessus`) scan-export XML document, the file Nessus
Essentials, Nessus Professional, and Tenable.sc all write on export, into
one `SecurityFinding` per `(host, plugin, port, protocol)` `ReportItem`,
plus a `CollectionManifest` and one scan-report `EvidenceArtifact`.

### What the ingest reads

| Nessus v2 element | Read as |
|---|---|
| `<NessusClientData_v2>` | Required root element |
| `<Report name="...">` | Scan/report name (`CollectionContext.source_system_id`, `EvidenceArtifact.metadata.report_name`) |
| `<ReportHost name="...">` | One host |
| `<HostProperties><tag name="host-ip">` | The host's IP (`resource_id`, falls back to the `ReportHost` name) |
| `<HostProperties><tag name="HOST_START">` / `HOST_END">` | Scan start/end per host (ctime-style text, e.g. `"Tue Sep  1 10:22:31 2026"`); `HOST_END` is the finding's `collected_at` |
| `<ReportItem port protocol svc_name severity pluginID pluginName pluginFamily>` | One finding per item |
| `<synopsis>` + `<description>` | Joined into `SecurityFinding.description` |
| `<solution>` | `SecurityFinding.remediation` |
| `<risk_factor>`, `<cve>` (repeatable), `<cvss3_base_score>`, `<plugin_output>` (trimmed) | `raw_data` |

### Finding mapping

| `SecurityFinding` field | Value |
|---|---|
| `source_system` | `"nessus"` |
| `source_finding_id` | `f"{report_name}:{host_name}:{pluginID}:{port}/{protocol}"`: the model derives the deterministic `id` from `source_system` + this string (see [collector-idempotency-audit.md](collector-idempotency-audit.md) section 4); the collector never sets `id` directly |
| `title` | `f"{pluginName} on {host_name}:{port}/{protocol}"` |
| `severity` | From the numeric `severity` attribute: `0` informational, `1` low, `2` medium, `3` high, `4` critical (out-of-range values clamp to the nearest end, and a missing one reads as informational; the manifest counts both) |
| `raw_data` | `plugin_family`, `risk_factor`, `cve` (list), `cvss3_base_score`, `plugin_output`, `entry_sha256` (a hash of the whole item and of what its `<ReportHost>` says about the host, including what the ingest does not read); `plugin_output_full_length` when the output was trimmed |
| `compliance_status` | Left at its default (`unknown`): a vulnerability observation is not a pass/fail control check |
| `resource_type` / `resource_id` | `"host"` / the host's IP (or its `ReportHost` name when no `host-ip` tag is present) |
| `control_mappings` | `nist-800-53-rev5` `RA-5` (vulnerability scan output) + `SI-2` (flaw remediation input), both `subset-of` |
| `collection_context.collected_at`, `first_observed`, `last_observed` | The `HOST_END` in the item's own `<ReportHost>`; falls back to the collection time (with a manifest warning) when the tag is absent or unparseable |

### The evidence artifact + `conmon series`

Each ingest also builds one `EvidenceArtifact` (`evidence_type` test result,
`source_system="nessus"`, `metadata.cadence_slug` from `--cadence-slug` /
`cadence_slug` or the bundled default `fedramp-conmon-scans`) summarizing
the scan (hosts scanned, findings by severity, scan start/end, run id) and
carrying the same two control mappings. Persisting it is the caller's
choice: the CLI saves it by default (`--no-save-evidence` to skip); the
API's `save_evidence` body field defaults to `true`.

Once saved, `evidentia conmon series <slug> --evidence-store <dir>` reads
every artifact whose `metadata.cadence_slug` matches and asserts a dated
series against a window: see
[conmon-runbook.md](conmon-runbook.md#cadence-evidence-series) for the full
verdict vocabulary. A gap-free series is evidence of cadence and nothing
more.

### What makes a Nessus run incomplete

The reason is in the manifest and in the evidence artifact (`is_complete`,
`incomplete_reason`). The last column says whether the artifact still
counts as a scan in `conmon series`.

| The export shows | In the manifest | Counts as a scan |
|---|---|---|
| Some hosts without a readable `HOST_END` | An error with their number, and a warning with their names | Yes |
| No host with a readable `HOST_END` | The same | No |
| No host at all | An error | No |
| Items without a readable `severity` or `port`, or with a `severity` outside 0 to 4 | An error with their number; the findings are kept | Yes |

Two things leave the run complete and appear in `warnings`: the number of
plugin outputs trimmed to `plugin_output_max_chars`, and the number of items
that repeat another item of the export exactly. The findings and the counts by
severity hold such an item once. Two items that differ anywhere stay two
findings. When the difference was trimmed, or lies in a part that the finding
does not show or the ingest does not read, `entry_sha256` still tells them
apart.

An export can also hold two `<ReportHost>` elements with one name: two scans of
a host, or two machines that still have a default name. An item in the second
element repeats one in the first only when both elements say the same about the
host. If the scan time, an address or another property differs, both findings
stay. They share an `id`, and each has the `HOST_END` of its own element.

### Blind spots

```sh
python -c "from evidentia_collectors.nessus import BLIND_SPOTS; \
    import json; print(json.dumps(BLIND_SPOTS, indent=2))"
```

- **Unauthenticated scans see less than credentialed ones.** A scan run
  without host credentials relies on network-visible banners and
  responses; it cannot enumerate installed packages, local patch levels,
  or configuration files the way a credentialed scan can. The export
  carries no marker distinguishing which mode produced it.
- **Hosts outside the scan targets are absent.** The export contains
  exactly the hosts the scan policy targeted; an under-scoped target list
  is invisible to this ingest.
- **Plugin-feed age is not in the export.** Nessus v2 XML does not carry
  the plugin feed's publish or sync date; a scan against a stale feed
  looks identical, on the wire, to a scan against a current one.
- **A partial scan still produces a report.** A scan that times out or is
  manually stopped still exports whatever it collected before the
  interruption. The manifest's `is_complete` flag reflects only what
  *this* export shows, not whether the scan covered everything the policy
  intended.

### Security notes

- XML is parsed with `defusedxml` (`defusedxml.ElementTree.fromstring`),
  so a DOCTYPE with an `<!ENTITY` declaration or an external (SYSTEM /
  PUBLIC) reference is refused before any element is read; closing XXE
  and entity-expansion (billion-laughs) attacks from an untrusted export.
- Input is capped at 50 MB, mirroring the OCSF ingest's own cap
  (`evidentia_collectors.ocsf.collector`).
- The API endpoint takes no path and no URL; only inline XML text in the
  request body. The server never reads a client-named file; a Nessus
  export reaches the server the same way an OCSF inline-`content` payload
  does.
- Requires the optional `scan` extra:
  `pip install 'evidentia-collectors[scan]'`.

### CLI / API / console surfaces

- CLI: `evidentia collect nessus --file scan.nessus [--cadence-slug SLUG]
  [--evidence-store DIR] [--no-save-evidence]
  [--plugin-output-max-chars N] [--output FILE] [--allow-incomplete]`.
  With `--output` the manifest goes to `FILE.manifest.json`. When the manifest
  is incomplete, the command exits 4, or 0 with `--allow-incomplete`.
- API: `POST /api/collectors/nessus/collect`: body
  `{"content": "<xml text>", "cadence_slug"?, "save_evidence"?,
  "plugin_output_max_chars"?}`; returns
  `{"findings": [...], "manifest": {...}, "evidence": {"lineage_id", "saved", "collected_at"}}`.
- Console: the `/collect` page's "Nessus scan (.nessus XML)" tab; a
  textarea for the XML, an optional cadence-slug field, and a
  save-evidence toggle. The tab is not locked when the server has no token,
  because the scan file needs no credentials. The route behind it decides like
  every other one: with a token configured it asks for the token, and without
  one it answers only a caller on the server's own machine that has at least
  the role `editor` (see
  [who gets in](threat-model.md#serve-posture-who-gets-in-t3)).

## Greenbone (`collect greenbone`)

Parses a Greenbone Community Edition (OpenVAS) GMP report XML export (the
`<report>` document that the Greenbone web UI writes when you download a
scan report in the format XML) into one `SecurityFinding` per `<result>`
(host, NVT, port), plus a `CollectionManifest` and one scan-report
`EvidenceArtifact`.

`gvm-cli` prints the whole answer of the server instead. Its root is
`<get_reports_response>`, and the collector refuses a file with that root.
Take the report out of the saved answer first:

```sh
xmllint --xpath '/get_reports_response/report' answer.xml > report.xml
```

### What the ingest reads

The document is either a wrapping `<report id=... format_id=...
extension="xml">` around an inner `<report id=...>`, or a bare inner
`<report>` on its own. Both are accepted; the id, timestamps, task, and
results all come from the inner report.

| GMP report element | Read as |
|---|---|
| `<report>` (outer, optional) / `<report id=...>` (inner, required) | Wrapping document / the report itself; `id` comes from the inner element |
| `<task><name>` | Scan/task name (`EvidenceArtifact.metadata.task_name`) |
| `<scan_start>` / `<scan_end>` (ISO-8601) | Scan window; `scan_end` is every finding's `collected_at` |
| `<results><result id=...>` | One finding per result |
| `<host>` (text) / `<host><hostname>` | The host's IP (`resource_id`) / its optional hostname (used in the title when present) |
| `<port>` | The service, e.g. `22/tcp` or `general/tcp` |
| `<nvt oid=...><name>`, `<family>`, `<cvss_base>` | NVT identity, family, and base score |
| `<nvt><tags>` (pipe-separated `key=value`) | `cvss_base_vector`, `summary`, `solution`, `solution_type` |
| `<nvt><refs><ref type="cve" id="...">` (repeatable) | CVE list |
| `<threat>` (Log/Low/Medium/High/Critical), `<severity>` (float) | Severity; see the mapping table below |
| `<qod><value>` | Quality of Detection percentage |
| `<description>` | `raw_data.result_description`: what the check found on this host, such as an installed version and its path. Also the finding's description when the NVT `summary` tag is absent |
| `<scan_run_status>`, `<results start max>`, `<result_count>` (`<compliance_count>` in an audit), `<hosts><count>`, `<errors><count>` | What the report says about its own completeness; see [below](#what-makes-a-greenbone-run-incomplete) |
| `<filters><term>` | `CollectionManifest.filters_applied["report_filter"]` |

### Finding mapping

| `SecurityFinding` field | Value |
|---|---|
| `source_system` | `"greenbone"` |
| `source_finding_id` | `f"{report_id}:{host_ip}:{hostname}:{nvt_oid}:{port}"`, with nothing in place of `hostname` when the result names none. Two results for the same address, NVT and port are two findings if their host names differ. The model derives the deterministic `id` from `source_system` + this string (see [collector-idempotency-audit.md](collector-idempotency-audit.md) section 4); the collector never sets `id` directly |
| `title` | `f"{nvt name} on {host}:{port}"`, where `host` is the `<hostname>` when present, else the IP |
| `description` | The NVT `summary` tag when non-empty, else the result's `<description>`, trimmed to `description_max_chars` (default 4000) |
| `severity` | From the numeric `<severity>`: `9.0`+ critical, `7.0`+ high, `4.0`+ medium, above `0` low, `0` informational; falls back to `<threat>` when `<severity>` is absent or unparseable |
| `compliance_status` | Left at its default (`unknown`): a vulnerability observation is not a pass/fail control check |
| `resource_type` / `resource_id` | `"host"` / the host's IP |
| `control_mappings` | The same `nist-800-53-rev5` `RA-5` + `SI-2` `subset-of` mappings Nessus uses, reused directly rather than redefined |
| `raw_data` | `family`, `cvss_base`, `cvss_base_vector`, `qod`, `cve` (list), `solution_type`, `result_description` (the result's own `<description>`, trimmed in the same way), `entry_sha256` (a hash of the whole result except its id, including what the ingest does not read); `description_full_length` and `result_description_full_length` when the text was trimmed |
| `collection_context.collected_at`, `first_observed`, `last_observed` | The report's `<scan_end>` (report-level, shared by every finding); falls back to `<scan_start>`, then the collection time, with a manifest warning on either fallback |

### The evidence artifact + `conmon series`

Each ingest also builds one `EvidenceArtifact` (`evidence_type` test result,
`source_system="greenbone"`, `metadata.cadence_slug` from `--cadence-slug` /
`cadence_slug` or the bundled default `fedramp-conmon-scans`) summarizing
the report (hosts scanned, results by severity, scan start/end, run id) and
carrying the same two control mappings. Persisting it is the caller's
choice: the CLI saves it by default (`--no-save-evidence` to skip); the
API's `save_evidence` body field defaults to `true`. It reads into
`evidentia conmon series <slug>` exactly like the Nessus artifact does;
see [conmon-runbook.md](conmon-runbook.md#cadence-evidence-series).

### What makes a Greenbone run incomplete

A run is incomplete when the report itself shows that something is
missing. The reason is in the manifest and in the evidence artifact
(`is_complete`, `incomplete_reason`). The last column says whether the
artifact still counts as a scan in `conmon series`: a scan that ran to its
end counts, even when the report lists only part of it.

| The report shows | In the manifest | Counts as a scan |
|---|---|---|
| A `<scan_run_status>` other than `Done`, such as `Stopped` or `Interrupted` (gvmd writes an end time for these scans too) | An error that names the status | No |
| No `<scan_end>` | An error | No |
| No scanned host and no result | An error | No |
| One page of the results (the filter keywords `rows` and `first`) | `truncated`, with the keyword in `truncated_by` and the number of results read | Yes |
| Fewer results than its own count, without a page limit | An error with both numbers | Yes |
| No `<results>` section, because it was exported without details | An error | Yes |
| Errors of the scanner, such as checks that timed out | An error with their number | Yes, if the report has a host or a result |
| A comparison of two scans (a delta report) | An error | Yes |
| Results without a readable severity or threat level | An error with their number; the findings are recorded as informational | Yes |

Three things leave the run complete and appear in `warnings`: the number of
results that the report's own filter left out, the number of results with a
description trimmed to `description_max_chars`, and the number of results that
repeat another one exactly, whatever their ids. As for Nessus, the findings and
the counts by severity hold such a result once, and two results that differ in
anything but their ids stay two findings.

### Blind spots

```sh
python -c "from evidentia_collectors.greenbone import BLIND_SPOTS; \
    import json; print(json.dumps(BLIND_SPOTS, indent=2))"
```

- **Unauthenticated scans see less than credentialed ones.** Same caveat as
  Nessus: a scan run without host credentials cannot enumerate installed
  packages or local patch levels the way a credentialed scan can, and the
  report carries no marker distinguishing which mode produced it.
- **Hosts outside the target list are absent.** The report contains
  exactly the hosts the scan's target list named; an under-scoped target
  list is invisible to this ingest.
- **Results below the report's QoD threshold are hidden.** Greenbone's
  Quality of Detection score reflects detection confidence. A report
  generated with a QoD filter never includes results under that floor;
  this ingest sees only what the report already chose to include. When the
  report counts what its filter left out, the manifest carries the number.
- **NVT feed staleness is not in the export.** The GMP report XML does not
  carry the NVT feed's publish or sync date; a scan against a stale feed
  looks identical, on the wire, to one run the day an NVT shipped.

### Security notes

- XML is parsed with `defusedxml` (via the same shared loader Nessus uses,
  `evidentia_collectors._xml`), so a DOCTYPE with an `<!ENTITY` declaration
  or an external (SYSTEM / PUBLIC) reference is refused before any element
  is read, closing XXE and entity-expansion (billion-laughs) attacks from
  an untrusted export.
- Input is capped at 50 MB, mirroring the Nessus and OCSF ingests' own cap.
- The API endpoint takes no path and no URL: only inline XML text in the
  request body. The server never reads a client-named file.
- Requires the optional `scan` extra (the same extra Nessus uses):
  `pip install 'evidentia-collectors[scan]'`.

### CLI / API / console surfaces

- CLI: `evidentia collect greenbone --file report.xml [--cadence-slug SLUG]
  [--evidence-store DIR] [--no-save-evidence]
  [--description-max-chars N] [--output FILE] [--allow-incomplete]`. The
  manifest and the exit code work as they do for Nessus.
- API: `POST /api/collectors/greenbone/collect`, body
  `{"content": "<xml text>", "cadence_slug"?, "save_evidence"?,
  "description_max_chars"?}`; returns
  `{"findings": [...], "manifest": {...}, "evidence": {"lineage_id", "saved", "collected_at"}}`.
- Console: the `/collect` page's "Greenbone report (GMP XML)" tab: a
  textarea for the XML, an optional cadence-slug field, and a
  save-evidence toggle. Who may use it is decided as for the Nessus tab.

## Related documents

[conmon-runbook.md](conmon-runbook.md) (cadence evidence series),
[cadence-assertion-layer-design.md](designs/cadence-assertion-layer-design.md)
section 2.6 (the design this implements),
[collector-idempotency-audit.md](collector-idempotency-audit.md) section 4
(the deterministic-id contract),
[evidence-integrity.md](evidence-integrity.md),
[sql-collectors.md](sql-collectors.md) (the credentialed-collector
convention this ingest deliberately does not carry; no auth, no network).
