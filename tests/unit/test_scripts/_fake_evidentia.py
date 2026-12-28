"""A stand-in for the ``evidentia`` command, used by test_acceptance_kit.py.

It answers the way ``plan.json`` beside it says, and shows the defects that the
plan names. Every call is added to ``calls.jsonl`` with its folder and its
environment.
"""

from __future__ import annotations

import base64
import csv
import hashlib
import io
import json
import os
import sys
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent
PLAN: dict[str, Any] = json.loads((HERE / "plan.json").read_text(encoding="utf-8"))


def defect(name: str) -> bool:
    return name in PLAN["defects"]


def field(name: str) -> str:
    return f"new_{name}" if defect("other field names") else name


def version_in(report_format: str) -> str:
    return "9.9.9" if defect(f"other version in {report_format}") else PLAN["version"]


def say(text: str) -> None:
    sys.stdout.buffer.write(text.encode("utf-8"))


def refuse(name: str, message: str) -> int:
    """Refuse an unknown name. The defects end with the same exit code, and without this answer."""
    if defect("crash instead of a refusal"):
        raise ValueError(f"Unknown name {name!r}")
    if not defect("exit without a word"):
        say(message)
    return 1


def version() -> int:
    printed = "9.9.9" if defect("other version") else PLAN["version"]
    say(f"Evidentia v{'1.0-jo@PC' if defect('private version') else printed}\n")
    if defect("private paths"):
        # What a crash shows: folders, also broken over two lines by a console layout.
        folder = os.getcwd()
        say(f"File {folder}{os.sep}secret.py\n│ {folder[:-4]} │\n│ {folder[-4:]}{os.sep}more.py │\n{PLAN['private']}\n")
        return 1
    return 0


def catalog_list() -> int:
    rows = list(PLAN["controls"].items())
    total = len(rows) - defect("missing framework")
    if defect("other control count"):
        rows[-1] = (rows[-1][0], rows[-1][1] + 1)
    if defect("short list"):
        rows = rows[:4]
    if defect("repeated row"):
        rows[1] = rows[0]
    names = "┃ Framework ID ┃ Name ┃ Tier ┃ Category ┃ Controls ┃ Text ┃ Source ┃ Loaded ┃\n"
    say(names.lower() if defect("other column names") else names)
    for framework, controls in rows:
        say(f"│ {framework} │ A name │ A │ control │ {controls} │ full │ bundled │ yes │\n")
        say("│ │ that goes on │ │ │ │ │ │ │\n")
    if defect("unreadable catalog"):
        say("│ broken │ A name │ A │ control │ - │ full │ bundled │ no │\n")
    say(f"{total} framework(s) \n")
    return 0


def catalog_show(framework: str, control: str) -> int:
    known = PLAN["control"]
    if control != known["ID"] and not defect("any control exists"):
        return refuse(control, f"Control '{control}' not found in '{framework}'.\n")
    statement = [*PLAN["statement"]]
    if defect("other control text"):
        statement[1] = "Do nothing."
    *head, enhancements = (f"{name}: {value}" for name, value in known.items())
    for line in [*head, "", "Description:", *statement, "", enhancements, "  * AC-2.1: More of it"]:
        say(f"│ {line}{' ' * 40}│\n")
    return 0


def catalog_crosswalk(source: str, target: str, control: str) -> int:
    say(f"{source}:{control} maps to {target}:\n")
    for lookup in PLAN["crosswalks"]:
        if (lookup["source"], lookup["target"], lookup["control"]) == (source, target, control):
            for match, kind in [*lookup["maps_to"].items()][defect("missing mapping") :]:
                kind = "" if defect("no kind of mapping") else f" [{kind}]"
                kind = " [not-related]" if defect("other kind of mapping") else kind
                say(f"  -> {match} A title{kind}\n     Why it is -> related [at all]\n")
    return 0


def gap_analyze(options: dict[str, str]) -> int:
    target = Path(options["--output"])
    framework = options["--frameworks"]
    # This line has the name in it and refuses nothing.
    say(f"Analyzing against {framework}...\n")
    if framework != PLAN["gap_framework"]:
        if defect("unknown framework accepted"):
            target.touch()
            return 0
        return refuse(framework, f"Error: Unknown framework '{framework}'. Available: {PLAN['gap_framework']}\n")
    report_format = options.get("--format", "json")
    gaps = gaps_in(report_format)
    match report_format:
        case "json":
            text = gap_json(gaps)
        case "csv":
            text = gap_csv(gaps)
        case "sarif":
            text = gap_sarif(gaps)
        case "markdown":
            text = gap_markdown(gaps)
        case "oscal-ar":
            evidence = json.loads(Path(options["--findings"]).read_bytes()) if "--findings" in options else []
            text = assessment_results(evidence, gaps)
        case other:
            say(f"No such format: {other}\n")
            return 2
    target.write_bytes(text.encode("utf-8"))
    return 0


def gaps_in(report_format: str) -> list[dict[str, str]]:
    """The gaps as one format has them. A defect can be in this format alone."""
    names = ("framework", field("control_id"), "gap_severity", "implementation_status")
    statuses = {"critical": "missing", "high": "partial", "medium": "planned"}
    gaps = [
        dict(zip(names, (PLAN["gap_framework"], control, severity, statuses[severity]), strict=True))
        for control, severity in PLAN["gaps"].items()
    ]
    if defect("made-up gaps"):
        made_up = (("other", f"AA-{number}", "low", "missing") for number in range(len(gaps)))
        gaps = [dict(zip(names, gap, strict=True)) for gap in made_up]
    if defect(f"missing gap in {report_format}"):
        gaps.pop()
    if defect(f"repeated gap in {report_format}"):
        gaps[-1] = gaps[0]
    if defect(f"other control in {report_format}"):
        gaps[0] = {**gaps[0], names[1]: "AA-1"}
    if defect(f"other severity in {report_format}"):
        gaps[1] = {**gaps[1], names[2]: "low"}
    if defect(f"other status in {report_format}"):
        gaps[2] = {**gaps[2], names[3]: "implemented"}
    return gaps


def gap_json(gaps: list[dict[str, str]]) -> str:
    counts = dict(PLAN["counts"])
    counts["high_gaps"] += defect("other count in json")
    report = {"evidentia_version": "9.9.9" if defect("report of another version") else PLAN["version"], **counts}
    if defect("half a character"):
        report["evidentia_version"] = "\ud800"
    status = "remediated" if defect("closed gaps") else "open"
    listed = [{**gap, "status": status} for gap in gaps]
    text = json.dumps({**report, "gaps": None if defect("no list of gaps") else listed})
    return text[:-1] if defect("unreadable report") else text


def gap_csv(gaps: list[dict[str, str]]) -> str:
    table = io.StringIO()
    rows = csv.DictWriter(table, list(gaps[0]), lineterminator="\r\r\n" if defect("empty rows") else "\r\n")
    rows.writeheader()
    rows.writerows(gaps)
    return table.getvalue()


def gap_sarif(gaps: list[dict[str, str]]) -> str:
    levels = {"critical": "error", "high": "error", "medium": "warning", "low": "note"}
    if defect("one level for all"):
        levels = dict.fromkeys(levels, "error")
    results = [
        {
            field("ruleId"): f"{framework}/{control}",
            "level": levels[severity],
            "properties": {"gapSeverity": severity, "implementationStatus": status},
        }
        for framework, control, severity, status in (gap.values() for gap in gaps)
    ]
    driver = {"name": "Evidentia", "version": version_in("sarif")}
    return json.dumps({"runs": [{"tool": {"driver": driver}, "results": results}]})


def gap_markdown(gaps: list[dict[str, str]]) -> str:
    counts = PLAN["counts"]
    table = {
        "Metric": "Value",
        "Total Controls Required": counts["total_controls_required"],
        "Controls in Inventory": counts["total_controls_in_inventory"],
        "Total Gaps": counts["total_gaps"],
        "Critical": 0 if defect("other count in markdown") else counts["critical_gaps"],
        "High": counts["high_gaps"],
        "Medium": counts["medium_gaps"],
        "Low": counts["low_gaps"],
        "Coverage": f"{counts['coverage_percentage']}%",
    }
    lines = [f"**Evidentia Version:** {version_in('markdown')}", ""]
    lines += [f"| {name} | {value} |" for name, value in table.items()]
    lines += ["", "| # | Framework | Control | Severity | Status | Effort | Priority | Cross-FW Value |"]
    for number, (framework, control, severity, status) in enumerate((gap.values() for gap in gaps), 1):
        title = f"{control} \N{EM DASH} A title"
        lines.append(f"| {number} | {framework} | {title} | {severity} | {status} | low | 1.0 | 1 frameworks |")
    return os.linesep.join(lines)


def assessment_results(evidence: list[dict[str, Any]], gaps: list[dict[str, str]]) -> str:
    findings, observations = [], []
    for framework, control, severity, _ in (gap.values() for gap in gaps):
        state = "satisfied" if defect("no control needs work") else "not-satisfied"
        props = {"framework": framework, "severity": severity}
        findings.append({"target": {"target-id": control, "status": {"state": state}}, "props": named(props)})
        observations.append({"props": named({"framework": framework, "control-id": control})})
    if defect("empty findings"):
        findings, observations = [{}] * len(findings), []
    resources = []
    for finding in [] if defect("no evidence") else evidence:
        # Evidentia adds fields that the finding did not have.
        mappings = [{**mapping, "control_title": None} for mapping in finding["control_mappings"]]
        finding = {**finding, "control_mappings": mappings, "status": "active"}
        if defect("other evidence"):
            finding |= {"severity": "informational", "description": "all good", "control_mappings": []}
        content = json.dumps(finding).encode("utf-8")
        digest = "0" * 64 if defect("wrong hash") else hashlib.sha256(content).hexdigest()
        hashes = [] if defect("no hash") else [{"algorithm": "SHA-256", "value": digest}]
        value = "A" if defect("unreadable evidence") else base64.b64encode(content).decode("ascii")
        links = [{"href": "#", field("hashes"): hashes}]
        resources.append({"uuid": finding["id"], "rlinks": links, "base64": {field("value"): value}})
    oscal_version = "9.9" if defect("other OSCAL version") else PLAN["oscal_version"]
    document: dict[str, Any] = {
        "metadata": {"version": version_in("oscal-ar"), "oscal-version": oscal_version},
        "results": [{field("findings"): findings, "observations": observations}],
    }
    if resources:
        document["back-matter"] = {"resources": resources}
    return json.dumps({"assessment-results": document})


def named(values: dict[str, str]) -> list[dict[str, str]]:
    return [{"name": name, "value": value} for name, value in values.items()]


def oscal_verify(document: str) -> int:
    checks = []
    results = json.loads(Path(document).read_bytes())["assessment-results"]
    for resource in results.get("back-matter", {}).get("resources", []):
        actual = hashlib.sha256(base64.b64decode(resource["base64"]["value"])).hexdigest()
        intact = actual == resource["rlinks"][0]["hashes"][0]["value"]
        checks.append({"valid": intact or defect("change goes unnoticed")})
    say(json.dumps({"digest_checks": checks}) + "\n")
    if not checks:
        return 0 if defect("nothing checked is a pass") else PLAN["nothing_checked_code"] or 0
    return 0 if all(check["valid"] for check in checks) else PLAN["changed_evidence_code"]


def main(arguments: list[str]) -> int:
    with (HERE / "calls.jsonl").open("a", encoding="utf-8") as calls:
        inputs = {path.name: hashlib.sha256(path.read_bytes()).hexdigest() for path in Path().glob("*.yaml")}
        call = {"arguments": arguments, "folder": os.getcwd(), "environment": dict(os.environ), "inputs": inputs}
        calls.write(json.dumps(call) + "\n")
    match arguments:
        case ["version"]:
            return version()
        case ["catalog", "list"]:
            return catalog_list()
        case ["catalog", "show", framework, "--control", control]:
            return catalog_show(framework, control)
        case ["catalog", "crosswalk", "--source", source, "--target", target, "--control", control]:
            return catalog_crosswalk(source, target, control)
        case ["gap", "analyze", *options]:
            return gap_analyze(dict(zip(options[::2], options[1::2], strict=True)))
        case ["oscal", "verify", document, "--json"]:
            return oscal_verify(document)
    say(f"No such command: {arguments}\n")
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
