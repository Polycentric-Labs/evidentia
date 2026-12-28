"""A small stand-in for the ``evidentia`` command, packed into the wheels that the tests install.

It knows two frameworks and answers in a tenth of the time. test_scenarios.py runs the same
scenarios with the real command, so a difference between the two shows up there.

EVIDENTIA_TEST_COMMAND names another command (a JSON list) that takes over every call.
EVIDENTIA_TEST_FAULT breaks one subcommand, for example ``diff: no file``.
EVIDENTIA_TEST_CALLS is a file that receives the arguments of every call and two of its variables.
EVIDENTIA_TEST_FILLER is a number of rows that make a markdown diff longer.
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
from importlib.metadata import version
from pathlib import Path
from typing import Any

FRAMEWORKS = {
    "uk-cyber-essentials": {f"CE.{number}": f"Cyber Essentials {number}" for number in range(1, 6)},
    "au-essential-8": {f"E8.{number}": f"Essential Eight {number}" for number in range(1, 9)},
}
SEVERITIES = {"partially_implemented": "high", "planned": "medium", "not_implemented": "critical"}
RANKS = ["informational", "low", "medium", "high", "critical"]


def _analyze(options: argparse.Namespace) -> int:
    source = Path(options.inventory)
    if not source.is_file():
        print(f"Invalid value for '--inventory': File '{source}' does not exist.", file=sys.stderr)
        return 2
    try:
        inventory = json.loads(source.read_text(encoding="utf-8"))
    except ValueError as error:
        print(f"Error: cannot read the inventory {source}: {error}")
        return 1
    print(f"Loaded {len(inventory['controls'])} controls for {inventory['organization']}")
    frameworks = [name.strip() for name in (options.frameworks or _configured()).split(",") if name.strip()]
    if not frameworks or not set(frameworks) <= set(FRAMEWORKS):
        print(f"Error: no such framework: {frameworks}")
        return 1
    states = {control["id"]: control["status"] for control in inventory["controls"]}
    gaps = [
        {
            "framework": framework,
            "control_id": control,
            "control_title": title,
            "gap_severity": SEVERITIES[state],
            "status": "open",
        }
        for framework in frameworks
        for control, title in FRAMEWORKS[framework].items()
        if (state := states.get(control, "not_implemented")) in SEVERITIES
    ]
    report: dict[str, Any] = {
        "organization": inventory["organization"],
        "frameworks_analyzed": frameworks,
        "gaps": gaps,
        "inventory_source": options.inventory,
        "evidentia_version": version("evidentia"),
    }
    if options.format == "oscal-ar":
        report = {"assessment-results": {"metadata": {"title": "Gap analysis"}}}
    Path(options.output).write_text(json.dumps(report), encoding="utf-8")
    if options.sign_with_sigstore:
        Path(options.sigstore_bundle).write_text("{}", encoding="utf-8")
    return 0


def _configured() -> str:
    for folder in (Path.cwd(), *Path.cwd().parents):
        if (folder / "evidentia.yaml").is_file():
            return ",".join(json.loads((folder / "evidentia.yaml").read_text(encoding="utf-8"))["frameworks"])
    return ""


def _diff(options: argparse.Namespace) -> int:
    base, head = (json.loads(Path(path).read_text(encoding="utf-8")) for path in (options.base, options.head))
    before, after = ({(gap["framework"], gap["control_id"]): gap for gap in report["gaps"]} for report in (base, head))
    missing = [name for name in base["frameworks_analyzed"] if name not in head["frameworks_analyzed"]]
    old_release = tuple(int(part) for part in version("evidentia").split(".")[:2]) < (0, 14)
    entries = []
    for key in sorted({*before, *after}):
        old, new = before.get(key), after.get(key)
        if new is None and key[0] in missing and not old_release:
            continue
        ranks = [RANKS.index(gap["gap_severity"]) if gap else None for gap in (old, new)]
        status = (
            "opened"
            if old is None
            else "closed"
            if new is None
            else "unchanged"
            if ranks[0] == ranks[1]
            else "severity_increased"
            if ranks[1] > ranks[0]
            else "severity_decreased"
        )
        entries.append(
            {
                "framework": key[0],
                "control_id": key[1],
                "control_title": (new or old)["control_title"],
                "status": status,
                "base_severity": old and old["gap_severity"],
                "head_severity": new and new["gap_severity"],
            }
        )
    names = ("opened", "severity_increased", "severity_decreased", "closed", "unchanged")
    summary = {name: sum(entry["status"] == name for entry in entries) for name in names}
    worse = bool(summary["opened"] or summary["severity_increased"])
    result = {"summary": summary, "entries": entries, "frameworks_analyzed": head["frameworks_analyzed"]}
    if not old_release:
        result["frameworks_missing_from_head"] = missing
    text = json.dumps(result)
    if options.format == "markdown":
        rows = [f"| {name} | {count} |" for name, count in summary.items()]
        rows += ["| é |"] * int(os.environ.get("EVIDENTIA_TEST_FILLER", "0"))
        text = "\n".join(["# Evidentia gap diff", "", *rows])
    if options.output:
        Path(options.output).write_text(text, encoding="utf-8")
    else:
        print(text)
    if options.fail_on_regression and worse:
        print("Compliance regression detected")
        return 1 if old_release else 3
    return 4 if options.fail_on_regression and missing and not old_release else 0


def main() -> int:
    arguments = sys.argv[1:]
    if calls := os.environ.get("EVIDENTIA_TEST_CALLS"):
        with open(calls, "a", encoding="utf-8") as record:
            catalogs, libraries = (os.environ.get(name) for name in ("EVIDENTIA_CATALOG_DIR", "LD_LIBRARY_PATH"))
            call = {"arguments": arguments, "catalogs": catalogs, "libraries": libraries}
            record.write(json.dumps(call) + "\n")
    if command := os.environ.get("EVIDENTIA_TEST_COMMAND"):
        return subprocess.call([*json.loads(command), *arguments])
    parser = argparse.ArgumentParser(prog="evidentia", allow_abbrev=False)
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("version")
    gap = commands.add_parser("gap").add_subparsers(dest="action", required=True)
    analyze = gap.add_parser("analyze", allow_abbrev=False)
    for name in ("--inventory", "--output"):
        analyze.add_argument(name, required=True)
    for name in ("--frameworks", "--sigstore-bundle"):
        analyze.add_argument(name)
    analyze.add_argument("--format", choices=("json", "oscal-ar"))
    analyze.add_argument("--sign-with-sigstore", action="store_true")
    diff = gap.add_parser("diff", allow_abbrev=False)
    for name in ("--base", "--head"):
        diff.add_argument(name, required=True)
    diff.add_argument("--format", choices=("json", "markdown", "github"))
    diff.add_argument("--output")
    diff.add_argument("--fail-on-regression", action="store_true")
    options = parser.parse_args(arguments)
    if options.command == "version":
        print(f"Evidentia v{version('evidentia')}")
        return 0
    subcommand, _, fault = os.environ.get("EVIDENTIA_TEST_FAULT", "").partition(": ")
    if subcommand == options.action:
        print(f"RuntimeError: {fault}", file=sys.stderr)
        return 0 if fault == "no file" else 1
    return _analyze(options) if options.action == "analyze" else _diff(options)


if __name__ == "__main__":
    sys.exit(main())
