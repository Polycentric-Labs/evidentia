#!/usr/bin/env python3
"""Print what a mutation run found, and fail when it tested nothing.

    uv run mutmut run
    uv run mutmut export-cicd-stats
    python scripts/check_mutation_run.py mutants/mutmut-cicd-stats.json

Surviving mutants are a result and no failure: ``mutmut run`` ends with exit code 0 then, and so does
this script. ``mutmut export-cicd-stats`` also ends with 0 when it has nothing to export, so a missing
file is a failure here. So are statistics in which no mutant was tested, no test noticed any mutant, or
some mutants were never checked.

Standard library only.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

# The names in the file that mutmut 3.10 exports, and what this script calls them.
TESTED = {
    "killed": "killed",
    "survived": "survived",
    "timeout": "timed out",
    "segfault": "crashed Python",
    "suspicious": "unclear result",
}
NOT_TESTED = {
    "skipped": "skipped",
    "no_tests": "no selected test reaches them",
    "check_was_interrupted_by_user": "interrupted",
}


class RunError(Exception):
    """The run does not show how well the tests notice mutants."""


def read_counts(path: Path) -> dict[str, int]:
    """The number of mutants for each result, and their ``total``."""
    try:
        counts = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        raise RunError(f"{path} is missing, so mutmut had no result to export") from None
    except ValueError as error:
        raise RunError(f"{path} is not JSON: {error}") from None
    if not isinstance(counts, dict):
        raise RunError(f"{path} holds no counts")
    for name in ("total", *TESTED, *NOT_TESTED):
        count = counts.get(name)
        if type(count) is not int or count < 0:
            raise RunError(f"{path} has no usable count for {name}: {count!r}")
    return counts


def results(counts: dict[str, int]) -> int:
    """How many mutants have a result. The file has no count of the others."""
    return sum(counts[name] for name in (*TESTED, *NOT_TESTED))


def check(counts: dict[str, int]) -> None:
    """Raise ``RunError`` when the counts do not come from a complete run that tested mutants."""
    if results(counts) > counts["total"]:
        raise RunError(f"The results add up to {results(counts)}, not to {counts['total']}")
    if not any(counts[name] for name in TESTED):
        raise RunError("mutmut tested no mutant")
    if results(counts) < counts["total"]:
        raise RunError(f"mutmut stopped early: {counts['total'] - results(counts)} mutants were not checked")
    if not counts["killed"]:
        raise RunError("No test noticed a mutant, so the tests probably did not load the mutated code")


def report(counts: dict[str, int]) -> str:
    rows = {"created": counts["total"]}
    rows |= {label: counts[name] for name, label in (TESTED | NOT_TESTED).items()}
    rows["not checked"] = counts["total"] - results(counts)
    width = max(map(len, rows)) + 1
    lines = ["Mutants", *(f"  {label + ':':<{width}} {count:>6}" for label, count in rows.items())]
    tested = sum(counts[name] for name in TESTED)
    if decided := counts["killed"] + counts["survived"]:
        score = 100 * counts["killed"] / decided
        lines.append(f"{tested} mutants were tested. Score: {score:.1f} percent (killed of killed and survived).")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Print what a mutation run found, and fail when it tested nothing.")
    parser.add_argument("statistics", type=Path, help="the file that mutmut export-cicd-stats wrote")
    args = parser.parse_args(argv)
    try:
        counts = read_counts(args.statistics)
        print(report(counts), flush=True)
        check(counts)
    except RunError as error:
        print(f"::error::{error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
