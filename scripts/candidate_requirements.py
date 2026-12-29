#!/usr/bin/env python3
"""Give the image of a final release the third-party packages that its last candidate had.

release.yml resolves the packages of the image on PyPI, and a package can move there between the
candidate and the final release. Four of 89 did for 0.14.0, within a day. A final release therefore
takes the list from the Release of its last candidate, in three steps:

    python scripts/candidate_requirements.py newest 1.0.0 --event push < releases
    python scripts/candidate_requirements.py constraints candidate.txt > docker/constraints.txt
    python scripts/candidate_requirements.py lock candidate.txt docker/requirements.txt

``newest`` reads one release per line: the tag, whether GitHub locks its files, and who published
it, with tabs between them. It prints the tag of the last candidate, or nothing when the image has
to be resolved anew: for a candidate, for a release without one, and for a preflight of a version
that is out. ``constraints`` prints the versions for pip-compile. ``lock`` compares the result with
the list of the candidate. It stops when the two do not name the same packages, and otherwise writes
the hashes of the candidate into the result, because a project can add a file to a version that is
on PyPI already.

Standard library only: release.yml runs it on the runner's own interpreter.
"""

from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path
from typing import NamedTuple

sys.path.insert(0, str(Path(__file__).resolve().parent))
import release_version

PUBLISHER = "github-actions[bot]"

# A pin of pip-compile: the line with the version, the lines with its hashes, and the comment.
_PIN = re.compile(
    r"^(?P<head>(?P<name>[A-Za-z0-9][A-Za-z0-9._-]*)(?:\[[A-Za-z0-9._, -]*\])?==(?P<version>[A-Za-z0-9.!+_-]+)[^\n]*\n)"
    r"(?P<hashes>(?:[ ]+--hash=sha256:[0-9a-f]{64}(?:[ ]\\)?(?:\n|\Z))*)",
    re.MULTILINE,
)


class Pin(NamedTuple):
    """One package of a compiled list. ``span`` is where its hashes stand in the text."""

    version: str
    hashes: str
    span: tuple[int, int]


def newest_candidate(version: str, releases: str, event: str) -> str | None:
    """The tag of the last candidate for ``version``, or None when there is no list to take over."""
    release = release_version.parse(version)
    published = {}
    for line in releases.splitlines():
        tag, locked, author = line.split("\t")
        published[tag] = locked == "true" and author == PUBLISHER
    if not published:
        raise ValueError("GitHub listed no release")
    if release.tag in published:
        if event == "push":
            raise ValueError(f"{release.tag} is out already, and a second run would replace its image")
        return None
    if release.is_prerelease:
        return None
    candidates = []
    for tag in published:
        try:
            other = release_version.parse(tag.removeprefix("v"))
        except ValueError:
            continue  # the two hot fixes of 2026, and any tag that is not a version
        if other.is_prerelease and other.release == release and other.tag == tag:
            candidates.append(other)
    if not candidates:
        return None
    newest = max(candidates).tag
    if not published[newest]:
        raise ValueError(f"the Release of {newest} is not locked, or release.yml did not publish it")
    return newest


def read_pins(text: str) -> tuple[dict[str, Pin], dict[str, Pin]]:
    """The packages of a compiled list by normalized name: those of Evidentia, and all others."""
    ours: dict[str, Pin] = {}
    others: dict[str, Pin] = {}
    for found in _PIN.finditer(text):
        name = re.sub(r"[-_.]+", "-", found["name"]).lower()
        if not found["hashes"]:
            raise ValueError(f"{name} has no hash")
        if found["hashes"].rstrip().endswith("\\"):
            raise ValueError(f"the hashes of {name} are cut off")
        if name in ours or name in others:
            raise ValueError(f"{name} is in the list twice")
        group = ours if name == "evidentia" or name.startswith("evidentia-") else others
        group[name] = Pin(found["version"], found["hashes"], found.span("hashes"))
    if not ours or not others:
        raise ValueError("this is not the package list of an image")
    return ours, others


def constraints(candidate: str) -> str:
    """The third-party versions of the candidate, one per line. A constraint may carry no extras."""
    return "".join(f"{name}=={pin.version}\n" for name, pin in read_pins(candidate)[1].items())


def lock(candidate: str, compiled: str) -> str:
    """``compiled`` with the hashes of the candidate for every third-party package."""
    (our_before, before), (our_now, now) = read_pins(candidate), read_pins(compiled)
    # The versions of our own packages differ by design. Their names do not, and another package
    # called evidentia-something must not get in through this exception.
    old = {name: pin.version for name, pin in before.items()} | dict.fromkeys(our_before, "there")
    new = {name: pin.version for name, pin in now.items()} | dict.fromkeys(our_now, "there")
    changed = [
        f"{name}: {old.get(name, 'not there')} in the candidate, {new.get(name, 'not there')} now"
        for name in sorted(old.keys() | new.keys())
        if old.get(name) != new.get(name)
    ]
    if changed:
        raise ValueError(
            "the image would not get the packages of the candidate, so publish another candidate first: "
            + "; ".join(changed)
        )
    parts, end = [], 0
    for name, pin in now.items():
        # Nothing but the hashes comes from the file of the candidate.
        parts += [compiled[end : pin.span[0]], before[name].hashes]
        end = pin.span[1]
    return "".join([*parts, compiled[end:]])


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Take over the image packages of the last candidate.")
    commands = parser.add_subparsers(dest="command", required=True)
    newest = commands.add_parser("newest", help="print the tag of the last candidate; the releases come from stdin")
    newest.add_argument("version", help="the version that is being released, for example 1.0.0")
    newest.add_argument("--event", required=True, help="what started the workflow; only a push publishes")
    versions = commands.add_parser("constraints", help="print the versions of a candidate for pip-compile")
    versions.add_argument("candidate", type=Path)
    locked = commands.add_parser("lock", help="write the hashes of a candidate into a compiled list")
    locked.add_argument("candidate", type=Path)
    locked.add_argument("compiled", type=Path)
    args = parser.parse_args(argv)
    try:
        if args.command == "newest":
            print(newest_candidate(args.version, sys.stdin.read(), args.event) or "")
            return 0
        candidate = args.candidate.read_text(encoding="utf-8")
        if args.command == "constraints":
            print(constraints(candidate), end="")
            return 0
        text = lock(candidate, args.compiled.read_text(encoding="utf-8"))
    except ValueError as error:
        print(f"::error::{error}", file=sys.stderr)
        return 1
    # pip-compile runs as root in a container, so its file is not ours to write. The folder is.
    fresh = args.compiled.with_name(args.compiled.name + ".new")
    fresh.write_text(text, encoding="utf-8", newline="\n")
    fresh.replace(args.compiled)
    print(f"{len(read_pins(text)[1])} third-party packages are those of the candidate")
    return 0


if __name__ == "__main__":
    sys.exit(main())
