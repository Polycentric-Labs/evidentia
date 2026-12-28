#!/usr/bin/env python3
"""Pre-push / pre-tag gate: the "never-skip-a-version-reference" safeguard.

Evidentia v0.10.7 Phase E4. Reads the declarative manifest
``scripts/version_tracked_files.yaml`` (the SAME file
``scripts/bump_version.py`` drives its replacements from) and enforces these
invariants against the working tree / HEAD:

  1. COVERAGE: every ``tracked`` file actually holds the version its entry
     follows, where the entry's ``kind`` expects it. Catches a file that was
     supposed to be bumped but was skipped (e.g. the README container tag
     drifting to a stale ``v0.10.6`` while everything else moved to 0.10.7).
     A release date has to be the one in that version's changelog heading.

  2. NEVER-SKIP — grep EVERY git-tracked file for a project-version literal
     (``release_version.LITERAL_RE``, optionally ``v``-prefixed). Any file
     that contains such a literal yet is in NEITHER ``tracked`` NOR
     ``frozen`` is a HARD FAIL: a new version reference appeared that nobody
     classified, so the next bump would silently skip it.

  3. ANCHORS — for each ``anchors`` overlay entry, assert that every anchored
     line (a line in ``path`` containing the literal ``line_contains``
     substring) carries EXACTLY ONE in-family project-version literal and that
     the single literal EQUALS the version the entry follows. This re-arms a
     LIVE "current version" line that lives inside a file which is ``frozen``
     WHOLESALE (the frozen membership exempts the whole file from never-skip,
     so a drifted live line would otherwise go uncaught). Anchors are ALWAYS
     coverage-required, with misconfiguration guards (malformed entry, path
     matches no file, marker matches 0 lines, anchored line has 0 OR >1 version
     literals, anchor file unclassified). The >1 guard closes the multi-literal
     footgun where a second in-family token on the line (a historical project
     version or a third-party >=0.7 dependency version) would let the gate pass
     a stale live token while the bumper silently corrupts the second literal.

  4. FOLLOWS: every ``tracked`` and ``anchors`` entry declares which of the
     two versions it follows. The *current build* is the ``version`` field in
     ``packages/evidentia-core/pyproject.toml``. The *latest final release* is
     the newest final block in ``CHANGELOG.md``. They differ only while a
     release candidate is out, and then a reader's line stays at the latter.

  5. CHANGELOG: the newest release block is the current build, no earlier
     candidate keeps a block of its own, and every heading down to the latest
     final release has a version and a date that the release tools can read.

The per-``kind`` COVERAGE patterns are obtained from
``bump_version.replacements_for_kind`` (the regex half of each
(regex, replacement) pair matches the version it is searching for), so the
gate and the bumper can never use divergent patterns.

Exit codes:
    0: PASS (every check holds)
    1: FAIL (at least one check failed)
    2: usage / IO error

Usage:
    python scripts/check_version_consistency.py
    python scripts/check_version_consistency.py --json
"""

from __future__ import annotations

import argparse
import importlib.util
import json
import re
import sys
import tomllib
from pathlib import Path
from typing import Any

# The checks also load these scripts by path, which leaves scripts/ off the import path.
sys.path.insert(0, str(Path(__file__).resolve().parent))
import release_version

SCRIPTS_DIR = Path(__file__).resolve().parent
REPO_ROOT = SCRIPTS_DIR.parent
BUMP_VERSION_PATH = SCRIPTS_DIR / "bump_version.py"

# What counts as a project version in arbitrary text. release_version.py explains the range.
PROJECT_VERSION_RE = release_version.LITERAL_RE

# COVERAGE is hard-asserted only for kinds whose literal is ALWAYS present
# at the current version. The others are advisory:
#   - workspace_pins  : a file may legitimately carry no workspace pins
#                       (evidentia-core depends on no sibling), so
#                       check_sibling_pins_at_current reads the pins themselves.
#   - pip_extra_pin   : docker/requirements.in tracks the last *published*
#                       release (lags the in-prep bump by design); the
#                       Dockerfile carries no such literal at all.
_COVERAGE_REQUIRED_KINDS = {
    "python_version",
    "json_version",
    "npm_lock_version",
    "cff_version",
    "cff_date",
    "readme_container_tag",
}

# Frontend source globs guarded against a HARDCODED project-version literal.
# The ``packages/evidentia-ui`` tree is classified ``frozen`` wholesale (its
# migration-tag + dependency-version COMMENTS carry in-family literals), so the
# never-skip scan exempts it. But the UI must render the live version from the
# API (``v{health.version}``); a hardcoded ``vX.Y.Z`` in code/JSX is a staleness
# bug (it shipped once as a stale ``v0.7.6`` sidebar label). This guard strips
# comments first (so genuine ``vX.Y.Z``/``vX.Y.Z P...`` migration tags in
# comments pass) and excludes ``*.test.tsx`` (which mock API payloads).
_FRONTEND_VERSION_GUARD_GLOBS = (
    "packages/evidentia-ui/src/*.tsx",
    "packages/evidentia-ui/src/**/*.tsx",
)
_TS_BLOCK_COMMENT_RE = re.compile(r"/\*.*?\*/", re.DOTALL)
_TS_LINE_COMMENT_RE = re.compile(r"//[^\n]*")


def _strip_ts_comments(text: str) -> str:
    """Remove ``/* */`` and ``//`` comments from TS/TSX source."""
    return _TS_LINE_COMMENT_RE.sub("", _TS_BLOCK_COMMENT_RE.sub("", text))


def _load_bump_module() -> Any:
    """Import scripts/bump_version.py as a module (no __init__.py)."""
    spec = importlib.util.spec_from_file_location("bump_version_for_consistency", BUMP_VERSION_PATH)
    if spec is None or spec.loader is None:  # pragma: no cover - import guard
        sys.exit("Cannot import scripts/bump_version.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _followed(entry: dict[str, str], current: str, latest_final: str | None) -> tuple[str, str]:
    """Return the version a manifest entry must hold, and its name for a message."""
    if entry.get("follows") != "latest_final":
        return current, "the current build"
    if latest_final is None:
        raise ValueError(f"{entry['path']} follows the latest final release, which the caller has to name")
    return latest_final, "the latest final release"


def coverage_pattern(bump: Any, kind: str, expected: str) -> re.Pattern[str] | None:
    """Return the regex that matches the literal ``expected`` for ``kind``.

    ``expected`` is a version, or for ``cff_date`` a date. Reuses the first
    (regex, replacement) pair that the bumper has for expected->expected, so
    the gate and the bumper never diverge. Returns None when the kind produces
    no pattern (e.g. workspace_pins with an empty allowlist).
    """
    pairs = bump.replacements_for_kind(kind, expected, expected, packages=bump.workspace_packages(), bump_date=expected)
    if not pairs:
        return None
    pattern, replacement = pairs[0]
    # The bumper replaces any date, so only the text that it writes names the right one.
    return re.compile(re.escape(replacement) if kind == "cff_date" else pattern)


def check_coverage(
    bump: Any,
    manifest: dict[str, list[dict[str, str]]],
    current: str,
    latest_final: str | None = None,
    changelog_text: str = "",
) -> list[str]:
    """Verify every tracked file holds the version it follows, where expected.

    ``latest_final`` may be left out only when no entry follows it. The dates
    come from the headings in ``changelog_text``. Returns a list of
    human-readable failure strings (empty == pass).
    """
    failures: list[str] = []
    all_tracked = bump.tracked_files()
    for entry in manifest["tracked"]:
        spec = entry["path"]
        kind = entry["kind"]
        if kind not in _COVERAGE_REQUIRED_KINDS:
            continue
        version, label = _followed(entry, current, latest_final)
        expected = version
        if kind == "cff_date":
            date = release_version.block_date(changelog_text, version)
            if date is None:
                failures.append(
                    f"CHANGELOG.md has no heading ## [{version}] - YYYY-MM-DD, and {spec} has to hold the date in it"
                )
                continue
            expected, label = date, f"the date of {version} in CHANGELOG.md"
        pattern = coverage_pattern(bump, kind, expected)
        if pattern is None:
            continue
        matched_files = bump.expand_manifest_path(spec, all_tracked)
        if not matched_files:
            failures.append(
                f"tracked entry '{spec}' (kind={kind}) matched no git-tracked "
                f"file — fix the path/glob in scripts/version_tracked_files.yaml"
            )
            continue
        for p in matched_files:
            try:
                text = p.read_text(encoding="utf-8")
            except OSError as exc:
                failures.append(f"cannot read tracked file {p.as_posix()}: {exc}")
                continue
            if not pattern.search(text):
                failures.append(
                    f"stale tracked file {p.as_posix()} (kind={kind}): does not "
                    f"contain {expected}, {label}, where expected; correct it by "
                    f"hand (a bump never reruns at the same version)"
                )
    return failures


def check_never_skip(bump: Any, manifest: dict[str, list[dict[str, str]]]) -> list[str]:
    """Hard-fail any git-tracked file with a project-version literal that is
    in NEITHER tracked NOR frozen.

    Returns a list of failure strings (one per unclassified file).

    M-2 (DRY): the tracked∪frozen union is built by the shared
    ``bump.classified_paths`` helper (the SAME one the anchor overlay uses), so
    there is exactly ONE definition of "the classified set" across both tools —
    the bumper's ``apply_anchors`` and this gate can never compute it
    differently.
    """
    all_tracked = bump.tracked_files()
    classified = bump.classified_paths(manifest, all_tracked)

    failures: list[str] = []
    for p in all_tracked:
        posix = p.as_posix()
        if posix in classified:
            continue
        try:
            text = p.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError):
            # Binary / unreadable files cannot carry a text version literal.
            continue
        if PROJECT_VERSION_RE.search(text):
            failures.append(
                f"untracked version reference in {posix} — classify it in "
                f"scripts/version_tracked_files.yaml (tracked or frozen)"
            )
    return failures


def check_anchors(
    bump: Any, manifest: dict[str, list[dict[str, str]]], current: str, latest_final: str | None = None
) -> list[str]:
    """Assert every anchored line holds EXACTLY ONE literal, the version it follows.

    For each ``anchors`` entry, every line in ``path`` containing the literal
    ``line_contains`` substring is an "anchored line". The EXACTLY-ONE-live-
    literal contract requires that line to carry EXACTLY ONE in-family
    project-version literal (matched by :data:`PROJECT_VERSION_RE`) and that the
    single literal EQUAL the followed version (optionally ``v``-prefixed). A stale
    anchored line is a HARD FAIL — this is the safeguard the file's wholesale
    ``frozen`` membership defeats.

    Returns a list of human-readable failure strings (empty == pass). Covers the
    misconfiguration cases as failures too:
      * an anchor entry missing/mistyping ``path`` / ``line_contains`` (a clean
        appended failure, not a raw KeyError);
      * ``path`` matches no git-tracked file;
      * the anchor's file is in NEITHER ``tracked`` NOR ``frozen``;
      * ``line_contains`` matches 0 lines;
      * an anchored line carries NO project-version literal;
      * an anchored line carries MORE THAN ONE project-version literal
        (ambiguous anchor — closes the multi-literal footgun where a second
        in-family token on the line would let the gate pass a stale live token
        while the bumper silently corrupts the second literal).
    """
    anchors = manifest.get("anchors") or []
    if not anchors:
        return []
    failures: list[str] = []
    all_tracked = bump.tracked_files()
    classified = bump.classified_paths(manifest, all_tracked)

    for entry in anchors:
        # M-1: validate entry shape up front; a malformed entry becomes a clean
        # appended failure (the checker accumulates strings; it never exits).
        try:
            spec = bump._require_anchor_str(entry, "path")
            marker = bump._require_anchor_str(entry, "line_contains")
        except SystemExit as exc:
            failures.append(str(exc))
            continue
        expected, _ = _followed(entry, current, latest_final)
        matched_files = bump.expand_manifest_path(spec, all_tracked)
        if not matched_files:
            failures.append(
                f"anchor path '{spec}' matched no git-tracked file — fix the path in scripts/version_tracked_files.yaml"
            )
            continue
        for p in matched_files:
            posix = p.as_posix()
            if posix not in classified:
                failures.append(
                    f"anchor file {posix} is in NEITHER tracked NOR frozen — an "
                    f"anchor is a coverage overlay, not a substitute for "
                    f"never-skip classification; also classify it in "
                    f"scripts/version_tracked_files.yaml"
                )
                continue
            try:
                lines = p.read_text(encoding="utf-8").splitlines()
            except OSError as exc:
                failures.append(f"cannot read anchor file {posix}: {exc}")
                continue
            marked = [ln for ln in lines if marker in ln]
            if not marked:
                failures.append(
                    f"anchor marker '{marker}' matched 0 lines in {posix} — fix "
                    f"the line_contains substring in "
                    f"scripts/version_tracked_files.yaml"
                )
                continue
            for ln in marked:
                found_all = PROJECT_VERSION_RE.findall(ln)
                if len(found_all) == 0:
                    failures.append(
                        f"anchor line in {posix} containing '{marker}' carries "
                        f"no project-version literal — fix the anchor in "
                        f"scripts/version_tracked_files.yaml"
                    )
                    continue
                if len(found_all) > 1:
                    failures.append(
                        f"ambiguous anchor: line containing '{marker}' in "
                        f"{posix} has {len(found_all)} project-version literals; "
                        f"use a more specific line_contains so exactly ONE live "
                        f"version is anchored"
                    )
                    continue
                # The one literal MUST equal the followed version, not merely
                # be present somewhere on the line.
                prefix, version = found_all[0]
                found = prefix + version
                if version != expected:
                    failures.append(
                        f"anchor stale in {posix}: line containing '{marker}' "
                        f"shows {found} not {expected}; correct that line by hand"
                    )
    return failures


def check_follows(manifest: dict[str, list[dict[str, str]]]) -> list[str]:
    """Every ``tracked`` and ``anchors`` entry MUST say which version it follows.

    There is no default to fall back on. An entry that guessed wrong would send
    readers to a candidate, or leave a package behind the build.
    """
    failures: list[str] = []
    for section in ("tracked", "anchors"):
        for entry in manifest.get(section) or []:
            if entry.get("follows") not in ("current_build", "latest_final"):
                failures.append(
                    f"{section} entry {entry.get('path', '<no-path>')!r} does not say which "
                    f"version it follows; set 'follows' to 'current_build' or 'latest_final' "
                    f"in scripts/version_tracked_files.yaml"
                )
    return failures


def check_changelog_order(current: str, changelog_text: str) -> list[str]:
    """Assert that CHANGELOG.md and the build agree about the newest release.

    A version has one cumulative block. While candidates are out it carries the
    newest candidate's name, and the final release renames it. The convention is
    written down in docs/release-checklist.md.
    """
    build = release_version.parse(current)
    if not release_version.in_scan_range(build):
        return [
            f"LITERAL_RE in scripts/release_version.py does not cover {current}, so the "
            f"never-skip, anchor and frontend checks cannot see it; widen its range"
        ]
    failures = [
        f"CHANGELOG.md has the heading {heading!r}, which the release tools do not read as a "
        f"release, so its notes get lost; write it as ## [X.Y.Z] - YYYY-MM-DD, or "
        f"## [X.Y.ZrcN] - YYYY-MM-DD for a candidate"
        for heading in release_version.stray_headings(changelog_text)
    ]
    blocks = release_version.block_versions(changelog_text)
    if not blocks:
        return [*failures, "CHANGELOG.md has no release block (## [X.Y.Z] - YYYY-MM-DD)"]
    if blocks[0] != current:
        return [
            *failures,
            f"the newest release block in CHANGELOG.md is {blocks[0]}, not {current}, the "
            f"current build; the block of the current build comes first, directly after "
            f"## [Unreleased]",
        ]
    failures += [
        f"CHANGELOG.md still has a block for {version}; move its text into the block for "
        f"{current} and delete it, because a version has one cumulative block"
        for version in blocks[1:]
        if "rc" in version
    ]
    if build.is_prerelease and release_version.latest_final(changelog_text) > build:
        failures.append(
            f"{current} is a candidate for a version that is not newer than the latest "
            f"final release, {release_version.latest_final(changelog_text)}"
        )
    return failures


def check_decisions_documented(
    manifest: dict[str, list[dict[str, str]]],
) -> list[str]:
    """Every ``tracked`` / ``frozen`` / ``anchor`` entry MUST carry a non-empty
    ``desc``.

    The ``desc`` is the per-entry decision rationale — the "why" recorded
    alongside the machine-readable classification (see
    ``docs/version-decisions.md``). Requiring it means a classification can never
    be added to the manifest without being documented, so the bumper follows a
    recorded decision and never silently re-litigates one.
    """
    failures: list[str] = []
    for section in ("tracked", "frozen", "anchors"):
        for entry in manifest.get(section) or []:
            path = entry.get("path", "<no-path>")
            desc = entry.get("desc")
            if not isinstance(desc, str) or not desc.strip():
                failures.append(
                    f"undocumented {section} entry {path!r} — add a non-empty "
                    f"'desc' rationale in scripts/version_tracked_files.yaml "
                    f"(see docs/version-decisions.md)"
                )
    return failures


def check_frontend_no_hardcoded_version(bump: Any) -> list[str]:
    """Forbid a hardcoded project-version literal in frontend code / JSX.

    The ``packages/evidentia-ui`` tree is ``frozen`` wholesale (its migration-tag
    + dependency-version COMMENTS carry in-family literals), so never-skip
    exempts it. But the UI renders the live version dynamically from the API
    (``v{health.version}``); a hardcoded ``vX.Y.Z`` in code or JSX text is a
    staleness bug — it shipped once as a stale ``v0.7.6`` sidebar label. Strip
    comments first (so genuine ``vX.Y.Z P...`` migration tags in comments pass);
    exclude ``*.test.tsx`` (which mock API payloads carrying a version).

    Returns a list of human-readable failure strings (empty == pass).
    """
    failures: list[str] = []
    all_tracked = bump.tracked_files()
    seen: set[str] = set()
    for glob in _FRONTEND_VERSION_GUARD_GLOBS:
        for p in bump.expand_manifest_path(glob, all_tracked):
            posix = p.as_posix()
            if posix in seen or posix.endswith(".test.tsx"):
                continue
            seen.add(posix)
            try:
                text = p.read_text(encoding="utf-8")
            except (OSError, UnicodeDecodeError):
                continue
            m = PROJECT_VERSION_RE.search(_strip_ts_comments(text))
            if m is not None:
                failures.append(
                    f"hardcoded project-version literal {m.group(0)!r} in "
                    f"frontend file {posix} — the UI must render the version "
                    f"dynamically (e.g. health.version), never hardcode it"
                )
    return failures


def check_requires_python_in_sync(bump: Any) -> list[str]:
    """Assert the root + every ``packages/*/pyproject.toml`` declare an
    IDENTICAL ``requires-python`` string.

    The root cap (it follows litellm's own ceiling) is sufficient for
    uv workspace RESOLUTION alone (uv workspaces take the intersection of all
    members' ``requires-python``), but the 8 member packages still publish
    their own wheel metadata to PyPI — an open-ended member spec would tell a
    consumer on a newer Python "compatible" right up until the litellm wall at
    install-resolve time. Members are capped to match the root for honest
    published metadata (see root ``pyproject.toml`` for the full rationale).
    This check guards that cap against drift: any member whose
    ``requires-python`` diverges from the root's is a HARD FAIL naming the
    offending file(s), so the eventual cap-lift (root pyproject.toml's
    REMOVAL TRIGGER) is atomic across all 9 files rather than silently
    leaving a member behind.

    Returns a list of human-readable failure strings (empty == pass).
    """
    failures: list[str] = []
    root_path = REPO_ROOT / "pyproject.toml"
    try:
        root_data = tomllib.loads(root_path.read_text(encoding="utf-8"))
    except (OSError, tomllib.TOMLDecodeError) as exc:
        return [f"cannot read/parse root pyproject.toml: {exc}"]
    root_requires_python = root_data.get("project", {}).get("requires-python")
    if not isinstance(root_requires_python, str) or not root_requires_python:
        return ["root pyproject.toml is missing a [project] requires-python string"]

    all_tracked = bump.tracked_files()
    member_files = sorted(bump.expand_manifest_path("packages/*/pyproject.toml", all_tracked))
    if not member_files:
        failures.append("no packages/*/pyproject.toml files found — fix the glob or the workspace layout")
        return failures

    for p in member_files:
        posix = p.as_posix()
        try:
            data = tomllib.loads(p.read_text(encoding="utf-8"))
        except (OSError, tomllib.TOMLDecodeError) as exc:
            failures.append(f"cannot read/parse {posix}: {exc}")
            continue
        member_requires_python = data.get("project", {}).get("requires-python")
        if not isinstance(member_requires_python, str) or not member_requires_python:
            failures.append(f"{posix} is missing a [project] requires-python string")
            continue
        if member_requires_python != root_requires_python:
            failures.append(
                f"requires-python mismatch in {posix}: has "
                f"{member_requires_python!r}, root pyproject.toml has "
                f"{root_requires_python!r} — align it so the workspace cap "
                "stays honest in published wheel metadata"
            )
    return failures


def check_sibling_pins_at_current(bump: Any, current: str) -> list[str]:
    """Assert that every pin between the packages has the range of the current version.

    This is the distance-independent companion to
    ``bump_version.bump_pin_range``. That function builds its search regex from
    the version being bumped FROM, so it only ever matches a pin sitting in the
    immediately-preceding minor. The consequence is a one-way trap: a pin the
    sweep misses once falls two minors behind, stops matching on every
    subsequent bump, and is then invisible forever. Nothing re-derives it,
    because the bumper only knows how to look one step back.

    That is not hypothetical. The three ``evidentia[worm-*]`` extras were left
    at ``evidentia-core[worm-*]>=0.10.0,<0.11.0`` while the base dependency
    moved to ``>=0.11.2,<0.12.0``. The intersection of those two ranges is
    empty, so ``pip install "evidentia[worm-s3]"`` failed outright with
    ResolutionImpossible, and it shipped that way in v0.11.0 and v0.11.2
    because every gate in the battery was, like the bumper, looking only one
    minor back.

    So this check searches for no pattern. ``bump_version.wrong_sibling_pins``
    parses every requirement, and one that names a workspace package has to
    have exactly the range that a bump to the current version writes, however
    it is spelled and however far it has drifted. The check reads
    ``[project.dependencies]`` and every ``[project.optional-dependencies]``
    group across the root and all members.

    Returns a list of human-readable failure strings (empty == pass).
    """
    failures: list[str] = []
    siblings = bump.workspace_packages()
    if not siblings:
        return [
            "no [tool.uv.sources] workspace members found; cannot verify "
            "inter-package pins; fix the root pyproject.toml"
        ]

    version = release_version.parse(current)
    for p in bump.package_files(bump.tracked_files()):
        posix = p.as_posix()
        try:
            wrong = bump.wrong_sibling_pins((REPO_ROOT / p).read_text(encoding="utf-8"), siblings, version)
        except (OSError, tomllib.TOMLDecodeError) as exc:
            failures.append(f"cannot read/parse {posix}: {exc}")
            continue
        failures += [
            f"{posix} {pin}: a pin between the packages has to be {bump.pin_range(version)} while the "
            f"project is at {current}. Another range can make a release that nobody can install."
            for pin in wrong
        ]
    return failures


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--json", action="store_true", help="emit a machine-readable JSON report")
    args = parser.parse_args(argv)

    bump = _load_bump_module()
    manifest = bump.load_manifest()
    current = bump.detect_current_version()
    changelog_text = (REPO_ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
    try:
        latest_final = str(release_version.latest_final(changelog_text))
    except ValueError as exc:
        sys.exit(f"CHANGELOG.md: {exc}")

    coverage_failures = check_coverage(bump, manifest, current, latest_final, changelog_text)
    never_skip_failures = check_never_skip(bump, manifest)
    anchor_failures = check_anchors(bump, manifest, current, latest_final)
    follows_failures = check_follows(manifest)
    changelog_failures = check_changelog_order(current, changelog_text)
    decisions_failures = check_decisions_documented(manifest)
    frontend_failures = check_frontend_no_hardcoded_version(bump)
    requires_python_failures = check_requires_python_in_sync(bump)
    sibling_pin_failures = check_sibling_pins_at_current(bump, current)
    all_failures = (
        coverage_failures
        + never_skip_failures
        + anchor_failures
        + follows_failures
        + changelog_failures
        + decisions_failures
        + frontend_failures
        + requires_python_failures
        + sibling_pin_failures
    )

    if args.json:
        report = {
            "current_version": current,
            "latest_final": latest_final,
            "ok": not all_failures,
            "coverage_failures": coverage_failures,
            "never_skip_failures": never_skip_failures,
            "anchor_failures": anchor_failures,
            "follows_failures": follows_failures,
            "changelog_failures": changelog_failures,
            "decisions_failures": decisions_failures,
            "frontend_failures": frontend_failures,
            "requires_python_failures": requires_python_failures,
            "sibling_pin_failures": sibling_pin_failures,
        }
        print(json.dumps(report, indent=2))
        return 0 if not all_failures else 1

    print(f"check_version_consistency: current project version = {current}")
    print(f"  latest final release = {latest_final}")
    print(
        f"  manifest: {len(manifest['tracked'])} tracked entr(ies), "
        f"{len(manifest['frozen'])} frozen entr(ies), "
        f"{len(manifest.get('anchors') or [])} anchor entr(ies)"
    )

    if coverage_failures:
        print()
        print(f"COVERAGE FAILURES ({len(coverage_failures)}):")
        for f in coverage_failures:
            print(f"  - {f}")
    else:
        print("  coverage: PASS. Every tracked file holds the version, or the release date, that it follows.")

    if never_skip_failures:
        print()
        print(f"NEVER-SKIP FAILURES ({len(never_skip_failures)}):")
        for f in never_skip_failures:
            print(f"  - {f}")
    else:
        print("  never-skip: PASS — no unclassified project-version literal.")

    if anchor_failures:
        print()
        print(f"ANCHOR FAILURES ({len(anchor_failures)}):")
        for f in anchor_failures:
            print(f"  - {f}")
    else:
        print("  anchors: PASS — every anchored live-version line is current.")

    if follows_failures:
        print()
        print(f"FOLLOWS FAILURES ({len(follows_failures)}):")
        for f in follows_failures:
            print(f"  - {f}")
    else:
        print("  follows: PASS. Every tracked and anchored entry says which version it follows.")

    if changelog_failures:
        print()
        print(f"CHANGELOG FAILURES ({len(changelog_failures)}):")
        for f in changelog_failures:
            print(f"  - {f}")
    else:
        print("  changelog: PASS. The newest release block is the current build.")

    if decisions_failures:
        print()
        print(f"UNDOCUMENTED-DECISION FAILURES ({len(decisions_failures)}):")
        for f in decisions_failures:
            print(f"  - {f}")
    else:
        print("  decisions: PASS — every manifest entry carries a rationale.")

    if frontend_failures:
        print()
        print(f"FRONTEND-VERSION FAILURES ({len(frontend_failures)}):")
        for f in frontend_failures:
            print(f"  - {f}")
    else:
        print("  frontend: PASS — no hardcoded project-version literal in the UI.")

    if requires_python_failures:
        print()
        print(f"REQUIRES-PYTHON-IN-SYNC FAILURES ({len(requires_python_failures)}):")
        for f in requires_python_failures:
            print(f"  - {f}")
    else:
        print("  requires-python: PASS — root + all member packages agree.")

    if sibling_pin_failures:
        print()
        print(f"SIBLING-PIN FAILURES ({len(sibling_pin_failures)}):")
        for f in sibling_pin_failures:
            print(f"  - {f}")
    else:
        print("  sibling pins: PASS. Every pin between the packages has the range of the current version.")

    print()
    if all_failures:
        print(
            f"check_version_consistency: FAIL ({len(all_failures)} issue(s)). See scripts/version_tracked_files.yaml."
        )
        return 1
    print("check_version_consistency: PASS.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
