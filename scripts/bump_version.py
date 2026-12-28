#!/usr/bin/env python3
"""Move the Evidentia version across the monorepo: every file of a release, or none of them.

    python scripts/bump_version.py --to 1.2.0rc1          a release candidate
    python scripts/bump_version.py --to 1.2.0             the final release
    python scripts/bump_version.py --to 1.2.0 --dry-run   only list what would change

A bump to a release candidate moves whatever follows the current build: the packages and the pins
between them, uv.lock, the console's package.json, package-lock.json and openapi.json, and the
changelog. A bump to a final release also moves every line that names the release a reader should
install, writes the README's release list and turns the headings in docs/ROADMAP.md. Both renew the
wiki mirrors of the files they change. docs/release-checklist.md describes the whole path.

``scripts/version_tracked_files.yaml`` lists the files and says which of the two versions each one
follows. ``check_version_consistency.py`` reads the same list, so the two cannot drift apart. The
``kind`` of a ``tracked`` entry selects its replacement:

  - python_version       version = "X.Y.Z"            (pyproject.toml)
  - json_version         "version": "X.Y.Z"           (package.json, openapi.json)
  - npm_lock_version     the two versions of the package itself (package-lock.json)
  - pip_extra_pin        evidentia[gui]==X.Y.Z        (Dockerfile, requirements.in)
  - workspace_pins       >=X.Y.Z,<X.(Y+1).0           (pins between workspace members, and no others)
  - cff_version          version: X.Y.Z               (CITATION.cff)
  - cff_date             date-released: 'YYYY-MM-DD'  (CITATION.cff; the UTC date of the bump)
  - readme_container_tag ghcr.io/.../evidentia:vX.Y.Z (the container line of the README)

An ``anchors`` entry sets the version on one line of a file whose other versions are history.

Every edit is computed before the first file is written. The script stops without changing
anything when the tree is not clean, when the version cannot follow the current one, or when an
edit cannot be made. It never commits, tags, pushes or publishes.
"""

from __future__ import annotations

import argparse
import datetime
import fnmatch
import os
import re
import shutil
import subprocess
import sys
import tomllib
from pathlib import Path
from typing import Any

import yaml
from packaging.requirements import InvalidRequirement, Requirement
from packaging.specifiers import SpecifierSet
from packaging.utils import canonicalize_name

# The checks also load these scripts by path, which leaves scripts/ off the import path.
sys.path.insert(0, str(Path(__file__).resolve().parent / "wiki"))
sys.path.insert(0, str(Path(__file__).resolve().parent))
import bump_edits
import check_docs_health
import check_roadmap_currency
import extract_changelog_block
import gen_readme_releases
import release_version
import sync_mirrors

# The declarative manifest that lists every file carrying the project
# version (the ``tracked:`` section the bumper drives off) plus the
# allowlist of intentionally-historical literals (``frozen:``). Lives next
# to this script. v0.10.7 Phase E2/E3.
MANIFEST_PATH = Path(__file__).resolve().parent / "version_tracked_files.yaml"

CHANGELOG = Path("CHANGELOG.md")
LOCK = Path("uv.lock")
README = Path("README.md")
ROADMAP = Path("docs/ROADMAP.md")

# What verify-changelog.yml and release.yml ask of the text of a release page.
RELEASE_BODY_MIN_BYTES = 1500

# The kinds that stand exactly once in each file they name. A pin may be absent: evidentia-core
# depends on no sibling, and the Dockerfile names no version.
_ONCE_PER_FILE = frozenset(
    {"python_version", "json_version", "npm_lock_version", "cff_version", "cff_date", "readme_container_tag"}
)


def builder_base_image(dockerfile: Path | None = None) -> str:
    """Return the ``python:3.13-slim@sha256:…`` reference the Dockerfile's
    builder stage pins.

    v0.11.1: the non-Linux ``--regenerate-requirements`` path runs
    pip-compile inside this exact image (interpreter parity with the
    ``--require-hashes`` container install), and ``release.yml`` /
    ``container-build.yml`` pin the same digest for the same reason. The
    Dockerfile is the single source of truth — a second hardcoded literal
    here had silently drifted behind the Dockerfile's pin.
    """
    p = dockerfile or Path("Dockerfile")
    if not p.exists():
        sys.exit(f"Cannot read the builder base image: {p} missing")
    m = re.search(
        r"^FROM\s+(python:3\.13-slim@sha256:[0-9a-f]{64})\b",
        p.read_text(encoding="utf-8"),
        flags=re.MULTILINE,
    )
    if not m:
        sys.exit(f"Cannot find the pinned `FROM python:3.13-slim@sha256:<digest>` builder line in {p}")
    return m.group(1)


def workspace_packages(pyproject_path: Path | None = None) -> list[str]:
    """Read ``[tool.uv.sources]`` from the root ``pyproject.toml``.

    Returns the package names that the monorepo declares as workspace
    members — i.e. the only packages whose inter-package version pins
    this script is allowed to touch.

    **F-V100-M1 close-out (v0.10.1)**: the v0.10.0 ship surfaced
    ``bump_version.py`` over-bumping the ``py-ocsf-models`` pin because
    the prior substitution didn't distinguish inter-package pins from
    third-party pins matching the same ``>=0.X.0,<0.Y.0`` shape. By
    reading ``[tool.uv.sources]`` as the workspace allowlist, the
    script substitutes pins only on names declared as
    ``{ workspace = true }`` — third-party deps are left alone.

    Returns an empty list if no root ``pyproject.toml`` exists OR if
    the ``[tool.uv.sources]`` section is missing. Callers that
    receive an empty list MUST skip the pin substitution rather than
    falling back to a package-agnostic regex (which would re-introduce
    F-V100-M1).
    """
    root = pyproject_path or Path("pyproject.toml")
    if not root.exists():
        return []
    try:
        data = tomllib.loads(root.read_text(encoding="utf-8"))
    except tomllib.TOMLDecodeError:
        return []
    sources = data.get("tool", {}).get("uv", {}).get("sources", {})
    return sorted(name for name, spec in sources.items() if isinstance(spec, dict) and spec.get("workspace") is True)


def tracked_files() -> list[Path]:
    """All git-tracked files (so we never touch generated/ignored content)."""
    out = subprocess.run(["git", "ls-files"], capture_output=True, text=True, check=True).stdout
    return [Path(p) for p in out.splitlines() if p]


def uncommitted_changes() -> list[str]:
    """The lines of ``git status``. An untracked file counts, because the bump would not see it."""
    return subprocess.run(
        ["git", "status", "--porcelain"], capture_output=True, text=True, check=True
    ).stdout.splitlines()


def detect_current_version() -> str:
    """Read evidentia-core's pyproject.toml as the source of truth."""
    p = Path("packages/evidentia-core/pyproject.toml")
    if not p.exists():
        raise SystemExit("Cannot detect current version: packages/evidentia-core/pyproject.toml missing")
    try:
        return str(release_version.current_build(p.read_text(encoding="utf-8")))
    except ValueError as exc:
        raise SystemExit(f"Cannot read the version in evidentia-core/pyproject.toml: {exc}") from exc


# Keeps a pattern for 1.0.0 from matching the start of 1.0.0rc1, 1.0.0-rc.1 or 1.0.0.1.
_LITERAL_ENDS = rf"(?!\w|\.\d|{release_version.SUFFIX})"


def cur_parts_str(version: str) -> str:
    """Return `major.minor` slice of a version for display purposes."""
    parts = version.split(".")
    return f"{parts[0]}.{parts[1]}"


def pin_range(version: release_version.Version) -> str:
    """The range in which a package at ``version`` asks for the other packages."""
    return f">={version},<{version.next_minor}"


def bump_pin_range(
    current: str,
    target: str,
    packages: list[str],
) -> tuple[str, str]:
    """Return (current-range-regex, next-range-replacement) for inter-package pin updates.

    Pin convention (v0.7.12+): ``>={target},<{M}.{m+1}.0`` — tightens
    the LOWER bound to the current release version, not the minor's
    ``.0``. This closes the v0.7.11 propagation foot-gun where pip
    could resolve a cached ``evidentia-core==0.7.10`` against a
    freshly-published ``evidentia==0.7.11`` because the loose
    ``>=0.7.0,<0.8.0`` pin permitted ANY patch.

    **F-V100-M1 close-out (v0.10.1)**: the regex now **requires** one
    of the workspace package names in ``packages`` to precede the
    range. Third-party deps that happen to use the same range shape
    (``py-ocsf-models>=0.9.0,<0.10.0``) are no longer matched, so
    bumping ``0.9.9 -> 0.10.0`` doesn't over-bump them to
    ``>=0.10.0,<0.11.0`` (unsatisfiable, breaks every fresh install).

    The capture group ``(?P<name>...)`` preserves the package name in
    the replacement via the named back-reference ``\\g<name>``.

    **v0.11.1**: the name group also admits an optional PEP 508 extras
    bracket (``evidentia-eval[faithfulness-semantic]>=X.Y.Z,<M.(m+1).0``
    — the ``evidentia-ai[eval-faithfulness]`` proxy extra). The bracket
    is captured INSIDE ``name`` so ``\\g<name>`` carries it through the
    substitution unchanged. Regression: the v0.11.0 sweep silently
    skipped that pin, shipping an unsatisfiable extra.

    A candidate's pins name the candidate (``>=X.Y.ZrcN``), and the pattern finds
    those too, so the next bump can move them. It knows one order and no spaces;
    :func:`pins_left_behind` finds the pins that it skips.
    """
    if not packages:
        # Defensive: empty allowlist means "no workspace members declared"
        # — refuse to fall back to a package-agnostic pattern (which is
        # exactly the F-V100-M1 bug). Callers must detect the empty
        # list and skip the pin substitution.
        raise ValueError(
            "bump_pin_range called with empty workspace package list; the F-V100-M1 fix requires an explicit allowlist."
        )
    cur, tgt = release_version.parse(current), release_version.parse(target)
    # Match any version of the current minor, not only the current one: that catches a
    # legacy loose pin as well as an already tightened one.
    name_alt = "|".join(re.escape(p) for p in packages)
    cur_range = (
        rf"(?P<name>(?:{name_alt})(?:\[[^\]]+\])?)>="
        rf"{release_version.same_cycle(cur)},<{re.escape(str(cur.next_minor))}{_LITERAL_ENDS}"
    )
    return cur_range, rf"\g<name>{pin_range(tgt)}"


def package_files(all_tracked: list[Path]) -> list[Path]:
    """The pyproject.toml of the workspace and the one of each package."""
    return [Path("pyproject.toml"), *sorted(expand_manifest_path("packages/*/pyproject.toml", all_tracked))]


def sibling_pins(pyproject_text: str, packages: list[str]) -> list[tuple[str, str, Requirement | None]]:
    """List every requirement on a workspace package: its group, its text and the parsed requirement.

    A pattern skips the spellings it does not know, and a pin that the bump and the check both skip
    ends in a release that nobody can install. So each requirement is parsed, and one that cannot
    be parsed is listed as well, with None.
    """
    siblings = {canonicalize_name(name) for name in packages}
    project = tomllib.loads(pyproject_text).get("project", {})
    groups = {"dependencies": project.get("dependencies", [])}
    for extra, requirements in project.get("optional-dependencies", {}).items():
        groups[f"optional-dependencies.{extra}"] = requirements
    pins: list[tuple[str, str, Requirement | None]] = []
    for group, requirements in groups.items():
        for text in requirements:
            try:
                pin = Requirement(text)
            except InvalidRequirement:
                pins.append((group, text, None))
                continue
            if canonicalize_name(pin.name) in siblings:
                pins.append((group, text, pin))
    return pins


def wrong_sibling_pins(pyproject_text: str, packages: list[str], version: release_version.Version) -> list[str]:
    """Name every requirement on a workspace package that does not have ``pin_range(version)``."""
    expected = SpecifierSet(pin_range(version))
    return [
        f"[{group}] {text!r}" + (", which is not a valid requirement" if pin is None else "")
        for group, text, pin in sibling_pins(pyproject_text, packages)
        if pin is None or pin.specifier != expected
    ]


def pins_left_behind(
    before: str, after: str, packages: list[str], current: release_version.Version, target: release_version.Version
) -> list[str]:
    """Name every pin between the packages that the bump would miss, and what to write instead.

    ``before`` and ``after`` are one pyproject.toml without and with the edits of the bump. A pin is
    quoted from ``before``, because an edit can reach a part of it.
    """
    expected = SpecifierSet(pin_range(target))
    spelling = {canonicalize_name(name): name for name in packages}
    left = []
    for (group, text, pin), (_, _, moved) in zip(
        sibling_pins(before, packages), sibling_pins(after, packages), strict=True
    ):
        if moved is not None and moved.specifier == expected:
            continue
        if pin is None:
            advice = ", which is not a valid requirement"
        else:
            extras = f"[{','.join(sorted(pin.extras))}]" if pin.extras else ""
            marker = "".join(text.partition(";")[1:])
            form = f"{spelling[canonicalize_name(pin.name)]}{extras}{pin_range(current)}{marker}"
            advice = f" -> {form!r}"
            if form == text:
                advice = (
                    ", which needs a workspace_pins entry with `follows: current_build` "
                    "in scripts/version_tracked_files.yaml"
                )
        left.append(f"[{group}] {text!r}{advice}")
    return left


# ── Manifest-driven replacement (v0.10.7 E3) ───────────────────────────────


def load_manifest(path: Path | None = None) -> dict[str, list[dict[str, str]]]:
    """Load the manifest -> {"tracked": [...], "frozen": [...], "anchors": [...]}.

    Both ``scripts/bump_version.py`` and
    ``scripts/check_version_consistency.py`` read this one file so the
    bumper and the never-skip gate can never drift.

    ``anchors`` is an OPTIONAL line-scoped overlay (default ``[]``): each entry
    force-sets the project-version literal on a specific live line inside an
    otherwise-``frozen`` file. See the manifest's SCHEMA header for the full
    contract.
    """
    p = path or MANIFEST_PATH
    if not p.exists():
        sys.exit(f"Version manifest not found: {p}")
    data = yaml.safe_load(p.read_text(encoding="utf-8")) or {}
    tracked = data.get("tracked") or []
    frozen = data.get("frozen") or []
    anchors = data.get("anchors") or []
    if not isinstance(tracked, list) or not isinstance(frozen, list) or not isinstance(anchors, list):
        sys.exit(f"Malformed manifest {p}: 'tracked'/'frozen'/'anchors' must be lists")
    return {"tracked": tracked, "frozen": frozen, "anchors": anchors}


def expand_manifest_path(spec: str, all_tracked: list[Path]) -> list[Path]:
    """Expand a manifest ``path`` (literal or glob) to git-tracked files.

    Uses POSIX-style matching so the manifest's forward-slash globs (e.g.
    ``packages/*/pyproject.toml``) match regardless of the host OS path
    separator. ``**`` matches across directory levels.
    """
    spec_norm = spec.replace("\\", "/")
    is_match = re.compile(fnmatch.translate(spec_norm)).match
    return [p for p in all_tracked if (posix := p.as_posix()) == spec_norm or is_match(posix)]


def replacements_for_kind(
    kind: str,
    current: str,
    target: str,
    *,
    packages: list[str],
    bump_date: str,
) -> list[tuple[str, str]]:
    """Return the (regex, replacement) pairs for a manifest ``kind``.

    The complex inter-package-pin logic (``workspace_pins``) is delegated to
    :func:`bump_pin_range` so the F-V100-M1 workspace-allowlist guard lives
    in exactly one tested place. The TOML and YAML patterns match only at the
    start of a line, so that ``cff-version: 1.2.0`` in CITATION.cff stays as it
    is when the project itself is at 1.2.0.
    """
    cur_re = re.escape(current)
    nla = _LITERAL_ENDS
    if kind == "python_version":
        return [(rf'(?m)^version = "{cur_re}"', f'version = "{target}"')]
    if kind == "json_version":
        return [(rf'"version": "{cur_re}"', f'"version": "{target}"')]
    if kind == "npm_lock_version":
        # The lock names its own package at the top and again in packages[""]. A dependency can have
        # the same version, so one pattern goes from the first line through both fields.
        name = r'"name": "[^"]+",\s*"version": "'
        return [
            (
                rf'\A(\{{\s*{name}){cur_re}(",[^{{}}]*"packages": \{{\s*"": \{{\s*{name}){cur_re}"',
                rf'\g<1>{target}\g<2>{target}"',
            )
        ]
    if kind == "pip_extra_pin":
        # v0.7.7.1 trap: the published image must install the NEW version.
        return [(rf"evidentia\[gui\]=={cur_re}{nla}", f"evidentia[gui]=={target}")]
    if kind == "workspace_pins":
        # F-V100-M1: only workspace members from [tool.uv.sources] are
        # rewritten. Empty allowlist => skip (refuse package-agnostic fallback).
        if not packages:
            return []
        return [bump_pin_range(current, target, packages)]
    if kind == "cff_version":
        # CITATION.cff YAML: unquoted `version: X.Y.Z`.
        return [(rf"(?m)^version: {cur_re}{nla}", f"version: {target}")]
    if kind == "cff_date":
        # CITATION.cff YAML: `date-released: 'YYYY-MM-DD'` -> the bump date.
        # Matches any single-quoted ISO date so it updates regardless of the
        # prior value (the date is not the version, so it never matches cur_re).
        return [
            (
                r"date-released: '\d{4}-\d{2}-\d{2}'",
                f"date-released: '{bump_date}'",
            )
        ]
    if kind == "readme_container_tag":
        # Tightly anchored to the container-pull line so it can NEVER match
        # the historical release-note lines elsewhere in the README.
        return [
            (
                rf"ghcr\.io/polycentric-labs/evidentia:v{cur_re}{nla}",
                f"ghcr.io/polycentric-labs/evidentia:v{target}",
            )
        ]
    sys.exit(f"Unknown manifest kind {kind!r} (fix version_tracked_files.yaml)")


# ── Anchor overlay (v0.10.7) ───────────────────────────────────────────────


def _require_anchor_str(entry: dict[str, Any], key: str) -> str:
    """Return ``entry[key]`` as a ``str`` or ``sys.exit`` with a clean message.

    M-1 hardening: a malformed ``anchors`` entry (a missing or mistyped
    required key) must surface as a clean, actionable error rather than a raw
    ``KeyError`` / ``TypeError`` deep in the substring scan. Both the bumper
    (:func:`apply_anchors`) and the checker
    (``check_version_consistency.check_anchors``) route their ``path`` /
    ``line_contains`` reads through this so the validation lives in one place.
    """
    if key not in entry:
        sys.exit(
            f"malformed anchor entry {entry!r}: missing required {key!r} key — "
            f"each anchor needs a 'path' and a 'line_contains' (both strings) in "
            f"scripts/version_tracked_files.yaml"
        )
    value = entry[key]
    if not isinstance(value, str):
        sys.exit(
            f"malformed anchor entry {entry!r}: {key!r} must be a string, got "
            f"{type(value).__name__} — fix it in "
            f"scripts/version_tracked_files.yaml"
        )
    return value


def force_set_anchor_line(line: str, target: str) -> tuple[str, int]:
    """Force-set every project-version literal on a single anchored line.

    Each match of ``release_version.LITERAL_RE`` (optionally ``v``-prefixed) is
    replaced with ``target``, regardless of its prior value (so a stale
    ``v0.10.6`` becomes ``v<target>``). A leading ``v`` is PRESERVED. Only the
    matched version token within the line string is rewritten; the rest of the
    line string is byte-for-byte untouched.

    :func:`apply_anchors` enforces an EXACTLY-ONE-live-literal invariant
    before calling this (0 or >1 matches are hard errors), so in practice this
    rewrites a single token.

    Returns ``(new_line, n_substitutions)``. ``n_substitutions == 0`` means the
    line carried no project-version literal; ``> 1`` means it carried multiple
    in-family literals — both are misconfigured anchors, surfaced by the callers
    as hard errors (the exactly-one-live-literal contract).
    """

    def _repl(m: re.Match[str]) -> str:
        return f"{m.group('v')}{target}"

    return release_version.LITERAL_RE.subn(_repl, line)


def classified_paths(manifest: dict[str, list[dict[str, str]]], all_tracked: list[Path]) -> set[str]:
    """POSIX paths classified by the manifest's ``tracked`` + ``frozen`` specs.

    Used by the anchor overlay to enforce that an anchor file is ALSO
    never-skip-classified (an anchor is a coverage overlay, not a substitute
    for classification). Mirrors the union the never-skip gate builds.
    """
    classified: set[str] = set()
    for spec in {e["path"] for e in manifest["tracked"]} | {e["path"] for e in manifest["frozen"]}:
        for p in expand_manifest_path(spec, all_tracked):
            classified.add(p.as_posix())
    return classified


def apply_anchors(
    manifest: dict[str, list[dict[str, str]]],
    target: str,
    all_tracked: list[Path],
    file_text: dict[Path, str],
    file_subs: dict[Path, int],
) -> None:
    """Force-set the version on every anchored line (the ``anchors:`` overlay).

    For each anchor entry, locate every line in ``path`` that contains the
    literal ``line_contains`` substring and force-set its SINGLE project-version
    literal to ``target`` (preserving a leading ``v``). Mutates the shared
    ``file_text`` / ``file_subs`` accumulators in place so that :func:`plan_bump`
    treats anchored files exactly like tracked ones.

    A line that had drifted is set right as well, whatever version it showed.

    **Exactly-one-live-literal contract**: an anchored line must carry EXACTLY
    ONE in-family project-version literal (``release_version.LITERAL_RE``).
    ``0`` literals or ``> 1`` literals are HARD ERRORS — the latter closes the
    multi-literal footgun where a second in-family token on the line (a
    historical project version OR a third-party ``>=0.7`` dependency version)
    would otherwise be silently rewritten by the force-set.

    Misconfiguration is a HARD ERROR (``SystemExit``):
      * an anchor entry missing the required ``path`` / ``line_contains`` keys,
        or carrying a non-``str`` value for either (a clean exit, not KeyError);
      * ``path`` matches no git-tracked file;
      * the anchor's file is in NEITHER ``tracked`` NOR ``frozen``;
      * ``line_contains`` matches 0 lines in the file;
      * a matched (anchored) line contains NO project-version literal;
      * a matched (anchored) line contains MORE THAN ONE project-version literal
        (ambiguous anchor).
    """
    anchors = manifest.get("anchors") or []
    if not anchors:
        return
    classified = classified_paths(manifest, all_tracked)

    for entry in anchors:
        spec = _require_anchor_str(entry, "path")
        marker = _require_anchor_str(entry, "line_contains")
        matched_files = expand_manifest_path(spec, all_tracked)
        if not matched_files:
            sys.exit(
                f"anchor path {spec!r} matched no git-tracked file — fix the path in scripts/version_tracked_files.yaml"
            )
        for p in matched_files:
            posix = p.as_posix()
            if posix not in classified:
                sys.exit(
                    f"anchor file {posix} is in NEITHER tracked NOR frozen — an "
                    f"anchor is a coverage overlay, not a substitute for "
                    f"never-skip classification; also classify it in "
                    f"scripts/version_tracked_files.yaml"
                )
            if p not in file_text:
                try:
                    file_text[p] = p.read_text(encoding="utf-8")
                except OSError as exc:
                    sys.exit(f"cannot read anchor file {posix}: {exc}")
            lines = file_text[p].splitlines(keepends=True)
            marked = [i for i, ln in enumerate(lines) if marker in ln]
            if not marked:
                sys.exit(
                    f"anchor marker {marker!r} matched 0 lines in {posix} — fix "
                    f"the line_contains substring in "
                    f"scripts/version_tracked_files.yaml"
                )
            subs_here = 0
            for i in marked:
                n_literals = len(release_version.LITERAL_RE.findall(lines[i]))
                if n_literals == 0:
                    sys.exit(
                        f"anchor line in {posix} containing {marker!r} carries no "
                        f"project-version literal to set — fix the anchor in "
                        f"scripts/version_tracked_files.yaml"
                    )
                if n_literals > 1:
                    sys.exit(
                        f"ambiguous anchor: line containing {marker!r} in {posix} "
                        f"has {n_literals} project-version literals; use a more "
                        f"specific line_contains so exactly ONE live version is "
                        f"anchored"
                    )
                new_line, n = force_set_anchor_line(lines[i], target)
                lines[i] = new_line
                subs_here += n
            file_text[p] = "".join(lines)
            if subs_here:
                file_subs[p] = file_subs.get(p, 0) + subs_here


# ── The bump ───────────────────────────────────────────────────────────────


def check_step(current: release_version.Version, target: release_version.Version, changelog_text: str) -> None:
    """Raise ValueError unless ``target`` can be the next version after ``current``."""
    *others, last = map(str, release_version.successors(current))
    next_ones = f"after {current} comes {', '.join(others)} or {last}"
    if target.is_prerelease and str(target.release) in release_version.block_versions(changelog_text):
        raise ValueError(f"{target.release} is already released and gets no more candidates; {next_ones}")
    latest_final = release_version.latest_final(changelog_text)
    if target.release < current.release and target in release_version.successors(latest_final):
        raise ValueError(
            f"{target} comes after {latest_final}, the latest final release, but this tree is at {current}; "
            f"release it from a maintenance branch, see Step 2.B in docs/release-checklist.md"
        )
    if target <= current:
        raise ValueError(f"{target} is not higher than {current}, the current build; {next_ones}")
    if target not in release_version.successors(current):
        raise ValueError(f"{target} skips a number; {next_ones}")
    if not release_version.in_scan_range(target):
        raise ValueError(
            f"LITERAL_RE in scripts/release_version.py does not cover {target}, so the consistency check "
            f"could not see it; widen its range first"
        )


def plan_bump(
    current: release_version.Version, target: release_version.Version, bump_date: str
) -> tuple[dict[Path, bytes], dict[Path, int]]:
    """Work out the new content of every file a bump changes, and how many edits each one gets.

    Nothing is written here. When an edit cannot be made, or its result would fail a check, this
    raises ValueError and says what to correct first.
    """
    manifest, all_tracked, packages = load_manifest(), tracked_files(), workspace_packages()
    if not packages:
        # F-V100-M1: without the allowlist a pin of our own looks like any third-party pin.
        raise ValueError(
            "pyproject.toml names no workspace packages under [tool.uv.sources], so the bump cannot tell "
            "which pins are ours; restore that table first"
        )
    file_text: dict[Path, str] = {}
    file_subs: dict[Path, int] = {}

    def text_of(path: Path) -> str:
        if path not in file_text:
            file_text[path] = path.read_text(encoding="utf-8")
        return file_text[path]

    def put(path: Path, text: str, edits: int = 1) -> None:
        file_text[path] = text
        file_subs[path] = file_subs.get(path, 0) + edits

    latest_final = release_version.latest_final(text_of(CHANGELOG))
    put(CHANGELOG, bump_edits.fold_changelog(text_of(CHANGELOG), current, target, bump_date))
    members = [*packages, tomllib.loads(text_of(Path("pyproject.toml")))["project"]["name"]]
    put(LOCK, bump_edits.bump_lock(text_of(LOCK), members, current, target), len(members))

    # A candidate leaves whatever follows the latest final release where it is.
    moves_from = {"current_build": current, "latest_final": None if target.is_prerelease else latest_final}
    for entry in [*manifest["tracked"], *manifest["anchors"]]:
        if entry.get("follows") not in moves_from:
            raise ValueError(
                f"the entry for {entry.get('path')} in scripts/version_tracked_files.yaml needs a 'follows' "
                f"field: 'current_build' or 'latest_final'"
            )
    for entry in manifest["tracked"]:
        old = moves_from[entry["follows"]]
        if old is None:
            continue
        paths = expand_manifest_path(entry["path"], all_tracked)
        if not paths:
            raise ValueError(
                f"{entry['path']} in scripts/version_tracked_files.yaml matches no tracked file; correct it first"
            )
        kind = entry["kind"]
        pairs = replacements_for_kind(kind, str(old), str(target), packages=packages, bump_date=bump_date)
        for path in paths:
            text, edits = text_of(path), 0
            for pattern, new in pairs:
                text, n = re.subn(pattern, new, text)
                edits += n
            if kind in _ONCE_PER_FILE and edits != 1:
                raise ValueError(
                    f"{path.as_posix()} should hold one {kind} for {old}, but the bump finds {edits}; correct it first"
                )
            if edits:
                put(path, text, edits)
    left_behind = [
        f"\n  - {path.as_posix()} {pin}"
        for path in package_files(all_tracked)
        for pin in pins_left_behind(path.read_text(encoding="utf-8"), text_of(path), packages, current, target)
    ]
    if left_behind:
        raise ValueError(
            f"the bump to {target} would miss these pins between the packages, because it knows only one spelling "
            f"of the name and of the range `{pin_range(current)}`; correct them first:{''.join(left_behind)}"
        )
    anchors = [entry for entry in manifest["anchors"] if moves_from[entry["follows"]] is not None]
    apply_anchors({**manifest, "anchors": anchors}, str(target), all_tracked, file_text, file_subs)

    if not target.is_prerelease:
        releases = gen_readme_releases.parse_changelog_blocks(file_text[CHANGELOG])
        put(README, gen_readme_releases.splice_into_readme(text_of(README), gen_readme_releases.render_block(releases)))
        if target.patch == 0:
            put(ROADMAP, bump_edits.advance_roadmap(text_of(ROADMAP), target), 2)
        report = check_roadmap_currency.run_checks(text_of(ROADMAP), file_text[CHANGELOG], ROADMAP.parent)
        if report.failures:
            raise ValueError(
                "docs/ROADMAP.md would fail its check after this bump; correct it first:"
                + "".join(f"\n  - {failure}" for failure in report.failures)
            )
    for mirror in sync_mirrors.MIRRORS:
        if Path(mirror.source) in file_subs:
            put(Path(mirror.mirror), sync_mirrors.render_mirror(file_text[Path(mirror.source)], mirror.source))

    block = extract_changelog_block.extract_block(file_text[CHANGELOG], str(target)) or ""
    size = len(extract_changelog_block.render_release_body(str(target), block).encode("utf-8"))
    if size < RELEASE_BODY_MIN_BYTES:
        raise ValueError(
            f"the release page of {target} would have {size} bytes, and verify-changelog.yml wants at least "
            f"{RELEASE_BODY_MIN_BYTES}; write more notes under ## [Unreleased] in CHANGELOG.md first"
        )
    planned = {path: _encode(path, file_text[path]) for path in sorted(file_subs, key=Path.as_posix)}
    size = len(planned.get(README, b""))
    if size > check_docs_health.README_MAX_BYTES:
        raise ValueError(
            f"README.md would have {size} bytes with {target} in its release list, and scripts/check_docs_health.py "
            f"allows {check_docs_health.README_MAX_BYTES}; shorten the theme or the first bullet of the notes in "
            f"CHANGELOG.md first"
        )
    return planned, file_subs


def _encode(path: Path, text: str) -> bytes:
    """Return ``text`` with the line endings that ``path`` has now, so the diff shows only the bump."""
    return text.replace("\n", "\r\n" if b"\r\n" in path.read_bytes() else "\n").encode("utf-8")


def write_files(planned: dict[Path, bytes]) -> None:
    """Write every file. When one cannot be written, put back what was there and raise."""
    before = {path: path.read_bytes() for path in planned}
    try:
        for path, data in planned.items():
            path.write_bytes(data)
    except BaseException as exc:
        lost = []
        for path, data in before.items():
            try:
                if path.read_bytes() != data:
                    path.write_bytes(data)
            except OSError:
                lost.append(path.as_posix())
        if lost:
            # The bump started from a clean tree, so git still has every one of them.
            raise RuntimeError(f"{exc}. These files could not be put back; run `git restore {' '.join(lost)}`") from exc
        raise


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Move the Evidentia version: every file of a release, or none of them.")
    ap.add_argument(
        "--from",
        dest="frm",
        help="the version this tree has to be at; the bump stops when it is not",
    )
    ap.add_argument("--to", required=True, help="the next version: X.Y.Z, or X.Y.ZrcN for a release candidate")
    ap.add_argument("--dry-run", action="store_true", help="list the changes without writing them")
    ap.add_argument(
        "--regenerate-requirements",
        action="store_true",
        help=(
            "v0.7.14 P1.5 (foundation) → v0.8.2 (staged) → v0.8.3 G4 "
            "(activated): regenerate docker/requirements.txt with "
            "SHA256 hashes that match release.yml's reproducible "
            "uv build output. Wraps `uv build --all-packages` (with "
            "SOURCE_DATE_EPOCH from HEAD's commit timestamp) → "
            "pip-compile --find-links=./dist/ against the locally-"
            "built wheels for evidentia[gui]==<--to>. Requires "
            "pip-tools (`pip install pip-tools`) + uv installed. "
            "F-V82-S1 (v0.8.3 LOW): host platform auto-detection "
            "— on non-Linux hosts, pip-compile runs inside the "
            "pinned python:3.13-slim base image so Linux-only "
            "transitives (uvloop) resolve correctly. See "
            "docs/dockerfile-pinning.md for the full regeneration "
            "narrative."
        ),
    )
    args = ap.parse_args(argv)

    planned: dict[Path, bytes] = {}
    edits: dict[Path, int] = {}
    try:
        target = release_version.parse(args.to)
        current = release_version.parse(detect_current_version())
        if args.frm not in (None, str(current)):
            raise ValueError(f"--from {args.frm} does not fit this tree: the current build is {current}")
        if args.regenerate_requirements and target.is_prerelease:
            raise ValueError(
                "docker/requirements.in stays at the latest final release while a candidate is out; run this "
                "again without --regenerate-requirements"
            )
        # At the current version there is nothing to bump, but the hashes can still be regenerated.
        if not (args.regenerate_requirements and target == current):
            check_step(current, target, CHANGELOG.read_text(encoding="utf-8"))
            changes = uncommitted_changes()
            if changes and args.dry_run:
                print(f"Note: the working tree is not clean ({len(changes)} change(s)), so the bump itself would stop.")
            elif changes:
                raise ValueError(
                    "the working tree is not clean, and a bump has to be a commit of its own; commit or remove "
                    "these changes first:" + "".join(f"\n  {change}" for change in changes)
                )
            # The bump runs right before the release, so today is the date that the changelog and
            # CITATION.cff get.
            today = datetime.datetime.now(datetime.UTC).strftime("%Y-%m-%d")
            planned, edits = plan_bump(current, target, today)
            if not args.dry_run:
                write_files(planned)
    # The helpers that read the manifest report a wrong entry with SystemExit.
    except (OSError, SystemExit, ValueError) as exc:
        sys.exit(f"bump_version: {exc}\nNo file was changed.")

    if planned:
        print(f"{current} -> {target}")
        if target.is_prerelease:
            print("A candidate: every line that names the latest final release stays as it is.")
        print(f"Pins between the packages: any {cur_parts_str(str(current))} range -> {pin_range(target)}")
        for path in planned:
            print(f"  {path.as_posix()}: {edits[path]} edit(s)")
        print(
            f"Summary: {len(planned)} file(s), {sum(edits[path] for path in planned)} edit(s)"
            f"{' [DRY RUN]' if args.dry_run else ''}"
        )

    # v0.7.14 P1.5 (foundation) → v0.8.2 (production-staged) → v0.8.3 G4
    # (production-activated): regenerate docker/requirements.txt with
    # SHA256 hashes that match what release.yml will upload to PyPI.
    #
    # v0.8.3 G4 path — local-wheels via SOURCE_DATE_EPOCH:
    #
    #   1. Build local wheels with SOURCE_DATE_EPOCH derived from the
    #      target version's intended tag commit. Same env var is used
    #      by release.yml when it builds wheels for PyPI publish, so
    #      the wheels are byte-identical → SHA256 hashes match → the
    #      requirements.txt's hashes match what pip downloads from
    #      PyPI at container-build time.
    #   2. Run pip-compile --find-links=./dist/ so the resolver sees
    #      the locally-built wheels for evidentia[gui]==X.Y.Z (which
    #      isn't on PyPI yet because we haven't tagged).
    #   3. The output has hashes for the local wheels; release.yml
    #      will upload those exact bytes to PyPI; pip downloads them
    #      at container-build time + verifies hashes match.
    #
    # F-V82-S1 (v0.8.3 LOW): when host platform != Linux + the user
    # explicitly opts in to --regenerate-requirements, auto-invoke
    # pip-compile inside Docker so Linux-only transitives (uvloop)
    # resolve correctly. Still uses --find-links pointed at the
    # locally-built dist/.
    if args.regenerate_requirements:
        print()
        print("Regenerating docker/requirements.txt (v0.8.3 G4)...")
        if args.dry_run:
            print("  (dry run; would have run uv build + pip-compile)")
        else:
            repo_root = Path(__file__).resolve().parent.parent
            docker_dir = repo_root / "docker"
            dist_dir = repo_root / "dist"
            req_in = docker_dir / "requirements.in"
            req_out = docker_dir / "requirements.txt"

            # Ensure requirements.in pins the new version. v0.11.1: keep
            # every OTHER committed line (e.g. the deliberate
            # `urllib3>=2.7.0` security floor) — release.yml preserves that
            # floor explicitly; a full rewrite here silently dropped it.
            docker_dir.mkdir(exist_ok=True)
            extra_in_lines: list[str] = []
            if req_in.exists():
                extra_in_lines = [
                    ln
                    for ln in req_in.read_text(encoding="utf-8").splitlines()
                    if ln.strip() and not re.match(r"^evidentia(\[[^\]]*\])?==", ln.strip())
                ]
            req_in.write_text(
                "\n".join([f"evidentia[gui]=={args.to}", *extra_in_lines]) + "\n",
                encoding="utf-8",
            )

            # Step 1 — build local wheels with SOURCE_DATE_EPOCH
            # derived from HEAD's commit timestamp. Matches the
            # release.yml step in v0.8.3 G4.
            sde_proc = subprocess.run(
                ["git", "log", "-1", "--format=%ct", "HEAD"],
                capture_output=True,
                text=True,
                check=True,
            )
            source_date_epoch = sde_proc.stdout.strip()
            print(f"  SOURCE_DATE_EPOCH={source_date_epoch} (from HEAD commit timestamp)")

            # Clean dist/ so we don't pull in stale wheels from a
            # prior bump.
            if dist_dir.exists():
                shutil.rmtree(dist_dir)

            build_env = os.environ.copy()
            build_env["SOURCE_DATE_EPOCH"] = source_date_epoch
            build_proc = subprocess.run(
                # The command of release.yml. With another build backend the wheels differ, and so do the hashes.
                [
                    "uv",
                    "build",
                    "--all-packages",
                    "--build-constraints",
                    ".github/workflows/requirements/release-build.txt",
                    "--require-hashes",
                ],
                capture_output=True,
                text=True,
                env=build_env,
                check=False,
            )
            if build_proc.returncode != 0:
                print(
                    "  uv build FAILED:",
                    build_proc.stderr[-500:],
                )
                print("  (regeneration skipped; ensure `uv` is installed + the workspace builds cleanly)")
                # Continue with version-bump completion; just skip
                # the regeneration. Operator can re-run.
            else:
                wheel_count = len(list(dist_dir.glob("*.whl")))
                print(f"  uv build OK: {wheel_count} wheels in dist/")

                # Step 2 — invoke pip-compile against local wheels
                # via --find-links. Auto-detect host platform: on
                # non-Linux, run inside Docker so Linux-only deps
                # (uvloop) resolve.
                is_linux_host = sys.platform.startswith("linux")
                if is_linux_host:
                    print("  Host is Linux; running pip-compile directly")
                    # --no-emit-find-links keeps the local-wheels
                    # path out of the generated requirements.txt
                    # so the file is portable to environments
                    # that don't have dist/ available (the
                    # production container, downstream
                    # consumers).
                    #
                    # --upgrade (F-V109-4): pip-compile treats an
                    # existing --output-file as a set of preferred
                    # pins. Without --upgrade it honors the committed
                    # docker/requirements.txt for every non-conflicting
                    # transitive, so a stale preview's pins (e.g. an
                    # older starlette / aiohttp) survive the regen even
                    # when newer compatible releases exist. --upgrade
                    # ignores the committed file's pins entirely, so the
                    # regeneration is genuinely fresh — every dep
                    # resolves anew. Mirrors the same fix already in
                    # release.yml + container-build.yml.
                    compile_cmd = [
                        "pip-compile",
                        "--generate-hashes",
                        "--upgrade",
                        f"--find-links={dist_dir}",
                        "--no-emit-find-links",
                        "--output-file",
                        str(req_out),
                        str(req_in),
                    ]
                    compile_proc = subprocess.run(
                        compile_cmd,
                        capture_output=True,
                        text=True,
                        check=False,
                    )
                else:
                    # F-V82-S1: invoke pip-compile inside the
                    # pinned Linux base image.
                    print(f"  Host is {sys.platform}; invoking pip-compile inside Docker (Linux base)")
                    # v0.11.1: read the pin from the Dockerfile (single
                    # source of truth) instead of a second literal that
                    # had drifted behind it.
                    base_image = builder_base_image(repo_root / "Dockerfile")
                    # `pwd -W` yields a forward-slash Windows path under
                    # Git Bash; it does not exist under PowerShell / cmd
                    # (FileNotFoundError), so fall back to the resolved
                    # repo root as a POSIX-style path (Docker Desktop
                    # accepts either form for -v mounts).
                    try:
                        docker_path = subprocess.run(
                            ["pwd", "-W"],
                            capture_output=True,
                            text=True,
                            check=False,
                        ).stdout.strip()
                    except OSError:
                        docker_path = ""
                    docker_path = docker_path or repo_root.resolve().as_posix()
                    compile_cmd = [
                        "docker",
                        "run",
                        "--rm",
                        "-v",
                        f"{docker_path}/docker:/work",
                        "-v",
                        f"{docker_path}/dist:/wheels",
                        "-w",
                        "//work",
                        base_image,
                        "sh",
                        "-c",
                        (
                            # --upgrade (F-V109-4): ignore the committed
                            # docker/requirements.txt's pins so the
                            # in-Docker regen is genuinely fresh, not
                            # anchored to a stale preview. Matches the
                            # Linux-direct path above + release.yml +
                            # container-build.yml.
                            # pip-tools pinned to the same release
                            # release.yml / container-build.yml use so
                            # the local preview and the CI/release regens
                            # agree. 7.6.1 (v0.11.1): 7.5.3 breaks on the
                            # pip 26.2 shipped in the current
                            # python:3.13-slim (`make_requirement_preparer()
                            # missing 'allow_editables'`).
                            "pip install -q pip-tools==7.6.1 && "
                            "pip-compile --generate-hashes "
                            "--upgrade "
                            "--find-links=/wheels "
                            "--no-emit-find-links "
                            "--output-file=requirements.txt "
                            "requirements.in"
                        ),
                    ]
                    compile_proc = subprocess.run(
                        compile_cmd,
                        capture_output=True,
                        text=True,
                        check=False,
                    )

                if compile_proc.returncode != 0:
                    print(
                        "  pip-compile FAILED:",
                        compile_proc.stderr[-500:],
                    )
                    print("  (regeneration skipped; verify pip-tools + Docker (if non-Linux host) installed)")
                else:
                    pkg_count = sum(
                        1 for line in req_out.read_text(encoding="utf-8").splitlines() if line and line[0].isalpha()
                    )
                    print(f"  docker/requirements.txt regenerated: {pkg_count} packages with SHA256 hashes")

    if planned and not args.dry_run:
        # The files are the same on `main` and on a maintenance branch, so the steps name both.
        steps = [
            "Read the diff, and run `uv lock --check`.",
            "Run `uv run python scripts/run_gate_suite.py --scope full`, then commit.",
            "Get the commit to tag:\n"
            "     - From `main`: open a pull request, and take the commit that it becomes on `main`.\n"
            "     - From a maintenance branch: no pull request. Start the checks that Step 2.B in "
            "docs/release-checklist.md names, and take the last commit of that branch.",
            f"Only with explicit approval: `git tag -s {target.tag} <that commit>`, then push that one tag.",
        ]
        if not target.is_prerelease:
            steps.insert(
                1,
                f"In docs/ROADMAP.md reword the `Last updated` line and add the `### {target.tag} - <title> - SHIPPED` "
                f"entry, then run `python scripts/wiki/sync_mirrors.py`.",
            )
        print()
        print("Next steps:")
        for number, step in enumerate(steps, start=1):
            print(f"  {number}. {step}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
