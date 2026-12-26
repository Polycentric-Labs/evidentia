#!/usr/bin/env python3
"""Compare the committed container pins with uv.lock, and refresh them on request.

``docker/requirements.txt`` is a preview. ``release.yml`` and ``container-build.yml``
regenerate it before they build an image, so a stale copy never ships. It is still what
``docker build .`` installs from a checkout and what GitHub scans for advisories. By
December 2026 it carried 31 of them, because the two packages involved were missing from
the hand-kept list of nine names this check used to compare. It now compares every
third-party package that both files pin.

Drift is a WARNING by default: Dependabot moves uv.lock every week and cannot regenerate
the container file, so failing here would block each of its pull requests. The weekly
post-publish rescan is the check that fails, and only when a committed pin has a known
advisory. ``--strict`` fails on any drift.

``--refresh`` rewrites ``docker/requirements.txt``. It resolves ``docker/requirements.in``
inside the builder image the Dockerfile pins, with the lock's versions as constraints. The
container pins are then the versions the test suite ran against, and the next check reports
no drift. It needs Docker and network access, and takes a few minutes.

Exit codes:
    0: no drift, drift in warning mode, or a completed refresh
    1: drift in strict mode
    2: missing or unreadable input, nothing to compare, or a failed refresh

Usage:
    uv run python scripts/check_requirements_drift.py
    uv run python scripts/check_requirements_drift.py --strict
    uv run python scripts/check_requirements_drift.py --packages urllib3 requests
    uv run python scripts/check_requirements_drift.py --refresh
"""

from __future__ import annotations

import argparse
import importlib.util
import re
import subprocess
import sys
import tempfile
import tomllib
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
UV_LOCK_PATH = Path("uv.lock")
DOCKER_REQS_PATH = Path("docker/requirements.txt")
# The release that release.yml and container-build.yml install. A test compares them.
PIP_TOOLS_VERSION = "7.6.1"

_PIN = re.compile(r"^(?P<name>[A-Za-z0-9][A-Za-z0-9._-]*)(?:\[[^\]]*\])?==(?P<version>[^\s\\;]+)", re.MULTILINE)


def normalize(name: str) -> str:
    """Return the PEP 503 form of a distribution name."""
    return re.sub(r"[-_.]+", "-", name).lower()


def parse_uv_lock(path: Path) -> tuple[dict[str, set[str]], set[str]]:
    """Return the locked third-party versions by name, and the workspace's own names.

    A package appears more than once when markers split the resolution, so each name maps
    to a set of versions.
    """
    locked: dict[str, set[str]] = {}
    workspace: set[str] = set()
    for package in tomllib.loads(path.read_text(encoding="utf-8")).get("package", []):
        name = normalize(package["name"])
        source = package.get("source", {})
        if "editable" in source or "virtual" in source:
            workspace.add(name)
        elif "version" in package:
            locked.setdefault(name, set()).add(package["version"])
    return locked, workspace


def parse_requirements_txt(path: Path) -> dict[str, str]:
    """Return the pinned version of each package in pip-compile output."""
    text = path.read_text(encoding="utf-8")
    return {normalize(match["name"]): match["version"] for match in _PIN.finditer(text)}


def _builder_base_image() -> str:
    """Read the pinned builder image through bump_version.py, which owns that lookup."""
    spec = importlib.util.spec_from_file_location("bump_version_for_drift", REPO_ROOT / "scripts" / "bump_version.py")
    if spec is None or spec.loader is None:
        raise RuntimeError("cannot load scripts/bump_version.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    image: str = module.builder_base_image(REPO_ROOT / "Dockerfile")
    return image


def refresh(requirements: Path) -> int:
    """Rewrite ``requirements`` from the ``requirements.in`` beside it.

    The committed file is replaced only by a complete, hash-pinned resolution.
    """
    export = subprocess.run(
        [
            "uv",
            "export",
            "--locked",
            "--quiet",
            "--no-hashes",
            "--no-dev",
            "--no-emit-workspace",
            "--package",
            "evidentia",
            "--extra",
            "gui",
            "--format",
            "requirements-txt",
        ],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        encoding="utf-8",
        check=False,
    )
    if export.returncode != 0:
        print(f"ERROR: uv export failed:\n{export.stderr[-2000:]}", file=sys.stderr)
        return 2
    constraints = [line for line in export.stdout.splitlines() if line.strip() and not line.lstrip().startswith("#")]

    image = _builder_base_image()
    print(f"Resolving {requirements.with_suffix('.in')} in {image}")
    print(f"  against {len(constraints)} constraints from uv.lock")
    with tempfile.TemporaryDirectory(prefix="evidentia-requirements-") as scratch:
        work = Path(scratch)
        (work / "constraints.txt").write_text("\n".join(constraints) + "\n", encoding="utf-8", newline="\n")
        source = requirements.with_suffix(".in").read_text(encoding="utf-8")
        (work / "requirements.in").write_text(source, encoding="utf-8", newline="\n")
        compiled = subprocess.run(
            [
                "docker",
                "run",
                "--rm",
                "--volume",
                f"{work.as_posix()}:/work",
                "--workdir",
                "/work",
                image,
                "sh",
                "-c",
                f"pip install -q --root-user-action=ignore pip-tools=={PIP_TOOLS_VERSION} && "
                "pip-compile --quiet --generate-hashes --upgrade --no-emit-find-links "
                "--constraint=constraints.txt --output-file=requirements.txt requirements.in",
            ],
            capture_output=True,
            text=True,
            encoding="utf-8",
            check=False,
        )
        output = work / "requirements.txt"
        text = output.read_text(encoding="utf-8") if output.is_file() else ""
    if compiled.returncode != 0 or "--hash=sha256:" not in text:
        print(f"ERROR: pip-compile did not produce a hashed file:\n{compiled.stderr[-2000:]}", file=sys.stderr)
        return 2
    requirements.write_text(text, encoding="utf-8", newline="\n")
    print(f"Wrote {requirements}: {len(_PIN.findall(text))} pins")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(
        description=__doc__,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument(
        "--packages",
        nargs="+",
        default=None,
        help="Compare only these packages (default: every third-party package both files pin).",
    )
    parser.add_argument(
        "--uv-lock",
        type=Path,
        default=UV_LOCK_PATH,
        help="Path to uv.lock (default: uv.lock).",
    )
    parser.add_argument(
        "--requirements",
        type=Path,
        default=DOCKER_REQS_PATH,
        help="Path to docker/requirements.txt (default: docker/requirements.txt).",
    )
    parser.add_argument(
        "--strict",
        action="store_true",
        default=False,
        help="Exit 1 on any drift. Default: exit 0 with a WARNING.",
    )
    parser.add_argument(
        "--refresh",
        action="store_true",
        default=False,
        help="Regenerate the requirements file against uv.lock, then compare. Needs Docker.",
    )
    args = parser.parse_args()

    if not args.uv_lock.is_file():
        print(f"ERROR: uv.lock not found at {args.uv_lock}", file=sys.stderr)
        return 2

    if not args.requirements.is_file():
        print(f"SKIP: {args.requirements} does not exist (no drift check needed)")
        return 0

    if args.refresh:
        status = refresh(args.requirements)
        if status != 0:
            return status

    locked, workspace = parse_uv_lock(args.uv_lock)
    pinned = {
        name: version for name, version in parse_requirements_txt(args.requirements).items() if name not in workspace
    }
    if args.packages is not None:
        wanted = {normalize(name) for name in args.packages}
        pinned = {name: version for name, version in pinned.items() if name in wanted}

    # A parser that matched nothing must not read as "nothing drifted".
    if not pinned or not locked:
        print(f"ERROR: no pins to compare ({len(pinned)} container, {len(locked)} locked)", file=sys.stderr)
        return 2

    print(f"Comparing {len(pinned)} container pins with the lock...")
    print(f"  uv.lock: {args.uv_lock}")
    print(f"  requirements: {args.requirements}")
    print()

    drifts: list[tuple[str, str, str]] = []
    for name, version in sorted(pinned.items()):
        versions = locked.get(name)
        if versions is None:
            print(f"  {name}: in requirements ({version}) but NOT in uv.lock")
        elif version not in versions:
            expected = " or ".join(sorted(versions))
            drifts.append((name, expected, version))
            print(f"  {name}: DRIFT, uv.lock={expected}, requirements={version}")
        else:
            print(f"  {name}: OK ({version})")

    print()
    if not drifts:
        print("PASS: no version drift detected")
        return 0

    severity = "FAIL" if args.strict else "WARNING"
    print(f"{severity}: version drift detected in {len(drifts)} of {len(pinned)} container pins:")
    for name, expected, version in drifts:
        print(f"  - {name}: uv.lock pins {expected}, {args.requirements.as_posix()} pins {version}")
    print()
    print("To refresh the container pins from the lock (needs Docker):")
    print("  uv run python scripts/check_requirements_drift.py --refresh")
    if not args.strict:
        print()
        print("(advisory mode; use --strict to make this a hard failure)")
    return 1 if args.strict else 0


if __name__ == "__main__":
    sys.exit(main())
