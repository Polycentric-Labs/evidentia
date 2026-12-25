"""Install the third-party requirements of our own packages for the fuzz build.

build.sh installs our packages with --ignore-requires-python, because the fuzzing
base image has an older Python than they declare. pip applies that flag to every
package it resolves, so a dependency that drops the old Python would still be
picked, usually without a wheel, and break the build. This script reads the
requirements from the metadata of the installed packages and lets pip resolve
them without the flag, so pip takes the newest release that supports this Python.

Usage: python3 install_requirements.py "evidentia-core[ocsf]" evidentia-collectors
"""

from __future__ import annotations

import subprocess
import sys
from importlib.metadata import requires

# PyInstaller depends on packaging, and the base image ships both.
from packaging.requirements import Requirement
from packaging.utils import canonicalize_name

PIP_INSTALL = [sys.executable, "-m", "pip", "install"]


def third_party_requirements(packages: list[str]) -> list[str]:
    """Return what the named packages and extras need here, without our own packages."""
    pending = [Requirement(package) for package in packages]
    own = {canonicalize_name(package.name) for package in pending}
    seen: set[str] = set()
    found: set[str] = set()
    while pending:
        package = pending.pop()
        if str(package) in seen:
            continue
        seen.add(str(package))
        for line in requires(package.name) or []:
            requirement = Requirement(line)
            marker = requirement.marker
            if marker and not any(marker.evaluate({"extra": extra}) for extra in package.extras or {""}):
                continue
            if canonicalize_name(requirement.name) in own:
                # Already installed by build.sh, but it may ask for one more extra.
                pending.append(requirement)
                continue
            requirement.marker = None
            found.add(str(requirement))
    return sorted(found)


def lacks_release(requirement: str) -> bool:
    """Return whether this requirement has releases, but none that fits this Python."""
    probe = subprocess.run(
        [*PIP_INSTALL, "--dry-run", "--no-deps", "--ignore-installed", requirement],
        capture_output=True,
        text=True,
        check=False,
    )
    # pip also finds no match when the package index does not answer. Only the
    # second message says that it skipped a release because of its Python version.
    messages = ("No matching distribution found", "require a different python version")
    return all(message in probe.stderr for message in messages)


def main(packages: list[str]) -> int:
    """Install the requirements, and name the ones that have no usable release."""
    requirements = third_party_requirements(packages)
    status = subprocess.run([*PIP_INSTALL, *requirements], check=False).returncode
    if status == 0:
        return 0
    python = f"{sys.version_info.major}.{sys.version_info.minor}"
    missing = [requirement for requirement in requirements if lacks_release(requirement)]
    if missing:
        print(f"ERROR: pip finds no release for Python {python} of:", *missing, sep="\n  ", file=sys.stderr)
        print(
            "Allow an older release in the package that requires it, or move the fuzzing base image to a newer Python.",
            file=sys.stderr,
        )
    else:
        print("ERROR: pip could not install the requirements. Its output is above.", file=sys.stderr)
    return status


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
