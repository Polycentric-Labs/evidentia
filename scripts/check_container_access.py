"""Check that an Evidentia image answers nobody from the network without a token.

The image listens on every interface, so its defaults decide what a stranger
may do. This script starts the image twice and sends its requests from the
host, through a published port:

1. With nothing set, a data route must answer 401 and /api/health 200.
2. With a token file, the same data route must answer 200 to the token and
   401 without it.

--mount-sources-before X.Y.Z is for a workflow that builds the last published
release: an image older than X.Y.Z runs with the packages of this checkout
mounted over the installed ones, so the check covers the code under review.

Standard library only. Needs a running Docker engine.

Usage: python scripts/check_container_access.py IMAGE
"""

from __future__ import annotations

import argparse
import contextlib
import http.client
import json
import secrets
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
from collections.abc import Iterator
from pathlib import Path
from typing import NamedTuple

# The checks also load these scripts by path, which leaves scripts/ off the import path.
sys.path.insert(0, str(Path(__file__).resolve().parent))
import release_version

CHECKOUT = Path(__file__).resolve().parents[1]
HEALTH = "/api/health"
DATA = "/api/poam/items"
MOUNTED_FILE = "/run/evidentia/token"
START_SECONDS = 90.0

# Runs inside the image, which has Python but no shell.
READ_IMAGE = """
import importlib.metadata, json, pathlib, sysconfig
site = pathlib.Path(sysconfig.get_path("purelib"))
packages = {file.parent.name: str(file.parent) for file in site.glob("evidentia*/__init__.py")}
print(json.dumps({"version": importlib.metadata.version("evidentia"), "packages": packages}))
"""


class CheckError(Exception):
    """The check could not be carried out."""


class Probe(NamedTuple):
    path: str
    with_token: bool
    expected: int


DEFAULTS = (Probe(HEALTH, False, 200), Probe(DATA, False, 401))
TOKEN_FILE_SET = (*DEFAULTS, Probe(DATA, True, 200))


def docker(*arguments: str) -> str:
    result = subprocess.run(
        ["docker", *arguments], capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=300
    )
    if result.returncode != 0:
        raise CheckError(f"docker {arguments[0]} failed: {result.stderr.strip()}")
    # The log of a server is on the error stream.
    return (result.stdout + (result.stderr if arguments[0] == "logs" else "")).strip()


def status_of(url: str, bearer: str | None = None) -> int:
    request = urllib.request.Request(url, headers={"Authorization": f"Bearer {bearer}"} if bearer else {})
    # A proxy from the environment would answer in place of the container.
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open(request, timeout=10) as response:
            status: int = response.status
            return status
    except urllib.error.HTTPError as error:
        return error.code


def older(version: str, release: str) -> bool:
    """Compare the numbers only, so a candidate counts as its release."""
    try:
        return release_version.parse(version).release < release_version.parse(release).release
    except ValueError as error:
        raise CheckError(str(error)) from error


def source_mounts(packages: dict[str, str], checkout: Path = CHECKOUT) -> list[str]:
    """Docker options that put the checkout's packages over the installed ones."""
    options: list[str] = []
    for name, installed in packages.items():
        source = checkout / "packages" / name.replace("_", "-") / "src" / name
        if not (source / "__init__.py").is_file():
            raise CheckError(f"the image has the package {name}, but this checkout has no {source}")
        options += ["--mount", f"type=bind,source={source},target={installed},readonly"]
    if not options:
        raise CheckError("the image has no Evidentia package")
    return options


@contextlib.contextmanager
def running(image: str, *options: str) -> Iterator[str]:
    """Start the image with its own command and yield the address of the published port."""
    name = f"evidentia-access-{secrets.token_hex(4)}"
    try:
        docker("run", "--detach", "--name", name, "--publish", "127.0.0.1::8000", *options, image)
        yield address_once_it_answers(name)
    finally:
        docker("rm", "--force", name)


def address_once_it_answers(name: str) -> str:
    deadline = time.monotonic() + START_SECONDS
    while time.monotonic() < deadline and docker("inspect", "--format", "{{.State.Running}}", name) == "true":
        with contextlib.suppress(OSError, http.client.HTTPException, CheckError):
            address = "http://" + docker("port", name, "8000/tcp")
            status_of(address + HEALTH)
            return address
        time.sleep(0.5)
    log = "\n".join(docker("logs", name).splitlines()[-20:])
    raise CheckError(f"the server did not start. The end of its log:\n{log}")


def passes(setup: str, probes: tuple[Probe, ...], address: str, bearer: str | None = None) -> bool:
    good = True
    for probe in probes:
        status = status_of(address + probe.path, bearer if probe.with_token else None)
        verdict = "ok  " if status == probe.expected else "FAIL"
        good = good and status == probe.expected
        sent = "with the token" if probe.with_token else "without a token"
        print(f"{verdict}  {setup}: GET {probe.path} {sent}: {status}, expected {probe.expected}")
    return good


def check(image: str, mount_sources_before: str | None) -> bool:
    facts = json.loads(docker("run", "--rm", "--entrypoint", "python", image, "-c", READ_IMAGE))
    sources: list[str] = []
    note = ""
    if mount_sources_before is not None and older(facts["version"], mount_sources_before):
        sources = source_mounts(facts["packages"])
        note = ", started with the packages of this checkout"
    print(f"{image} holds Evidentia {facts['version']}{note}")

    with running(image, *sources) as address:
        good = passes("defaults", DEFAULTS, address)
    with tempfile.TemporaryDirectory() as folder:
        bearer = secrets.token_urlsafe(32)
        file = Path(folder) / "token"
        file.write_text(bearer, encoding="utf-8")
        # The user in the image does not own this file, so it needs to be readable by others.
        file.chmod(0o644)
        options = ["--mount", f"type=bind,source={file},target={MOUNTED_FILE},readonly"]
        options += ["--env", f"EVIDENTIA_API_AUTH_TOKEN_FILE={MOUNTED_FILE}"]
        with running(image, *sources, *options) as address:
            return passes("token file", TOKEN_FILE_SET, address, bearer) and good


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("image", help="the image to start")
    parser.add_argument(
        "--mount-sources-before",
        metavar="X.Y.Z",
        help="run an image older than this release with the packages of this checkout",
    )
    arguments = parser.parse_args(argv)
    try:
        return 0 if check(arguments.image, arguments.mount_sources_before) else 1
    except (CheckError, OSError, subprocess.TimeoutExpired) as error:
        print(f"ERROR: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
