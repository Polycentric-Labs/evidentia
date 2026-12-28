"""post-publish-rescan.yml covers a candidate while it is newer than the latest final release."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from ._releases import siblings
from ._workflow_step import Outcome, find_step, run_step, workflow

RESCAN = "post-publish-rescan.yml"
FULL = siblings("gui", "mcp")


def choose_versions(root: Path, *published: str, asked_for: str = "") -> Outcome:
    """Run the choice against an index with these versions, the newest first."""
    finals = [version for version in published if "rc" not in version]
    pip = f"""
        case "$*" in
          "index versions evidentia") echo "evidentia ({finals[0]})"; echo "Available versions: {", ".join(finals)}" ;;
          "index versions --pre evidentia") echo "evidentia ({published[0]})"; echo "Available versions: {", ".join(published)}" ;;
          *) exit 98 ;;
        esac
    """
    given = {"github.event.inputs.version": asked_for}
    return run_step(root, RESCAN, "targets", "Choose", given=given, tools={"pip": pip})


@pytest.mark.parametrize(
    ("published", "chosen"),
    [
        (["0.13.3", "0.13.2"], ["0.13.3"]),
        (["0.14.0rc1", "0.13.3"], ["0.13.3", "0.14.0rc1"]),
        (["0.14.0rc2", "0.14.0rc1", "0.13.3"], ["0.13.3", "0.14.0rc2"]),
        (["0.14.0", "0.14.0rc2", "0.14.0rc1", "0.13.3"], ["0.14.0"]),
        (["0.15.0rc1", "0.14.0", "0.14.0rc2"], ["0.14.0", "0.15.0rc1"]),
    ],
)
def test_the_weekly_scan_takes_the_final_and_a_newer_candidate(
    tmp_path: Path, published: list[str], chosen: list[str]
) -> None:
    outcome = choose_versions(tmp_path, *published)
    assert outcome.returncode == 0, outcome.log
    assert json.loads(outcome.outputs["versions"]) == chosen


@pytest.mark.parametrize("version", ["0.13.2", "0.14.0rc1"])
def test_a_dispatch_scans_the_version_that_it_names(tmp_path: Path, version: str) -> None:
    outcome = choose_versions(tmp_path, "0.14.0rc2", "0.14.0rc1", "0.13.3", asked_for=version)
    assert outcome.returncode == 0, outcome.log
    assert json.loads(outcome.outputs["versions"]) == [version]


@pytest.mark.parametrize("version", ['0.13.3"', "0.13.3 ", "0.13.3,0.13.2", "$(id)", "v0.13.3"])
def test_a_dispatch_with_something_else_fails(tmp_path: Path, version: str) -> None:
    outcome = choose_versions(tmp_path, "0.13.3", asked_for=version)
    assert outcome.returncode != 0
    assert "::error::" in outcome.log
    assert outcome.outputs == {}


@pytest.mark.parametrize("job", ["pypi-rescan", "container-rescan"])
def test_the_package_and_the_image_are_scanned_for_every_choice(job: str) -> None:
    source = workflow(RESCAN)["jobs"][job]
    assert source["needs"] == "targets"
    assert source["strategy"] == {
        "fail-fast": False,
        "matrix": {"version": "${{ fromJSON(needs.targets.outputs.versions) }}"},
    }


@pytest.mark.parametrize(
    ("version", "wanted"),
    [
        ("0.13.3", ["evidentia[gui,mcp]==0.13.3"]),
        ("0.14.0rc1", ["evidentia[gui,mcp]==0.14.0rc1", *(f"{name}==0.14.0rc1" for name in FULL)]),
    ],
)
def test_the_scanned_install_is_the_named_version(tmp_path: Path, version: str, wanted: list[str]) -> None:
    tools = {
        "python": r"""
            [ "$1 $2" = "-m venv" ] || exit 98
            mkdir -p "$3/bin"
            cp "${0%/*}/venv-pip" "$3/bin/pip"
            cp "${0%/*}/venv-python" "$3/bin/python"
        """,
        "venv-pip": "",
        "venv-python": f"echo {version}",
    }
    outcome = run_step(tmp_path, RESCAN, "pypi-rescan", "Fresh-install", given={"matrix.version": version}, tools=tools)
    assert outcome.returncode == 0, outcome.log
    [asked_for] = outcome.calls_of("pip", "install", "--quiet")
    assert sorted(asked_for) == sorted(wanted)
    assert outcome.outputs == {"version": version}


@pytest.mark.parametrize("version", ["0.13.3", "0.14.0rc1"])
def test_the_scanned_image_is_the_one_of_the_same_version(tmp_path: Path, version: str) -> None:
    outcome = run_step(tmp_path, RESCAN, "container-rescan", "Resolve image", given={"matrix.version": version})
    assert outcome.returncode == 0, outcome.log
    assert outcome.outputs == {"ref": f"ghcr.io/polycentric-labs/evidentia:v{version}"}


DHI = 'NAME="Docker Hardened Images (Debian)"\nID="dhi"\nID_LIKE="debian"\nVERSION_ID="13"\n'
DEBIAN = 'NAME="Debian GNU/Linux"\nVERSION_ID="13"\nID=debian\n'


def name_the_system(root: Path, os_release: str) -> Outcome:
    """Run the step with a docker that has one container with this /etc/os-release."""
    (root / "os-release").write_text(os_release, encoding="utf-8", newline="\n")
    kept = (root / "os-release").as_posix()
    docker = f"""
        case "$1 $2" in
          "create "*) echo the-container ;;
          "cp the-container:/etc/os-release") cp "{kept}" "$3" ;;
          "cp "*) cp "$2" "{kept}" ;;
          "commit the-container"|"rm the-container") ;;
          *) exit 98 ;;
        esac
    """
    given = {"steps.img.outputs.ref": "ghcr.io/polycentric-labs/evidentia:v0.14.0"}
    return run_step(
        root, RESCAN, "container-rescan", "Name the operating system", given=given, tools={"docker": docker}
    )


@pytest.mark.parametrize("before", [DHI, DEBIAN])
def test_the_scanner_gets_a_system_that_it_knows(tmp_path: Path, before: str) -> None:
    """osv-scanner takes the source of advisories from ID, and drops all packages of an ID that it does not know."""
    outcome = name_the_system(tmp_path, before)
    assert outcome.returncode == 0, outcome.log
    after = (tmp_path / "os-release").read_text(encoding="utf-8").splitlines()
    assert [line for line in after if line.startswith("ID=")] == ["ID=debian"]
    assert 'VERSION_ID="13"' in after
    [[container, image]] = outcome.calls_of("docker", "commit")
    assert container == "the-container"
    scan = find_step(RESCAN, "container-rescan", "osv-scan the image")
    assert scan["env"]["IMAGE"] == image
    assert "--all-packages" in scan["run"]
    assert "--need-os-packages" in find_step(RESCAN, "container-rescan", "Gate on FIXABLE")["run"]


def test_a_system_that_is_no_debian_stops_the_scan(tmp_path: Path) -> None:
    outcome = name_the_system(tmp_path, 'ID="alpine"\nVERSION_ID="3.23"\n')
    assert outcome.returncode != 0
    assert "::error::" in outcome.log
    assert outcome.calls_of("docker", "commit") == []
