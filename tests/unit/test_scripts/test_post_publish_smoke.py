"""post-publish-smoke.yml tests a candidate too, and tests that it did not become the current release."""

from __future__ import annotations

import hashlib
from collections.abc import Mapping
from pathlib import Path

import pytest

from ._releases import CANDIDATES, FINALS, NOT_VERSIONS, siblings
from ._workflow_step import Outcome, run_step, workflow

SMOKE = "post-publish-smoke.yml"
IMAGE = "ghcr.io/polycentric-labs/evidentia"
BASE, FULL = siblings(), siblings("gui", "mcp")


def resolve(root: Path, event: str, version: str, release_event: str = "push") -> Outcome:
    after_a_release = event == "workflow_run"
    given = {
        "github.event.workflow_run.event": release_event if after_a_release else "",
        "github.event.workflow_run.head_branch": f"v{version}" if after_a_release else "",
        "github.event.inputs.version": "" if after_a_release else version,
    }
    return run_step(root, SMOKE, "resolve", "Resolve", given=given, runner={"GITHUB_EVENT_NAME": event})


@pytest.mark.parametrize("event", ["workflow_run", "workflow_dispatch"])
@pytest.mark.parametrize(("version", "prerelease"), [(v, "false") for v in FINALS] + [(v, "true") for v in CANDIDATES])
def test_a_final_and_a_candidate_are_both_tested(tmp_path: Path, event: str, version: str, prerelease: str) -> None:
    outcome = resolve(tmp_path, event, version)
    assert outcome.returncode == 0, outcome.log
    assert outcome.outputs == {"version": version, "prerelease": prerelease}


@pytest.mark.parametrize("version", NOT_VERSIONS)
def test_a_release_run_for_any_other_ref_leaves_nothing_to_test(tmp_path: Path, version: str) -> None:
    outcome = resolve(tmp_path, "workflow_run", version)
    assert outcome.returncode == 0, outcome.log
    assert outcome.outputs == {}


@pytest.mark.parametrize("version", ["0.13.3", "0.14.0", "0.14.0rc1"])
def test_a_manual_release_run_leaves_nothing_to_test(tmp_path: Path, version: str) -> None:
    """The guard in release.yml publishes for a pushed tag only, whatever ref a manual run is on."""
    outcome = resolve(tmp_path, "workflow_run", version, release_event="workflow_dispatch")
    assert outcome.returncode == 0, outcome.log
    assert outcome.outputs == {}
    assert f"::notice::The release run on v{version} was a workflow_dispatch and published nothing" in outcome.log


@pytest.mark.parametrize("version", ["", "v1.0.0", "1.0", "1.0.0-rc.1", "latest"])
def test_a_dispatch_for_no_version_fails(tmp_path: Path, version: str) -> None:
    outcome = resolve(tmp_path, "workflow_dispatch", version)
    assert outcome.returncode != 0
    assert "::error::" in outcome.log
    assert outcome.outputs == {}


def test_each_job_waits_for_the_version_that_it_tests() -> None:
    jobs = workflow(SMOKE)["jobs"]
    assert {name: job["if"] for name, job in jobs.items() if name != "resolve"} == {
        "pypi-install-smoke": "${{ needs.resolve.outputs.version != '' }}",
        "container-smoke": "${{ needs.resolve.outputs.version != '' }}",
        "acceptance-kit": "${{ needs.resolve.outputs.version != '' }}",
        "candidate-stays-apart": "${{ !cancelled() && needs.resolve.outputs.prerelease == 'true' }}",
    }


def wait_for_pypi(root: Path, version: str, published: str, late: str = "") -> Outcome:
    """Try with an index that lists `published`, and once more if it lists it `late` for one package."""
    pip = f"""
        [ "$1 $2" = "index versions" ] || exit 98
        versions="0.13.3"
        case " $* " in *" --pre "*) versions="{published}, 0.13.3" ;; esac
        if [ "${{@: -1}}" = "{late}" ] && [ ! -e "$RUNNER_TEMP/later" ]; then versions="0.13.3"; fi
        echo "${{@: -1}} (${{versions%%,*}})"
        echo "Available versions: $versions"
    """
    tools = {"pip": pip, "seq": "echo 1 2" if late else "echo 1", "sleep": 'touch "$RUNNER_TEMP/later"'}
    given = {"needs.resolve.outputs.version": version}
    outcome = run_step(root, SMOKE, "pypi-install-smoke", "Wait for PyPI", given=given, tools=tools)
    assert outcome.calls_of("seq") == [["1", "30"]]
    return outcome


@pytest.mark.parametrize("version", ["0.14.0", "0.14.0rc1"])
def test_the_wait_ends_when_pypi_lists_every_package(tmp_path: Path, version: str) -> None:
    outcome = wait_for_pypi(tmp_path, version, published=version, late="evidentia-eval")
    assert outcome.returncode == 0, outcome.log
    assert len(outcome.calls_of("sleep")) == 1
    asked = {call[-1] for call in outcome.calls_of("pip", "index", "versions")}
    assert asked == {"evidentia", *FULL}


@pytest.mark.parametrize(
    ("version", "published"), [("0.14.0", "0.14.0rc1"), ("0.14.0rc1", "0.14.0rc10"), ("0.14.0rc1", "0.14.0")]
)
def test_a_similar_version_does_not_end_the_wait(tmp_path: Path, version: str, published: str) -> None:
    outcome = wait_for_pypi(tmp_path, version, published)
    assert outcome.returncode != 0
    assert "::error::" in outcome.log


# Installs into a virtual environment the version that is asked for, and `$UNNAMED` for each package
# that nobody named. That is what pip and uv do inside the range of a dependency.
CHOOSE = r"""
    choose() {
      local others="$BASE" wanted name
      case "$*" in *"[gui,mcp]"*) others="$FULL" ;; esac
      echo "annotated-types==0.7.0"
      for wanted in "$@"; do
        case "$wanted" in
          --*) ;;
          *==*) echo "${wanted/\[gui,mcp\]/}" ;;
          *) echo "$wanted==$UNNAMED" ;;
        esac
      done
      for name in $others; do
        case " $* " in *" $name=="*) ;; *) echo "$name==$UNNAMED" ;; esac
      done
    }
"""
ENVIRONMENT = {
    "python": r"""
        [ "$1 $2" = "-m venv" ] || exit 98
        mkdir -p "$3/bin"
        cp "${0%/*}/venv-pip" "$3/bin/pip"
        cp "${0%/*}/venv-evidentia" "$3/bin/evidentia"
    """,
    "venv-pip": CHOOSE
    + r"""
        venv="${0%/bin/*}"
        case "$1" in
          freeze) echo "$(< "$venv/installed")" ;;
          install) shift; choose "$@" > "$venv/installed" ;;
          *) exit 98 ;;
        esac
    """,
    "venv-evidentia": r"""
        while IFS= read -r line; do
          case "$line" in evidentia==*) version="${line#*==}" ;; esac
        done < "${0%/bin/*}/installed"
        echo "Evidentia v${REPORTED:-$version}"
        echo "Python 3.13.18"
    """,
    "uv": CHOOSE
    + r"""
        [ "$1 $2 $3" = "pip install --python" ] || exit 98
        venv="$4"
        shift 4
        choose "$@" > "$venv/installed"
    """,
}


def install(root: Path, version: str, *, latest_final: str, unnamed: str, **changes: str) -> Outcome:
    runner = {"UNNAMED": unnamed, "BASE": " ".join(BASE), "FULL": " ".join(FULL), **changes}
    index = f'[ "$*" = "index versions evidentia" ] || exit 98; echo "evidentia ({latest_final})"; echo "Available versions: {latest_final}, 0.1.0"'
    given = {"needs.resolve.outputs.version": version}
    tools = {**ENVIRONMENT, "pip": index}
    return run_step(root, SMOKE, "pypi-install-smoke", "Install with", given=given, runner=runner, tools=tools)


def wanted(outcome: Outcome) -> dict[str, list[set[str]]]:
    """What each installer was asked for, in the order of the calls."""
    return {
        "pip": [set(call) for call in outcome.calls_of("pip", "install")],
        "uv": [set(call[1:]) for call in outcome.calls_of("uv", "pip", "install", "--python")],
    }


def test_the_latest_final_release_is_installed_by_one_name(tmp_path: Path) -> None:
    outcome = install(tmp_path, "0.14.0", latest_final="0.14.0", unnamed="0.14.0")
    assert outcome.returncode == 0, outcome.log
    as_users_type_it = [{"evidentia==0.14.0"}, {"evidentia[gui,mcp]==0.14.0"}]
    assert wanted(outcome) == {"pip": as_users_type_it, "uv": as_users_type_it}


@pytest.mark.parametrize(
    ("version", "latest_final", "unnamed"),
    [("0.14.0rc1", "0.13.3", "0.14.0rc2"), ("0.14.0rc1", "0.14.0", "0.14.0"), ("0.13.1", "0.13.3", "0.13.3")],
)
def test_any_other_version_is_installed_by_every_name(
    tmp_path: Path, version: str, latest_final: str, unnamed: str
) -> None:
    outcome = install(tmp_path, version, latest_final=latest_final, unnamed=unnamed)
    assert outcome.returncode == 0, outcome.log
    every_name = [
        {f"evidentia=={version}", *(f"{name}=={version}" for name in BASE)},
        {f"evidentia[gui,mcp]=={version}", *(f"{name}=={version}" for name in FULL)},
    ]
    assert wanted(outcome) == {"pip": every_name, "uv": every_name}


def test_a_package_at_another_version_fails(tmp_path: Path) -> None:
    outcome = install(tmp_path, "0.14.0", latest_final="0.14.0", unnamed="0.13.3")
    assert outcome.returncode != 0
    assert "::error::" in outcome.log
    assert "evidentia-core==0.13.3" in outcome.log


def test_a_missing_package_fails(tmp_path: Path) -> None:
    less = " ".join(BASE - {"evidentia-eval"})
    outcome = install(tmp_path, "0.14.0", latest_final="0.14.0", unnamed="0.14.0", BASE=less)
    assert outcome.returncode != 0
    assert "::error::" in outcome.log


def test_a_command_that_reports_another_version_fails(tmp_path: Path) -> None:
    outcome = install(tmp_path, "0.14.0", latest_final="0.14.0", unnamed="0.14.0", REPORTED="0.14.0rc1")
    assert outcome.returncode != 0
    assert "::error::" in outcome.log


def run_the_image(root: Path, version: str, reported: str) -> Outcome:
    docker = f'if [ "$1" = run ]; then echo "Evidentia v{reported}"; echo "Python 3.13.18"; fi'
    given = {"needs.resolve.outputs.version": version}
    return run_step(root, SMOKE, "container-smoke", "Pull published", given=given, tools={"docker": docker})


@pytest.mark.parametrize("version", ["0.14.0", "0.14.0rc1"])
def test_the_image_has_to_report_the_version_of_its_tag(tmp_path: Path, version: str) -> None:
    outcome = run_the_image(tmp_path, version, version)
    assert outcome.returncode == 0, outcome.log
    assert outcome.calls_of("docker", "pull") == [[f"{IMAGE}:v{version}"]]
    assert outcome.calls_of("docker", "run") == [["--rm", f"{IMAGE}:v{version}", "version"]]


@pytest.mark.parametrize(("version", "reported"), [("0.14.0", "0.14.0rc1"), ("0.14.0rc1", "0.14.0rc10")])
def test_an_image_with_a_similar_version_fails(tmp_path: Path, version: str, reported: str) -> None:
    outcome = run_the_image(tmp_path, version, reported)
    assert outcome.returncode != 0
    assert "::error::" in outcome.log


KIT = "evidentia-acceptance-kit.py"


def get_the_kit(root: Path, version: str, *, content: str = "the kit", curl: str = "", gh: str = ":") -> Outcome:
    """Download the kit from a Release page whose checksum file belongs to the text "the kit"."""
    digest = hashlib.sha256(b"the kit\n").hexdigest()
    page = f"""
        while [ "$1" != "--output" ]; do shift; done
        case "$3" in
          *.sha256) echo "{digest}  {KIT}" > "$2" ;;
          *) echo "{content}" > "$2" ;;
        esac
    """
    given = {"needs.resolve.outputs.version": version, "github.token": "a-token"}
    runner = {"GITHUB_REPOSITORY": "Polycentric-Labs/evidentia"}
    tools = {"curl": curl or page, "gh": gh}
    return run_step(root, SMOKE, "acceptance-kit", "Get the kit", given=given, runner=runner, tools=tools)


@pytest.mark.parametrize("version", ["0.14.0", "0.14.0rc1", "0.14.3", "0.20.0", "1.0.0"])
def test_the_kit_comes_from_the_page_of_the_release(tmp_path: Path, version: str) -> None:
    outcome = get_the_kit(tmp_path, version)
    assert outcome.returncode == 0, outcome.log
    page = f"https://github.com/Polycentric-Labs/evidentia/releases/download/v{version}"
    assert [call[-1] for call in outcome.calls_of("curl")] == [f"{page}/{KIT}", f"{page}/{KIT}.sha256"]
    assert outcome.calls_of("gh") == [["attestation", "verify", KIT, "-R", "Polycentric-Labs/evidentia"]]
    assert outcome.outputs == {"present": "true"}


@pytest.mark.parametrize("version", ["0.7.16", "0.9.1", "0.10.5", "0.13.3"])
def test_a_release_from_before_the_kit_has_nothing_to_run(tmp_path: Path, version: str) -> None:
    outcome = get_the_kit(tmp_path, version)
    assert outcome.returncode == 0, outcome.log
    assert "::notice::" in outcome.log
    assert outcome.calls_of("curl") == []
    assert outcome.outputs == {}


@pytest.mark.parametrize(
    "fault",
    [
        {"content": "another file"},
        {"curl": "echo 'curl: (22) The requested URL returned error: 404' >&2; exit 22"},
        {"gh": "echo 'no attestations found' >&2; exit 1"},
    ],
    ids=["damaged", "not on the page", "not from the release workflow"],
)
def test_a_kit_that_is_not_the_one_of_the_release_fails(tmp_path: Path, fault: dict[str, str]) -> None:
    outcome = get_the_kit(tmp_path, "0.14.0", **fault)
    assert outcome.returncode != 0
    assert outcome.outputs == {}


@pytest.mark.parametrize(
    ("target", "what"),
    [("packages", ["--install", "0.14.0rc1"]), ("image", ["--image", f"{IMAGE}:v0.14.0rc1"])],
)
def test_the_answer_of_the_kit_is_the_answer_of_the_job(tmp_path: Path, target: str, what: list[str]) -> None:
    given = {"needs.resolve.outputs.version": "0.14.0rc1", "matrix.target": target}
    outcome = run_step(tmp_path, SMOKE, "acceptance-kit", "Run the kit", given=given, tools={"python": "exit 3"})
    assert outcome.returncode == 3
    assert outcome.calls_of("python") == [[KIT, *what, "--report-dir", "acceptance-report"]]
    assert target in workflow(SMOKE)["jobs"]["acceptance-kit"]["strategy"]["matrix"]["target"]


AFTER_A_GOOD_CANDIDATE = {
    "MARKED": "true",
    "LATEST_RELEASE": "v0.13.3",
    "UNNAMED": "0.13.3",
    "LATEST_IMAGE": "sha256:final",
}


def check_candidate(root: Path, changes: Mapping[str, str]) -> Outcome:
    tools = {
        **ENVIRONMENT,
        "gh": r"""
            case "$*" in
              "api repos/Polycentric-Labs/evidentia/releases/tags/v0.14.0rc1 --jq .prerelease") echo "$MARKED" ;;
              "api repos/Polycentric-Labs/evidentia/releases/latest --jq .tag_name") echo "$LATEST_RELEASE" ;;
              *) exit 98 ;;
            esac
        """,
        "docker": r"""
            [ "$1 $2 $3" = "buildx imagetools inspect" ] || exit 98
            case "$4" in
              ghcr.io/polycentric-labs/evidentia:latest) echo "$LATEST_IMAGE" ;;
              ghcr.io/polycentric-labs/evidentia:v0.13.3) echo sha256:final ;;
              ghcr.io/polycentric-labs/evidentia:v0.14.0rc1) echo sha256:candidate ;;
              *) exit 98 ;;
            esac
        """,
    }
    given = {"needs.resolve.outputs.version": "0.14.0rc1", "github.token": "a-token"}
    runner = {
        "GITHUB_REPOSITORY": "Polycentric-Labs/evidentia",
        "BASE": " ".join(BASE),
        "FULL": "",
        **AFTER_A_GOOD_CANDIDATE,
        **changes,
    }
    return run_step(root, SMOKE, "candidate-stays-apart", "Check that", given=given, runner=runner, tools=tools)


def test_a_candidate_that_stays_apart_passes(tmp_path: Path) -> None:
    outcome = check_candidate(tmp_path, {})
    assert outcome.returncode == 0, outcome.log
    assert "::error::" not in outcome.log
    assert outcome.calls_of("pip", "install") == [["--quiet", "evidentia"]]


@pytest.mark.parametrize(
    "fault",
    [
        {"MARKED": "false"},
        {"LATEST_RELEASE": "v0.14.0rc1"},
        {"UNNAMED": "0.14.0rc1"},
        {"LATEST_IMAGE": "sha256:candidate"},
    ],
    ids=lambda fault: next(iter(fault)),
)
def test_a_candidate_that_became_the_current_release_fails(tmp_path: Path, fault: Mapping[str, str]) -> None:
    outcome = check_candidate(tmp_path, fault)
    assert outcome.returncode != 0
    assert "::error::" in outcome.log


def test_the_checks_report_every_fault_of_a_candidate(tmp_path: Path) -> None:
    outcome = check_candidate(tmp_path, {"MARKED": "false", "UNNAMED": "0.14.0rc1", "LATEST_IMAGE": "sha256:candidate"})
    assert outcome.returncode != 0
    assert outcome.log.count("::error::") == 3
