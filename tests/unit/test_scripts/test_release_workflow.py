"""release.yml calls neither a release candidate nor a patch of an older line the current release."""

from __future__ import annotations

import hashlib
import re
import shlex
import shutil
import tomllib
from itertools import pairwise
from pathlib import Path

import pytest
from packaging.requirements import Requirement

from ._releases import CANDIDATES, FINALS, NOT_VERSIONS, siblings
from ._workflow_step import ROOT, Outcome, find_step, run_step, workflow

RELEASE = "release.yml"
CANONICAL = "Polycentric-Labs/evidentia"
IMAGE = "ghcr.io/polycentric-labs/evidentia"
DIGEST = "sha256:" + "ab" * 32
REQUIREMENTS_ASSET = "evidentia-container-requirements.txt"
KIT_ASSETS = ["evidentia-acceptance-kit.py", "evidentia-acceptance-kit.py.sha256"]
BUILD_BACKEND = ".github/workflows/requirements/release-build.txt"


def guard(root: Path, ref: str, *, event: str = "push", repository: str = CANONICAL) -> Outcome:
    runner = {"GITHUB_EVENT_NAME": event, "GITHUB_REPOSITORY": repository, "GITHUB_REF": ref}
    outcome = run_step(root, RELEASE, "tag-guard", "Check repository", runner=runner)
    assert outcome.returncode == 0, outcome.log
    return outcome


@pytest.mark.parametrize(("version", "prerelease"), [(v, "false") for v in FINALS] + [(v, "true") for v in CANDIDATES])
def test_the_guard_accepts_the_two_forms_and_tells_them_apart(tmp_path: Path, version: str, prerelease: str) -> None:
    outcome = guard(tmp_path, f"refs/tags/v{version}")
    assert outcome.outputs == {"publishable": "true", "prerelease": prerelease}


@pytest.mark.parametrize("tag", [f"v{version}" for version in NOT_VERSIONS] + ["", "1.0.0", "V1.0.0", "vv1.0.0"])
def test_the_guard_refuses_every_other_tag(tmp_path: Path, tag: str) -> None:
    assert guard(tmp_path, f"refs/tags/{tag}").outputs == {"publishable": "false", "prerelease": "false"}


@pytest.mark.parametrize("tag", ["v0.14.0", "v0.14.0rc1"])
@pytest.mark.parametrize(
    ("event", "repository", "ref"),
    [
        ("workflow_dispatch", CANONICAL, "refs/tags/{tag}"),
        ("schedule", CANONICAL, "refs/tags/{tag}"),
        ("push", "someone/evidentia", "refs/tags/{tag}"),
        ("push", CANONICAL, "refs/heads/{tag}"),
        ("push", CANONICAL, "refs/heads/refs/tags/{tag}"),
        ("push", CANONICAL, "{tag}"),
    ],
)
def test_only_a_pushed_tag_of_this_repository_publishes(
    tmp_path: Path, tag: str, event: str, repository: str, ref: str
) -> None:
    outcome = guard(tmp_path, ref.format(tag=tag), event=event, repository=repository)
    assert outcome.outputs == {"publishable": "false", "prerelease": "false"}


def commands_on_distributions(file: str) -> list[str]:
    """The commands of a file that build the distributions or check them, without the output folder."""
    text = (ROOT / file).read_text(encoding="utf-8")
    if file.endswith(".json"):
        text = "\n".join(re.findall(r'"command": "(.*)"', text)).replace(" && ", "\n")
    return re.findall(r"^ *(?:run: )?(uv build .*?|uvx .*twine check .*)(?: -o dist-verify)?$", text, re.MULTILINE)


@pytest.mark.parametrize("gate", ["docs/release-checklist.md", ".vscode/tasks.json"])
def test_a_local_gate_builds_and_checks_the_distributions_like_the_release(gate: str) -> None:
    """With another build backend or another twine, a local gate says nothing about the release."""
    release = commands_on_distributions(".github/workflows/release.yml")
    build = f"uv build --all-packages --build-constraints {BUILD_BACKEND} --require-hashes"
    assert [command for command in release if command.startswith("uv build")] == [build, build]
    assert len(release) == 4
    assert set(commands_on_distributions(gate)) == set(release)


def test_every_package_accepts_the_build_backend_of_the_release() -> None:
    """No CI job before the release builds with it, so a package with a higher floor would stop the release."""
    locked = dict(re.findall(r"^([\w-]+)==(\S+)", (ROOT / BUILD_BACKEND).read_text(encoding="utf-8"), re.MULTILINE))
    projects = [tomllib.loads(path.read_text(encoding="utf-8")) for path in ROOT.glob("packages/*/pyproject.toml")]
    requirements = [Requirement(text) for project in projects for text in project["build-system"]["requires"]]
    assert len(requirements) >= len(projects) >= 8
    for requirement in requirements:
        assert requirement.specifier.contains(locked[requirement.name]), requirement


def compile_requirements(root: Path, version: str) -> Outcome:
    """Run the step with a stand-in for pip-compile that pins the first line of its input."""
    (root / "work/dist").mkdir(parents=True)
    (root / f"work/dist/evidentia-{version}-py3-none-any.whl").touch()
    outcome = run_step(
        root,
        RELEASE,
        "build",
        "Regenerate hash-pinned",
        given={"steps.version.outputs.semver": version},
        tools={"docker": "head -n 1 docker/requirements.in > docker/requirements.txt"},
    )
    assert outcome.returncode == 0, outcome.log
    return outcome


def test_a_final_release_resolves_from_the_same_input_as_before(tmp_path: Path) -> None:
    compile_requirements(tmp_path, "0.14.0")
    written = (tmp_path / "work/docker/requirements.in").read_text(encoding="utf-8")
    assert written == "evidentia[gui]==0.14.0\nurllib3>=2.8.0\nfilelock>=4.4.2\n"


def test_a_candidate_names_every_sibling_at_its_own_version(tmp_path: Path) -> None:
    compile_requirements(tmp_path, "0.14.0rc1")
    written = (tmp_path / "work/docker/requirements.in").read_text(encoding="utf-8").splitlines()
    assert written[:3] == ["evidentia[gui]==0.14.0rc1", "urllib3>=2.8.0", "filelock>=4.4.2"]
    assert sorted(written[3:]) == sorted(f"{name}==0.14.0rc1" for name in siblings("gui"))


def test_no_third_party_package_may_become_a_pre_release() -> None:
    lines = find_step(RELEASE, "build", "Regenerate hash-pinned")["run"].splitlines()
    commands = "\n".join(line for line in lines if not line.lstrip().startswith("#"))
    assert not re.search(r"--pre\b|--prerelease|PIP_PRE|UV_PRERELEASE", commands)


@pytest.mark.parametrize("version", ["0.14.0", "0.14.0rc1"])
def test_the_requirements_of_the_image_become_an_asset(tmp_path: Path, version: str) -> None:
    compile_requirements(tmp_path, version)
    asset = tmp_path / "work" / REQUIREMENTS_ASSET
    assert asset.read_bytes() == (tmp_path / "work/docker/requirements.txt").read_bytes()
    assert REQUIREMENTS_ASSET in find_step(RELEASE, "build", "Upload release-dist")["with"]["path"].split()


def run_the_built_image(root: Path, version: str, reported: str) -> Outcome:
    docker = f"""
        case "$1" in
          image) echo linux/amd64 ;;
          run) echo "Evidentia v{reported}"; echo "Python 3.13.18" ;;
          *) exit 98 ;;
        esac
    """
    step, given = "Smoke test \u2014 `evidentia version`", {"steps.version.outputs.semver": version}
    return run_step(root, RELEASE, "build", step, given=given, tools={"docker": docker})


@pytest.mark.parametrize("version", ["0.14.0", "0.14.0rc1"])
def test_the_built_image_has_to_report_the_version_of_the_release(tmp_path: Path, version: str) -> None:
    outcome = run_the_built_image(tmp_path, version, version)
    assert outcome.returncode == 0, outcome.log
    assert outcome.calls_of("docker", "run") == [["--rm", "evidentia:rc", "version"]]


@pytest.mark.parametrize(
    ("version", "reported"),
    [("0.14.0", "0.14.0rc1"), ("0.14.0rc1", "0.14.0rc12"), ("0.14.0rc1", "0.14.0"), ("0.14.1", "0.14.10")],
)
def test_a_built_image_with_a_similar_version_fails(tmp_path: Path, version: str, reported: str) -> None:
    outcome = run_the_built_image(tmp_path, version, reported)
    assert outcome.returncode != 0
    assert f"::error::image version does not match {version}" in outcome.log


def decide(root: Path, tag: str, prerelease: str, github: str) -> Outcome:
    """Ask whether the release becomes the latest one. ``github`` stands for the call to GitHub."""
    scripts = root / "work/scripts"
    scripts.mkdir(parents=True, exist_ok=True)
    for name in ("is_latest_release.py", "release_version.py"):
        shutil.copy(ROOT / "scripts" / name, scripts)
    given = {
        "github.token": "a-token",
        "needs.tag-guard.outputs.prerelease": prerelease,
        "steps.version.outputs.tag": tag,
    }
    runner = {"GITHUB_REPOSITORY": CANONICAL}
    return run_step(
        root, RELEASE, "publish-container", "Decide whether", given=given, runner=runner, tools={"gh": github}
    )


def marked(tag: str) -> str:
    """GitHub's answer while ``tag`` has the mark of the latest release."""
    return f'[ "$*" = "api repos/{CANONICAL}/releases/latest --jq .tag_name" ] || exit 98; echo {tag}'


@pytest.mark.parametrize(
    ("tag", "now", "latest"),
    [
        ("v1.1.0", "v1.0.9", "true"),
        ("v1.0.10", "v1.0.9", "true"),
        ("v2.0.0", "v1.10.0", "true"),
        ("v1.1.0", "v1.1.0", "true"),  # another attempt, after the Release was created
        ("v1.1.0", "v1.1.0rc2", "true"),  # a candidate that somebody took the pre-release mark from
        ("v1.0.4", "v1.1.0", "false"),
        ("v1.9.1", "v1.10.0", "false"),
        ("v1.10.9", "v2.0.0", "false"),
    ],
)
def test_a_release_is_the_latest_unless_a_newer_one_is_out(tmp_path: Path, tag: str, now: str, latest: str) -> None:
    outcome = decide(tmp_path, tag, "false", marked(now))
    assert outcome.returncode == 0, outcome.log
    assert outcome.outputs == {"latest": latest}


def test_a_candidate_is_never_the_latest(tmp_path: Path) -> None:
    outcome = decide(tmp_path, "v1.2.0rc1", "true", marked("v1.1.0"))
    assert outcome.returncode == 0, outcome.log
    assert outcome.outputs == {"latest": "false"}


@pytest.mark.parametrize("github", ["exit 1", "echo '{}'; exit 1", ":", "echo null", "echo nightly", "echo v1.1"])
def test_the_release_stops_without_an_answer_from_github(tmp_path: Path, github: str) -> None:
    outcome = decide(tmp_path, "v1.0.4", "false", github)
    assert outcome.returncode != 0
    assert outcome.outputs == {}


@pytest.mark.parametrize("prerelease", ["", "True", "yes"])
def test_the_release_stops_while_its_kind_is_unknown(tmp_path: Path, prerelease: str) -> None:
    outcome = decide(tmp_path, "v0.14.0rc1", prerelease, marked("v0.13.3"))
    assert outcome.returncode != 0
    assert outcome.outputs == {}


def push(root: Path, tag: str, latest: str) -> Outcome:
    given = {"steps.version.outputs.tag": tag, "steps.latest.outputs.latest": latest}
    tools = {"docker": f'if [ "$1" = buildx ]; then echo {DIGEST}; fi'}
    return run_step(root, RELEASE, "publish-container", "Tag + push", given=given, tools=tools)


@pytest.mark.parametrize(
    ("tag", "latest", "refs"),
    [
        ("v1.1.0", "true", [f"{IMAGE}:v1.1.0", f"{IMAGE}:latest"]),
        ("v1.0.4", "false", [f"{IMAGE}:v1.0.4"]),
        ("v1.2.0rc1", "false", [f"{IMAGE}:v1.2.0rc1"]),
    ],
)
def test_only_the_latest_release_moves_latest(tmp_path: Path, tag: str, latest: str, refs: list[str]) -> None:
    outcome = push(tmp_path, tag, latest)
    assert outcome.returncode == 0, outcome.log
    assert outcome.calls_of("docker", "tag") == [["evidentia:rc", ref] for ref in refs]
    assert outcome.calls_of("docker", "push") == [[ref] for ref in refs]
    assert outcome.outputs == {"digest": DIGEST}


@pytest.mark.parametrize("latest", ["", "True", "yes"])
def test_nothing_is_pushed_before_the_decision(tmp_path: Path, latest: str) -> None:
    outcome = push(tmp_path, "v1.0.4", latest)
    assert outcome.returncode != 0
    assert outcome.calls_of("docker") == []


def assemble_body(
    root: Path,
    version: str,
    changes: str = "- A change that readers have to know.\n" * 40,
    *,
    latest: bool | None = None,
) -> Outcome:
    work = root / "work"
    (work / "scripts").mkdir(parents=True)
    shutil.copy(ROOT / "scripts/extract_changelog_block.py", work / "scripts")
    changelog = f"## [Unreleased]\n\n## [{version}] - 2026-12-25\n\n{changes}\n## [0.13.3] - 2026-12-01\n"
    (work / "CHANGELOG.md").write_text(changelog, encoding="utf-8")
    given = {
        "steps.version.outputs.semver": version,
        "steps.version.outputs.tag": f"v{version}",
        "steps.push.outputs.digest": DIGEST,
        "steps.latest.outputs.latest": str("rc" not in version if latest is None else latest).lower(),
        "needs.tag-guard.outputs.prerelease": "true" if "rc" in version else "false",
    }
    return run_step(root, RELEASE, "publish-container", "Assemble Release body", given=given)


def release_body(root: Path, version: str, *, latest: bool | None = None) -> str:
    outcome = assemble_body(root, version, latest=latest)
    assert outcome.returncode == 0, outcome.log
    return (root / "work/release-body.md").read_text(encoding="utf-8")


def test_the_page_of_a_candidate_begins_with_what_it_is(tmp_path: Path) -> None:
    first = release_body(tmp_path, "0.14.0rc1").splitlines()[0]
    assert "release candidate" in first
    assert "testing" in first
    assert "not the current release" in first


def test_below_the_note_both_kinds_have_the_same_page(tmp_path: Path) -> None:
    final = release_body(tmp_path / "final", "0.14.0")
    note, heading, rest = release_body(tmp_path / "candidate", "0.14.0rc1").partition("## Highlights\n")
    latest = f"- `{IMAGE}:latest`\n"
    assert final.startswith("## Highlights\n")
    assert final.count(latest) == 1
    assert heading + rest == final.replace(latest, "").replace("0.14.0", "0.14.0rc1")
    assert ":latest" not in note


def test_the_page_of_an_older_line_names_no_latest_image(tmp_path: Path) -> None:
    latest = release_body(tmp_path / "latest", "1.0.4")
    older = release_body(tmp_path / "older", "1.0.4", latest=False)
    line = f"- `{IMAGE}:latest`\n"
    assert latest.count(line) == 1
    assert older == latest.replace(line, "")


def test_the_install_commands_of_a_candidate_name_every_package(tmp_path: Path) -> None:
    note = release_body(tmp_path, "0.14.0rc1").partition("## Highlights")[0]
    [pip] = re.findall(r"^pip install (.+)$", note, re.MULTILINE)
    [uv] = re.findall(r"^uv pip install (.+)$", note, re.MULTILINE)
    assert sorted(shlex.split(pip)) == sorted(f"{name}==0.14.0rc1" for name in {"evidentia", *siblings()})
    assert uv == pip
    assert '`"evidentia[gui,mcp]==0.14.0rc1"`' in note
    for name in siblings("gui", "mcp") - siblings():
        assert f"`{name}==0.14.0rc1`" in note


@pytest.mark.parametrize("version", ["0.14.0", "0.14.0rc1"])
def test_a_long_changelog_leaves_room_for_the_commands(tmp_path: Path, version: str) -> None:
    """GitHub takes 125,000 characters, and the action that makes the page cuts off the end of a longer text."""
    entry = "- **A change that readers have to know.** " + "It takes many words to explain. " * 20 + "\n"
    outcome = assemble_body(tmp_path, version, "### Changed\n\n" + entry * 300)
    assert outcome.returncode == 0, outcome.log
    body = (tmp_path / "work/release-body.md").read_text(encoding="utf-8")
    assert len(body) <= 125_000
    assert body.count("- **A change that readers have to know.**\n") == 300
    assert f"cosign verify {IMAGE}:v{version} " in body


@pytest.mark.parametrize("version", ["0.14.0", "0.14.0rc1"])
def test_the_commands_that_check_a_release_carry_its_own_version(tmp_path: Path, version: str) -> None:
    body = release_body(tmp_path, version)
    for published in (
        f"cosign verify {IMAGE}:v{version} ",
        f"release.yml@refs/tags/v{version}'",
        f"gh attestation verify oci://{IMAGE}:v{version} ",
        f'"pypi:evidentia-{version}-py3-none-any.whl"',
        f"- Digest: `{DIGEST}`",
    ):
        assert body.count(published) == 1, published
    assert not re.search(r"__[A-Z]+__", body)


@pytest.mark.parametrize("version", ["0.14.0", "0.14.0rc1"])
def test_a_stub_changelog_block_is_refused(tmp_path: Path, version: str) -> None:
    outcome = assemble_body(tmp_path, version, "- Fixes.\n")
    assert outcome.returncode != 0
    assert "::error::" in outcome.log


def create_release(root: Path, version: str, *, latest: bool) -> list[str]:
    [step] = [
        step
        for step in workflow(RELEASE)["jobs"]["publish-container"]["steps"]
        if "action-gh-release" in step.get("uses", "") or "gh release create" in step.get("run", "")
    ]
    assert "if" not in step, "one step for every kind of release, so that a candidate tries it too"
    outcome = run_step(
        root,
        RELEASE,
        "publish-container",
        step["name"],
        given={
            "github.token": "a-token",
            "steps.version.outputs.tag": f"v{version}",
            "steps.latest.outputs.latest": str(latest).lower(),
            "needs.tag-guard.outputs.prerelease": str("rc" in version).lower(),
        },
        runner={"GITHUB_REPOSITORY": CANONICAL},
        tools={"gh": ":"},
    )
    assert outcome.returncode == 0, outcome.log
    [arguments] = outcome.calls_of("gh", "release", "create")
    return arguments


@pytest.mark.parametrize(
    ("version", "latest", "marks"),
    [
        ("0.14.0rc1", False, {"--prerelease=true", "--latest=false"}),
        ("0.14.0", True, {"--prerelease=false", "--latest=true"}),
        ("0.13.4", False, {"--prerelease=false", "--latest=false"}),
    ],
)
def test_a_release_gets_the_marks_that_were_decided(
    tmp_path: Path, version: str, latest: bool, marks: set[str]
) -> None:
    arguments = create_release(tmp_path, version, latest=latest)
    assert arguments[0] == f"v{version}"
    assert {argument for argument in arguments if argument.startswith(("--prerelease", "--latest"))} == marks
    assert "--verify-tag" in arguments
    options = dict(pairwise(arguments))
    assert options["--repo"] == CANONICAL
    assert options["--title"] == f"v{version}"
    assert options["--notes-file"] == "release-body.md"
    files = ["evidentia-sbom.cdx.json", "evidentia.intoto.jsonl", REQUIREMENTS_ASSET, *KIT_ASSETS]
    assert arguments[-5:] == files


def test_the_files_of_a_build_last_until_the_last_approval() -> None:
    """Without the image, a release that is half published cannot be finished."""
    uploads = [
        step["with"]["retention-days"]
        for job in workflow(RELEASE)["jobs"].values()
        for step in job["steps"]
        if "actions/upload-artifact" in step.get("uses", "")
    ]
    assert len(uploads) >= 3
    assert min(uploads) >= 30


def test_the_acceptance_kit_of_the_tag_reaches_the_release(tmp_path: Path) -> None:
    script = tmp_path / "work/scripts/acceptance_kit.py"
    script.parent.mkdir(parents=True)
    script.write_bytes(b"print('the kit')\n")
    outcome = run_step(tmp_path, RELEASE, "build", "Prepare the acceptance kit")
    assert outcome.returncode == 0, outcome.log
    kit, checksum = (tmp_path / "work" / name for name in KIT_ASSETS)
    assert kit.read_bytes() == script.read_bytes()
    # Git Bash marks a binary file with an asterisk.
    assert checksum.read_text(encoding="utf-8").replace("*", "").split() == [
        hashlib.sha256(script.read_bytes()).hexdigest(),
        KIT_ASSETS[0],
    ]
    carried = find_step(RELEASE, "build", "Upload release-dist")["with"]["path"].split()
    assert set(KIT_ASSETS) < set(carried)
    attested = find_step(RELEASE, "publish-pypi", "Generate SLSA")["with"]["subject-path"].split()
    assert KIT_ASSETS[0] in attested


@pytest.mark.parametrize("version", ["0.14.0", "0.14.0rc1"])
def test_the_page_points_to_the_guide_of_the_kit(tmp_path: Path, version: str) -> None:
    body = release_body(tmp_path, version)
    assert f"`{KIT_ASSETS[0]}`" in body
    assert f"/blob/v{version}/docs/acceptance-kit.md)" in body
