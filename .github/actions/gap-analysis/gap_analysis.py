"""The steps of the gap analysis action. action.yml calls ``gap_analysis.py <step>``.

Only the standard library is used, because the first step runs before anything is installed.
The inputs arrive as environment variables, so no shell ever reads their text. What a later step
has to know is kept in a JSON file in the temporary folder of the runner.
"""

from __future__ import annotations

import hashlib
import json
import os
import posixpath
import re
import secrets
import shlex
import shutil
import subprocess
import sys
from itertools import pairwise
from pathlib import Path, PurePath, PurePosixPath
from typing import Any

NAME = "evidentia-gap-analysis"
REPORT, BASELINE = "gap-report.json", "baseline-gap-report.json"
DIFF, MARKDOWN = "diff.json", "diff.md"
OSCAL, BUNDLE = "oscal-ar.json", "oscal-ar.sigstore.json"

# How a comparison can end, and the exit code of the last step. docs/exit-codes.md has the codes.
RESULTS = {
    "no-regression": ("No regression", 0),
    "regression": ("Compliance regression", 3),
    "incomplete": ("Comparison incomplete", 4),
    "not-compared": ("Nothing was compared", 5),
}
FAILED = "Evidentia failed"


class Stop(Exception):
    """The run cannot go on. The message says what helps."""

    def __init__(self, title: str, message: str, code: int = 1):
        super().__init__(message)
        self.title, self.message, self.code = title, message, code


class NoBase(Exception):
    """The base commit cannot be analyzed. The text says why, and what helps."""


class NewInventory(NoBase):
    """The base commit has the inventory under no name."""


# ── what GitHub reads ────────────────────────────────────────────────────────


def annotate(level: str, title: str, message: str) -> None:
    """Show a message on the page of the run and on the pull request, where Markdown means nothing."""
    message = message.replace("`", "")

    def escaped(text: str, signs: str) -> str:
        return "".join(f"%{ord(sign):02X}" if sign in signs else sign for sign in text)

    print(f"::{level} title={escaped(title, '%:,' + chr(13) + chr(10))}::{escaped(message, '%' + chr(13) + chr(10))}")
    sys.stdout.flush()


def set_output(name: str, value: object) -> None:
    end = f"end-{secrets.token_hex(8)}"
    with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf-8", newline="\n") as file:
        file.write(f"{name}<<{end}\n{value}\n{end}\n")


def summarize(text: str) -> None:
    """Add to the job summary, which GitHub drops when it is larger than one MiB."""
    with open(os.environ["GITHUB_STEP_SUMMARY"], "a", encoding="utf-8", newline="\n") as file:
        file.write(shortened(text, 250_000, f"The rest is in {MARKDOWN} in the artifact of this run.") + "\n")


def shortened(text: str, limit: int, rest: str) -> str:
    if len(text) <= limit:
        return text
    end = text.rfind("\n", 0, limit)
    return f"{text[: end if end > 0 else limit]}\n\n{rest}"


def code(text: object) -> str:
    """Markdown that shows ``text`` as it is."""
    return "`" + re.sub(r"[`\r\n]+", " ", str(text)) + "`"


# ── what the steps share ─────────────────────────────────────────────────────


def given(name: str) -> str:
    return os.environ.get("INPUT_" + name.upper().replace("-", "_"), "").strip("\r\n")


def switch(name: str, *, default: bool) -> bool:
    text = given(name).strip().lower()
    if text not in ("", "true", "false"):
        raise Stop(f"Input {name}", f"It is {text!r}, and it can only be 'true' or 'false'.", 2)
    return text == "true" if text else default


def path_from(name: str) -> Path:
    """The path in an input. A relative one starts in the workspace, as it does in every step."""
    return Path(os.path.abspath(os.path.join(os.environ["GITHUB_WORKSPACE"], given(name))))


def event_payload() -> dict[str, Any]:
    payload: dict[str, Any] = json.loads(Path(os.environ["GITHUB_EVENT_PATH"]).read_text(encoding="utf-8"))
    return payload


def load() -> dict[str, Any]:
    run: dict[str, Any] = json.loads(Path(os.environ["STATE"]).read_text(encoding="utf-8"))
    return run


def save(run: dict[str, Any]) -> None:
    Path(run["folder"], "state.json").write_text(json.dumps(run), encoding="utf-8")


def digest(*parts: object) -> str:
    return hashlib.sha256(json.dumps(parts).encode()).hexdigest()[:12]


def read_report(path: Path) -> dict[str, Any]:
    report = json.loads(path.read_text(encoding="utf-8"))
    if not all(isinstance(report[key], list) for key in ("gaps", "frameworks_analyzed")):
        raise TypeError("the gaps and the frameworks are not lists")
    return dict(report)


def keep(run: dict[str, Any], file: Path) -> None:
    """Copy a result to the folder that is uploaded. The upload skips a folder like .evidentia-out."""
    if not file.is_file():
        raise Stop(FAILED, f"The command reported success and did not write {file.name}.")
    folder = Path(run["folder"], "upload")
    folder.mkdir(exist_ok=True)
    shutil.copyfile(file, folder / file.name)


def clean_environment() -> dict[str, str]:
    """The environment without the variables that make Python import files of the repository."""
    return {name: value for name, value in os.environ.items() if name not in ("PYTHONPATH", "PYTHONHOME")}


def evidentia(run: dict[str, Any], *arguments: str, folder: str | Path = "", **variables: str) -> int:
    """Run the tool. Its output can quote the pull request, so GitHub must not look for commands in it."""
    token = secrets.token_hex(16)
    print(f"::stop-commands::{token}\n+ evidentia {shlex.join(arguments)}", flush=True)
    environment = {
        **clean_environment(),
        "COLUMNS": "160",
        "EVIDENTIA_GAP_STORE_DIR": str(Path(run["folder"], "gap-store")),
        "PYTHONUTF8": "1",
        **variables,
    }
    command = [run["command"], *arguments]
    try:
        return subprocess.run(command, cwd=folder or run["workspace"], env=environment, check=False).returncode
    finally:
        print(f"\n::{token}::", flush=True)


# ── step 1: check the inputs and install the tool ────────────────────────────

VERSION = r"\d+(?:\.\d+)*(?:(?:a|b|rc|\.post|\.dev)\d+)*"
LIMIT = rf"(?:[=!]=\s*{VERSION}(?:\.\*)?|(?:~=|[<>]=?)\s*{VERSION})"


def install() -> int:
    if os.environ["GITHUB_EVENT_NAME"] == "pull_request_target":
        raise Stop(
            "pull_request_target is not supported",
            "Its workspace holds the base branch, so the change would never be looked at, and its token can write. "
            "Start the workflow with pull_request. The gate works for forks there, and only the comment is left out.",
            2,
        )
    inventory, workspace = path_from("inventory"), Path(os.path.abspath(os.environ["GITHUB_WORKSPACE"]))
    if not inventory.is_file():
        raise Stop("Input inventory", f"There is no file {given('inventory')!r}. Does the job check out first?", 2)
    folder = Path(os.environ["RUNNER_TEMP"], NAME, f"run-{secrets.token_hex(4)}")
    run = {
        "folder": str(folder),
        "workspace": str(workspace),
        "inventory": str(inventory),
        "shown": inventory.relative_to(workspace).as_posix() if inventory.is_relative_to(workspace) else str(inventory),
        "frameworks": [name.strip() for name in given("frameworks").split(",") if name.strip()],
        "output": str(output_folder()),
        "gate": switch("fail-on-regression", default=True),
        "oscal": switch("emit-oscal-ar", default=False),
        "sign": may_sign(),
    }
    folder.mkdir(parents=True)

    extra = "[sigstore]" if run["sign"] else ""
    release, wanted = os.environ["EVIDENTIA_RELEASE"], given("evidentia-version").strip()
    # The default is not "==", because the index gets a release some time after its version bump.
    install_tool(run, wheels(extra) if given("wheel-dir") else requirements(wanted or f"<={release}", extra))
    if not (given("wheel-dir") or wanted or run["version"] == release):
        annotate(
            "warning",
            f"Evidentia {run['version']} instead of {release}",
            f"This version of the action belongs to Evidentia {release}, and pip found no such release for Python "
            f"{sys.version_info[0]}.{sys.version_info[1]}. Either the package index does not have it yet, or it does "
            f"not support this Python version. {run['version']} is the newest older one that pip found.",
        )
    save(run)
    set_output("version", run["version"])
    set_output("state", folder / "state.json")
    return 0


def output_folder() -> Path:
    """The folder for the reports, without any. A file of the repository must not pass for a result."""
    folder = path_from("output-dir")
    try:
        folder.mkdir(parents=True, exist_ok=True)
        for name in (REPORT, BASELINE, DIFF, MARKDOWN, OSCAL, BUNDLE):
            (folder / name).unlink(missing_ok=True)
    except OSError as error:
        raise Stop("Input output-dir", f"The reports cannot be written to {folder}: {error}", 2) from error
    return folder


def may_sign() -> bool:
    if not switch("emit-sigstore-bundle", default=False):
        return False
    if not switch("emit-oscal-ar", default=False):
        raise Stop(
            "Input emit-sigstore-bundle", "It signs the OSCAL document, so emit-oscal-ar has to be 'true' too.", 2
        )
    if os.environ.get("ACTIONS_ID_TOKEN_REQUEST_URL"):
        return True
    if from_fork() or os.environ.get("GITHUB_ACTOR") == "dependabot[bot]":
        annotate(
            "warning",
            "The OSCAL document is not signed",
            "GitHub gives this run no identity, which is normal for a pull request from a fork or from Dependabot.",
        )
        return False
    raise Stop(
        "No identity to sign with", "emit-sigstore-bundle needs the permission 'id-token: write' in this job.", 2
    )


def from_fork() -> bool:
    pull_request = event_payload().get("pull_request")
    if not pull_request:
        return False
    # The field is empty when the fork has been deleted.
    source = pull_request["head"].get("repo") or {}
    return bool(source.get("full_name") != os.environ["GITHUB_REPOSITORY"])


def requirements(text: str, extra: str) -> list[str]:
    """What pip gets. The command is in the package evidentia, the analysis and its catalogs are in the core."""
    parts = [part.strip() for part in text.split(",")]
    if text.lower() == "latest":
        limits = ""
    elif re.fullmatch(f"[vV]?{VERSION}", text):
        limits = "==" + text.lstrip("vV")
    elif all(re.fullmatch(LIMIT, part) for part in parts):
        limits = ",".join(parts)
    else:
        raise Stop(
            "Input evidentia-version",
            f"{text!r} is not a version. Use a release like 0.14.0, a range like >=0.14,<0.15, or latest.",
            2,
        )
    return [f"evidentia{limits}", f"evidentia-core{extra}{limits}"]


def wheels(extra: str) -> list[str]:
    folder = path_from("wheel-dir")
    found = {wheel.name.split("-")[0]: str(wheel) for wheel in sorted(folder.glob("*.whl"))}
    if not {"evidentia", "evidentia_core"} <= set(found):
        raise Stop("Input wheel-dir", f"{folder} has no wheels of evidentia and evidentia-core.", 2)
    found["evidentia_core"] += extra
    return list(found.values())


def install_tool(run: dict[str, Any], targets: list[str]) -> None:
    """Install into an environment of its own, so that the Python of the job stays as it is.

    A second use of the action in the same job finds the environment of the first one.
    """
    files = [Path(target.removesuffix("[sigstore]")) for target in targets]
    contents = [hashlib.sha256(file.read_bytes()).hexdigest() for file in files if file.is_file()]
    place = Path(os.environ["RUNNER_TEMP"], NAME, f"venv-{digest(sys.executable, targets, contents)}")
    scripts, done = place / ("Scripts" if os.name == "nt" else "bin"), place / "installed.json"
    run["command"] = str(scripts / "evidentia")
    if not done.is_file():
        python = str(scripts / "python")
        for command in (
            [sys.executable, "-I", "-m", "venv", "--clear", str(place)],
            [python, "-I", "-m", "pip", "install", "--disable-pip-version-check", "--no-input", *targets],
        ):
            if subprocess.run(command, env=clean_environment(), check=False).returncode:
                raise Stop(
                    "Evidentia could not be installed",
                    f"pip found no way to install {' '.join(targets)} for Python {sys.version.split()[0]}. "
                    "The log says why.",
                )
        if evidentia(run, "version"):
            raise Stop(FAILED, "The installed command does not start. The log has its output.")
        ask = (
            "import json; from importlib.metadata import version; "
            "print(json.dumps({'version': version('evidentia'), 'core': version('evidentia-core')}))"
        )
        done.write_bytes(subprocess.run([python, "-I", "-c", ask], stdout=subprocess.PIPE, check=True).stdout)
    run.update(json.loads(done.read_bytes()))


# ── step 2: analyze the workspace, and the commit that a pull request starts from ──


def analyze() -> int:
    run = load()
    write_reports(run)
    event, details, branch = os.environ["GITHUB_EVENT_NAME"], event_payload(), os.environ["GITHUB_REF_NAME"]
    # A review of a pull request has events of its own, which start with the same merge commit.
    pull_request = details.get("pull_request")
    if pull_request:
        branch = pull_request["base"]["ref"]
    elif event == "merge_group":
        branch = details["merge_group"]["base_ref"].removeprefix("refs/heads/")
    run["branch"] = branch

    try:
        root = repository_of(run["inventory"]) or repository_of(run["workspace"] + "/any")
        head = git(root, "rev-parse", "HEAD") if root else os.environ["GITHUB_SHA"]
    except (OSError, subprocess.CalledProcessError):
        # The image of a job container can lack Git, or have one that refuses the checkout of another user.
        root, head = None, os.environ["GITHUB_SHA"]
    mark = digest(1, branch, run["shown"], sorted(run["frameworks"]))
    record = f"evidentia-baseline-{mark}-"
    # The cache finds an entry only under the path that it was stored with, and unpacks it from the
    # workspace on. A path inside the workspace is the same on every runner, an absolute one is not.
    record_file = Path(run["workspace"], f".{NAME}-{mark}.json")
    # The repository can have a file of this name, or a link that leads to another file.
    record_file.unlink(missing_ok=True)
    set_output("record-file", record_file.name)

    if pull_request or event == "merge_group":
        if root is None:
            # A recorded report does not help either, because the workspace can hold any commit.
            run["reason"] = (
                "Git finds no checkout that it can read, so nothing shows whether the workspace holds the change. The "
                "job needs a step with actions/checkout, and the image of a job container needs Git 2.38 or later."
            )
        else:
            try:
                run["head"], run["base"] = change_and_start(root, head, details)
                analyze_base(run, root, head)
            except NoBase as reason:
                run["reason"], run["new"] = str(reason), isinstance(reason, NewInventory)
            if "reason" in run and "base" in run:
                set_output("record-key", f"{record}{run['core']}-{run['base']}-")
                set_output("record-prefixes", f"{record}{run['core']}-\n{record}")
        set_output("mode", "compare")
    elif event in RECORDING and os.environ["GITHUB_REF_TYPE"] == "branch":
        shutil.copyfile(Path(run["output"], REPORT), record_file)
        set_output("record-key", f"{record}{run['core']}-{head}-{this_run()}")
        set_output("mode", "record")
        summarize(f"{found(run)} The report is the newest baseline of {code(branch)}.")
    else:
        summarize(f"{found(run)} Nothing was compared, because a run like this has no base branch.")
    save(run)
    return 0


RECORDING = ("push", "schedule", "workflow_dispatch", "repository_dispatch")


def this_run() -> str:
    return f"{os.environ['GITHUB_RUN_ID']}-{os.environ['GITHUB_RUN_ATTEMPT']}"


def write_reports(run: dict[str, Any]) -> None:
    """Analyze the workspace. The outputs are set as soon as their files exist."""
    output, inventory, workspace = Path(run["output"]), Path(run["inventory"]), Path(run["workspace"])
    if status := gap_analysis(run, inventory, workspace, output / REPORT, "--format=json"):
        raise Stop(FAILED, f"The analysis of {run['shown']} ended with the exit code {status}. The log has its output.")
    keep(run, output / REPORT)
    set_output("path", output / REPORT)
    use = digest(run["shown"], run["frameworks"], run["output"], os.environ["GITHUB_JOB"], os.environ["JOB_INDEX"])
    set_output("artifact", f"{NAME}-{this_run()}-{use}")
    set_output("upload", Path(run["folder"], "upload"))
    if not run["oscal"]:
        return
    options = ["--format=oscal-ar"]
    if run["sign"]:
        options += ["--sign-with-sigstore", f"--sigstore-bundle={output / BUNDLE}"]
    if status := gap_analysis(run, inventory, workspace, output / OSCAL, *options):
        raise Stop(FAILED, f"The OSCAL document could not be written (exit code {status}). The log has the output.")
    keep(run, output / OSCAL)
    set_output("oscal-path", output / OSCAL)
    if run["sign"]:
        keep(run, output / BUNDLE)
        set_output("sigstore-path", output / BUNDLE)


def gap_analysis(
    run: dict[str, Any], inventory: Path, folder: Path, target: Path, *options: str, **variables: str
) -> int:
    # Both sides of a comparison get the same relative path, because it ends up in the reports.
    name = os.path.relpath(inventory, folder) if inventory.is_relative_to(folder) else str(inventory)
    if run["frameworks"]:
        options = (f"--frameworks={','.join(run['frameworks'])}", *options)
    arguments = ("gap", "analyze", f"--inventory={name}", f"--output={target}", *options)
    return evidentia(run, *arguments, folder=folder, **variables)


def found(run: dict[str, Any]) -> str:
    report = read_report(Path(run["output"], REPORT))
    count = len(report["gaps"])
    gaps = "1 gap" if count == 1 else f"{count} gaps"
    frameworks = ", ".join(code(name) for name in report["frameworks_analyzed"])
    return f"Evidentia {run['version']} found {gaps} in {code(run['shown'])} for {frameworks}."


# -- the base commit --


def repository_of(path: str) -> Path | None:
    """The checkout that holds ``path``. Git itself would also accept a repository inside the checkout.

    A submodule belongs to the checkout around it, because that one says which commit of it is used.
    """
    checkouts = [folder for folder in Path(path).parents if (folder / ".git").exists()]
    for inner, outer in pairwise(checkouts):
        try:
            if mode_of(outer, "HEAD", inner.relative_to(outer)) != SUBMODULE:
                return inner
        except subprocess.CalledProcessError:
            return inner
    return checkouts[-1] if checkouts else None


def git(root: Path, *arguments: str) -> str:
    # In a container the checkout belongs to another user, which Git only accepts with the first setting.
    settings = ("-c", f"safe.directory={root.as_posix()}", "-c", f"core.hooksPath={os.devnull}")
    environment = {**os.environ, "GCM_INTERACTIVE": "never", "GIT_LFS_SKIP_SMUDGE": "1", "GIT_TERMINAL_PROMPT": "0"}
    command = ["git", "--literal-pathspecs", *settings, *arguments]
    done = subprocess.run(command, cwd=root, env=environment, capture_output=True, check=True)
    return as_text(done.stdout)


def as_text(content: bytes) -> str:
    return content.decode("utf-8", "replace").strip()


def works(root: Path, *arguments: str) -> bool:
    try:
        git(root, *arguments)
    except subprocess.CalledProcessError:
        return False
    return True


LINK, SUBMODULE = "120000", "160000"


def mode_of(root: Path, commit: str, path: PurePath) -> str:
    """How the commit stores the path. The text is empty if it does not have it."""
    return git(root, "ls-tree", commit, "--", path.as_posix()).partition(" ")[0]


def way_to(root: Path, commit: str, path: PurePosixPath) -> tuple[list[PurePosixPath], PurePosixPath, str]:
    """The links of the commit that lead to the file, the place of the file itself, and how that is stored.

    Git does not follow a link. For a file in a submodule, the place is the submodule. The last text is
    empty if the commit has no file there, for example because a link leads out of the repository. Raises
    NoBase if the text of a link does not say where it leads.
    """
    links: list[PurePosixPath] = []
    place, mode = path, LINK
    while mode == LINK and len(links) < 40:  # Linux gives up after as many
        for place in [*reversed(path.parents), path][1:]:
            mode = mode_of(root, commit, place)
            if mode in (LINK, SUBMODULE):
                break
        if mode == LINK:
            links.append(place)
            target = git(root, "cat-file", "blob", f"{commit}:{place}")
            if any(after == ".." != before for before, after in pairwise(PurePosixPath(target).parts)):
                raise NoBase(
                    f"In {code(commit[:7])}, {code(place)} is a link to {code(target)}. The name before the two dots "
                    "can be a link too, so the action does not follow it. Use a target that has such dots only at its "
                    "start."
                )
            path = PurePosixPath(posixpath.normpath(place.parent / target / path.relative_to(place)))
            if path.is_absolute() or path.parts[:1] in ((), ("..",)):
                break
    return links, place, mode if mode == SUBMODULE or is_file(mode) else ""


def is_file(mode: str) -> bool:
    return mode.startswith("100")


def parents_of(root: Path, commit: str) -> list[str]:
    """A commit names its parents even if the checkout does not have them."""
    try:
        header = git(root, "cat-file", "-p", commit).split("\n\n")[0]
    except subprocess.CalledProcessError:
        return []
    return re.findall(r"^parent (\w+)$", header, re.MULTILINE)


def this_repository() -> str:
    """The address of it. The origin of the checkout can be a fork, whose branches belong to somebody else."""
    return f"{os.environ['GITHUB_SERVER_URL']}/{os.environ['GITHUB_REPOSITORY']}"


def fetch(root: Path, commit: str) -> bool:
    """Get a commit that the checkout does not have. Its name proves the content, whoever sends it."""
    if works(root, "cat-file", "-e", f"{commit}^{{commit}}"):
        return True
    depth = ["--depth=1"] if git(root, "rev-parse", "--is-shallow-repository") == "true" else []
    # A fork does not have the merge commit of a new pull request, so origin comes second. It is the
    # only one that works if the checkout step has used an SSH key.
    return any(works(root, "fetch", "--no-tags", *depth, place, commit) for place in (this_repository(), "origin"))


def newest_merge(root: Path, number: int) -> str:
    """The commit in which GitHub has merged the pull request last. Only GitHub can write to its ref."""
    try:
        return git(root, "ls-remote", this_repository(), f"refs/pull/{number}/merge").partition("\t")[0]
    except subprocess.CalledProcessError:
        return ""


def only_adds_to(root: Path, change: str, head: str) -> bool:
    """Whether ``head`` is the change, or that and later commits without a merge."""
    if head == change or parents_of(root, head) == [change]:
        return True
    later = f"{change}..{head}"
    return works(root, "merge-base", "--is-ancestor", change, head) and not git(root, "rev-list", "--merges", later)


def start_of(root: Path, change: str, tip: str) -> str:
    """Where the change has left the history of ``tip``, or ``tip`` itself if that is not certain."""
    if tip in parents_of(root, change):
        return tip
    try:
        starts = git(root, "merge-base", "--all", change, tip).split()
    except subprocess.CalledProcessError:
        starts = []
    if len(starts) == 1:
        return starts[0]
    # A branch with merges can have several. The dates of the commits decide which one Git names
    # first, so the author could choose.
    why, more = ("has more than one start", "") if starts else ("comes without its history", ", or add fetch-depth: 0")
    annotate(
        "notice",
        "The start of the branch is unknown",
        f"The job checks out the branch and not the merge commit of the pull request, and the branch {why}. It is "
        f"compared with {tip[:7]}, the tip of the base branch, which can have changes that the branch does not have "
        f"yet. Leave out ref in the step with actions/checkout{more}.",
    )
    return tip


def change_and_start(root: Path, head: str, details: dict[str, Any]) -> tuple[str, str]:
    """The commit that the result is about, and the one of the base branch that it is compared with.

    The author of a pull request can move every branch of a fork, and can give a commit any parent. So
    the second one always comes from a commit that GitHub itself has named or made.

    Raises Stop if the workspace does not hold the change, because a comparison would not be about it.
    """
    made = os.environ["GITHUB_SHA"]
    pull_request = details.get("pull_request") or {}
    change, merged = str(pull_request["head"]["sha"] if pull_request else made), pull_request.get("merged_at")

    def holds(commit: str) -> bool:
        return commit in (head, *parents_of(root, head)) or works(root, "merge-base", "--is-ancestor", commit, head)

    def joins(commit: str) -> bool:
        """Whether the commit merges the change into another one, as GitHub does it for a run."""
        return change in parents_of(root, commit)[1:]

    title = "The workspace does not hold the change"
    conflict = (
        f"GitHub made its commit {made[:7]} before {change[:7]} was the newest one of the pull request. That happens "
        "while the pull request has a conflict with its base branch. Resolve the conflict first."
    )
    advice = (
        "Leave out ref in the step with actions/checkout, and take an inventory of this repository. If the branch has "
        "got a newer commit in the meantime, look at the run for that one."
    )
    # The usual case. A step can have added a commit, and a squash leaves the commits of the pull request out.
    prepared = holds(made) and (joins(made) or merged)
    if not (prepared or holds(change)):
        raise Stop(
            title,
            conflict
            if head == made
            else f"The checkout in {root} is at commit {head[:7]}, and nothing shows that this has {change[:7]} in it, "
            f"the commit that the run is for. {advice}",
        )
    if not pull_request:
        return change, str(details["merge_group"]["base_sha"])

    if not fetch(root, made):
        raise NoBase(
            f"The checkout step has a ref, and the job cannot fetch {made[:7]}, the commit in which GitHub has merged "
            "the pull request into its base branch. Only that one says for certain what the change starts from. "
            "Leave out ref in the step with actions/checkout."
        )
    if joins(made):
        tip = parents_of(root, made)[0]
    elif merged:
        tip = str(pull_request["base"]["sha"])
    else:
        # The event names a commit of the base branch too, but that one can be older than the start.
        raise Stop(title, conflict)

    if prepared:
        start = tip
    elif only_adds_to(root, change, head):
        start = start_of(root, change, tip)
    elif head == newest_merge(root, pull_request["number"]):
        # The checkout step names the merge branch, and the base branch has got a commit since.
        made, start = head, parents_of(root, head)[0]
    else:
        raise Stop(
            title,
            f"The checkout in {root} is at commit {head[:7]}. That has {change[:7]} in it, the commit that the run is "
            f"for, and a merge that GitHub has not made. {advice}",
        )
    if head == change or (head == made and joins(made)):
        return change, start
    annotate(
        "notice",
        "The workspace has more than the pull request",
        f"It holds commit {head[:7]}, and this run is for {change[:7]}. The result is about {head[:7]}.",
    )
    return head, start


def how_to_record(run: dict[str, Any]) -> str:
    return (
        f"Run the workflow on {run['branch']} once, for example with workflow_dispatch and on the same kind of runner: "
        "that records a report."
    )


def as_committed(root: Path, inventory: Path, links: list[PurePosixPath], place: PurePosixPath, mode: str) -> bool:
    """Whether the analyzed file is the one that HEAD leads to. If not, a step of the job has written it."""
    if not mode:
        return False  # For example behind a link to a folder that a step makes.
    way = map(str, [*links, place])
    if works(root, "diff", "--quiet", "--ignore-submodules=none", "HEAD", "--", *way):
        # Git does not say that a submodule has a file which its .gitignore names.
        submodule, file = (root / place).resolve(), inventory.resolve()
        return is_file(mode) or (
            file.is_relative_to(submodule)
            and works(submodule, "ls-files", "--error-unmatch", "--", file.relative_to(submodule).as_posix())
        )
    # With line ends or keywords that do not fit the .gitattributes of the same commit, Git calls a file
    # changed right after the checkout. The author of a pull request can commit such a file.
    return is_file(mode) and git(root, "cat-file", "--filters", f"HEAD:{place}") == as_text(inventory.read_bytes())


def moved_from(root: Path, base: str, path: PurePosixPath) -> PurePosixPath | None:
    """The file of the base commit that the change has moved to ``path``, as far as Git can tell.

    Git compares what is in the files. Two inventories that come from one template can be more alike than
    the old and the new state of one of them, so the files whose path has the same end come first.
    """
    # An old place can hold a link or a note now. Git gives such a file a number behind the letter, if more
    # than half of it is gone and one of the two has at least 400 bytes. An original with a small edit has none.
    listed = ("diff", "--name-status", "-z", "--break-rewrites=50%/50%")
    changes = git(root, *listed, "--no-renames", base, "HEAD").split("\0")
    gone = [name for status, name in zip(changes[::2], changes[1::2], strict=False) if status not in ("A", "M")]

    def old_place(*paths: str) -> tuple[str, str]:
        """How much the file of the base commit is like the inventory, and its name. Both can be empty."""
        # "-l0" takes away the limit above which Git stops to look for files that were moved and changed. It
        # prints three texts for a file: a letter with the similarity, the old path and the new one.
        options = ("--diff-filter=RC", "--find-copies", "-l0")
        found = git(root, *listed, *options, base, "HEAD", "--", *paths).split("\0")
        files = zip(found[::3], found[1::3], found[2::3], strict=False)
        return next(((status[1:], old) for status, old, new in files if new == str(path)), ("", ""))

    # Only the whole change shows that a file which is more alike has a new place of its own.
    _, paired = old_place()

    def most_alike(names: list[str]) -> PurePosixPath | None:
        if paired in names:
            return PurePosixPath(paired)
        best = ("", "")
        for start in range(0, len(names), 100):  # The command line of Windows has a limit.
            best = max(best, old_place(str(path), *names[start : start + 100]))
        return PurePosixPath(best[1]) if best[1] else None

    for count in range(len(path.parts), 0, -1):
        same_end = [name for name in gone if PurePosixPath(name).parts[-count:] == path.parts[-count:]]
        if former := most_alike(same_end):
            return former
    return most_alike(gone)


def path_in_base(run: dict[str, Any], root: Path, path: PurePosixPath, now: PurePosixPath | None) -> PurePosixPath:
    """Where the inventory is in the base commit. Raises NoBase if Git has no file for it there.

    ``now`` is where HEAD has the file, which is not ``path`` if a link leads there. It is None if the file
    is in a submodule.
    """
    base = run["base"]
    start = f"The commit that this change starts from, {code(base[:7])} of {code(run['branch'])},"
    # A partial checkout can lack the file itself, but the listing has its name.
    for place in dict.fromkeys((path, now or path)):
        links, former, mode = way_to(root, base, place)
        if is_file(mode):
            return former
        if links or mode:
            raise NoBase(
                f"{start} has {code(links[-1] if links else former)} as a submodule, or as a link that leads to no "
                f"file in it. {how_to_record(run)}"
            )
    if now is None:
        raise NoBase(f"{start} does not have {code(run['shown'])}. {how_to_record(run)}")
    if moved := moved_from(root, base, now):
        annotate(
            "warning",
            "The inventory was moved",
            f"{base[:7]} does not have {run['shown']}. The action takes {moved} for its old place, because this "
            "change removes or replaces that file and the two are alike. Check that both are for the same system. If "
            "they are not, the result says nothing about this change.",
        )
        return moved
    raise NewInventory(
        f"This change adds {code(run['shown'])}. {start} does not have the file, and Git finds no other one that was "
        "moved there."
    )


def analyze_base(run: dict[str, Any], root: Path, head: str) -> None:
    """Analyze the base commit with the same tool and the same settings, or raise NoBase."""
    inventory, base = Path(run["inventory"]), run["base"]
    start = f"{base[:7]}, the commit of {run['branch']} that this change starts from"
    tree, report = Path(run["folder"], "base"), Path(run["folder"], BASELINE)

    def there(place: str) -> str:
        return str(tree / Path(place).relative_to(root)) if Path(place).is_relative_to(root) else place

    catalogs = os.environ.get("EVIDENTIA_CATALOG_DIR")
    variables = {"EVIDENTIA_CATALOG_DIR": there(catalogs)} if catalogs else {}
    unknown = NoBase(
        f"The commit does not have {code(run['shown'])} as it was analyzed: a step of the job writes it, or it lies "
        f"outside of the repository or in a submodule of a submodule. {how_to_record(run)}"
    )
    if not inventory.is_relative_to(root):
        raise unknown
    path = PurePosixPath(inventory.relative_to(root).as_posix())
    try:
        # Only an inventory that neither commit has needs a recorded report, see take_record. One in a
        # submodule counts as committed, because the commit names the state of the submodule.
        run["committed"] = True
        links, place, mode = way_to(root, "HEAD", path)
        run["committed"] = bool(mode) or not fetch(root, base) or bool(way_to(root, base, path)[2])
        if not as_committed(root, inventory, links, place, mode):
            raise unknown
        if head == base:
            raise Stop(
                "The workspace does not hold the change",
                f"It holds {start}. Leave out ref in the step with actions/checkout.",
            )
        if not fetch(root, base):
            raise NoBase(
                f"The job cannot fetch {start}. Let the step with actions/checkout bring it: fetch-depth: 2 is enough "
                "for a pull request, and fetch-depth: 0 always is."
            )
        former = path_in_base(run, root, path, place if is_file(mode) else None)
        git(root, "worktree", "add", "--detach", str(tree), base)
        folder = Path(there(run["workspace"]))
        if gap_analysis(run, tree / former, folder, report, "--format=json", **variables):
            raise NoBase(f"Evidentia cannot analyze {code(former)} in {start}. The log has its output.")
    except subprocess.CalledProcessError as error:
        said = error.stderr.decode("utf-8", "replace").strip().rpartition("\n")[2]
        raise NoBase(
            f"Git cannot read the files of {start}: {code(said)}. With sparse-checkout or filter, the step with "
            "actions/checkout leaves files out. Git fetches them when they are needed, and in a private repository "
            "that fails if the step also has persist-credentials: false. Take one of these settings out."
        ) from error
    finally:
        works(root, "worktree", "remove", "--force", str(tree))
    moved = f", where the file is {code(former)}" if former != path else ""
    take_baseline(run, report, f"commit {code(base[:7])} of {code(run['branch'])}{moved}")


def take_baseline(run: dict[str, Any], report: Path, name: str) -> None:
    target = Path(run["output"], BASELINE)
    shutil.copyfile(report, target)
    keep(run, target)
    set_output("baseline-path", target)
    run["baseline"] = name


# ── step 3: compare ──────────────────────────────────────────────────────────


def compare() -> int:
    run, pull_request = load(), event_payload().get("pull_request")
    if "reason" in run:
        take_record(run)
    if "baseline" in run:
        run["result"], run["details"], markdown = verdict(run)
        text = f"{found(run)} Commit {code(run['head'][:7])} was compared with {run['baseline']}.\n\n{markdown}"
    else:
        run["result"], run["details"], text = "not-compared", why_not(run), found(run)
    text = f"**{RESULTS[run['result']][0]}.** {run['details']}\n\n{text}"
    summarize(text)
    if pull_request and from_fork():
        annotate(
            "notice",
            "No comment",
            "The token of a pull request from a fork cannot write. The job summary has the result.",
        )
    elif pull_request:
        comment = Path(run["folder"], "comment.md")
        # GitHub refuses more than 65,536 characters, and the step that posts the text adds a line.
        comment.write_text(shortened(text, 65_000, "The rest is in the job summary."), encoding="utf-8")
        set_output("comment-path", comment)
        set_output("comment-header", f"{NAME}-{digest(run['shown'], sorted(run['frameworks']))}")
    set_output("result", run["result"])
    save(run)
    return 0


def take_record(run: dict[str, Any]) -> None:
    """Use the report that a run on the base branch recorded, if the cache had one."""
    key, report = os.environ["RECORD_KEY"], Path(run["folder"], "record.json")
    if not key:
        return
    try:
        shutil.move(Path(run["workspace"], os.environ["RECORD_FILE"]), report)
        read_report(report)
    except (KeyError, OSError, TypeError, ValueError) as error:
        annotate("warning", "The recorded report is unreadable", f"{key}: {error!r}")
        return
    core, commit = key.split("-")[3:5]
    if run.get("committed"):
        annotate(
            "warning",
            "Compared with a recorded report",
            f"{run['reason']} The report that was recorded for {commit[:7]} of {run['branch']} was used instead. The "
            "author of a pull request can fake such a report, so look at what this change does to the inventory.",
        )
    if (core, commit) != (run["core"], run["base"]):
        annotate(
            "notice",
            "Compared with an older report",
            f"{run['reason']} The newest recorded report of {run['branch']} was used, which Evidentia {core} made of "
            f"commit {commit[:7]}. A difference can come from something that happened in between.",
        )
    take_baseline(run, report, f"the report that was recorded for commit {code(commit[:7])} of {code(run['branch'])}")


def why_not(run: dict[str, Any]) -> str:
    if run.get("new") or not run["gate"]:
        return str(run["reason"])
    return f"{run['reason']} To accept the change without a comparison, set fail-on-regression to 'false' for it."


def verdict(run: dict[str, Any]) -> tuple[str, str, str]:
    """Judge by the written result: releases up to 0.13.3 exit 1 for a regression and for a failure."""
    output = Path(run["output"])
    sides = (f"--base={output / BASELINE}", f"--head={output / REPORT}")
    for kind, name in (("json", DIFF), ("markdown", MARKDOWN)):
        if status := evidentia(run, "gap", "diff", *sides, f"--format={kind}", f"--output={output / name}"):
            raise Stop(FAILED, f"The comparison ended with the exit code {status}. The log has its output.")
        keep(run, output / name)
    try:
        diff = json.loads((output / DIFF).read_text(encoding="utf-8"))
        opened, increased, closed = (diff["summary"][name] for name in ("opened", "severity_increased", "closed"))
        run["worse"] = [entry for entry in diff["entries"] if entry["status"] in ("opened", "severity_increased")]
        missing = diff.get("frameworks_missing_from_head")
        if missing is None:
            # Releases up to 0.13.3 do not have the field, and count the gaps of such a framework as closed.
            before, after = (read_report(output / name)["frameworks_analyzed"] for name in (BASELINE, REPORT))
            missing = [name for name in before if name not in after]
    except (KeyError, TypeError, ValueError) as error:
        raise Stop(FAILED, f"{DIFF} does not hold a comparison: {error!r}") from error
    set_output("json-path", output / DIFF)
    set_output("markdown-path", output / MARKDOWN)
    details = f"New gaps: {opened}. Gaps that became more severe: {increased}. Closed gaps: {closed}."
    if missing:
        details += f" No longer analyzed, and so not compared: {', '.join(code(name) for name in missing)}."
    result = "regression" if opened or increased else "incomplete" if missing else "no-regression"
    return result, details, (output / MARKDOWN).read_text(encoding="utf-8")


# ── step 4: the gate ─────────────────────────────────────────────────────────


def gate() -> int:
    run = load()
    title, status = RESULTS[run["result"]]
    if run["result"] == "no-regression":
        print(f"{title}. {run['details']}")
        return 0
    if not run["gate"] or (run["result"] == "not-compared" and run.get("new")):
        status = 0
    level = "error" if status else "warning"
    annotate(level, title, run["details"])
    # GitHub shows at most ten messages of a kind per step, and the headline is one of them.
    worse = sorted(run.get("worse", []), key=lambda entry: str(entry["status"]))
    for entry in worse[:9]:
        opened = entry["status"] == "opened"
        annotate(
            level if opened else "warning",
            f"{'New gap' if opened else 'Severity increased'}: {entry['control_id']}",
            f"{entry['framework']}: {entry['control_title']} ({entry['head_severity']})",
        )
    if worse[9:]:
        print(f"{len(worse) - 9} more are in the job summary and in {DIFF}.")
    return status


def main() -> int:
    for stream in (sys.stdout, sys.stderr):
        stream.reconfigure(encoding="utf-8", errors="replace")  # type: ignore[union-attr]
    steps = {"install": install, "analyze": analyze, "compare": compare, "gate": gate}
    try:
        return steps[sys.argv[1]]()
    except Stop as stop:
        annotate("error", stop.title, stop.message)
        return stop.code


if __name__ == "__main__":
    sys.exit(main())
