"""An outside team's repository, with the pushes and pull requests that run the action."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import tempfile
import zipfile
from collections.abc import Callable, Mapping
from dataclasses import dataclass, replace
from functools import cached_property
from pathlib import Path

from ._runner import ActionResult, Event, Job, Service

ROOT = Path(__file__).resolve().parents[3]
ACTION = ROOT / ".github/actions/gap-analysis"
INVENTORY = "my-controls.yaml"
FRAMEWORK = "uk-cyber-essentials"
CONTROLS = [f"CE.{number}" for number in range(1, 6)]


def inventory(states: Mapping[str, str] | None = None, *, organization: str = "Example Org") -> str:
    """An inventory in which every control is implemented, apart from ``states``.

    It is written as JSON, which is YAML too, so the stand-in tool reads it without PyYAML.
    """
    controls = [
        {"id": control, "title": control, "status": (states or {}).get(control, "implemented")} for control in CONTROLS
    ]
    return json.dumps({"organization": organization, "controls": controls}, indent=2) + "\n"


def build_wheel(
    folder: Path,
    name: str,
    version: str,
    *,
    requires: tuple[str, ...] = (),
    module: tuple[str, str] | None = None,
    script: str = "",
) -> Path:
    """Write a wheel by hand, so that pip has something to install without a network."""
    folder.mkdir(parents=True, exist_ok=True)
    distribution = name.replace("-", "_")
    info = f"{distribution}-{version}.dist-info"
    extras = "".join(f"Provides-Extra: {line.split('extra == ')[1][1:-1]}\n" for line in requires if "extra ==" in line)
    contents = {
        f"{info}/METADATA": f"Metadata-Version: 2.1\nName: {name}\nVersion: {version}\n{extras}"
        + "".join(f"Requires-Dist: {line}\n" for line in requires),
        f"{info}/WHEEL": "Wheel-Version: 1.0\nGenerator: tests\nRoot-Is-Purelib: true\nTag: py3-none-any\n",
        f"{distribution}_wheel.py": f'"""{name} {version}"""\n',
    }
    if module:
        contents[module[0]] = module[1]
    if script:
        contents[f"{info}/entry_points.txt"] = f"[console_scripts]\n{script}\n"
    contents[f"{info}/RECORD"] = "".join(f"{path},,\n" for path in [*contents, f"{info}/RECORD"])
    wheel = folder / f"{distribution}-{version}-py3-none-any.whl"
    with zipfile.ZipFile(wheel, "w") as archive:
        for path, text in contents.items():
            archive.writestr(path, text)
    return wheel


def build_release(folder: Path, version: str) -> None:
    """The two packages of one release: the command, and the core that it needs."""
    tool = (Path(__file__).parent / "_stand_in_tool.py").read_text(encoding="utf-8")
    major, minor = version.split(".")[:2]
    build_wheel(folder, "evidentia-core", version, requires=('sigstore>=4 ; extra == "sigstore"',))
    build_wheel(
        folder,
        "evidentia",
        version,
        requires=(f"evidentia-core>={version},<{major}.{int(minor) + 1}",),
        module=("evidentia_stand_in.py", tool),
        script="evidentia = evidentia_stand_in:main",
    )


@dataclass(frozen=True)
class Link:
    """A symbolic link in a commit."""

    target: str


@dataclass(frozen=True)
class Submodule:
    """A folder of a commit that stands for a commit of another repository."""

    commit: str


File = str | Link | Submodule | None
"""What a commit does with a path. None deletes it."""

GIT_SETTINGS = {"GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_NOSYSTEM": "1", "GIT_TERMINAL_PROMPT": "0"}


def git(folder: Path, *arguments: str, stdin: bytes = b"") -> str:
    done = subprocess.run(
        ["git", *arguments],
        cwd=folder,
        env={**os.environ, **GIT_SETTINGS},
        input=stdin,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        check=False,
    )
    text = done.stdout.decode("utf-8", "replace").strip()
    assert done.returncode == 0, f"git {' '.join(arguments)}: {text}"
    return text


@dataclass
class Toolbox:
    """What the runs of one test session share, so that each one does not install the tool again."""

    folder: Path
    python: Path
    work: str = "work"

    @property
    def temp(self) -> Path:
        return self.folder / self.work / "_temp"

    @cached_property
    def templates(self) -> Path:
        """An empty origin and an empty checkout, because a copy is faster than ``git init``."""
        folder = self.folder / "templates"
        git(self.folder, "init", "--quiet", "--bare", "--initial-branch=main", str(folder / "origin.git"))
        # GitHub lets a client fetch a commit by its id, and leave out the files.
        for setting in ("allowAnySHA1InWant", "allowFilter"):
            git(folder / "origin.git", "config", f"uploadpack.{setting}", "true")
        git(self.folder, "init", "--quiet", "--initial-branch=main", str(folder / "checkout"))
        # Git for Windows writes a link as a text file, unless it is set up like on GitHub's runners.
        git(folder / "checkout", "config", "core.symlinks", "true" if self.has_links else "false")
        return folder

    @cached_property
    def has_links(self) -> bool:
        """Whether this session can make a link. Windows wants a right for it that not everybody has."""
        # A copy of the toolbox asks again, so the answer must not depend on a link that is already there.
        with tempfile.TemporaryDirectory(dir=self.folder) as folder:
            try:
                Path(folder, "link").symlink_to(folder)
            except OSError:
                return False
        return True

    def new_temp(self, *, keep_environments: bool) -> Path:
        """An empty RUNNER_TEMP, or one with nothing but the environments that earlier runs have installed."""
        store = self.temp / "evidentia-gap-analysis"
        for path in [*store.glob("*"), *self.temp.glob("*")]:
            if keep_environments and (path == store or path.name.startswith("venv-")):
                continue
            if path.is_dir():
                shutil.rmtree(path)
            else:
                path.unlink()
        self.temp.mkdir(parents=True, exist_ok=True)
        return self.temp


class Project:
    """The repository on GitHub. Each run gets a fresh checkout and an empty temp folder."""

    def __init__(self, folder: Path, toolbox: Toolbox, inputs: Mapping[str, str], environment: Mapping[str, str]):
        self.folder = folder
        self.toolbox = toolbox
        self.python = toolbox.python
        self.action = ACTION
        self.inputs = {"inventory": INVENTORY, "frameworks": FRAMEWORK, "github-token": "token", **inputs}
        self.environment = dict(environment)
        self.service = Service()
        self.server = folder / "github.test"
        self.origin = self.server / self.service.repository
        self.work = "work folder"
        self.checkouts = 0
        self.pull_requests = 0
        self.reuses_environments = True
        self.job: Job | None = None
        shutil.copytree(toolbox.templates / "origin.git", self.origin)

    def move_to_another_runner(self) -> None:
        """One that keeps its workspaces and its temporary files in other folders."""
        self.work = "other work folder"
        self.toolbox = replace(self.toolbox, work="other work")

    # -- commits --

    def commit(self, ref: str, files: Mapping[str, File], *, start: str = "", merge: str = "", time: int = 0) -> str:
        """Add a commit to ``ref`` and return its id."""

        def data(text: str) -> bytes:
            raw = text.encode("utf-8")
            return b"data %d\n%s\n" % (len(raw), raw)

        lines = [
            f"commit {ref}\nmark :1\ncommitter Dev <dev@example.org> {1700000000 + time} +0000\n".encode(),
            data("Change"),
        ]
        if start:
            lines.append(f"from {start}\n".encode())
        if merge:
            lines.append(f"merge {merge}\n".encode())
        for path, text in files.items():
            quoted = json.dumps(path, ensure_ascii=False)
            if text is None:
                lines.append(f"D {quoted}\n".encode())
            elif isinstance(text, Submodule):
                lines.append(f"M 160000 {text.commit} {quoted}\n".encode())
            elif isinstance(text, Link):
                lines += [f"M 120000 inline {quoted}\n".encode(), data(text.target)]
            else:
                lines += [f"M 100644 inline {quoted}\n".encode(), data(text)]
        lines.append(b"get-mark :1\n")
        return git(self.origin, "fast-import", "--quiet", "--force", "--date-format=raw", stdin=b"".join(lines))

    def tip(self, branch: str) -> str:
        listed = git(self.origin, "for-each-ref", "--format=%(objectname)", f"refs/heads/{branch}")
        return listed.strip()

    def push(self, text: str | None = None, *, branch: str = "main", files: Mapping[str, File] = {}) -> Event:
        """A commit on a branch, and the event that it causes."""
        changes = {**({INVENTORY: text} if text is not None else {}), **files}
        sha = self.commit(f"refs/heads/{branch}", changes, start=self.tip(branch) or self.tip("main"))
        return Event("push", f"refs/heads/{branch}", sha, {"after": sha})

    def pull_request(
        self,
        text: str | None = None,
        *,
        base: str = "main",
        branched_from: str = "",
        files: Mapping[str, File] = {},
        head_repository: str | None = "example/controls",
        named_base: str = "",
    ) -> Event:
        """A pull request with one commit, and the event that opening it causes.

        The event can name an older commit of the base branch than the newest one: ``named_base``.
        """
        self.pull_requests += 1
        number = self.pull_requests
        changes = {**({INVENTORY: text} if text is not None else {}), **files}
        start = self.tip(base)
        head = self.commit(f"refs/heads/change-{number}", changes, start=branched_from or start)
        merged = self.commit(f"refs/pull/{number}/merge", changes, start=start, merge=head)
        payload = {
            "number": number,
            "pull_request": {
                "number": number,
                "base": {"ref": base, "sha": named_base or start, "repo": {"full_name": self.service.repository}},
                "head": {
                    "ref": f"change-{number}",
                    "sha": head,
                    "repo": {"full_name": head_repository} if head_repository else None,
                },
            },
        }
        return Event("pull_request", f"refs/pull/{number}/merge", merged, payload, base, f"change-{number}")

    def fork(self, event: Event, main: str) -> str:
        """The repository that the pull request comes from. Its author decides what the main branch there is.

        A fork on GitHub serves the commits of our branches. It does not have the merge commit of a new
        pull request, and it can take hours until it does.
        """
        head = event.payload["pull_request"]["head"]
        name = head["repo"]["full_name"]
        shutil.copytree(self.toolbox.templates / "origin.git", self.server / name)
        ours = [f"{head['sha']}:refs/heads/{head['ref']}", *git(self.origin, "rev-parse", "--branches").split()]
        git(self.server / name, "fetch", "--quiet", "--no-tags", self.origin.as_uri(), *ours, f"{main}:refs/heads/main")
        return name

    # -- runs --

    def checkout(
        self, event: Event, *, depth: int = 2, ref: str = "", partial: bool = False, repository: str = ""
    ) -> Path:
        """What actions/checkout leaves in the workspace, which has the same path in every job."""
        workspace = self.folder / self.work / "controls"
        if workspace.exists():
            self.checkouts += 1
            workspace.rename(self.folder / f"checkout-{self.checkouts}")
        shutil.copytree(self.toolbox.templates / "checkout", workspace)
        self._set_origin(workspace, self.server / repository if repository else self.origin)
        wanted = [f"+{ref or event.sha}:refs/remotes/pull/checkout"]
        limit = [f"--depth={depth}"]
        if depth == 0:
            wanted.append("+refs/heads/*:refs/remotes/origin/*")
            limit = []
        if partial:
            limit.append("--filter=blob:none")
        git(workspace, "fetch", "--quiet", "--no-tags", *limit, "origin", *wanted)
        git(workspace, "checkout", "--quiet", "--force", "--detach", "refs/remotes/pull/checkout")
        return workspace

    def _set_origin(self, workspace: Path, place: Path) -> None:
        settings = (self.toolbox.templates / "checkout/.git/config").read_text(encoding="utf-8")
        text = f'{settings}[remote "origin"]\n\turl = {place.as_uri()}\n'
        (workspace / ".git/config").write_text(text, encoding="utf-8")

    def run(
        self,
        event: Event,
        *,
        depth: int = 2,
        ref: str = "",
        partial: bool = False,
        repository: str = "",
        origin_reachable: bool = True,
        token_writes: bool = True,
        prepare: Callable[[Path], None] | None = None,
        environment: Mapping[str, str] | None = None,
        **inputs: str,
    ) -> ActionResult:
        """One job: a checkout, the steps of the workflow before the action, and the action.

        ``origin_reachable`` is false in a private repository if the checkout step does not keep the token.
        """
        workspace = self.checkout(event, depth=depth, ref=ref, partial=partial, repository=repository)
        server = self.server if origin_reachable else self.folder / "gone"
        if not origin_reachable:
            git(workspace, "remote", "set-url", "origin", (server / self.service.repository).as_uri())
        if prepare:
            prepare(workspace)
        self.job = Job(
            self.service,
            event,
            workspace,
            self.toolbox.new_temp(keep_environments=self.reuses_environments),
            self.python,
            token_writes=token_writes,
            environment={
                "GITHUB_SERVER_URL": server.as_uri(),
                **GIT_SETTINGS,
                **self.environment,
                **(environment or {}),
            },
        )
        given = {**self.inputs, **{name.replace("_", "-"): value for name, value in inputs.items()}}
        return self.job.use(self.action, given)
