"""Run a composite GitHub Action the way a runner does, without GitHub.

The steps come out of the action.yml under test. A ``run:`` step is executed for real, in the
Bash that GitHub uses. A ``uses:`` step goes to a stand-in below, which keeps the behavior that
matters to a caller: a cache entry never changes and a restore takes the newest one with a
matching prefix, a hidden folder is not uploaded, and a read-only token cannot comment.

Only pytest, PyYAML and the standard library are needed, so the same scenarios run on a clean
runner that has no Evidentia on it.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

COMMENT_LIMIT = 65536
"""GitHub refuses a longer comment."""


class ActionFailed(Exception):
    """A ``uses:`` step ended in an error."""


# ── expressions ──────────────────────────────────────────────────────────────

_TOKEN = re.compile(r"\s*(?:(?P<sign>&&|\|\||==|!=|[!(),])|'(?P<text>(?:[^']|'')*)'|(?P<word>[\w.*-]+))")
_TEMPLATE = re.compile(r"\$\{\{(.*?)\}\}", re.DOTALL)
_STATUS_CHECK = re.compile(r"\b(?:always|success|failure|cancelled)\s*\(")


class _Expression:
    """The part of GitHub's expression language that a composite action needs."""

    def __init__(self, source: str, look_up: Callable[[str], Any], functions: Mapping[str, Callable[..., Any]]):
        self._tokens: list[tuple[str, str]] = []
        at = 0
        while source[at:].strip():
            match = _TOKEN.match(source, at)
            if match is None or match.lastgroup is None:
                raise ValueError(f"cannot read the expression {source!r}")
            self._tokens.append((match.lastgroup, match[match.lastgroup].replace("''", "'")))
            at = match.end()
        self._look_up = look_up
        self._functions = functions

    def value(self) -> Any:
        result = self._either()
        if self._tokens:
            raise ValueError(f"cannot read the rest of the expression: {self._tokens}")
        return result

    def _take(self, *signs: str) -> str | None:
        if self._tokens and self._tokens[0][0] == "sign" and self._tokens[0][1] in signs:
            return self._tokens.pop(0)[1]
        return None

    def _either(self) -> Any:
        left = self._both()
        while self._take("||"):
            right = self._both()
            left = left or right
        return left

    def _both(self) -> Any:
        left = self._comparison()
        while self._take("&&"):
            right = self._comparison()
            left = left and right
        return left

    def _comparison(self) -> Any:
        left = self._single()
        while sign := self._take("==", "!="):
            right = self._single()
            if not (isinstance(left, str) and isinstance(right, str)):
                raise ValueError(f"this runner only compares text, not {left!r} and {right!r}")
            left = (left.lower() == right.lower()) == (sign == "==")
        return left

    def _single(self) -> Any:
        if self._take("!"):
            return not self._single()
        if self._take("("):
            inner = self._either()
            assert self._take(")"), "a bracket is not closed"
            return inner
        kind, text = self._tokens.pop(0)
        if kind == "text":
            return text
        if not self._take("("):
            return self._look_up(text)
        arguments = []
        while not self._take(")"):
            arguments.append(self._either())
            self._take(",")
        return self._functions[text](*arguments)


def _as_text(value: Any) -> str:
    if value is None:
        return ""
    return str(value).lower() if isinstance(value, bool) else str(value)


# ── workflow commands in a log ───────────────────────────────────────────────


@dataclass(frozen=True)
class Annotation:
    """A line that GitHub shows on the run and on the pull request."""

    level: str
    title: str
    message: str


def _unescape(text: str, *, is_property: bool = False) -> str:
    codes = {"%0D": "\r", "%0A": "\n", **({"%3A": ":", "%2C": ","} if is_property else {}), "%25": "%"}
    for code, sign in codes.items():
        text = text.replace(code, sign)
    return text


def read_commands(log: str) -> list[tuple[str, dict[str, str], str]]:
    """The commands that a runner would carry out, as (name, properties, message)."""
    found = []
    resume: str | None = None
    for line in log.splitlines():
        line = line.strip()
        if resume is not None:
            if line == f"::{resume}::":
                resume = None
            continue
        if line.startswith("::") and "::" in line[2:]:
            head, message = line[2:].split("::", 1)
            name, _, properties = head.partition(" ")
            if name == "stop-commands":
                resume = message
                continue
            pairs = (item.split("=", 1) for item in properties.split(",") if "=" in item)
            found.append((name, {k.strip(): _unescape(v, is_property=True) for k, v in pairs}, _unescape(message)))
        elif old := re.search(r"##\[([\w-]+)[^\]]*\](.*)", line):
            found.append((old[1], {}, old[2]))
    return found


# ── what GitHub keeps ────────────────────────────────────────────────────────


@dataclass(frozen=True)
class CacheEntry:
    key: str
    scope: str
    path: str
    """As the step gives it. The same file under another path would be another entry."""
    place: str
    """Where the file goes, seen from the workspace."""
    content: bytes


@dataclass
class Service:
    """The caches and the pull request comments of one repository."""

    repository: str = "example/controls"
    default_branch: str = "main"
    cache: list[CacheEntry] = field(default_factory=list)
    comments: dict[str, str] = field(default_factory=dict)
    runs: int = 0


@dataclass(frozen=True)
class Event:
    """What started a run."""

    name: str
    ref: str
    sha: str
    payload: Mapping[str, Any] = field(default_factory=dict)
    base_ref: str = ""
    head_ref: str = ""

    @property
    def ref_name(self) -> str:
        return re.sub(r"^refs/(?:heads|tags|pull)/", "", self.ref)

    @property
    def ref_type(self) -> str:
        return "tag" if self.ref.startswith("refs/tags/") else "branch"


# ── a job ────────────────────────────────────────────────────────────────────


@dataclass
class StepResult:
    name: str
    outcome: str
    conclusion: str
    outputs: dict[str, str]
    log: str


@dataclass
class ActionResult:
    """What one use of the action left behind."""

    steps: list[StepResult]
    outputs: dict[str, str]
    summary: str

    @property
    def failed(self) -> bool:
        return any(step.conclusion == "failure" for step in self.steps)

    @property
    def log(self) -> str:
        return "\n".join(f"--- {step.name} ({step.outcome})\n{step.log}" for step in self.steps)

    @property
    def annotations(self) -> list[Annotation]:
        levels = ("error", "warning", "notice")
        return [
            Annotation(name, properties.get("title", ""), message)
            for step in self.steps
            for name, properties, message in read_commands(step.log)
            if name in levels
        ]

    def messages(self, level: str) -> str:
        """The titles and messages of the annotations of one level, as one text."""
        return "\n".join(f"{note.title}: {note.message}" for note in self.annotations if note.level == level)

    def step(self, name: str) -> StepResult:
        [found] = [step for step in self.steps if step.name == name]
        return found


def github_bash() -> str:
    """The Bash that GitHub starts for ``shell: bash`` on this system."""
    if sys.platform == "win32":
        # The bash.exe in System32 starts WSL, which cannot read the paths of a Windows runner.
        for folder in (os.environ.get("PROGRAMFILES", ""), f"{os.environ.get('LOCALAPPDATA', '')}/Programs"):
            if (candidate := Path(folder) / "Git/bin/bash.exe").is_file():
                return str(candidate)
        raise RuntimeError("these tests need Git for Windows")
    found = shutil.which("bash")
    assert found, "these tests need Bash"
    return found


_PASSED_ON = [
    "PATH",
    "SystemRoot",
    "SystemDrive",
    "WINDIR",
    "COMSPEC",
    "PATHEXT",
    "TEMP",
    "TMP",
    "TMPDIR",
    "HOME",
    "USERPROFILE",
    "APPDATA",
    "LOCALAPPDATA",
    "PROGRAMFILES",
    "PROGRAMDATA",
    "LANG",
    "SSL_CERT_FILE",
    "SSL_CERT_DIR",
]


class Job:
    """One job on a runner. ``use`` runs the action, as often as the workflow uses it."""

    def __init__(
        self,
        service: Service,
        event: Event,
        workspace: Path,
        temp: Path,
        python: Path,
        *,
        token_writes: bool = True,
        environment: Mapping[str, str] | None = None,
    ):
        self.service = service
        self.event = event
        self.workspace = workspace
        self.temp = temp
        self.python = python
        self.token_writes = token_writes
        self.artifacts: dict[str, dict[str, bytes]] = {}
        self.functions: dict[str, Callable[..., Any]] = {"format": lambda text, *items: text.format(*items)}
        self.path: list[str] = []
        service.runs += 1
        self._files = temp / "_runner_file_commands"
        self._files.mkdir(parents=True, exist_ok=True)
        (self._files / "event.json").write_text(json.dumps(event.payload), encoding="utf-8")
        self.environment = {key: os.environ[key] for key in _PASSED_ON if key in os.environ}
        self.environment.update(
            {
                "CI": "true",
                "GITHUB_ACTIONS": "true",
                "GITHUB_BASE_REF": event.base_ref,
                "GITHUB_EVENT_NAME": event.name,
                "GITHUB_EVENT_PATH": str(self._files / "event.json"),
                "GITHUB_HEAD_REF": event.head_ref,
                "GITHUB_JOB": "compliance",
                "GITHUB_REF": event.ref,
                "GITHUB_REF_NAME": event.ref_name,
                "GITHUB_REF_TYPE": event.ref_type,
                "GITHUB_REPOSITORY": service.repository,
                "GITHUB_RUN_ATTEMPT": "1",
                "GITHUB_RUN_ID": str(1000 + service.runs),
                "GITHUB_SHA": event.sha,
                "GITHUB_WORKSPACE": str(workspace),
                "RUNNER_OS": {"win32": "Windows", "darwin": "macOS"}.get(sys.platform, "Linux"),
                "RUNNER_TEMP": str(temp),
                **(environment or {}),
            }
        )

    def use(self, action: Path, inputs: Mapping[str, str]) -> ActionResult:
        """Run every step of the action in ``action``, a folder with an action.yml."""
        return _Use(self, action, inputs).run()


class _Use:
    def __init__(self, job: Job, action: Path, inputs: Mapping[str, str]):
        self.job = job
        self.action = action
        source = yaml.safe_load((action / "action.yml").read_text(encoding="utf-8"))
        unknown = set(inputs) - set(source["inputs"])
        assert not unknown, f"action.yml has no input {sorted(unknown)}"
        self.source = source
        self.steps: dict[str, StepResult] = {}
        self.ids = {step["id"] for step in source["runs"]["steps"] if "id" in step}
        self.failed = False
        environment = job.environment
        self.contexts: dict[str, Any] = {
            "github": {
                "action_path": str(action),
                "base_ref": environment["GITHUB_BASE_REF"],
                "event_name": environment["GITHUB_EVENT_NAME"],
                "event": job.event.payload,
                "head_ref": environment["GITHUB_HEAD_REF"],
                "job": environment["GITHUB_JOB"],
                "ref": environment["GITHUB_REF"],
                "ref_name": environment["GITHUB_REF_NAME"],
                "repository": environment["GITHUB_REPOSITORY"],
                "run_attempt": environment["GITHUB_RUN_ATTEMPT"],
                "run_id": environment["GITHUB_RUN_ID"],
                "sha": environment["GITHUB_SHA"],
                "workspace": environment["GITHUB_WORKSPACE"],
            },
            "runner": {"os": environment["RUNNER_OS"], "temp": environment["RUNNER_TEMP"]},
            "strategy": {"job-index": 0},
        }
        self.contexts["inputs"] = {
            name: str(inputs[name]) if name in inputs else self.fill(definition.get("default", ""))
            for name, definition in source["inputs"].items()
        }

    # -- expressions --

    def _look_up(self, path: str) -> Any:
        context, *names = path.split(".")
        if context in ("true", "false"):
            return context == "true"
        if context == "steps":
            step_id, kind, *rest = names
            assert step_id in self.ids, f"action.yml has no step with the id {step_id}"
            result = self.steps.get(step_id)
            if kind == "outputs":
                return result.outputs.get(rest[0], "") if result else ""
            return getattr(result, kind) if result else ""
        value: Any = self.contexts[context]
        for name in names:
            # GitHub gives an empty value for a field that an event does not have.
            value = value.get(name) if isinstance(value, Mapping) else None
        return value

    def _evaluate(self, source: str) -> Any:
        functions = {
            **self.job.functions,
            "always": lambda: True,
            "cancelled": lambda: False,
            "failure": lambda: self.failed,
            "success": lambda: not self.failed,
        }
        return _Expression(source, self._look_up, functions).value()

    def fill(self, text: Any) -> str:
        if isinstance(text, bool):
            return _as_text(text)
        return _TEMPLATE.sub(lambda match: _as_text(self._evaluate(match[1])), str(text))

    def _wanted(self, step: Mapping[str, Any]) -> bool:
        condition = str(step.get("if", "success()")).strip()
        if whole := _TEMPLATE.fullmatch(condition):
            condition = whole[1]
        if not _STATUS_CHECK.search(condition):
            condition = f"success() && ({condition})"
        return bool(self._evaluate(condition))

    # -- steps --

    def run(self) -> ActionResult:
        results = []
        summary = ""
        for number, step in enumerate(self.source["runs"]["steps"]):
            if not self._wanted(step):
                result = StepResult(step["name"], "skipped", "skipped", {}, "")
            elif "uses" in step:
                result = self._call(step)
            else:
                result = self._execute(number, step)
                summary += (self.job._files / f"summary-{number}").read_text(encoding="utf-8")
            if result.outcome == "failure" and self.fill(step.get("continue-on-error", "false")) == "true":
                result.conclusion = "success"
            self.failed = self.failed or result.conclusion == "failure"
            if "id" in step:
                self.steps[step["id"]] = result
            results.append(result)
        outputs = {name: self.fill(output["value"]) for name, output in self.source.get("outputs", {}).items()}
        return ActionResult(results, outputs, summary)

    def _call(self, step: Mapping[str, Any]) -> StepResult:
        stand_in = _STAND_INS[step["uses"].split("@")[0]]
        values = {name: self.fill(value) for name, value in step.get("with", {}).items()}
        try:
            log, outputs = stand_in(self.job, values)
        except ActionFailed as error:
            return StepResult(step["name"], "failure", "failure", {}, f"::error::{error}")
        return StepResult(step["name"], "success", "success", outputs, log)

    def _execute(self, number: int, step: Mapping[str, Any]) -> StepResult:
        assert step["shell"] == "bash", "a composite step names its shell, and this runner has only Bash"
        files = {
            name: self.job._files / f"{kind}-{number}"
            for name, kind in (
                ("GITHUB_ENV", "env"),
                ("GITHUB_OUTPUT", "output"),
                ("GITHUB_PATH", "path"),
                ("GITHUB_STEP_SUMMARY", "summary"),
            )
        }
        for path in files.values():
            path.write_text("", encoding="utf-8")
        script = self.job._files / f"step-{number}.sh"
        script.write_text(self.fill(step["run"]), encoding="utf-8", newline="\n")
        environment = {
            **self.job.environment,
            "PATH": os.pathsep.join([*self.job.path, self.job.environment["PATH"]]),
            "GITHUB_ACTION_PATH": str(self.action),
            **{name: str(path) for name, path in files.items()},
            **{name: self.fill(value) for name, value in step.get("env", {}).items()},
        }
        done = subprocess.run(
            [github_bash(), "--noprofile", "--norc", "-e", "-o", "pipefail", script.as_posix()],
            cwd=self.job.workspace,
            env=environment,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            check=False,
            timeout=900,
        )
        for name in ("GITHUB_ENV", "GITHUB_PATH"):
            assert not files[name].read_text(encoding="utf-8"), "the action changes the job around it"
        outcome = "failure" if done.returncode else "success"
        outputs = _read_outputs(files["GITHUB_OUTPUT"].read_text(encoding="utf-8"))
        log = done.stdout.decode("utf-8", "replace")
        if done.returncode:
            log += f"\n##[error]Process completed with exit code {done.returncode}."
        return StepResult(step["name"], outcome, outcome, outputs, log)


def _read_outputs(text: str) -> dict[str, str]:
    outputs = {}
    lines = iter(text.splitlines())
    for line in lines:
        name, sign, rest = re.split(r"(=|<<)", line, maxsplit=1)
        if sign == "<<":
            value = []
            while (following := next(lines)) != rest:
                value.append(following)
            rest = "\n".join(value)
        outputs[name] = rest
    return outputs


# ── stand-ins for the actions of a ``uses:`` step ────────────────────────────

_StandIn = Callable[[Job, dict[str, str]], tuple[str, dict[str, str]]]


def _setup_python(job: Job, values: dict[str, str]) -> tuple[str, dict[str, str]]:
    if values.get("cache") == "pip" and not any(
        path for name in ("requirements.txt", "pyproject.toml") for path in job.workspace.rglob(name)
    ):
        raise ActionFailed(
            f"No file in {job.workspace} matched to [**/requirements.txt or **/pyproject.toml], "
            "make sure you have checked out the target repository"
        )
    # A runner that does not have this Python yet runs GitHub's setup.sh, which starts pip in the tool folder.
    for file in job.environment.get("PIP_CONSTRAINT", "").split():
        if not (file.startswith("file:///") or Path(file).is_absolute()):
            raise ActionFailed(f"Could not open constraint file: No such file or directory: '{file}'")
    if values.get("update-environment") != "false":
        job.path.insert(0, str(job.python.parent))
    # These tests can play a Linux runner on Windows, and a path of Linux has forward slashes.
    path = job.python.as_posix() if job.environment["RUNNER_OS"] == "Linux" else str(job.python)
    return "", {"python-path": path, "python-version": values.get("python-version", "")}


def _find_cache(job: Job, values: dict[str, str]) -> tuple[str, dict[str, str]]:
    keys = [values["key"], *values.get("restore-keys", "").split()]
    assert not any("," in key or len(key) > 512 for key in keys), "GitHub refuses such a cache key"
    own = [job.event.ref, f"refs/heads/{job.event.base_ref}", f"refs/heads/{job.service.default_branch}"]
    given = values["path"]
    for scope in own:
        visible = [entry for entry in reversed(job.service.cache) if (entry.scope, entry.path) == (scope, given)]
        for key in keys:
            exact = [entry for entry in visible if entry.key == key]
            for entry in exact or [entry for entry in visible if entry.key.startswith(key)]:
                path = job.workspace / entry.place
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(entry.content)
                hit = "true" if entry.key == values["key"] else "false"
                return f"Cache restored from key: {entry.key}", {"cache-hit": hit, "cache-matched-key": entry.key}
    return f"Cache not found for input keys: {', '.join(keys)}", {}


def _save_cache(job: Job, values: dict[str, str]) -> tuple[str, dict[str, str]]:
    if ".." in Path(values["path"]).parts:
        raise ActionFailed(f"Invalid pattern '{values['path']}'. Relative pathing '.' and '..' is not allowed.")
    path = Path(job.workspace, values["path"])
    if not path.is_file():
        return f"::warning::Path Validation Error: {path} does not exist, hence no cache is being saved.", {}
    taken = any((entry.key, entry.scope) == (values["key"], job.event.ref) for entry in job.service.cache)
    if taken:
        return f"::warning::Failed to save: another job may be creating the cache {values['key']}", {}
    place = os.path.relpath(path, job.workspace)
    job.service.cache.append(CacheEntry(values["key"], job.event.ref, values["path"], place, path.read_bytes()))
    return f"Cache saved with key: {values['key']}", {}


def _comment(job: Job, values: dict[str, str]) -> tuple[str, dict[str, str]]:
    if not job.token_writes:
        raise ActionFailed("Resource not accessible by integration")
    path = Path(values["path"])
    if not path.is_file():
        raise ActionFailed(f"No files matched path: {path}. Either message or path input is required")
    text = path.read_text(encoding="utf-8")
    if len(text) > COMMENT_LIMIT:
        raise ActionFailed(f"Body is too long (maximum is {COMMENT_LIMIT} characters)")
    job.service.comments[values.get("header", "")] = text
    return "", {}


def _upload(job: Job, values: dict[str, str]) -> tuple[str, dict[str, str]]:
    files: dict[str, bytes] = {}
    for line in values["path"].splitlines():
        start = Path(job.workspace, line.strip())
        # The action looks at the last part of every path it visits, the start included.
        for path in [start, *start.rglob("*")] if start.is_dir() else [start]:
            visited = [start, *(start / part for part in _climb(path, start))]
            hidden = any(part.name.startswith(".") for part in visited)
            if path.is_file() and (not hidden or values.get("include-hidden-files") == "true"):
                files[path.relative_to(start if start.is_dir() else start.parent).as_posix()] = path.read_bytes()
    if not files:
        text = f"No files were found with the provided path: {values['path']}. No artifacts will be uploaded."
        if values.get("if-no-files-found") == "error":
            raise ActionFailed(text)
        return f"::warning::{text}", {}
    if values["name"] in job.artifacts:
        raise ActionFailed("Conflict: an artifact with this name already exists on the workflow run")
    job.artifacts[values["name"]] = files
    return f"Uploaded {len(files)} files", {"artifact-id": str(len(job.artifacts))}


def _climb(path: Path, start: Path) -> list[Path]:
    parts = path.relative_to(start).parts
    return [Path(*parts[: count + 1]) for count in range(len(parts))]


_STAND_INS: dict[str, _StandIn] = {
    "actions/cache/restore": _find_cache,
    "actions/cache/save": _save_cache,
    "actions/setup-python": _setup_python,
    "actions/upload-artifact": _upload,
    "marocchino/sticky-pull-request-comment": _comment,
}
