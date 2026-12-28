#!/usr/bin/env python3
"""Compare the version limits in the repository with their register.

``scripts/version_limits.yaml`` says, for each limit, why it exists, what ends
it, which role checks it and by when. This script fails when

- a file holds a limit that no entry covers, or that differs from its entry;
- a file asks for a version that this script cannot read, because only the run
  knows it;
- an entry names a limit that is no longer in the files;
- a requirement lacks a bound that the register gives its library in that file;
- ``--enforce-dates`` is given and a ``review_by`` date has passed.

Without ``--enforce-dates`` a date never fails the run. From 14 days before the
date it prints a warning, so a pull request that has nothing to do with the
limit stays green. The release gate and ``version-limits-watch.yml`` enforce
the dates.

What counts as a limit:

- ``requires-python``: the upper bound.
- A requirement in ``dependencies``, an extra, a dependency group or
  ``build-system.requires``: every clause except a floor, and a marker that
  leaves out newer Python versions.
- ``[tool.uv]``: constraints, overrides, sources outside the workspace,
  ``required-version`` and ``exclude-newer``.
- ``docker/requirements.in`` and the hash-locked requirement files of the demo
  image and the workflows: every line. A floor counts there, because it holds a
  transitive package, and so it does in a line that a workflow writes into
  ``docker/requirements.in`` with ``printf`` or ``echo``.
- ``overrides`` in the package.json of the UI, and a dependency there that has
  no caret range.
- The version, release or tag that an action input names, ``latest`` included: it
  is the exception to a pinned tool and needs a reason as well. A step of setup-uv
  or the Codecov action that names no version takes the newest release, so it counts
  as ``latest`` too. A setup-buildx step that names no image counts with the tag that
  it takes, which moves with every BuildKit release.
- In the scripts of workflows, composite actions, Dockerfiles and git hooks, and
  in the shell scripts of ``scripts/`` and ``.clusterfuzzlite/``: the tag of a
  GitHub release download (``latest`` when it names none), a version in an install
  command of pip, pipx, uv, npm, npx or go, and ``name==1.2`` anywhere. A tool that
  pip, pipx, uv, npm or npx takes without a version, with only a floor or by a tag
  such as ``next`` counts as ``latest``. ``npx --no-install`` counts for nothing: it
  runs only what ``npm ci`` installed from the lock file.
- In the Python files of ``scripts/``: a download or an install command that one
  string holds together with the version.
- A container image pinned by digest, and in a Dockerfile also a base image with a
  tag. The limit is the tag, because the digest under it moves with every rebuild.
  An image without a tag is limited by its digest.
- The ``rev`` of a pre-commit repository, and the ignore rules of Dependabot.

Shell variables, ``env`` and the input defaults of a composite action are filled
in first, inside an expression as well. An expression counts with every value it
can have. A version that is still open then fails, because no entry can say what
it is, and so does one that an action reads from a file. Our own packages and
releases are exempt: the run decides which one it takes.

Left out:

- actions pinned by commit, because Dependabot moves them;
- lock files, and the caret ranges in package.json;
- files copied into the repository, such as the terminal player of the UI;
- the Python versions of the CI jobs;
- the dev container;
- an image that a workflow names without a digest, or a Dockerfile with neither
  digest nor tag;
- what an action takes when a step names no version, apart from the three above, and
  a tool that ``go`` installs as ``latest``;
- a download from anywhere but a GitHub release, other package managers, and the
  commands that upgrade or create something, such as ``uv tool upgrade`` and
  ``npm create``;
- a requirement that comes whole from a variable which only the run knows, or that a
  script takes from a loop or a file, and an install command in the exec form of a
  Dockerfile. The patterns below search a script and do not run it. They know the
  usual options of each package manager by name. The word after any other option
  counts as the package, and the real one can stay unread.

Exit codes: 0 when nothing failed (warnings are allowed), 1 on a finding, 2 on
a usage error.
"""

from __future__ import annotations

import argparse
import ast
import json
import os
import re
import sys
import tomllib
from collections.abc import Iterable, Iterator
from dataclasses import dataclass
from datetime import date
from fnmatch import fnmatchcase
from itertools import chain, pairwise
from pathlib import Path
from typing import Any

import yaml
from packaging.requirements import Requirement
from packaging.specifiers import SpecifierSet
from packaging.utils import canonicalize_name

REPO_ROOT = Path(__file__).resolve().parent.parent
REGISTER = "scripts/version_limits.yaml"
WARN_DAYS = 14

# For a limit whose value another check already owns, such as the pins between
# the workspace packages that scripts/bump_version.py rewrites.
ANY_VALUE = "*"

# Precedes a line instead of a version when only the run knows the version.
UNREADABLE = "unreadable: "

_FIELDS = ("id", "limits", "where", "why", "ends", "checked_by", "review_by")

# These stand in tables of their own under [tool.uv], so no requirement repeats them.
_UV_KINDS = ("constraint ", "build-constraint ", "override ", "source ", "required-version ", "exclude-newer ")

# Without a version these take the newest release of their tool. For setup-uv that holds
# because [tool.uv] sets no required-version.
_NEWEST_BY_DEFAULT = ("setup-uv", "codecov-action")

# The values that each name of an expression can have.
Known = dict[str, list[str]]
_THIS_REPOSITORY: Known = {
    name: ["Polycentric-Labs/evidentia"] for name in ("github.repository", "env.GITHUB_REPOSITORY")
}

_PYTHON_MARKER = re.compile(r'python_(?:full_)?version (<=|<|>=|>|===?|!=|~=|not in|in) "([^"]+)"')
_IMAGE = re.compile(r"([\w./-]+?)(?::([\w.-]+))?@(sha256:[0-9a-f]{64})")
_BASE_IMAGE = re.compile(r"(?:^FROM (?:--platform=\S+ )?|--from=)([\w./${}-]+)(?::([\w.${}-]+))?")

_OPEN = re.compile(r"\$\{\{(.*?)\}\}|\$\{(\w+)\}|\$(\w+)", re.DOTALL)
_ASSIGNMENT = re.compile(r"(?<![^\s;&|(])(\w+)=(?!=)(\"[^\"]*\"|'[^']*'|[^\s;&|)]*)")
_ARGUMENTS = r"((?:\$\([^)]*\)|[^;&|)])*)"
_RELEASE_URL = re.compile(
    r"github\.com/(?:[^/\s]+/)?([^/\s]+)/releases/(?:download/((?:\$\([^)]*\)|[^/\s])+)|latest/download)/"
)
# The gap before a subcommand can hold options. A word after one is its value only when no subcommand fits there.
_GAP = r"(?: -\S+(?: [^\s-]\S*)??)* "
_RELEASE_COMMAND = re.compile(rf"\bgh release({_GAP})download\b{_ARGUMENTS}")
_RUNS_A_TOOL = r"\buvx|\buv tool run|\bpipx run|\bnpx|\bnpm (?:exec|x)"
_INSTALLS = (
    r"\bpip[\d.]*\"? (?:install|download|wheel)|\bpipx install|\buv (?:add|tool install)|\bnpm (?:install|i|add)"
)
_INSTALL_COMMAND = re.compile(
    rf"(?:{_RUNS_A_TOOL}|--with|{_INSTALLS}|\bpipx inject|\bgo (?:install|run|get))\b".replace(" ", _GAP) + _ARGUMENTS
)
# Quotes are still there in this one: in a message that quotes a command, the command ends with them. A `<` or `>`
# ends it too, but not in `one<2`, which is what a variable without quotes can leave.
_WORD = (
    r"""(?:"[^"]*"|'[^']*'|"""
    r"""(?:\$\{\{.*?\}\}|\$\([^)]*\)|=(?:"[^"]*"|'[^']*')|(?<=[\w\],])[<>]=?(?=\d)|[^\s"'`;&|()<>])+)"""
)
# The words after a command stay in the line, so that `pip install` in `uv run pip install one` is found as well.
_COMMAND_WITH_QUOTES = re.compile(
    rf"(({_RUNS_A_TOOL})|(\buv run)|(\bpipx inject)|{_INSTALLS})\b".replace(" ", _GAP) + rf"(?=((?:\s+{_WORD})*))"
)
# The options whose value is no package: all in the help of uv 0.13, pip 26.3 and pipx 1.22, and the usual
# ones of npm 11, whose manual has about 90. A word after any other option counts as a package.
_UV_VALUES = r"""
    -[bCcfimPpr]|--(?:(?:[\w-]+-)?package|allow-insecure-host|bounds|branch|build-constraints|cache-dir|color
    |config-file|config-setting|constraints|default-index|directory|env-file|exclude-newer|excludes|extra
    |extra-index-url|find-links|fork-strategy|group|index|index-strategy|index-url|keyring-provider|link-mode
    |marker|no-extra|no-group|only-group|optional|overrides|prerelease|project|python|python-platform|requirements
    |resolution|rev|script|tag|tls-ca-store|torch-backend|upgrade-group|with-editable|with-requirements)
"""
_PIP_VALUES = r"""
    -[detw]|--(?:abi|all-releases|build-constraint|cert|client-cert|config-settings|constraint|dest|editable
    |exists-action|implementation|log|no-binary|only-binary|only-final|output-format|platform|prefix|progress-bar
    |proxy|python-version|report|requirement|requirements-from-script|resume-retries|retries|root|root-user-action
    |src|target|timeout|trusted-host|upgrade-strategy|uploaded-prior-to|use-deprecated|use-feature|wheel-dir)
"""
_PIPX_VALUES = r"""
    -[ir]|--(?:app|backend|cooldown|fetch-python|include-resources-from|index-url|lock|output|pip-args|python
    |python-args|requirement|suffix|upgrade-strategy)
"""
_NPM_VALUES = r"""
    -[CcLw]|--(?:before|cache|call|cpu|include|install-strategy|libc|location|loglevel|omit|os|prefix|registry
    |script-shell|tag|userconfig|workspace)
"""
# The first of these names that a command starts with decides, so pipx stands before pip.
_TAKES_A_VALUE = {
    "uv": re.compile(_UV_VALUES, re.VERBOSE),
    "pipx": re.compile(_PIPX_VALUES, re.VERBOSE),
    "pip": re.compile(f"{_UV_VALUES}|{_PIP_VALUES}", re.VERBOSE),  # `uv pip` as well
    "np": re.compile(_NPM_VALUES, re.VERBOSE),  # npm and npx
}
# A tag of npm such as `next` moves like `latest`, and a marker does not hold a version.
_FLOATING = re.compile(r"((?:@[\w.-]+/)?[A-Za-z][\w.-]*)(?:\[[^\]]*\])?(?:@[a-z][\w.-]*|\s*>=?\s*[\w.]+)?(?:\s*;.*)?")
# uv takes several packages after one `--with`. A comma can also stand between extras or before a clause.
_NEXT_PACKAGE = re.compile(r",(?![^\[]*\])(?!\s*[!=<>~])")
_CLAUSE = r"\s*(?:===?|~=|!=|<=?|>=?)\s*v?[\d$%][\w.*+!${}%-]*"
# A variable at the end of a word can hold clauses: `one$X`, but not `one$X.txt`.
_BOUND = rf"(?:{_CLAUSE}|(?:\$\{{[^}}]*\}}+|\$\([^)]*\)|[$%]\w+)(?=[\s,]|$))"
_REQUIREMENT = re.compile(
    rf"(?<![\w.${{/-])([A-Za-z$](?:[\w.${{}}-]*?[\w}}])?)(?:\[[^\]]*\])?({_BOUND}(?:\s*,\s*{_BOUND})*)"
)
_TOOL_AT_VERSION = re.compile(r"(@?[A-Za-z][\w./-]*)@([~^<=]*v?[\d$][\w.+${}-]*)")
# Outside an install command only a version with a dot counts, or `count==0` would.
_EXACT_PIN = re.compile(r"(?<![\w.-])([A-Za-z][\w.-]*)(?:\[[^\]]*\])?(==\d+\.[\w.*+!-]*[\w*])")


@dataclass(frozen=True, order=True)
class Limit:
    file: str
    name: str
    bound: str


@dataclass(frozen=True)
class Entry:
    id: str
    limits: dict[str, str]
    where: list[str]
    why: str
    ends: str
    checked_by: str
    review_by: date

    def bounds(self, file: str, name: str) -> list[str]:
        """Return the bounds that this entry gives ``name`` in ``file``."""
        if not any(fnmatchcase(file, path) for path in self.where):
            return []
        return [bound for pattern, bound in self.limits.items() if fnmatchcase(name, pattern)]

    def covers(self, limit: Limit) -> bool:
        return any(bound in (ANY_VALUE, limit.bound) for bound in self.bounds(limit.file, limit.name))


# ── Finding the limits: project files ───────────────────────────────


def _caps(specifiers: SpecifierSet) -> str:
    return ",".join(sorted(str(clause) for clause in specifiers if clause.operator not in (">=", ">")))


def _python_cap(marker: str) -> str:
    """Return the part of ``marker`` that leaves out newer Python versions."""
    found = _PYTHON_MARKER.findall(marker)
    if len(found) != len(re.findall(r"python_(?:full_)?version", marker)):
        raise ValueError(f"write the marker as python_version < '3.x': {marker}")
    return ",".join(sorted(operator + version for operator, version in found if operator not in (">=", ">")))


def _requirements(data: dict[str, Any]) -> Iterator[tuple[str, Requirement]]:
    """Yield every requirement of a project file with the place it stands in."""
    project = data.get("project", {})
    if "requires-python" in project:
        yield "requires-python", Requirement(f"python{project['requires-python']}")
    places = {
        "dependencies": project.get("dependencies", []),
        "build-system": data.get("build-system", {}).get("requires", []),
        **{f"[{extra}]": texts for extra, texts in project.get("optional-dependencies", {}).items()},
        **{f"group {group}": texts for group, texts in data.get("dependency-groups", {}).items()},
    }
    for place, texts in places.items():
        for text in texts:
            if isinstance(text, str):  # a group may also include another group
                yield place, Requirement(text)


def _in_requirement(file: str, requirement: Requirement) -> Iterator[Limit]:
    name = canonicalize_name(requirement.name)
    if caps := _caps(requirement.specifier):
        yield Limit(file, name, caps)
    if requirement.url:
        yield Limit(file, name, f"source {requirement.url}")
    if requirement.marker and (cap := _python_cap(str(requirement.marker))):
        yield Limit(file, name, f"python {cap}")


def _in_pyproject(file: str, data: dict[str, Any]) -> Iterator[Limit]:
    for _, requirement in _requirements(data):
        yield from _in_requirement(file, requirement)

    uv = data.get("tool", {}).get("uv", {})
    for kind in ("constraint", "build-constraint", "override"):
        for text in uv.get(f"{kind}-dependencies", []):
            held = Requirement(text)
            marker = f" ; {held.marker}" if held.marker else ""
            yield Limit(file, canonicalize_name(held.name), f"{kind} {held.specifier}{marker}")
    for name, sources in uv.get("sources", {}).items():
        for source in sources if isinstance(sources, list) else [sources]:
            if not source.get("workspace"):
                origin = " ".join(str(source[key]) for key in sorted(source) if key != "marker")
                yield Limit(file, canonicalize_name(name), f"source {origin}")
    for key in ("required-version", "exclude-newer"):
        if key in uv:
            yield Limit(file, "uv", f"{key} {uv[key]}")


def _in_requirement_file(file: str, text: str) -> Iterator[Limit]:
    for line in text.replace("\\\n", " ").splitlines():
        line = re.split(r"\s#|\s--hash", line)[0].strip()
        if line and not line.startswith("#"):
            requirement = Requirement(line)
            yield Limit(file, canonicalize_name(requirement.name), str(requirement.specifier))


def _in_overrides(file: str, overrides: dict[str, Any], parent: str = "") -> Iterator[Limit]:
    for name, value in overrides.items():
        if isinstance(value, dict):
            yield from _in_overrides(file, value, f"{parent}{name} > ")
        else:
            yield Limit(file, parent + name, str(value))


def _in_package_json(file: str, data: dict[str, Any]) -> Iterator[Limit]:
    for table in ("dependencies", "devDependencies"):
        for name, version in data.get(table, {}).items():
            if not version.startswith("^"):
                yield Limit(file, name, version)
    yield from _in_overrides(file, data.get("overrides", {}))


# ── Finding the limits: scripts, workflows and images ───────────────


def _values(expression: str, known: Known) -> list[str]:
    """Return every value that a GitHub expression can have. What only the run knows keeps a ``$``."""
    # Apart from these operators it reads like Python, so Python's parser finds the operands.
    python = re.sub(r"!(?!=)", " not ", expression.replace("&&", " and ").replace("||", " or "))
    try:
        return _operand(ast.parse(f"({python})", mode="eval").body, known)
    except SyntaxError:
        return _operand(ast.Name(expression), known)


def _operand(node: ast.expr, known: Known) -> list[str]:
    if isinstance(node, ast.BoolOp):
        *others, last = (_operand(operand, known) for operand in node.values)
        if isinstance(node.op, ast.And):
            return ["", *last]  # a condition that is not met leaves no value
        return [value for values in others for value in values if value] + last
    if isinstance(node, ast.Compare | ast.UnaryOp):
        return ["", "true"]
    if isinstance(node, ast.Constant):
        return [str(node.value)]
    name = "".join(ast.unparse(node).split())
    # One word without operators, so that the patterns for a script read on after it.
    return known.get(name, ["${{" + re.sub(r"[^\w.-]", "", name) + "}}"])


def _readings(written: Any, known: Known) -> list[str]:
    """Return the text once for each value that its variables and expressions can have."""
    text = "" if written is None else str(written)
    readings, end = [""], 0
    for found in _OPEN.finditer(text):
        expression, *names = found.groups()
        values = _values(expression, known) if expression else known.get(f"env.{names[0] or names[1]}", [found[0]])
        readings = [start + text[end : found.start()] + value for start in readings for value in values]
        end = found.end()
    return [start + text[end:] for start in readings]


def _commands(script: str, known: Known) -> Iterator[tuple[str, str]]:
    """Yield each line as it is written together with each of its readings."""
    known, assigned = dict(known), set()
    code = "\n".join(line for line in script.splitlines() if not line.lstrip().startswith("#"))
    for line in code.replace("\\\n", " ").splitlines():
        for name, value in _ASSIGNMENT.findall(line):
            values = _readings(value.strip("\"'"), known)
            if "$(" in value or "`" in value or (name in assigned and known[f"env.{name}"] != values):
                values = [f"${name}"]  # only the run knows what a command prints and which of two values counts
            assigned.add(name)
            known[f"env.{name}"] = values
        for reading in _readings(line, known):
            yield " ".join(line.split()), " ".join(reading.split())


def _unquoted(line: str) -> str:
    return " ".join(re.sub(r"[\"']", "", line).split())


def _pin(file: str, name: str, version: str, line: str) -> Iterator[Limit]:
    still_open = re.search(r"[$%]", name + version)
    if (still_open or version == "latest") and name.split("/")[-1].startswith("evidentia"):
        return  # the run decides which of our releases it takes
    yield Limit(file, name, UNREADABLE + line if still_open else version)


def _in_arguments(file: str, arguments: str, line: str, floors: bool = False) -> Iterator[Limit]:
    for name, bounds in _REQUIREMENT.findall(arguments):
        # `one>=1` is no limit and `one > $LOG` a redirect, but the variable in `one>=$V` can hold more than a floor.
        kept = [bound for bound in "".join(bounds.split()).split(",") if floors or re.match(r"[^>]|>=.*[$%]", bound)]
        if kept:
            yield from _pin(file, canonicalize_name(name), ",".join(sorted(kept)), line)


def _fetched(file: str, commands: Iterable[tuple[str, str]]) -> Iterator[Limit]:
    """Yield what install commands and release downloads ask for."""
    for written, reading in commands:
        line = _unquoted(reading)
        for tool, tag in _RELEASE_URL.findall(line):
            yield from _pin(file, tool, tag or "latest", written)
        for before, after in _RELEASE_COMMAND.findall(line):
            arguments = re.sub(r"--(clobber|skip-existing)\b", "", before + after)
            options = dict(re.findall(r"(--?\w+)[ =](\S+)", arguments))
            repository = options.get("--repo") or options.get("-R") or "evidentia"
            tags = re.sub(r"--?\w+[ =]\S+", "", arguments).split() or ["latest"]
            yield from _pin(file, repository.split("/")[-1], tags[0], written)
        for arguments in _INSTALL_COMMAND.findall(line):
            yield from _in_arguments(file, arguments, written)
            for tool, version in _TOOL_AT_VERSION.findall(arguments):
                yield from _pin(file, tool, version, written)
        for package in _packages(reading):  # the arguments above end at the `;` of a marker
            yield from _in_arguments(file, package, written)


def _packages(line: str) -> Iterator[str]:
    """Yield each package that an install command names, together with the version it asks for."""
    # `--with=one` and `-qr a.txt` mean `--with one` and `-q -r a.txt`.
    line = re.sub(r"(?<!\S)(--(?:from|package|spec|with)|-[pw])=", r"\1 ", line)
    line = re.sub(r"(?<!\S)(-[A-Za-z]+)([A-Za-z])(?!\S)", r"\1 -\2", line)
    for command, runs_a_tool, uv_run, injects, arguments in _COMMAND_WITH_QUOTES.findall(line):
        takes_a_value = next(options for program, options in _TAKES_A_VALUE.items() if command.startswith(program))
        named: list[str] = []
        others: list[str] = []
        first_is_a_package = not (uv_run or injects)
        for option, word in pairwise(["", *re.findall(_WORD, arguments)]):
            if runs_a_tool and command.startswith("np") and word in ("--no", "--no-install"):
                named, others = [], []  # npm downloads nothing then, so `npm ci` chose the version
                break
            if word.startswith("-") or takes_a_value.fullmatch(option):
                continue
            if option in ("--with", "-w"):
                named.append(word)
            elif option in ("--from", "--package", "--spec", "-p"):
                named.append(word)
                first_is_a_package = False  # but a command that this package brings
            else:
                others.append(word)
                if runs_a_tool or uv_run:
                    break  # the other words go to the tool
        for word in named + (others if first_is_a_package else others[1:]):
            yield from map(str.strip, _NEXT_PACKAGE.split(word.strip("\"'")))


def _in_script(file: str, script: str, known: Known) -> Iterator[Limit]:
    commands = list(_commands(script, known))
    yield from _fetched(file, commands)
    for written, reading in commands:
        for package in _packages(reading):
            if tool := _FLOATING.fullmatch(package):
                yield from _pin(file, tool[1], "latest", written)
        line = _unquoted(reading)
        for tool, version in _EXACT_PIN.findall(line):
            yield Limit(file, canonicalize_name(tool), version)
        if lines := re.match(r"(.*)> ?docker/requirements\.in", line):
            yield from _in_arguments(file, lines[1].replace("\\n", " "), written, floors=True)


def _in_step(file: str, step: dict[str, Any], known: Known) -> Iterator[Limit]:
    if "uses" not in step:
        yield from _in_script(file, step.get("run", ""), known)
        return
    action = step["uses"].split("@")[0].split("/")[-1]
    tool = re.sub(r"^setup-|-(action|installer)$", "", action)
    inputs = step.get("with") or {}
    if action in _NEWEST_BY_DEFAULT and "version-file" not in inputs:
        inputs = {"version": None, **inputs}
    if action == "setup-buildx-action" and "image=" not in str(inputs.get("driver-opts")):
        yield Limit(file, "moby/buildkit", "buildx-stable-1")
    for key, value in inputs.items():
        named = re.search(r"(?:^|[-_])(?:version|release|tag)(-file)?$", key)
        if not named or key.startswith("python-version"):
            continue
        for version in ["$"] if named[1] else _readings(value, known):  # the file itself is not read
            if version or action in _NEWEST_BY_DEFAULT:
                yield from _pin(file, tool, version or "latest", f"{key}: {value}")


def _in_workflow(file: str, workflow: dict[str, Any]) -> Iterator[Limit]:
    inputs = (workflow.get("inputs") or {}).items()  # of a composite action
    defaults = {f"inputs.{name}": _readings(spec["default"], {}) for name, spec in inputs if "default" in (spec or {})}
    jobs = workflow["jobs"].values() if "jobs" in workflow else [workflow.get("runs", {})]
    for job in jobs:
        for step in job.get("steps", []):
            known = _THIS_REPOSITORY | defaults
            for scope in (workflow, job, step):
                known |= {f"env.{name}": _readings(value, known) for name, value in (scope.get("env") or {}).items()}
            yield from _in_step(file, step, known)


def _in_dockerfile(file: str, text: str) -> Iterator[Limit]:
    yield from _in_script(file, text, {})
    for written, reading in _commands(text, {}):
        for image, tag in _BASE_IMAGE.findall(_unquoted(reading)):
            if tag or "$" in image:
                yield from _pin(file, image, tag or image, written)


def _in_python(file: str, source: str) -> Iterator[Limit]:
    tree = ast.parse(source)
    docstrings = {id(node.value) for node in ast.walk(tree) if isinstance(node, ast.Expr)}
    for node in ast.walk(tree):
        if isinstance(node, ast.Constant) and isinstance(node.value, str) and id(node) not in docstrings:
            for limit in _fetched(file, _commands(node.value, {})):
                if not limit.bound.startswith(UNREADABLE):  # what fills the gap is not in the string
                    yield limit


def _images(file: str, text: str) -> Iterator[Limit]:
    for line in text.splitlines():
        if not line.lstrip().startswith("#"):
            for image, tag, digest in _IMAGE.findall(line):
                if tag or digest != f"sha256:{0:064}":  # the zeros stand for a digest that --build-arg gives
                    yield Limit(file, image, tag or digest)


# ── Finding the limits: tools that keep versions in their own file ──


def _in_hooks(file: str, config: dict[str, Any]) -> Iterator[Limit]:
    for repository in config["repos"]:
        if "rev" in repository:
            yield Limit(file, repository["repo"].split("/")[-1], repository["rev"])


def _in_update_rules(file: str, config: dict[str, Any]) -> Iterator[Limit]:
    for ecosystem in config["updates"]:
        for rule in ecosystem.get("ignore", []):
            kinds = [kind.rsplit("-", 1)[-1] for kind in rule.get("update-types", [])]
            yield Limit(file, rule["dependency-name"], " ".join(["ignore", *rule.get("versions", []), *kinds]))


def _read(root: Path, *patterns: str) -> Iterator[tuple[str, str]]:
    for path in sorted(chain.from_iterable(root.glob(pattern) for pattern in patterns)):
        yield path.relative_to(root).as_posix(), path.read_text(encoding="utf-8")


def _project_files(root: Path) -> Iterator[tuple[str, dict[str, Any]]]:
    for file, text in _read(root, "pyproject.toml", "packages/*/pyproject.toml"):
        yield file, tomllib.loads(text)


def find_limits(root: Path) -> set[Limit]:
    """Return the version limits in the files under ``root``."""
    limits: set[Limit] = set()
    for file, data in _project_files(root):
        limits.update(_in_pyproject(file, data))
    for file, text in _read(
        root, "docker/requirements.in", "docker/demo/requirements.txt", ".github/workflows/requirements/*.txt"
    ):
        limits.update(_in_requirement_file(file, text))
    for file, text in _read(root, "packages/evidentia-ui/package.json"):
        limits.update(_in_package_json(file, json.loads(text)))
    for file, text in _read(root, ".github/workflows/*.y*ml", ".github/actions/**/action.y*ml"):
        limits.update(_in_workflow(file, yaml.safe_load(text)), _images(file, text))
    for file, text in _read(root, "Dockerfile", "docker/Dockerfile*", ".clusterfuzzlite/Dockerfile"):
        limits.update(_in_dockerfile(file, text), _images(file, text))
    for file, text in _read(root, "scripts/**/*.sh", ".clusterfuzzlite/*.sh", ".githooks/*"):
        limits.update(_in_script(file, text, {}))
    for file, text in _read(root, "scripts/**/*.py"):
        limits.update(_in_python(file, text))
    for file, text in _read(root, ".pre-commit-config.yaml"):
        limits.update(_in_hooks(file, yaml.safe_load(text)))
    for file, text in _read(root, ".github/dependabot.yml"):
        limits.update(_in_update_rules(file, yaml.safe_load(text)))
    return limits


# ── The register ────────────────────────────────────────────────────


def _malformed(raw: Any) -> str | None:
    if not isinstance(raw, dict) or set(raw) != set(_FIELDS):
        return f"an entry has exactly these fields: {', '.join(_FIELDS)}"
    if not isinstance(raw["limits"], dict) or not isinstance(raw["where"], list):
        return "`limits` maps names to versions and `where` is a list of files"
    texts = [raw["id"], raw["why"], raw["ends"], raw["checked_by"], *raw["where"]]
    texts += [*raw["limits"].keys(), *raw["limits"].values()]
    if not raw["limits"] or not raw["where"] or not all(isinstance(t, str) and t.strip() for t in texts):
        return "no field may be empty, and every version is a quoted string"
    if type(raw["review_by"]) is not date:
        return "`review_by` is a date such as 2027-03-01"
    return None


def read_register(path: Path) -> tuple[list[Entry], list[str]]:
    """Return the entries of the register and what is wrong with its form."""
    entries: list[Entry] = []
    problems: list[str] = []
    for number, raw in enumerate(yaml.safe_load(path.read_text(encoding="utf-8"))["entries"], start=1):
        label = raw.get("id") if isinstance(raw, dict) else None
        if problem := _malformed(raw):
            problems.append(f"{label or f'entry {number}'}: {problem}")
        elif any(entry.id == label for entry in entries):
            problems.append(f"{label}: two entries have this id")
        else:
            entries.append(Entry(**raw))
    return entries, problems


def compare(limits: set[Limit], entries: list[Entry]) -> list[str]:
    """Return every limit without exactly one entry, and every entry without its limits."""
    problems = []
    for limit in sorted(limits):
        owners = [entry.id for entry in entries if entry.covers(limit)]
        if limit.bound.startswith(UNREADABLE):
            line = limit.bound.removeprefix(UNREADABLE)
            problems.append(f"{limit.file}: cannot read the version of {limit.name} in: {line}")
        elif not owners:
            problems.append(f'{limit.file}: no entry covers {limit.name}: "{limit.bound}"')
        elif len(owners) > 1:
            problems.append(f"{limit.file}: {limit.name} {limit.bound} has more than one entry: {', '.join(owners)}")
    for entry in entries:
        covered = [limit for limit in limits if entry.covers(limit)]
        for name, bound in entry.limits.items():
            if not any(fnmatchcase(limit.name, name) for limit in covered):
                problems.append(f'{entry.id}: no file in `where` holds {name}: "{bound}"')
        for path in entry.where:
            if not any(fnmatchcase(limit.file, path) for limit in covered):
                problems.append(f"{entry.id}: {path} holds none of its limits")
    return problems


def missing_bounds(root: Path, entries: list[Entry]) -> list[str]:
    """Return every requirement without a bound that the register gives its library in that file.

    ``compare`` cannot see this gap: an extra repeats a requirement of ``all``, and
    the bound in one of them is enough to match the entry.
    """
    problems = []
    for file, data in _project_files(root):
        for place, requirement in _requirements(data):
            name = canonicalize_name(requirement.name)
            held = {limit.bound for limit in _in_requirement(file, requirement)}
            for entry in entries:
                for bound in entry.bounds(file, name):
                    if not (bound in held or bound.startswith(_UV_KINDS) or (bound == ANY_VALUE and held)):
                        problems.append(f'{file}: {name} in {place} lacks "{bound}" of entry {entry.id}')
    return problems


def dates(entries: list[Entry], today: date) -> tuple[list[str], list[str]]:
    """Return the entries whose date has passed, and those it will pass soon."""
    passed, soon = [], []
    for entry in sorted(entries, key=lambda entry: entry.review_by):
        days = (entry.review_by - today).days
        line = f"{entry.id}: review by {entry.review_by} ({entry.checked_by}). What ends it: {entry.ends}"
        if days < 0:
            passed.append(line)
        elif days <= WARN_DAYS:
            soon.append(line)
    return passed, soon


def check(root: Path, today: date, enforce_dates: bool) -> int:
    limits = find_limits(root)
    entries, problems = read_register(root / REGISTER)
    problems += compare(limits, entries) + missing_bounds(root, entries)
    passed, soon = dates(entries, today)

    warn = "::warning title=Version limit::" if os.environ.get("GITHUB_ACTIONS") == "true" else "WARN: "
    for line in soon if enforce_dates else passed + soon:
        print(warn + line)
    for line in problems:
        print(f"FAIL: {line}")
    for line in passed if enforce_dates else []:
        print(f"FAIL: the date has passed. {line}")

    if problems or (enforce_dates and passed):
        print(f"\ncheck_version_limits: FAIL. The register is {REGISTER}; docs/engineering-practices.md explains it.")
        return 1
    print(f"check_version_limits: PASS. {len(limits)} limits, {len(entries)} entries.")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument(
        "--enforce-dates",
        action="store_true",
        help="fail when a review date has passed (the release gate and the weekly workflow)",
    )
    args = parser.parse_args(argv)
    return check(REPO_ROOT, date.today(), args.enforce_dates)


if __name__ == "__main__":
    sys.exit(main())
