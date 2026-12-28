"""``scripts/acceptance_kit.py``, run against a stand-in for Evidentia.

The stand-in is a virtual environment whose ``evidentia`` command is
``_fake_evidentia.py``. It answers like the release that the test names, or
shows planned defects, so the tests can see what the kit reports about a
release that is wrong. The acceptance-kit job of consistency.yml runs the kit
against real wheels.
"""

from __future__ import annotations

import ast
import contextlib
import dataclasses
import hashlib
import importlib.util
import io
import json
import os
import platform
import re
import shlex
import shutil
import sys
import sysconfig
import urllib.parse
import urllib.request
import venv
from collections.abc import Callable, Iterable, Iterator
from pathlib import Path
from types import ModuleType
from typing import Any

import pytest
import yaml
from evidentia_core.catalogs.loader import load_any_catalog
from evidentia_core.catalogs.registry import FrameworkRegistry
from evidentia_core.gap_analyzer.analyzer import GapAnalyzer
from evidentia_core.gap_analyzer.inventory import load_inventory

REPO_ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(REPO_ROOT / "scripts"))

import release_version  # noqa: E402

SCRIPT = REPO_ROOT / "scripts" / "acceptance_kit.py"
GUIDE = REPO_ROOT / "docs" / "acceptance-kit.md"
FAKE = Path(__file__).with_name("_fake_evidentia.py")
NEWEST = "0.14.0"
# Evidentia uses these files only when the variable names one. The kit leaves the variables out,
# and no command sees those of the operator.
LEFT_OUT = (
    "EVIDENTIA_API_CONFIG_FILE",
    "EVIDENTIA_ENTERPRISE_RETENTION_PROFILES_FILE",
    "EVIDENTIA_INCIDENT_CLOCK_PROFILES_FILE",
    "EVIDENTIA_RBAC_POLICY_FILE",
)


@pytest.fixture(scope="module")
def kit() -> ModuleType:
    spec = importlib.util.spec_from_file_location("acceptance_kit_under_test", SCRIPT)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


class StandIn:
    """An environment that looks installed, with a command the test controls."""

    def __init__(self, root: Path, kit: ModuleType) -> None:
        self.kit = kit
        venv.create(root, with_pip=False, symlinks=os.name != "nt")
        self.scripts = root / ("Scripts" if os.name == "nt" else "bin")
        self.python = self.scripts / ("python.exe" if os.name == "nt" else "python")
        paths = {"base": str(root), "platbase": str(root)}
        self.site = Path(sysconfig.get_path("purelib", "venv", vars=paths))
        shutil.copy(FAKE, self.scripts / "fake_evidentia.py")
        if os.name == "nt":
            self.command = self.scripts / "evidentia.cmd"
            self.command.write_text('@"%~dp0python.exe" "%~dp0fake_evidentia.py" %*\n', encoding="utf-8")
        else:
            self.command = self.scripts / "evidentia"
            self.command.write_text(
                '#!/bin/sh\nexec "${0%/*}/python" "${0%/*}/fake_evidentia.py" "$@"\n', encoding="utf-8"
            )
            self.command.chmod(0o755)
        examples = self.site / "evidentia" / "examples"
        examples.mkdir(parents=True)
        (self.site / "evidentia" / "__init__.py").write_text(
            'raise ImportError("The kit must not import evidentia.")\n', encoding="utf-8"
        )
        self.sample = examples / "sample-inventory.yaml"
        self.sample.write_bytes(b"organization: Example Organization\n")
        self.packages: list[str] = []

    def answer_like(
        self,
        release: str = NEWEST,
        *,
        version: str | None = None,
        defects: Iterable[str] = (),
        packages: dict[str, str] | None = None,
        missing: Iterable[str] = (),
        from_file: bool = False,
        private: str = "",
    ) -> StandIn:
        """Set the release that the stand-in imitates and forget the earlier calls."""
        version = version or release
        for folder in self.site.glob("evidentia*.dist-info"):
            shutil.rmtree(folder)
        self.packages = [name for name in self.kit.PACKAGES if name not in missing]
        for name in self.packages:
            self.add_package(name, (packages or {}).get(name, version), from_file)
        expected = self.kit.EXPECTED[release]
        plan = {**dataclasses.asdict(expected), "gaps": expected.gaps, "counts": expected.counts}
        plan |= {"version": version, "defects": list(defects), "private": private}
        (self.scripts / "plan.json").write_text(json.dumps(plan), encoding="utf-8")
        (self.scripts / "calls.jsonl").unlink(missing_ok=True)
        return self

    def add_package(self, name: str, version: str, from_file: bool = False) -> None:
        folder = self.site / f"{name.replace('-', '_')}-{version}.dist-info"
        folder.mkdir()
        (folder / "METADATA").write_text(f"Metadata-Version: 2.1\nName: {name}\nVersion: {version}\n", encoding="utf-8")
        (folder / "INSTALLER").write_text("pip\n", encoding="utf-8")
        (folder / "RECORD").touch()
        if name == "evidentia":
            self.list_command(self.command)
        if from_file:
            (folder / "direct_url.json").write_text('{"url": "file:///somewhere"}', encoding="utf-8")

    def list_command(self, command: Path | None) -> None:
        """Name the command among the files of the package, or none."""
        record = next(self.site.glob("evidentia-*.dist-info")) / "RECORD"
        files = [self.site / "evidentia" / "__init__.py", *filter(None, [command])]
        lines = [f"{Path(os.path.relpath(file, self.site)).as_posix()},,\n" for file in files]
        record.write_text("".join(lines), encoding="utf-8")

    def calls(self) -> list[dict[str, Any]]:
        lines = (self.scripts / "calls.jsonl").read_text(encoding="utf-8").splitlines()
        return [json.loads(line) for line in lines]


@pytest.fixture(scope="module")
def environment(kit: ModuleType, tmp_path_factory: pytest.TempPathFactory) -> StandIn:
    return StandIn(tmp_path_factory.mktemp("stand-in") / "env", kit)


class Outcome:
    """What one run of the kit left behind."""

    def __init__(self, kit: ModuleType, folder: Path, *arguments: str | Path) -> None:
        printed = io.StringIO()
        with contextlib.redirect_stdout(printed):
            self.code = kit.main([*map(str, arguments), "--report-dir", str(folder)])
        self.folder = folder
        self.printed = printed.getvalue()
        self.text = (folder / "report.json").read_text(encoding="utf-8")
        self.report: dict[str, Any] = json.loads(self.text)
        self.summary = (folder / "summary.md").read_text(encoding="utf-8")

    def scenario(self, number: int) -> dict[str, Any]:
        return next(each for each in self.report["scenarios"] if each["number"] == number)

    def step(self, number: str) -> dict[str, Any]:
        steps = self.scenario(int(number.split(".")[0]))["steps"]
        return next(step for step in steps if step["number"] == number)

    def failed_checks(self, number: str | None = None) -> dict[str, tuple[Any, Any]]:
        """The name of each failed check of one step or of all, with what was expected and what came."""
        return {
            check["name"]: (check["expected"], check["actual"])
            for scenario in self.report["scenarios"]
            for step in scenario["steps"]
            for check in step["checks"]
            if not check["passed"] and number in (None, step["number"])
        }


@pytest.fixture
def run(kit: ModuleType, environment: StandIn, tmp_path: Path) -> Callable[..., Outcome]:
    def start(*arguments: str) -> Outcome:
        return Outcome(kit, tmp_path / "report", "--installed", environment.python, *arguments)

    return start


@pytest.fixture
def only(kit: ModuleType, monkeypatch: pytest.MonkeyPatch) -> Callable[..., None]:
    """Leave the other scenarios out, and all crosswalks but one. Every step starts several processes.

    All scenarios build on scenario 0, so that one stays.
    """
    every, expected = kit.scenarios, kit.EXPECTED[NEWEST]

    def choose(*numbers: int) -> None:
        monkeypatch.setattr(kit, "scenarios", lambda: [each for each in every() if each.number in {0, *numbers}])
        one = dataclasses.replace(expected, crosswalks=expected.crosswalks[-1:])
        monkeypatch.setitem(kit.EXPECTED, NEWEST, one)

    return choose


@dataclasses.dataclass
class GoodRun:
    outcome: Outcome
    calls: list[dict[str, Any]]
    operator: Path


@pytest.fixture(scope="module")
def good(kit: ModuleType, environment: StandIn, tmp_path_factory: pytest.TempPathFactory) -> GoodRun:
    """All scenarios against a release without defects, for an operator who uses Evidentia already."""
    folder = tmp_path_factory.mktemp("good")
    operator = folder / "operator"
    environment.answer_like()
    with pytest.MonkeyPatch.context() as variables:
        for name in (*kit.STORE_FOLDERS, *kit.STORE_FILES, *LEFT_OUT, "HOME", "APPDATA"):
            variables.setenv(name, str(operator / name))
        variables.setenv("EVIDENTIA_API_TOKEN", "a" * 16)
        variables.setenv("PYTHONPATH", str(operator))
        outcome = Outcome(kit, folder / "report", "--installed", environment.python)
    return GoodRun(outcome, environment.calls(), operator)


# What the kit is made of


def test_the_kit_needs_nothing_but_python() -> None:
    tree = ast.parse(SCRIPT.read_text(encoding="utf-8"))
    imported = {alias.name for node in ast.walk(tree) if isinstance(node, ast.Import) for alias in node.names}
    imported |= {node.module or "." for node in ast.walk(tree) if isinstance(node, ast.ImportFrom)}

    assert {name.split(".")[0] for name in imported} <= set(sys.stdlib_module_names)


def test_an_old_python_gets_a_sentence_and_no_traceback(
    kit: ModuleType, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    # Python 3.9 still comes with some systems. It has to be able to read the file at all.
    ast.parse(SCRIPT.read_text(encoding="utf-8"), feature_version=(3, 9))

    monkeypatch.setattr(kit, "MINIMUM_PYTHON", (99, 0))

    assert kit.main(["--install", NEWEST]) == 1
    assert "Python 99.0 or later" in capsys.readouterr().err


def test_the_kit_installs_the_packages_that_evidentia_depends_on(kit: ModuleType) -> None:
    project = (REPO_ROOT / "packages" / "evidentia" / "pyproject.toml").read_text(encoding="utf-8")
    dependencies = project.split("\ndependencies = [", 1)[1].split("\n]", 1)[0]

    assert set(kit.PACKAGES) == {"evidentia", *re.findall(r'^\s*"(evidentia-[a-z]+)', dependencies, re.MULTILINE)}
    every = {project.parent.name for project in REPO_ROOT.glob("packages/*/pyproject.toml")}
    assert {*kit.PACKAGES, *kit.OPTIONAL_PACKAGES} == every


# Which expected values belong to a version


@pytest.mark.parametrize(
    "text",
    [
        *("0.13.3", "0.14.0", "0.14.0rc1", "1.0.0rc12", "10.20.30"),
        *("", "latest", "0.14", "0.14.0.1", "v0.14.0", "0.014.0", "0.14.00", "0..0", "0.14.x", "0.14.*", " 0.14.0"),
        *("0.14.0rc", "0.14.0rc0", "0.14.0rc01", "0.14.0-rc.1", "0.14.0RC1", "0.14.0rc1rc2", "0.14.0b1", "0.14.0.dev3"),
        "0.1\N{ARABIC-INDIC DIGIT FOUR}.0",
    ],
)
def test_the_kit_reads_a_version_like_the_other_scripts(kit: ModuleType, text: str) -> None:
    # The kit is a single file, so it cannot import the definition that the other scripts share.
    try:
        expected = release_version.parse(text)[:3]
    except ValueError:
        expected = ()

    assert kit._release_numbers(text) == expected


@pytest.mark.parametrize(
    ("version", "expected"),
    [("0.13.3", "0.13.3"), ("0.13.4", "0.13.3"), ("0.14.0rc1", "0.14.0"), ("0.14.0", "0.14.0"), ("0.14.12", "0.14.0")],
)
def test_a_published_version_chooses_its_own_expected_values(kit: ModuleType, version: str, expected: str) -> None:
    name, reason = kit.choose_set(version, asked=None, published=True)

    assert name == expected
    assert version in reason


@pytest.mark.parametrize(
    ("version", "advice"),
    [
        ("0.13.2", "No kit has values for a release before 0.13.3."),
        ("0.12.0", "No kit has values for a release before 0.13.3."),
        ("0.15.0", "Use the kit that is attached to that release."),
        ("1.0.0rc1", "Use the kit that is attached to that release."),
        ("0.14.0.dev3", "Name the release it has to behave like with --expect"),
    ],
)
def test_a_version_is_never_compared_with_the_values_of_another(kit: ModuleType, version: str, advice: str) -> None:
    with pytest.raises(kit.KitError, match="no expected values for " + re.escape(version)) as refused:
        kit.choose_set(version, asked=None, published=True)

    # The first release with a kit is newer than the oldest values, so an older one has none to download.
    assert advice in str(refused.value)
    assert ("attached" in str(refused.value)) == ("attached" in advice)


def test_a_build_from_a_checkout_has_to_name_its_expected_values(kit: ModuleType) -> None:
    # Such a build carries the number of the last release and may already behave differently.
    with pytest.raises(kit.KitError, match="--expect"):
        kit.choose_set("0.13.3", asked=None, published=False)

    assert kit.choose_set("0.13.3", asked="0.14.0", published=False) == ("0.14.0", "named with --expect")


def test_the_kit_has_expected_values_for_the_version_of_this_tree(kit: ModuleType) -> None:
    project = (REPO_ROOT / "packages" / "evidentia" / "pyproject.toml").read_text(encoding="utf-8")
    version = re.search(r'^version = "([^"]+)"', project, re.MULTILINE)

    assert version is not None
    assert kit.choose_set(version[1], asked=None, published=True)


def test_the_newest_expected_catalogs_are_those_of_this_tree(kit: ModuleType) -> None:
    # A changed catalog needs new expected values. This says so before a release does.
    contents = {
        "control": "controls",
        "obligation": "obligations",
        "technique": "techniques",
        "vulnerability": "vulnerabilities",
    }
    frameworks = FrameworkRegistry().manifest.frameworks

    sizes = {each.id: len(getattr(load_any_catalog(each.id), contents[each.category])) for each in frameworks}

    assert sizes == kit.EXPECTED[NEWEST].controls


def test_the_kit_looks_into_every_crosswalk_of_this_tree(kit: ModuleType) -> None:
    folder = REPO_ROOT / "packages/evidentia-core/src/evidentia_core/catalogs/data/mappings"
    files = [json.loads(file.read_text(encoding="utf-8")) for file in folder.glob("*.json")]
    bundled = {(file["source_framework"], file["target_framework"]): file["mappings"] for file in files}
    lookups = {(lookup.source, lookup.target): lookup for lookup in kit.EXPECTED[NEWEST].crosswalks}

    assert lookups.keys() == bundled.keys()
    for name, lookup in lookups.items():
        rows = [row for row in bundled[name] if row["source_control_id"] == lookup.control]
        mapped = [(row["target_control_id"], row["relationship"]) for row in rows]
        assert mapped == [*lookup.maps_to.items()]


def test_the_expected_control_is_that_of_this_tree(kit: ModuleType) -> None:
    # The kit has the text from NIST, and this tree has its own copy of the catalog.
    expected = kit.EXPECTED[NEWEST]

    control = FrameworkRegistry().get_catalog("nist-800-53-rev5").get_control(expected.control["ID"])

    assert control is not None
    assert control.description.splitlines() == [*expected.statement]
    shown = {"ID": control.id, "Title": control.title, "Family": control.family}
    assert {**shown, "Enhancements": str(len(control.enhancements))} == expected.control


def test_the_pipeline_compares_this_tree_with_the_newest_values(kit: ModuleType) -> None:
    workflow = yaml.safe_load((REPO_ROOT / ".github/workflows/consistency.yml").read_text(encoding="utf-8"))
    script = "\n".join(step.get("run", "") for step in workflow["jobs"]["acceptance-kit"]["steps"])
    command = re.search(r"scripts/acceptance_kit\.py (.+)", script)

    assert command is not None
    arguments = kit.read_arguments(shlex.split(command[1]))
    assert f"--out-dir {arguments.wheels}" in script
    assert arguments.expect == list(kit.EXPECTED)[-1] == NEWEST


# Wrong arguments


@pytest.mark.parametrize(
    ("arguments", "says"),
    [
        ([], "one of the arguments"),
        (["--install", "0.13.3", "--installed"], "not allowed with"),
        (["--image", "evidentia:v0.13.3", "--installed"], "not allowed with"),
        (["--install", "latest"], "is not a version"),
        (["--installed", "--expect", "0.1.0"], "invalid choice"),
        (["--wheels", "."], "--expect"),
    ],
)
def test_wrong_arguments_end_with_2_and_leave_no_report(
    kit: ModuleType,
    arguments: list[str],
    says: str,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.chdir(tmp_path)

    with pytest.raises(SystemExit) as stopped:
        kit.main(arguments)

    assert stopped.value.code == 2
    assert says in capsys.readouterr().err
    assert not list(tmp_path.iterdir())


def test_an_earlier_report_is_never_overwritten(
    kit: ModuleType, environment: StandIn, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    (tmp_path / "summary.md").write_text("earlier", encoding="utf-8")

    with pytest.raises(SystemExit) as stopped:
        kit.main(["--installed", str(environment.python), "--report-dir", str(tmp_path)])

    assert stopped.value.code == 2
    assert "exists already" in capsys.readouterr().err
    assert (tmp_path / "summary.md").read_text(encoding="utf-8") == "earlier"


def test_a_report_folder_that_cannot_be_made_is_one_sentence(
    kit: ModuleType, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    (tmp_path / "file").touch()

    assert kit.main(["--installed", "--report-dir", str(tmp_path / "file" / "report")]) == 1
    assert "The report folder cannot be made" in capsys.readouterr().err


# The run stays away from the operator's own data


def test_the_kit_moves_every_store_that_evidentia_has(kit: ModuleType) -> None:
    inventory = json.loads((REPO_ROOT / "tests/fixtures/persisted_data/inventory.json").read_text(encoding="utf-8"))
    variables = {name for store in inventory["stores"] for name in store.get("environment", [])}

    assert {*kit.STORE_FOLDERS, *kit.STORE_FILES} == variables - {*LEFT_OUT}


def test_a_command_sees_no_store_and_no_setting_of_the_operator(kit: ModuleType, good: GoodRun) -> None:
    for call in good.calls:
        work = Path(call["folder"])
        environment = call["environment"]
        for name in (*kit.STORE_FOLDERS, *kit.STORE_FILES, "HOME", "USERPROFILE", "TMPDIR"):
            assert Path(environment[name]).is_relative_to(work), name
        assert not {*LEFT_OUT, "EVIDENTIA_API_TOKEN", "PYTHONPATH"} & environment.keys()
        # Packages from `pip install --user` have to load. Nothing is written there.
        assert [name for name, value in environment.items() if str(good.operator) in value] == ["PYTHONUSERBASE"]
    assert not good.operator.exists()


def test_a_command_gets_what_a_program_needs_to_start_and_nothing_else(kit: ModuleType, tmp_path: Path) -> None:
    # Python on a busy Windows computer finds the processor only in PROCESSOR_ARCHITECTURE.
    needed = {"Path": "programs", "SystemRoot": "windows", "PROCESSOR_ARCHITECTURE": "AMD64", "LANG": "C.UTF-8"}
    private = {"AWS_PROFILE": "work", "HTTPS_PROXY": "http://proxy.example.com", "PYTHONPATH": "mine"}

    environment = kit.child_environment(tmp_path, {**needed, **private}, "")

    assert needed.items() <= environment.items()
    assert not private.keys() & environment.keys()


def test_a_command_that_never_ends_is_stopped(kit: ModuleType, tmp_path: Path) -> None:
    # On Windows the Python of a virtual environment starts a second process, like the command `evidentia` does.
    waits = "import time; print('started', flush=True); time.sleep(60)"

    answer = kit.execute([sys.executable, "-c", waits], tmp_path, limit=5)

    assert answer.exit_code is None
    assert answer.stdout.split() == [b"started"]
    assert answer.seconds < 40


def test_the_temporary_folder_is_removed(good: GoodRun) -> None:
    assert not Path(good.calls[0]["folder"]).parent.exists()


def test_the_temporary_folder_stays_when_the_operator_asks_for_it(
    environment: StandIn, run: Callable[..., Outcome], only: Callable[..., None]
) -> None:
    environment.answer_like()
    only(0)

    run("--keep-work-folder")

    work = Path(environment.calls()[0]["folder"])
    # Without this file Evidentia would look for a configuration in the folders above.
    assert (work / "evidentia.yaml").read_bytes() == b""
    shutil.rmtree(work.parent)


# What the report says


def test_a_release_without_defects_passes(good: GoodRun) -> None:
    assert good.outcome.failed_checks() == {}
    assert good.outcome.report["result"] == "passed"
    assert good.outcome.report["exit_code"] == good.outcome.code == 0
    assert {scenario["result"] for scenario in good.outcome.report["scenarios"]} == {"passed"}
    assert "acceptance report: PASSED" in good.outcome.summary


def test_the_report_names_what_was_tested_and_where(kit: ModuleType, good: GoodRun) -> None:
    report = good.outcome.report

    assert report["schema_version"] == 1
    assert report["kit"]["sha256"] == hashlib.sha256(SCRIPT.read_bytes()).hexdigest()
    assert re.fullmatch(r"\d+\.\d+\.\d+", report["kit"]["version"])
    for moment in (report["started"], report["finished"]):
        assert re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ", moment)
    assert report["expected_values"]["release"] == NEWEST
    tested = report["tested"]
    assert tested["packages"] == dict.fromkeys(kit.PACKAGES, NEWEST)
    # The stand-in was made without pip, like an environment of uv, so the version is not known.
    assert tested["installer"] == {"name": "pip", "version": "not recorded in the environment"}
    assert ", installer pip, version not recorded in the environment\n" in good.outcome.summary
    assert tested["python"] == f"{platform.python_implementation()} {platform.python_version()}"
    assert tested["architecture"] == platform.machine()
    assert platform.release() in tested["operating_system"] or platform.system() == "Darwin"
    assert tested["container"] is None
    assert report["kit_ran_on"]["python"] == tested["python"]


@pytest.mark.parametrize(
    ("installer", "pip", "expected", "shown"),
    [
        ("pip", "26.2", {"name": "pip", "version": "26.2"}, "installer pip 26.2\n"),
        (
            *("uv", "26.2", {"name": "uv", "version": "not recorded in the environment"}),
            "installer uv, version not recorded in the environment\n",
        ),
        (
            *("", None, dict.fromkeys(("name", "version"), "not recorded in the environment")),
            "installer not recorded in the environment\n",
        ),
    ],
)
def test_the_report_names_the_installer_or_says_that_it_is_unknown(
    environment: StandIn,
    run: Callable[..., Outcome],
    only: Callable[..., None],
    installer: str,
    pip: str | None,
    expected: dict[str, str],
    shown: str,
) -> None:
    environment.answer_like()
    only(0)
    package = next(environment.site.glob("evidentia-0*.dist-info"))
    (package / "INSTALLER").write_text(f"{installer}\n", encoding="utf-8")
    if pip:  # uv leaves a pip in an environment that is made with --seed
        environment.add_package("pip", pip)

    try:
        outcome = run()
    finally:
        for folder in environment.site.glob("pip-*.dist-info"):
            shutil.rmtree(folder)

    assert outcome.code == 0
    assert outcome.report["tested"]["installer"] == expected
    assert shown in outcome.summary


def test_a_step_records_the_command_the_answer_and_a_hash(good: GoodRun) -> None:
    step = good.outcome.step("0.1")

    assert step["command"] == ["evidentia", "version"]
    assert step["exit_code"] == 0
    assert step["seconds"] > 0
    printed = f"Evidentia v{NEWEST}\n".encode()
    assert step["stdout"] == {"bytes": len(printed), "sha256": hashlib.sha256(printed).hexdigest()}
    assert step["result"] == "passed"
    assert "output" not in step


def test_the_report_has_every_variable_that_the_kit_sets_for_a_command(
    kit: ModuleType, good: GoodRun, tmp_path: Path
) -> None:
    # Without them nobody can repeat a step and get the same hash.
    recorded = good.outcome.report["tested"]["variables_set_by_the_kit"]

    assert kit.LAYOUT.items() <= recorded.items()
    assert {*kit.STORE_FOLDERS, *kit.STORE_FILES, "HOME", "PYTHONIOENCODING", "PYTHONUSERBASE"} <= recorded.keys()
    for call in good.calls:
        for name, value in recorded.items():
            if name != "PYTHONUSERBASE":  # that is a folder of the operator
                assert call["environment"][name] == value.replace("<work>", call["folder"])
    # Whatever else a command gets is the operator's.
    everything = kit.child_environment(tmp_path, {"PATH": "programs", "AWS_PROFILE": "work"}, "")
    assert everything.keys() == {*recorded, "PATH"}
    assert any("variables that the kit sets" in item for item in good.outcome.report["recorded"])


def test_a_user_base_outside_the_home_folder_is_hidden(
    kit: ModuleType, environment: StandIn, only: Callable[..., None], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    environment.answer_like()
    only(0)
    monkeypatch.setenv("PYTHONUSERBASE", str(tmp_path / "acme-merger"))

    outcome = Outcome(kit, tmp_path / "report", "--installed", environment.python)

    assert outcome.report["tested"]["variables_set_by_the_kit"]["PYTHONUSERBASE"] == "<user packages>"
    assert "acme" not in outcome.text


def test_every_scenario_of_the_protocol_is_run_or_named_as_missing(good: GoodRun) -> None:
    protocol = (REPO_ROOT / "docs/releases/plans/v1.0-review-protocol.md").read_text(encoding="utf-8")
    pack = protocol.split("## 4. Scenario pack", 1)[1].split("\n## ", 1)[0]
    numbers = {int(number) for number in re.findall(r"^(\d+)\. \*\*", pack, re.MULTILINE)}

    covered = {scenario["number"] for scenario in good.outcome.report["scenarios"]} - {0}
    missing = {scenario["number"] for scenario in good.outcome.report["not_covered"]}

    assert not covered & missing
    assert covered | missing == numbers
    # The protocol asks for more in each of them. The kit says so, instead of passing them as a whole.
    assert "versions that pip chooses by itself" in good.outcome.scenario(0)["leaves_out"]
    left_out = {number: good.outcome.scenario(number)["leaves_out"] for number in covered}
    assert "all of a catalog but its ID and the number of its controls" in left_out[1]
    assert "its name, tier, category and source" in left_out[1]
    assert "IDs, titles and texts of its controls, except for AC-2" in left_out[1]
    assert "every enhancement" in left_out[1]
    assert "all controls but one of each crosswalk" in left_out[1]
    assert "titles and notes of the mappings" in left_out[1]
    assert "but its counts, the control, severity and status of each gap, and the version" in left_out[2]
    assert "A CSV report names no version" in left_out[2]
    for part in ("texts", "effort", "priority", "value for other frameworks", "roadmap", "structure of the SARIF file"):
        assert part in left_out[2]
    assert "API" in left_out[2]
    assert "but its two versions, its evidence, and the control, severity and state of each" in left_out[3]
    assert "signed" in left_out[3]
    assert "links between a control and its evidence" in left_out[3]
    for number in {0, *covered}:
        assert good.outcome.scenario(number)["leaves_out"] in good.outcome.summary


def test_the_summary_is_printed_as_it_is_written(good: GoodRun) -> None:
    assert good.outcome.summary.strip() in good.outcome.printed.replace("\r\n", "\n")


def test_a_console_that_knows_few_characters_does_not_change_the_result(
    kit: ModuleType, environment: StandIn, only: Callable[..., None], tmp_path: Path
) -> None:
    environment.answer_like(defects=["unreadable catalog"])
    only(1)
    console = io.TextIOWrapper(io.BytesIO(), encoding="cp1252")

    with contextlib.redirect_stdout(console):
        code = kit.main(["--installed", str(environment.python), "--report-dir", str(tmp_path / "report")])

    assert code == 3
    console.seek(0)
    assert "acceptance report: FAILED" in console.read()
    assert "│ broken │" in (tmp_path / "report" / "summary.md").read_text(encoding="utf-8")


def test_the_python_may_be_named_as_in_a_shell(
    kit: ModuleType, environment: StandIn, only: Callable[..., None], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    environment.answer_like()
    only(0)
    monkeypatch.setenv("PATH", str(environment.scripts), prepend=os.pathsep)

    assert Outcome(kit, tmp_path / "report", "--installed", "python").code == 0


def test_the_report_says_what_it_records_and_what_it_leaves_out(good: GoodRun) -> None:
    left_out = " ".join(good.outcome.report["not_recorded"])

    for private in ("user name", "computer name", "home folder", "environment variables"):
        assert private in left_out
        assert private in good.outcome.summary
    assert good.outcome.report["recorded"]
    assert "blocks a release when" not in good.outcome.summary


# The guide


def test_the_guide_explains_every_option_and_every_result(kit: ModuleType, capsys: pytest.CaptureFixture[str]) -> None:
    guide = GUIDE.read_text(encoding="utf-8")
    with pytest.raises(SystemExit):
        kit.main(["--help"])
    options = set(re.findall(r"--[a-z][a-z-]+", capsys.readouterr().out)) - {"--help"}

    assert options >= {"--install", "--installed", "--wheels", "--image", "--expect"}
    assert [option for option in sorted(options) if f"`{option}" not in guide and f" {option}" not in guide] == []
    results = {name: int(code) for name, code in re.findall(r"^\| ([a-z ]+) \| (\d) \|", guide, re.MULTILINE)}
    assert results == {
        "passed": kit.PASSED,
        "failed": kit.FAILED,
        "incomplete": kit.INCOMPLETE,
        "could not run": kit.COULD_NOT_RUN,
        "no report": 2,
    }


def test_the_guide_names_the_oldest_version_that_can_be_tested(kit: ModuleType) -> None:
    guide = " ".join(GUIDE.read_text(encoding="utf-8").split())

    assert f"The oldest version that a kit can test is {next(iter(kit.EXPECTED))}." in guide


def test_the_guide_says_how_to_repeat_a_step(kit: ModuleType) -> None:
    section = GUIDE.read_text(encoding="utf-8").split("## Repeat a step", 1)[1].split("\n## ", 1)[0]

    for name, value in kit.LAYOUT.items():
        assert f"{name}={value}" in section
        assert f"$env:{name} = {value}" in section
    assert "--keep-work-folder" in section
    assert "variables_set_by_the_kit" in section
    # `catalog list` also lists what the operator imported, so the example needs the empty store of the run.
    assert "catalog list" in section
    store = kit.kit_variables(Path("work"), "")["EVIDENTIA_CATALOG_DIR"]
    store = Path(store).relative_to("work").as_posix()
    assert f'EVIDENTIA_CATALOG_DIR="$PWD/{store}"' in section
    assert '$env:EVIDENTIA_CATALOG_DIR = "$PWD\\' + store.replace("/", "\\") + '"' in section
    assert "before you repeat a command of scenarios 1 to 3" in " ".join(section.split())


def test_the_kit_accepts_every_command_of_its_guide(kit: ModuleType) -> None:
    text = GUIDE.read_text(encoding="utf-8") + SCRIPT.read_text(encoding="utf-8")
    commands = re.findall(r"python evidentia-acceptance-kit\.py ([^`\n]+)", text)

    assert len(commands) >= 5
    for command in commands:
        kit.read_arguments(shlex.split(command))


def test_a_failed_step_keeps_its_output(
    environment: StandIn, run: Callable[..., Outcome], only: Callable[..., None]
) -> None:
    environment.answer_like(defects=["other version"])
    only(0)

    outcome = run()

    assert outcome.report["result"] == "failed"
    assert outcome.report["exit_code"] == outcome.code == 3
    assert outcome.failed_checks() == {"version that the command prints": (NEWEST, "9.9.9")}
    assert outcome.step("0.1")["result"] == "failed"
    assert outcome.step("0.1")["output"]["stdout"] == "Evidentia v9.9.9\n"
    assert "acceptance report: FAILED" in outcome.summary
    assert "    Evidentia v9.9.9" in outcome.summary
    # The reader can compare the failure with what would block a release.
    blocks = outcome.scenario(0)["blocks_a_release_when"]
    assert f"  This scenario blocks a release when {blocks}." in outcome.summary


def test_a_command_without_an_answer_is_a_failed_step(
    kit: ModuleType,
    environment: StandIn,
    run: Callable[..., Outcome],
    only: Callable[..., None],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    environment.answer_like()
    only(1)
    execute = kit.execute

    def silent(command: list[str], *others: Any, **options: Any) -> Any:
        asked = command[1:] == ["catalog", "list"]
        return kit.Answer(None, b"", b"", 900.2) if asked else execute(command, *others, **options)

    monkeypatch.setattr(kit, "execute", silent)

    outcome = run()

    assert outcome.code == 3
    assert outcome.step("1.1")["exit_code"] is None
    assert "- no answer after 900 seconds, so the kit stopped the command" in outcome.summary
    assert outcome.step("1.2")["result"] == "passed"


@pytest.mark.parametrize("state", ["not listed", "deleted", "no program"])
def test_a_release_whose_command_does_not_start_is_a_failure(
    kit: ModuleType, environment: StandIn, run: Callable[..., Outcome], state: str
) -> None:
    environment.answer_like()
    command = environment.scripts / "evidentia.exe"
    environment.list_command(None if state == "not listed" else command)
    if state == "no program":
        command.write_bytes(b"no program")
        command.chmod(0o755)

    try:
        outcome = run()
    finally:
        command.unlink(missing_ok=True)

    assert outcome.report["exit_code"] == outcome.code == 3
    assert outcome.report["result"] == "failed"
    assert outcome.report["problem"] is None
    # The report says what was installed, and why the command gave no answer.
    assert outcome.report["tested"]["packages"] == dict.fromkeys(kit.PACKAGES, NEWEST)
    assert outcome.failed_checks("0.1").keys() == {"exit code", "version that the command prints"}
    reason = outcome.step("0.1")["problem"]
    assert ("does not start" if state == "no program" else "is missing from this installation") in reason
    assert f"- {reason}" in outcome.summary
    assert str(environment.scripts) not in reason
    assert "no answer after" not in outcome.summary
    # Every other command would end in the same way.
    assert [scenario["result"] for scenario in outcome.report["scenarios"]] == ["failed"] + ["not run"] * 3


def test_an_installation_without_a_list_of_its_files_is_no_verdict_about_a_release(
    environment: StandIn, run: Callable[..., Outcome]
) -> None:
    # The kit finds the command in that list. Some package managers leave it out.
    environment.answer_like()
    (next(environment.site.glob("evidentia-0*.dist-info")) / "RECORD").unlink()

    outcome = run()

    assert outcome.code == 1
    assert "no list of its files" in outcome.report["problem"]
    assert outcome.report["tested"]["packages"]["evidentia"] == NEWEST


def test_the_kit_does_not_wait_for_every_command_when_the_first_gives_no_answer(
    kit: ModuleType, environment: StandIn, run: Callable[..., Outcome], monkeypatch: pytest.MonkeyPatch
) -> None:
    environment.answer_like()
    execute = kit.execute

    def silent(command: list[str], *others: Any, **options: Any) -> Any:
        return kit.Answer(None, b"", b"", 900.2) if command[1:] == ["version"] else execute(command, *others, **options)

    monkeypatch.setattr(kit, "execute", silent)

    outcome = run()

    assert outcome.code == 3
    assert "- no answer after 900 seconds, so the kit stopped the command" in outcome.summary
    assert [scenario["result"] for scenario in outcome.report["scenarios"]] == ["failed"] + ["not run"] * 3


def test_a_package_of_somebody_else_is_not_mentioned(
    kit: ModuleType, environment: StandIn, run: Callable[..., Outcome], only: Callable[..., None]
) -> None:
    environment.answer_like()
    environment.add_package("evidentia-of-example-company", "7.0", from_file=True)
    environment.add_package("evidentia-api", NEWEST)
    only(0)

    outcome = run()

    assert outcome.code == 0
    assert outcome.report["tested"]["packages"] == dict.fromkeys(sorted((*kit.PACKAGES, "evidentia-api")), NEWEST)
    assert "example-company" not in outcome.text


def test_packages_of_two_releases_are_a_failure(
    environment: StandIn, run: Callable[..., Outcome], only: Callable[..., None]
) -> None:
    environment.answer_like(packages={"evidentia-core": "0.14.1"})
    only(0)

    outcome = run()

    assert outcome.code == 3
    assert outcome.failed_checks() == {"versions of the installed packages": ([NEWEST], [NEWEST, "0.14.1"])}


def test_a_package_that_is_not_installed_is_a_failure(
    environment: StandIn, run: Callable[..., Outcome], only: Callable[..., None]
) -> None:
    # The command starts without this one, and only `evidentia collect` ends with an error.
    environment.answer_like(missing=["evidentia-collectors"])
    only(0)

    outcome = run()

    assert outcome.code == 3
    assert outcome.failed_checks() == {"packages that are missing": ([], ["evidentia-collectors"])}
    assert "evidentia-collectors" not in outcome.report["tested"]["packages"]


# Installing a release


class Installers:
    """Stands in for ``python -m venv`` and pip. The new environment is a copy of the stand-in."""

    def __init__(self, kit: ModuleType, environment: StandIn) -> None:
        self.kit = kit
        self.environment = environment
        self.index = "files.pythonhosted.org/packages"
        self.signature = ""
        self.execute = kit.execute
        self.pip: list[str] = []
        self.constraints: list[str] = []
        self.settings = ""
        self.hashes = {"sha256": "a" * 64}
        self.failing = ""
        self.message = PIP_CANNOT_CONNECT
        self.printed = ""

    def __call__(self, command: list[str], folder: Path, *others: Any, **options: Any) -> Any:
        if "venv" in command:
            shutil.copytree(self.environment.scripts.parent, command[-1], symlinks=True)
            return self._answer("venv")
        if command[-2:] == ["config", "list"]:
            return self.kit.Answer(0, self.settings.encode(), b"", 0.1)
        if "pip" in command:
            self.pip = command
            self.constraints = Path(command[command.index("--constraint") + 1]).read_text(encoding="utf-8").splitlines()
            self._write_pip_report(Path(command[command.index("--report") + 1]))
            return self._answer("pip")
        return self.execute(command, folder, *others, **options)

    def _answer(self, program: str) -> Any:
        if program == self.failing:
            return self.kit.Answer(1, self.printed.encode(), self.message.encode(), 0.1)
        return self.kit.Answer(0, b"done\n", b"", 0.1)

    def _write_pip_report(self, target: Path) -> None:
        # A wheel is named by its path on the command line, or by its address in the constraints.
        wheels = dict(line.split(" @ ") for line in self.constraints if " @ " in line)
        if os.path.isabs(self.pip[-1]):
            wheels["evidentia"] = Path(self.pip[-1]).as_uri()

        def entry(name: str) -> dict[str, Any]:
            url = f"https://{self.index}/{name.replace('-', '_')}-1-py3-none-any.whl{self.signature}"
            hashes = self.hashes
            if name in wheels:
                url = wheels[name]
                file = Path(urllib.request.url2pathname(urllib.parse.urlsplit(url).path))
                hashes = {"sha256": hashlib.sha256(file.read_bytes()).hexdigest()}
            info = {"url": url, "archive_info": {"hashes": hashes}}
            return {"metadata": {"name": name, "version": "1"}, "download_info": info}

        entries = [entry(name) for name in (*self.environment.packages, "typer")]
        target.write_text(json.dumps({"install": entries}), encoding="utf-8")


# From pip 26.2, with an index that needs a sign-in.
PIP_CANNOT_CONNECT = """\
Looking in indexes: https://jo:****@packages.example.com:8443/team-x/simple, https://pypi.org/simple
WARNING: Retrying after connection broken by 'NameResolutionError("HTTPSConnection(host='packages.example.com', \
port=8443): Failed to resolve 'packages.example.com'")': /team-x/simple/evidentia/
WARNING: Retrying after connection broken by 'ProxyError("Cannot connect to proxy.example.com")': /simple/evidentia/
WARNING: Retrying after connection broken by 'ProxyError("Cannot connect to other.example.com")': /simple/evidentia/
ERROR: No matching distribution found for evidentia==0.14.0
"""


@pytest.fixture
def installers(
    kit: ModuleType, environment: StandIn, only: Callable[..., None], monkeypatch: pytest.MonkeyPatch
) -> Installers:
    stand_ins = Installers(kit, environment)
    monkeypatch.setattr(kit, "execute", stand_ins)
    only(0)
    return stand_ins


def test_a_candidate_is_installed_as_by_a_user_with_every_package_at_its_exact_version(
    kit: ModuleType, environment: StandIn, installers: Installers, tmp_path: Path
) -> None:
    environment.answer_like(version="0.14.0rc1")

    outcome = Outcome(kit, tmp_path / "report", "--install", "v0.14.0rc1")

    assert outcome.code == 0
    # pip is asked for one package. Whether that one brings the others is a part of the test.
    assert [part for part in installers.pip if "==" in part or part in kit.PACKAGES] == ["evidentia==0.14.0rc1"]
    assert installers.constraints == [f"{name}==0.14.0rc1" for name in kit.PACKAGES if name != "evidentia"]
    # Without --pre: pip would then also take candidates of the dependencies.
    assert "--pre" not in installers.pip
    assert [step["number"] for step in outcome.scenario(0)["steps"]] == ["0.1", "0.2", "0.3"]
    assert outcome.step("0.1")["command"][-2:] == ["venv", "<venv>"]
    assert outcome.step("0.2")["command"][0].startswith("<venv>")
    tested = outcome.report["tested"]
    assert tested["from"] == "PyPI"
    assert [file["name"] for file in tested["files"]] == [
        f"{name.replace('-', '_')}-1-py3-none-any.whl" for name in kit.PACKAGES
    ]
    assert {file["sha256"] for file in tested["files"]} == {"a" * 64}
    assert tested["other_packages"] == {"typer": "1"}
    assert outcome.report["expected_values"]["release"] == "0.14.0"


@pytest.mark.parametrize("from_wheels", [False, True])
def test_a_release_that_does_not_bring_its_packages_is_a_failure(
    kit: ModuleType, environment: StandIn, installers: Installers, tmp_path: Path, from_wheels: bool
) -> None:
    missing = [name for name in kit.PACKAGES if name != "evidentia"]
    environment.answer_like(missing=missing, from_file=from_wheels)
    arguments: list[str | Path] = ["--install", NEWEST]
    if from_wheels:
        for name in kit.PACKAGES:
            (tmp_path / f"{name.replace('-', '_')}-{NEWEST}-py3-none-any.whl").touch()
        arguments = ["--wheels", tmp_path, "--expect", NEWEST]

    outcome = Outcome(kit, tmp_path / "report", *arguments)

    assert outcome.code == 3
    assert outcome.failed_checks() == {"packages that are missing": ([], missing)}
    # The report names the files that pip installed, and not all that were there.
    assert [file["name"].split("-")[0] for file in outcome.report["tested"]["files"]] == ["evidentia"]


def test_a_private_package_index_is_not_named_in_the_report(
    kit: ModuleType, environment: StandIn, installers: Installers, tmp_path: Path
) -> None:
    environment.answer_like()
    installers.index = "packages.example.com/team-x"
    installers.signature = "?signature=private"

    outcome = Outcome(kit, tmp_path / "report", "--install", NEWEST)

    assert outcome.report["tested"]["from"] == "a package index other than PyPI"
    assert outcome.report["tested"]["files"][0]["name"] == "evidentia-1-py3-none-any.whl"
    for private in ("example.com", "team-x", "signature"):
        assert private not in outcome.text + outcome.summary


def test_an_index_that_gives_no_sha_256_does_not_end_the_run(
    kit: ModuleType, environment: StandIn, installers: Installers, tmp_path: Path
) -> None:
    # pip reports the hash that the index gives with a link, and some give an MD5.
    environment.answer_like()
    installers.index = "packages.example.com"
    installers.hashes = {"md5": "a" * 32}

    outcome = Outcome(kit, tmp_path / "report", "--install", NEWEST)

    assert outcome.code == 0
    assert outcome.report["tested"]["files"][0] == {"name": "evidentia-1-py3-none-any.whl", "sha256": None}
    assert "- File: evidentia-1-py3-none-any.whl, SHA-256 not given by the package index\n" in outcome.summary


def test_a_release_without_expected_values_is_not_downloaded_first(
    kit: ModuleType, installers: Installers, tmp_path: Path
) -> None:
    outcome = Outcome(kit, tmp_path / "report", "--install", "0.12.0")

    assert outcome.code == 1
    assert "no expected values for 0.12.0" in outcome.report["problem"]
    assert installers.pip == []


def test_another_version_than_the_one_asked_for_is_a_failure(
    kit: ModuleType, environment: StandIn, installers: Installers, tmp_path: Path
) -> None:
    environment.answer_like(version="0.14.1")

    outcome = Outcome(kit, tmp_path / "report", "--install", "0.14.2")

    assert outcome.code == 3
    assert outcome.failed_checks() == {"versions of the installed packages": (["0.14.2"], ["0.14.1"])}


@pytest.mark.parametrize(("program", "number"), [("venv", "0.1"), ("pip", "0.2")])
def test_a_failed_installation_leaves_a_report_with_the_output(
    kit: ModuleType,
    environment: StandIn,
    installers: Installers,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    program: str,
    number: str,
) -> None:
    environment.answer_like()
    installers.failing = program
    proxies = {"http": "other.example.com:80", "https": "http://jo:pass@proxy.example.com:3128/"}
    proxies["no"] = "::1,[::1],*,.example.com"
    monkeypatch.setattr(kit.urllib.request, "getproxies", lambda: proxies)

    outcome = Outcome(kit, tmp_path / "report", "--install", NEWEST)

    assert outcome.code == 1
    assert outcome.report["result"] == "could not run"
    assert f"Step {number}" in outcome.report["problem"]
    assert outcome.report["tested"] is None
    # A network that does not work is no failure of the release, for a program that reads the report either.
    assert {scenario["result"] for scenario in outcome.report["scenarios"]} == {"not finished"}
    assert outcome.step(number)["result"] == "failed"
    assert f"- 0 Installation: not finished ({int(number[-1]) - 1} of {number[-1]} step" in outcome.summary
    assert "blocks a release" not in outcome.summary
    printed = outcome.step(number)["output"]["stderr"]
    assert "ERROR: No matching distribution found for evidentia==0.14.0" in printed
    assert "ERROR: No matching distribution found for evidentia==0.14.0" in outcome.summary
    # The operator's own index and proxy are as private as a folder. PyPI may be named.
    assert "Looking in indexes: https://<address>, https://pypi.org/simple\n" in printed
    assert "Cannot connect to <address>\")': /simple/evidentia/" in printed
    for private in ("example.com", "team-x", "jo:"):
        assert private not in outcome.text + outcome.summary


# What pip 26.1 prints about a conflict. The causes of each case go into the middle.
PIP_CONFLICT = """\
INFO: pip is looking at multiple versions of evidentia to determine which version is compatible with other requirements.

The conflict is caused by:
{}

Additionally, some packages in these conflicts have no matching distributions available for your environment:
    evidentia-core

To fix this you could try to:
1. loosen the range of package versions you've specified
"""
EXCLUDE_EACH_OTHER = [
    ["evidentia 0.14.0 depends on evidentia-core<0.15.0 and >=0.14.1"],
    [
        "evidentia 0.14.0 depends on evidentia-core<0.15.0 and >=0.14.0",
        "evidentia-ai 0.14.0 depends on evidentia-core<0.14.0 and >=0.13.3",
    ],
    # Two packages of the release, and one of somebody else.
    ["evidentia 0.14.0 depends on click<9.0 and >=8.2", "evidentia-ai 0.14.0 depends on click<8"],
]


@pytest.mark.parametrize("lines", EXCLUDE_EACH_OTHER)
def test_a_release_whose_packages_exclude_each_other_is_a_failure(
    kit: ModuleType, environment: StandIn, installers: Installers, tmp_path: Path, lines: list[str]
) -> None:
    environment.answer_like()
    installers.failing = "pip"
    installers.message = "ERROR: Cannot install evidentia==0.14.0 because these package versions have conflicting ..."
    constraint = "The user requested (constraint) evidentia-core==0.14.0"
    installers.printed = PIP_CONFLICT.format("\n".join(f"    {line}" for line in (*lines, constraint)))

    outcome = Outcome(kit, tmp_path / "report", "--install", NEWEST)

    # Nobody can install it, whatever computer or network they have.
    assert outcome.code == 3
    assert outcome.report["problem"] is None
    assert outcome.failed_checks() == {"exit code": (0, 1), "requirements that exclude each other": ([], lines)}
    assert [scenario["result"] for scenario in outcome.report["scenarios"]] == ["failed"]
    assert outcome.scenario(0)["blocks_a_release_when"].startswith("its packages exclude each other")
    assert "This scenario blocks a release when its packages exclude each other" in outcome.summary
    assert "The conflict is caused by:" in outcome.summary


@pytest.mark.parametrize(
    "lines",
    [
        # The index has every package but this one, for example because it is a copy that is behind.
        [
            "evidentia 0.14.0 depends on evidentia-core<0.15.0 and >=0.14.0",
            "The user requested (constraint) evidentia-core==0.14.0",
        ],
        # A constraint of the operator.
        [
            "evidentia 0.14.0 depends on evidentia-core<0.15.0 and >=0.14.0",
            "The user requested (constraint) evidentia-core==0.13.3,==0.14.0",
        ],
        # Somebody else's package is a part of it.
        ["evidentia-ai 0.14.0 depends on openai>=3", "litellm 1.80.0 depends on openai<3"],
    ],
)
def test_a_conflict_with_another_cause_is_no_verdict_about_a_release(
    kit: ModuleType, environment: StandIn, installers: Installers, tmp_path: Path, lines: list[str]
) -> None:
    # pip names packages of the release here too, and says that they conflict.
    environment.answer_like()
    installers.failing = "pip"
    installers.printed = PIP_CONFLICT.format("\n".join(f"    {line}" for line in lines))

    outcome = Outcome(kit, tmp_path / "report", "--install", NEWEST)

    assert outcome.code == 1
    assert outcome.scenario(0)["result"] == "not finished"
    assert "blocks a release" not in outcome.summary
    # The kit cannot tell, so it says who can.
    assert "The output of pip says why, and the release can be the reason" in outcome.report["problem"]


@pytest.mark.parametrize(
    ("ranges", "expected"),
    [
        (["==0.14.0", "<0.15.0 and >=0.14.1"], True),
        (["==0.14.0", "<0.15.0 and >=0.14.0"], False),
        (["==0.14.0", "<0.14.0"], True),
        (["==0.14.0", ">0.14.0"], True),
        (["==0.14.0", "<=0.14 and !=0.13.9"], False),
        (["==0.14.0", "==0.14.1"], True),
        # A final version comes after its candidates, and `<` leaves these out as well.
        (["==0.14.0rc1", ">=0.14.0"], True),
        (["==0.14.0rc1", "<0.14.0 and >=0.13.3"], True),
        (["==0.14.0rc1", ">=0.14.0rc1 and <0.15.0"], False),
        (["==0.14.0rc2", "<=0.14.0rc1"], True),
        (["==0.14.0rc1", "<0.14.0rc2"], False),
        ([">=8.2, !=8.2.1 and <9.0", "<8"], True),
        ([">=8.2 and <9.0", ">=8.10"], False),
        (["~=8.10", "<8.9"], True),
        # What the kit cannot read excludes nothing.
        (["==0.14.0", "==0.13.*", ">=1!1.0", "<0.1.dev3"], False),
        (["", ""], False),
    ],
)
def test_ranges_exclude_each_other_only_when_no_version_is_in_all_of_them(
    kit: ModuleType, ranges: list[str], expected: bool
) -> None:
    assert kit.exclude_each_other(ranges) == expected


# A setting of pip, a message that repeats it, and what the report has instead.
PIP_REPEATS = [
    (
        ("index-url", "http://pypi.acme-merger.example:8081/repository/acme-pypi/simple"),
        "WARNING: The repository located at pypi.acme-merger.example is not a trusted or secure host and is being "
        "ignored. You may allow it anyway with '--trusted-host pypi.acme-merger.example'.",
        "The repository located at <address> is not a trusted",
    ),
    (
        ("index-url", "https://acme-robot:pass@pypi.acme-merger.example/acme/simple/"),
        "ERROR: 403 Client Error: Forbidden for the user acme-robot and the url: /acme/simple/evidentia/",
        "for the user <address> and the url: <address>/evidentia/",
    ),
    (
        ("index-url", "file:///srv/acme-merger/simple"),
        "Looking in indexes: file:///srv/acme-merger/simple",
        "Looking in indexes: file:<setting>",
    ),
    (
        ("find-links", "/srv/acme-merger/wheels acme-wheels"),
        "WARNING: Location '/srv/acme-merger/wheels' is ignored: it is either a non-existing path or lacks a specific "
        "scheme.\nWARNING: Location 'acme-wheels' is ignored.",
        " is ignored: it is either a non-existing path",
    ),
    (
        ("trusted-host", "\nacme-one.example\nacme-two.example:8081"),
        "WARNING: Retrying: acme-one.example, acme-two.example",
        "Retrying: <address>, <address>",
    ),
    (
        ("proxy", "acme-robot:pass@acme-proxy.example:3128"),
        "WARNING: Retrying: Cannot connect to acme-proxy.example as acme-robot",
        "Cannot connect to <address> as <address>",
    ),
    (
        ("cert", "/srv/acme-merger/ca.crt"),
        "ERROR: Could not find a suitable TLS CA certificate bundle, invalid path: /srv/acme-merger/ca.crt",
        "certificate bundle, invalid path: <",
    ),
]


@pytest.mark.parametrize("source", ["environment", "configuration"])
@pytest.mark.parametrize(("setting", "message", "shown"), PIP_REPEATS)
def test_no_setting_of_pip_is_in_the_report(
    kit: ModuleType,
    environment: StandIn,
    installers: Installers,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    setting: tuple[str, str],
    message: str,
    shown: str,
    source: str,
) -> None:
    name, value = setting
    environment.answer_like()
    installers.failing = "pip"
    installers.message = message
    if source == "environment":
        monkeypatch.setenv(f"PIP_{name.upper().replace('-', '_')}", value)
    else:
        installers.settings = f"global.{name}={value!r}\nglobal.timeout='60'\n"

    outcome = Outcome(kit, tmp_path / "report", "--install", NEWEST)

    assert outcome.code == 1
    assert shown in outcome.step("0.2")["output"]["stderr"]
    for text in (outcome.text, outcome.summary):
        assert "acme" not in text


@pytest.mark.parametrize(
    ("variable", "value", "message"),
    [
        *(
            (name, value, "ERROR: Could not find a suitable TLS CA certificate bundle, invalid path: {value}")
            for name in ("REQUESTS_CA_BUNDLE", "CURL_CA_BUNDLE")
            for value in ("{folder}/acme-merger/ca.pem", "acme-merger/ca.pem", "~/acme-merger/ca.pem", "acme-ca.pem")
        ),
        ("SSL_CERT_FILE", "{folder}/acme-merger/ca.pem", "ERROR: [Errno 2] No such file or directory: '{value}'"),
        ("SSL_CERT_DIR", "{folder}/acme-merger", "ERROR: [Errno 2] No such file or directory: '{value}'"),
        ("NETRC", "~/acme-merger/netrc", "WARNING: '{value}' is ignored"),
        # One that no list in the kit names.
        ("XDG_CACHE_HOME", "{folder}/acme-merger", "WARNING: The directory '{value}/pip' is not writable"),
        # A list of folders, and a message about one of them.
        *(
            ("XDG_CONFIG_DIRS", f"{{folder}}/acme-one{os.pathsep}{{folder}}/acme-two", f"ERROR: in '{{folder}}/{name}'")
            for name in ("acme-one", "acme-two")
        ),
    ],
)
def test_no_folder_that_a_variable_of_the_operator_names_is_in_the_report(
    kit: ModuleType,
    environment: StandIn,
    installers: Installers,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    variable: str,
    value: str,
    message: str,
) -> None:
    # pip reads them as well, though their names do not begin with PIP_.
    folder = tmp_path.as_posix()
    value = value.format(folder=folder)
    environment.answer_like()
    installers.failing = "pip"
    installers.message = message.format(value=value, folder=folder)
    monkeypatch.setenv(variable, value)

    outcome = Outcome(kit, tmp_path / "report", "--install", NEWEST)

    assert outcome.code == 1
    assert re.split("{value}|{folder}", message)[0] + "<" in outcome.step("0.2")["output"]["stderr"]
    for text in (outcome.text, outcome.summary):
        assert "acme" not in text


def test_the_folders_of_the_programs_stay_readable(kit: ModuleType, monkeypatch: pytest.MonkeyPatch) -> None:
    folder = os.path.abspath(os.sep + "usr/somewhere/bin")
    for name in list(os.environ):
        monkeypatch.delenv(name)
    monkeypatch.setenv("PATH", os.pathsep.join([folder, folder + "2"]))
    redact = kit.Redactor()

    kit.hide_variables(redact)

    assert redact(f"exec {folder}") == f"exec {folder}"


@pytest.mark.parametrize(
    ("variable", "value", "message", "shown"),
    [
        (
            "DOCKER_CONTEXT",
            "acme-merger",
            'Failed to initialize: unable to resolve docker endpoint: context "acme-merger": context not found',
            'context "<setting>"',
        ),
        (
            "DOCKER_HOST",
            "ssh://acmejo@build.acme.test",
            "command [ssh -l acmejo -T -- build.acme.test docker system dial-stdio] has exited",
            "ssh -l <address> -T -- <address> docker",
        ),
    ],
)
def test_no_docker_setting_of_the_operator_is_in_the_report(
    kit: ModuleType,
    docker: Docker,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    variable: str,
    value: str,
    message: str,
    shown: str,
) -> None:
    monkeypatch.setenv(variable, value)
    docker.present = False
    docker.pull_answer = message.encode()

    outcome = Outcome(kit, tmp_path / "report", "--image", f"{PUBLISHED_IMAGE}:v{NEWEST}")

    assert outcome.code == 1
    assert shown in outcome.text.replace('\\"', '"')
    for text in (outcome.text, outcome.summary):
        assert "acme" not in text


def test_the_context_that_docker_calls_default_is_no_private_name(
    kit: ModuleType, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("DOCKER_CONTEXT", "default")
    redact = kit.Redactor()

    kit.hide_docker_settings(redact)

    assert redact("the default of pip") == "the default of pip"


def test_wheels_are_installed_from_the_folder_and_hashed(
    kit: ModuleType, environment: StandIn, installers: Installers, tmp_path: Path
) -> None:
    environment.answer_like(from_file=True, version="0.13.3")
    wheels = tmp_path / "private project" / "dist"
    wheels.mkdir(parents=True)
    for name in (*kit.PACKAGES, "evidentia-api"):
        (wheels / f"{name.replace('-', '_')}-0.13.3-py3-none-any.whl").write_bytes(name.encode())

    outcome = Outcome(kit, tmp_path / "report", "--wheels", wheels, "--expect", NEWEST)

    assert outcome.code == 0
    names = [f"{name.replace('-', '_')}-0.13.3-py3-none-any.whl" for name in kit.PACKAGES]
    assert [part for part in installers.pip if part.endswith(".whl")] == [str(wheels / names[0])]
    # The same version can be on PyPI too, so the constraints name the files.
    assert installers.constraints == [
        f"{name} @ {(wheels / file).as_uri()}" for name, file in zip(kit.PACKAGES[1:], names[1:], strict=True)
    ]
    assert outcome.step("0.2")["command"][-1] == f"<wheels>{os.sep}{names[0]}"
    for form in ("private project", "private%20project"):
        assert form not in outcome.text
    tested = outcome.report["tested"]
    assert tested["from"] == "wheel files"
    assert tested["files"] == [
        {"name": file, "sha256": hashlib.sha256(name.encode()).hexdigest()}
        for name, file in zip(kit.PACKAGES, names, strict=True)
    ]
    assert outcome.report["expected_values"] == {"release": NEWEST, "reason": "named with --expect"}


def test_a_folder_without_all_wheels_is_named_as_the_problem(
    kit: ModuleType, installers: Installers, tmp_path: Path
) -> None:
    (tmp_path / "evidentia-0.13.3-py3-none-any.whl").touch()

    outcome = Outcome(kit, tmp_path / "report", "--wheels", tmp_path, "--expect", NEWEST)

    assert outcome.code == 1
    assert "exactly one wheel of evidentia-ai" in outcome.report["problem"]
    assert outcome.scenario(0)["result"] == "not run"
    assert "- 0 Installation: not run" in outcome.summary


# Testing a container image

PUBLISHED_IMAGE = "ghcr.io/polycentric-labs/evidentia"


class Docker:
    """Stands in for the docker command. The container is the stand-in environment, in the mounted folder."""

    def __init__(self, kit: ModuleType, environment: StandIn) -> None:
        self.kit = kit
        self.environment = environment
        self.execute = kit.execute
        self.present = True
        self.calls: list[list[str]] = []
        self.run_answer: tuple[int | None, bytes] | None = None
        self.pull_answer: bytes | None = None
        self.has_command = True

    def __call__(self, command: list[str], folder: Path, *others: Any, **options: Any) -> Any:
        if command[0] != "docker":
            return self.execute(command, folder, *others, **options)
        self.calls.append(command)
        match command[1:]:
            case ["image", "inspect", image] if self.present:
                digests = [f"{image.split(':v')[0]}@sha256:{'a' * 64}"]
                return self.kit.Answer(0, json.dumps([{"RepoDigests": digests}]).encode(), b"", 0.1)
            case ["image", "inspect", image]:
                return self.kit.Answer(1, b"[]\n", f"No such image: {image}\n".encode(), 0.1)
            case ["pull", image] if self.pull_answer:
                return self.kit.Answer(1, b"", self.pull_answer, 0.1)
            case ["pull", image]:
                self.present = "missing" not in image
                refused = f"pull access denied for {image.split(':')[0]}, repository does not exist\n"
                return self.kit.Answer(0 if self.present else 1, b"", b"" if self.present else refused.encode(), 0.1)
            case ["run", *rest]:
                return self._run(rest)
        return self.kit.Answer(0, b"", b"", 0.1)

    def _run(self, options: list[str]) -> Any:
        if self.run_answer:
            return self.kit.Answer(self.run_answer[0], b"", self.run_answer[1], 0.1)
        work = Path(options[options.index("--volume") + 1].removesuffix(":/work:z"))
        image = next(place for place, option in enumerate(options) if "evidentia:v" in option)
        program = self.environment.python if "python" in options[:image] else self.environment.command
        if program == self.environment.command and not self.has_command:
            refused = b'exec: "evidentia": executable file not found in $PATH: unknown\n'
            return self.kit.Answer(127, b"", refused, 0.1)
        return self.execute([str(program), *options[image + 1 :]], work, {**os.environ, "PYTHONIOENCODING": "utf-8"})

    def runs(self) -> list[list[str]]:
        return [call for call in self.calls if call[1] == "run"]


@pytest.fixture
def docker(kit: ModuleType, environment: StandIn, monkeypatch: pytest.MonkeyPatch) -> Docker:
    stand_in = Docker(kit, environment)
    monkeypatch.setattr(kit, "execute", stand_in)
    return stand_in


def test_a_published_image_is_tested_without_a_network(
    kit: ModuleType, environment: StandIn, docker: Docker, tmp_path: Path
) -> None:
    environment.answer_like()

    outcome = Outcome(kit, tmp_path / "report", "--image", f"{PUBLISHED_IMAGE}:v{NEWEST}")

    assert outcome.code == 0
    tested = outcome.report["tested"]
    assert tested["from"] == "a container image"
    assert tested["container"] == {"image": f"{PUBLISHED_IMAGE}:v{NEWEST}", "digest": f"sha256:{'a' * 64}"}
    assert f"{PUBLISHED_IMAGE}:v{NEWEST}, digest sha256:{'a' * 64}" in outcome.summary
    assert f"- The kit ran on: {', '.join(kit.describe_computer().values())}\n" in outcome.summary
    assert "- 0 Installation: passed (1 of 1 step passed)" in outcome.summary
    assert outcome.report["expected_values"]["release"] == NEWEST
    assert len(docker.runs()) > 10
    for call in docker.runs():
        assert "--rm" in call
        assert call[call.index("--network") + 1] == "none"
        assert call[call.index("--pull") + 1] == "never"
        # The image has to work with the user that it brings along.
        assert "--user" not in call
    command = outcome.step("0.1")["command"]
    assert tested["variables_set_by_the_kit"] == kit.LAYOUT
    for name, value in kit.LAYOUT.items():
        assert command[command.index(f"{name}={value}") - 1] == "--env"
    assert command[:3] == ["docker", "run", "--rm"]
    assert "<work>:/work:z" in command
    assert command[-2:] == [f"{PUBLISHED_IMAGE}:v{NEWEST}", "version"]


def test_the_user_of_the_image_can_use_the_work_folder_and_nobody_else_can_reach_it(
    kit: ModuleType, environment: StandIn, docker: Docker, only: Callable[..., None], tmp_path: Path
) -> None:
    environment.answer_like()
    only(2)
    mask = os.umask(0o077)
    try:
        Outcome(kit, tmp_path / "report", "--image", f"{PUBLISHED_IMAGE}:v{NEWEST}", "--keep-work-folder")
    finally:
        os.umask(mask)

    work = Path(docker.runs()[0][docker.runs()[0].index("--volume") + 1].removesuffix(":/work:z"))
    modes = {
        name: (work / name).stat().st_mode & 0o777 for name in ("..", ".", "evidentia.yaml", "sample-inventory.yaml")
    }
    shutil.rmtree(work.parent)
    if os.name != "nt":  # Windows has no such modes, and Docker Desktop does not ask for them
        assert modes == {"..": 0o700, ".": 0o777, "evidentia.yaml": 0o644, "sample-inventory.yaml": 0o644}


def test_an_image_that_is_missing_is_downloaded_first(
    kit: ModuleType, environment: StandIn, docker: Docker, only: Callable[..., None], tmp_path: Path
) -> None:
    environment.answer_like()
    docker.present = False
    only(0)

    outcome = Outcome(kit, tmp_path / "report", "--image", f"{PUBLISHED_IMAGE}:v{NEWEST}")

    assert outcome.code == 0
    assert outcome.step("0.1")["command"] == ["docker", "pull", f"{PUBLISHED_IMAGE}:v{NEWEST}"]
    assert outcome.report["tested"]["container"]["digest"] == f"sha256:{'a' * 64}"


def test_an_image_with_another_release_than_its_tag_says_is_a_failure(
    kit: ModuleType, environment: StandIn, docker: Docker, only: Callable[..., None], tmp_path: Path
) -> None:
    environment.answer_like()
    only(0)

    outcome = Outcome(kit, tmp_path / "report", "--image", f"{PUBLISHED_IMAGE}:v0.14.1")

    assert outcome.code == 3
    assert outcome.failed_checks() == {"versions of the installed packages": (["0.14.1"], [NEWEST])}


def test_an_image_whose_command_does_not_start_is_a_failure(
    kit: ModuleType, environment: StandIn, docker: Docker, tmp_path: Path
) -> None:
    environment.answer_like()
    docker.has_command = False

    outcome = Outcome(kit, tmp_path / "report", "--image", f"{PUBLISHED_IMAGE}:v{NEWEST}")

    assert outcome.code == 3
    assert outcome.step("0.1")["exit_code"] == 127
    assert "executable file not found" in outcome.summary
    assert outcome.report["tested"]["container"]["digest"] == f"sha256:{'a' * 64}"
    assert [scenario["result"] for scenario in outcome.report["scenarios"]] == ["failed"] + ["not run"] * 3


def test_an_image_may_have_its_command_from_somewhere_else(
    kit: ModuleType, environment: StandIn, docker: Docker, only: Callable[..., None], tmp_path: Path
) -> None:
    # The entry point of the image counts, and not the files of the package.
    environment.answer_like()
    environment.list_command(None)
    only(0)

    assert Outcome(kit, tmp_path / "report", "--image", f"{PUBLISHED_IMAGE}:v{NEWEST}").code == 0


@pytest.mark.parametrize("repository", ["registry.example.com:5000/team/evidentia", "team-evidentia"])
def test_an_image_of_somebody_else_needs_expected_values_and_is_not_named(
    kit: ModuleType, environment: StandIn, docker: Docker, only: Callable[..., None], tmp_path: Path, repository: str
) -> None:
    environment.answer_like()
    only(0)
    image = f"{repository}:v{NEWEST}"

    unnamed = Outcome(kit, tmp_path / "first", "--image", image)
    named = Outcome(kit, tmp_path / "second", "--image", image, "--expect", NEWEST)

    assert unnamed.code == 1
    assert "--expect" in unnamed.report["problem"]
    assert named.code == 0
    assert named.report["tested"]["container"] == {"image": f"<image>:v{NEWEST}", "digest": f"sha256:{'a' * 64}"}
    for text in (unnamed.text, unnamed.summary, named.text, named.summary):
        assert "example.com" not in text
        assert "team" not in text


@pytest.mark.parametrize(
    ("image", "present", "answer", "says"),
    [
        (f"{PUBLISHED_IMAGE}:v9.9.9-missing", False, None, "Step 0.1 failed (download the image)"),
        (f"{PUBLISHED_IMAGE}:v{NEWEST}", True, (125, b"docker: mounts denied\n"), "docker: mounts denied"),
    ],
)
def test_a_problem_with_docker_is_no_verdict_about_a_release(
    kit: ModuleType, docker: Docker, tmp_path: Path, image: str, present: bool, answer: Any, says: str
) -> None:
    docker.present = present
    docker.run_answer = answer

    outcome = Outcome(kit, tmp_path / "report", "--image", image)

    assert outcome.code == 1
    assert says in outcome.report["problem"]


def test_a_container_that_gives_no_answer_is_stopped(kit: ModuleType, docker: Docker, tmp_path: Path) -> None:
    docker.run_answer = (None, b"")

    outcome = Outcome(kit, tmp_path / "report", "--image", f"{PUBLISHED_IMAGE}:v{NEWEST}")

    assert outcome.code == 1
    started = docker.runs()[0]
    assert ["docker", "rm", "--force", started[started.index("--name") + 1]] in docker.calls


# Refusals


@pytest.mark.parametrize("defect", ["crash instead of a refusal", "exit without a word"])
@pytest.mark.parametrize(("scenario", "number", "name"), [(1, "1.3", "ZZ-99"), (2, "2.5", "no-such-framework")])
def test_only_a_message_is_a_refusal(
    environment: StandIn,
    run: Callable[..., Outcome],
    only: Callable[..., None],
    defect: str,
    scenario: int,
    number: str,
    name: str,
) -> None:
    environment.answer_like(defects=[defect])
    only(scenario)

    outcome = run()

    step = outcome.step(number)
    crashed = defect == "crash instead of a refusal"
    assert outcome.code == 3
    # All three end with 1, so the exit code cannot tell them apart.
    assert step["exit_code"] == 1
    failed = "the answer is no traceback" if crashed else f"a message says that {name} is unknown"
    assert outcome.failed_checks() == {failed: (True, False)}
    assert ("Traceback (most recent call last)" in step["output"]["stderr"]) == crashed


# Scenario 1: catalogs and crosswalks


def test_wrong_answers_about_catalogs_fail_scenario_1(
    kit: ModuleType, environment: StandIn, run: Callable[..., Outcome], only: Callable[..., None]
) -> None:
    environment.answer_like(
        defects=[
            "missing framework",
            "unreadable catalog",
            "other control count",
            "other control text",
            "any control exists",
            "missing mapping",
        ]
    )
    only(1)

    outcome = run()

    expected = kit.EXPECTED[NEWEST]
    last, controls = list(expected.controls.items())[-1]
    mapped = [f"{target} {kind}" for target, kind in expected.crosswalks[-1].maps_to.items()]
    assert outcome.code == 3
    assert outcome.failed_checks() == {
        "total below the list": (107, 106),
        "frameworks that do not load": ([], ["broken"]),
        "frameworks and their number of controls": ([f"{last} {controls}"], [f"{last} {controls + 1}", "broken -"]),
        "lines of its text": (["2 Assign account managers;"], ["2 Do nothing."]),
        "exit code": (1, 0),
        "a message says that ZZ-99 is unknown": (True, False),
        "controls it maps to, and how": (mapped, mapped[1:]),
    }
    assert [step["result"] for step in outcome.scenario(1)["steps"]] == ["failed"] * 4


def test_every_crosswalk_gets_a_lookup(kit: ModuleType, good: GoodRun) -> None:
    calls = [call["arguments"] for call in good.calls if call["arguments"][:2] == ["catalog", "crosswalk"]]
    lookups = kit.EXPECTED[NEWEST].crosswalks

    assert [tuple(call[3::2]) for call in calls] == [(each.source, each.target, each.control) for each in lookups]
    assert len(good.outcome.scenario(1)["steps"]) == 3 + len(lookups) == 3 + 16


@pytest.mark.parametrize(("defect", "kind"), [("other kind of mapping", "not-related"), ("no kind of mapping", "")])
def test_a_mapping_of_another_kind_is_noticed(
    kit: ModuleType,
    environment: StandIn,
    run: Callable[..., Outcome],
    only: Callable[..., None],
    defect: str,
    kind: str,
) -> None:
    # The target is the right one, and the same line says that it has nothing to do with the control.
    environment.answer_like(defects=[defect])
    only(1)

    outcome = run()

    mapped = kit.EXPECTED[NEWEST].crosswalks[-1].maps_to
    assert outcome.code == 3
    assert outcome.failed_checks() == {
        "controls it maps to, and how": (
            [f"{target} {expected}" for target, expected in mapped.items()],
            [f"{target} {kind}" for target in mapped],
        )
    }


def test_the_rows_of_the_list_count_and_not_only_its_total(
    kit: ModuleType, environment: StandIn, run: Callable[..., Outcome], only: Callable[..., None], tmp_path: Path
) -> None:
    rows = [f"{name} {controls}" for name, controls in kit.EXPECTED[NEWEST].controls.items()]
    only(1)

    environment.answer_like(defects=["short list"])
    short = run()
    environment.answer_like(defects=["repeated row"])
    repeated = Outcome(kit, tmp_path / "repeated", "--installed", environment.python)

    assert short.code == repeated.code == 3
    assert short.failed_checks() == {"frameworks and their number of controls": (rows[4:], [])}
    assert repeated.failed_checks() == {"frameworks and their number of controls": ([rows[1]], [rows[0]])}
    check = short.step("1.1")["checks"][-1]
    assert check["compared"] == len(rows) == 107
    # The report has every one of them, and the summary the first few.
    assert f"expected {json.dumps(rows[4:9])} and 98 more in report.json, got []" in short.summary


def test_a_table_that_looks_different_is_a_failure_and_no_error_of_the_kit(
    environment: StandIn, run: Callable[..., Outcome], only: Callable[..., None]
) -> None:
    environment.answer_like(defects=["other column names"])
    only(1)

    outcome = run()

    assert outcome.code == 3
    assert "nist-800-53-rev5 None" in outcome.failed_checks()["frameworks and their number of controls"][1]


# Scenario 2: inventory, gap analysis and report


def test_the_gap_analysis_uses_the_bundled_inventory(environment: StandIn, good: GoodRun) -> None:
    calls = [call for call in good.calls if call["arguments"][:2] == ["gap", "analyze"]]
    bundled = hashlib.sha256(environment.sample.read_bytes()).hexdigest()

    assert {call["inputs"]["sample-inventory.yaml"] for call in calls} == {bundled}
    assert good.outcome.report["tested"]["sample_inventory"]["sha256"] == bundled


def test_a_step_records_the_file_that_it_wrote(good: GoodRun) -> None:
    step = good.outcome.step("2.2")

    assert step["command"][-1] == "gap-report.csv"
    assert [file["name"] for file in step["files"]] == ["gap-report.csv"]
    assert step["files"][0]["bytes"] > 0
    assert re.fullmatch("[0-9a-f]{64}", step["files"][0]["sha256"])
    assert not (good.outcome.folder / "failed-output").exists()


def test_wrong_reports_fail_scenario_2(
    kit: ModuleType, environment: StandIn, run: Callable[..., Outcome], only: Callable[..., None]
) -> None:
    environment.answer_like(
        defects=[
            "report of another version",
            "other count in json",
            "repeated gap in json",
            "empty rows",
            "other count in markdown",
            "unknown framework accepted",
        ]
    )
    only(2)

    outcome = run()

    counts = kit.EXPECTED[NEWEST].counts
    first, *_, last = listed(kit, dict.fromkeys(kit.EXPECTED[NEWEST].gaps, "critical missing"))
    table = {"Total Controls Required": "287", "Controls in Inventory": "16", "Total Gaps": "277"}
    table |= {"Critical": "272", "High": "3", "Medium": "2", "Low": "0", "Coverage": "3.5%"}
    assert outcome.code == 3
    assert outcome.failed_checks() == {
        "version in the report": (NEWEST, "9.9.9"),
        "counts": (counts, {**counts, "high_gaps": 4}),
        "gaps with their severity and status": ([last], [first]),
        "empty rows": (0, 278),
        "table of counts": (table, {**table, "Critical": "0"}),
        "exit code": (1, 0),
        "writes no-such-framework.json": (False, True),
        "a message says that no-such-framework is unknown": (True, False),
    }


def listed(kit: ModuleType, gaps: dict[str, str]) -> list[str]:
    """The gaps the way the report of the kit names them, each with what it says about them."""
    return [f"{kit.EXPECTED[NEWEST].gap_framework} {control} {rating}" for control, rating in gaps.items()]


@pytest.mark.parametrize(("number", "name"), [("2.1", "json"), ("2.2", "csv"), ("2.3", "sarif"), ("2.4", "markdown")])
def test_a_wrong_gap_in_a_single_format_is_noticed(
    kit: ModuleType,
    environment: StandIn,
    run: Callable[..., Outcome],
    only: Callable[..., None],
    number: str,
    name: str,
) -> None:
    kinds = ("missing gap", "other control", "other severity", "other status")
    environment.answer_like(defects=[f"{kind} in {name}" for kind in kinds])
    only(2)

    outcome = run()

    first, second, third, *_, last = kit.EXPECTED[NEWEST].gaps
    missing = listed(kit, dict.fromkeys((first, second, third, last), "critical missing"))
    added = listed(kit, {"AA-1": "critical missing", second: "low missing", third: "critical implemented"})
    if name == "sarif":  # a viewer goes by the level, so it counts as well
        missing = [f"{gap} error" for gap in missing]
        added = [f"{gap} {level}" for gap, level in zip(added, ("error", "note", "error"), strict=True)]
    assert outcome.code == 3
    assert outcome.failed_checks() == {"gaps with their severity and status": (missing, added)}
    assert [step["number"] for step in outcome.scenario(2)["steps"] if step["result"] == "failed"] == [number]


def test_the_same_wrong_gaps_in_every_format_are_noticed(
    environment: StandIn, run: Callable[..., Outcome], only: Callable[..., None]
) -> None:
    # The counts are right, and the four formats agree with each other.
    environment.answer_like(defects=["made-up gaps"])
    only(2)

    outcome = run()

    assert outcome.code == 3
    assert [step["result"] for step in outcome.scenario(2)["steps"]] == ["failed"] * 4 + ["passed"]
    assert outcome.failed_checks().keys() == {"gaps with their severity and status"}


@pytest.mark.parametrize(
    ("defect", "scenario", "number", "check", "values"),
    [
        ("other version in sarif", 2, "2.3", "version in the report", ([NEWEST], ["9.9.9"])),
        ("other version in markdown", 2, "2.4", "version in the report", (NEWEST, "9.9.9")),
        ("other version in oscal-ar", 3, "3.1", "version in the document", (NEWEST, "9.9.9")),
        ("closed gaps", 2, "2.1", "gaps that are open", (277, 0)),
    ],
)
def test_a_version_or_a_status_that_only_one_file_has_is_compared(
    environment: StandIn,
    run: Callable[..., Outcome],
    only: Callable[..., None],
    defect: str,
    scenario: int,
    number: str,
    check: str,
    values: tuple[object, object],
) -> None:
    environment.answer_like(defects=[defect])
    only(scenario)

    outcome = run()

    assert outcome.code == 3
    assert outcome.failed_checks() == {check: values}
    assert [step["number"] for step in outcome.scenario(scenario)["steps"] if step["result"] == "failed"] == [number]


def test_a_level_that_does_not_fit_the_severity_is_noticed(
    kit: ModuleType, environment: StandIn, run: Callable[..., Outcome], only: Callable[..., None]
) -> None:
    environment.answer_like(defects=["one level for all"])
    only(2)

    outcome = run()

    medium = listed(kit, {"AU-6": "medium planned", "CP-10": "medium planned"})
    assert outcome.code == 3
    assert outcome.failed_checks() == {
        "gaps with their severity and status": (
            [f"{gap} warning" for gap in medium],
            [f"{gap} error" for gap in medium],
        )
    }


def test_the_files_of_a_failed_step_are_kept_beside_the_report(
    environment: StandIn, run: Callable[..., Outcome], only: Callable[..., None]
) -> None:
    environment.answer_like(defects=["empty rows"])
    only(2)

    outcome = run()

    copies = {path.name: path.read_bytes() for path in (outcome.folder / "failed-output").iterdir()}
    file = outcome.step("2.2")["files"][0]
    assert list(copies) == ["2.2-gap-report.csv"]
    assert file["copy"] == "failed-output/2.2-gap-report.csv"
    assert hashlib.sha256(copies["2.2-gap-report.csv"]).hexdigest() == file["sha256"]
    assert "copy" not in outcome.step("2.1")["files"][0]
    assert "failed-output/2.2-gap-report.csv" in outcome.summary


def test_an_unreadable_report_is_a_failure_and_no_error_of_the_kit(
    environment: StandIn, run: Callable[..., Outcome], only: Callable[..., None]
) -> None:
    environment.answer_like(defects=["unreadable report"])
    only(2)

    outcome = run()

    assert outcome.code == 3
    assert outcome.step("2.1")["result"] == "failed"
    assert outcome.scenario(2)["result"] == "failed"


def test_other_field_names_are_a_failure_and_no_error_of_the_kit(
    environment: StandIn, run: Callable[..., Outcome], only: Callable[..., None]
) -> None:
    environment.answer_like(defects=["other field names"])
    only(2, 3)

    outcome = run()

    assert outcome.code == 3
    assert outcome.failed_checks().keys() == {"gaps with their severity and status", "findings", "pieces of evidence"}
    for number in ("2.1", "2.2", "2.3"):
        missing, added = outcome.failed_checks(number)["gaps with their severity and status"]
        assert len(missing) == len(added) == 277
        assert "None" in added[0]


def test_a_value_of_another_type_is_a_failure_and_no_error_of_the_kit(
    environment: StandIn, run: Callable[..., Outcome], only: Callable[..., None]
) -> None:
    environment.answer_like(defects=["no list of gaps"])
    only(2, 3)

    outcome = run()

    assert outcome.code == 3
    assert outcome.report["problem"] is None
    missing, added = outcome.failed_checks("2.1")["gaps with their severity and status"]
    assert (len(missing), added) == (277, [])
    assert [step["result"] for step in outcome.scenario(2)["steps"]] == ["failed"] + ["passed"] * 4
    assert outcome.scenario(3)["result"] == "passed"


class Replay:
    """Answers with documents that the test has at hand, so that no process starts."""

    def __init__(self, kit: ModuleType, work: Path, documents: dict[str, str]) -> None:
        self.kit = kit
        self.work = work
        self.documents = documents

    def evidentia(self, arguments: tuple[str, ...]) -> tuple[list[str], Any]:
        answer = ""
        if arguments[:2] == ("oscal", "verify"):
            answer = self.documents["answer of verify"]
        elif arguments[-2] == "--output":
            (self.work / arguments[-1]).write_text(self.documents.get(arguments[-1], ""), encoding="utf-8")
        return [*arguments], self.kit.Answer(0, answer.encode(), b"", 0.1)


@pytest.fixture(scope="module")
def documents(kit: ModuleType, environment: StandIn, tmp_path_factory: pytest.TempPathFactory) -> dict[str, str]:
    """What the stand-in writes when it has no defect."""
    environment.answer_like()
    Outcome(
        kit, tmp_path_factory.mktemp("documents") / "report", "--installed", environment.python, "--keep-work-folder"
    )
    work = Path(environment.calls()[0]["folder"])
    names = ("gap-report.json", "gap-report.csv", "gap-report.sarif", "assessment.json")
    found = {name: (work / name).read_bytes().decode("utf-8") for name in names}
    shutil.rmtree(work.parent)
    return {**found, "answer of verify": '{"digest_checks": [{"valid": true}]}'}


def variants(document: Any) -> Iterator[tuple[str, Any]]:
    """The document with something else in place of one list or object. Of a list only the first entry is taken."""
    for other in (None, "text", 7):
        yield f"{other!r}", other
    if isinstance(document, dict):
        for name, value in document.items():
            if isinstance(value, dict | list):
                yield from ((f"{name}.{where}", {**document, name: variant}) for where, variant in variants(value))
    elif document and isinstance(document[0], dict | list):
        yield from ((f"0.{where}", [variant, *document[1:]]) for where, variant in variants(document[0]))


@pytest.mark.parametrize(
    ("name", "number"),
    [("gap-report.json", 2), ("gap-report.sarif", 2), ("assessment.json", 3), ("answer of verify", 3)],
)
def test_no_type_in_a_document_can_stop_the_kit(
    kit: ModuleType, documents: dict[str, str], tmp_path: Path, name: str, number: int
) -> None:
    scenario = next(each for each in kit.scenarios() if each.number == number)
    tested = {"packages": {"evidentia": NEWEST}}
    checked = []

    for where, variant in variants(json.loads(documents[name])):
        replay = Replay(kit, tmp_path, {**documents, name: json.dumps(variant)})
        scenario.steps = []
        scenario.play(scenario, kit.Bench(replay, kit.EXPECTED[NEWEST], tested, b""))
        verified = scenario.steps[1:2] if name == "answer of verify" else []
        step = next(step for step in [*verified, *scenario.steps] if verified or name in step.files)
        assert step.result == "failed", where
        checked.append(where)

    assert len(checked) >= 9


def test_a_text_that_utf_8_cannot_express_does_not_cost_the_report(
    kit: ModuleType, environment: StandIn, run: Callable[..., Outcome], only: Callable[..., None]
) -> None:
    # JSON can name half a character, and Python reads it.
    environment.answer_like(defects=["half a character"])
    only(2)

    outcome = run()

    assert outcome.code == 3
    assert outcome.failed_checks("2.1")["version in the report"] == (NEWEST, "\ud800")
    assert "\\ud800" in outcome.summary


def test_a_document_that_python_cannot_read_is_an_empty_one(kit: ModuleType) -> None:
    for text in ("", "{", "[1]", '{"a":' * 200_000):
        assert kit.parsed(text) == {}


def test_evidence_has_to_be_plain_base64(kit: ModuleType) -> None:
    # OSCAL allows no line break and no other character in it. Python would leave them out.
    def content(value: str) -> bytes:
        return kit.embedded_evidence({"back-matter": {"resources": [{"base64": {"value": value}}]}})[0][1]

    assert content("QUJD") == b"ABC"
    assert content("QU\nJD") == content("QU-JD") == b""


@pytest.mark.parametrize("table", ["", "\r\n\r\n", '"' + "a" * 200_000])
def test_a_table_that_cannot_be_read_is_a_failure_and_no_error_of_the_kit(
    kit: ModuleType, documents: dict[str, str], tmp_path: Path, table: str
) -> None:
    scenario = next(each for each in kit.scenarios() if each.number == 2)
    replay = Replay(kit, tmp_path, {**documents, "gap-report.csv": table})

    scenario.play(scenario, kit.Bench(replay, kit.EXPECTED[NEWEST], {"packages": {"evidentia": NEWEST}}, b""))

    checks = {check["name"]: check["passed"] for check in scenario.steps[1].checks}
    # A quote that never ends makes one field of the rest, and Python has a limit for a field.
    assert checks["the table can be read"] == ("a" not in table)
    assert not checks["gaps with their severity and status"]


def test_a_release_without_its_sample_inventory_is_not_accepted(
    environment: StandIn, run: Callable[..., Outcome], only: Callable[..., None], tmp_path: Path
) -> None:
    environment.answer_like()
    only(2)
    elsewhere = environment.sample.rename(tmp_path / "sample-inventory.yaml")
    try:
        outcome = run()
    finally:
        elsewhere.rename(environment.sample)

    assert outcome.code == 3
    assert outcome.failed_checks() == {"the sample inventory is installed": (True, False)}
    # Nothing ran, so nothing passed.
    assert outcome.scenario(2)["result"] == "not run"


def test_the_newest_expected_gaps_are_those_of_this_tree(kit: ModuleType) -> None:
    expected = kit.EXPECTED[NEWEST]
    sample = REPO_ROOT / "packages/evidentia/src/evidentia/examples/sample-inventory.yaml"

    report = GapAnalyzer(FrameworkRegistry()).analyze(load_inventory(sample), [expected.gap_framework])

    assert {name: getattr(report, name) for name in expected.counts} == expected.counts
    assert {gap.control_id: gap.gap_severity for gap in report.gaps} == expected.gaps
    assert kit.GAP_STATUSES == {"critical": "missing", "high": "partial", "medium": "planned"}
    assert {gap.control_id: gap.implementation_status for gap in report.gaps} == {
        control: kit.GAP_STATUSES[severity] for control, severity in expected.gaps.items()
    }


@pytest.mark.parametrize("release", ["0.13.3", "0.14.0"])
def test_the_expected_counts_follow_from_the_baseline_and_the_sample(kit: ModuleType, release: str) -> None:
    # Written out, so that a mistake in the calculation is not one in both places.
    assert kit.EXPECTED[release].counts == {
        "total_controls_required": 287,
        "total_controls_in_inventory": 16,
        "total_gaps": 277,
        "critical_gaps": 272,
        "high_gaps": 3,
        "medium_gaps": 2,
        "low_gaps": 0,
        "informational_gaps": 0,
        "coverage_percentage": 3.5,
    }


# Scenario 3: OSCAL export and verification


def test_the_kit_changes_exactly_one_byte_and_only_in_the_evidence(
    environment: StandIn, run: Callable[..., Outcome], only: Callable[..., None]
) -> None:
    environment.answer_like()
    only(3)

    outcome = run("--keep-work-folder")

    work = Path(environment.calls()[0]["folder"])
    try:
        before, after = ((work / name).read_bytes() for name in ("assessment.json", "changed.json"))
    finally:
        shutil.rmtree(work.parent)
    assert outcome.code == 0
    assert len(before) == len(after)
    places = [place for place in range(len(before)) if before[place] != after[place]]
    evidence = json.loads(before)["assessment-results"]["back-matter"]["resources"][0]["base64"]["value"].encode()
    assert len(places) == 1
    assert before.index(evidence) < places[0] < before.index(evidence) + len(evidence)


def test_wrong_answers_about_evidence_fail_scenario_3(
    environment: StandIn, run: Callable[..., Outcome], only: Callable[..., None]
) -> None:
    environment.answer_like(defects=["change goes unnoticed", "nothing checked is a pass"])
    only(3)

    outcome = run()

    assert outcome.code == 3
    assert "the kit cannot know every private name" in outcome.summary
    steps = outcome.scenario(3)["steps"]
    assert [step["result"] for step in steps] == ["passed", "passed", "failed", "passed", "failed"]
    assert [(check["expected"], check["actual"]) for check in steps[2]["checks"]] == [(3, 0), ([False], [True])]
    assert [(check["expected"], check["actual"]) for check in steps[4]["checks"]] == [(5, 0), ([], [])]


def test_evidence_that_is_not_the_finding_that_went_in_is_noticed(
    kit: ModuleType, environment: StandIn, run: Callable[..., Outcome], only: Callable[..., None]
) -> None:
    environment.answer_like(defects=["other evidence"])
    only(3)

    outcome = run()

    other = {"description": "all good", "severity": "informational", "control_mappings": []}
    assert outcome.code == 3
    assert outcome.failed_checks() == {"the finding in the evidence": (kit.FINDING, {**kit.FINDING, **other})}
    # Its hash fits, so the verification has no reason to refuse it. The kit still runs the verification.
    assert [step["result"] for step in outcome.scenario(3)["steps"]] == ["failed"] + ["passed"] * 4
    # The summary shows the fields that differ.
    assert f"got {json.dumps(other)}" in outcome.summary


def test_wrong_findings_in_the_document_fail_scenario_3(
    kit: ModuleType, environment: StandIn, run: Callable[..., Outcome], only: Callable[..., None]
) -> None:
    kinds = ("missing gap", "other control", "other severity")
    environment.answer_like(defects=["other OSCAL version", *(f"{kind} in oscal-ar" for kind in kinds)])
    only(3)

    outcome = run()

    framework = kit.EXPECTED[NEWEST].gap_framework
    first, second, *_, last = kit.EXPECTED[NEWEST].gaps
    missing = [f"{gap} not-satisfied" for gap in listed(kit, dict.fromkeys((first, second, last), "critical"))]
    added = [f"{gap} not-satisfied" for gap in listed(kit, {"AA-1": "critical", second: "low"})]
    assert outcome.code == 3
    assert outcome.failed_checks() == {
        "OSCAL version": ("1.2.1", "9.9"),
        "findings": (missing, added),
        "observations": ([f"{framework} {first}", f"{framework} {last}"], [f"{framework} AA-1"]),
    }
    assert [step["result"] for step in outcome.scenario(3)["steps"]] == ["failed"] + ["passed"] * 4


@pytest.mark.parametrize(
    ("defect", "added"), [("no control needs work", "satisfied"), ("empty findings", "None None None None")]
)
def test_findings_that_say_nothing_or_the_opposite_are_noticed(
    environment: StandIn, run: Callable[..., Outcome], only: Callable[..., None], defect: str, added: str
) -> None:
    environment.answer_like(defects=[defect])
    only(3)

    outcome = run()

    assert outcome.code == 3
    missing, got = outcome.failed_checks()["findings"]
    assert len(missing) == len(got) == 277
    assert missing[0].endswith(" critical not-satisfied")
    assert got[0].endswith(added)


@pytest.mark.parametrize(
    ("defect", "check"),
    [
        ("wrong hash", "SHA-256 of the evidence"),
        ("no hash", "SHA-256 of the evidence"),
        ("unreadable evidence", "SHA-256 of the evidence"),
        ("no evidence", "pieces of evidence"),
    ],
)
def test_a_document_that_the_kit_cannot_trust_ends_scenario_3(
    environment: StandIn, run: Callable[..., Outcome], only: Callable[..., None], defect: str, check: str
) -> None:
    environment.answer_like(defects=[defect])
    only(3)

    outcome = run()

    assert outcome.code == 3
    assert check in outcome.failed_checks()
    assert [step["number"] for step in outcome.scenario(3)["steps"]] == ["3.1"]
    assert (outcome.folder / "failed-output/3.1-assessment.json").is_file()


def test_a_step_that_a_release_does_not_know_is_never_a_pass(environment: StandIn, run: Callable[..., Outcome]) -> None:
    environment.answer_like("0.13.3")

    outcome = run()

    assert outcome.failed_checks() == {}
    assert outcome.report["result"] == "incomplete"
    assert outcome.report["exit_code"] == outcome.code == 4
    assert outcome.scenario(3)["result"] == "incomplete"
    step = outcome.scenario(3)["steps"][-1]
    assert step["result"] == "not applicable"
    assert "0.14.0" in step["reason"]
    assert "acceptance report: INCOMPLETE" in outcome.summary
    assert "(3 of 4 steps passed)" in outcome.summary
    assert step["reason"] in outcome.summary


# Nothing private leaves the computer


def test_the_report_has_no_private_folder_and_no_name(
    kit: ModuleType,
    environment: StandIn,
    run: Callable[..., Outcome],
    only: Callable[..., None],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(kit.platform, "node", lambda: "Workstation-7")
    monkeypatch.setattr(kit.getpass, "getuser", lambda: "jo.example")
    home = Path.home()
    private = f"{home / 'project'} {home.as_posix()}/x {json.dumps(str(home / 'y'))} "
    private += "jo.example@WORKSTATION-7 (Jo.Example)"
    environment.answer_like(defects=["private paths"], private=private)
    only(0)

    outcome = run()

    assert outcome.code == 3
    work = Path(environment.calls()[0]["folder"])
    for text in (outcome.summary, outcome.text):
        joined = re.sub(r"[\s│]+", "", text).replace("\\\\", "/").replace("\\", "/").lower()
        for secret in (work.as_posix(), work.parent.name, home.as_posix(), "workstation-7", "jo.example"):
            assert secret.lower() not in joined
    shown = outcome.step("0.1")["output"]["stdout"]
    assert f"File <work>{os.sep}secret.py" in shown
    assert f"<work>{os.sep}more.py" in shown
    assert f"<home>{os.sep}project <home>/x" in shown
    assert "<user>@<host> (<user>)" in shown


@pytest.mark.parametrize("folder", ["/tmp", "/home"])
def test_a_short_folder_is_not_hidden_in_the_middle_of_another_path(
    kit: ModuleType, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, folder: str
) -> None:
    # /tmp is the temporary folder of Linux, and the kit has a folder of that name for its commands.
    monkeypatch.setattr(kit.tempfile, "gettempdir", lambda: folder)
    root = tmp_path / "evidentia-kit-1"
    redact = kit.redactor_for(root)

    variables = {name: redact(value, names=False) for name, value in kit.kit_variables(root / "work", "").items()}

    assert variables["TEMP"] == variables["TMP"] == variables["TMPDIR"] == f"<work>{os.sep}tmp"
    assert variables["HOME"] == f"<work>{os.sep}home"
    for longer in (f"/var{folder}/x", f"/srv/data{folder}/a.json", f"/srv//data/{folder}", f"{folder}2/x"):
        assert redact(longer) == longer
    # On its own the folder is hidden, also behind an escaped line end or an option.
    assert redact(f"{folder}/x '{folder}' file://{folder}/x") == "<temp>/x '<temp>' file:<temp>/x"
    assert redact(json.dumps(f"one\n{folder}/x")) == json.dumps("one\n<temp>/x")
    assert redact(f"-I{folder}/x") == "-I<temp>/x"


def test_a_short_name_is_hidden_as_well(
    kit: ModuleType,
    environment: StandIn,
    run: Callable[..., Outcome],
    only: Callable[..., None],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(kit.platform, "node", lambda: "pc")
    monkeypatch.setattr(kit.getpass, "getuser", lambda: "jo")
    environment.answer_like(defects=["private paths", "private version"], private="uid name: jo | host: PC | Jo's job")
    only(0)

    outcome = run()

    assert outcome.code == 3
    # The value of a failed check is a part of the output, too.
    assert outcome.failed_checks()["version that the command prints"] == (NEWEST, "1.0-<user>@<host>")
    assert "uid name: <user> | host: <host> | <user>'s job" in outcome.step("0.1")["output"]["stdout"]
    for text in (outcome.text, outcome.summary):
        assert not re.search(r"(?<![A-Za-z0-9])(jo|pc)(?![A-Za-z0-9])", text, re.IGNORECASE)


def test_a_name_does_not_change_what_the_kit_itself_writes(
    kit: ModuleType,
    environment: StandIn,
    run: Callable[..., Outcome],
    only: Callable[..., None],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # The account has the name of a command, and the computer that of a label in the report.
    monkeypatch.setattr(kit.platform, "node", lambda: "work")
    monkeypatch.setattr(kit.getpass, "getuser", lambda: "version")
    environment.answer_like(defects=["private paths"], private="version on work")
    only(0)

    outcome = run()

    assert outcome.step("0.1")["command"] == ["evidentia", "version"]
    shown = outcome.step("0.1")["output"]["stdout"]
    assert f"File <work>{os.sep}secret.py" in shown
    assert "<user> on <host>" in shown


def test_a_user_account_named_after_the_product_does_not_hide_the_product(kit: ModuleType, good: GoodRun) -> None:
    redact = kit.Redactor()
    redact.hide_name("evidentia", "<user>")
    redact.hide_name("sam", "<user>")

    assert redact("evidentia gap analyze, sam and Sam, sample") == "evidentia gap analyze, <user> and <user>, sample"
    # That one name stays in, so the report says so.
    assert "stays only when it is that of the product, evidentia" in " ".join(good.outcome.report["not_recorded"])


@pytest.mark.parametrize("state", ["missing", "no Python", "without its base"])
def test_the_place_of_the_named_python_is_hidden_also_when_it_gives_no_answer(
    kit: ModuleType, environment: StandIn, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, state: str
) -> None:
    python = tmp_path / "acme-merger" / "venv" / environment.scripts.name / environment.python.name
    base = tmp_path / "acme-tools" / "python"
    python.parent.mkdir(parents=True)
    execute = kit.execute
    if state != "missing":
        python.touch(mode=0o755)

    def lost(command: list[str], *others: Any, **options: Any) -> Any:
        # The launcher of a virtual environment on Windows, when the Python that made it is gone.
        if command[0] == str(python):
            return kit.Answer(103, b"", f'No Python at "{base / "python.exe"}"\n'.encode(), 0.1)
        return execute(command, *others, **options)

    if state == "without its base":
        (python.parent.parent / "pyvenv.cfg").write_text(f"home = {base}\nversion = 3.13.1\n", encoding="utf-8")
        monkeypatch.setattr(kit, "execute", lost)

    outcome = Outcome(kit, tmp_path / "report", "--installed", python)

    assert outcome.code == 1
    assert "<python>" in outcome.report["problem"]
    for text in (outcome.text, outcome.summary):
        assert "acme" not in text


# The kit cannot run


def test_an_environment_without_evidentia_is_no_verdict_about_a_release(
    environment: StandIn, run: Callable[..., Outcome]
) -> None:
    environment.answer_like()
    shutil.rmtree(next(environment.site.glob("evidentia-0*.dist-info")))

    outcome = run()

    assert outcome.report["exit_code"] == outcome.code == 1
    assert outcome.report["result"] == "could not run"
    assert "Evidentia is not installed" in outcome.report["problem"]
    assert outcome.report["kit_ran_on"]["architecture"] == platform.machine()
    assert {scenario["result"] for scenario in outcome.report["scenarios"]} == {"not run"}
    assert "acceptance report: COULD NOT RUN" in outcome.summary


def test_an_installation_from_a_file_has_to_name_its_expected_values(
    environment: StandIn, run: Callable[..., Outcome]
) -> None:
    environment.answer_like(from_file=True, version="0.13.3")

    outcome = run()

    assert outcome.code == 1
    assert "--expect" in outcome.report["problem"]
    assert outcome.report["tested"]["packages"]["evidentia"] == "0.13.3"


def test_an_error_of_the_kit_itself_still_leaves_a_report(
    kit: ModuleType, environment: StandIn, run: Callable[..., Outcome], monkeypatch: pytest.MonkeyPatch
) -> None:
    def broken(scenario: Any, bench: Any) -> None:
        scenario.run(bench, "A step that works", "version")
        raise ZeroDivisionError("a mistake in the kit")

    environment.answer_like()
    monkeypatch.setattr(kit, "catalogs", broken)

    outcome = run()

    assert outcome.code == 1
    assert "a mistake in the kit" in outcome.report["problem"]
    assert "no verdict about the release" in outcome.summary
    # What is left half done is never a pass.
    results = [scenario["result"] for scenario in outcome.report["scenarios"]]
    assert results[:2] == ["passed", "not finished"]
    assert set(results[2:]) <= {"not run"}


def test_a_run_that_did_not_end_names_a_failure_and_no_reason_to_block_a_release(
    kit: ModuleType, environment: StandIn, run: Callable[..., Outcome], monkeypatch: pytest.MonkeyPatch
) -> None:
    def broken(scenario: Any, bench: Any) -> None:
        scenario.run(bench, "A step that fails", "catalog", "show", "nist-800-53-rev5", "--control", "ZZ-99")
        raise ZeroDivisionError("a mistake in the kit")

    environment.answer_like(defects=["other version"])
    monkeypatch.setattr(kit, "catalogs", broken)

    outcome = run()

    assert outcome.code == 1
    # Scenario 0 came to its end, and scenario 1 did not.
    assert [scenario["result"] for scenario in outcome.report["scenarios"]][:2] == ["failed", "not finished"]
    assert "### Step 0.1 failed" in outcome.summary
    assert "### Step 1.1 failed" in outcome.summary
    assert "blocks a release" not in outcome.summary
