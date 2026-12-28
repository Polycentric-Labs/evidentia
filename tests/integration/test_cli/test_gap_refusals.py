"""`gap analyze` answers input that it cannot use with one message and exit 1.

Without any framework the arguments are incomplete, and the exit code is 2.
"""

from __future__ import annotations

import json
import re
import shlex
from collections.abc import Callable, Iterator
from pathlib import Path

import pytest
from evidentia.cli import gap
from evidentia.cli.main import app
from evidentia_core.catalogs.registry import FrameworkRegistry
from evidentia_core.exit_codes import ExitCode
from evidentia_core.gap_analyzer import GapAnalyzer
from terminal import words
from typer.testing import CliRunner, Result

INVENTORY = """\
organization: Example
controls:
  - id: AC-2
    title: Account Management
    status: implemented
"""
MANIFEST = """\
version: 1
frameworks:
- id: mine
  name: Mine
  version: '1'
  tier: D
  category: control
  path: mine.json
"""

Analyze = Callable[..., Result]


@pytest.fixture(autouse=True)
def _own_stores(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    monkeypatch.setenv("EVIDENTIA_CATALOG_DIR", str(tmp_path / "catalogs"))
    monkeypatch.setenv("EVIDENTIA_GAP_STORE_DIR", str(tmp_path / "gap-store"))
    monkeypatch.chdir(tmp_path)
    FrameworkRegistry.reset_instance()
    yield
    FrameworkRegistry.reset_instance()


@pytest.fixture
def analyze() -> Analyze:
    """Run `gap analyze` on an inventory in the current folder."""

    def _analyze(
        *args: str, inventory: str = INVENTORY, file: str = "inventory.yaml", config: str | None = None
    ) -> Result:
        Path(file).write_text(inventory, encoding="utf-8")
        if config is not None:
            Path("evidentia.yaml").write_text(config, encoding="utf-8")
        return CliRunner().invoke(app, ["gap", "analyze", "--inventory", file, "--output", "report.json", *args])

    return _analyze


def _message(result: Result) -> str:
    """The text of a refusal, which has to end the command on purpose and leave no report."""
    assert isinstance(result.exception, SystemExit), repr(result.exception)
    assert result.exit_code == 1
    assert not Path("report.json").exists()
    assert not Path("gap-store").exists()
    return " ".join(result.output.split())


def _squeezed(text: str) -> str:
    """The text without white space: Rich may break a long path anywhere."""
    return "".join(text.split())


KINDS = [
    ("eu-gdpr", "an obligation catalog"),
    ("mitre-attack-enterprise", "a technique catalog"),
    ("cisa-kev", "a vulnerability catalog"),
]


@pytest.mark.parametrize(("framework", "kind"), KINDS)
def test_a_catalog_that_holds_no_controls_from_the_flag(analyze: Analyze, framework: str, kind: str) -> None:
    text = _message(analyze("--frameworks", f"soc2-tsc,{framework}"))
    assert f"Error: Framework '{framework}' is {kind}. A gap analysis compares controls only" in text
    assert "load_any_catalog" not in text
    assert "evidentia.yaml" not in text


@pytest.mark.parametrize(("framework", "kind"), KINDS)
def test_a_catalog_that_holds_no_controls_from_the_config(
    analyze: Analyze, tmp_path: Path, framework: str, kind: str
) -> None:
    text = _message(analyze(config=f"frameworks:\n  - soc2-tsc\n  - {framework}\n"))
    assert f"Error: Framework '{framework}' is {kind}. A gap analysis compares controls only" in text
    assert _squeezed(f"named under `frameworks:` in {tmp_path / 'evidentia.yaml'}.") in _squeezed(text)


def test_the_commands_that_the_message_names_work(analyze: Analyze) -> None:
    named = re.findall(r"`(evidentia [^`]+)`", _message(analyze("--frameworks", "eu-gdpr")))
    assert named == ["evidentia catalog list --category control", "evidentia catalog where eu-gdpr"]
    listed, where = (CliRunner().invoke(app, shlex.split(command)[1:]) for command in named)
    assert (listed.exit_code, where.exit_code) == (0, 0)
    assert "eu-gdpr" not in listed.output
    assert "eu-gdpr.json" in _squeezed(where.output)


def test_an_unknown_framework_from_the_flag(analyze: Analyze) -> None:
    text = _message(analyze("--frameworks", "nope"))
    assert "Error: Unknown framework 'nope'. Available: " in text
    assert "`evidentia catalog list --category control`" in text
    assert "catalog where" not in text


def test_an_unknown_framework_from_the_config(analyze: Analyze, tmp_path: Path) -> None:
    text = _message(analyze(config="frameworks:\n  - soc2-tsc\n  - nope\n"))
    assert "Error: Unknown framework 'nope'. Available: " in text
    assert _squeezed(f"named under `frameworks:` in {tmp_path / 'evidentia.yaml'}.") in _squeezed(text)


def test_a_name_with_markup_is_printed_as_text(analyze: Analyze) -> None:
    text = _message(analyze("--frameworks", "[/x]nope"))
    assert "Unknown framework '[/x]nope'" in text


def _register(folder: Path, **changes: object) -> None:
    """Put the framework `mine` into the catalog folder."""
    folder.mkdir()
    (folder / "frameworks.yaml").write_text(MANIFEST, encoding="utf-8")
    catalog = {"framework_id": "mine", "framework_name": "Mine", "version": "1", "source": "me", **changes}
    (folder / "mine.json").write_text(json.dumps(catalog), encoding="utf-8")


def test_an_empty_catalog_is_not_full_coverage(analyze: Analyze, tmp_path: Path) -> None:
    _register(tmp_path / "catalogs", controls=[])
    text = _message(analyze("--frameworks", "mine"))
    assert "Error: Framework 'mine' has no controls to compare." in text
    assert "100" not in text


def test_a_catalog_of_the_wrong_shape_is_no_traceback(analyze: Analyze, tmp_path: Path) -> None:
    _register(tmp_path / "catalogs", controls=None)
    text = _message(analyze("--frameworks", "mine"))
    assert "Error: Framework 'mine' cannot be loaded: its catalog file does not have the shape of a catalog" in text


@pytest.mark.parametrize(
    ("args", "config"),
    [((), None), (("--frameworks", ","), None), (("--frameworks", " , "), None), ((), "frameworks:\n  - ' '\n")],
    ids=["none", "a comma", "blanks", "a blank in the config"],
)
def test_no_framework_at_all_is_not_full_coverage(analyze: Analyze, args: tuple[str, ...], config: str | None) -> None:
    result = analyze(*args, config=config)
    assert isinstance(result.exception, SystemExit), repr(result.exception)
    assert (result.exit_code, result.stdout) == (ExitCode.USAGE, ""), result.output
    assert (
        "Invalid value for --frameworks: No frameworks specified. Pass --frameworks on the command line "
        "or add a `frameworks: [...]` list to your evidentia.yaml."
    ) in words(result.stderr)
    assert not Path("report.json").exists()
    assert not Path("gap-store").exists()


@pytest.mark.parametrize("names", ["soc2-tsc", "soc2-tsc, nist-800-53-mod"], ids=["one", "with commas"])
def test_frameworks_in_the_config_may_be_plain_text(analyze: Analyze, names: str) -> None:
    result = analyze(config=f"frameworks: {names}\n")
    assert result.exit_code == 0, result.output
    report = json.loads(Path("report.json").read_text(encoding="utf-8"))
    assert report["frameworks_analyzed"] == names.split(", ")


@pytest.mark.parametrize(
    ("config", "reason"),
    [
        ("frameworks: 800\n", "frameworks: Input should be a valid list"),
        ("frameworks: [soc2-tsc, 800]\n", "frameworks.1: Input should be a valid string"),
        ("frameworks: [soc2-tsc\n", "expected ',' or ']'"),
        ("- soc2-tsc\n", "must contain a YAML mapping at the top level"),
    ],
    ids=["a number", "a number in the list", "damaged", "a list"],
)
def test_a_config_that_cannot_be_used_is_named(analyze: Analyze, tmp_path: Path, config: str, reason: str) -> None:
    text = _message(analyze(config=config))
    path = tmp_path / "evidentia.yaml"
    assert _squeezed(f"Error: cannot read the configuration file {path}") in _squeezed(text)
    assert reason in text


def test_a_config_named_with_the_option_is_the_one_that_is_blamed() -> None:
    Path("evidentia.yaml").write_text("frameworks: [soc2-tsc]\n", encoding="utf-8")
    Path("other.yaml").write_text("frameworks: [\n", encoding="utf-8")
    text = _message(CliRunner().invoke(app, ["--config", "other.yaml", "version"]))
    assert "Error: cannot read the configuration file other.yaml" in text


def test_the_message_does_not_show_a_value_from_the_environment(
    analyze: Analyze, monkeypatch: pytest.MonkeyPatch
) -> None:
    # The file refers to it as ${VAR}. The value is in place when the file is checked.
    monkeypatch.setenv("NOT_FOR_A_LOG", "a" * 16)
    text = _message(analyze(config="llm: ${NOT_FOR_A_LOG}\n"))
    assert "llm: Input should be" in text
    assert "a" * 16 not in text


@pytest.mark.parametrize(
    ("file", "inventory", "reason"),
    [
        ("inventory.yaml", "controls: [\n", "expected the node content"),
        ("inventory.yaml", "- id: AC-2\n", "expected a mapping with 'controls' key"),
        ("inventory.yaml", "controls: {}\n", "'controls' has to be a list"),
        ("inventory.yaml", "controls: ''\n", "'controls' has to be a list"),
        ("inventory.json", '{"controls": {}}', "'controls' has to be a list"),
        ("inventory.yaml", "controls:\n  - id: AC-2\n  - title: Two\n", "Control 2 has no 'id'"),
        ("inventory.yaml", "controls:\n  - AC-2\n", "Control 1 has no 'id'"),
        ("inventory.yaml", "controls:\n  - id: AC-2\n    tags: one\n", "tags"),
        ("inventory.json", "{", "line 1 column 2"),
        ("inventory.json", "null", "Unrecognized JSON format"),
        (
            "inventory.json",
            '{"component-definition": {"components": null}}',
            "component-definition.components must be a JSON array",
        ),
        (
            "inventory.json",
            '{"ciso_assistant": true, "assessments": [{"requirements": [{"ref_id": 2}]}]}',
            "CISO Assistant requirement.ref_id (or urn) must be a JSON string",
        ),
        ("inventory.csv", "color\nblue\n", "CSV must have a control ID column"),
        ("inventory.txt", INVENTORY, "Unsupported file extension '.txt'"),
    ],
    ids=[
        "damaged YAML",
        "a list",
        "an empty mapping",
        "an empty text",
        "an empty JSON object",
        "a control without an id",
        "a control that is text",
        "a field of the wrong type",
        "damaged JSON",
        "JSON null",
        "a null in an OSCAL file",
        "a number in a CISO Assistant export",
        "a CSV file without ids",
        "another format",
    ],
)
def test_an_inventory_that_cannot_be_read_is_named(analyze: Analyze, file: str, inventory: str, reason: str) -> None:
    text = _message(analyze("--frameworks", "soc2-tsc", inventory=inventory, file=file))
    assert f"Error: cannot read the inventory {file}" in text
    assert reason in text


FINDING = {"title": "One", "description": "One.", "severity": "high", "source_system": "example"}


@pytest.mark.parametrize(
    ("option", "content", "reason"),
    [
        ("--findings", "[{", "is not valid JSON: Expecting property name enclosed in double quotes: line 1 column 3"),
        ("--findings", "{}", "must be a JSON array of SecurityFinding objects, as `evidentia collect` writes it"),
        ("--findings", json.dumps([FINDING, {**FINDING, "severity": 1}]), "entry 2: severity: Input should be"),
        ("--findings", "[1]", "entry 1: Input should be a valid dictionary"),
        ("--vendor-inventory", "", "is not valid JSON: Expecting value: line 1 column 1"),
        (
            "--vendor-inventory",
            "{}",
            "must be a JSON array of Vendor objects, as `evidentia tprm vendor list --json` writes it",
        ),
        ("--vendor-inventory", '[{"name": "One"}]', "entry 1: type: Field required"),
    ],
    ids=[
        "findings, damaged JSON",
        "findings, an object",
        "findings, a wrong value in the second one",
        "findings, a number",
        "vendors, an empty file",
        "vendors, an object",
        "vendors, a missing field",
    ],
)
def test_a_list_of_records_that_cannot_be_read_is_named(
    analyze: Analyze, option: str, content: str, reason: str
) -> None:
    Path("records.json").write_text(content, encoding="utf-8")
    text = _message(analyze("--frameworks", "soc2-tsc", "--format", "oscal-ar", option, "records.json"))
    assert re.search(f"Error: records.json:? {re.escape(reason)}", text)


# "evidentia init --preset empty" writes only a comment below the key.
@pytest.mark.parametrize("inventory", ["controls: []\n", "controls:\n  # none yet\n"], ids=["a list", "nothing"])
def test_an_inventory_without_controls_leaves_every_control_open(analyze: Analyze, inventory: str) -> None:
    result = analyze("--frameworks", "soc2-tsc", inventory=inventory)
    assert result.exit_code == 0, result.output
    report = json.loads(Path("report.json").read_text(encoding="utf-8"))
    assert report["total_gaps"] == report["total_controls_required"] > 0


def test_a_csv_line_that_ends_before_the_id_does_not_stop_the_analysis(analyze: Analyze) -> None:
    lines = "title,control_id\nAccount Management,AC-2\nTotal: 1 control\n"
    result = analyze("--frameworks", "soc2-tsc", inventory=lines, file="inventory.csv")
    assert result.exit_code == 0, result.output
    report = json.loads(Path("report.json").read_text(encoding="utf-8"))
    assert report["total_controls_in_inventory"] == 1


def test_a_bug_in_the_inventory_loader_still_shows_where_it_is(
    analyze: Analyze, monkeypatch: pytest.MonkeyPatch
) -> None:
    def broken(path: Path) -> None:
        raise TypeError("a bug")

    monkeypatch.setattr(gap, "load_inventory", broken)
    assert type(analyze("--frameworks", "soc2-tsc").exception) is TypeError


def test_a_bug_in_the_analysis_still_shows_where_it_is(analyze: Analyze, monkeypatch: pytest.MonkeyPatch) -> None:
    def broken(*args: object) -> float:
        raise ValueError("a bug")

    monkeypatch.setattr(GapAnalyzer, "_compute_priority", broken)
    result = analyze("--frameworks", "soc2-tsc")
    assert type(result.exception) is ValueError
