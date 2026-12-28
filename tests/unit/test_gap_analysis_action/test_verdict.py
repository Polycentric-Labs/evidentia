"""What the action tells the pull request, and when the job is red."""

from __future__ import annotations

import json
import shutil
from pathlib import Path

import pytest

from ._project import FRAMEWORK, INVENTORY, Project, build_wheel, inventory
from ._runner import COMMENT_LIMIT, ActionResult, read_commands
from .conftest import OLD

OPEN = inventory({"CE.5": "not_implemented"})
CLOSED = inventory()


def judged(project: Project, before: str, after: str, **options: object) -> ActionResult:
    """Push ``before`` to main, and run the action for a pull request that changes the inventory to ``after``."""
    project.push(before)
    return project.run(project.pull_request(after), **options)  # type: ignore[arg-type]


def configuration(*frameworks: str) -> dict[str, str | None]:
    """An evidentia.yaml, for a workflow that leaves the frameworks to it."""
    return {"evidentia.yaml": json.dumps({"frameworks": frameworks})}


# ── regression, incomplete, failure ──────────────────────────────────────────


def test_a_regression(project: Project) -> None:
    before = inventory({"CE.1": "planned", "CE.2": "planned"})
    after = inventory({"CE.1": "partially_implemented", "CE.3": "not_implemented"})
    base = project.push(before).sha
    event = project.pull_request(after)

    # An expression without a value gives an empty text, which must not open the gate.
    result = project.run(event, fail_on_regression="", emit_oscal_ar="true")

    assert result.failed
    assert result.outputs["result"] == "regression"
    assert "Process completed with exit code 3" in result.log
    assert "Compliance regression" in result.messages("error") and "New gap: CE.3" in result.messages("error")
    assert "Severity increased: CE.1" in result.messages("warning")

    [comment] = project.service.comments.values()
    head = event.payload["pull_request"]["head"]["sha"]
    for expected in ("Compliance regression", INVENTORY, FRAMEWORK, base[:7], head[:7], "0.14.0"):
        assert expected in comment and expected in result.summary

    paths = {name: Path(value) for name, value in result.outputs.items() if name.endswith("-path") and value}
    assert set(paths) == {"baseline-path", "diff-json-path", "diff-markdown-path", "gap-report-path", "oscal-ar-path"}
    assert all(path.is_absolute() and path.is_file() for path in paths.values())
    assert project.job
    evidence = project.job.artifacts[result.outputs["artifact-name"]]
    assert evidence == {path.name: path.read_bytes() for path in paths.values()}


def test_a_gap_that_only_becomes_more_severe(project: Project) -> None:
    before, after = (inventory({"CE.1": state}) for state in ("partially_implemented", "not_implemented"))

    result = judged(project, before, after)

    assert result.failed, result.log
    assert result.outputs["result"] == "regression"
    assert "Process completed with exit code 3" in result.log
    assert "New gaps: 0. Gaps that became more severe: 1." in result.messages("error")
    assert "Severity increased: CE.1" in result.messages("warning")


def test_the_gate_can_be_open(project: Project) -> None:
    result = judged(project, CLOSED, OPEN, fail_on_regression="false")

    assert not result.failed, result.log
    assert result.outputs["result"] == "regression"
    assert result.messages("error") == ""
    assert "New gap: CE.5" in result.messages("warning")


def test_a_framework_that_is_no_longer_analyzed(project: Project) -> None:
    project.push(CLOSED, files=configuration(FRAMEWORK, "au-essential-8"))
    event = project.pull_request(files=configuration(FRAMEWORK))

    result = project.run(event, frameworks="")

    assert result.failed
    assert result.outputs["result"] == "incomplete"
    assert "au-essential-8" in result.messages("error")
    assert "Process completed with exit code 4" in result.log
    [comment] = project.service.comments.values()
    assert "Comparison incomplete" in comment
    assert not project.run(event, frameworks="", fail_on_regression="false").failed


@pytest.mark.parametrize(
    ("before", "after", "expected"),
    [
        ([FRAMEWORK], OPEN, "regression"),
        ([FRAMEWORK], CLOSED, "no-regression"),
        ([FRAMEWORK, "au-essential-8"], CLOSED, "incomplete"),
        ([FRAMEWORK, "au-essential-8"], OPEN, "regression"),
    ],
)
def test_a_release_before_the_exit_codes_had_one_meaning(
    project: Project, before: list[str], after: str, expected: str
) -> None:
    """Up to 0.13.3 the tool exits 1 for a regression, and it counts a dropped framework as closed gaps."""
    project.push(CLOSED, files=configuration(*before))
    event = project.pull_request(after, files=configuration(FRAMEWORK))

    result = project.run(event, wheel_dir=str(project.toolbox.folder / OLD), frameworks="")

    assert result.outputs["evidentia-version"] == OLD
    assert result.outputs["result"] == expected, result.log
    assert result.failed == (expected != "no-regression")


@pytest.mark.parametrize(("fault", "gate"), [("diff: it crashed", "true"), ("diff: no file", "false")])
def test_a_diff_that_fails_is_not_a_regression(project: Project, fault: str, gate: str) -> None:
    result = judged(project, CLOSED, CLOSED, environment={"EVIDENTIA_TEST_FAULT": fault}, fail_on_regression=gate)

    assert result.failed, "a failure stays red, whatever the gate says"
    assert result.outputs["result"] == "not-compared"
    assert result.outputs["diff-markdown-path"] == result.outputs["diff-json-path"] == ""
    assert "Evidentia failed" in result.messages("error")
    assert "regression" not in result.messages("error").lower()


def test_an_analysis_that_fails_is_not_a_regression(project: Project) -> None:
    result = judged(project, CLOSED, "not an inventory")

    assert result.failed
    assert "Evidentia failed" in result.messages("error")
    assert "regression" not in result.messages("error").lower()
    assert {name for name, value in result.outputs.items() if value} == {"evidentia-version", "result"}
    assert result.outputs["result"] == "not-compared"


# ── inputs ───────────────────────────────────────────────────────────────────


def test_a_missing_inventory(project: Project) -> None:
    result = project.run(project.push(CLOSED), inventory="controls/other.yaml")

    assert result.failed
    assert "controls/other.yaml" in result.messages("error")


@pytest.mark.parametrize("folder", [INVENTORY, f"{INVENTORY}/reports", "reports"])
def test_an_output_folder_that_cannot_be_used(project: Project, folder: str) -> None:
    """A file is in the way of the folder, or a folder is in the way of a report."""
    event = project.push(CLOSED, files={"reports/diff.json/README.md": "Text\n"})

    result = project.run(event, output_dir=folder)

    assert result.failed
    assert "output-dir" in result.messages("error") and Path(folder).name in result.messages("error")
    assert "Process completed with exit code 2" in result.log, "as for every other input"
    assert "Traceback" not in result.log
    assert result.step("Check the inputs and install Evidentia").outcome == "failure", "before anything is installed"


@pytest.mark.parametrize("name", ["fail_on_regression", "emit_oscal_ar", "emit_sigstore_bundle"])
def test_a_switch_that_is_neither_true_nor_false(project: Project, name: str) -> None:
    result = project.run(project.push(CLOSED), **{name: "yes"})

    assert result.failed
    assert name.replace("_", "-") in result.messages("error")


def test_a_framework_list_with_spaces(project: Project) -> None:
    result = project.run(project.push(CLOSED), frameworks=" uk-cyber-essentials , au-essential-8,")

    assert not result.failed, result.log
    report = json.loads(Path(result.outputs["gap-report-path"]).read_text(encoding="utf-8"))
    assert report["frameworks_analyzed"] == ["uk-cyber-essentials", "au-essential-8"]
    # Nothing was compared, so there is no output for a comparison either.
    assert {name for name, value in result.outputs.items() if value} == {
        "artifact-name",
        "evidentia-version",
        "gap-report-path",
        "result",
    }


def test_paths_are_never_parsed_by_a_shell(project: Project) -> None:
    path = "-our controls/it's $(touch INJECTED) `touch INJECTED`; & {a,b} [q3].yaml"
    project.push(files={path: CLOSED})

    result = project.run(project.pull_request(files={path: OPEN}), inventory=path, output_dir="-out $(touch INJECTED)")

    assert result.outputs["result"] == "regression", result.log
    assert project.job
    assert not list(project.job.workspace.rglob("INJECTED"))
    assert Path(result.outputs["diff-markdown-path"]).parent == project.job.workspace / "-out $(touch INJECTED)"


def test_paths_outside_the_workspace(project: Project, tmp_path: Path) -> None:
    source, target = tmp_path / "other place" / "controls.yaml", tmp_path / "results here"
    source.parent.mkdir()
    source.write_text(CLOSED, encoding="utf-8")
    places = {"inventory": str(source), "output_dir": str(target)}
    project.run(project.push(files={"README.md": "Text\n"}), **places)

    source.write_text(OPEN, encoding="utf-8")
    result = project.run(project.pull_request(files={"README.md": "More text\n"}), **places)

    assert result.outputs["result"] == "regression", result.log
    assert Path(result.outputs["gap-report-path"]).parent == target


def test_text_in_an_inventory_is_not_a_command(project: Project) -> None:
    """The tool prints names from a file that the pull request controls."""
    text = inventory(organization="Org\n::error::INJECTED\n ::add-mask::a\n##[error]INJECTED")

    result = judged(project, text, text)

    assert not result.failed, result.log
    assert "INJECTED" in result.log
    assert result.annotations == []


# ── the comment ──────────────────────────────────────────────────────────────


@pytest.mark.parametrize(("source", "after"), [("someone/fork", OPEN), ("someone/fork", CLOSED), (None, CLOSED)])
def test_a_pull_request_from_a_fork(project: Project, source: str | None, after: str) -> None:
    """GitHub names no repository when the fork has been deleted since."""
    project.push(CLOSED)
    event = project.pull_request(after, head_repository=source, files={"README.md": "Text\n"})

    result = project.run(event, token_writes=False)

    assert result.failed == (after == OPEN), result.log
    assert result.outputs["result"] == ("regression" if after == OPEN else "no-regression")
    assert project.service.comments == {}
    assert "fork" in result.messages("notice")
    assert "comment" not in result.messages("error").lower()


@pytest.mark.parametrize("after", [OPEN, CLOSED])
def test_a_token_that_cannot_comment(project: Project, after: str) -> None:
    """A pull request of Dependabot, or a workflow without ``pull-requests: write``."""
    result = judged(project, CLOSED, after, token_writes=False)

    assert result.failed == (after == OPEN), result.log
    assert "pull-requests: write" in result.messages("warning")


def test_a_long_comment_is_cut(project: Project) -> None:
    result = judged(project, CLOSED, CLOSED, environment={"EVIDENTIA_TEST_FILLER": "30000"})

    assert not result.failed, result.log
    [comment] = project.service.comments.values()
    assert COMMENT_LIMIT // 2 < len(comment) <= COMMENT_LIMIT
    assert "job summary" in comment
    assert len(result.summary) > COMMENT_LIMIT


def test_two_uses_in_one_job(project: Project) -> None:
    project.push(CLOSED, files={"second.yaml": CLOSED})
    event = project.pull_request(OPEN, files={"second.yaml": OPEN})
    first = project.run(event, fail_on_regression="false")
    assert project.job

    inputs = {**project.inputs, "inventory": "second.yaml", "output-dir": "second", "fail-on-regression": "false"}
    second = project.job.use(project.action, inputs)

    assert not first.failed and not second.failed, second.log
    assert len(project.service.comments) == 2, "one comment per use"
    names = {first.outputs["artifact-name"], second.outputs["artifact-name"]}
    assert set(project.job.artifacts) == names and len(names) == 2


def test_files_that_the_repository_plants_are_not_results(project: Project) -> None:
    fake = json.dumps({"gaps": [], "frameworks_analyzed": [FRAMEWORK]})
    names = ("gap-report.json", "baseline-gap-report.json", "diff.json", "diff.md", "oscal-ar.json")
    project.push(files={"README.md": "Text\n"})

    result = project.run(project.pull_request(OPEN, files={f".evidentia-out/{name}": fake for name in names}))

    assert result.outputs["result"] == "not-compared", result.log
    assert result.outputs["oscal-ar-path"] == result.outputs["baseline-path"] == ""
    assert project.job
    assert set(project.job.artifacts[result.outputs["artifact-name"]]) == {"gap-report.json"}
    [comment] = project.service.comments.values()
    assert "Nothing was compared" in comment and "Nothing was compared" in result.summary


# ── signing ──────────────────────────────────────────────────────────────────

IDENTITY = {"ACTIONS_ID_TOKEN_REQUEST_URL": "https://token.example.org"}
SIGNED = {"emit_oscal_ar": "true", "emit_sigstore_bundle": "true"}


def test_a_signed_document(project: Project) -> None:
    folder = project.folder / "wheels"
    shutil.copytree(project.inputs["wheel-dir"], folder)
    build_wheel(folder, "sigstore", "4.4.0")

    result = project.run(project.push(CLOSED), environment=IDENTITY, wheel_dir=str(folder), **SIGNED)

    assert not result.failed, result.log
    assert Path(result.outputs["sigstore-bundle-path"]).name == "oscal-ar.sigstore.json"
    assert project.job
    assert "oscal-ar.sigstore.json" in project.job.artifacts[result.outputs["artifact-name"]]


def test_a_signature_needs_an_identity(project: Project) -> None:
    result = project.run(project.push(CLOSED), **SIGNED)

    assert result.failed
    assert "id-token: write" in result.messages("error")


def test_a_signature_needs_the_document(project: Project) -> None:
    result = project.run(project.push(CLOSED), environment=IDENTITY, emit_sigstore_bundle="true")

    assert result.failed
    assert "emit-oscal-ar" in result.messages("error")


@pytest.mark.parametrize(("source", "actor"), [("someone/fork", "someone"), ("example/controls", "dependabot[bot]")])
def test_a_run_that_gets_no_identity_is_judged_all_the_same(project: Project, source: str, actor: str) -> None:
    project.push(CLOSED)
    event = project.pull_request(files={"README.md": "Text\n"}, head_repository=source)

    result = project.run(event, token_writes=False, environment={"GITHUB_ACTOR": actor}, **SIGNED)

    assert not result.failed, result.log
    assert result.outputs["result"] == "no-regression"
    assert result.outputs["oscal-ar-path"] and not result.outputs["sigstore-bundle-path"]
    assert "not signed" in result.messages("warning")


# ── the runner under these tests ─────────────────────────────────────────────


def test_the_runner_reads_a_log_as_github_does() -> None:
    log = "::error title=a%3Ab::x%0Ay\n::stop-commands::t\n::error::no\n##[error]no\n::t::\n  ::notice::yes\nx ##[error]old"

    assert read_commands(log) == [("error", {"title": "a:b"}, "x\ny"), ("notice", {}, "yes"), ("error", {}, "old")]
