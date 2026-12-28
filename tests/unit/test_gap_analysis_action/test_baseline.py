"""What a pull request is compared with."""

from __future__ import annotations

import json
from dataclasses import replace
from functools import partial
from pathlib import Path

import pytest

from ._project import INVENTORY, File, Link, Project, Submodule, git, inventory
from ._runner import ActionResult, Event
from .conftest import NEW, OLD

GAP = {"CE.5": "not_implemented"}
OPEN = inventory(GAP)
CLOSED = inventory()


@pytest.fixture
def links(project: Project) -> None:
    if not project.toolbox.has_links:
        pytest.skip("this Windows session cannot make links")


def plant(project: Project, event: Event, path: str = INVENTORY) -> None:
    """Give a pull request a record of its own, which has the gap already.

    One of its commits changes the workflow so that the run stores a cache entry, and the next one undoes
    that. The later runs of the pull request find this entry first.
    """
    push = project.commit("refs/heads/planted", {path: OPEN})
    project.run(Event("push", "refs/heads/main", push), inventory=path)
    record = project.service.cache.pop()
    key = record.key.replace(push, event.payload["pull_request"]["base"]["sha"])
    project.service.cache.append(replace(record, key=key, scope=event.ref))


def fetch_the_submodule(workspace: Path, commit: str) -> None:
    git(workspace, "clone", "--quiet", git(workspace, "remote", "get-url", "origin"), "shared")
    git(workspace / "shared", "checkout", "--quiet", commit)


# ── what a run on a branch records ───────────────────────────────────────────


def test_every_push_records_its_own_report(project: Project) -> None:
    pushes = []
    for text in (OPEN, CLOSED):
        pushes.append(project.push(text))
        project.run(pushes[-1])

    recorded = [(entry.key.split("-")[4], b"CE.5" in entry.content) for entry in project.service.cache]
    assert recorded == [(pushes[0].sha, True), (pushes[1].sha, False)]


def test_a_failed_analysis_records_nothing(project: Project) -> None:
    assert project.run(project.push("not an inventory")).failed
    assert project.service.cache == []


def test_the_frameworks_of_a_report_are_part_of_its_key(project: Project) -> None:
    event = Event("schedule", "refs/heads/main", project.push(CLOSED).sha)
    for frameworks in (
        "uk-cyber-essentials",
        " au-essential-8 ,uk-cyber-essentials",
        "uk-cyber-essentials,au-essential-8",
    ):
        project.run(event, frameworks=frameworks)

    one, two, same_two = (entry.key.split("-")[2] for entry in project.service.cache)
    assert one != two == same_two


@pytest.mark.parametrize("name", ["push", "release"])
def test_a_run_for_a_tag_only_analyzes(project: Project, name: str) -> None:
    result = project.run(Event(name, "refs/tags/v1", project.push(CLOSED).sha))

    assert not result.failed, result.log
    assert result.outputs["result"] == "not-compared"
    assert Path(result.outputs["gap-report-path"]).is_file()
    assert project.service.cache == []


# ── the base commit itself ───────────────────────────────────────────────────


@pytest.mark.parametrize("depth", [0, 1])
def test_nothing_has_to_be_recorded_first(project: Project, depth: int) -> None:
    project.push(CLOSED)

    result = project.run(project.pull_request(OPEN), depth=depth)

    assert result.failed and result.outputs["result"] == "regression", result.log
    assert json.loads(Path(result.outputs["baseline-path"]).read_text(encoding="utf-8"))["gaps"] == []
    assert project.job
    workspace = project.job.workspace
    assert len(git(workspace, "worktree", "list").splitlines()) == 1
    assert git(workspace, "status", "--porcelain", "--", ":!.evidentia-out") == ""


def test_a_recorded_report_does_not_replace_the_base_commit(project: Project) -> None:
    """The branch has moved on since its last record, and the pull request goes back to the state of the record."""
    project.run(project.push(OPEN))
    project.push(CLOSED)
    event = project.pull_request(OPEN)
    plant(project, event)

    assert project.run(event).outputs["result"] == "regression"


@pytest.mark.parametrize(
    ("attributes", "text"),
    [
        ("*.yaml text\n", OPEN.replace("\n", "\r\n")),
        ("*.yaml ident\n", inventory(GAP, organization="$Id: Example Org $")),
    ],
    ids=["line ends", "a keyword"],
)
def test_attributes_that_do_not_fit_the_inventory(project: Project, attributes: str, text: str) -> None:
    """Git calls the file changed right after the checkout, although no step of the job has written it."""
    project.push(CLOSED)
    event = project.pull_request(text, files={".gitattributes": attributes})
    plant(project, event)

    result = project.run(event)

    assert result.failed and result.outputs["result"] == "regression", result.log
    assert "recorded" not in result.summary, "the base commit has the file"


@pytest.mark.usefixtures("links")
def test_a_folder_that_becomes_a_link(project: Project) -> None:
    path, target = f"grc/{INVENTORY}", f"compliance/{INVENTORY}"
    base = project.push(files={path: CLOSED}).sha
    event = project.pull_request(files={path: None, "grc": Link("compliance"), target: OPEN})
    plant(project, event, path)

    result = project.run(event, inventory=path)

    assert result.failed and result.outputs["result"] == "regression", result.log
    assert base[:7] in result.summary and "recorded" not in result.summary, "the base commit has the file"


def test_a_folder_that_becomes_a_submodule(project: Project) -> None:
    path, shared = f"shared/{INVENTORY}", project.commit("refs/heads/shared", {INVENTORY: OPEN})
    project.push(files={path: CLOSED})
    event = project.pull_request(files={path: None, "shared": Submodule(shared)})
    plant(project, event, path)

    result = project.run(event, inventory=path, prepare=partial(fetch_the_submodule, commit=shared))

    assert result.failed and result.outputs["result"] == "regression", result.log
    assert "recorded" not in result.summary, "the base commit has the file"


@pytest.mark.usefixtures("links")
@pytest.mark.parametrize("change", ["the file", "the link", "a new link"])
def test_an_inventory_behind_a_link(project: Project, change: str) -> None:
    """The base commit has the file, so nothing has to be recorded for it."""
    first, second = "years/2025/ours.yaml", "years/2026/ours.yaml"
    before: dict[str, File] = {} if change == "a new link" else {"current": Link("years/2025")}
    project.push(files={**before, first: CLOSED, second: OPEN})
    files: dict[str, File] = {
        "the file": {first: OPEN},
        "the link": {"current": Link("years/2026")},
        "a new link": {"current": Link("years/2025"), first: OPEN},
    }[change]

    result = project.run(project.pull_request(files=files), inventory="current/ours.yaml")

    assert result.failed and result.outputs["result"] == "regression", result.log
    assert first in result.summary


@pytest.mark.usefixtures("links")
def test_a_link_with_dots_behind_another_link(project: Project) -> None:
    """The system goes from ``deep/x`` to ``deep``, and the text alone leads to the inventory of another system."""
    links = {"ours.yaml": Link("sub/../controls.yaml"), "sub": Link("deep/x"), "deep/x/README.md": "Text\n"}
    project.push(files={**links, "deep/controls.yaml": CLOSED, "controls.yaml": OPEN})
    event = project.pull_request(files={"deep/controls.yaml": OPEN})

    result = project.run(event, inventory="ours.yaml")

    assert result.failed and result.outputs["result"] == "not-compared", result.log
    assert "In HEAD, ours.yaml is a link to sub/../controls.yaml." in result.messages("error")

    plant(project, event, "ours.yaml")
    planted = project.run(event, inventory="ours.yaml")
    assert "recorded" in planted.summary
    assert "can fake" in planted.messages("warning"), "the base commit can have an inventory there"


def test_a_later_push_is_not_held_against_an_open_pull_request(project: Project) -> None:
    project.push(OPEN)
    waiting = project.pull_request(files={"README.md": "Only text\n"})
    project.push(CLOSED)

    result = project.run(waiting)

    assert not result.failed, result.log
    assert result.outputs["result"] == "no-regression"


def test_the_base_side_reads_its_own_files(project: Project) -> None:
    """The configuration comes from the base commit, and so do catalogs that the repository holds."""
    both = json.dumps({"frameworks": ["uk-cyber-essentials", "au-essential-8"]})
    one = json.dumps({"frameworks": ["uk-cyber-essentials"]})
    project.push(CLOSED, files={"evidentia.yaml": both, "catalogs/ours.json": "{}"})
    event = project.pull_request(files={"evidentia.yaml": one})
    calls, workspace = project.folder / "calls", project.folder / "work folder/controls"
    environment = {"EVIDENTIA_TEST_CALLS": str(calls), "EVIDENTIA_CATALOG_DIR": str(workspace / "catalogs")}

    result = project.run(event, frameworks="", environment=environment)

    assert result.outputs["result"] == "incomplete", result.log
    assert "au-essential-8" in result.messages("error")
    head, base = (json.loads(line) for line in calls.read_text(encoding="utf-8").splitlines() if "analyze" in line)
    assert head["catalogs"] == str(workspace / "catalogs")
    assert Path(base["catalogs"]).name == "catalogs" and base["catalogs"] != head["catalogs"]
    assert base["arguments"][:3] == head["arguments"][:3], "both reports name the inventory in the same way"


@pytest.mark.parametrize("checkout", ["the merge commit", "the head commit"])
def test_an_event_that_names_an_older_base_commit(project: Project, checkout: str) -> None:
    """The branch starts after the commit that the event names, and opens a gap that main has closed in between."""
    older = project.push(OPEN).sha
    closed = project.push(CLOSED).sha
    event = project.pull_request(OPEN, named_base=older)
    head = event.payload["pull_request"]["head"]["sha"]

    result = project.run(event, **({} if checkout == "the merge commit" else {"ref": head, "depth": 0}))

    assert result.failed, "the event would hide the gap"
    assert result.outputs["result"] == "regression", result.log
    assert closed[:7] in result.summary and older[:7] not in result.summary


def test_a_run_that_is_repeated_after_the_merge(project: Project) -> None:
    """The base branch has the whole pull request by now, and the event still names the commit before it."""
    before = project.push(CLOSED).sha
    event = project.pull_request(OPEN)
    head = event.payload["pull_request"]["head"]["sha"]
    project.commit("refs/heads/main", {INVENTORY: OPEN}, start=before, merge=head)

    assert project.run(event, ref=head, depth=0).outputs["result"] == "regression"


@pytest.mark.parametrize("checkout", ["the commit of the run", "the head commit"])
@pytest.mark.parametrize("way", ["merge", "squash", "rebase"])
def test_a_run_that_the_merge_starts(project: Project, way: str, checkout: str) -> None:
    """The type ``closed`` of the event. The run is for the newest commit that the merge has left on main."""
    before = project.push(CLOSED).sha
    first = project.commit("refs/heads/first-part", {INVENTORY: OPEN}, start=before)
    event = project.pull_request(OPEN, files={"README.md": "Text\n"}, branched_from=first)
    details = event.payload["pull_request"]
    head, start = details["head"]["sha"], before
    if way == "rebase":
        start = project.commit("refs/heads/main", {INVENTORY: OPEN}, start=before, time=60)
    files = {INVENTORY: OPEN, "README.md": "Text\n"}
    made = project.commit("refs/heads/main", files, start=start, merge=head if way == "merge" else "")
    payload = {**event.payload, "pull_request": {**details, "merged_at": "2026-01-01T00:00:00Z"}}

    result = project.run(
        replace(event, sha=made, payload=payload),
        **({"ref": head, "depth": 0} if checkout == "the head commit" else {}),
    )

    assert result.outputs["result"] == "regression", result.log
    assert before[:7] in result.summary, "the baseline is not a part of the change"


@pytest.mark.parametrize("depth", [0, 1])
def test_a_checkout_of_the_head_commit(project: Project, depth: int) -> None:
    """Some workflows check out the branch, which can be behind the base branch, and not the merge commit."""
    started = project.push(OPEN).sha
    project.push(CLOSED)
    event = project.pull_request(branched_from=started, files={"README.md": "Only text\n"})
    head = event.payload["pull_request"]["head"]["sha"]

    result = project.run(event, ref=head, depth=depth)

    if depth == 0:
        assert result.outputs["result"] == "no-regression", result.log
    else:
        assert result.outputs["result"] == "regression", result.log
        assert "fetch-depth: 0" in result.messages("notice"), "too little history to find where the branch started"


@pytest.mark.parametrize("depth", [0, 1, 2])
@pytest.mark.parametrize("main_of_the_fork", ["is behind ours", "has a commit of the change"])
def test_a_checkout_of_the_fork(project: Project, main_of_the_fork: str, depth: int) -> None:
    """With ``repository`` and ``ref`` for the head commit, the author decides what origin/main is."""
    older = project.push(OPEN).sha
    closed = project.push(CLOSED).sha
    worse = project.commit("refs/heads/first-part", {INVENTORY: OPEN}, start=closed)
    event = project.pull_request(
        OPEN, files={"README.md": "Text\n"}, branched_from=worse, head_repository="someone/fork"
    )
    fork = project.fork(event, main=older if main_of_the_fork == "is behind ours" else worse)

    result = project.run(event, repository=fork, ref=event.payload["pull_request"]["head"]["sha"], depth=depth)

    assert result.failed, "the change opens a gap that our main branch has closed"
    assert result.outputs["result"] == "regression", result.log
    assert closed[:7] in result.summary, "the baseline is a commit of our main branch"
    assert older[:7] not in result.summary and worse[:7] not in result.summary


def refused(result: ActionResult) -> bool:
    """The check is red, names the step to look at, and does not claim to have compared anything."""
    assert result.failed, result.log
    assert result.outputs["result"] == "not-compared"
    assert "no regression" not in (result.log + result.summary).lower()
    return "actions/checkout" in result.messages("error")


def test_a_checkout_of_the_base_commit_is_refused(project: Project) -> None:
    project.push(CLOSED)
    event = project.pull_request(OPEN)

    assert refused(project.run(event, ref=event.payload["pull_request"]["base"]["sha"]))


@pytest.mark.parametrize(("branch", "depth"), [("main", 0), ("main", 1), ("main", 2), ("develop", 0), ("develop", 2)])
def test_a_checkout_of_another_branch_is_refused(project: Project, branch: str, depth: int) -> None:
    """The branch has moved on, so it is not the base commit either.

    With ``ref: ${{ github.head_ref }}`` somebody else decides about it: actions/checkout looks for the
    name in the repository of the workflow, and a fork can call its branch like one of ours.
    """
    project.push(CLOSED)
    event = project.pull_request(OPEN, head_repository="someone/fork")
    project.push(files={"README.md": "Later\n"}, branch=branch)

    assert refused(project.run(event, ref=f"refs/heads/{branch}", depth=depth))


@pytest.mark.parametrize("depth", [0, 2])
def test_a_branch_with_newer_commits(project: Project, depth: int) -> None:
    """The run waited, or somebody started it again. The newest commit has a run of its own."""
    project.push(CLOSED)
    event = project.pull_request(OPEN)
    for text in ("Text\n", "More text\n"):
        files = {INVENTORY: CLOSED, "README.md": text}
        newer = project.commit("refs/heads/change-1", files, start=project.tip("change-1"))

    result = project.run(event, ref="refs/heads/change-1", depth=depth)

    if depth == 2:
        assert refused(result), "too little history to tell the branch from any other"
        assert "newer commit" in result.messages("error")
    else:
        assert result.outputs["result"] == "no-regression", result.log
        assert newer[:7] in result.summary, "the summary names the commit that was analyzed"
        assert newer[:7] in result.messages("notice")


@pytest.mark.parametrize("depth", [0, 1, 2])
def test_a_merge_with_a_newer_base_commit(project: Project, depth: int) -> None:
    """The checkout names the merge branch, and GitHub has merged into the newest commit of main since."""
    project.push(OPEN)
    event = project.pull_request(files={"README.md": "Text\n"})
    head = event.payload["pull_request"]["head"]["sha"]
    closed = project.push(CLOSED).sha
    project.commit(event.ref, {INVENTORY: OPEN}, start=closed, merge=head)

    result = project.run(event, ref=event.ref, depth=depth)

    assert result.failed and result.outputs["result"] == "regression", result.log
    assert closed[:7] in result.summary and head[:7] in result.summary


def test_a_commit_that_a_step_makes(project: Project) -> None:
    """For example a step that formats the files. The commit has the pull request below it."""
    project.push(CLOSED)

    def add_a_commit(workspace: Path) -> None:
        identity = ("-c", "user.name=Dev", "-c", "user.email=dev@example.org")
        git(workspace, *identity, "commit", "--quiet", "--allow-empty", "--message=Format")

    result = project.run(project.pull_request(OPEN), depth=1, prepare=add_a_commit)

    assert result.outputs["result"] == "regression", result.log


@pytest.mark.parametrize("depth", [0, 1, 2])
def test_a_merge_that_the_author_makes(project: Project, depth: int) -> None:
    """It has the shape of GitHub's merge commit, and its first parent can be any commit of the author.

    The run is for the commit before it, and the checkout names the branch, which has got the merge since.
    """
    closed = project.push(CLOSED).sha
    event = project.pull_request(OPEN)
    head = event.payload["pull_request"]["head"]["sha"]
    worse = project.commit("refs/heads/other", {INVENTORY: OPEN}, start=closed)
    project.commit("refs/heads/change-1", {"README.md": "Text\n"}, start=worse, merge=head)

    result = project.run(event, ref="refs/heads/change-1", depth=depth)

    assert refused(result)
    assert "newer commit" in result.messages("error")


@pytest.mark.parametrize("time", [-60, 60])
def test_a_branch_with_two_starts(project: Project, time: int) -> None:
    """The author merges two commits of our history, and Git names the one with the newer date as the start.

    One is a state of the main branch. The other is a commit of a branch from before the gap was closed
    that was merged later, so the main branch never looked like that. Everybody can choose the date of a commit.
    """
    older = project.push(OPEN).sha
    side = project.commit("refs/heads/side", {"README.md": "Text\n"}, start=older, time=time)
    closed = project.push(CLOSED).sha
    newest = project.commit("refs/heads/main", {"README.md": "Text\n"}, start=closed, merge=side)
    both = project.commit("refs/heads/both", {INVENTORY: OPEN}, start=closed, merge=side)
    event = project.pull_request(OPEN, branched_from=both)

    result = project.run(event, ref=event.payload["pull_request"]["head"]["sha"], depth=0)

    assert result.failed, "the change opens a gap that the main branch does not have"
    assert result.outputs["result"] == "regression", result.log
    assert newest[:7] in result.summary and side[:7] not in result.summary
    assert "more than one" in result.messages("notice")


@pytest.mark.parametrize("depth", [0, 1])
def test_a_checkout_of_the_head_commit_without_a_token(project: Project, depth: int) -> None:
    """In a private repository. Only the event names a base commit then, and that one can be too old."""
    older = project.push(OPEN).sha
    project.push(CLOSED)
    event = project.pull_request(OPEN, named_base=older)
    head = event.payload["pull_request"]["head"]["sha"]

    result = project.run(event, ref=head, depth=depth, origin_reachable=False)

    assert refused(result)
    assert "Process completed with exit code 5" in result.log
    assert not project.run(event, ref=head, depth=depth, origin_reachable=False, fail_on_regression="false").failed


def test_pull_request_target_is_refused(project: Project) -> None:
    project.push(CLOSED)
    event = project.pull_request(OPEN)
    base = event.payload["pull_request"]["base"]["sha"]

    result = project.run(Event("pull_request_target", "refs/heads/main", base, event.payload, "main"))

    assert result.failed
    assert "pull_request_target" in result.messages("error")
    assert [step.outcome for step in result.steps].count("failure") == 1


@pytest.mark.parametrize(
    ("name", "source"),
    [("pull_request_review", "example/controls"), ("pull_request_review_comment", "someone/fork")],
)
def test_a_run_for_a_review(project: Project, name: str, source: str) -> None:
    """GitHub starts it with the merge commit of the pull request, and leaves two variables empty."""
    project.push(CLOSED)
    event = replace(project.pull_request(OPEN, head_repository=source), name=name, base_ref="", head_ref="")

    result = project.run(event, token_writes=source == "example/controls")

    assert result.failed, result.log
    assert result.outputs["result"] == "regression"
    assert len(project.service.comments) == (source == "example/controls")
    assert ("fork" in result.messages("notice")) == (source == "someone/fork")


@pytest.mark.parametrize("checkout", ["the commit of the run", "the head commit"])
def test_a_review_of_a_pull_request_with_a_conflict(project: Project, checkout: str) -> None:
    """GitHub cannot merge the newest commit then, and names the last merge commit that it could make."""
    project.push(CLOSED)
    event = project.pull_request(files={"README.md": "Text\n"})
    newest = project.commit("refs/heads/change-1", {INVENTORY: OPEN}, start=project.tip("change-1"))
    details = event.payload["pull_request"]
    payload = {"pull_request": {**details, "head": {**details["head"], "sha": newest}}}

    ref = newest if checkout == "the head commit" else ""
    result = project.run(replace(event, name="pull_request_review", payload=payload), ref=ref)

    assert result.failed, "nothing names the start of the newest commit, and the usual workspace does not hold it"
    assert result.outputs["result"] == "not-compared", result.log
    assert "conflict" in result.messages("error")


def test_a_merge_queue(project: Project) -> None:
    before = project.push(CLOSED)
    first = project.commit("refs/heads/gh-readonly-queue/main/pr-1", {INVENTORY: OPEN}, start=before.sha)
    second = project.commit("refs/heads/gh-readonly-queue/main/pr-2", {"README.md": "Only text\n"}, start=first)
    payload = {"merge_group": {"base_sha": before.sha, "base_ref": "refs/heads/main", "head_sha": second}}
    event = Event("merge_group", "refs/heads/gh-readonly-queue/main/pr-2", second, payload)

    result = project.run(event)

    assert result.failed, result.log
    assert result.outputs["result"] == "regression", "the group is judged as a whole"
    assert project.service.comments == {}

    project.push(files={"LICENSE": "Text\n"})
    assert refused(project.run(event, ref="refs/heads/main"))


# ── an inventory that the base commit does not have ──────────────────────────


def test_an_inventory_that_the_change_adds(project: Project) -> None:
    """The one case that passes without a comparison."""
    project.push(files={"AUTHORS": Link("old.md"), "old.md": "Text about something else\n"})
    event = project.pull_request(OPEN, files={"old.md": None})

    result = project.run(event)

    assert not result.failed, result.log
    assert result.outputs["result"] == "not-compared"
    assert INVENTORY in result.messages("warning")
    assert "no regression" not in (result.summary + result.log).lower()


@pytest.mark.parametrize(
    "left",
    [None, Link("../grc/our controls.yaml"), "# Moved to grc/our controls.yaml\n", '{"controls": []}'],
    ids=["nothing", "a link", "a note", "an empty list"],
)
@pytest.mark.parametrize("after", [OPEN, CLOSED], ids=["worse", "the same"])
def test_an_inventory_that_the_change_moves(project: Project, after: str, left: File) -> None:
    """Git knows the old path, although the input names only the new one, and even if something stays there."""
    old, new = "controls/ours.yaml", "grc/our controls.yaml"
    base = project.push(files={old: CLOSED}).sha
    event = project.pull_request(files={old: left, new: after})

    result = project.run(event, inventory=new)

    assert result.outputs["result"] == ("regression" if after == OPEN else "no-regression"), result.log
    assert result.failed == (after == OPEN)
    assert old in result.summary and base[:7] in result.summary
    assert old in result.messages("warning"), "Git can only guess, so somebody has to look"


@pytest.mark.parametrize(
    "left", [None, Link("../grc/payroll.yaml"), "# Moved to grc\n"], ids=["nothing", "a link", "a note"]
)
def test_a_move_while_a_similar_inventory_goes(project: Project, left: File) -> None:
    """The one of the other system has the gap already, so it is more like the moved file than the right one."""
    ours, other, new = "controls/payroll.yaml", "controls/website.yaml", "grc/payroll.yaml"
    project.push(files={ours: inventory(organization="Payroll"), other: inventory(GAP, organization="Website")})
    event = project.pull_request(files={ours: left, other: None, new: inventory(GAP, organization="Payroll")})

    result = project.run(event, inventory=new)

    assert result.failed and result.outputs["result"] == "regression", result.log
    assert ours in result.summary and other not in result.summary


@pytest.mark.parametrize("place", ["{}/{}.yaml", "{}/{}/controls.yaml"], ids=["in one folder", "in two folders"])
def test_two_inventories_that_move_and_swap_their_states(project: Project, place: str) -> None:
    def files(folder: str, payroll: dict[str, str], website: dict[str, str]) -> dict[str, File]:
        return {
            place.format(folder, "payroll"): inventory(payroll, organization="Payroll"),
            place.format(folder, "website"): inventory(website, organization="Website"),
        }

    before = files("systems", {}, GAP)
    project.push(files=before)
    event = project.pull_request(files={**dict.fromkeys(before), **files("grc", GAP, {})})

    result = project.run(event, inventory=place.format("grc", "payroll"))

    assert result.failed and result.outputs["result"] == "regression", result.log
    assert place.format("systems", "payroll") in result.summary


@pytest.mark.parametrize("left", [None, Link("../README.md"), "# Moved to grc\n"], ids=["nothing", "a link", "a note"])
@pytest.mark.parametrize(
    ("old", "new"),
    [
        (("controls/payroll.yaml", "controls/website.yaml"), ("grc/pay.yaml", "grc/web.yaml")),
        (("payroll/ours.yaml", "website/ours.yaml"), ("systems/pay/ours.yaml", "systems/web/ours.yaml")),
        (("payroll/ours.yaml", "website/ours.yaml"), ("prod-payroll/ours.yaml", "prod-website/ours.yaml")),
    ],
    ids=["new names", "new folders", "a prefix"],
)
def test_two_inventories_that_get_a_new_path(
    project: Project, old: tuple[str, str], new: tuple[str, str], left: File
) -> None:
    """The other system has the gap already. Only its own new file shows that it has not become ours."""
    website = inventory(GAP, organization="Website")
    project.push(files={old[0]: inventory(organization="Payroll"), old[1]: website})
    files = {**dict.fromkeys(old, left), new[0]: inventory(GAP, organization="Payroll"), new[1]: website}

    result = project.run(project.pull_request(files=files), inventory=new[0])

    assert result.failed and result.outputs["result"] == "regression", result.log
    assert old[0] in result.summary and old[1] not in result.summary


def test_a_folder_in_the_place_of_a_file(project: Project) -> None:
    """Asked about the old file, Git also names what is in the folder. The two systems have little in common."""
    payroll, website = "Payroll " * 100, "Website " * 100
    ours, other, new = "controls/payroll.yaml", "controls/website.yaml", "grc/pay.yaml"
    before = {ours: inventory(organization=payroll), other: inventory(GAP, organization=website)}
    project.push(files={**before, "archive": "Nothing here yet\n"})
    after: dict[str, File] = {"archive/website.yaml": before[other], new: inventory(GAP, organization=payroll)}
    event = project.pull_request(files={**dict.fromkeys(before), "archive": None, **after})

    result = project.run(event, inventory=new)

    assert result.failed and result.outputs["result"] == "regression", result.log
    assert ours in result.summary and other not in result.summary


def test_a_move_that_puts_the_old_file_into_an_archive(project: Project) -> None:
    """Git would rather call the exact copy the moved file."""
    project.push(files={"controls/2025.yaml": CLOSED})
    files = {"controls/2025.yaml": None, "archive/2025.yaml": CLOSED, "controls/2026.yaml": OPEN}

    result = project.run(project.pull_request(files=files), inventory="controls/2026.yaml")

    assert result.failed and result.outputs["result"] == "regression", result.log
    assert "controls/2025.yaml" in result.summary


def test_a_moved_inventory_that_git_does_not_recognize(project: Project) -> None:
    """The change writes most of it anew, so the action takes it for a new one."""
    old, new = "controls/ours.yaml", "grc/ours.yaml"
    project.push(files={old: CLOSED})
    event = project.pull_request(files={old: None, new: json.dumps(json.loads(OPEN), indent=8)})

    alone = project.run(event, inventory=new)
    assert alone.outputs["result"] == "not-compared", alone.log
    assert f"adds {new}" in alone.messages("warning")

    plant(project, event, new)
    result = project.run(event, inventory=new)
    assert "recorded" in result.summary
    assert f"adds {new}" in result.messages("warning"), "a planted report must not take the warning away"


@pytest.mark.parametrize("first", [None, inventory(organization="Example Organization")], ids=["unchanged", "edited"])
def test_a_second_inventory_that_starts_as_a_copy(project: Project, first: str | None) -> None:
    """The first one stays in its place, so nothing has been moved."""
    project.push(CLOSED)

    result = project.run(project.pull_request(first, files={"grc/second.yaml": OPEN}), inventory="grc/second.yaml")

    assert not result.failed, result.log
    assert result.outputs["result"] == "not-compared"
    assert "adds grc/second.yaml" in result.messages("warning")


def test_a_folder_that_was_a_link(project: Project) -> None:
    """Git has the file under another name in the base commit, so the change does not add it."""
    path = f"grc/{INVENTORY}"
    project.push(files={f"compliance/{INVENTORY}": CLOSED, "grc": Link("compliance")})
    event = project.pull_request(files={"grc": None, path: OPEN})
    plant(project, event, path)

    result = project.run(event, inventory=path)

    assert result.failed and result.outputs["result"] == "regression", result.log
    assert f"compliance/{INVENTORY}" in result.summary and "recorded" not in result.summary


def test_a_folder_that_was_a_submodule(project: Project) -> None:
    shared = project.commit("refs/heads/shared", {INVENTORY: CLOSED})
    project.push(files={"shared": Submodule(shared)})
    event = project.pull_request(files={"shared": None, f"shared/{INVENTORY}": OPEN})

    result = project.run(event, inventory=f"shared/{INVENTORY}")

    assert result.failed, "the inventory is not new, and nothing was compared"
    assert result.outputs["result"] == "not-compared", result.log


def test_a_committed_inventory_that_a_step_wrote_before(project: Project) -> None:
    """The base branch has reports of the inventory, although none of its commits has the file."""

    def generate(workspace: Path) -> None:
        (workspace / INVENTORY).write_text(CLOSED, encoding="utf-8")

    project.run(project.push(files={"README.md": "A step writes the inventory\n"}), prepare=generate)

    result = project.run(project.pull_request(OPEN))

    assert result.failed, "a report was recorded for exactly the commit that the pull request starts from"
    assert result.outputs["result"] == "regression", result.log
    assert "Process completed with exit code 3" in result.log
    assert f"adds {INVENTORY}" in result.messages("warning")


def test_a_base_commit_with_a_broken_inventory(project: Project) -> None:
    project.push("not an inventory")

    result = project.run(project.pull_request(OPEN))

    assert result.failed, result.log
    assert result.outputs["result"] == "not-compared"
    assert "fail-on-regression" in result.messages("error")


# ── a recorded report instead ────────────────────────────────────────────────


def test_no_record_and_no_way_to_the_base_commit(project: Project) -> None:
    project.push(CLOSED)
    event = project.pull_request(CLOSED)

    result = project.run(event, depth=1, origin_reachable=False)

    assert result.failed, "a gate that could not compare must not be green"
    assert result.outputs["result"] == "not-compared"
    assert result.outputs["baseline-path"] == ""
    assert "fetch-depth: 2" in result.messages("error")
    assert "fetch-depth: 0" in result.messages("error"), "a group of a merge queue can be longer"
    assert "Process completed with exit code 5" in result.log
    assert "no regression" not in (result.log + result.summary).lower()

    open_gate = project.run(event, depth=1, origin_reachable=False, fail_on_regression="false")
    assert not open_gate.failed, open_gate.log
    assert "fetch-depth: 2" in open_gate.messages("warning")


def test_a_checkout_without_the_files_of_the_base_commit(project: Project) -> None:
    """With ``filter`` or ``sparse-checkout``, Git fetches a file when something asks for it.

    A private repository refuses that once ``persist-credentials: false`` has removed the token.
    """
    project.push(CLOSED)
    event = project.pull_request(OPEN)

    assert project.run(event, partial=True).outputs["result"] == "regression"

    result = project.run(event, partial=True, origin_reachable=False)

    assert result.failed, "the pull request changes the inventory and does not add it"
    assert result.outputs["result"] == "not-compared"
    assert "persist-credentials" in result.messages("error")


def test_the_record_of_the_base_commit(project: Project) -> None:
    base = project.push(OPEN, branch="release/1")
    project.run(base)
    project.run(project.push(CLOSED))
    event = project.pull_request(OPEN, base="release/1")

    result = project.run(event, depth=1, origin_reachable=False)

    assert not result.failed, result.log
    assert result.outputs["result"] == "no-regression", "the record of another branch does not count"
    assert result.messages("notice") == "", "it says the same as an analysis of the base commit"
    assert "fetch-depth: 2" in result.messages("warning"), "but only the commit cannot be faked"

    [record, other] = project.service.cache
    project.service.cache[:] = [replace(record, content=b"{}"), other]
    unreadable = project.run(event, depth=1, origin_reachable=False)
    assert unreadable.failed
    assert unreadable.outputs["result"] == "not-compared"
    assert record.key in unreadable.messages("warning")


def test_the_newest_record_when_the_base_commit_has_none(project: Project) -> None:
    project.run(project.push(CLOSED))
    recorded = project.push(OPEN)
    project.run(recorded)
    project.push(files={"README.md": "Only text\n"})

    result = project.run(project.pull_request(OPEN), depth=1, origin_reachable=False)

    assert not result.failed, result.log
    assert result.outputs["result"] == "no-regression"
    assert recorded.sha[:7] in result.messages("notice"), "the run says which commit it compared with"


def test_a_job_without_a_usable_git(project: Project) -> None:
    """The image of a job container can lack Git, or have one that refuses the checkout of another user.

    Nothing shows then which commit the workspace holds, so a recorded report does not help.
    """

    def spoil(workspace: Path) -> None:
        (workspace / ".git").rename(workspace / "moved")
        (workspace / ".git").mkdir()

    push = project.push(CLOSED)
    event = project.pull_request(OPEN)

    alone = project.run(event, prepare=spoil)
    assert alone.failed
    assert alone.outputs["result"] == "not-compared", alone.log
    assert "Git 2.38" in alone.messages("error")

    assert not project.run(push, prepare=spoil).failed
    assert len(project.service.cache) == 1
    recorded = project.run(event, prepare=spoil, ref="refs/heads/main")
    assert recorded.failed, "the workspace holds the main branch, and the action cannot see that"
    assert recorded.outputs["result"] == "not-compared", recorded.log
    assert "Git 2.38" in recorded.messages("error")


def test_an_inventory_that_a_step_generates(project: Project) -> None:
    """No commit has it, so only a recorded report counts."""

    def job(event: Event, text: str, ref: str = "", **inputs: str) -> ActionResult:
        def generate(workspace: Path) -> None:
            (workspace / "generated.json").write_text(text, encoding="utf-8")

        return project.run(event, ref=ref, prepare=generate, **{"inventory": "generated.json", **inputs})

    project.push(files={"README.md": "The inventory comes from another system\n"})
    event = project.pull_request(files={"README.md": "Text\n"})
    alone = job(event, OPEN)
    assert alone.failed
    assert "workflow_dispatch" in alone.messages("error")

    assert not job(Event("workflow_dispatch", "refs/heads/main", project.tip("main")), CLOSED).failed
    assert job(event, OPEN).outputs["result"] == "regression"
    assert refused(job(event, CLOSED, ref="refs/heads/main")), "the step has run in a checkout of the main branch"

    # The pull request that updates the action has a record of the release before it, and nothing else.
    other = job(event, CLOSED, wheel_dir=str(project.toolbox.folder / OLD))
    assert other.outputs["result"] == "no-regression", other.log
    assert f"Evidentia {NEW}" in other.messages("notice")


def test_a_record_of_a_runner_with_another_work_folder(project: Project) -> None:
    """GitHub finds a cache entry only under the path that it was stored with."""

    def left_behind(event: Event, text: str) -> tuple[ActionResult, list[str]]:
        def generate(workspace: Path) -> None:
            (workspace / "generated.json").write_text(text, encoding="utf-8")

        result = project.run(event, prepare=generate, inventory="generated.json")
        assert project.job
        return result, git(project.job.workspace, "status", "--porcelain").splitlines()

    known = ["?? .evidentia-out/", "?? generated.json"]
    recorded, files = left_behind(project.push(files={"README.md": "Text\n"}), CLOSED)
    assert not recorded.failed, recorded.log
    assert files == known, "the copy for the cache is gone"

    project.move_to_another_runner()
    result, files = left_behind(project.pull_request(files={"README.md": "More text\n"}), OPEN)

    assert result.outputs["result"] == "regression", result.log
    assert result.messages("notice") == "", "it is the report of the commit that the pull request starts from"
    assert result.messages("warning") == "", "no commit has the inventory, so there is nothing better"
    assert files == known


def test_a_file_in_the_place_of_the_record(project: Project) -> None:
    """Everybody can work out its name, and a link there must not lead the action to another file."""
    project.run(project.push(CLOSED, files={"README.md": "Text\n"}))
    [record] = project.service.cache

    result = project.run(project.push(OPEN, files={record.path: Link("README.md")}))

    assert not result.failed, result.log
    assert project.job
    assert (project.job.workspace / "README.md").read_text(encoding="utf-8") == "Text\n"
    assert b"CE.5" in project.service.cache[1].content


def test_an_inventory_in_a_submodule(project: Project) -> None:
    """The change can move the submodule to another commit. This repository has the reports, and not the file."""
    first = project.commit("refs/heads/shared", {INVENTORY: CLOSED})
    commits = [first, project.commit("refs/heads/shared", {INVENTORY: OPEN}, start=first)]

    def job(event: Event, commit: str) -> ActionResult:
        prepare = partial(fetch_the_submodule, commit=commit)
        return project.run(event, prepare=prepare, inventory=f"shared/{INVENTORY}")

    base = project.push(files={"shared": Submodule(commits[0])})
    event = project.pull_request(files={"shared": Submodule(commits[1])})
    assert job(event, commits[1]).outputs["result"] == "not-compared"

    job(base, commits[0])
    result = job(event, commits[1])

    assert result.outputs["result"] == "regression", result.log
    assert result.messages("notice") == "", "it is the report of the commit that the pull request starts from"

    plant(project, event, f"shared/{INVENTORY}")
    planted = job(event, commits[1])
    assert "can fake" in planted.messages("warning"), "a green check must not hide where the baseline comes from"


def test_an_inventory_in_a_second_checkout(project: Project) -> None:
    """A step has checked out the main branch as well, and the input names the file there."""
    project.push(CLOSED)
    event = project.pull_request(OPEN)
    project.run(project.push(files={"README.md": "Later\n"}), inventory=INVENTORY)

    def check_out_main(workspace: Path) -> None:
        git(workspace, "clone", "--quiet", "--branch=main", project.origin.as_uri(), "main")

    assert refused(project.run(event, prepare=check_out_main, inventory=f"main/{INVENTORY}"))


def test_a_committed_inventory_that_a_step_fills_in(project: Project) -> None:
    """The file in the base commit is the template, and comparing with it would hide a regression."""
    template = inventory(dict.fromkeys(("CE.1", "CE.2", "CE.3"), "not_implemented"))
    push = project.push(template)

    def fill_in(workspace: Path, text: str = OPEN) -> None:
        (workspace / INVENTORY).write_text(text, encoding="utf-8")

    event = project.pull_request(files={"README.md": "Text\n"})
    result = project.run(event, prepare=fill_in)

    assert result.failed, result.log
    assert result.outputs["result"] == "not-compared"

    project.run(push, prepare=partial(fill_in, text=CLOSED))
    recorded = project.run(event, prepare=fill_in)
    assert recorded.outputs["result"] == "regression", recorded.log
    assert "a step of the job" in recorded.messages("warning"), "a commit has an inventory, and it was not used"


@pytest.mark.usefixtures("links")
@pytest.mark.parametrize("folder", ["a link to a generated folder", "a submodule that ignores the file"])
def test_a_template_whose_folder_the_change_replaces(project: Project, folder: str) -> None:
    """The link or the submodule is as committed, but no commit has the file that the step writes there.

    So nothing shows that the file in the base commit is an older state of it. Here that one is a
    template with every gap open, and a comparison with it would hide each new one.
    """
    path, shared = f"shared/{INVENTORY}", project.commit("refs/heads/shared", {".gitignore": "*.yaml\n"})
    template = inventory(dict.fromkeys(("CE.1", "CE.2", "CE.3", "CE.4", "CE.5"), "not_implemented"))

    def fill_in(workspace: Path, text: str = OPEN) -> None:
        if (workspace / "shared").is_symlink():
            (workspace / "build").mkdir()
        elif not (workspace / path).exists():
            fetch_the_submodule(workspace, shared)
        (workspace / path).write_text(text, encoding="utf-8")

    push = project.push(files={path: template, ".gitignore": "build\n"})
    entry = Link("build") if folder == "a link to a generated folder" else Submodule(shared)
    event = project.pull_request(files={path: None, "shared": entry})
    alone = project.run(event, inventory=path, prepare=fill_in)
    assert alone.failed and alone.outputs["result"] == "not-compared", alone.log

    project.run(push, inventory=path, prepare=partial(fill_in, text=CLOSED))
    recorded = project.run(event, inventory=path, prepare=fill_in)
    assert recorded.failed and recorded.outputs["result"] == "regression", recorded.log
    assert "can fake" in recorded.messages("warning")

    plant(project, event, path)
    planted = project.run(event, inventory=path, prepare=fill_in)
    assert "recorded" in planted.summary
    assert "can fake" in planted.messages("warning"), "a green check must not hide where the baseline comes from"


@pytest.mark.parametrize("reachable", [True, False], ids=["with the base commit", "without the base commit"])
def test_a_committed_inventory_that_a_step_writes_from_now_on(project: Project, reachable: bool) -> None:
    """The base commit has the file, and nothing shows whether a step has written another one there too."""
    job = partial(project.run, depth=2 if reachable else 1, origin_reachable=reachable)

    def generate(workspace: Path) -> None:
        (workspace / INVENTORY).write_text(OPEN, encoding="utf-8")

    project.push(CLOSED)
    event = project.pull_request(files={INVENTORY: None})
    assert job(event, prepare=generate).failed

    plant(project, event)
    result = job(event, prepare=generate)

    assert "recorded" in result.summary
    assert "can fake" in result.messages("warning"), "a green check must not hide where the baseline comes from"
