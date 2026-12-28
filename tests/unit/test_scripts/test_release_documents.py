"""What the release checklist and the rollback runbook say about a published release."""

from __future__ import annotations

import re

from ._workflow_step import ROOT, find_step, workflow

CHECKLIST = (ROOT / "docs/release-checklist.md").read_text(encoding="utf-8")
RUNBOOK = (ROOT / "docs/runbooks/release-rollback.md").read_text(encoding="utf-8")
SMOKE_JOB = "Candidate is not the current release"


def section(page: str, heading: str) -> str:
    """The text from ``heading`` to the next heading of the same or a higher level."""
    below = page.partition(f"\n{heading}")[2]
    assert below, f"no heading {heading!r}"
    return re.split(rf"\n#{{2,{heading.index(' ')}}} ", below)[0]


def test_the_checks_of_a_candidate_stand_in_one_list() -> None:
    publish, checks = section(CHECKLIST, "## Step 2.B"), section(CHECKLIST, "### Step 9.7")
    assert SMOKE_JOB in {job["name"] for job in workflow("post-publish-smoke.yml")["jobs"].values()}
    assert f"**{SMOKE_JOB}**" in checks

    assert "(#step-97---release-candidates-in-the-workflows)" in publish
    # The smoke job runs for a candidate only. The patch of an older version keeps its check by hand.
    candidate, _, older = publish.partition("\nAfter 1.0, an older minor version")
    assert "`latest`" in older
    items = re.findall(r"^- \[ \] .*(?:\n {6}.*)*", candidate, re.M)
    assert len(items) > 5
    repeated = [item for item in items if re.search(r"pre-release|`latest`|`pip install", item)]
    assert not repeated, f"the smoke workflow checks this already: {repeated}"


def test_the_file_that_shows_a_moved_dependency_has_its_name_in_both_steps() -> None:
    asset = "evidentia-container-requirements.txt"
    assert asset in find_step("release.yml", "publish-container", "Create the GitHub pre-release")["run"]
    for heading in ("## Step 2.B", "### Step 9.7"):
        assert asset in section(CHECKLIST, heading), heading


def test_the_notes_of_a_published_release_are_not_called_locked() -> None:
    """GitHub locks the tag and the assets of an immutable Release, and nothing else."""
    assert not re.search(r"can't be\s+edited|bars editing|Try to edit the published Release", RUNBOOK)
    assert "gh release edit" in section(RUNBOOK, "## 8.")

    locked = re.compile(r"immutable\*?\s+(?:GitHub\s+)?(?:release\s+bod|surface)", re.IGNORECASE)
    pages = [page for page in (ROOT / "docs").rglob("*.md") if locked.search(page.read_text(encoding="utf-8"))]
    assert not pages, f"{len(pages)} pages call the notes immutable: {pages[:3]}"
