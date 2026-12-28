"""Every output that a release workflow reads is one that a job or a step sets.

GitHub reads an output that nobody sets as an empty string and carries on. The tests that run a step
fill in these values by hand, so they pass even when a value gets lost on its way to the step.
"""

from __future__ import annotations

import json
import re

import pytest

from ._workflow_step import workflow

WORKFLOWS = [
    "release.yml",
    "post-publish-smoke.yml",
    "post-publish-rescan.yml",
    "verify-recipes.yml",
    "container-build.yml",
]

WRITTEN = re.compile(r'^ *echo "([\w-]+)=.*" >> "\$GITHUB_OUTPUT"$', re.MULTILINE)


def read_from(owner: str, source: object) -> set[tuple[str, str]]:
    """The outputs that ``source`` reads, each with its owner: a job for "needs", a step for "steps"."""
    return set(re.findall(rf"\b{owner}\.([\w-]+)\.outputs\.([\w-]+)", json.dumps(source)))


@pytest.mark.parametrize("name", WORKFLOWS)
def test_the_jobs_declare_what_other_jobs_read(name: str) -> None:
    jobs = workflow(name)["jobs"]
    declared = {(owner, output) for owner, job in jobs.items() for output in job.get("outputs") or ()}
    assert read_from("needs", jobs) == declared
    for job in jobs.values():
        # A job sees only the outputs of the jobs in its own `needs`, not of those before them.
        assert all(owner in job["needs"] for owner, _ in read_from("needs", job))


@pytest.mark.parametrize("name", WORKFLOWS)
def test_the_steps_write_what_their_job_reads(name: str) -> None:
    jobs = workflow(name)["jobs"]
    assert read_from("steps", jobs)
    for job in jobs.values():
        steps = {step["id"]: step for step in job["steps"] if "id" in step}
        # The outputs of an action are set in its own repository, so only our scripts are looked at.
        lost = [
            f"{owner}.{output}"
            for owner, output in read_from("steps", job)
            if "uses" not in steps[owner] and output not in WRITTEN.findall(steps[owner]["run"])
        ]
        assert lost == []
        # Nor does GitHub complain about an output of a step that comes later.
        for position, step in enumerate(job["steps"]):
            before = {earlier["id"] for earlier in job["steps"][:position] if "id" in earlier}
            assert {owner for owner, _ in read_from("steps", step)} <= before, step["name"]
