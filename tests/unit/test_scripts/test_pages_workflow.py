"""pages.yml publishes the documentation of ``main`` only.

A release tag builds the site as a check. If a tag could publish it, the patch of an older version
line would put the older pages on the site.
"""

from __future__ import annotations

from ._workflow_step import workflow


def test_only_main_publishes_the_site() -> None:
    pages = workflow("pages.yml")
    assert pages["permissions"] == {"contents": "read"}
    publishing = [
        name
        for name, job in pages["jobs"].items()
        if "permissions" in job or any("deploy-pages" in step.get("uses", "") for step in job["steps"])
    ]
    assert publishing == ["deploy"]
    assert pages["jobs"]["deploy"]["if"] == "${{ github.ref == 'refs/heads/main' }}"
