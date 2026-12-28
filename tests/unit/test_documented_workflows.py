"""YAML that the documentation hands out for copying."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

import pytest
import yaml
from evidentia_api.auth_middleware import TOKEN_FILE_ENV, UNAUTHENTICATED_PATHS

ROOT = Path(__file__).resolve().parents[2]
ACTION = "polycentric-labs/evidentia/.github/actions/gap-analysis"
PAGES = [
    ".github/actions/gap-analysis/README.md",
    "docs/github-action/README.md",
    "docs/github-action/workflow-example.yml",
    "docs/sigstore-quickstart.md",
]
INSTALLATION = ROOT / "docs" / "wiki" / "1-getting-started" / "installation.md"


def yaml_of(page: str) -> list[Any]:
    """Every YAML example of a page. A file with a workflow is one example."""
    text = (ROOT / page).read_text(encoding="utf-8")
    blocks = re.findall(r"^```yaml\n(.*?)^```", text, re.M | re.S) if page.endswith(".md") else [text]
    return [yaml.safe_load(block) for block in blocks]


def uses_of_the_action(example: Any) -> list[dict[str, Any]]:
    """The steps that use the action, however deep they are in an example."""
    if isinstance(example, dict):
        here = [example] if str(example.get("uses", "")).startswith(f"{ACTION}@") else []
        return here + [step for value in example.values() for step in uses_of_the_action(value)]
    return [step for item in example for step in uses_of_the_action(item)] if isinstance(example, list) else []


def definition_of_the_action() -> dict[str, Any]:
    return yaml.safe_load((ROOT / ".github/actions/gap-analysis/action.yml").read_text(encoding="utf-8"))


@pytest.mark.parametrize("page", PAGES)
def test_every_example_names_a_release_of_the_action_and_its_inputs(page: str) -> None:
    references = re.findall(rf"{ACTION}@(.*)", (ROOT / page).read_text(encoding="utf-8"))
    assert references, "the page has no example"
    for reference in references:
        # There is no floating tag, and up to v0.13.3 the action could not run.
        found = re.fullmatch(r"(?:<commit SHA>  # )?v(\d+)\.(\d+)\.(\d+)", reference.strip())
        assert found, reference
        assert tuple(map(int, found.groups())) >= (0, 14, 0), reference

    inputs = definition_of_the_action()["inputs"]
    required = {name for name, definition in inputs.items() if definition["required"]}
    for step in uses_of_the_action(yaml_of(page)):
        given = step["with"]
        assert required <= set(given) <= set(inputs) - {"wheel-dir"}, given
        if "emit-sigstore-bundle" in given:
            assert given["emit-oscal-ar"] == "true", "there is nothing to sign without the document"


def test_a_complete_workflow_judges_a_pull_request_and_records_a_push() -> None:
    examples = [example for page in PAGES for example in yaml_of(page) if "jobs" in example]
    workflows = [example for example in examples if uses_of_the_action(example)]
    assert len(workflows) == 3, "the reference, the guide and its example file"
    assert workflows[0] == workflows[1] == workflows[2]

    events = workflows[0][True]  # YAML reads the key "on" as a truth value.
    assert events == {"pull_request": {"branches": ["main"]}, "push": {"branches": ["main"]}}
    assert workflows[0]["permissions"] == {"contents": "read", "pull-requests": "write"}
    [job] = workflows[0]["jobs"].values()
    [checkout, action] = job["steps"]
    # One step for both events, so a push records what a pull request looks for.
    assert set(action) == {"uses", "with"}
    assert checkout["uses"].startswith("actions/checkout@")
    assert checkout["with"] == {"fetch-depth": 2}, "the commit that the pull request starts from"


def test_the_reference_lists_the_inputs_and_outputs_of_the_action() -> None:
    page = (ROOT / PAGES[0]).read_text(encoding="utf-8")

    def rows(section: str) -> dict[str, list[str]]:
        table = page.split(f"\n## {section}\n")[1].split("\n## ")[0]
        cells = [[cell.strip() for cell in line.split("|")[1:-1]] for line in table.splitlines() if "| `" in line]
        return {name.strip("`"): rest for name, *rest in cells}

    action = definition_of_the_action()
    assert list(rows("Outputs")) == list(action["outputs"])
    inputs = rows("Inputs")
    assert list(inputs) == list(action["inputs"])
    for name, definition in action["inputs"].items():
        required, default, _ = inputs[name]
        assert required == ("yes" if definition["required"] else "no"), name
        if definition.get("default"):
            assert default == f"`{definition['default']}`", name


def test_the_kubernetes_manifest_mounts_a_token_that_the_server_accepts() -> None:
    blocks = re.findall(r"^```yaml\n(.*?)^```", INSTALLATION.read_text(encoding="utf-8"), re.M | re.S)
    manifest = next((yaml.safe_load(block) for block in blocks if "kind: Deployment" in block), None)
    assert manifest is not None, "the page has no Deployment"
    pod = manifest["spec"]["template"]["spec"]
    container = pod["containers"][0]
    mount = container["volumeMounts"][0]
    secret = next(volume["secret"] for volume in pod["volumes"] if volume["name"] == mount["name"])

    # The files of a Secret volume are symbolic links, and the server does not start on one. A subPath mount is a file.
    assert mount["subPath"] == "token"
    assert {"name": TOKEN_FILE_ENV, "value": mount["mountPath"]} in container["env"]
    # The file belongs to root, so the image's user reads it through the group.
    user = int(re.findall(r"^USER (\d+)$", (ROOT / "Dockerfile").read_text(encoding="utf-8"), re.M)[-1])
    assert pod["securityContext"]["runAsUser"] == pod["securityContext"]["fsGroup"] == user
    assert secret["defaultMode"] == 0o440
    assert container["readinessProbe"]["httpGet"]["path"] in UNAUTHENTICATED_PATHS
