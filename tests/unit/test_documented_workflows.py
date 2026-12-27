"""YAML that the documentation hands out for copying."""

from __future__ import annotations

import re
from pathlib import Path

import pytest
import yaml
from evidentia_api.auth_middleware import TOKEN_FILE_ENV, UNAUTHENTICATED_PATHS

ROOT = Path(__file__).resolve().parents[2]
GUIDE = ROOT / "docs" / "github-action"
INSTALLATION = ROOT / "docs" / "wiki" / "1-getting-started" / "installation.md"


@pytest.mark.parametrize("source", ["README.md", "workflow-example.yml"])
def test_a_pull_request_looks_for_the_baseline_that_a_push_stores(source: str) -> None:
    text = (GUIDE / source).read_text(encoding="utf-8")
    if source.endswith(".md"):
        blocks = re.findall(r"^```yaml\n(.*?)^```", text, re.M | re.S)
        text = next(block for block in blocks if block.startswith("name:"))
    steps = yaml.safe_load(text)["jobs"]["compliance"]["steps"]
    cache = next(step for step in steps if step.get("id") == "baseline")
    # On a push base_ref is empty, and the branch is in ref_name.
    assert cache["with"]["key"] == "evidentia-baseline-${{ github.base_ref || github.ref_name }}"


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
