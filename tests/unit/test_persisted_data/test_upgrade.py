"""The upgrade: the commands of the current release run on what an older one left behind."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from evidentia.cli.main import app
from typer.testing import CliRunner

from ._pack import INVENTORY, STORES, copy_store, expected, files

# The list command of each store that has one.
LISTS = {
    "poam_store": ["poam", "list", "--all"],
    "vendor_store": ["tprm", "vendor", "list"],
    "model_store": ["model-risk", "model", "list"],
    "challenge_store": ["governance", "challenge", "list"],
    "workflow_store": ["governance", "workflow", "list"],
    "metric_store": ["governance", "metrics", "list"],
    "retention_store": ["retention", "list"],
    "ai_registry": ["ai-gov", "list"],
    "ai_acquisition": ["ai-gov", "acquisition", "list"],
}


def _run(arguments: list[str]) -> str:
    result = CliRunner().invoke(app, arguments)
    assert result.exit_code == 0, f"{arguments}: {result.output}"
    return result.stdout


@pytest.fixture(params=INVENTORY["releases"])
def installation(request: pytest.FixtureRequest, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> tuple[str, Path]:
    """The stores of one release, found the way the release found them."""
    version = request.param
    for store in [*LISTS, "evidence_store", "conmon_state", "conmon_alert_dedup"]:
        data = copy_store(version, store, tmp_path)
        for name in STORES[store]["environment"]:
            if name.endswith("_DIR"):
                monkeypatch.setenv(name, str(data))
    return version, tmp_path


def test_every_record_is_listed_after_an_upgrade(installation: tuple[str, Path]) -> None:
    version, root = installation
    before = files(root)

    for store, command in LISTS.items():
        recorded = expected(version, store)
        records = recorded["single_tenant"] if store == "poam_store" else recorded
        listed = _run([*command, "--json"])
        assert records, store
        assert [record for record in records if record not in listed] == [], store

    for lineage, versions in expected(version, "evidence_store")["single_tenant"].items():
        history = json.loads(_run(["evidence", "history", lineage, "--json"]))
        assert [row["artifact_id"] for row in history] == [artifact["id"] for artifact in versions], lineage

    state = root / "conmon_state" / "data" / "conmon-state.yaml"
    # A window of years, so that the report names every cadence of the file, on a day when none is overdue.
    day = ["--today", "2026-01-14", "--window-days", "3650"]
    checked = _run(["conmon", "check", "--state-file", str(state), *day, "--json"])
    assert json.loads(checked)["unknown_slugs"] == []
    dedup = root / "conmon_alert_dedup" / "data" / "alert-dedup.json"
    sent = _run(["conmon", "dedup-list", "--alert-dedup-file", str(dedup), "--json"])
    for slug in expected(version, "conmon_state"):
        assert slug.replace("-13a-", "-13-") in checked, slug
    for slug, _, _ in expected(version, "conmon_alert_dedup"):
        assert slug.replace("-13a-", "-13-") in sent, slug

    assert files(root) == before, "listing changed a store"
