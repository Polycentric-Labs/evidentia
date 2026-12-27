"""The offline series command uses Core and publishes its complete accepted bytes."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from evidentia.cli import _rbac_lifecycle, conmon
from typer.testing import CliRunner

ARGS = [
    "release-series",
    "--owner",
    "Example",
    "--repository",
    "Synthetic",
    "--channel",
    "all_published",
    "--window-start",
    "1999-12-31T00:00:00.000000Z",
    "--window-end",
    "2000-01-03T00:00:00.000000Z",
    "--interval-days",
    "1",
    "--tolerance-days",
    "0",
]


@pytest.fixture(autouse=True)
def isolated_authority(monkeypatch):
    for name in ("EVIDENTIA_RBAC_POLICY_FILE", "EVIDENTIA_RBAC_IDENTITY", "EVIDENTIA_RBAC_TENANT"):
        monkeypatch.delenv(name, raising=False)
    _rbac_lifecycle._reset_rbac_cache()
    yield
    _rbac_lifecycle._reset_rbac_cache()


def _artifacts() -> dict:
    fixtures = Path(__file__).parents[2] / "fixtures" / "release_cadence"
    expected = json.loads((fixtures / "expected-identities.json").read_bytes())["fixtures"]
    return {name: value["artifact"] for name, value in expected.items()}


def _record(store: Path, artifact: dict) -> None:
    target = store / artifact["id"] / "v1.json"
    target.parent.mkdir()
    target.write_text(json.dumps(artifact), encoding="utf-8")


def _record_publications(store: Path, count: int) -> None:
    publications = [a for a in _artifacts().values() if a["content"]["record_kind"] == "release_publication"]
    for artifact in publications[:count]:
        _record(store, artifact)


@pytest.mark.parametrize(
    ("count", "state", "exit_code"), [(0, "insufficient", 4), (1, "insufficient", 4), (2, "continuous", 0)]
)
def test_actual_series_zero_one_two_records_without_collector(monkeypatch, tmp_path, count, state, exit_code):
    import builtins

    _record_publications(tmp_path, count)
    original = builtins.__import__

    def guarded(name, *args, **kwargs):
        if name.startswith("evidentia_collectors"):
            raise AssertionError("offline series imported collectors")
        return original(name, *args, **kwargs)

    monkeypatch.setattr(builtins, "__import__", guarded)
    result = CliRunner().invoke(conmon.app, [*ARGS, "--evidence-store", str(tmp_path)])
    assert result.exit_code == exit_code, result.output
    value = json.loads(result.stdout_bytes)
    assert value["state"] == state
    assert value["meaning"] == "recorded_upstream_publication_spacing"
    assert value["request"]["window_start"] == ARGS[8]
    assert result.stdout_bytes == json.dumps(value, ensure_ascii=True, sort_keys=True, separators=(",", ":")).encode()
    assert not result.stderr_bytes


def test_a_gapped_series_is_a_failed_gate_and_still_prints_its_result(tmp_path):
    _record_publications(tmp_path, 2)
    args = [*ARGS, "--window-end", "2000-02-01T00:00:00.000000Z", "--evidence-store", str(tmp_path)]
    result = CliRunner().invoke(conmon.app, args)
    assert json.loads(result.stdout_bytes)["state"] == "gapped"
    assert result.exit_code == 3, result.output


def test_contradicting_records_give_no_verdict_so_the_series_is_an_error(tmp_path):
    from evidentia_core.release_cadence._identity import build_observation

    artifacts = _artifacts()
    publication = artifacts["publication-101"]
    changed = {**publication["content"]["selected_facts"], "node_id": "different"}
    _record(tmp_path, publication)
    _record(
        tmp_path,
        build_observation(changed, artifacts["observation-101"]["content"]["first_observation"], publication),
    )
    result = CliRunner().invoke(conmon.app, [*ARGS, "--evidence-store", str(tmp_path)])
    assert json.loads(result.stdout_bytes)["state"] == "conflict"
    assert result.exit_code == 1, result.output


def test_a_broken_record_makes_the_series_an_error(tmp_path):
    _record_publications(tmp_path, 2)
    next(tmp_path.glob("*/v1.json")).write_bytes(b'{"bad":')
    result = CliRunner().invoke(conmon.app, [*ARGS, "--evidence-store", str(tmp_path)])
    assert json.loads(result.stdout_bytes)["state"] == "unavailable"
    assert result.exit_code == 1, result.output


@pytest.mark.parametrize(
    "option,value", [("--interval-days", "0"), ("--tolerance-days", "-1"), ("--window-end", "9999-01-01T00:00:00Z")]
)
def test_series_invalid_policy_or_future_window_before_discovery(monkeypatch, tmp_path, option, value):
    from evidentia_core.release_cadence import _store

    monkeypatch.setattr(_store, "discover", lambda *a, **k: pytest.fail("invalid series read the store"))
    result = CliRunner().invoke(conmon.app, [*ARGS, option, value, "--evidence-store", str(tmp_path)])
    assert result.exit_code == 2
    assert not result.stdout_bytes
