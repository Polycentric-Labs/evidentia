"""What the server says when EVIDENTIA_EVIDENCE_STORE_MODE keeps it from saving evidence."""

from __future__ import annotations

import logging
from pathlib import Path
from typing import Any

import pytest
from evidentia_api.app import create_app
from evidentia_core import evidence_store
from evidentia_core.evidence_store import EvidenceStoreModeError
from fastapi.testclient import TestClient

VARIABLE = "EVIDENTIA_EVIDENCE_STORE_MODE"
EVIDENCE = {"title": "Users", "evidence_type": "log", "source_system": "s", "collected_by": "c", "content": {}}
NESSUS = """<NessusClientData_v2><Report name="scan"><ReportHost name="10.0.0.50">
<HostProperties><tag name="HOST_END">Wed Aug 12 03:14:22 2026</tag></HostProperties>
<ReportItem port="22" svc_name="ssh" protocol="tcp" severity="2" pluginID="1" pluginName="Weak" pluginFamily="m"/>
</ReportHost></Report></NessusClientData_v2>"""
GREENBONE = """<report id="1"><scan_end>2026-08-12T03:14:22Z</scan_end><results><result id="2"><name>Weak</name>
<host>10.0.0.50</host><port>22/tcp</port><nvt oid="1.3"><name>Weak</name></nvt><severity>5.0</severity>
<threat>Medium</threat></result></results></report>"""
SAVES: dict[str, dict[str, Any]] = {
    "/api/evidence": EVIDENCE,
    "/api/collectors/nessus/collect": {"content": NESSUS},
    "/api/collectors/greenbone/collect": {"content": GREENBONE},
}


@pytest.fixture
def store(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    folder = tmp_path / "srv-evidence"
    folder.mkdir()
    monkeypatch.setenv("EVIDENTIA_EVIDENCE_STORE_DIR", str(folder))
    return folder


@pytest.mark.parametrize("path", SAVES)
@pytest.mark.parametrize("reason", ["unknown mode", "no access to the group"])
def test_the_answer_is_a_503_and_the_log_has_the_reason(
    reason: str,
    path: str,
    api_client: TestClient,
    store: Path,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    if reason == "unknown mode":
        monkeypatch.setenv(VARIABLE, "Group")
        logged = f"{VARIABLE} must be"
    else:

        def refuse(*_: Any) -> None:
            raise EvidenceStoreModeError(f"new evidence cannot be opened to the group of {store}")

        monkeypatch.setattr(evidence_store, "make_evidence_folder", refuse)
        logged = str(store)

    with caplog.at_level(logging.WARNING, logger="evidentia_api.errors"):
        answer = api_client.post(path, json=SAVES[path])

    assert answer.status_code == 503, answer.text
    detail = answer.json()["detail"]
    assert detail["error"] == "feature_unavailable"
    assert "Nothing was saved" in detail["message"]
    assert store.name not in answer.text
    assert logged in caplog.text
    assert list(store.iterdir()) == []


@pytest.mark.parametrize("path", SAVES)
def test_the_answer_is_documented(path: str, api_client: TestClient) -> None:
    documented = api_client.get("/api/openapi.json").json()["paths"][path]["post"]["responses"]
    assert "``error: feature_unavailable``" in documented["503"]["description"]
    assert "evidence" in documented["503"]["description"]


def test_a_server_does_not_start_with_an_unknown_mode(monkeypatch: pytest.MonkeyPatch) -> None:
    """The operator hears it at once, and not from the first collector that cannot save."""
    monkeypatch.setenv(VARIABLE, "Group")
    with pytest.raises(EvidenceStoreModeError) as caught:
        create_app()
    assert str(caught.value) == f'{VARIABLE} must be "owner" or "group", not {"Group"!r}.'


@pytest.mark.parametrize("mode", ["", "owner", "group"])
def test_a_server_starts_with_a_known_mode(mode: str, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv(VARIABLE, mode)
    create_app()
