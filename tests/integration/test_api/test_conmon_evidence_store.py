"""`use_evidence_store` on POST /api/conmon/check and /api/conmon/health (v0.13, batch 5).

The server reads its own configured store (``EVIDENTIA_EVIDENCE_STORE_DIR``);
the request never carries a path.
"""

from __future__ import annotations

from datetime import UTC, date, datetime, timedelta
from pathlib import Path
from typing import Any, ClassVar

import pytest
from evidentia_core.conmon import CADENCE_SLUG_METADATA_KEY
from evidentia_core.evidence_store import list_lineages, save_evidence
from evidentia_core.models.evidence import EvidenceArtifact, EvidenceType
from fastapi.testclient import TestClient

WEEKLY = "pci-dss-11-6-1-weekly"
MONTHLY = "nist-800-53-rev5-ca7"
START = datetime(2026, 6, 1, 12, tzinfo=UTC)


def _save(store: Path, collected: datetime) -> None:
    artifact = EvidenceArtifact.model_validate(
        {
            "title": f"scan {collected.date().isoformat()}",
            "evidence_type": EvidenceType.TEST_RESULT,
            "source_system": "nessus",
            "collected_by": "test-runner@example.com",
            "collected_at": collected,
            "content": {"ok": True},
            "metadata": {CADENCE_SLUG_METADATA_KEY: WEEKLY},
        }
    )
    save_evidence(artifact, evidence_store_dir=store)


@pytest.fixture()
def weekly_store(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    store = tmp_path / "store"
    for offset in range(8):
        _save(store, START + timedelta(days=7 * offset))
    monkeypatch.setenv("EVIDENTIA_EVIDENCE_STORE_DIR", str(store))
    return store


def _request(command: str, recorded: dict[str, str]) -> dict[str, Any]:
    if command == "check":
        return {"entries": [{"slug": slug, "last_completed": day} for slug, day in recorded.items()]}
    return {"state": recorded}


@pytest.mark.parametrize("command", ["check", "health"])
class TestUnusableEvidence:
    """The response names the evidence that it could not use."""

    RECORDED: ClassVar = {MONTHLY: "2026-07-10"}

    def _post(self, client: TestClient, command: str, **extra: Any) -> dict[str, Any]:
        body = {**_request(command, self.RECORDED), "use_evidence_store": True, "today": "2026-07-25", **extra}
        resp = client.post(f"/api/conmon/{command}", json=body)
        assert resp.status_code == 200, resp.text
        payload: dict[str, Any] = resp.json()
        return payload

    def test_nothing_is_left_out_of_a_good_store(
        self, api_client: TestClient, weekly_store: Path, command: str
    ) -> None:
        body = self._post(api_client, command)
        assert (body["left_out_slugs"], body["unreadable_files"], body["unreadable_records"]) == ([], [], 0)

    def test_a_cadence_without_usable_evidence_is_named(
        self, api_client: TestClient, weekly_store: Path, command: str
    ) -> None:
        body = self._post(api_client, command, today="2026-05-31")
        assert body["left_out_slugs"] == [WEEKLY]
        assert body["unreadable_records"] == 0

    def test_unreadable_records_are_named(self, api_client: TestClient, weekly_store: Path, command: str) -> None:
        lineages = list_lineages(weekly_store)
        for lineage in lineages:
            (weekly_store / lineage / "v1.json").write_text("{", encoding="utf-8")
        body = self._post(api_client, command)
        assert body["unreadable_files"] == [f"{lineage}/v1.json" for lineage in lineages]
        assert body["unreadable_records"] == len(lineages) == 8

    def test_the_store_is_not_read_unless_asked(self, api_client: TestClient, weekly_store: Path, command: str) -> None:
        (weekly_store / list_lineages(weekly_store)[0] / "v1.json").write_text("{", encoding="utf-8")
        body = self._post(api_client, command, use_evidence_store=False)
        assert (body["left_out_slugs"], body["unreadable_files"], body["unreadable_records"]) == ([], [], 0)

    def test_a_scan_of_this_evening_counts(
        self, api_client: TestClient, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, command: str
    ) -> None:
        """Evidence is dated in UTC, where the next day begins while it is still evening in the Americas."""

        class LocalDate(date):
            @classmethod
            def today(cls) -> LocalDate:
                yesterday = datetime.now(UTC) - timedelta(days=1)
                return cls(yesterday.year, yesterday.month, yesterday.day)

        monkeypatch.setattr("evidentia_api.routers.conmon.date", LocalDate)
        monkeypatch.setenv("EVIDENTIA_EVIDENCE_STORE_DIR", str(tmp_path / "store"))
        _save(tmp_path / "store", datetime.now(UTC))
        body = self._post(api_client, command, today=None)
        assert body["left_out_slugs"] == []


class TestCheck:
    def test_store_supplies_missing_anchors_and_series(self, api_client: TestClient, weekly_store: Path) -> None:
        resp = api_client.post(
            "/api/conmon/check",
            json={"entries": [], "use_evidence_store": True, "today": "2026-07-25"},
        )
        assert resp.status_code == 200, resp.text
        body = resp.json()
        rows = {r["slug"]: r for r in body["overdue"] + body["due_soon"] + body["current"]}
        assert rows[WEEKLY]["last_completed"] == "2026-07-20"
        assert rows[WEEKLY]["series"] == "gapped"

    def test_entries_win_over_the_store(self, api_client: TestClient, weekly_store: Path) -> None:
        resp = api_client.post(
            "/api/conmon/check",
            json={
                "entries": [
                    {"slug": WEEKLY, "last_completed": "2026-05-01"},
                    {"slug": MONTHLY, "last_completed": "2026-07-10"},
                ],
                "use_evidence_store": True,
                "today": "2026-07-25",
            },
        )
        assert resp.status_code == 200, resp.text
        body = resp.json()
        rows = {r["slug"]: r for r in body["overdue"] + body["due_soon"] + body["current"]}
        assert rows[WEEKLY]["last_completed"] == "2026-05-01"
        assert rows[MONTHLY]["series"] == "insufficient"

    def test_series_is_null_without_the_store(self, api_client: TestClient) -> None:
        resp = api_client.post(
            "/api/conmon/check",
            json={"entries": [{"slug": WEEKLY, "last_completed": "2026-07-20"}], "today": "2026-07-25"},
        )
        assert resp.status_code == 200, resp.text
        rows = resp.json()["due_soon"]
        assert rows and rows[0]["series"] is None

    def test_empty_entries_need_the_store(self, api_client: TestClient) -> None:
        resp = api_client.post("/api/conmon/check", json={"entries": []})
        assert resp.status_code == 422


class TestHealth:
    def test_store_merged_into_state(self, api_client: TestClient, weekly_store: Path) -> None:
        resp = api_client.post(
            "/api/conmon/health",
            json={"state": {MONTHLY: "2026-07-10"}, "use_evidence_store": True, "today": "2026-07-25"},
        )
        assert resp.status_code == 200, resp.text
        assert resp.json()["total_cycles"] == 2

    def test_store_ignored_by_default(self, api_client: TestClient, weekly_store: Path) -> None:
        resp = api_client.post("/api/conmon/health", json={"state": {MONTHLY: "2026-07-10"}, "today": "2026-07-25"})
        assert resp.status_code == 200, resp.text
        assert resp.json()["total_cycles"] == 1
