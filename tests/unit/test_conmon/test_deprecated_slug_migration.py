"""Deprecated cadence slugs in operator state files migrate on read.

V13-15: the bundled model-risk cadence shipped as
``occ-2026-13a-model-risk``, but the OCC bulletin is 2026-13 (no "a"
suffix). v0.13 renames the slug to ``occ-2026-13-model-risk``. Operator
state files are keyed by slug, so every state reader (the daemon's
``load_state_file``, the CLI's ``--state-file`` loader and the MCP tool
``conmon_check_state``) migrates the old key to the new one on read, with a
DeprecationWarning, until the release that ``docs/deprecation-calendar.md``
gives for its removal. Writes accept the new slug only. The alert dedup file
is keyed by slug and state and written by Evidentia alone, so it migrates
without a warning.
"""

from __future__ import annotations

import json
from datetime import UTC, date, datetime
from pathlib import Path

import pytest
from evidentia_core.conmon.alerting import AlertDeduper
from evidentia_core.conmon.calendar import migrate_deprecated_slugs
from evidentia_core.conmon.daemon import load_state_file

OLD_SLUG = "occ-2026-13a-model-risk"
NEW_SLUG = "occ-2026-13-model-risk"


def test_migrate_translates_old_slug_and_warns() -> None:
    with pytest.warns(DeprecationWarning, match=OLD_SLUG):
        out = migrate_deprecated_slugs({OLD_SLUG: date(2025, 10, 15)})
    assert out == {NEW_SLUG: date(2025, 10, 15)}


def test_migrate_keeps_new_slug_when_both_present() -> None:
    with pytest.warns(DeprecationWarning, match=OLD_SLUG):
        out = migrate_deprecated_slugs({OLD_SLUG: date(2025, 1, 1), NEW_SLUG: date(2025, 10, 15)})
    assert out == {NEW_SLUG: date(2025, 10, 15)}


def test_migrate_passes_unrelated_slugs_untouched() -> None:
    state = {"fedramp-conmon-monthly": date(2025, 6, 1)}
    assert migrate_deprecated_slugs(dict(state)) == state


def test_load_state_file_migrates_old_slug(tmp_path: Path) -> None:
    state_file = tmp_path / "state.yaml"
    state_file.write_text(f"{OLD_SLUG}: 2025-10-15\n", encoding="utf-8")
    with pytest.warns(DeprecationWarning, match=OLD_SLUG):
        loaded = load_state_file(state_file)
    assert loaded == {NEW_SLUG: date(2025, 10, 15)}


def test_dedup_file_keeps_the_new_slug_when_both_are_present(tmp_path: Path) -> None:
    older, newer = datetime(2025, 1, 1, tzinfo=UTC), datetime(2025, 10, 15, tzinfo=UTC)
    file = tmp_path / "dedup.json"
    entries = {
        f"{NEW_SLUG}|overdue": newer.isoformat(),
        f"{OLD_SLUG}|overdue": older.isoformat(),
        f"{OLD_SLUG}|due_soon": older.isoformat(),
    }
    file.write_text(json.dumps(entries), encoding="utf-8")

    listed = AlertDeduper.from_hours(file, 24).list_entries()

    assert listed == [(NEW_SLUG, "overdue", newer), (NEW_SLUG, "due_soon", older)]
