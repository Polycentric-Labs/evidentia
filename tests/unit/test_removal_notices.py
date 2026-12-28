"""What the code says about a removal agrees with the deprecation calendar.

A target in docs/deprecation-calendar.md can move to a later release. A text
that repeats the release is wrong from that day on, so a warning refers to the
calendar instead. An option help or a notice that names a release is checked
here.
"""

from __future__ import annotations

import re
from collections.abc import Callable, Iterator
from datetime import date
from pathlib import Path
from typing import Any

import pytest
import typer
from evidentia.cli._former_names import REMOVED_IN, former_names
from evidentia.cli.main import app
from evidentia_core.config import EvidentiaConfig
from evidentia_core.conmon import migrate_deprecated_slugs, resolve_slug_alias

CALENDAR = Path(__file__).resolve().parents[2] / "docs" / "deprecation-calendar.md"
RELEASE = re.compile(r"\bv?\d+\.\d+(?:\.\d+)?\b")
NOTICE = re.compile(r"\bdeprecated\b|\bremoval\b|\bbe removed\b", re.IGNORECASE)
OLD_SLUG = "occ-2026-13a-model-risk"


def _active_rows() -> list[list[str]]:
    table = CALENDAR.read_text(encoding="utf-8").split("## Active deprecations\n", 1)[1].split("\n## ", 1)[0]
    rows = [line.strip("|").split("|") for line in table.splitlines() if line.startswith("| ")]
    return [[cell.strip() for cell in row] for row in rows[1:]]


def _options(command: Any) -> Iterator[Any]:
    yield from command.params
    for subcommand in getattr(command, "commands", {}).values():
        yield from _options(subcommand)


def test_an_option_that_announces_its_removal_has_a_row_with_the_same_releases() -> None:
    helps = [(option.opts[0], getattr(option, "help", None) or "") for option in _options(typer.main.get_command(app))]
    announced = [(flag, text) for flag, text in helps if NOTICE.search(text)]
    assert "--last-completed-file" in [flag for flag, _ in announced]

    for flag, text in announced:
        rows = [row for row in _active_rows() if flag in row[0]]
        assert rows, f"the calendar has no row for {flag}, whose help says: {text}"
        since, target = rows[0][2:4]
        for release in RELEASE.findall(text):
            assert release in f"{since} {target}", f"{flag} names {release}, the calendar has {since} and {target}"


def test_the_notice_about_a_former_name_agrees_with_its_row() -> None:
    names = former_names()
    assert OLD_SLUG in names and "occ-sr-26-02" in names

    for former, (_, current) in names.items():
        rows = [row for row in _active_rows() if f"`{former}`" in row[0]]
        assert len(rows) == 1, f"the calendar has no row for {former}"
        assert f"`{current}`" in rows[0][1] and f"**{REMOVED_IN}**" in rows[0][3]


@pytest.mark.parametrize(
    ("surface", "use"),
    [
        pytest.param(OLD_SLUG, lambda: migrate_deprecated_slugs({OLD_SLUG: date(2025, 10, 15)}), id="state-file"),
        pytest.param(OLD_SLUG, lambda: resolve_slug_alias(OLD_SLUG), id="status-file"),
        pytest.param(
            "frameworks.default",
            lambda: EvidentiaConfig.model_validate({"frameworks": {"default": ["soc2-tsc"]}}),
            id="evidentia-yaml",
        ),
    ],
)
def test_a_warning_leaves_the_release_to_the_calendar(surface: str, use: Callable[[], object]) -> None:
    with pytest.warns(DeprecationWarning, match=re.escape(surface)) as caught:
        use()

    text = str(caught[0].message)
    assert "docs/deprecation-calendar.md" in text
    assert not RELEASE.search(text), f"the calendar can move the target: {text}"
    assert any(surface in row[0] for row in _active_rows()), f"the calendar has no row for {surface}"
