"""Several entries of an inventory can claim the same control of a catalog."""

from __future__ import annotations

import itertools
import logging
import random

import pytest
from evidentia_core.gap_analyzer import GapAnalyzer, find_best_match
from evidentia_core.models.catalog import CatalogControl, ControlCatalog
from evidentia_core.models.control import ControlImplementation, ControlInventory, ControlStatus
from evidentia_core.models.gap import ControlGap

CATALOG = ControlCatalog(
    framework_id="example",
    framework_name="Example",
    version="1",
    source="Example",
    controls=[
        CatalogControl(id="AC-2", title="Account Management", description="Manage the accounts."),
        CatalogControl(id="ZZ-9", title="Something Else", description="Do something else."),
    ],
)
GUESS = "Accounts Management"


class _Registry:
    def get_catalog(self, framework_id: str) -> ControlCatalog:
        return CATALOG

    class crosswalk:
        @staticmethod
        def get_cross_framework_value(framework: str, control: str) -> list[str]:
            return []


Entry = tuple[str, ControlStatus] | tuple[str, ControlStatus, str | None]


def _gap(*entries: Entry) -> ControlGap | None:
    """The gap of AC-2 for these entries of an inventory: an ID, a status and maybe notes."""
    controls = [
        ControlImplementation(id=name, status=status, implementation_notes=notes[0] if notes else None)
        for name, status, *notes in entries
    ]
    analyzer = GapAnalyzer(registry=_Registry())  # type: ignore[arg-type]
    report = analyzer.analyze(ControlInventory(organization="Example", controls=controls), ["example"])
    return next((gap for gap in report.gaps if gap.control_id == "AC-2"), None)


def test_the_guess_is_one() -> None:
    assert find_best_match(GUESS, CATALOG) == "AC-2" and find_best_match("ac2", CATALOG) == "AC-2"


@pytest.mark.parametrize("order", [1, -1])
@pytest.mark.parametrize("exact", ["AC-2", "ac2", " AC-2 "])
def test_an_exact_id_wins_over_a_guess(exact: str, order: int) -> None:
    better, worse = ControlStatus.IMPLEMENTED, ControlStatus.NOT_IMPLEMENTED

    gap = _gap(*[(exact, worse), (GUESS, better)][::order])
    assert gap is not None and gap.equivalent_controls_in_inventory == [exact.strip()]
    assert "entries" not in gap.gap_description, "the guess is no contradiction"

    assert _gap(*[(exact, better), (GUESS, worse)][::order]) is None


# From the least to the most.
RANKED = [
    (ControlStatus.NOT_IMPLEMENTED, "missing"),
    (ControlStatus.PLANNED, "planned"),
    (ControlStatus.PARTIALLY_IMPLEMENTED, "partial"),
    (ControlStatus.IMPLEMENTED, None),
    (ControlStatus.NOT_APPLICABLE, None),
]


@pytest.mark.parametrize("order", [1, -1])
@pytest.mark.parametrize("names", [("AC-2", "ac2"), (GUESS, "Account Managements")])
@pytest.mark.parametrize(("lower", "higher"), list(itertools.combinations(RANKED, 2)))
def test_the_lower_status_counts_and_the_gap_says_so(
    lower: tuple[ControlStatus, str | None],
    higher: tuple[ControlStatus, str | None],
    names: tuple[str, str],
    order: int,
    caplog: pytest.LogCaptureFixture,
) -> None:
    entries = [(names[0], higher[0]), (names[1], lower[0])][::order]

    with caplog.at_level(logging.WARNING):
        gap = _gap(*entries)

    if lower[1] is None:
        assert gap is None and caplog.text == "", "neither status is a gap"
        return
    said = f"{names[1]!r} ({lower[0].value}) and {names[0]!r} ({higher[0].value})"
    assert gap is not None and gap.implementation_status == lower[1]
    assert gap.equivalent_controls_in_inventory == [names[1]]
    assert gap.gap_description.endswith(
        f" The inventory has entries with different statuses for this control: {said}. The lowest one counts."
    )
    assert said in caplog.text and "AC-2" in caplog.text


def test_equal_entries_are_no_contradiction(caplog: pytest.LogCaptureFixture) -> None:
    gap = _gap(("AC-2", ControlStatus.PLANNED), ("ac2", ControlStatus.PLANNED))
    assert gap is not None and "entries" not in gap.gap_description and caplog.text == ""


def test_the_id_of_an_entry_cannot_start_a_line_in_the_log(caplog: pytest.LogCaptureFixture) -> None:
    with caplog.at_level(logging.WARNING):
        gap = _gap((GUESS, ControlStatus.PLANNED), ("AC\n2", ControlStatus.NOT_IMPLEMENTED))
    assert gap is not None and gap.implementation_status == "missing"
    assert len(caplog.records) == 1 and "\n" not in caplog.records[0].getMessage()


def test_many_entries_are_not_all_listed() -> None:
    gap = _gap(*[("AC-2", ControlStatus.PLANNED)] * 40, ("ac2", ControlStatus.NOT_IMPLEMENTED))
    assert gap is not None and gap.equivalent_controls_in_inventory == ["ac2"]
    # The one that counts is always among the five.
    assert ": 'ac2' (not_implemented), 'AC-2' (planned), " in gap.gap_description
    assert gap.gap_description.count("'AC-2'") == 4 and " and 36 more. The lowest one counts." in gap.gap_description


PARTIAL = ControlStatus.PARTIALLY_IMPLEMENTED


@pytest.mark.parametrize(
    ("entries", "said"),
    [
        pytest.param(
            [("ac2", PARTIAL, "note two"), ("AC-2", PARTIAL, "note one")], "Notes: note one", id="one-status-two-names"
        ),
        pytest.param(
            [("AC-2", PARTIAL, "note two"), ("AC-2", PARTIAL, None), ("AC-2", PARTIAL, "note one")],
            "Notes: note one",
            id="one-status-one-name",
        ),
        pytest.param([("AC-2", PARTIAL), ("ac2", PARTIAL, "note one")], "Notes: note one", id="one-has-notes"),
        pytest.param(
            [("AC-2", PARTIAL, "note one"), ("ac2", ControlStatus.IMPLEMENTED)],
            "'AC-2' (partially_implemented) and 'ac2' (implemented). The lowest one counts.",
            id="two-statuses",
        ),
        pytest.param(
            [
                ("AC-2", ControlStatus.IMPLEMENTED),
                ("ac2", ControlStatus.PLANNED),
                ("Ac-2", ControlStatus.IMPLEMENTED),
                ("AC2", PARTIAL, "note"),
                ("aC-2", ControlStatus.NOT_APPLICABLE),
                ("ac-2", ControlStatus.PLANNED),
                ("Ac2", PARTIAL),
            ],
            ": 'ac-2' (planned), 'ac2' (planned), 'AC2' (partially_implemented), 'Ac2' (partially_implemented), "
            "'AC-2' (implemented) and 2 more. The lowest one counts.",
            id="more-than-five",
        ),
    ],
)
def test_the_order_of_the_file_does_not_change_the_gap(entries: list[Entry], said: str) -> None:
    dice = random.Random(2)
    gaps = [gap for _ in range(25) if (gap := _gap(*dice.sample(entries, len(entries)))) is not None]

    assert len(gaps) == 25
    assert len({gap.model_dump_json(exclude={"id", "created_at"}) for gap in gaps}) == 1
    assert gaps[0].gap_description.endswith(said)


@pytest.mark.parametrize(
    ("notes", "shown"),
    [
        ("Access reviews are open", "Access reviews are open."),
        ("Access reviews are open.", "Access reviews are open."),
        ("Who reviews the access?", "Who reviews the access?"),
        ("A block of text\n", "A block of text."),
        (None, "No details provided."),
    ],
)
def test_the_notes_end_before_the_sentence_begins(notes: str | None, shown: str) -> None:
    gap = _gap(("AC-2", PARTIAL, notes), ("ac2", ControlStatus.IMPLEMENTED))
    assert gap is not None and f" Notes: {shown} The inventory has entries" in gap.gap_description
