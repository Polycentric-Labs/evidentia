"""What a SQL collector found out about the write rights of its own login."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Any, Literal

TEST_CREATED = "created a temporary table"
TEST_REFUSED = "refused for a missing right"
TEST_UNDECIDED = "not decided"

_TEST_SENTENCES = {
    TEST_CREATED: "The active test was able to create a temporary table. ",
    TEST_REFUSED: "The active test could not create a temporary table, because the right is missing. ",
    TEST_UNDECIDED: "The active test did not decide anything; the run record says why. ",
}


@dataclass(frozen=True)
class WriteAccess:
    """The rights that were found, and whether every question about them was answered."""

    rights: Sequence[str]
    determined: bool
    active_test: str | None = None
    """What the test that writes showed, or None when it did not run."""

    @property
    def state(self) -> Literal["found", "none found", "not determined"]:
        """``none found`` needs every answer. One proven right is enough for ``found``."""
        if self.rights:
            return "found"
        return "none found" if self.determined else "not determined"

    def facts(self) -> dict[str, Any]:
        """The keys that ``test_connection()`` returns for it."""
        return {
            "write_access": self.state,
            "write_access_method": "catalog" if self.active_test is None else "catalog and active test",
            "write_rights": list(self.rights),
            "active_write_test": self.active_test,
        }


def outcome_of_test(created: bool | None) -> str:
    """Name the outcome of a test that ran."""
    if created is None:
        return TEST_UNDECIDED
    return TEST_CREATED if created else TEST_REFUSED


def how_it_was_found(probe: Mapping[str, Any], source: str) -> str:
    """The sentences in the finding that name the method."""
    test = probe.get("active_write_test")
    tested = "" if test is None else _TEST_SENTENCES[test]
    return f"The rights were read from the catalog ({source}), which changes nothing. {tested}"


def not_determined(what: str) -> str:
    """The run-record entry for a question about write rights that nobody answered."""
    return f"write privilege: not determined, {what}"
