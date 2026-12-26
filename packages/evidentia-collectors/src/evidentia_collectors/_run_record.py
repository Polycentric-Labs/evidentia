"""One way for every collector to state whether its run read everything."""

from __future__ import annotations

from collections.abc import Sequence
from typing import TYPE_CHECKING, Any, ClassVar

from evidentia_core.audit.provenance import CollectionManifest

from evidentia_collectors.validation import validation_for


class RunRecord:
    """Collects what one run could not read, then fills in the manifest.

    ``error`` is for something that failed, ``truncated`` for a limit that
    stopped the run while the source had more, ``warn`` for anything else a
    reader should know, such as text that was shortened. The first two make
    the run incomplete.
    """

    def __init__(self) -> None:
        self.errors: list[str] = []
        self.warnings: list[str] = []
        self.limits: list[str] = []
        self._reasons: list[str] = []

    @property
    def is_complete(self) -> bool:
        return not self._reasons

    def error(self, message: str) -> None:
        _append_once(self.errors, message)
        _append_once(self._reasons, message)

    def truncated(self, limit: str, message: str) -> None:
        _append_once(self.limits, limit)
        _append_once(self._reasons, message)

    def reached(self, limit: str, value: int, read: int, *, more: bool, what: str) -> bool:
        """Say whether ``limit`` cuts a list short here, and record it if so.

        ``read`` counts the items received so far and ``more`` says whether the
        source offers another page. Reading exactly ``value`` items with
        nothing left is not a truncation.
        """
        if read < value or (read == value and not more):
            return False
        self.truncated(limit, f"{what}: stopped at {limit}={value}, the source has more")
        return True

    def expect(self, reported: object, read: int, what: str) -> None:
        """Record an error when the source reports a total above what was read.

        This catches a source that pages in a way the collector does not
        follow: its first page would otherwise pass for the whole list.
        """
        if isinstance(reported, int) and not isinstance(reported, bool) and reported > read:
            self.error(f"{what}: read {read} of {reported} that the source reports")

    def objects(self, entries: Sequence[Any], what: str) -> list[dict[str, Any]]:
        """Return the entries that are JSON objects, and record an error that counts the others."""
        found = [entry for entry in entries if isinstance(entry, dict)]
        if lost := len(entries) - len(found):
            self.error(f"{what}: {lost} of {len(entries)} entries were not JSON objects, so they were not read")
        return found

    def warn(self, message: str) -> None:
        _append_once(self.warnings, message)

    def manifest_fields(self, collector_id: str) -> dict[str, Any]:
        """Return the completeness and validation fields of a ``CollectionManifest``."""
        return {
            "is_complete": self.is_complete,
            "incomplete_reason": "; ".join(self._reasons) or None,
            "truncated": bool(self.limits),
            "truncated_by": list(self.limits),
            "warnings": list(self.warnings),
            "errors": list(self.errors),
            "validation": validation_for(collector_id),
        }


def listed(names: Sequence[str], shown: int = 5) -> str:
    """Name the first few and count the rest, so that a message stays readable."""
    more = f" and {len(names) - shown} more" if len(names) > shown else ""
    return ", ".join(names[:shown]) + more


def _append_once(values: list[str], value: str) -> None:
    if value not in values:
        values.append(value)


class ClosedManifest(CollectionManifest):
    """A manifest with exactly the keys the closed v0.13 results published.

    Those results refuse unknown keys in both directions: the models here, and
    the console's parsers for them. A key added to ``CollectionManifest`` would
    make the console reject the whole response, so the newer ones stay off this
    shape. Reading them gives the "not recorded" value.
    """

    # mypy does not allow a class variable in place of an inherited field, but
    # pydantic drops the field, and the values below match the declared types.
    if not TYPE_CHECKING:
        truncated: ClassVar[None] = None
        truncated_by: ClassVar[tuple[str, ...]] = ()
        validation: ClassVar[None] = None
