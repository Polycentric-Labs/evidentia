"""Say which records a command had to leave out."""

from __future__ import annotations

import typer
from evidentia_core.record_files import StoreListing

from evidentia.cli._console_text import plain

_SHOWN = 5


def records_of[RecordT](listing: StoreListing[RecordT], what: str) -> list[RecordT]:
    """Return the records of a store, and warn on stderr about the files that nobody could read.

    The log has the reason for each file. ``what`` names one record, such as ``"vendor record"``.
    """
    if listing.unreadable:
        names = ", ".join(listing.unreadable[:_SHOWN])
        more = len(listing.unreadable) - _SHOWN
        typer.echo(
            f"Warning: {len(listing.unreadable)} {plain(what)}(s) could not be read and are left out: "
            f"{plain(names)}{f' and {more} more' if more > 0 else ''}",
            err=True,
        )
    return listing.records
