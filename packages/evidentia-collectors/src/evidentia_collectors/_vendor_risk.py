"""Read the risk ratings in the vendor records of a compliance platform."""

from __future__ import annotations

from collections.abc import Collection, Sequence
from typing import Any

from evidentia_collectors._run_record import RunRecord, listed

#: The risk level of each rating in a vendor record, by the field and the value that state it.
#: It is None when the value is no level that the collector knows.
Ratings = dict[str, str | None]

_EMPTY: tuple[Any, ...] = (None, "", {}, [])


def read_ratings(
    vendor: dict[str, Any], fields: Collection[str], block_fields: Collection[str], levels: Collection[str]
) -> Ratings:
    """Return the ratings in ``fields``, with their levels in capitals.

    A field holds a level, or a block that has one or more in ``block_fields``.
    """
    stated: dict[str, Any] = {}
    for field in fields:
        entry = vendor.get(field)
        block = entry if isinstance(entry, dict) else {}
        named = {f"{field}.{key}": block[key] for key in block_fields if block.get(key) not in _EMPTY}
        # A block that names no level is still a rating.
        stated.update(named or {field: entry})
    ratings: Ratings = {}
    for place, value in stated.items():
        if value not in _EMPTY:
            level = value.upper() if isinstance(value, str) else None
            ratings[f"{place}: {str(value)[:40]}"] = level if level in levels else None
    return ratings


def warn_about_unread(vendors: Sequence[tuple[str, Ratings]], record: RunRecord) -> None:
    """Record the vendors whose risk is not known in full, because a high one would not show."""
    nothing = [name for name, ratings in vendors if not any(ratings.values())]
    if nothing:
        record.warn(
            f"vendors: {len(nothing)} of {len(vendors)} have no risk level that this collector can read, "
            f"so a high risk would not show: {listed(nothing)}"
        )
    partly = [
        f"{name} ({', '.join(rating for rating, level in ratings.items() if not level)})"
        for name, ratings in vendors
        if any(ratings.values()) and not all(ratings.values())
    ]
    if partly:
        record.warn(
            f"vendors: {len(partly)} of {len(vendors)} have a readable level in only some of their risk ratings, "
            f"so a high one would not show in the others: {listed(partly)}"
        )
