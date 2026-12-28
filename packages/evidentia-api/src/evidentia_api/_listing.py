"""How a route that reads a whole store says that it left out a record nobody can read.

An answer that is an object has the number in ``unreadable_records``. A plain
list and a text have no room for a field, so these answers carry a header.
"""

from __future__ import annotations

from typing import Any

UNREADABLE_HEADER = "X-Evidentia-Unreadable-Records"

UNREADABLE_200: dict[int | str, dict[str, Any]] = {
    200: {
        "headers": {
            UNREADABLE_HEADER: {
                "description": "How many stored records could not be read and are left out of the answer.",
                "schema": {"type": "integer"},
            }
        }
    }
}
"""``responses`` entry of a route that sets the header."""
