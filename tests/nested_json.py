"""JSON that Python can still read and may no longer write out or print.

Reading, writing and printing nested JSON each stop at a depth of their own. The depths depend on
the version of Python and on the size of the stack, so a test asks here instead of naming a number.
"""

from __future__ import annotations

import json


def nested_json(at_most: int = 200_000) -> str:
    """Return an object that is nested nearly as deep as this Python reads, or as ``at_most``."""
    depth = at_most
    while not _can_be_read(depth):
        depth = depth * 9 // 10
    # The caller puts it into a document and may call the reader from further down the stack.
    return _nested(depth * 9 // 10)


def _nested(depth: int) -> str:
    return '{"a":' * depth + "1" + "}" * depth


def _can_be_read(depth: int) -> bool:
    try:
        json.loads(_nested(depth))
    except RecursionError:
        return False
    return True
