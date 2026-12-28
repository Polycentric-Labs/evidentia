"""Text from a caller, made safe for a line of Markdown."""

from __future__ import annotations

import re

# An underscore between two letters or digits is no markup, and an e-mail address often has one.
_MARKUP = re.compile(r"[\\`*\[\]<|#~]|&(?=#?\w+;)|(?<![^\W_])_|_(?![^\W_])")

# What ends a line, moves the cursor or turns the direction of the text around.
CONTROL_CHARACTERS = r"\x00-\x1f\x7f-\x9f\u2028\u2029\u202a-\u202e\u2066-\u2069"
_BREAKS = re.compile(rf"[\s{CONTROL_CHARACTERS}]+")


def plain_text(text: str) -> str:
    """Return ``text`` as one line in which Markdown finds no markup.

    A line break or another control character becomes a space. Whoever renders the line sees the text as it
    was written, and it can add neither a line nor a table cell nor bold type of its own.
    """
    return _MARKUP.sub(r"\\\g<0>", _BREAKS.sub(" ", text).strip())
