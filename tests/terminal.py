"""Read what a command printed as plain words.

Typer draws the message about a wrong argument into a box that is as wide as the terminal. In GitHub
Actions it adds colors too, also in the middle of ``--option``. A test that looks for a sentence in
the output uses :func:`words`, or it depends on where it runs.
"""

from __future__ import annotations

import re

_COLOR = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]")
_BOX = re.compile(f"[{chr(0x2500)}-{chr(0x257F)}]")


def words(output: str) -> str:
    """Return the words of ``output`` with one space between them, without colors and boxes."""
    return " ".join(_BOX.sub(" ", _COLOR.sub("", output)).split())
