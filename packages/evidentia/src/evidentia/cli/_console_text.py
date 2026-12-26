"""Print text that the command did not write itself."""

from __future__ import annotations

from rich.console import Console
from rich.markup import escape


def printable(text: str, console: Console) -> str:
    """Prepare text from a file, which can quote a source system, for the console.

    It must neither control the terminal nor stop the command. A character that the
    console cannot encode becomes an escape, as Python writes it to stderr.
    """
    line = "".join(char if char.isprintable() else " " for char in text)
    return escape(line.encode(console.encoding, "backslashreplace").decode(console.encoding))
