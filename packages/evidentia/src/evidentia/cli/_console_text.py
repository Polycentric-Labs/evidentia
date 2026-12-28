"""Print text that the command did not write itself."""

from __future__ import annotations

import sys

from rich.console import Console
from rich.markup import escape


def printable(text: object, console: Console | None = None) -> str:
    """Prepare text from a file or an error, which can quote a source system, for the console.

    It must neither control the terminal nor stop the command. A character that the
    console cannot encode becomes an escape, as Python writes it to stderr. The result
    is one line. Only an error keeps the lines of its message.
    """
    encoding = console.encoding if console else getattr(sys.stdout, "encoding", None) or "utf-8"
    lines = str(text).splitlines() if isinstance(text, BaseException) else [str(text)]
    shown = "\n".join("".join(char if char.isprintable() else " " for char in line) for line in lines)
    return escape(shown.encode(encoding, "backslashreplace").decode(encoding))
