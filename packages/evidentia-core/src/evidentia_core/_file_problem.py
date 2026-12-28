"""One line that says what is wrong with a file somebody else wrote.

The text goes to clients too, so it names places and rules and leaves out the values that a parser quotes.
"""

from __future__ import annotations

from typing import Any

import yaml
from pydantic import ValidationError


def place(mark: Any) -> str:
    return f"line {mark.line + 1}, column {mark.column + 1}"


def first_problem(error: Exception) -> str:
    """The first thing that is wrong. The path of the file is not part of it."""
    if isinstance(error, ValidationError):
        first = error.errors(include_url=False, include_context=False, include_input=False)[0]
        return ": ".join(filter(None, (".".join(map(str, first["loc"])), first["msg"])))
    if isinstance(error, UnicodeError):
        return "it is not UTF-8 text"
    if isinstance(error, yaml.MarkedYAMLError) and error.problem_mark is not None:
        return f"{place(error.problem_mark)}: {error.problem}"
    if isinstance(error, OSError):
        return error.strerror or type(error).__name__
    return " ".join(str(error).split())
