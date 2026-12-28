"""The notice that a framework or a cadence has a new name.

Python hides a ``DeprecationWarning`` by default, so whoever uses a former name on the command line would
first hear of it when the release that removes the name refuses it.
"""

from __future__ import annotations

import warnings
from collections.abc import Iterator
from contextlib import contextmanager
from typing import Any

import typer
from evidentia_core.catalogs.loader import _FRAMEWORK_ID_ALIASES
from evidentia_core.conmon.calendar import DEPRECATED_SLUG_ALIASES

REMOVED_IN = "v2.0.0"
"""The target of the former names in ``docs/deprecation-calendar.md``."""


def former_names() -> dict[str, tuple[str, str]]:
    """What each former name stands for, and the current one."""
    frameworks = {old: ("framework ID", new) for old, new in _FRAMEWORK_ID_ALIASES.items()}
    return frameworks | {old: ("cadence slug", new) for old, new in DEPRECATED_SLUG_ALIASES.items()}


@contextmanager
def announced() -> Iterator[None]:
    """Print one line on standard error for each former name that Python warns about in this block."""
    try:
        visible = _python_shows_it()
    except DeprecationWarning:  # The user wants an error in its place, with PYTHONWARNINGS=error.
        yield
        return
    names = former_names()
    said: set[str] = set()
    with warnings.catch_warnings():
        show = warnings.showwarning

        def announce(message: Warning | str, *details: Any, **options: Any) -> None:
            name = next((name for name in names if repr(name) in str(message)), None)
            if name is not None and name not in said:
                said.add(name)
                what, current = names[name]
                notice = f"the {what} {name!r} is now {current!r}. The former name works until {REMOVED_IN}."
                typer.echo(f"Warning: {notice}", err=True)
            if name is None or visible:
                show(message, *details, **options)

        for name in names:
            warnings.filterwarnings("always", f".*'{name}' is deprecated", DeprecationWarning)
        warnings.showwarning = announce
        yield


def _python_shows_it() -> bool:
    """Whether the user has asked for these warnings, for example with PYTHONWARNINGS=default."""
    with warnings.catch_warnings(record=True) as seen:
        warnings.warn_explicit("probe", DeprecationWarning, "loader.py", 1, "evidentia_core.catalogs.loader")
    return bool(seen)
