"""Name the optional libraries that the running Python cannot install yet.

The extra of such a library carries an environment marker, so installing the extra
succeeds and brings nothing. Advice to install the extra would send the user in a circle.
"""

from __future__ import annotations

import sys

_RUNNING: tuple[int, int] = sys.version_info[:2]

# The first Python version without a usable release. The extras in packages/*/pyproject.toml
# carry the same versions as ``python_version`` markers, and a test compares the two.
_NO_RELEASE_FROM: dict[str, tuple[int, int]] = {
    "py-ocsf-models": (3, 15),
    "snowflake-connector-python": (3, 15),
}

# Libraries whose newer releases do support that Python, but that Evidentia caps. Without the
# cap the message would send the user to a release that Evidentia refuses.
_SUPPORTED_BELOW: dict[str, str] = {"snowflake-connector-python": "5"}


def missing_release(library: str) -> str | None:
    """Return why ``library`` cannot be installed on this Python, or ``None`` if it can."""
    first = _NO_RELEASE_FROM.get(library)
    if first is None or first > _RUNNING:
        return None
    running = f"Python {_RUNNING[0]}.{_RUNNING[1]}"
    cap = _SUPPORTED_BELOW.get(library)
    if cap is None:
        reason = f"{library} has no release for {running} yet."
    else:
        reason = (
            f"Evidentia supports {library} below version {cap}, and none of those releases has a wheel for {running}."
        )
    return f"{reason} Use Python {first[0]}.{first[1] - 1} or earlier for this feature."
