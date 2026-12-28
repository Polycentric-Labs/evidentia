"""Path-traversal-safe filesystem helpers.

The :func:`validate_within` helper is the canonical primitive for
guarding any filesystem access whose path is influenced by external
input — request bodies, URL path parameters, environment variables,
configuration files, or third-party data sources. Call sites that
compose a path from such input must validate the composed path
against a known-safe root *before* opening, reading, or writing the
file. This converts ``../traversal`` and absolute-path attacks into
``PathTraversalError`` at the trust boundary, where the caller can
return a 4xx and log the offending input.

Usage at FastAPI router boundaries::

    from evidentia_core.security.paths import (
        PathTraversalError,
        validate_within,
    )

    safe_root = get_gap_store_dir()
    candidate = safe_root / f"{user_supplied_key}.json"
    try:
        path = validate_within(candidate, safe_root)
    except PathTraversalError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return path.read_text(encoding="utf-8")

CodeQL's ``py/path-injection`` query knows this check by its form:
``os.path.realpath``, then ``str.startswith`` on the result. Keep that
form. ``Path.resolve`` and ``Path.is_relative_to`` check the same, but
the query does not know them and reports every file access behind them.
"""

from __future__ import annotations

import os
from pathlib import Path

__all__ = [
    "PathTraversalError",
    "validate_within",
]


class PathTraversalError(ValueError):
    """Raised when a candidate path resolves outside its safe root.

    Subclasses :class:`ValueError` so existing FastAPI exception
    handlers + CLI ``except (ValueError, ...):`` chains continue to
    handle the violation without code churn. The exception message
    is short + redacted (it does not echo the unsafe candidate back
    in full); callers that need to log the offending input should
    log it themselves at the call site.
    """


_EXTENDED_PREFIX = "\\\\?\\"


def _resolve(path: Path) -> str:
    """Resolve ``path``, also while another writer creates the folders above it.

    On Windows, ``os.path.realpath`` looks a missing path up twice. If its parent folder
    appears in between, the two answers differ, and Python then keeps the extended
    form, which starts with two backslashes, a question mark and a backslash. That
    form is never within a root that is written with a plain drive letter. The folder
    exists by the next call, so asking again settles it. An answer that stays
    extended is returned as it is, and the caller refuses it.
    """
    resolved = os.path.realpath(path)
    for _ in range(2):
        if str(path).startswith(_EXTENDED_PREFIX) or not resolved.startswith(_EXTENDED_PREFIX):
            break
        resolved = os.path.realpath(path)
    return resolved


def _on_another_share(path: Path, root: Path) -> bool:
    """Tell whether ``path`` names a network share, or a device of Windows, outside ``root``.

    Windows signs in to the host of a share as soon as a program asks about a path there, and
    ``os.path.realpath`` asks. A caller who may name a path could so make the server sign in to
    a host of their choice. This looks at the text of the path only. On a share, the path has to
    start with the permitted folder as the operator spells it, or as Windows does. A link that
    leads there from another folder of the share does not count.
    """
    text = os.path.normcase(path)
    if os.path.splitdrive(text)[0] and not text.startswith("\\\\"):
        return False  # It starts with a drive letter.
    # The root can be written with the drive letter that stands for this share.
    folders = (os.path.normcase(form).rstrip("\\") + "\\" for form in (os.path.abspath(root), _resolve(root)))
    return not any(f"{text}\\".startswith(folder) for folder in folders)


def _leads_elsewhere(path: str, inside: str) -> bool:
    """Tell whether opening ``path``, whose text starts with ``inside``, could end somewhere else.

    ``os.path.realpath`` gives up without a word at a link that leads back to itself
    (Python 3.12) and at a step that is longer than the system allows. The rest of the
    path then stays as it was, with any link in it. The system can still follow such a
    path, so no link may be left below the root. A junction of Windows does not count as
    a link, but Windows resolves a path as a whole, so there a second answer shows it.
    """
    if _resolve(Path(path)) != path:
        return True
    # The steps stay plain text. On Windows, os.path.join drops everything before a name like
    # "d:notes", and with Python 3.12 Path.relative_to does the same.
    step = inside
    for name in path.removeprefix(inside).split(os.sep):
        step += name
        if os.path.islink(step):
            return True
        step += os.sep
    return False


def validate_within(candidate: Path, safe_root: Path) -> Path:
    """Return ``candidate`` resolved if and only if it is within ``safe_root``.

    Resolves both paths to absolute form (following symlinks and
    collapsing ``..`` segments) without requiring either to exist on
    disk, then verifies the resolved candidate is identical to or a
    descendant of the resolved safe-root. Raises
    :class:`PathTraversalError` on violation.

    The function is intentionally ``strict=False`` on resolution so
    new-file paths (write destinations not yet created) are accepted
    — the safety check is on the resolved *parent chain*, not on
    file existence.

    Parameters
    ----------
    candidate:
        The path to check. Typically composed from external input
        (request body field, URL path parameter, env var).
    safe_root:
        The directory that ``candidate`` must lie within. Typically
        the application's user-data directory, gap-store directory,
        static-asset directory, or temp directory.

    Returns
    -------
    Path
        The resolved (absolute, symlink-followed) form of
        ``candidate``.

    Raises
    ------
    PathTraversalError
        If the resolved candidate is not equal to or a descendant of
        the resolved safe root.
    """
    if "\0" in str(candidate):
        raise PathTraversalError("Path contains a NUL character.")
    try:
        os.fsencode(candidate)
    except UnicodeEncodeError as error:
        # JSON can carry half of a surrogate pair. Linux and macOS have no file name for it.
        raise PathTraversalError("Path contains a character that no file name has.") from error
    if os.name == "nt":
        # os.path.abspath works on the text, as Windows would, and does not ask about the path. It puts a
        # name such as /??/UNC/host/share on the current drive. Python 3.12 would pass it on, and Windows
        # would go to the host. A name that is too long for this keeps its text and has no drive.
        candidate = Path(os.path.abspath(candidate))
        if _on_another_share(candidate, safe_root):
            raise PathTraversalError("Path resolves outside the permitted directory.")
    resolved = _resolve(candidate)
    root = _resolve(safe_root)
    if os.path.normcase(resolved) == os.path.normcase(root):
        return Path(root)
    # It ends with a separator, because "store-old" is not within "store". os.path.join(root, "")
    # would leave the separator out after the name of a Windows share.
    inside = root if root.endswith(os.sep) else root + os.sep
    # Windows ignores case, so the root counts in any spelling. The path takes over the one of the root.
    if os.path.normcase(resolved[: len(inside)]) == os.path.normcase(inside):
        resolved = inside + resolved[len(inside) :]
    if not resolved.startswith(inside):
        raise PathTraversalError("Path resolves outside the permitted directory.")
    if _leads_elsewhere(resolved, inside):
        raise PathTraversalError("Path resolves outside the permitted directory.")
    return Path(resolved)
