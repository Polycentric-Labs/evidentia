"""Security primitives shared across the Evidentia stack.

The package collects defensive-coding helpers that protect Evidentia's
trust boundaries. Its modules:

- :mod:`paths` — path-traversal-safe filesystem helpers wrapping the
  ``pathlib`` resolution dance behind a single predicate, so call
  sites at API + CLI + collector boundaries can reject directory-
  traversal attempts uniformly.
- :mod:`file_lock` — cross-platform advisory file-locking
  (``fcntl.flock`` on POSIX, ``msvcrt.locking`` on Windows) for
  concurrent state-file read-modify-write coordination. The stores
  with one file per record use it through
  :func:`evidentia_core.record_files.locked_store`.
- :mod:`atomic_write`: ``atomic_write_text`` replaces a text file in
  one step, so that a reader never finds half of it.
- :mod:`egress`: the hosts that the API server may send its own
  credentials to, and the check that a link or a redirect stays on
  the same origin.

Future modules in this package may include input-sanitization helpers
for other surfaces (URL hosts, regex sources, archive extraction
entries, etc.). The package import keeps the namespace small;
prefer ``from evidentia_core.security.<mod> import <name>``
over deep aliasing through this ``__init__``.
"""

from evidentia_core.security.atomic_write import atomic_write_text
from evidentia_core.security.file_lock import FileLock, FileLockTimeout
from evidentia_core.security.paths import (
    PathTraversalError,
    validate_within,
)

__all__ = [
    "FileLock",
    "FileLockTimeout",
    "PathTraversalError",
    "atomic_write_text",
    "validate_within",
]
