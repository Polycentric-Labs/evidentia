"""AuthProvider plugin contract (v0.8.0 P0.4).

Pluggable authentication backends for ``evidentia serve``.
Without one, the API lets in callers on the server's own machine
and answers everybody else with a 401. Operators that serve
other machines wire up an ``AuthProvider`` implementation.

OSS reference implementation: ``LocalTokenAuthProvider``
(token-file-based; reads a token from a file specified at
runtime; matches a single bearer token in incoming requests).

Out-of-tree implementations can check any credential that
arrives in the ``Authorization`` header, such as an OAuth access
token. A login by cookie or client certificate goes in front of
the API as middleware (``evidentia_api.caller.named_identity``).
"""

from __future__ import annotations

from evidentia_core.plugins.auth._base import (
    AuthProvider,
    AuthResult,
)
from evidentia_core.plugins.auth.local_token import (
    LocalTokenAuthProvider,
)

__all__ = [
    "AuthProvider",
    "AuthResult",
    "LocalTokenAuthProvider",
]
