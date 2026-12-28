"""The HTTP session for vendor SDKs that are built on ``requests``."""

from __future__ import annotations

from typing import Any

from evidentia_core.security.egress import refuse_foreign_redirect


def same_origin_session() -> Any:
    """Return a session that refuses a redirect to another origin.

    The Tableau SDK repeats the sign-in with its secret at whatever address a redirect names, and so does MSAL
    after a 307. ``requests`` comes with either of them, so it is imported here only.
    """
    import requests

    session = requests.Session()
    session.hooks["response"].append(refuse_foreign_redirect)
    return session
