"""Response headers that limit what a browser does with a page of this server.

``EVIDENTIA_API_SECURITY_HEADERS`` and the flag pair ``--security-headers`` /
``--no-security-headers`` of ``evidentia serve`` choose between three sets:

- **Unset**, the default: all of :data:`SECURITY_HEADERS` except
  Strict-Transport-Security.
- **1**, or ``--security-headers``, or a bind to a non-loopback address: all
  of them.
- **Any other value**, or ``--no-security-headers``: none. For a reverse proxy
  that sends a set of its own.

A loopback bind sends them too, because the bind says nothing about who opens
the console. A proxy on the same host is the recommended setup for several
people, and its server is bound to loopback. HSTS is the exception: it would
bind every subdomain of the proxy's name to https for a year, and only the
operator can know whether that is right.

The console holds the API token in memory, where any script of the page can
read it. So ``script-src`` allows the files of this server and nothing inline.
The interactive API documentation is written by FastAPI, loads its viewer from
a CDN and starts it with an inline script. Those two pages get a policy of
their own, with a hash of the script they contain. They hold no token.
"""

from __future__ import annotations

import base64
import hashlib
import os
from collections.abc import AsyncIterable, Awaitable, Callable, Mapping

from starlette._utils import get_route_path
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.requests import Request
from starlette.responses import Response

SECURITY_HEADERS_ENV = "EVIDENTIA_API_SECURITY_HEADERS"
HSTS = "Strict-Transport-Security"

# `unsafe-inline` for styles is what Tailwind and the style attributes of the
# console need. `data:` is for the inline icons and fonts of the build.
_POLICY: dict[str, str] = {
    "default-src": "'self'",
    "script-src": "'self'",
    "style-src": "'self' 'unsafe-inline'",
    "img-src": "'self' data:",
    "font-src": "'self' data:",
    "connect-src": "'self'",
    # The modern replacement for X-Frame-Options, which older browsers need.
    "frame-ancestors": "'none'",
    "base-uri": "'self'",
    "form-action": "'self'",
}

# What each documentation page of FastAPI loads from elsewhere.
_FAVICON = "https://fastapi.tiangolo.com/img/favicon.png"
_DOCUMENTATION_SOURCES: dict[str, dict[str, str]] = {
    "/api/docs": {
        "script-src": "https://cdn.jsdelivr.net/npm/swagger-ui-dist@5/",
        "style-src": "https://cdn.jsdelivr.net/npm/swagger-ui-dist@5/",
        "img-src": _FAVICON,
    },
    "/api/redoc": {
        "script-src": "https://cdn.jsdelivr.net/npm/redoc@2/",
        "style-src": "https://fonts.googleapis.com/css",
        "font-src": "https://fonts.gstatic.com/s/",
        "img-src": f"{_FAVICON} https://cdn.redoc.ly/redoc/",
        "worker-src": "'self' blob:",
    },
}


def _policy(extra: Mapping[str, str] | None = None) -> str:
    directives = dict(_POLICY)
    for name, sources in (extra or {}).items():
        directives[name] = f"{directives.get(name, '')} {sources}".strip()
    return "; ".join(f"{name} {sources}" for name, sources in directives.items())


SECURITY_HEADERS: dict[str, str] = {
    "Content-Security-Policy": _policy(),
    "X-Frame-Options": "DENY",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "strict-origin-when-cross-origin",
    # A browser ignores this over plain http (RFC 6797 section 7.2).
    HSTS: "max-age=31536000; includeSubDomains",
    "Permissions-Policy": ("camera=(), microphone=(), geolocation=(), payment=(), usb=(), interest-cohort=()"),
}


def select_headers(enabled: bool | None) -> dict[str, str]:
    """Return the set to send. ``None`` asks :data:`SECURITY_HEADERS_ENV`."""
    if enabled is None:
        setting = os.environ.get(SECURITY_HEADERS_ENV, "").strip()
        if not setting:
            return {name: value for name, value in SECURITY_HEADERS.items() if name != HSTS}
        enabled = setting == "1"
    return dict(SECURITY_HEADERS) if enabled else {}


class SecurityHeadersMiddleware(BaseHTTPMiddleware):
    """Set the headers on every response, over whatever a route has set.

    A route that needs a looser policy belongs in ``_DOCUMENTATION_SOURCES``,
    where a review sees it, and not in a header of its own.
    """

    def __init__(
        self,
        app: object,
        headers: dict[str, str] | None = None,
    ) -> None:
        super().__init__(app)  # type: ignore[arg-type]
        self._headers = headers if headers is not None else SECURITY_HEADERS

    async def dispatch(
        self,
        request: Request,
        call_next: Callable[[Request], Awaitable[Response]],
    ) -> Response:
        response = await call_next(request)
        for name, value in self._headers.items():
            response.headers[name] = value
        sources = _DOCUMENTATION_SOURCES.get(get_route_path(request.scope))
        if sources and "Content-Security-Policy" in self._headers:
            # call_next() always answers with a stream, whatever the route returned.
            return await _with_page_policy(response, response.body_iterator, sources)  # type: ignore[attr-defined]
        return response


async def _with_page_policy(response: Response, stream: AsyncIterable[bytes], sources: Mapping[str, str]) -> Response:
    """Allow a documentation page its sources and the inline scripts that it contains.

    The hash is taken from the page as served, because its script names the path
    below which the server is mounted.
    """
    body = b"".join([chunk async for chunk in stream])
    hashes = [
        f"'sha256-{base64.b64encode(hashlib.sha256(script).digest()).decode()}'"
        for script in (part.partition(b"</script>")[0] for part in body.split(b"<script>")[1:])
    ]
    script_src = " ".join([sources["script-src"], *hashes])
    page = Response(content=body, status_code=response.status_code, headers=dict(response.headers))
    page.headers["Content-Security-Policy"] = _policy({**sources, "script-src": script_src})
    return page


def should_enable_for_host(host: str) -> bool:
    """Return whether ``evidentia serve`` sends the full set for this bind address.

    True for any non-loopback address, where the operator has opted into
    network exposure.
    """
    return host not in ("127.0.0.1", "localhost", "::1")
