"""Who sent a request: the one answer every other check reads.

The answer comes from the request itself and never from the address the server was told to bind, so it
is the same under ``evidentia serve``, plain uvicorn, gunicorn and the container. A caller is

- *authenticated* when the configured AuthProvider accepted the credential, or when none is configured and
  a login in front of the API named the caller (:func:`named_identity`);
- *local* when no AuthProvider is configured, no login named the caller, and nothing about the request says
  that it came from anywhere but a program on this machine;
- *unauthenticated* in every other case.

A loopback peer address does not prove much on its own. A web page can point its own name at 127.0.0.1,
any site can send a request through the user's browser, and a proxy on this machine passes on requests
from elsewhere. Each condition in :func:`why_not_local` catches one of those.

A proxy on this machine gets past them all if it adds no forwarding header, speaks HTTP/1.1 and names a
loopback host. One that passes on the client's ``Host`` and a plain TCP forwarder have the same effect,
because the client can write ``Host: localhost``. Their requests look like those of a program on this
machine, so a server behind them needs a token or the loopback role ``deny``. A policy file overrides that
role: with one, its ``default_role`` has to be ``deny``.
"""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass
from enum import Enum
from typing import TYPE_CHECKING

from starlette.datastructures import Headers

if TYPE_CHECKING:
    from evidentia_core.plugins.auth import AuthResult
    from starlette.requests import Request
    from starlette.types import Scope


class CallerKind(str, Enum):
    AUTHENTICATED = "authenticated"
    LOCAL = "local"
    UNAUTHENTICATED = "unauthenticated"


@dataclass(frozen=True, slots=True)
class Caller:
    """Who sent the request. Only an authenticated caller has a ``principal``."""

    kind: CallerKind
    principal: str | None = None


# Headers that proxies, load balancers, CDNs and tunnels add on the way. A program on this machine has no
# reason to send one, so a single hit is enough and the value does not matter.
_FORWARDING_HEADERS = frozenset(
    {
        "cdn-loop",
        "client-ip",
        "fastly-client-ip",
        "fly-client-ip",
        "forwarded",
        "true-client-ip",
        "via",
        "x-azure-clientip",
        "x-client-ip",
        "x-cluster-client-ip",
        "x-real-ip",
    }
)
_FORWARDING_PREFIXES = ("cf-", "x-envoy-", "x-forwarded", "x-original-")

_HOST_AND_PORT = re.compile(r"(?:\[(?P<ipv6>[0-9A-Fa-f:.]+)\]|(?P<name>[0-9A-Za-z.-]+))(?::[0-9]{1,5})?")


def is_loopback_address(text: str) -> bool:
    """Return whether the text is an IP address in 127.0.0.0/8 or ::1."""
    try:
        address = ipaddress.ip_address(text)
    except ValueError:
        return False
    # A dual-stack socket reports an IPv4 peer as ::ffff:127.0.0.1, which Python 3.12 does not call loopback.
    return (getattr(address, "ipv4_mapped", None) or address).is_loopback


def _names_loopback(host_and_port: str) -> bool:
    match = _HOST_AND_PORT.fullmatch(host_and_port)
    if match is None:
        return False
    if match["ipv6"]:
        return ":" in match["ipv6"] and is_loopback_address(match["ipv6"])
    return match["name"].lower() == "localhost" or is_loopback_address(match["name"])


def _is_loopback_origin(origin: str) -> bool:
    scheme, _, host_and_port = origin.partition("://")
    return scheme.lower() in {"http", "https"} and _names_loopback(host_and_port)


def why_not_local(scope: Scope) -> str | None:
    """Name the first reason not to take the request for a local one, or return None.

    The text is for the server log and quotes nothing from the request.
    """
    peer = scope.get("client")
    if not peer or not peer[0]:
        return "the request has no peer address"
    if not is_loopback_address(peer[0]):
        return "the peer is not a loopback address"
    headers = Headers(scope=scope)
    # Checked whatever the peer is: with EVIDENTIA_TRUST_PROXY_HEADERS=1 the peer above is the leftmost
    # X-Forwarded-For entry, which the caller wrote.
    if any(name in _FORWARDING_HEADERS or name.startswith(_FORWARDING_PREFIXES) for name in headers):
        return "a forwarding header shows that it came through a proxy"
    # nginx before 1.29.7 speaks HTTP/1.0 to the server behind it unless it is told otherwise, and with a bare
    # proxy_pass nothing else gives it away. No browser and no current HTTP library speaks it by default.
    if scope.get("http_version") in {"0.9", "1.0"}:
        return "it uses HTTP/1.0, which older proxies speak and current clients do not"
    hosts = headers.getlist("host")
    if len(hosts) != 1 or not _names_loopback(hosts[0]):
        return "the Host header does not name a loopback host"
    if not all(_is_loopback_origin(origin) for origin in headers.getlist("origin")):
        return "the Origin header does not name a loopback host"
    if any("cross-site" in value.lower() for value in headers.getlist("sec-fetch-site")):
        return "the browser marked it as a cross-site request"
    return None


def named_identity(request: Request) -> str | None:
    """Return the name that a login in front of the API gave the caller, or None.

    An AuthProvider sees only the ``Authorization`` header. An operator whose login works another way, with a
    cookie for example, adds middleware in front of this application, and that writes the name to
    ``request.state.identity``. No client can write there. An empty name means that nobody has signed in.
    """
    identity = getattr(request.state, "identity", None)
    return identity if isinstance(identity, str) and identity.strip() else None


def classify(request: Request, credential: AuthResult | None, *, auth_configured: bool) -> Caller:
    """Work out who sent the request.

    ``credential`` is the AuthProvider's answer, or None when no provider was asked.
    """
    if credential is not None and credential.authenticated:
        return Caller(CallerKind.AUTHENTICATED, credential.principal)
    if auth_configured:
        return Caller(CallerKind.UNAUTHENTICATED)
    identity = named_identity(request)
    if identity is not None:
        return Caller(CallerKind.AUTHENTICATED, identity)
    return Caller(CallerKind.LOCAL if why_not_local(request.scope) is None else CallerKind.UNAUTHENTICATED)


def get_caller(request: Request) -> Caller:
    """Return who sent the request, as ``AuthProviderMiddleware`` stored it.

    A request the middleware never saw counts as unauthenticated.
    """
    caller = getattr(request.state, "caller", None)
    return caller if isinstance(caller, Caller) else Caller(CallerKind.UNAUTHENTICATED)
