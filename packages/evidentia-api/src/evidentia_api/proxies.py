"""Which proxies the server believes when they name the address of a caller.

``X-Forwarded-For`` comes with the request, so anybody can write it. The rate limit and the access log use the
address in it only when the connection comes from a proxy that the operator named in
``EVIDENTIA_TRUSTED_PROXIES``. ``EVIDENTIA_TRUST_PROXY_HEADERS=1`` without that list trusts a proxy on the same
machine and no other.

uvicorn has a setting of its own, ``FORWARDED_ALLOW_IPS``, which also trusts this machine unless it is changed.
"""

from __future__ import annotations

import ipaddress
import logging
import os
from typing import TYPE_CHECKING

from evidentia_api.caller import PEER_KEY

if TYPE_CHECKING:
    from starlette.types import ASGIApp, Receive, Scope, Send

logger = logging.getLogger(__name__)

TRUST_PROXY_HEADERS_ENV = "EVIDENTIA_TRUST_PROXY_HEADERS"
TRUSTED_PROXIES_ENV = "EVIDENTIA_TRUSTED_PROXIES"

_THIS_MACHINE = ("127.0.0.0/8", "::1/128")


def trusted_proxies() -> list[str]:
    """Return the networks in the operator's list. Raises ValueError for an entry that cannot be right."""
    networks: list[str] = []
    for entry in filter(None, (part.strip() for part in os.environ.get(TRUSTED_PROXIES_ENV, "").split(","))):
        try:
            network = ipaddress.ip_network(entry)
        except ValueError:
            raise ValueError(
                f"{TRUSTED_PROXIES_ENV}: {entry!r} is neither an IP address nor a network such as 10.0.0.0/8."
            ) from None
        if network.prefixlen == 0:
            raise ValueError(
                f"{TRUSTED_PROXIES_ENV}: {entry!r} names every address, so any caller could write its own address. "
                "List the addresses of the proxies."
            )
        networks.append(str(network))
    return networks


def resolve_proxies(trust_proxy_headers: bool | None) -> list[str]:
    """Return the networks whose forwarding headers count. An empty list means that none do.

    ``trust_proxy_headers`` is the argument of ``create_app()``. Without it the switch in the environment
    decides, and without that the list is enough.
    """
    listed = trusted_proxies()
    if trust_proxy_headers is None:
        switch = os.environ.get(TRUST_PROXY_HEADERS_ENV, "").strip()
        trust_proxy_headers = switch == "1" if switch else bool(listed)
    if not trust_proxy_headers:
        return []
    if not listed:
        logger.warning(
            "SECURITY: %s is on, and %s names no proxy. The server believes a proxy on this machine only. List the "
            "addresses or networks of the others, for example %s=10.0.0.5,192.0.2.0/24.",
            TRUST_PROXY_HEADERS_ENV,
            TRUSTED_PROXIES_ENV,
            TRUSTED_PROXIES_ENV,
        )
    return listed or list(_THIS_MACHINE)


class TrustedProxyMiddleware:
    """Take the address of the caller from the headers of a trusted proxy.

    The peer of the connection stays in the scope, because the rules for a local caller need that one.
    """

    def __init__(self, app: ASGIApp, *, networks: list[str]) -> None:
        from uvicorn.middleware.proxy_headers import ProxyHeadersMiddleware

        # A socket that takes IPv4 and IPv6 reports an IPv4 peer as ::ffff:10.0.0.5, which is in no IPv4 network.
        mapped = [
            f"::ffff:{network.network_address}/{96 + network.prefixlen}"
            for network in map(ipaddress.ip_network, networks)
            if network.version == 4
        ]
        self._app = ProxyHeadersMiddleware(app, trusted_hosts=[*networks, *mapped])  # type: ignore[arg-type]

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] in {"http", "websocket"}:
            scope[PEER_KEY] = scope.get("client")
        await self._app(scope, receive, send)  # type: ignore[arg-type]
