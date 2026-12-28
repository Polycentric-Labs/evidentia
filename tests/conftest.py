"""What every test in this repository needs."""

import socket
from collections.abc import Iterator

import pytest
from evidentia_core import network_guard


@pytest.fixture(autouse=True)
def _resolver_of_the_system() -> Iterator[None]:
    """Give the next test the resolver that this one found.

    The guard against private addresses puts a wrapper into ``socket``, which stays there and passes a name on to the
    resolver that was there before. If that was the fake of a test, every later test would get its answers.
    """
    lookup, delegate = socket.getaddrinfo, network_guard._GETADDRINFO_DELEGATE
    yield
    socket.getaddrinfo = lookup
    network_guard._GETADDRINFO_DELEGATE = delegate
