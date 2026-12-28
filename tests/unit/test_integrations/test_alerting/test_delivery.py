"""Where an alert really goes at the time it is sent.

The daemon checks the address of a channel once, at the start, and can then run for months.
"""

from __future__ import annotations

import smtplib
import socket
import threading
from collections.abc import Iterator
from datetime import date
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

import pytest
from evidentia_core import network_guard
from evidentia_core.conmon import CycleObservation, get_cadence
from evidentia_core.conmon.calendar import CycleAttentionState
from evidentia_core.network_guard import OfflineViolationError, SSRFBlockedError, offline_mode
from evidentia_integrations.alerting import SMTPAlertChannel, SMTPConfig, WebhookAlertChannel, WebhookConfig

PUBLIC_IP = "93.184.216.34"
METADATA_IP = "169.254.169.254"
_PRISTINE_GETADDRINFO = socket.getaddrinfo


@pytest.fixture(autouse=True)
def _isolate_pin() -> Iterator[None]:
    """Reset the process-level wrapper around getaddrinfo, which the pin installs."""

    def reset() -> None:
        socket.getaddrinfo = _PRISTINE_GETADDRINFO
        network_guard._GETADDRINFO_DELEGATE = _PRISTINE_GETADDRINFO
        if hasattr(network_guard._pin_state, "hosts"):
            network_guard._pin_state.hosts.clear()

    reset()
    yield
    reset()


@pytest.fixture
def alert() -> CycleObservation:
    cadence = get_cadence("nist-800-53-rev5-ca7")
    assert cadence is not None
    return CycleObservation(
        cadence=cadence,
        last_completed=date(2025, 1, 1),
        next_due=date(2025, 2, 1),
        state=CycleAttentionState.OVERDUE,
        days_until_due=-469,
    )


class _Resolver:
    """Answers with one address after the other, and then always with the last."""

    def __init__(self, *addresses: str) -> None:
        self._addresses = list(addresses)

    def __call__(self, host: str, port: Any, *_: Any, **__: Any) -> list[tuple[Any, ...]]:
        address = self._addresses.pop(0) if len(self._addresses) > 1 else self._addresses[0]
        return [(socket.AF_INET, socket.SOCK_STREAM, 0, "", (address, port or 0))]


@pytest.fixture
def dialed(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    """The addresses that a socket was told to connect to. None of the connections is made."""
    addresses: list[str] = []

    def connect(_: Any, address: Any) -> None:
        addresses.append(address[0])
        raise OSError("no connections in this test")

    monkeypatch.setattr(socket.socket, "connect", connect)
    return addresses


# ── Webhook ────────────────────────────────────────────────────────


def test_a_webhook_whose_name_moved_to_a_private_address_is_not_called(
    alert: CycleObservation, monkeypatch: pytest.MonkeyPatch, dialed: list[str]
) -> None:
    monkeypatch.setattr(socket, "getaddrinfo", _Resolver(PUBLIC_IP, METADATA_IP))
    channel = WebhookAlertChannel(WebhookConfig(url="https://hooks.example.com/in", secret="s"))
    with pytest.raises(SSRFBlockedError):
        channel.dispatch(alert)
    assert dialed == []


def test_a_webhook_is_called_at_the_address_that_was_checked(
    alert: CycleObservation, monkeypatch: pytest.MonkeyPatch, dialed: list[str]
) -> None:
    monkeypatch.setattr(socket, "getaddrinfo", _Resolver(PUBLIC_IP, PUBLIC_IP, METADATA_IP))
    channel = WebhookAlertChannel(WebhookConfig(url="https://hooks.example.com/in", secret="s"))
    with pytest.raises(RuntimeError, match="transport"):
        channel.dispatch(alert)
    assert dialed == [PUBLIC_IP]


@pytest.fixture
def proxied(monkeypatch: pytest.MonkeyPatch) -> None:
    for name in ("http_proxy", "https_proxy", "all_proxy"):
        monkeypatch.setenv(name, "http://192.0.2.8:3128")
    monkeypatch.delenv("no_proxy", raising=False)


@pytest.mark.parametrize("scheme", ["http", "https"])
def test_a_webhook_does_not_go_through_a_proxy_that_would_look_the_name_up_again(
    alert: CycleObservation, monkeypatch: pytest.MonkeyPatch, dialed: list[str], proxied: None, scheme: str
) -> None:
    def resolve(host: str, port: Any, *_: Any, **__: Any) -> list[tuple[Any, ...]]:
        address = host if host[0].isdigit() else PUBLIC_IP
        return [(socket.AF_INET, socket.SOCK_STREAM, 0, "", (address, port or 0))]

    monkeypatch.setattr(socket, "getaddrinfo", resolve)
    config = WebhookConfig(url=f"{scheme}://hooks.example.com/in", secret="s", allow_plaintext=True)
    with pytest.raises(RuntimeError) as error:
        WebhookAlertChannel(config).dispatch(alert)
    assert dialed == [PUBLIC_IP]
    assert "without a proxy" in str(error.value)


def test_a_private_webhook_is_not_given_to_a_proxy_offline(
    alert: CycleObservation, dialed: list[str], proxied: None
) -> None:
    config = WebhookConfig(url="http://10.1.2.3/in", secret="s", allow_plaintext=True, allow_private_network=True)
    with offline_mode(), pytest.raises(RuntimeError, match="transport"):
        WebhookAlertChannel(config).dispatch(alert)
    assert dialed == ["10.1.2.3"]


class _Receiver(BaseHTTPRequestHandler):
    location: str = ""

    def do_POST(self) -> None:
        self.server.received.append(self.path)  # type: ignore[attr-defined]
        self.rfile.read(int(self.headers.get("Content-Length", 0)))
        self.send_response(302 if self.path == "/moved" else 204)
        if self.path == "/moved":
            self.send_header("Location", self.server.location)  # type: ignore[attr-defined]
        self.end_headers()

    do_GET = do_POST

    def log_message(self, *args: Any) -> None:
        pass


@pytest.fixture
def receiver() -> Iterator[Any]:
    server: Any = ThreadingHTTPServer(("127.0.0.1", 0), _Receiver)
    server.received = []
    server.location = f"http://127.0.0.1:{server.server_port}/elsewhere"
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield server
    server.shutdown()
    server.server_close()
    thread.join(timeout=5)


def _local(receiver: Any, path: str) -> WebhookAlertChannel:
    url = f"http://127.0.0.1:{receiver.server_port}{path}"
    return WebhookAlertChannel(
        WebhookConfig(url=url, secret="s", allow_plaintext=True, allow_private_network=True, timeout_seconds=5)
    )


def test_a_webhook_does_not_follow_a_redirect(alert: CycleObservation, receiver: Any) -> None:
    with pytest.raises(RuntimeError, match="HTTP 302") as error:
        _local(receiver, "/moved").dispatch(alert)
    assert receiver.received == ["/moved"]
    assert "redirect" in str(error.value)


def test_a_private_webhook_that_the_operator_permits_still_works(alert: CycleObservation, receiver: Any) -> None:
    _local(receiver, "/in").dispatch(alert)
    with offline_mode():
        _local(receiver, "/in").dispatch(alert)
    assert receiver.received == ["/in", "/in"]


def test_a_public_webhook_is_refused_offline(
    alert: CycleObservation, monkeypatch: pytest.MonkeyPatch, dialed: list[str]
) -> None:
    monkeypatch.setattr(socket, "getaddrinfo", _Resolver(PUBLIC_IP))
    channel = WebhookAlertChannel(WebhookConfig(url="https://hooks.example.com/services/made-up-path", secret="s"))
    with offline_mode(), pytest.raises(OfflineViolationError) as error:
        channel.dispatch(alert)
    assert dialed == []
    # The path of such an address is often a secret, and the daemon logs this error.
    assert "made-up-path" not in str(error.value)


# ── Mail ───────────────────────────────────────────────────────────


def _mail(host: str) -> SMTPAlertChannel:
    return SMTPAlertChannel(
        SMTPConfig(
            host=host,
            port=587,
            username="reader",
            password="made-up",
            sender="alerts@example.com",
            recipients=["oncall@example.com"],
        )
    )


def test_a_public_mail_server_is_refused_offline(
    alert: CycleObservation, monkeypatch: pytest.MonkeyPatch, dialed: list[str]
) -> None:
    monkeypatch.setattr(socket, "getaddrinfo", _Resolver(PUBLIC_IP))
    with offline_mode(), pytest.raises(OfflineViolationError):
        _mail("smtp.example.com").dispatch(alert)
    assert dialed == []


@pytest.mark.parametrize("host", ["10.0.0.25", "::1"])
def test_a_mail_server_on_the_own_network_is_used_offline(
    alert: CycleObservation, dialed: list[str], host: str
) -> None:
    with offline_mode(), pytest.raises(OSError, match="no connections in this test"):
        _mail(host).dispatch(alert)
    assert dialed == [host]


def test_a_webhook_with_an_ipv6_address_is_called_there(alert: CycleObservation, dialed: list[str]) -> None:
    host = "2606:2800:21f:cb07:6820:80da:af6b:8b2c"
    channel = WebhookAlertChannel(WebhookConfig(url=f"https://[{host}]/in", secret="s"))
    with pytest.raises(RuntimeError, match="transport"):
        channel.dispatch(alert)
    assert dialed == [host]


def test_the_mail_password_goes_only_to_a_server_with_the_right_certificate(
    alert: CycleObservation, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The certificate check is what holds when the name of the server leads somewhere else."""
    contexts: list[Any] = []

    class Server:
        def __init__(self, **_: Any) -> None:
            pass

        def __enter__(self) -> Server:
            return self

        def __exit__(self, *_: object) -> None:
            pass

        def ehlo(self) -> None:
            pass

        def has_extn(self, _: str) -> bool:
            return True

        def starttls(self, *, context: Any) -> None:
            contexts.append(context)
            raise smtplib.SMTPException("the certificate does not fit")

        def login(self, *_: str) -> None:
            raise AssertionError("the password was sent")

    monkeypatch.setattr(smtplib, "SMTP", Server)
    with pytest.raises(smtplib.SMTPException):
        _mail("smtp.example.com").dispatch(alert)
    assert contexts[0].check_hostname is True
    assert contexts[0].verify_mode.name == "CERT_REQUIRED"
