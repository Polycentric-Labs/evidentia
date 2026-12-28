"""Which hosts the server may send its own credentials to.

A caller of the REST API names the system to collect from, and the server signs in there with a credential
that the caller never sees. So the caller must not decide where that credential goes. The operator does: each
integration has the documented hosts of its vendor as a default, and ``EVIDENTIA_COLLECTOR_ALLOWED_HOSTS``
adds others. Nothing in a request can add one.

Two programs can read one address differently, and a check of the first reading says nothing about the second.
Every check here therefore returns the address rebuilt from the parts it looked at, and callers connect to that
one, never to the text of the request. What has no single reading is refused.

The command line does not use this list. There the person who types the host also owns the credential.
"""

from __future__ import annotations

import ipaddress
import os
import re
import unicodedata
from collections.abc import Callable, Mapping
from dataclasses import dataclass, replace
from types import MappingProxyType
from typing import Any, Literal
from urllib.parse import quote, unquote, urljoin

ALLOWED_HOSTS_ENV = "EVIDENTIA_COLLECTOR_ALLOWED_HOSTS"

#: Default hosts, from the documentation of each vendor (read on 2026-12-27). ``*.`` stands for one or more
#: labels. An empty tuple means that there is no default: the operator has to name the host.
DEFAULT_HOSTS: Mapping[str, tuple[str, ...]] = MappingProxyType(
    {
        # https://developer.vanta.com/reference/overview: one host for the US, EU and AU regions, one for Vanta Gov.
        "vanta": ("api.vanta.com", "api.vanta-gov.com"),
        # https://developers.drata.com/api-docs/: North America, Europe, Asia-Pacific.
        "drata": ("public-api.drata.com", "public-api.eu.drata.com", "public-api.apac.drata.com"),
        # https://help.bitsighttech.com/hc/en-us/articles/231872628-API-Documentation-Overview
        "bitsight": ("api.bitsighttech.com",),
        # https://securityscorecard.readme.io/reference
        "securityscorecard": ("api.securityscorecard.io",),
        # https://developers.google.com/workspace/admin/directory/reference/rest
        "google-workspace": ("admin.googleapis.com",),
        # https://docs.github.com/en/rest/using-the-rest-api/getting-started-with-the-rest-api. GitHub Enterprise
        # Server and GHE.com have a host per customer and need an entry.
        "github": ("api.github.com",),
        # https://learn.microsoft.com/en-us/power-bi/developer/embedded/embed-sample-for-customers-national-clouds
        "powerbi": (
            "api.powerbi.com",
            "api.powerbigov.us",
            "api.high.powerbigov.us",
            "api.mil.powerbigov.us",
            "api.powerbi.cn",
        ),
        # https://help.okta.com/oie/en-us/content/topics/security/ip-address-allow-listing.htm
        "okta": ("*.okta.com", "*.oktapreview.com", "*.okta-emea.com", "*.okta-gov.com", "*.okta.mil"),
        # https://docs.snowflake.com/en/user-guide/admin-account-identifier, and docs.snowflake.cn for China.
        "snowflake": ("*.snowflakecomputing.com", "*.snowflakecomputing.cn"),
        # https://docs.databricks.com/aws/en/workspace/workspace-details and its editions for the other clouds,
        # https://docs.databricks.com/aws/en/security/privacy/gov-cloud, and for Azure Government
        # https://learn.microsoft.com/azure/databricks/resources/firewall-rules
        "databricks": (
            "*.cloud.databricks.com",
            "*.gcp.databricks.com",
            "*.azuredatabricks.net",
            "*.databricks.azure.cn",
            "*.databricks.azure.us",
            "*.cloud.databricks.us",
            "*.cloud.databricks.mil",
        ),
        # https://help.tableau.com/current/api/rest_api/en-us/REST/rest_api_concepts_auth.htm: the host of the pod.
        "tableau": ("*.online.tableau.com",),
        "postgres": (),
        "mysql": (),
        "mssql": (),
        "oracle": (),
        # No credential goes there, so any public host will do. An entry allows an internal one.
        "ocsf": (),
    }
)

INTEGRATIONS: tuple[str, ...] = tuple(DEFAULT_HOSTS)

_ANY_HOST = frozenset({"ocsf"})
#: The clients of these refuse plain HTTP by themselves, so an entry could not allow it.
_HTTPS_ONLY = frozenset({"ocsf", "okta", "tableau"})
#: At a default host of these a request may name no path. Any customer of Okta can put a flow behind one, and the
#: flow reads the headers of a request:
#: https://help.okta.com/wf/en-us/content/topics/workflows/function-reference/http/http_accept.htm
_NO_PATH = frozenset({"okta"})
_SQL_SCHEMES: Mapping[str, tuple[str, ...]] = {
    "postgres": ("postgres", "postgresql"),
    "mysql": ("mysql", "mariadb"),
    "mssql": ("mssql", "sqlserver"),
    "oracle": ("oracle",),
}
_SQL_PORTS = {"postgres": 5432, "mysql": 3306, "mssql": 1433, "oracle": 1521}
_NOT_HTTP = frozenset({*_SQL_SCHEMES, "snowflake"})
_HTTP_PORTS = {"https": 443, "http": 80}
_REDIRECTS = frozenset({301, 302, 303, 307, 308})

#: libpq options that name neither a host, nor a credential, nor a file. Anything else is refused, because
#: later versions of libpq add options and some of those contact another host.
_POSTGRES_OPTIONS = frozenset(
    {
        "application_name",
        "channel_binding",
        "client_encoding",
        "connect_timeout",
        "gssencmode",
        "keepalives",
        "keepalives_count",
        "keepalives_idle",
        "keepalives_interval",
        "ssl_max_protocol_version",
        "ssl_min_protocol_version",
        "sslmode",
        "sslnegotiation",
        "sslsni",
        "target_session_attrs",
        "tcp_user_timeout",
    }
)
_POSTGRES_FILES = frozenset({"sslcert", "sslcrl", "sslkey", "sslrootcert"})

_LABEL = re.compile(r"[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?")
_NUMERIC_LABEL = re.compile(r"[0-9]+|0x[0-9a-f]*")
_HOST_PORT = re.compile(r"(\[[^\[\]]*\]|[^:\[\]]+)(?::([0-9]{1,5}))?")
_HTTP_URL = re.compile(r"(https?)://([^/?#]*)(/[^?#]*)?(\?[^#]*)?", re.IGNORECASE)
_SQL_URI = re.compile(r"([a-z]+)://(?:([^/?#@]*)@)?([^/?#@]+)(?:/([^/?#@]*))?(?:\?([^#@]*))?", re.IGNORECASE)
_SNOWFLAKE_ACCOUNT = re.compile(r"[A-Za-z0-9_-]+(?:\.[A-Za-z0-9_-]+)*")
_ORACLE_SERVICE = re.compile(r"[A-Za-z0-9_.$-]+")
_ODBC_SPECIAL = re.compile(r"[;{}=]")
_URL_SEPARATORS = frozenset("/?#@:[]")


class EgressSettingError(ValueError):
    """The operator's setting has an unknown integration or a malformed entry."""


class UnclearTargetError(ValueError):
    """No entry can allow this address: it has no single reading, or a form that the integration never takes."""


class HostNotAllowedError(Exception):
    """The operator has not allowed this host for this integration.

    ``setting`` and ``example`` say what the operator would write to allow it.
    """

    def __init__(self, *, integration: str, target: str, example: str, reason: str) -> None:
        self.integration = integration
        self.target = target
        self.setting = ALLOWED_HOSTS_ENV
        self.example = example
        super().__init__(
            f"{reason} The operator of this server allows a host with the environment variable "
            f"{ALLOWED_HOSTS_ENV}, for example {ALLOWED_HOSTS_ENV}={example}"
        )


class ForeignRedirectError(Exception):
    """A server answered a request that carries a credential with a redirect to another origin."""


@dataclass(frozen=True)
class EgressTarget:
    """An address that passed the check. Connect to ``url``, not to the text that was checked."""

    integration: str
    scheme: str
    host: str
    port: int
    url: str
    operator_listed: bool


@dataclass(frozen=True)
class _Pattern:
    host: str
    subdomains: bool
    port: int
    scheme: str

    def matches(self, scheme: str, host: str, port: int) -> bool:
        if (scheme, port) != (self.scheme, self.port):
            return False
        return host.endswith(f".{self.host}") if self.subdomains else host == self.host


def normalize_host(raw: str) -> str:
    """Return the one spelling of a host name or address: ASCII, lower case, without a final dot.

    Raises :class:`UnclearTargetError` for a spelling that programs disagree about, such as a decimal,
    octal or shortened IPv4 address, or a name whose characters some of them replace.
    """
    if raw.startswith("["):
        try:
            address = ipaddress.IPv6Address(raw[1:-1] if raw.endswith("]") else "")
        except ValueError:
            address = None
        if address is None or address.scope_id is not None:
            raise UnclearTargetError("The host is not a complete IPv6 address in brackets.")
        return str(address)
    name = raw
    if not name.isascii():
        lowered = unicodedata.normalize("NFC", name).lower()
        try:
            name = lowered.encode("idna").decode("ascii")
            unchanged = name.encode("ascii").decode("idna") == lowered
        except UnicodeError:
            unchanged = False
        if not unchanged:
            raise UnclearTargetError("The host has characters that programs replace differently. Write it in punycode.")
    name = name.lower().removesuffix(".")
    labels = name.split(".")
    if len(name) > 253 or not all(_LABEL.fullmatch(label) for label in labels):
        raise UnclearTargetError("The address has no valid host name.")
    if _NUMERIC_LABEL.fullmatch(labels[-1]):
        try:
            return str(ipaddress.IPv4Address(name))
        except ValueError:
            raise UnclearTargetError("An IPv4 address needs four decimal numbers without leading zeros.") from None
    return name


def snowflake_host(account: str) -> str:
    """Return the host that the Snowflake driver connects to for ``account``."""
    labels = account.lower().split(".")
    ending = "cn" if len(labels) > 1 and labels[1].startswith("cn-") else "com"
    return f"{account.lower()}.snowflakecomputing.{ending}"


def _split_host_port(authority: str, default_port: int) -> tuple[str, int]:
    match = _HOST_PORT.fullmatch(authority)
    if match is None:
        raise UnclearTargetError("The address must name exactly one host, with an optional port number.")
    port = default_port if match[2] is None else int(match[2])
    if not 1 <= port <= 65535:
        raise UnclearTargetError("The port must be a number from 1 to 65535.")
    return normalize_host(match[1]), port


def _bracketed(host: str) -> str:
    return f"[{host}]" if ":" in host else host


def _host_port(host: str, port: int, default_port: int) -> str:
    return _bracketed(host) if port == default_port else f"{_bracketed(host)}:{port}"


def _refuse_odd_characters(text: str) -> None:
    if any(char == "\\" or char.isspace() or not char.isprintable() for char in text):
        raise UnclearTargetError("The address must not contain a space, a control character or a backslash.")


def _refuse_plain_http(integration: str, scheme: str) -> None:
    if scheme == "http" and integration in _HTTPS_ONLY:
        raise UnclearTargetError(f"The {integration} integration never uses plain HTTP. Use an https:// address.")


def _parse_http_url(url: str) -> tuple[str, str, int, str]:
    """Split a URL into scheme, host, port and the part after them."""
    _refuse_odd_characters(url)
    match = _HTTP_URL.fullmatch(url)
    if match is None:
        raise UnclearTargetError("The address must be a URL that starts with https:// and has no '#' part.")
    if "@" in match[2]:
        raise UnclearTargetError("The address must not contain a user name or a password.")
    rest = (match[3] or "") + (match[4] or "")
    if not rest.isascii():
        raise UnclearTargetError("The path of the address must be percent-encoded.")
    scheme = match[1].lower()
    host, port = _split_host_port(match[2], _HTTP_PORTS[scheme])
    return scheme, host, port, rest


class EgressAllowlist:
    """The hosts of each integration: the defaults of the vendors and the entries of the operator."""

    def __init__(self, entries: Mapping[str, tuple[_Pattern, ...]]) -> None:
        self._listed = dict(entries)
        self._defaults = {
            name: tuple(_parse_pattern(name, host) for host in hosts) for name, hosts in DEFAULT_HOSTS.items()
        }

    @classmethod
    def parse(cls, setting: str) -> EgressAllowlist:
        """Read ``integration=host[:port]`` entries, separated by commas.

        Raises :class:`EgressSettingError` for the first entry that is wrong. Leaving one out instead would
        only show up later, as a refusal that nobody expects.
        """
        entries: dict[str, list[_Pattern]] = {}
        for entry in filter(None, (part.strip() for part in setting.split(","))):
            name, equals, target = (part.strip() for part in entry.partition("="))
            if not equals or name not in DEFAULT_HOSTS:
                known = ", ".join(INTEGRATIONS)
                raise EgressSettingError(
                    f"{ALLOWED_HOSTS_ENV}: {entry!r} must be integration=host[:port], with one of these "
                    f"integrations: {known}."
                )
            try:
                entries.setdefault(name, []).append(_parse_pattern(name, target))
            except UnclearTargetError as error:
                raise EgressSettingError(f"{ALLOWED_HOSTS_ENV}: {entry!r} is not usable. {error}") from None
        return cls({name: tuple(patterns) for name, patterns in entries.items()})

    @classmethod
    def from_environment(cls) -> EgressAllowlist:
        """Read the setting of this process."""
        return cls.parse(os.environ.get(ALLOWED_HOSTS_ENV, ""))

    def http_target(self, integration: str, url: str) -> EgressTarget:
        """Check the address of an HTTP integration."""
        scheme, host, port, rest = _parse_http_url(url)
        _refuse_plain_http(integration, scheme)
        rebuilt = f"{scheme}://{_host_port(host, port, _HTTP_PORTS[scheme])}{rest}"
        target = self._check(integration, scheme, host, port, rebuilt)
        if integration in _NO_PATH and rest not in {"", "/"} and not target.operator_listed:
            raise _refusal(integration, scheme, host, port, path=True)
        return target

    def account_target(self, integration: str, account: str) -> EgressTarget:
        """Check a Snowflake account identifier, from which the driver builds the host."""
        if not _SNOWFLAKE_ACCOUNT.fullmatch(account) or ".snowflakecomputing." in f"{account.lower()}.":
            raise UnclearTargetError(
                "The account must be a Snowflake account identifier, such as acme-prod, without the domain."
            )
        return self._check(integration, "https", normalize_host(snowflake_host(account)), 443, account)

    def sql_target(
        self, integration: str, uri: str, *, key_file: Callable[[str, str], str] | None = None
    ) -> EgressTarget:
        """Check the connection string of a database.

        ``key_file`` gets the name and the path of an option that makes the driver open a file. It returns
        the path to use, or raises. Without it such an option is refused.
        """
        schemes = _SQL_SCHEMES[integration]
        _refuse_odd_characters(uri)
        match = _SQL_URI.fullmatch(uri)
        if match is None or match[1].lower() not in schemes:
            raise UnclearTargetError(
                f"The connection string must look like {schemes[0]}://user@host:{_SQL_PORTS[integration]}/database, "
                "with one host. Write a '@', '/', '?' or '#' in a name as its percent code."
            )
        scheme, user, authority, database, query = match.groups()
        if user is not None and ":" in user:
            raise UnclearTargetError("The connection string must not contain a password.")
        # The collectors read the string again with urllib.parse, which raises for these.
        if user is not None and not _URL_SEPARATORS.isdisjoint(unicodedata.normalize("NFKC", user)):
            raise UnclearTargetError("The user must not contain a bracket, or a character that stands for '/' or '@'.")
        host, port = _split_host_port(authority, _SQL_PORTS[integration])
        options = _postgres_options(query) if integration == "postgres" else {}
        if integration != "postgres" and query is not None:
            raise UnclearTargetError("The connection string of this database takes no options after a '?'.")
        # The ODBC driver gets these as text between semicolons, and a second Server= would win over the first.
        if integration == "mssql" and _ODBC_SPECIAL.search(f"{user or ''}{database or ''}"):
            raise UnclearTargetError("The user and the database must not contain ';', '=', '{' or '}'.")
        # The Oracle driver takes a whole connect descriptor in this place, with its own hosts.
        if integration == "oracle" and database and not _ORACLE_SERVICE.fullmatch(database):
            raise UnclearTargetError("The part after the host must be the name of an Oracle service.")
        rebuilt = f"{scheme.lower()}://" + (f"{user}@" if user is not None else "") + f"{_bracketed(host)}:{port}"
        rebuilt += f"/{database}" if database is not None else ""
        target = self._check(integration, scheme.lower(), host, port, rebuilt)
        # Only now, because looking at a path can already contact the computer that it names.
        for name, path in options.items():
            if name in _POSTGRES_FILES and path and (name, path) != ("sslrootcert", "system"):
                if key_file is None:
                    raise UnclearTargetError(f"The connection string must not name a file ({name}).")
                options[name] = key_file(name, path)
        text = "&".join(f"{name}={quote(value, safe='/:.,')}" for name, value in options.items())
        return replace(target, url=f"{rebuilt}?{text}") if text else target

    def _check(self, integration: str, scheme: str, host: str, port: int, url: str) -> EgressTarget:
        # A database has one transport, so its patterns carry the name of the integration.
        transport = integration if integration in _NOT_HTTP else scheme
        listed = any(pattern.matches(transport, host, port) for pattern in self._listed.get(integration, ()))
        usual = any(pattern.matches(transport, host, port) for pattern in self._defaults[integration])
        if integration in _ANY_HOST and scheme == "https":
            usual = True
        if not listed and not usual:
            raise _refusal(integration, transport, host, port)
        return EgressTarget(integration, scheme, host, port, url, listed)


def _refusal(integration: str, transport: str, host: str, port: int, *, path: bool = False) -> HostNotAllowedError:
    target = _host_port(host, port, _default_port(integration, transport))
    example = f"{integration}={'http://' if transport == 'http' else ''}{target}"
    reason = f"The {integration} integration must not connect to {target}."
    if transport == "http":
        reason = f"The {integration} integration must not connect to {target} without TLS."
    if path:
        reason = f"The {integration} integration must connect to {target} without a path in the address."
    return HostNotAllowedError(integration=integration, target=target, example=example, reason=reason)


def _default_port(integration: str, transport: str) -> int:
    return _SQL_PORTS.get(integration) or _HTTP_PORTS.get(transport, 443)


def _parse_pattern(integration: str, text: str) -> _Pattern:
    transport = integration if integration in _NOT_HTTP else "https"
    if "://" in text and integration not in _NOT_HTTP:
        transport, _, text = text.partition("://")
        if transport not in _HTTP_PORTS:
            raise UnclearTargetError("Only http:// and https:// can stand before the host.")
        _refuse_plain_http(integration, transport)
    subdomains = text.startswith("*.")
    host, port = _split_host_port(text.removeprefix("*."), _default_port(integration, transport))
    if subdomains and ("." not in host or _NUMERIC_LABEL.fullmatch(host.rpartition(".")[2])):
        raise UnclearTargetError("A '*.' needs a domain of at least two labels after it, such as *.example.com.")
    return _Pattern(host, subdomains, port, transport)


def _postgres_options(query: str | None) -> dict[str, str]:
    options: dict[str, str] = {}
    for part in query.split("&") if query else ():
        name, equals, value = part.partition("=")
        if not equals or name in options or name not in _POSTGRES_OPTIONS | _POSTGRES_FILES:
            raise UnclearTargetError(
                f"The connection string has an option that a request cannot set: {name[:40]!r}. "
                f"It can set each of these once: {', '.join(sorted(_POSTGRES_OPTIONS | _POSTGRES_FILES))}."
            )
        options[name] = unquote(value)
    return options


Origin = Literal["host", "scheme", "port", "unclear"]


def foreign_origin(url: str, base_url: str) -> Origin | None:
    """Say in what ``url`` leaves the origin of ``base_url``. ``None`` means that it stays there.

    Every client asks this before it follows a link or a redirect with a credential.
    """
    try:
        scheme, host, port, _ = _parse_http_url(url)
        base_scheme, base_host, base_port, _ = _parse_http_url(base_url)
    except UnclearTargetError:
        return "unclear"
    if host != base_host:
        return "host"
    if scheme != base_scheme:
        return "scheme"
    return None if port == base_port else "port"


def _redirect_target(response: Any) -> str | None:
    location = response.headers.get("location")
    if response.status_code not in _REDIRECTS or not location:
        return None
    try:
        return urljoin(str(response.url), str(location))
    except ValueError:
        # Other URL parsers do find a host in such an address. An empty one is unclear to every check here.
        return ""


def redirect_origin(response: Any) -> str | None:
    """Name where a redirect leads, or return ``None`` for any other answer.

    ``response`` can come from ``httpx`` or ``requests``. The name has no path and no query, because these can
    hold a secret and the message of an error can end up in a log.
    """
    target = _redirect_target(response)
    if target is None:
        return None
    try:
        scheme, host, port, _ = _parse_http_url(target)
    except UnclearTargetError:
        return "an address that has no single reading"
    return f"{scheme}://{_bracketed(host)}:{port}"


def describe_status(response: Any) -> str:
    """Return ``HTTP <status>``, and for a redirect also where it leads. For clients that follow none."""
    origin = redirect_origin(response)
    status = f"HTTP {response.status_code}"
    return status if origin is None else f"{status}, a redirect to {origin}, which was not followed"


def refuse_foreign_redirect(response: Any, *_: Any, **__: Any) -> Any:
    """Response hook for ``requests`` sessions of a vendor's SDK, which follow redirects by themselves."""
    target = _redirect_target(response)
    if target is not None and foreign_origin(target, response.url) is not None:
        response.close()
        raise ForeignRedirectError(
            f"The server answered with a redirect to another address, {redirect_origin(response)}. The request "
            "carries a credential, so it was not followed."
        )
    return response
