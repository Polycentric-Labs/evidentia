"""Tests for the list of hosts that the server may send its own credentials to."""

from __future__ import annotations

import re
from pathlib import Path
from urllib.parse import urlparse

import pytest
from evidentia_core.security.egress import (
    ALLOWED_HOSTS_ENV,
    DEFAULT_HOSTS,
    INTEGRATIONS,
    EgressAllowlist,
    EgressSettingError,
    ForeignRedirectError,
    HostNotAllowedError,
    UnclearTargetError,
    foreign_origin,
    normalize_host,
    redirect_origin,
    refuse_foreign_redirect,
    snowflake_host,
)


def _allow(setting: str = "") -> EgressAllowlist:
    return EgressAllowlist.parse(setting)


# ── Reading the setting ────────────────────────────────────────────


@pytest.mark.parametrize("setting", ["", "  ", ",", " , ,"])
def test_an_empty_setting_leaves_only_the_defaults(setting: str) -> None:
    allowlist = _allow(setting)
    assert allowlist.http_target("vanta", "https://api.vanta.com").operator_listed is False
    with pytest.raises(HostNotAllowedError):
        allowlist.http_target("vanta", "https://vanta.example.com")


def test_an_entry_adds_to_the_default_of_its_integration_only() -> None:
    allowlist = _allow("vanta=vanta.example.com")
    assert allowlist.http_target("vanta", "https://vanta.example.com").operator_listed is True
    assert allowlist.http_target("vanta", "https://api.vanta.com").operator_listed is False
    with pytest.raises(HostNotAllowedError):
        allowlist.http_target("drata", "https://vanta.example.com")


@pytest.mark.parametrize(
    "setting",
    [
        "vantaa=api.example.com",
        "VANTA=api.example.com",
        "sql=db.example.com",
        "*=api.example.com",
        "=api.example.com",
        "vanta",
        "vanta=",
        "api.example.com",
        "vanta=*",
        "vanta=*.",
        "vanta=*.com",
        "vanta=a.*.example.com",
        "vanta=*example.com",
        "vanta=**.example.com",
        "vanta=api.example.com/path",
        "vanta=api.example.com/",
        "vanta=https://api.example.com/v1",
        "vanta=ftp://api.example.com",
        "vanta=user@api.example.com",
        "vanta=api.example.com:",
        "vanta=api.example.com:0",
        "vanta=api.example.com:65536",
        "vanta=api.example.com:https",
        "vanta=api.example.com:443:443",
        "vanta=api example.com",
        "vanta=api..example.com",
        "vanta=.example.com",
        "vanta=2130706433",
        "vanta=0x7f.0.0.1",
        "vanta=127.0.0.01",
        "vanta=10.0.0.0/8",
        "vanta=*.0.0.1",
        "vanta=2001:db8::1",
        "vanta=[2001:db8::1",
        "vanta=api.example.com;drata=api.example.com",
        "postgres=postgres://db.example.com",
        "postgres=http://db.example.com",
        "snowflake=https://acme.example.com",
        "okta=http://login.example.com",
        "tableau=http://tableau.example.com:8000",
        "ocsf=http://feeds.example.com:8080",
    ],
)
def test_an_unknown_name_or_malformed_entry_is_refused(setting: str) -> None:
    with pytest.raises(EgressSettingError, match=ALLOWED_HOSTS_ENV):
        _allow(setting)


def test_the_refusal_of_an_unknown_name_lists_the_known_ones() -> None:
    with pytest.raises(EgressSettingError) as caught:
        _allow("vantaa=api.example.com")
    for name in INTEGRATIONS:
        assert name in str(caught.value)


def test_one_bad_entry_among_good_ones_is_refused() -> None:
    with pytest.raises(EgressSettingError, match="drata="):
        _allow("vanta=api.example.com,drata=")


def test_the_setting_comes_from_the_environment(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv(ALLOWED_HOSTS_ENV, " postgres = db.internal , okta=login.example.com")
    allowlist = EgressAllowlist.from_environment()
    assert allowlist.sql_target("postgres", "postgres://reader@db.internal/app").operator_listed is True
    assert allowlist.http_target("okta", "https://login.example.com").operator_listed is True


# ── Defaults ───────────────────────────────────────────────────────


@pytest.mark.parametrize(
    ("integration", "url"),
    [
        ("vanta", "https://api.vanta.com"),
        ("vanta", "https://api.vanta-gov.com"),
        ("drata", "https://public-api.drata.com"),
        ("drata", "https://public-api.eu.drata.com"),
        ("drata", "https://public-api.apac.drata.com"),
        ("bitsight", "https://api.bitsighttech.com"),
        ("securityscorecard", "https://api.securityscorecard.io"),
        ("google-workspace", "https://admin.googleapis.com"),
        ("github", "https://api.github.com"),
        ("powerbi", "https://api.powerbi.com/v1.0/myorg"),
        ("powerbi", "https://api.powerbigov.us/v1.0/myorg"),
        ("okta", "https://acme.okta.com"),
        ("okta", "https://acme.oktapreview.com"),
        ("okta", "https://acme.okta-emea.com"),
        ("okta", "https://acme.okta-gov.com"),
        ("okta", "https://acme.okta.mil"),
        ("databricks", "https://acme.cloud.databricks.com"),
        ("databricks", "https://adb-1.2.azuredatabricks.net"),
        ("databricks", "https://1.0.gcp.databricks.com"),
        ("databricks", "https://acme.cloud.databricks.us"),
        ("databricks", "https://adb-1.2.databricks.azure.us"),
        ("tableau", "https://us-east-1.online.tableau.com"),
    ],
)
def test_the_documented_hosts_of_a_vendor_need_no_entry(integration: str, url: str) -> None:
    target = _allow().http_target(integration, url)
    assert (target.url, target.operator_listed) == (url, False)


@pytest.mark.parametrize(
    ("integration", "url"),
    [
        ("okta", "https://evilokta.com"),
        ("okta", "https://okta.com"),
        ("okta", "https://okta.com.example.com"),
        ("okta", "https://acme.okta.com.example.com"),
        ("okta", "https://acme.okta.co"),
        ("okta", "https://acme-okta.com"),
        ("databricks", "https://cloud.databricks.com.example.com"),
        ("databricks", "https://acme.databricksapps.com"),
        ("tableau", "https://online.tableau.com.example.com"),
        ("vanta", "https://api.vanta.com.example.com"),
        ("vanta", "https://sub.api.vanta.com"),
        ("vanta", "https://vanta.com"),
        ("github", "https://github.example.com/api/v3"),
        ("github", "https://api.github.com:8443"),
    ],
)
def test_a_vendor_domain_matches_on_whole_labels_and_the_usual_port(integration: str, url: str) -> None:
    with pytest.raises(HostNotAllowedError):
        _allow().http_target(integration, url)


@pytest.mark.parametrize(
    "rest", ["/api/flo/aaaa/invoke", "/api/flo/aaaa/invoke?clientToken=aaaa", "/x", "/?x=", "?x=", "//"]
)
def test_a_default_host_of_okta_gets_no_path_from_the_request(rest: str) -> None:
    # Any customer of Okta can run a flow below this domain, and the flow reads the headers of the request.
    with pytest.raises(HostNotAllowedError, match="without a path") as caught:
        _allow().http_target("okta", f"https://trial-1.workflows.okta.com{rest}")
    assert caught.value.example == "okta=trial-1.workflows.okta.com"


def test_an_entry_of_the_operator_allows_a_path_for_okta() -> None:
    url = "https://gateway.example.com/okta"
    assert _allow("okta=gateway.example.com").http_target("okta", url).url == url
    assert _allow().http_target("okta", "https://acme.okta.com/").url == "https://acme.okta.com/"


@pytest.mark.parametrize("integration", ["postgres", "mysql", "mssql", "oracle"])
def test_a_self_hosted_target_has_no_default(integration: str) -> None:
    assert DEFAULT_HOSTS[integration] == ()
    with pytest.raises(HostNotAllowedError) as caught:
        _allow().sql_target(integration, f"{integration}://reader@db.example.com/app")
    refusal = caught.value
    assert refusal.setting == ALLOWED_HOSTS_ENV
    assert refusal.example == f"{integration}=db.example.com"
    assert ALLOWED_HOSTS_ENV in str(refusal)
    assert refusal.example in str(refusal)


def test_the_example_repeats_a_port_that_is_not_the_usual_one() -> None:
    with pytest.raises(HostNotAllowedError) as caught:
        _allow().sql_target("postgres", "postgres://reader@db.example.com:6432/app")
    assert caught.value.example == "postgres=db.example.com:6432"


# ── Matching ───────────────────────────────────────────────────────


@pytest.mark.parametrize("host", ["a.example.com", "a.b.example.com", "A.Example.COM", "a.example.com."])
def test_a_wildcard_stands_for_one_or_more_labels(host: str) -> None:
    assert _allow("github=*.example.com").http_target("github", f"https://{host}").operator_listed is True


@pytest.mark.parametrize("host", ["example.com", "badexample.com", "a.example.com.evil.test", "a.example.co"])
def test_a_wildcard_stands_for_nothing_else(host: str) -> None:
    with pytest.raises(HostNotAllowedError):
        _allow("github=*.example.com").http_target("github", f"https://{host}")


def test_a_port_in_the_entry_is_the_only_port_it_allows() -> None:
    allowlist = _allow("postgres=db.example.com:6432")
    assert allowlist.sql_target("postgres", "postgres://r@db.example.com:6432/app").port == 6432
    for uri in ("postgres://r@db.example.com/app", "postgres://r@db.example.com:5432/app"):
        with pytest.raises(HostNotAllowedError):
            allowlist.sql_target("postgres", uri)


def test_an_entry_without_a_port_allows_the_usual_port_only() -> None:
    allowlist = _allow("postgres=db.example.com")
    assert allowlist.sql_target("postgres", "postgres://r@db.example.com/app").port == 5432
    with pytest.raises(HostNotAllowedError):
        allowlist.sql_target("postgres", "postgres://r@db.example.com:22/app")


def test_plain_http_needs_an_entry_that_says_so() -> None:
    with pytest.raises(HostNotAllowedError, match="http://"):
        _allow("vanta=vanta.example.com").http_target("vanta", "http://vanta.example.com")
    allowlist = _allow("vanta=http://vanta.example.com")
    assert allowlist.http_target("vanta", "http://vanta.example.com/v1").url == "http://vanta.example.com/v1"
    with pytest.raises(HostNotAllowedError):
        allowlist.http_target("vanta", "https://vanta.example.com")


@pytest.mark.parametrize("integration", ["okta", "tableau", "ocsf"])
def test_no_entry_is_suggested_for_plain_http_where_none_can_help(integration: str) -> None:
    allowlist = _allow(f"{integration}=host.example.com")
    with pytest.raises(UnclearTargetError, match="https://") as caught:
        allowlist.http_target(integration, "http://host.example.com")
    assert ALLOWED_HOSTS_ENV not in str(caught.value)


def test_a_default_host_is_never_reached_over_plain_http() -> None:
    with pytest.raises(HostNotAllowedError):
        _allow().http_target("vanta", "http://api.vanta.com")
    with pytest.raises(HostNotAllowedError):
        _allow().http_target("vanta", "http://api.vanta.com:443")


# ── Normalization ──────────────────────────────────────────────────


@pytest.mark.parametrize(
    ("raw", "normal"),
    [
        ("API.Vanta.COM", "api.vanta.com"),
        ("api.vanta.com.", "api.vanta.com"),
        ("192.0.2.1", "192.0.2.1"),
        ("[2001:DB8:0:0::1]", "2001:db8::1"),
        ("b\u00fccher.example", "xn--bcher-kva.example"),
        ("B\u00dcCHER.example", "xn--bcher-kva.example"),
        ("xn--bcher-kva.example", "xn--bcher-kva.example"),
        ("my_db.internal", "my_db.internal"),
        ("db", "db"),
    ],
)
def test_a_host_gets_one_spelling(raw: str, normal: str) -> None:
    assert normalize_host(raw) == normal


@pytest.mark.parametrize(
    "raw",
    [
        "",
        ".",
        "a..b",
        ".a",
        "a.example..",
        "2130706433",
        "0x7f000001",
        "0x7f.1",
        "127.1",
        "0177.0.0.1",
        "127.0.0.01",
        "1.2.3.4.5",
        "256.1.1.1",
        "example.1",
        "example.0x1",
        "\uff45xample.com",
        "stra\u00dfe.example",
        "exa\u00admple.com",
        "example\u3002com",
        "a%2eexample.com",
        "a b",
        "a\tb",
        "a\\b",
        "a/b",
        "a@b",
        "a#b",
        "a?b",
        "a,b",
        "a:1",
        "-a.example",
        "2001:db8::1",
        "[2001:db8::1%eth0]",
        "[127.0.0.1]",
        "[]",
        "a" * 64 + ".example",
        ".".join(["abcdefgh"] * 29),
    ],
)
def test_a_host_that_programs_read_differently_is_refused(raw: str) -> None:
    with pytest.raises(UnclearTargetError):
        normalize_host(raw)


@pytest.mark.parametrize(
    "url",
    [
        "api.vanta.com",
        "//api.vanta.com",
        "ftp://api.vanta.com",
        "file:///etc/passwd",
        "https:api.vanta.com",
        "https:///api.vanta.com",
        "https://",
        "https://api.vanta.com@evil.example.com",
        "https://evil.example.com\\@api.vanta.com",
        "https://evil.example.com#@api.vanta.com",
        "https://api.vanta.com\\.evil.example.com",
        "https://api.vanta.com\n.evil.example.com",
        "https://api.vanta.com ",
        "https://user:password@api.vanta.com",
        "https://user@api.vanta.com",
        "https://api.vanta.com:",
        "https://api.vanta.com:99999",
        "https://api.vanta.com:4 43",
        "https://api.vanta.com:\u0664\u0664\u0663",
        "https://api.vanta.com/\u2028",
        "https://api.vanta.com/#part",
    ],
)
def test_an_address_that_programs_read_differently_is_refused(url: str) -> None:
    with pytest.raises(UnclearTargetError):
        _allow().http_target("vanta", url)


def test_a_refusal_does_not_repeat_a_password_from_the_address() -> None:
    with pytest.raises(UnclearTargetError) as caught:
        _allow().http_target("vanta", "https://user:hunter2@api.vanta.com")
    assert "hunter2" not in str(caught.value)


def test_the_target_holds_the_address_that_was_checked() -> None:
    target = _allow().http_target("vanta", "HTTPS://API.Vanta.com.:443/v1?a=b")
    assert target.url == "https://api.vanta.com/v1?a=b"
    assert (target.host, target.port, target.scheme) == ("api.vanta.com", 443, "https")


def test_an_ipv6_target_keeps_its_brackets() -> None:
    target = _allow("vanta=[2001:db8::1]:8443").http_target("vanta", "https://[2001:DB8:0::1]:8443")
    assert target.url == "https://[2001:db8::1]:8443"


# ── Connection strings ─────────────────────────────────────────────


def _db() -> EgressAllowlist:
    return _allow("postgres=db.example.com,mysql=db.example.com,mssql=db.example.com,oracle=db.example.com")


def test_a_postgres_uri_is_rebuilt_from_what_was_checked() -> None:
    target = _db().sql_target(
        "postgres", "postgresql://re%40der@DB.example.com/app?sslmode=require&application_name=evi%20dentia"
    )
    assert target.url == ("postgresql://re%40der@db.example.com:5432/app?sslmode=require&application_name=evi%20dentia")


@pytest.mark.parametrize(
    "uri",
    [
        "host=evil.example.com user=reader",
        "db.example.com",
        "postgres://reader@db.example.com,evil.example.com/app",
        "postgres://reader@evil.example.com:5432,db.example.com:5432/app",
        "postgres://good#@evil.example.com/app",
        "postgres://db.example.com?@evil.example.com/app",
        "postgres://db.example.com?application_name=x@evil.example.com/app",
        "postgres://a@evil.example.com@db.example.com/app",
        "postgres://db%2eexample.com/app",
        "postgres://%2Fvar%2Frun/app",
        "postgres:///app",
        "postgres://reader@/app",
        "postgres:///app?host=evil.example.com",
        "postgres://reader:secret@db.example.com/app",
        "mysql://reader@db.example.com/app",
        "postgres://reader@db.example.com/app#part",
        "postgres://reader@db.example.com/app?sslmode",
        "postgres://reader@db.example.com/app?sslmode=require&sslmode=disable",
    ],
)
def test_a_postgres_uri_that_leaves_doubt_about_the_host_is_refused(uri: str) -> None:
    with pytest.raises(UnclearTargetError):
        _db().sql_target("postgres", uri)


@pytest.mark.parametrize(
    "option",
    [
        "host",
        "hostaddr",
        "port",
        "service",
        "servicefile",
        "passfile",
        "password",
        "user",
        "dbname",
        "options",
        "sslpassword",
        "sslkeylogfile",
        "oauth_issuer",
        "requirepeer",
        "HOST",
        "h%6Fst",
        "sslcrldir",
        "nosuchoption",
    ],
)
def test_a_postgres_option_outside_the_known_ones_is_refused(option: str) -> None:
    with pytest.raises(UnclearTargetError):
        _db().sql_target("postgres", f"postgres://reader@db.example.com/app?{option}=x")


def test_a_postgres_uri_names_a_file_only_where_the_caller_of_the_check_permits_it() -> None:
    uri = "postgres://reader@db.example.com/app?sslrootcert=%2Fkeys%2Fca.crt&sslkey=client.key"
    with pytest.raises(UnclearTargetError, match="sslrootcert"):
        _db().sql_target("postgres", uri)

    asked: list[tuple[str, str]] = []

    def key_file(option: str, path: str) -> str:
        asked.append((option, path))
        return f"C:\\keys & more\\{path.rpartition('/')[2]}"

    target = _db().sql_target("postgres", uri, key_file=key_file)
    assert asked == [("sslrootcert", "/keys/ca.crt"), ("sslkey", "client.key")]
    assert target.url == (
        "postgres://reader@db.example.com:5432/app"
        "?sslrootcert=C:%5Ckeys%20%26%20more%5Cca.crt&sslkey=C:%5Ckeys%20%26%20more%5Cclient.key"
    )


def test_no_file_is_looked_at_for_a_host_that_is_not_allowed() -> None:
    def key_file(option: str, path: str) -> str:
        raise AssertionError((option, path))

    with pytest.raises(HostNotAllowedError):
        _allow().sql_target("postgres", "postgres://reader@db.example.com/app?sslkey=/x", key_file=key_file)


def test_the_certificates_of_the_system_are_not_a_file() -> None:
    target = _db().sql_target("postgres", "postgres://reader@db.example.com/app?sslrootcert=system")
    assert target.url == "postgres://reader@db.example.com:5432/app?sslrootcert=system"


@pytest.mark.parametrize(
    ("integration", "uri", "url"),
    [
        ("mysql", "mysql://reader@db.example.com/app", "mysql://reader@db.example.com:3306/app"),
        ("mssql", "mssql://reader@db.example.com:1433/app", "mssql://reader@db.example.com:1433/app"),
        ("oracle", "oracle://reader@db.example.com/orcl.example", "oracle://reader@db.example.com:1521/orcl.example"),
    ],
)
def test_the_other_databases_get_a_rebuilt_uri_too(integration: str, uri: str, url: str) -> None:
    assert _db().sql_target(integration, uri).url == url


@pytest.mark.parametrize(
    ("integration", "uri"),
    [
        ("mysql", "mysql://reader@db.example.com/app?local_infile=1"),
        ("mysql", "mysql://reader:secret@db.example.com/app"),
        ("mysql", "mysql://"),
        ("mssql", "mssql://reader@db.example.com/app;Server=evil.example.com"),
        ("mssql", "mssql://reader;Server=evil.example.com@db.example.com/app"),
        ("mssql", "mssql://reader@db.example.com/{app}"),
        ("mssql", "mssql://reader@db.example.com/app?driver=x"),
        ("oracle", "oracle://reader@db.example.com/orcl?wallet_location=/keys"),
        ("oracle", "oracle://reader@db.example.com/(DESCRIPTION=(ADDRESS=(HOST=evil.example.com)))"),
        ("oracle", "oracle://reader@db.example.com/orcl,evil.example.com"),
        ("oracle", "oracle://reader@db.example.com/orcl/x"),
    ],
)
def test_options_and_attributes_in_the_other_uris_are_refused(integration: str, uri: str) -> None:
    with pytest.raises(UnclearTargetError):
        _db().sql_target(integration, uri)


# urllib.parse, which the collectors use, raises for each of these: for a bracket, and for a character that has
# one of the separators of a URL in its compatibility form, such as the sign for "account of".
@pytest.mark.parametrize("integration", ["postgres", "mysql", "mssql", "oracle"])
@pytest.mark.parametrize("user", ["u[", "u]", "u[x]", "u\u2100", "u\uff20x", "u\uff1ax"])
def test_a_user_that_a_url_parser_rejects_is_refused_here(integration: str, user: str) -> None:
    with pytest.raises(UnclearTargetError):
        _db().sql_target(integration, f"{integration}://{user}@db.example.com/app")


@pytest.mark.parametrize("integration", ["postgres", "mysql", "mssql"])
def test_a_user_and_a_database_can_have_other_letters(integration: str) -> None:
    target = _db().sql_target(integration, f"{integration}://j\u00f6rg@db.example.com/pr\u00fcfung")
    parsed = urlparse(target.url)
    assert (parsed.username, parsed.hostname, parsed.path) == ("j\u00f6rg", "db.example.com", "/pr\u00fcfung")


# ── Snowflake accounts ─────────────────────────────────────────────


@pytest.mark.parametrize(
    ("account", "host"),
    [
        ("acme-prod", "acme-prod.snowflakecomputing.com"),
        ("acme.eu-central-1", "acme.eu-central-1.snowflakecomputing.com"),
        ("acme.cn-northwest-1.aws", "acme.cn-northwest-1.aws.snowflakecomputing.cn"),
        ("Acme_Prod", "acme_prod.snowflakecomputing.com"),
    ],
)
def test_the_host_of_a_snowflake_account_follows_the_driver(account: str, host: str) -> None:
    driver = pytest.importorskip("snowflake.connector.util_text")

    assert snowflake_host(account) == host
    assert driver.construct_hostname(None, account).lower() == host
    target = _allow().account_target("snowflake", account)
    assert (target.host, target.url, target.operator_listed) == (host, account, False)


@pytest.mark.parametrize(
    "account",
    [
        "",
        "https://evil.example.com",
        "evil.example.com/",
        "evil.example.com#",
        "a b",
        "acme.snowflakecomputing.com",
        "a..b",
    ],
)
def test_a_snowflake_account_that_is_no_account_is_refused(account: str) -> None:
    with pytest.raises(UnclearTargetError):
        _allow().account_target("snowflake", account)


def test_a_private_link_account_counts_as_listed_once_the_operator_lists_it() -> None:
    account = "acme.eu-central-1.privatelink"
    assert _allow().account_target("snowflake", account).operator_listed is False
    listed = _allow("snowflake=acme.eu-central-1.privatelink.snowflakecomputing.com")
    assert listed.account_target("snowflake", account).operator_listed is True


# ── Any public host ────────────────────────────────────────────────


def test_an_integration_without_a_credential_takes_any_https_host() -> None:
    target = _allow().http_target("ocsf", "https://feed.example.com/findings.json")
    assert target.operator_listed is False
    assert _allow("ocsf=feed.example.com").http_target("ocsf", "https://feed.example.com/x").operator_listed is True
    with pytest.raises(UnclearTargetError, match="https://"):
        _allow().http_target("ocsf", "http://feed.example.com/findings.json")


# ── Links and redirects ────────────────────────────────────────────


@pytest.mark.parametrize(
    ("url", "reason"),
    [
        ("https://api.example.com/next?page=2", None),
        ("https://API.example.com:443/next", None),
        ("https://evil.example.com/next", "host"),
        ("https://api.example.com.evil.test/next", "host"),
        ("https://api.example.com:8443/next", "port"),
        ("http://api.example.com/next", "scheme"),
        ("https://api.example.com@evil.test/next", "unclear"),
        ("https://api.example.com\\@evil.test/next", "unclear"),
        ("ftp://api.example.com/next", "unclear"),
        ("/next", "unclear"),
    ],
)
def test_a_link_to_another_origin_is_named_as_such(url: str, reason: str | None) -> None:
    assert foreign_origin(url, "https://api.example.com/v1") == reason


class _Response:
    def __init__(self, status_code: int, location: str | None) -> None:
        self.status_code = status_code
        self.url = "https://api.example.com/v1/things"
        self.headers = {} if location is None else {"location": location}
        self.closed = False

    def close(self) -> None:
        self.closed = True


#: urllib raises a ValueError for each of these, and other URL parsers find a host in them.
NOT_PARSEABLE = (
    "https://a[@evil.example.com/",
    "https://[evil.example.com/",
    "//[evil.example.com/",
    "https://a\u2100@evil.example.com/",
    "https://api.example.com\u2100.evil.example.com/",
)


@pytest.mark.parametrize("status", [301, 302, 303, 307, 308])
@pytest.mark.parametrize(
    "location",
    ["https://evil.example.com/", "http://api.example.com/", "//evil.example.com/x", *NOT_PARSEABLE],
)
def test_a_redirect_to_another_origin_is_refused(status: int, location: str) -> None:
    response = _Response(status, location)
    with pytest.raises(ForeignRedirectError):
        refuse_foreign_redirect(response)
    assert response.closed is True


@pytest.mark.parametrize(
    ("status", "location", "named"),
    [
        (302, "https://Evil.example.com/private?token=x", "https://evil.example.com:443"),
        (307, "http://api.example.com:8080/x", "http://api.example.com:8080"),
        (308, "/v2/things", "https://api.example.com:443"),
        (301, "https://user@evil.example.com/", "an address that has no single reading"),
        *((302, location, "an address that has no single reading") for location in NOT_PARSEABLE),
        (302, None, None),
        (304, "https://evil.example.com/", None),
        (200, "https://evil.example.com/", None),
    ],
)
def test_a_redirect_is_named_by_its_origin_only(status: int, location: str | None, named: str | None) -> None:
    assert redirect_origin(_Response(status, location)) == named


@pytest.mark.parametrize(
    ("status", "location"),
    [(302, "/v1/other"), (302, "https://api.example.com/v2"), (302, None), (200, "https://evil.example.com/")],
)
def test_another_answer_passes(status: int, location: str | None) -> None:
    response = _Response(status, location)
    assert refuse_foreign_redirect(response) is response
    assert response.closed is False


def test_the_guide_has_the_defaults_and_a_working_example_for_every_integration() -> None:
    guide = Path(__file__).parents[2] / "docs" / "wiki" / "2-guides" / "run-collectors.md"
    section = guide.read_text(encoding="utf-8").split("## Which hosts the server may contact")[1].split("###")[0]
    rows = [[cell.strip() for cell in line.strip("|").split("|")] for line in section.splitlines() if line[:1] == "|"]
    documented = {}
    for _, defaults, _, example in rows[2:]:
        name, host = example.strip("`").split("=")
        documented[name] = tuple(re.findall(r"`([^`]+)`", defaults))
        allowlist = EgressAllowlist.parse(f"{name}={host}")
        if name == "snowflake":
            target = allowlist.account_target(name, host.removesuffix(".snowflakecomputing.com"))
        elif name in {"postgres", "mysql", "mssql", "oracle"}:
            target = allowlist.sql_target(name, f"{name}://reader@{host}/app")
        else:
            target = allowlist.http_target(name, f"https://{host}/api")
        assert target.operator_listed, example
    assert documented | {"powerbi": DEFAULT_HOSTS["powerbi"]} == dict(DEFAULT_HOSTS)
    plain = re.findall(r"`([a-z-]+)=(http://[^`]+)`", section)
    assert plain
    for name, address in plain:
        assert EgressAllowlist.parse(f"{name}={address}").http_target(name, f"{address}/api").operator_listed
