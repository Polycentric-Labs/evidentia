"""Unit tests for the Snowflake evidence collector (v0.7.8 P0.2).

Mocks the snowflake-connector-python connection at the cursor level —
no real Snowflake account required. Integration tests against a real
Snowflake account would require provisioned credentials and live
elsewhere (likely a manual playbook in `docs/cloud-dw-collectors.md`
since the collector is read-only and the cost of a free-tier
Snowflake account for CI is prohibitive).
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from evidentia_collectors.snowflake import (
    BLIND_SPOTS,
    COLLECTOR_ID,
    SnowflakeCollector,
    SnowflakeCollectorError,
)
from evidentia_core import _python_support
from evidentia_core.audit import CollectionContext, CollectionManifest
from evidentia_core.models.common import Severity
from evidentia_core.models.finding import ComplianceStatus, FindingStatus

# ── Mock cursor / connection infrastructure ────────────────────────


class _MockCursor:
    """Minimal snowflake-cursor stand-in. Routes by substring-match
    against the last query string seen via execute(); fetchone() /
    fetchall() return pre-canned rows. Supports the context-manager
    protocol (`with conn.cursor() as cur:`) of the real cursor."""

    def __init__(self, responses: dict[str, Any]) -> None:
        self._responses = responses
        self._last_query = ""
        self.executed: list[tuple[str, Any]] = []

    def __enter__(self) -> _MockCursor:
        return self

    def __exit__(self, *exc: Any) -> None:
        # Mirror snowflake-connector-python semantics — exiting the
        # context closes the cursor; closing twice is a no-op.
        self.close()

    def execute(self, query: str, params: Any = None) -> None:
        self._last_query = query
        self.executed.append((query, params))

    def fetchone(self) -> Any:
        for needle, value in self._responses.items():
            if needle in self._last_query:
                if isinstance(value, list):
                    return value[0] if value else None
                return value
        return None

    def fetchall(self) -> list[Any]:
        for needle, value in self._responses.items():
            if needle in self._last_query:
                return value if isinstance(value, list) else [value]
        return []

    def close(self) -> None:
        pass


class _MockConnection:
    """Minimal snowflake-connection stand-in."""

    def __init__(self, responses: dict[str, Any]) -> None:
        self._responses = responses
        self.closed = False

    def cursor(self) -> _MockCursor:
        return _MockCursor(self._responses)

    def close(self) -> None:
        self.closed = True


def _baseline_responses() -> dict[str, Any]:
    """Default responses representing a healthy Snowflake account."""
    now = datetime.now(UTC)
    return {
        # test_connection probe
        "CURRENT_ACCOUNT()": (
            "ACME-PROD",
            "EVIDENTIA_AUDIT_RO",
            "EVIDENTIA_AUDIT_RO",
            "8.0.0",
            "EVIDENTIA_AUDIT_WH",
        ),
        # LOGIN_HISTORY — a successful + a failed login
        "LOGIN_HISTORY": [
            (
                "ALICE",
                now - timedelta(days=1),
                "10.0.0.1",
                "PYTHON_DRIVER",
                "3.10",
                "PASSWORD",
                "DUO",
                "YES",  # IS_SUCCESS is VARCHAR; the connector returns str
                None,
                None,
            ),
            (
                "BOB",
                now - timedelta(days=2),
                "192.0.2.1",
                "BROWSER",
                "Chrome",
                "PASSWORD",
                None,
                "NO",
                "390100",
                "Incorrect username or password.",
            ),
        ],
        # USERS
        "FROM SNOWFLAKE.ACCOUNT_USAGE.USERS": [
            (
                "ALICE",
                "alice",
                "Alice Lastname",
                "alice@example.com",
                "false",  # disabled (VARIANT; the connector returns str)
                True,  # has_mfa
                False,  # has_password (key-pair only)
                True,  # has_rsa
                "ANALYST_ROLE",
                now - timedelta(days=1),  # last_success_login
                now - timedelta(days=180),
                "PERSON",
            ),
            (
                "BOB",
                "bob",
                "Bob Lastname",
                "bob@example.com",
                "false",  # disabled
                False,  # has_mfa  ← MFA gap
                True,  # has_password
                False,  # has_rsa
                "ANALYST_ROLE",
                now - timedelta(days=2),
                now - timedelta(days=10),
                None,  # no type set, which works like PERSON
            ),
            (
                "CAROL",
                "carol",
                "Carol Lastname",
                "carol@example.com",
                "true",  # disabled  ← disabled-account finding
                False,
                True,
                False,
                "PUBLIC",
                None,
                now - timedelta(days=400),
                "PERSON",
            ),
            (
                "DAVE",
                "dave",
                "Dave Lastname",
                "dave@example.com",
                "false",  # disabled
                True,
                False,  # service user — no password
                True,  # key-pair only
                "SERVICE_ROLE",
                None,  # never logged in  ← never-logged-in finding
                None,
                "SERVICE",
            ),
        ],
        # GRANTS_TO_USERS — Alice has analyst, Bob has analyst,
        # Eve has ACCOUNTADMIN (privileged grant)
        "GRANTS_TO_USERS": [
            ("ALICE", "ANALYST_ROLE", "USER", "SECURITYADMIN", now),
            ("BOB", "ANALYST_ROLE", "USER", "SECURITYADMIN", now),
            ("EVE", "ACCOUNTADMIN", "USER", "ACCOUNTADMIN", now),
        ],
        # SHOW NETWORK POLICIES
        "SHOW NETWORK POLICIES": [
            (now, "PROD_ALLOWLIST", "Production allowlist", 5, 0, "SECURITYADMIN"),
        ],
        # SHOW PARAMETERS LIKE 'NETWORK_POLICY'
        "SHOW PARAMETERS LIKE 'NETWORK_POLICY'": [
            (
                "NETWORK_POLICY",
                "PROD_ALLOWLIST",
                "",
                "ACCOUNT",
                "Network policy for the account",
                "STRING",
            ),
        ],
        # MASKING_POLICIES of the whole account: catalog, schema, name
        "MASKING_POLICIES": [
            ("ANALYTICS_DB", "PUBLIC", "PII_MASK"),
            ("RAW_DB", "PUBLIC", "PII_MASK"),
        ],
        # ROW_ACCESS_POLICIES of the whole account
        "ROW_ACCESS_POLICIES": [
            ("ANALYTICS_DB", "PUBLIC", "REGION_ROW_FILTER"),
            ("RAW_DB", "PUBLIC", "REGION_ROW_FILTER"),
        ],
    }


def _make_collector(
    responses: dict[str, Any] | None = None,
    **kwargs: Any,
) -> SnowflakeCollector:
    """Build a SnowflakeCollector with a mocked connection."""
    collector = SnowflakeCollector(
        account=kwargs.pop("account", "acme-prod"),
        user=kwargs.pop("user", "EVIDENTIA_AUDIT_RO"),
        password=kwargs.pop("password", "FAKE-PWD-FOR-TESTING-ONLY"),
        **kwargs,
    )
    # Inject the mock connection directly, bypassing _ensure_connected.
    collector._connection = _MockConnection(responses or _baseline_responses())
    return collector


# ── TestConstruction ───────────────────────────────────────────────


class TestConstruction:
    def test_construction_smoke(self) -> None:
        c = SnowflakeCollector(
            account="acme-prod",
            user="EVIDENTIA_AUDIT_RO",
            password="FAKE-PWD",
        )
        assert c._account == "acme-prod"
        assert c._user == "EVIDENTIA_AUDIT_RO"
        assert c._connection is None  # lazy-connect

    def test_default_login_window_is_90_days(self) -> None:
        c = SnowflakeCollector(
            account="acme-prod",
            user="u",
            password="p",
        )
        assert c._login_history_window_days == 90

    def test_custom_login_window(self) -> None:
        c = SnowflakeCollector(
            account="acme-prod",
            user="u",
            password="p",
            login_history_window_days=30,
        )
        assert c._login_history_window_days == 30

    def test_close_releases_connection(self) -> None:
        c = _make_collector()
        assert c._connection is not None
        c.close()
        assert c._connection is None

    def test_context_manager_calls_close(self) -> None:
        c = _make_collector()
        connection_before = c._connection
        assert connection_before is not None
        with c:
            assert c._connection is connection_before
        assert c._connection is None


# ── TestPublicSurface ──────────────────────────────────────────────


class TestPublicSurface:
    def test_collector_id(self) -> None:
        assert COLLECTOR_ID == "snowflake-scan"

    def test_blind_spots_minimum_count(self) -> None:
        # Confirm we explicitly disclose the documented latency,
        # private-preview, replication, policy-visibility,
        # password-deprecation, encryption-platform-managed, and
        # LOGIN_HISTORY-retention blind spots.
        assert len(BLIND_SPOTS) >= 7

    def test_blind_spots_have_required_fields(self) -> None:
        for bs in BLIND_SPOTS:
            assert "id" in bs
            assert "title" in bs
            assert "description" in bs
            assert bs["id"].startswith("EVIDENTIA-SNOWFLAKE-")

    def test_module_exports_typed_exceptions(self) -> None:
        # Re-export from public surface — ensures consumers can catch
        # the typed exceptions without importing the internal module.
        from evidentia_collectors.snowflake import (
            SnowflakeAuthError,
            SnowflakeCollectorError,
            SnowflakePermissionError,
            SnowflakeQueryError,
        )

        assert issubclass(SnowflakeAuthError, SnowflakeCollectorError)
        assert issubclass(SnowflakePermissionError, SnowflakeCollectorError)
        assert issubclass(SnowflakeQueryError, SnowflakeCollectorError)


# ── TestImportError ────────────────────────────────────────────────


class TestImportError:
    def test_lazy_import_error_message(self, monkeypatch: Any) -> None:
        """Without snowflake-connector-python installed, attempting
        connect surfaces a typed error pointing at the [snowflake]
        extra. We simulate the missing module via sys.modules pin."""
        import socket
        import sys

        monkeypatch.setattr(_python_support, "_RUNNING", (3, 14))
        monkeypatch.setattr(
            socket,
            "getaddrinfo",
            lambda *_args, **_kwargs: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("8.8.8.8", 443))],
        )

        # Save originals to restore.
        saved_snowflake = sys.modules.get("snowflake")
        saved_connector = sys.modules.get("snowflake.connector")
        sys.modules["snowflake"] = None  # type: ignore[assignment]
        sys.modules["snowflake.connector"] = None  # type: ignore[assignment]
        try:
            c = SnowflakeCollector(
                account="acme-prod",
                user="u",
                password="p",
            )
            with pytest.raises(SnowflakeCollectorError) as exc_info:
                c._ensure_connected()
            assert "[snowflake]" in str(exc_info.value)
        finally:
            if saved_snowflake is None:
                sys.modules.pop("snowflake", None)
            else:
                sys.modules["snowflake"] = saved_snowflake
            if saved_connector is None:
                sys.modules.pop("snowflake.connector", None)
            else:
                sys.modules["snowflake.connector"] = saved_connector

    def test_python_without_a_driver_release_gets_the_reason(self, monkeypatch: Any) -> None:
        """Where the extra installs nothing, the error must not send the user back to it."""
        import socket
        import sys

        monkeypatch.setattr(_python_support, "_RUNNING", (3, 15))
        monkeypatch.setattr(
            socket,
            "getaddrinfo",
            lambda *_args, **_kwargs: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("8.8.8.8", 443))],
        )
        monkeypatch.setitem(sys.modules, "snowflake", None)
        monkeypatch.setitem(sys.modules, "snowflake.connector", None)
        with pytest.raises(SnowflakeCollectorError) as exc_info:
            SnowflakeCollector(account="acme-prod", user="u", password="p")._ensure_connected()
        assert str(exc_info.value) == (
            "Evidentia supports snowflake-connector-python below version 5, and none of those releases "
            "has a wheel for Python 3.15. Use Python 3.14 or earlier for this feature."
        )


# ── TestDriverVersion ──────────────────────────────────────────────


class TestDriverVersion:
    """The DNS-rebind pin does not cover driver 5.x, so the collector must not connect with it.

    The limits in pyproject.toml cannot promise that: another requirement can bring a newer driver, and
    on Python 3.15 the marker removes them together with the requirement. An update of Evidentia without
    the extra leaves an old driver in place, and those have published holes.
    """

    @staticmethod
    def _install_stub_driver(monkeypatch: Any, version: str | None) -> list[dict[str, Any]]:
        """Put a stub driver of ``version`` in place and return the calls of its connect()."""
        import importlib.metadata
        import socket
        import sys
        import types

        calls: list[dict[str, Any]] = []

        def connect(**kwargs: Any) -> _MockConnection:
            calls.append(kwargs)
            return _MockConnection(_baseline_responses())

        installed = importlib.metadata.version
        package = types.ModuleType("snowflake")
        package.connector = types.ModuleType("snowflake.connector")  # type: ignore[attr-defined]
        package.connector.connect = connect  # type: ignore[attr-defined]
        package.connector.__version__ = version  # type: ignore[attr-defined]
        monkeypatch.setitem(sys.modules, "snowflake", package)
        monkeypatch.setitem(sys.modules, "snowflake.connector", package.connector)  # type: ignore[attr-defined]
        monkeypatch.setattr(
            importlib.metadata,
            "version",
            lambda name: version if name == "snowflake-connector-python" else installed(name),
        )
        monkeypatch.setattr(
            socket,
            "getaddrinfo",
            lambda *_args, **_kwargs: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("8.8.8.8", 443))],
        )
        return calls

    @pytest.mark.parametrize("running", [(3, 14), (3, 15)])
    @pytest.mark.parametrize("version", ["5.0.0rc5", "5.4.0", "40.1", None])
    def test_no_other_version_reaches_connect(
        self, monkeypatch: Any, version: str | None, running: tuple[int, int]
    ) -> None:
        monkeypatch.setattr(_python_support, "_RUNNING", running)
        calls = self._install_stub_driver(monkeypatch, version)
        with pytest.raises(SnowflakeCollectorError) as exc_info:
            SnowflakeCollector(account="acme-prod", user="u", password="p").test_connection()
        assert calls == []
        assert f"Evidentia cannot use snowflake-connector-python {version}." in str(exc_info.value)

    @pytest.mark.parametrize(
        ("running", "advice"),
        [
            ((3, 14), 'pip install "evidentia-collectors[snowflake]"'),
            # Python 3.15 has no version of the driver that Evidentia supports.
            ((3, 15), "Use Python 3.14 or earlier for this feature."),
        ],
    )
    @pytest.mark.parametrize("version", ["2.9.0", "3.18.0", "4.7.0", "4.8", "4.8.0"])
    def test_a_driver_with_published_holes_does_not_connect(
        self, monkeypatch: Any, version: str, running: tuple[int, int], advice: str
    ) -> None:
        """Before 4.7.1, somebody on the network path can pass for Snowflake and gets the sign-in."""
        monkeypatch.setattr(_python_support, "_RUNNING", running)
        calls = self._install_stub_driver(monkeypatch, version)
        with pytest.raises(SnowflakeCollectorError) as exc_info:
            SnowflakeCollector(account="acme-prod", user="u", password="p").test_connection()
        assert calls == []
        message = str(exc_info.value)
        assert message.startswith(f"Evidentia cannot use snowflake-connector-python {version}. ")
        assert "CVE-2026-15925" in message
        assert "From version 5 on" not in message
        assert message.endswith(advice)

    def test_the_ssrf_opt_out_does_not_admit_a_newer_driver(self, monkeypatch: Any) -> None:
        calls = self._install_stub_driver(monkeypatch, "5.4.0")
        collector = SnowflakeCollector(account="acme-prod", user="u", password="p", block_private_ips=False)
        with pytest.raises(SnowflakeCollectorError):
            collector.test_connection()
        assert calls == []

    def test_a_driver_without_metadata_does_not_connect(self, monkeypatch: Any) -> None:
        """Its version cannot be read, so nothing shows that the pin covers it."""
        import importlib.metadata

        def no_metadata(name: str) -> str:
            raise importlib.metadata.PackageNotFoundError(name)

        calls = self._install_stub_driver(monkeypatch, "4.8.1")
        monkeypatch.setattr(importlib.metadata, "version", no_metadata)
        with pytest.raises(SnowflakeCollectorError):
            SnowflakeCollector(account="acme-prod", user="u", password="p").test_connection()
        assert calls == []

    def test_the_advice_fits_the_running_python(self, monkeypatch: Any) -> None:
        """The extra replaces a newer driver up to Python 3.14 and leaves it in place on 3.15."""
        self._install_stub_driver(monkeypatch, "5.4.0")
        advice = {}
        for running in [(3, 14), (3, 15)]:
            monkeypatch.setattr(_python_support, "_RUNNING", running)
            with pytest.raises(SnowflakeCollectorError) as exc_info:
                SnowflakeCollector(account="acme-prod", user="u", password="p")._ensure_connected()
            advice[running] = str(exc_info.value)
        assert advice[3, 14].endswith('pip install "evidentia-collectors[snowflake]"')
        assert advice[3, 15].endswith(
            "none of those releases has a wheel for Python 3.15. Use Python 3.14 or earlier for this feature."
        )

    def test_the_collector_accepts_what_the_extras_admit(self, monkeypatch: Any) -> None:
        """The check at run time and the limits in pyproject.toml must not drift apart."""
        import tomllib
        from pathlib import Path

        from packaging.requirements import Requirement

        manifest = Path(__file__).resolve().parents[3] / "packages/evidentia-collectors/pyproject.toml"
        extras = tomllib.loads(manifest.read_text(encoding="utf-8"))["project"]["optional-dependencies"]
        bounds = {
            requirement.specifier
            for text in extras["snowflake"] + extras["all"]
            if (requirement := Requirement(text)).name == "snowflake-connector-python"
        }
        assert len(bounds) == 1
        bound = bounds.pop()
        for version in ["3.10.0", "3.99.0", "4.0.0", "4.8.0", "4.8.1", "4.10.0", "4.99", "5.0.0", "5.4.0", "6.0"]:
            with monkeypatch.context() as patch:
                calls = self._install_stub_driver(patch, version)
                collector = SnowflakeCollector(account="acme-prod", user="u", password="p")
                if bound.contains(version):
                    assert collector.test_connection()["account"]
                    assert len(calls) == 1, version
                else:
                    with pytest.raises(SnowflakeCollectorError):
                        collector.test_connection()
                    assert calls == [], version


# ── TestLoginHistory ───────────────────────────────────────────────


class TestLoginHistory:
    def test_login_history_emits_inventory_per_user(self) -> None:
        c = _make_collector()
        c.test_connection()
        context = c._build_context("test-run")
        findings, _coverage = c._login_history_findings(context)

        # Two users seen in baseline: ALICE (success) + BOB (fail)
        inventory = [
            f
            for f in findings
            if f.source_finding_id is not None and f.source_finding_id.startswith("login-history-inventory:")
        ]
        assert len(inventory) == 2
        users = sorted(f.resource_id for f in inventory if f.resource_id)
        assert users == ["ALICE", "BOB"]

    def test_login_history_inventory_is_resolved(self) -> None:
        c = _make_collector()
        c.test_connection()
        context = c._build_context("test-run")
        findings, _ = c._login_history_findings(context)
        for f in findings:
            if f.source_finding_id is not None and f.source_finding_id.startswith("login-history-inventory:"):
                assert f.status == FindingStatus.RESOLVED
                assert f.severity == Severity.INFORMATIONAL

    def test_failed_login_emits_active_low_finding(self) -> None:
        c = _make_collector()
        c.test_connection()
        context = c._build_context("test-run")
        findings, _ = c._login_history_findings(context)
        failed = [
            f for f in findings if f.source_finding_id is not None and f.source_finding_id.startswith("login-failed:")
        ]
        assert len(failed) == 1
        assert failed[0].status == FindingStatus.ACTIVE
        assert failed[0].severity == Severity.LOW
        assert failed[0].resource_id == "BOB"
        assert any("AC-7" in m.control_id for m in failed[0].control_mappings)

    def test_login_history_coverage_count(self) -> None:
        c = _make_collector()
        c.test_connection()
        context = c._build_context("test-run")
        _findings, coverage = c._login_history_findings(context)
        # Two rows in baseline LOGIN_HISTORY
        assert coverage.scanned == 2
        assert coverage.matched_filter == 2
        # 2 users × 1 inventory + 1 failed-login = 3 findings
        assert coverage.collected == 3


# -- TestLoginOutcome ------------------------------------------------


def _login_row(
    user: str,
    is_success: Any,
    *,
    error_code: Any = None,
    error_message: Any = None,
) -> tuple[Any, ...]:
    """One LOGIN_HISTORY row in the collector's SELECT column order."""
    return (
        user,
        datetime(2026, 11, 1, 12, 0, tzinfo=UTC),
        "192.0.2.10",
        "PYTHON_DRIVER",
        "4.8.1",
        "PASSWORD",
        None,
        is_success,
        error_code,
        error_message,
    )


def _with_prefix(findings: list[Any], prefix: str) -> list[Any]:
    return [f for f in findings if f.source_finding_id is not None and f.source_finding_id.startswith(prefix)]


class TestLoginOutcome:
    """IS_SUCCESS is a VARCHAR column in Snowflake's LOGIN_HISTORY and
    the Python connector returns VARCHAR as ``str``, so the rows here
    carry text, as a real account does. Any non-empty string is truthy
    in Python, which is how a failed login used to be read as a success.
    """

    def test_text_no_is_reported_as_a_failed_login(self) -> None:
        responses = _baseline_responses()
        responses["LOGIN_HISTORY"] = [
            _login_row("ALICE", "YES"),
            _login_row(
                "BOB",
                "NO",
                error_code=390100,
                error_message="Incorrect username or password was specified.",
            ),
        ]
        findings, manifest = _make_collector(responses=responses).collect_v2()

        failed = _with_prefix(findings, "login-failed:")
        assert [f.resource_id for f in failed] == ["BOB"]
        inventory = {f.resource_id: f.description for f in _with_prefix(findings, "login-history-inventory:")}
        assert "Observed 1 successful + 0 failed login(s)" in inventory["ALICE"]
        assert "Observed 0 successful + 1 failed login(s)" in inventory["BOB"]
        assert manifest.is_complete is True

    @pytest.mark.parametrize(
        "unreadable",
        ["MAYBE", "", None, 1, 0],
        ids=["other-text", "empty-text", "null", "int-one", "int-zero"],
    )
    def test_unreadable_outcome_withholds_all_login_evidence(self, unreadable: Any) -> None:
        """Fail closed: one row whose outcome cannot be read means the
        collector asserts nothing about logins (no success count, no
        failed-login finding) and the manifest says why."""
        responses = _baseline_responses()
        responses["LOGIN_HISTORY"] = [
            _login_row("ALICE", "YES"),
            _login_row("BOB", unreadable),
        ]
        findings, manifest = _make_collector(responses=responses).collect_v2()

        assert _with_prefix(findings, "login-") == []
        assert manifest.is_complete is False
        assert any(err.startswith("login_history:") and "LOGIN_HISTORY.IS_SUCCESS" in err for err in manifest.errors)
        assert manifest.incomplete_reason is not None
        assert "LOGIN_HISTORY.IS_SUCCESS" in manifest.incomplete_reason
        # The other sources still report.
        assert _with_prefix(findings, "user-inventory:")

    def test_unreadable_outcome_is_not_echoed_into_the_manifest(self) -> None:
        responses = _baseline_responses()
        responses["LOGIN_HISTORY"] = [_login_row("BOB", "row-content-do-not-echo")]
        _findings, manifest = _make_collector(responses=responses).collect_v2()

        assert manifest.is_complete is False
        assert all("row-content-do-not-echo" not in err for err in manifest.errors)
        assert "row-content-do-not-echo" not in (manifest.incomplete_reason or "")


# ── TestUserInventory ──────────────────────────────────────────────


class TestUserInventory:
    def test_user_inventory_emits_per_user(self) -> None:
        c = _make_collector()
        c.test_connection()
        context = c._build_context("test-run")
        findings, _ = c._user_inventory_findings(context)
        inventory = [
            f for f in findings if f.source_finding_id is not None and f.source_finding_id.startswith("user-inventory:")
        ]
        # 4 users in baseline
        assert len(inventory) == 4

    def test_mfa_disabled_finding_for_every_password_user_without_mfa(
        self,
    ) -> None:
        c = _make_collector()
        c.test_connection()
        context = c._build_context("test-run")
        findings, _ = c._user_inventory_findings(context)
        mfa_gap = [
            f for f in findings if f.source_finding_id is not None and f.source_finding_id.startswith("mfa-disabled:")
        ]
        # Bob has password + no MFA → MFA-gap finding.
        # Carol has password + no MFA + disabled → ALSO an MFA-gap
        #   finding (a disabled user can be re-enabled; the password+
        #   no-MFA combination remains a gap until the password is
        #   actively revoked, not just the user disabled).
        # Dave is key-pair only (no password) → no MFA finding.
        # Alice has MFA → no finding.
        # So we expect 2 MFA gaps: BOB + CAROL.
        gap_users = sorted(f.resource_id for f in mfa_gap if f.resource_id)
        assert gap_users == ["BOB", "CAROL"]
        for f in mfa_gap:
            assert f.severity == Severity.MEDIUM
            assert f.status == FindingStatus.ACTIVE
            assert any(m.control_id == "IA-2(1)" for m in f.control_mappings)

    def test_disabled_user_emits_finding(self) -> None:
        c = _make_collector()
        c.test_connection()
        context = c._build_context("test-run")
        findings, _ = c._user_inventory_findings(context)
        disabled = [
            f for f in findings if f.source_finding_id is not None and f.source_finding_id.startswith("user-disabled:")
        ]
        assert len(disabled) == 1
        assert disabled[0].resource_id == "CAROL"

    def test_never_logged_in_finding_only_for_active_users(
        self,
    ) -> None:
        c = _make_collector()
        c.test_connection()
        context = c._build_context("test-run")
        findings, _ = c._user_inventory_findings(context)
        never_loggedin = [
            f
            for f in findings
            if f.source_finding_id is not None and f.source_finding_id.startswith("user-never-logged-in:")
        ]
        # Dave never logged in but is enabled → one finding.
        # Carol never logged in but is disabled → suppressed.
        assert len(never_loggedin) == 1
        assert never_loggedin[0].resource_id == "DAVE"


# -- TestUserFlags ---------------------------------------------------


def _user_row(
    name: str,
    *,
    disabled: Any = "false",
    has_mfa: Any = True,
    has_password: Any = False,
    has_rsa: Any = True,
    last_success_login: Any = None,
    user_type: Any = "PERSON",
) -> tuple[Any, ...]:
    """One USERS row in the collector's SELECT column order."""
    return (
        name,
        name.lower(),
        f"{name.title()} Lastname",
        f"{name.lower()}@example.com",
        disabled,
        has_mfa,
        has_password,
        has_rsa,
        "ANALYST_ROLE",
        last_success_login,
        None,
        user_type,
    )


class TestUserFlags:
    """USERS.DISABLED is a VARIANT column in Snowflake and the Python
    connector returns VARIANT as ``str``, so an enabled user arrives as
    the text ``"false"``, which is truthy in Python.
    """

    def test_text_false_disabled_is_not_reported_as_disabled(self) -> None:
        responses = _baseline_responses()
        responses["FROM SNOWFLAKE.ACCOUNT_USAGE.USERS"] = [
            _user_row("ERIN", disabled="false"),
            _user_row("FRANK", disabled="true"),
        ]
        findings, manifest = _make_collector(responses=responses).collect_v2()

        assert [f.resource_id for f in _with_prefix(findings, "user-disabled:")] == ["FRANK"]
        # Neither user has logged in; only the enabled one is reported
        # as never-logged-in.
        assert [f.resource_id for f in _with_prefix(findings, "user-never-logged-in:")] == ["ERIN"]
        inventory = {f.resource_id: f.description for f in _with_prefix(findings, "user-inventory:")}
        assert "Disabled: False." in inventory["ERIN"]
        assert "Disabled: True." in inventory["FRANK"]
        assert manifest.is_complete is True

    @pytest.mark.parametrize(
        "unreadable",
        ["maybe", "", "null", 1],
        ids=["other-text", "empty-text", "variant-null-text", "int-one"],
    )
    def test_unreadable_disabled_withholds_all_user_evidence(self, unreadable: Any) -> None:
        """Fail closed: a DISABLED value that is neither true nor false
        means no user finding is emitted and the manifest says why."""
        responses = _baseline_responses()
        responses["FROM SNOWFLAKE.ACCOUNT_USAGE.USERS"] = [
            _user_row("ERIN", disabled="false"),
            _user_row("FRANK", disabled=unreadable),
        ]
        findings, manifest = _make_collector(responses=responses).collect_v2()

        for prefix in ("user-inventory:", "user-disabled:", "user-never-logged-in:", "mfa-disabled:"):
            assert _with_prefix(findings, prefix) == []
        assert manifest.is_complete is False
        assert any(err.startswith("users:") and "USERS.DISABLED" in err for err in manifest.errors)
        # The other sources still report.
        assert _with_prefix(findings, "login-history-inventory:")

    def test_text_on_a_boolean_column_is_read_by_value(self) -> None:
        """HAS_MFA, HAS_PASSWORD and HAS_RSA_PUBLIC_KEY are documented
        as BOOLEAN, which the connector returns as ``bool``. Should one
        ever arrive as text, it is read by value, not by truthiness."""
        responses = _baseline_responses()
        responses["FROM SNOWFLAKE.ACCOUNT_USAGE.USERS"] = [
            _user_row("GRACE", has_mfa="false", has_password="true", has_rsa="false"),
        ]
        findings, _manifest = _make_collector(responses=responses).collect_v2()

        assert [f.resource_id for f in _with_prefix(findings, "mfa-disabled:")] == ["GRACE"]
        (inventory,) = _with_prefix(findings, "user-inventory:")
        assert "MFA enabled: False." in inventory.description
        assert "Password set: True." in inventory.description
        assert "RSA public key set: False." in inventory.description

    @pytest.mark.parametrize(
        ("flag", "column"),
        [
            ("has_mfa", "USERS.HAS_MFA"),
            ("has_password", "USERS.HAS_PASSWORD"),
            ("has_rsa", "USERS.HAS_RSA_PUBLIC_KEY"),
        ],
    )
    def test_unreadable_boolean_column_withholds_all_user_evidence(self, flag: str, column: str) -> None:
        responses = _baseline_responses()
        responses["FROM SNOWFLAKE.ACCOUNT_USAGE.USERS"] = [_user_row("GRACE", **{flag: "maybe"})]
        findings, manifest = _make_collector(responses=responses).collect_v2()

        assert _with_prefix(findings, "user-inventory:") == []
        assert manifest.is_complete is False
        assert any(err.startswith("users:") and column in err for err in manifest.errors)

    def test_null_user_flags_read_as_unknown(self) -> None:
        """Snowflake gives NULL a meaning for service users only, so for
        anyone else it is neither True nor False. Single flags and user
        types are covered in test_snowflake_completeness."""
        responses = _baseline_responses()
        responses["FROM SNOWFLAKE.ACCOUNT_USAGE.USERS"] = [
            _user_row("HEIDI", disabled=None, has_mfa=None, has_password=None, has_rsa=None),
        ]
        findings, manifest = _make_collector(responses=responses).collect_v2()

        (inventory,) = _with_prefix(findings, "user-inventory:")
        assert "MFA enabled: unknown." in inventory.description
        assert "Password set: unknown." in inventory.description
        assert "RSA public key set: unknown." in inventory.description
        assert "Disabled: unknown." in inventory.description
        assert _with_prefix(findings, "user-disabled:") == []
        assert _with_prefix(findings, "mfa-disabled:") == []
        assert [f.resource_id for f in _with_prefix(findings, "user-never-logged-in:")] == ["HEIDI"]
        for prefix in ("mfa-not-determined:", "user-disabled-not-determined:"):
            (undetermined,) = _with_prefix(findings, prefix)
            assert undetermined.resource_id == "HEIDI"
            assert undetermined.compliance_status == ComplianceStatus.UNKNOWN
        assert manifest.is_complete is False
        assert len(manifest.errors) == 4


# ── TestGrantInventory ─────────────────────────────────────────────


class TestGrantInventory:
    def test_grant_inventory_per_user(self) -> None:
        c = _make_collector()
        c.test_connection()
        context = c._build_context("test-run")
        findings, _ = c._grant_inventory_findings(context)
        inventory = [
            f
            for f in findings
            if f.source_finding_id is not None and f.source_finding_id.startswith("grant-inventory:")
        ]
        # 3 grantees in baseline (ALICE/BOB/EVE)
        assert len(inventory) == 3

    def test_privileged_grant_emits_active_finding(self) -> None:
        c = _make_collector()
        c.test_connection()
        context = c._build_context("test-run")
        findings, _ = c._grant_inventory_findings(context)
        privileged = [
            f
            for f in findings
            if f.source_finding_id is not None and f.source_finding_id.startswith("privileged-grant:")
        ]
        # Eve holds ACCOUNTADMIN; one privileged-grant finding
        assert len(privileged) == 1
        assert "EVE" in (privileged[0].resource_id or "")
        assert "ACCOUNTADMIN" in (privileged[0].resource_id or "")
        assert privileged[0].severity == Severity.MEDIUM
        assert privileged[0].status == FindingStatus.ACTIVE


# ── TestNetworkPolicies ────────────────────────────────────────────


class TestNetworkPolicies:
    def test_network_policy_inventory_emitted(self) -> None:
        c = _make_collector()
        c.test_connection()
        context = c._build_context("test-run")
        findings, _ = c._network_policy_findings(context)
        inv = [
            f
            for f in findings
            if f.source_finding_id is not None and f.source_finding_id.startswith("network-policy-inventory:")
        ]
        assert len(inv) == 1
        assert inv[0].resource_id == "PROD_ALLOWLIST"

    def test_no_account_policy_emits_active_finding(self) -> None:
        # Override the SHOW PARAMETERS response so the account-level
        # NETWORK_POLICY value is empty.
        responses = _baseline_responses()
        responses["SHOW PARAMETERS LIKE 'NETWORK_POLICY'"] = [
            (
                "NETWORK_POLICY",
                "",
                "",
                "ACCOUNT",
                "Network policy for the account",
                "STRING",
            ),
        ]
        c = _make_collector(responses=responses)
        c.test_connection()
        context = c._build_context("test-run")
        findings, _ = c._network_policy_findings(context)
        gap = [f for f in findings if f.source_finding_id == "network-policy-none-assigned"]
        assert len(gap) == 1
        assert gap[0].severity == Severity.MEDIUM
        assert gap[0].status == FindingStatus.ACTIVE


# ── TestPolicyInventory ────────────────────────────────────────────


class TestPolicyInventory:
    def test_masking_and_row_access_policies_inventoried(self) -> None:
        c = _make_collector()
        c.test_connection()
        context = c._build_context("test-run")
        findings, _ = c._policy_inventory_findings(context)
        masking = [f for f in findings if f.resource_type == "snowflake-masking-policy"]
        row_access = [f for f in findings if f.resource_type == "snowflake-row-access-policy"]
        # One masking policy in each of 2 databases
        assert sorted(f.resource_id or "" for f in masking) == [
            "ANALYTICS_DB.PUBLIC.PII_MASK",
            "RAW_DB.PUBLIC.PII_MASK",
        ]
        # One row-access policy in each of 2 databases
        assert sorted(f.resource_id or "" for f in row_access) == [
            "ANALYTICS_DB.PUBLIC.REGION_ROW_FILTER",
            "RAW_DB.PUBLIC.REGION_ROW_FILTER",
        ]


# ── TestKeyRotation ────────────────────────────────────────────────


class TestKeyRotation:
    def test_key_rotation_emits_one_resolved_finding(self) -> None:
        c = _make_collector()
        c.test_connection()
        context = c._build_context("test-run")
        findings, coverage = c._key_rotation_findings(context)
        assert len(findings) == 1
        assert findings[0].status == FindingStatus.RESOLVED
        assert findings[0].severity == Severity.INFORMATIONAL
        assert coverage.collected == 1


# ── TestManifest ───────────────────────────────────────────────────


class TestManifest:
    def test_collect_v2_returns_findings_and_manifest(self) -> None:
        c = _make_collector()
        findings, manifest = c.collect_v2()
        assert isinstance(findings, list)
        assert all(isinstance(f.collection_context, CollectionContext) for f in findings)
        assert isinstance(manifest, CollectionManifest)
        assert manifest.collector_id == COLLECTOR_ID
        assert manifest.is_complete is True
        assert manifest.total_findings == len(findings)
        # Manifest carries source_system_ids populated post-test_connection.
        assert any(sid.startswith("snowflake:") for sid in manifest.source_system_ids)

    def test_collect_v2_coverage_includes_all_categories(self) -> None:
        c = _make_collector()
        _findings, manifest = c.collect_v2()
        types = {cov.resource_type for cov in manifest.coverage_counts}
        # 6 sub-checks scaffolded; policy sub-check fans out into
        # masking + row-access (closes v0.7.8 F-V08-CR-MEDIUM
        # Snowflake count separation in v0.7.9).
        assert "snowflake-login-history-row" in types
        assert "snowflake-user" in types
        assert "snowflake-grant" in types
        assert "snowflake-network-policy" in types
        assert "snowflake-masking-policy" in types
        assert "snowflake-row-access-policy" in types
        assert "snowflake-encryption-key" in types

    def test_findings_carry_source_system_snowflake(self) -> None:
        c = _make_collector()
        findings, _ = c.collect_v2()
        for f in findings:
            assert f.source_system == "snowflake"

    def test_collect_returns_findings_only_legacy_surface(self) -> None:
        c = _make_collector()
        findings = c.collect()
        assert isinstance(findings, list)
        assert len(findings) > 0


# ── TestErrorPath ──────────────────────────────────────────────────


class TestErrorPath:
    def test_query_error_marks_manifest_incomplete(self) -> None:
        # Empty responses → fetchall returns [] for every needle.
        # The collect_v2 path catches per-sub-check errors and marks
        # the manifest is_complete=False, so we use a sub-check that
        # raises directly.
        c = _make_collector(responses={})
        # Force test_connection to fail by emptying responses; the
        # connector will return None from fetchone, but build_context
        # tolerates that. Instead, swap the cursor's execute to raise.

        class _RaisingCursor(_MockCursor):
            def execute(self, query: str, params: Any = None) -> None:
                if "LOGIN_HISTORY" in query:
                    raise RuntimeError("simulated query failure")
                super().execute(query, params)

        def _new_cursor() -> _MockCursor:
            return _RaisingCursor({})

        c._connection.cursor = _new_cursor  # type: ignore[union-attr]
        _findings, manifest = c.collect_v2()
        assert manifest.is_complete is False
        assert any("login_history" in err for err in manifest.errors)
