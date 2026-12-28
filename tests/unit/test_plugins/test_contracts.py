"""Sanity tests for the v0.8.0 P0.4 plugin contracts.

Verifies that:
1. The 4 ABCs (AuthProvider, StorageBackend, MarketplaceProvider,
   BaseSaaSCollector) are properly abstract — instantiating them
   directly raises TypeError.
2. The 3 reference implementations (LocalTokenAuthProvider,
   FilesystemStorageBackend, LocalDirectoryMarketplaceProvider)
   conform to their respective contracts + work end-to-end.
3. Discovery via importlib.metadata works (returns empty dict
   when no plugins are registered).
"""

from __future__ import annotations

import json
import stat
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any, Literal

import pytest
from evidentia_core.plugins import (
    AuthProvider,
    BaseSaaSCollector,
    MarketplaceProvider,
    StorageBackend,
    discover_plugins,
)
from evidentia_core.plugins.auth import (
    AuthResult,
    LocalTokenAuthProvider,
)
from evidentia_core.plugins.marketplace import (
    LocalDirectoryMarketplaceProvider,
)
from evidentia_core.plugins.storage import FilesystemStorageBackend
from evidentia_core.record_files import LOCK_FILE_NAME, StoreLockError, locked_store
from evidentia_core.schema_version import NewerFormatError
from pydantic import BaseModel, ConfigDict, Field, RootModel, computed_field

# ── ABC abstractness ──────────────────────────────────────────────


class TestABCsAreAbstract:
    def test_auth_provider_is_abstract(self) -> None:
        with pytest.raises(TypeError):
            AuthProvider()  # type: ignore[abstract]

    def test_storage_backend_is_abstract(self) -> None:
        with pytest.raises(TypeError):
            StorageBackend()  # type: ignore[abstract]

    def test_marketplace_provider_is_abstract(self) -> None:
        with pytest.raises(TypeError):
            MarketplaceProvider()  # type: ignore[abstract]

    def test_base_saas_collector_is_abstract(self) -> None:
        with pytest.raises(TypeError):
            BaseSaaSCollector()  # type: ignore[abstract]


# ── LocalTokenAuthProvider ────────────────────────────────────────


class TestLocalTokenAuthProvider:
    def test_authenticates_valid_bearer_token(self, tmp_path: Path) -> None:
        token_file = tmp_path / "token.txt"
        token_file.write_text("secret-abc123")
        provider = LocalTokenAuthProvider(token_file=token_file)

        result = provider.authenticate(authorization_header="Bearer secret-abc123")
        assert result.authenticated is True
        assert result.principal == "local-operator"
        assert result.reason is None

    def test_rejects_missing_header(self, tmp_path: Path) -> None:
        token_file = tmp_path / "token.txt"
        token_file.write_text("secret")
        provider = LocalTokenAuthProvider(token_file=token_file)

        result = provider.authenticate(authorization_header=None)
        assert result.authenticated is False
        assert result.reason is not None and "missing" in result.reason.lower()

    def test_rejects_malformed_header(self, tmp_path: Path) -> None:
        token_file = tmp_path / "token.txt"
        token_file.write_text("secret")
        provider = LocalTokenAuthProvider(token_file=token_file)

        result = provider.authenticate(authorization_header="malformed-no-scheme")
        assert result.authenticated is False
        assert result.reason is not None and "malformed" in result.reason.lower()

    def test_rejects_unsupported_scheme(self, tmp_path: Path) -> None:
        token_file = tmp_path / "token.txt"
        token_file.write_text("secret")
        provider = LocalTokenAuthProvider(token_file=token_file)

        result = provider.authenticate(authorization_header="Basic dXNlcjpwYXNz")
        assert result.authenticated is False
        assert result.reason == "unsupported auth scheme; expected Bearer"

    def test_the_reason_quotes_no_token_that_came_without_a_scheme(self, tmp_path: Path) -> None:
        """The first word of the header is then the start of the token, not a scheme."""
        token_file = tmp_path / "token.txt"
        token_file.write_text("first second")
        provider = LocalTokenAuthProvider(token_file=token_file)

        assert provider.authenticate(authorization_header="Bearer first second").authenticated is True
        result = provider.authenticate(authorization_header="first second")
        assert result.authenticated is False
        assert result.reason == "unsupported auth scheme; expected Bearer"

    def test_rejects_invalid_token(self, tmp_path: Path) -> None:
        token_file = tmp_path / "token.txt"
        token_file.write_text("expected-token")
        provider = LocalTokenAuthProvider(token_file=token_file)

        result = provider.authenticate(authorization_header="Bearer wrong-token")
        assert result.authenticated is False
        assert result.reason is not None and "invalid" in result.reason.lower()

    @pytest.mark.parametrize("credential", ["expected-tok\u00e9n", "\u00ff", "\u4ee4\u724c"])
    def test_rejects_a_credential_outside_ascii(self, tmp_path: Path, credential: str) -> None:
        """``hmac.compare_digest`` raises TypeError for such a string, and the caller picks the string."""
        token_file = tmp_path / "token.txt"
        token_file.write_text("expected-token")
        provider = LocalTokenAuthProvider(token_file=token_file)

        result = provider.authenticate(authorization_header=f"Bearer {credential}")
        assert result.authenticated is False
        assert result.reason == "invalid bearer token"

    def test_missing_token_file_raises(self, tmp_path: Path) -> None:
        with pytest.raises(FileNotFoundError):
            LocalTokenAuthProvider(token_file=tmp_path / "nope.txt")

    def test_empty_token_file_raises(self, tmp_path: Path) -> None:
        token_file = tmp_path / "empty.txt"
        token_file.write_text("   \n   ")
        with pytest.raises(ValueError):
            LocalTokenAuthProvider(token_file=token_file)

    def test_symlink_token_file_rejected(self, tmp_path: Path) -> None:
        """v0.8.1 F-V08-S2: symlinks are rejected at construction
        time to prevent TOCTOU swap attacks via a shared parent
        directory.
        """
        import os
        import sys

        if sys.platform == "win32":
            # Windows symlink creation requires elevated privileges
            # by default; skip this OS where the lstat-based
            # rejection still functions but creating the symlink
            # fixture is non-trivial in CI.
            pytest.skip("symlink fixture creation requires elevation on Windows")
        real_target = tmp_path / "real-token.txt"
        real_target.write_text("secret-from-real-target")
        symlink_path = tmp_path / "token-link.txt"
        os.symlink(real_target, symlink_path)
        with pytest.raises(ValueError, match="symbolic link"):
            LocalTokenAuthProvider(token_file=symlink_path)

    def test_default_provider_name(self, tmp_path: Path) -> None:
        token_file = tmp_path / "token.txt"
        token_file.write_text("x")
        provider = LocalTokenAuthProvider(token_file=token_file)
        assert provider.name() == "local-token"

    def test_custom_provider_name(self, tmp_path: Path) -> None:
        token_file = tmp_path / "token.txt"
        token_file.write_text("x")
        provider = LocalTokenAuthProvider(token_file=token_file, provider_name="my-auth")
        assert provider.name() == "my-auth"

    def test_auth_result_is_frozen(self) -> None:
        from dataclasses import FrozenInstanceError

        result = AuthResult(authenticated=True, principal="alice")
        with pytest.raises(FrozenInstanceError):
            result.authenticated = False  # type: ignore[misc]


# ── FilesystemStorageBackend ──────────────────────────────────────


class _SampleRecord(BaseModel):
    name: str
    value: int


# Record types with a schema_version of their own.
class _NamedVersion(BaseModel):
    schema_version: str = "acme/v3"
    name: str = ""


class _NumberedVersion(BaseModel):
    schema_version: int = 2
    name: str = ""


class _AliasedVersion(BaseModel):
    model_config = ConfigDict(serialize_by_alias=True)

    version: int = Field(alias="schema_version")


class _OneOfTwoTypes(RootModel[_NamedVersion | _NumberedVersion]):
    pass


class _OnlyNamedVersion(BaseModel):
    schema_version: Literal["acme/v3"] = "acme/v3"


class _OnlyNumberedVersion(BaseModel):
    schema_version: Literal[3] = 3


class _OnlyShortVersion(BaseModel):
    schema_version: Literal["2"] = "2"


class _OnlyDottedVersion(BaseModel):
    schema_version: Literal["1.9.0"] = "1.9.0"


class _OnlyDatedVersion(BaseModel):
    schema_version: Literal["2026-12-01"] = "2026-12-01"


class _OnlyDecimalVersion(BaseModel):
    schema_version: float = Field(default=1.5, ge=1.5, le=1.5)


class _ComputedVersion(BaseModel):
    """Writes a version, but does not take one from a file."""

    @computed_field
    def schema_version(self) -> int:
        return 3


class _WriteOnly(_ComputedVersion):
    """Refuses the field that it writes itself."""

    model_config = ConfigDict(extra="forbid")


# Record types that take a schema_version for one of many unknown fields.
class _OpenRecord(BaseModel):
    model_config = ConfigDict(extra="allow")


class _AnyDocument(RootModel[dict[str, Any]]):
    pass


def _backend(record: BaseModel, folder: Path) -> FilesystemStorageBackend[Any]:
    return FilesystemStorageBackend(base_dir=folder, record_type=type(record))


class TestFilesystemStorageBackend:
    def test_save_and_load_roundtrip(self, tmp_path: Path) -> None:
        backend = FilesystemStorageBackend[_SampleRecord](
            base_dir=tmp_path / "data",
            record_type=_SampleRecord,
        )
        rec = _SampleRecord(name="foo", value=42)
        backend.save(record_id="rec1", record=rec)

        loaded = backend.load("rec1")
        assert loaded.name == "foo"
        assert loaded.value == 42

    def test_load_missing_raises_keyerror(self, tmp_path: Path) -> None:
        backend = FilesystemStorageBackend[_SampleRecord](
            base_dir=tmp_path / "data",
            record_type=_SampleRecord,
        )
        with pytest.raises(KeyError):
            backend.load("nonexistent")

    def test_delete_roundtrip(self, tmp_path: Path) -> None:
        backend = FilesystemStorageBackend[_SampleRecord](
            base_dir=tmp_path / "data",
            record_type=_SampleRecord,
        )
        backend.save(record_id="rec1", record=_SampleRecord(name="x", value=1))
        backend.delete("rec1")
        with pytest.raises(KeyError):
            backend.load("rec1")

    def test_delete_missing_raises_keyerror(self, tmp_path: Path) -> None:
        backend = FilesystemStorageBackend[_SampleRecord](
            base_dir=tmp_path / "data",
            record_type=_SampleRecord,
        )
        with pytest.raises(KeyError):
            backend.delete("nonexistent")

    def test_list_records_yields_ids(self, tmp_path: Path) -> None:
        backend = FilesystemStorageBackend[_SampleRecord](
            base_dir=tmp_path / "data",
            record_type=_SampleRecord,
        )
        backend.save(record_id="alice", record=_SampleRecord(name="a", value=1))
        backend.save(record_id="bob", record=_SampleRecord(name="b", value=2))
        ids = sorted(backend.list_records())
        assert ids == ["alice", "bob"]

    def test_a_save_that_breaks_off_leaves_the_old_record(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        backend = _backend(_SampleRecord(name="old", value=1), tmp_path)
        backend.save(record_id="rec1", record=_SampleRecord(name="old", value=1))
        write_text = Path.write_text

        def breaks_off(path: Path, data: str, *args: Any, **options: Any) -> int:
            write_text(path, data[: len(data) // 2], *args, **options)
            raise OSError("The disk is full.")

        with monkeypatch.context() as patch, pytest.raises(OSError, match="disk is full"):
            patch.setattr(Path, "write_text", breaks_off)
            backend.save(record_id="rec1", record=_SampleRecord(name="new", value=2))

        assert backend.load("rec1") == _SampleRecord(name="old", value=1)
        assert list(backend.list_records()) == ["rec1"]
        assert {path.name for path in tmp_path.iterdir()} <= {"rec1.json", LOCK_FILE_NAME}

    def test_a_save_and_a_delete_wait_for_the_lock(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        backend = _backend(_SampleRecord(name="old", value=1), tmp_path)
        backend.save(record_id="rec1", record=_SampleRecord(name="old", value=1))
        monkeypatch.setattr("evidentia_core.record_files.LOCK_TIMEOUT_SECONDS", 0.1)

        with locked_store(tmp_path), ThreadPoolExecutor(1) as other:
            save = other.submit(backend.save, record_id="rec1", record=_SampleRecord(name="new", value=2))
            assert isinstance(save.exception(), StoreLockError)
            assert isinstance(other.submit(backend.delete, "rec1").exception(), StoreLockError)

        assert backend.load("rec1") == _SampleRecord(name="old", value=1)

    def test_invalid_id_with_path_separator_rejected(self, tmp_path: Path) -> None:
        backend = FilesystemStorageBackend[_SampleRecord](
            base_dir=tmp_path / "data",
            record_type=_SampleRecord,
        )
        with pytest.raises(ValueError):
            backend.save(
                record_id="../escape",
                record=_SampleRecord(name="x", value=1),
            )

    def test_empty_id_rejected(self, tmp_path: Path) -> None:
        backend = FilesystemStorageBackend[_SampleRecord](
            base_dir=tmp_path / "data",
            record_type=_SampleRecord,
        )
        with pytest.raises(ValueError):
            backend.save(
                record_id="",
                record=_SampleRecord(name="x", value=1),
            )

    def test_corrupt_record_raises_value_error(self, tmp_path: Path) -> None:
        base = tmp_path / "data"
        base.mkdir(parents=True)
        # Write a JSON file that doesn't conform to _SampleRecord.
        (base / "corrupt.json").write_text("{")  # not even valid JSON

        backend = FilesystemStorageBackend[_SampleRecord](
            base_dir=base,
            record_type=_SampleRecord,
        )
        with pytest.raises(ValueError):
            backend.load("corrupt")

    @pytest.mark.parametrize(
        ("first", "second"),
        [
            (_NamedVersion(name="one"), _NamedVersion(name="two")),
            (_NamedVersion(schema_version="acme5"), _NamedVersion(schema_version="acme")),
            (_NamedVersion(schema_version="5"), _NamedVersion(schema_version="4" * 5000)),
            (_NumberedVersion(name="one"), _NumberedVersion(name="two")),
            (_NumberedVersion(schema_version=5), _NumberedVersion(schema_version=4)),
            (_AliasedVersion(schema_version=5), _AliasedVersion(schema_version=4)),
            (_OneOfTwoTypes(_NumberedVersion(schema_version=5)), _OneOfTwoTypes(_NumberedVersion(schema_version=4))),
            (_OpenRecord(schema_version=2, name="one"), _OpenRecord(schema_version=2, name="two")),
            (_OnlyNumberedVersion(), _OnlyNumberedVersion()),
        ],
        ids=[
            "name",
            "no number",
            "long number",
            "number",
            "lower number",
            "lower number in a field with an alias",
            "lower number in a root model",
            "unknown fields kept",
            "one number",
        ],
    )
    def test_a_record_with_a_version_of_its_own_can_be_saved_again(
        self, first: BaseModel, second: BaseModel, tmp_path: Path
    ) -> None:
        backend = _backend(first, tmp_path)
        backend.save(record_id="rec1", record=first)
        backend.save(record_id="rec1", record=second)
        assert backend.load("rec1") == second

    @pytest.mark.parametrize(
        ("record", "stored"),
        [
            (_OnlyNamedVersion(), "acme/v2"),
            (_OnlyNumberedVersion(), 2),
            (_OnlyDottedVersion(), "1.8.5"),
            (_OnlyDatedVersion(), "2025-12-31"),
            (_OnlyDecimalVersion(), 1.0),
            (_WriteOnly(), 3),
            # Older, with more parts than the version that the type knows.
            (_OnlyShortVersion(), "1.10"),
            (_OnlyDottedVersion(), "1.8.0.1"),
            # The same version, written in another way.
            (_OnlyShortVersion(), "2.0"),
            (_OnlyShortVersion(), 2),
            (_OnlyDottedVersion(), "1.9"),
            (_OnlyNumberedVersion(), "3.0"),
        ],
    )
    def test_a_record_replaces_a_file_that_its_type_cannot_read(
        self, record: BaseModel, stored: float | str, tmp_path: Path
    ) -> None:
        """Only a later version is kept, not an older one or the same."""
        backend = _backend(record, tmp_path)
        path = tmp_path / "rec1.json"
        path.write_text(json.dumps({"schema_version": stored}), encoding="utf-8")
        with pytest.raises(ValueError):
            backend.load("rec1")
        backend.save(record_id="rec1", record=record)
        assert json.loads(path.read_text(encoding="utf-8")) == record.model_dump()

    @pytest.mark.skipif(sys.platform == "win32", reason="Windows has no mode bits for the group")
    def test_a_save_keeps_the_mode_of_the_file(self, tmp_path: Path) -> None:
        backend = _backend(_OnlyNumberedVersion(), tmp_path)
        backend.save(record_id="rec1", record=_OnlyNumberedVersion())
        (tmp_path / "rec1.json").chmod(0o600)

        backend.save(record_id="rec1", record=_OnlyNumberedVersion())

        assert stat.S_IMODE((tmp_path / "rec1.json").stat().st_mode) == 0o600

    @pytest.mark.parametrize(
        ("record", "later"),
        [
            (_OnlyNamedVersion(), "acme/v4"),
            (_OnlyNumberedVersion(), 4),
            (_OnlyDottedVersion(), "1.10.0"),
            (_OnlyDottedVersion(), "2.0.0"),
            (_OnlyDatedVersion(), "2027-01-01"),
            (_OnlyDecimalVersion(), 2.0),
            # More or fewer parts than the version that the type knows.
            (_OnlyShortVersion(), "2.1"),
            (_OnlyShortVersion(), "2.0.1"),
            (_OnlyDottedVersion(), "1.10"),
            (_OnlyDottedVersion(), "2"),
            (_OnlyNamedVersion(), "acme/v3.1"),
            # A number instead of a text, or the other way around.
            (_OnlyShortVersion(), 3),
            (_OnlyNumberedVersion(), "3.1"),
            (_OnlyNumberedVersion(), 3.1),
            (_OnlyDecimalVersion(), 2),
            # The type reads the file, but it does not know the version.
            (_ComputedVersion(), 4),
            (_OpenRecord(schema_version=3), 4),
            (_AnyDocument({"schema_version": 3}), 4),
        ],
    )
    def test_a_record_does_not_replace_a_later_version_of_its_type(
        self, record: BaseModel, later: float | str, tmp_path: Path
    ) -> None:
        """The type may come from another package, so the error does not advise to upgrade Evidentia."""
        path = tmp_path / "rec1.json"
        path.write_text(json.dumps({"schema_version": later}), encoding="utf-8")
        before = path.read_bytes()
        known = record.model_dump()["schema_version"]
        with pytest.raises(NewerFormatError, match=rf"{later}.*new record has .*{known}.*left as it is") as refusal:
            _backend(record, tmp_path).save(record_id="rec1", record=record)
        assert "Evidentia" not in refusal.value.public
        assert path.read_bytes() == before

    @pytest.mark.parametrize(
        "record",
        [_SampleRecord(name="foo", value=42), _OpenRecord(name="foo"), _AnyDocument({"name": "foo"})],
        ids=["unknown fields dropped", "unknown fields kept", "any document"],
    )
    def test_a_record_without_a_version_does_not_replace_a_later_one(self, record: BaseModel, tmp_path: Path) -> None:
        """Each of these types reads the later file, but none of them knows the version."""
        backend = _backend(record, tmp_path)
        path = tmp_path / "rec1.json"
        path.write_text(json.dumps({**record.model_dump(), "schema_version": 2}), encoding="utf-8")
        before = path.read_bytes()
        backend.load("rec1")
        with pytest.raises(NewerFormatError, match=r"schema_version 2.*Upgrade Evidentia.*left as it is"):
            backend.save(record_id="rec1", record=record)
        assert path.read_bytes() == before

    def test_name_returns_filesystem(self, tmp_path: Path) -> None:
        backend = FilesystemStorageBackend[_SampleRecord](
            base_dir=tmp_path / "data",
            record_type=_SampleRecord,
        )
        assert backend.name() == "filesystem"


# ── LocalDirectoryMarketplaceProvider ─────────────────────────────


class TestLocalDirectoryMarketplaceProvider:
    def test_lists_catalogs_from_directory(self, tmp_path: Path) -> None:
        # Create 2 fake OSCAL catalogs.
        (tmp_path / "catalog-a.json").write_text(json.dumps({"catalog": {"uuid": "a", "controls": []}}))
        (tmp_path / "catalog-b.json").write_text(json.dumps({"catalog": {"uuid": "b", "controls": []}}))

        provider = LocalDirectoryMarketplaceProvider(base_dir=tmp_path)
        manifests = list(provider.list_catalogs())
        ids = sorted(m.catalog_id for m in manifests)
        assert ids == ["catalog-a", "catalog-b"]

    def test_fetch_catalog_returns_dict(self, tmp_path: Path) -> None:
        catalog_data = {"catalog": {"uuid": "test", "controls": []}}
        (tmp_path / "test-cat.json").write_text(json.dumps(catalog_data))

        provider = LocalDirectoryMarketplaceProvider(base_dir=tmp_path)
        result = provider.fetch_catalog("test-cat")
        assert result == catalog_data

    def test_fetch_missing_catalog_raises_keyerror(self, tmp_path: Path) -> None:
        provider = LocalDirectoryMarketplaceProvider(base_dir=tmp_path)
        with pytest.raises(KeyError):
            provider.fetch_catalog("nonexistent")

    def test_manifest_metadata_overrides_inferred(self, tmp_path: Path) -> None:
        (tmp_path / "my-cat.json").write_text(json.dumps({"catalog": {"uuid": "x"}}))
        (tmp_path / "manifest.json").write_text(
            json.dumps(
                {
                    "catalogs": [
                        {
                            "catalog_id": "my-cat",
                            "title": "My Custom Title",
                            "version": "2026.05",
                            "license": "Apache-2.0",
                        }
                    ]
                }
            )
        )

        provider = LocalDirectoryMarketplaceProvider(base_dir=tmp_path)
        manifests = list(provider.list_catalogs())
        assert len(manifests) == 1
        m = manifests[0]
        assert m.title == "My Custom Title"
        assert m.version == "2026.05"
        assert m.license == "Apache-2.0"

    def test_malformed_manifest_falls_back_to_filename(self, tmp_path: Path) -> None:
        (tmp_path / "my-cat.json").write_text(json.dumps({"catalog": {"uuid": "x"}}))
        # Malformed manifest.json — should not crash the provider.
        (tmp_path / "manifest.json").write_text("{broken")

        provider = LocalDirectoryMarketplaceProvider(base_dir=tmp_path)
        manifests = list(provider.list_catalogs())
        assert len(manifests) == 1
        assert manifests[0].catalog_id == "my-cat"
        # Title falls back to filename when manifest is malformed.
        assert manifests[0].title == "my-cat"

    def test_corrupt_catalog_json_raises(self, tmp_path: Path) -> None:
        (tmp_path / "corrupt.json").write_text("not valid json {")
        provider = LocalDirectoryMarketplaceProvider(base_dir=tmp_path)
        with pytest.raises(ValueError):
            provider.fetch_catalog("corrupt")

    def test_missing_base_dir_raises(self, tmp_path: Path) -> None:
        with pytest.raises(FileNotFoundError):
            LocalDirectoryMarketplaceProvider(base_dir=tmp_path / "does-not-exist")

    def test_default_provider_name(self, tmp_path: Path) -> None:
        provider = LocalDirectoryMarketplaceProvider(base_dir=tmp_path)
        assert provider.name() == "local-directory"


# ── BaseSaaSCollector contract ────────────────────────────────────


class _FakeCollector(BaseSaaSCollector):
    """Minimal subclass for testing BaseSaaSCollector contract.

    Provides the required class attributes + a no-op collect()
    that exercises _get() against an injected mock client.
    """

    COLLECTOR_ID = "fake"
    DEFAULT_BASE_URL = "https://api.fake.example"
    TOKEN_ENV_VAR = "FAKE_API_TOKEN"

    def collect(self) -> dict[str, str]:
        return self._get("/v1/things")


class TestBaseSaaSCollectorContract:
    def test_constructs_with_token(self) -> None:
        c = _FakeCollector(api_token="abc")
        assert c._api_token == "abc"
        assert c._base_url == "https://api.fake.example"

    def test_strips_whitespace_from_token(self) -> None:
        c = _FakeCollector(api_token="  abc  \n")
        assert c._api_token == "abc"

    def test_rejects_empty_token(self) -> None:
        from evidentia_core.plugins.collectors import SaaSAuthError

        with pytest.raises(SaaSAuthError):
            _FakeCollector(api_token="")

    def test_rejects_whitespace_only_token(self) -> None:
        from evidentia_core.plugins.collectors import SaaSAuthError

        with pytest.raises(SaaSAuthError):
            _FakeCollector(api_token="   ")

    def test_accepts_pre_built_client_without_token(self) -> None:
        import httpx

        client = httpx.Client(base_url="https://api.fake.example")
        c = _FakeCollector(client=client)
        assert c._client is client
        assert c._owns_client is False

    def test_context_manager_lifecycle(self) -> None:
        # The fake DEFAULT_BASE_URL points at the reserved `.example`
        # TLD, which does not resolve. The secure-by-default SSRF guard
        # (threat-model T2) fails closed on an unresolvable host, so this
        # lifecycle test — which only checks client open/close, never a
        # real request — opts out (the documented --allow-private-ips
        # path) to exercise the base-class lifecycle hermetically.
        with _FakeCollector(api_token="abc", block_private_ips=False) as c:
            # Force client creation.
            client = c._ensure_client()
            assert client is not None
        # After exit, owned client is closed + cleared.
        assert c._client is None

    def test_get_sets_status_code_on_query_error(self) -> None:
        """v0.13 batch 7: SaaSCollectorError.status_code carries the HTTP
        status that produced it, so a caller (a retry predicate, for
        example) can decide whether to retry without re-parsing the
        message string. A 429 lands as a SaaSQueryError with status_code
        set, through an injected httpx.MockTransport client."""
        import httpx
        from evidentia_core.plugins.collectors import SaaSQueryError

        def handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(429, json={"error": "rate limited"})

        client = httpx.Client(
            transport=httpx.MockTransport(handler),
            base_url="https://api.fake.example",
        )
        c = _FakeCollector(client=client)
        with pytest.raises(SaaSQueryError) as exc:
            c.collect()
        assert exc.value.status_code == 429

    def test_get_sets_status_code_on_auth_error(self) -> None:
        """A 403 lands as a SaaSAuthError with status_code set."""
        import httpx
        from evidentia_core.plugins.collectors import SaaSAuthError

        def handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(403, json={"error": "forbidden"})

        client = httpx.Client(
            transport=httpx.MockTransport(handler),
            base_url="https://api.fake.example",
        )
        c = _FakeCollector(client=client)
        with pytest.raises(SaaSAuthError) as exc:
            c.collect()
        assert exc.value.status_code == 403


# ── Plugin discovery ──────────────────────────────────────────────


class TestPluginDiscovery:
    def test_discover_plugins_returns_dict(self) -> None:
        plugins = discover_plugins()
        # No plugins registered for the standard
        # `evidentia.plugins` group in the test environment.
        assert isinstance(plugins, dict)
        assert plugins == {}
