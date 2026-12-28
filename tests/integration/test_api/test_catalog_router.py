"""TestClient coverage for /api/catalog/* management endpoints (v0.10.12).

Surfaces the catalog management CLI verbs (crosswalk / where / license-info
/ import / remove) over HTTP. This is the WRITE/management surface - it is
distinct from the read-only ``frameworks`` browse router, which already
exists under ``/api/frameworks``.

Hermetic: a LOCAL ``FastAPI()`` app includes ONLY the catalog router under
``prefix="/api"`` (the router is NOT registered in
``evidentia_api.app.create_app``, so the project-wide ``api_client``
fixture cannot be reused). The user catalog directory is isolated to
``tmp_path`` via ``EVIDENTIA_CATALOG_DIR`` so imports/removes never leak
across tests or touch the real user-data dir. Bundled catalogs +
crosswalks are read-only and shared.
"""

from __future__ import annotations

import contextlib
import json
import math
import os
import stat
import threading
from collections.abc import Iterator
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest
import yaml
from evidentia_core.rbac import RBACPolicy, Role
from fastapi import FastAPI, HTTPException
from fastapi.testclient import TestClient
from loopback import LOOPBACK_PEER, loopback_client, router_app

# A small, valid Evidentia-format control catalog used for import tests.
_SAMPLE_CATALOG: dict[str, object] = {
    "framework_id": "acme-internal",
    "framework_name": "ACME Internal Controls",
    "version": "1.0",
    "category": "control",
    "controls": [
        {
            "id": "AC-1",
            "title": "Access policy",
            "description": "Maintain a documented access policy.",
            "family": "Access Control",
        }
    ],
}


@pytest.fixture
def cat_client(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[TestClient]:
    """A local client over an app holding ONLY the catalog router.

    The user catalog dir is redirected to an isolated tmp subdirectory so
    imported catalogs never touch the developer's real user-data dir or
    leak across tests.
    """
    monkeypatch.setenv("EVIDENTIA_CATALOG_DIR", str(tmp_path / "user-catalogs"))
    from evidentia_api.routers import catalog as catalog_router

    with loopback_client(router_app(catalog_router.router)) as client:
        yield client


@pytest.fixture
def cat_admin_client(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[TestClient]:
    """``cat_client`` with the admin role, which removing a catalog needs."""
    monkeypatch.setenv("EVIDENTIA_CATALOG_DIR", str(tmp_path / "user-catalogs"))
    from evidentia_api.routers import catalog as catalog_router

    with loopback_client(router_app(catalog_router.router, loopback_role="admin")) as client:
        yield client


@pytest.fixture
def cat_readonly_client(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[TestClient]:
    """A catalog client under a restrictive read-only RBAC policy.

    Identical user-dir isolation to ``cat_client``, but installs a
    deny-by-default policy whose ``default_role`` is ``reader``. A
    local request (identity None) resolves to that role, so reads
    pass while ``require_role("write")`` / ``require_role("admin")`` gates
    deny - proving those gates actually bite (the other tests run as an
    editor or an admin).
    """
    monkeypatch.setenv("EVIDENTIA_CATALOG_DIR", str(tmp_path / "user-catalogs"))
    from evidentia_api.routers import catalog as catalog_router

    policy = RBACPolicy(identities={}, default_role=Role.READER)
    with loopback_client(router_app(catalog_router.router, policy=policy)) as client:
        yield client


def _stored_catalog_path(tmp_path: Path, framework_id: str = "acme-internal") -> Path:
    from evidentia_core.catalogs.user_dir import load_user_manifest

    entry = load_user_manifest().get(framework_id)
    return tmp_path / "user-catalogs" / (entry.path if entry is not None else framework_id + ".json")


def _import_payload(
    framework_id: str = "acme-internal",
    license_terms: str | None = "Internal use only.",
) -> dict[str, object]:
    catalog = {**_SAMPLE_CATALOG, "framework_id": framework_id}
    payload: dict[str, object] = {
        "framework_id": framework_id,
        "content": json.dumps(catalog),
        "format": "json",
    }
    if license_terms is not None:
        payload["license_terms"] = license_terms
    return payload


# ════════════════════════════════════════════════════════════════════
# where
# ════════════════════════════════════════════════════════════════════


class TestWhere:
    def test_bundled_framework_resolves(self, cat_client: TestClient) -> None:
        r = cat_client.get("/api/catalog/where?framework_id=nist-csf-2.0")
        assert r.status_code == 200, r.text
        body = r.json()
        assert body["framework_id"] == "nist-csf-2.0"
        assert body["source"] == "bundled"
        assert body["path"]
        assert body["shadowed"] is False
        # nist-csf-2.0 carries authoritative NIST subcategory text end to end.
        assert body["text_depth"] == "full"

    def test_headings_only_framework_reports_its_depth(self, cat_client: TestClient) -> None:
        # iso-27001-2022 is a Tier C stub: public Annex A numbering and
        # neutral titles only, no statement text.
        r = cat_client.get("/api/catalog/where?framework_id=iso-27001-2022")
        assert r.status_code == 200, r.text
        assert r.json()["text_depth"] == "headings"

    def test_unknown_framework_returns_404(self, cat_client: TestClient) -> None:
        r = cat_client.get("/api/catalog/where?framework_id=does-not-exist")
        assert r.status_code == 404, r.text
        detail = r.json()["detail"]
        assert detail["error"] == "not_found"
        assert detail["resource"] == "framework"

    def test_imported_framework_resolves_from_user(self, cat_client: TestClient) -> None:
        cat_client.post("/api/catalog/import", json=_import_payload())
        r = cat_client.get("/api/catalog/where?framework_id=acme-internal")
        assert r.status_code == 200, r.text
        body = r.json()
        assert body["source"] == "user"


# ════════════════════════════════════════════════════════════════════
# license-info
# ════════════════════════════════════════════════════════════════════


class TestLicenseInfo:
    def test_known_bundled_framework(self, cat_client: TestClient) -> None:
        r = cat_client.get("/api/catalog/license-info/nist-csf-2.0")
        assert r.status_code == 200, r.text
        body = r.json()
        assert body["framework_id"] == "nist-csf-2.0"
        assert "tier" in body
        assert "license_required" in body
        assert "placeholder" in body
        assert body["text_depth"] == "full"

    def test_headings_only_framework_reports_its_depth(self, cat_client: TestClient) -> None:
        r = cat_client.get("/api/catalog/license-info/iso-27001-2022")
        assert r.status_code == 200, r.text
        assert r.json()["text_depth"] == "headings"

    def test_unknown_framework_returns_404(self, cat_client: TestClient) -> None:
        r = cat_client.get("/api/catalog/license-info/does-not-exist")
        assert r.status_code == 404, r.text

    def test_imported_framework_license(self, cat_client: TestClient) -> None:
        cat_client.post("/api/catalog/import", json=_import_payload())
        r = cat_client.get("/api/catalog/license-info/acme-internal")
        assert r.status_code == 200, r.text
        assert r.json()["license"] == "Internal use only."


# ════════════════════════════════════════════════════════════════════
# crosswalk
# ════════════════════════════════════════════════════════════════════


class TestCrosswalk:
    def test_returns_mappings_for_known_pair(self, cat_client: TestClient) -> None:
        # GV.OC-01 in nist-csf-2.0 maps to AC-1 in nist-800-53-rev5
        # (bundled crosswalk nist-csf-2.0_to_nist-800-53-rev5.json).
        r = cat_client.get("/api/catalog/crosswalk?source=nist-csf-2.0&target=nist-800-53-rev5&control=GV.OC-01")
        assert r.status_code == 200, r.text
        body = r.json()
        assert body["source"] == "nist-csf-2.0"
        assert body["target"] == "nist-800-53-rev5"
        assert body["control"] == "GV.OC-01"
        assert body["total"] >= 1
        target_ids = {m["target_control_id"] for m in body["mappings"]}
        assert "AC-1" in target_ids

    def test_baseline_member_resolves_through_its_family(self, cat_client: TestClient) -> None:
        # The crosswalk is keyed on the full catalog; the moderate baseline is a
        # member of that family, so the same lookup answers for it.
        r = cat_client.get(
            "/api/catalog/crosswalk?source=nist-csf-2.0&target=nist-800-53-rev5-moderate&control=GV.OC-01"
        )
        assert r.status_code == 200, r.text
        assert "AC-1" in {m["target_control_id"] for m in r.json()["mappings"]}

    def test_no_mappings_returns_empty_envelope(self, cat_client: TestClient) -> None:
        r = cat_client.get("/api/catalog/crosswalk?source=nist-csf-2.0&target=nist-800-53-rev5&control=ZZ.NO-99")
        assert r.status_code == 200, r.text
        body = r.json()
        assert body["total"] == 0
        assert body["mappings"] == []


# ════════════════════════════════════════════════════════════════════
# import
# ════════════════════════════════════════════════════════════════════


class TestImport:
    def test_import_then_listed_in_where(self, cat_client: TestClient) -> None:
        r = cat_client.post("/api/catalog/import", json=_import_payload())
        assert r.status_code == 201, r.text
        body = r.json()
        assert body["framework_id"] == "acme-internal"
        assert body["source"] == "user"
        # confirm it now resolves from the user dir
        w = cat_client.get("/api/catalog/where?framework_id=acme-internal")
        assert w.json()["source"] == "user"

    def test_duplicate_import_without_force_returns_400(self, cat_client: TestClient) -> None:
        assert cat_client.post("/api/catalog/import", json=_import_payload()).status_code == 201
        r = cat_client.post("/api/catalog/import", json=_import_payload())
        assert r.status_code == 400, r.text
        detail = r.json()["detail"]
        assert detail["error"] == "already_exists"
        assert detail["resource"] == "user_catalog"

    def test_duplicate_import_with_force_overwrites(self, cat_client: TestClient, tmp_path: Path) -> None:
        assert cat_client.post("/api/catalog/import", json=_import_payload()).status_code == 201
        replacement = {**_SAMPLE_CATALOG, "version": "2.0", "framework_name": "Revised ACME Controls"}
        payload = {**_import_payload(), "force": True, "content": json.dumps(replacement)}
        r = cat_client.post("/api/catalog/import", json=payload)
        assert r.status_code == 201, r.text
        persisted = json.loads(_stored_catalog_path(tmp_path).read_text(encoding="utf-8"))
        assert persisted == replacement
        metadata = cat_client.get("/api/catalog/license-info/acme-internal")
        assert metadata.status_code == 200, metadata.text
        assert metadata.json()["name"] == "Revised ACME Controls"
        manifest = yaml.safe_load((tmp_path / "user-catalogs" / "frameworks.yaml").read_text(encoding="utf-8"))
        assert manifest["frameworks"][0]["version"] == "2.0"
        assert not list((tmp_path / "user-catalogs").glob(".catalog-import-*"))

    @pytest.mark.parametrize("existing", [False, True])
    @pytest.mark.parametrize("fmt", ["json", "yaml"])
    def test_invalid_catalog_preserves_installed_state(
        self, cat_client: TestClient, tmp_path: Path, existing: bool, fmt: str
    ) -> None:
        user_dir = tmp_path / "user-catalogs"
        manifest_path = user_dir / "frameworks.yaml"
        if existing:
            assert cat_client.post("/api/catalog/import", json=_import_payload()).status_code == 201
        catalog_path = _stored_catalog_path(tmp_path)
        catalog_before = catalog_path.read_bytes() if existing else None
        manifest_before = manifest_path.read_bytes() if existing else None
        invalid_catalog = {**_SAMPLE_CATALOG, "controls": "not a list"}
        payload = {
            **_import_payload(),
            "content": json.dumps(invalid_catalog) if fmt == "json" else yaml.safe_dump(invalid_catalog),
            "format": fmt,
            "force": existing,
        }

        response = cat_client.post("/api/catalog/import", json=payload)

        assert response.status_code == 400, response.text
        assert response.json()["detail"]["error"] == "invalid_body"
        if existing:
            assert catalog_path.read_bytes() == catalog_before
            assert manifest_path.read_bytes() == manifest_before
            resolved = cat_client.get("/api/catalog/where?framework_id=acme-internal")
            assert resolved.status_code == 200, resolved.text
            assert resolved.json()["source"] == "user"
        else:
            assert not catalog_path.exists()
            assert not manifest_path.exists()
        assert not list(user_dir.glob(".catalog-import-*"))

    @pytest.mark.parametrize("existing", [False, True])
    def test_cleanup_failure_does_not_interrupt_replacement(
        self, cat_client: TestClient, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, existing: bool
    ) -> None:
        if existing:
            assert cat_client.post("/api/catalog/import", json=_import_payload()).status_code == 201
        original_rmdir = os.rmdir
        original_unlink = os.unlink
        cleanup_roots: list[Path] = []
        cleanup_manifests: list[bytes] = []
        user_dir = tmp_path / "user-catalogs"
        manifest_path = user_dir / "frameworks.yaml"

        def deny_staging_cleanup(path: str | Path, *, dir_fd: int | None = None) -> None:
            if Path(path).name.startswith(".catalog-import-"):
                cleanup_roots.append(Path(path))
                cleanup_manifests.append(manifest_path.read_bytes())
                raise PermissionError("Synthetic temporary-directory cleanup failure")
            original_rmdir(path, dir_fd=dir_fd)

        def reject_directory_unlink(path: str | Path, *, dir_fd: int | None = None) -> None:
            if Path(path).name.startswith(".catalog-import-"):
                # POSIX reports a directory here, which can trigger recursive cleanup.
                raise IsADirectoryError("Synthetic POSIX directory unlink failure")
            original_unlink(path, dir_fd=dir_fd)

        replacement = {**_SAMPLE_CATALOG, "version": "2.0"}
        payload = {**_import_payload(), "force": existing, "content": json.dumps(replacement)}
        with monkeypatch.context() as patch:
            patch.setattr(os, "rmdir", deny_staging_cleanup)
            patch.setattr(os, "unlink", reject_directory_unlink)
            response = cat_client.post("/api/catalog/import", json=payload)

        assert response.status_code == 201, response.text
        assert cleanup_roots
        assert all(path.name.startswith(".catalog-import-") and path.parent != user_dir for path in cleanup_roots)
        assert json.loads(_stored_catalog_path(tmp_path).read_text(encoding="utf-8")) == replacement
        assert all(snapshot == manifest_path.read_bytes() for snapshot in cleanup_manifests)
        manifest = yaml.safe_load(manifest_path.read_text(encoding="utf-8"))
        assert manifest["frameworks"][0]["version"] == "2.0"
        assert manifest["frameworks"][0]["license"] == "Internal use only."
        assert manifest["frameworks"][0]["text_depth"] == "full"
        resolved = cat_client.get("/api/catalog/where?framework_id=acme-internal")
        assert resolved.status_code == 200, resolved.text
        assert resolved.json()["source"] == "user"
        assert Path(resolved.json()["path"]) == _stored_catalog_path(tmp_path)
        assert resolved.json()["text_depth"] == "full"

    @pytest.mark.parametrize("existing", [False, True])
    def test_cleanup_failure_does_not_hide_validation_error(
        self, cat_client: TestClient, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, existing: bool
    ) -> None:
        if existing:
            assert cat_client.post("/api/catalog/import", json=_import_payload()).status_code == 201
        user_dir = tmp_path / "user-catalogs"
        manifest_path = user_dir / "frameworks.yaml"
        catalog_path = _stored_catalog_path(tmp_path)
        catalog_before = catalog_path.read_bytes() if existing else None
        manifest_before = manifest_path.read_bytes() if existing else None
        original_rmdir = os.rmdir
        original_unlink = os.unlink
        cleanup_roots: list[Path] = []

        def deny_staging_cleanup(path: str | Path, *, dir_fd: int | None = None) -> None:
            if Path(path).name.startswith(".catalog-import-"):
                cleanup_roots.append(Path(path))
                raise PermissionError("Synthetic temporary-directory cleanup failure")
            original_rmdir(path, dir_fd=dir_fd)

        def reject_directory_unlink(path: str | Path, *, dir_fd: int | None = None) -> None:
            if Path(path).name.startswith(".catalog-import-"):
                raise IsADirectoryError("Synthetic POSIX directory unlink failure")
            original_unlink(path, dir_fd=dir_fd)

        invalid_catalog = {**_SAMPLE_CATALOG, "controls": "not a list"}
        payload = {**_import_payload(), "force": existing, "content": json.dumps(invalid_catalog)}
        with monkeypatch.context() as patch:
            patch.setattr(os, "rmdir", deny_staging_cleanup)
            patch.setattr(os, "unlink", reject_directory_unlink)
            response = cat_client.post("/api/catalog/import", json=payload)

        assert response.status_code == 400, response.text
        assert response.json()["detail"]["error"] == "invalid_body"
        assert cleanup_roots
        assert all(path.name.startswith(".catalog-import-") and path.parent != user_dir for path in cleanup_roots)
        assert (catalog_path.read_bytes() if catalog_path.exists() else None) == catalog_before
        assert (manifest_path.read_bytes() if manifest_path.exists() else None) == manifest_before

    def test_malformed_content_returns_400(self, cat_client: TestClient) -> None:
        payload = {
            "framework_id": "acme-internal",
            "content": "{ this is not valid json",
            "format": "json",
        }
        r = cat_client.post("/api/catalog/import", json=payload)
        assert r.status_code == 400, r.text

    @pytest.mark.parametrize(
        "framework_id", ["../escape", "..\\escape", "/escape", "C:\\escape", "nested/name", "nested\\name", "name\n"]
    )
    def test_path_traversal_framework_id_rejected(self, cat_client: TestClient, framework_id: str) -> None:
        # A framework_id with path separators / .. must never reach the
        # filesystem helper - the router rejects the shape outright.
        payload = {
            "framework_id": framework_id,
            "content": json.dumps(_SAMPLE_CATALOG),
            "format": "json",
        }
        r = cat_client.post("/api/catalog/import", json=payload)
        assert r.status_code == 400, r.text
        assert r.json()["detail"]["error"] == "invalid_id"

    @pytest.mark.parametrize("basename", ["con", "prn", "aux", "nul", "com1", "com9", "lpt1", "lpt9"])
    @pytest.mark.parametrize("suffix", ["", ".controls"])
    def test_device_framework_id_rejected_without_filesystem_access(self, basename: str, suffix: str) -> None:
        from evidentia_api.routers.catalog import _validate_framework_id

        with pytest.raises(HTTPException) as error:
            _validate_framework_id(basename + suffix)

        assert error.value.status_code == 400
        assert error.value.detail["error"] == "invalid_id"

    @pytest.mark.parametrize(
        "framework_id", ["console", "con-controls", "con_controls", "auxiliary", "com10", "lpt10", "x.con", "x.nul"]
    )
    def test_device_name_lookalikes_remain_valid(self, framework_id: str) -> None:
        from evidentia_api.routers.catalog import _validate_framework_id

        assert _validate_framework_id(framework_id) == framework_id

    def test_bundled_framework_ids_remain_valid(self) -> None:
        from evidentia_api.routers.catalog import _validate_framework_id
        from evidentia_core.catalogs.manifest import load_manifest

        manifest = load_manifest()
        assert manifest.frameworks
        for entry in manifest.frameworks:
            assert _validate_framework_id(entry.id) == entry.id

    @pytest.mark.parametrize("outside_directory", ["user-catalogs-sibling", "outside"])
    def test_resolved_destination_escape_preserves_existing_files(
        self, cat_client: TestClient, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, outside_directory: str
    ) -> None:
        assert cat_client.post("/api/catalog/import", json=_import_payload()).status_code == 201
        user_dir = tmp_path / "user-catalogs"
        manifest_path = user_dir / "frameworks.yaml"
        catalog_path = _stored_catalog_path(tmp_path)
        catalog_before = catalog_path.read_bytes()
        manifest_before = manifest_path.read_bytes()
        outside_path = tmp_path / outside_directory / "acme-internal.json"
        outside_path.parent.mkdir()
        outside_path.write_bytes(b"Unrelated catalog bytes")
        original_lstat = Path.lstat

        def linked_root(path: str | Path, *args, **kwargs):
            value = original_lstat(path, *args, **kwargs)
            if Path(path) == user_dir:
                return os.stat_result((stat.S_IFLNK, *tuple(value)[1:]))
            return value

        with monkeypatch.context() as patch:
            patch.setattr(Path, "lstat", linked_root)
            response = cat_client.post("/api/catalog/import", json={**_import_payload(), "force": True})

        assert response.status_code == 503, response.text
        assert response.json()["code"] == "catalog_storage_unsupported"
        assert response.json()["publication"]["publication_state"] == "not_attempted"
        assert outside_path.read_bytes() == b"Unrelated catalog bytes"
        assert catalog_path.read_bytes() == catalog_before
        assert manifest_path.read_bytes() == manifest_before
        assert not list(user_dir.glob(".catalog-import-*"))

    def test_import_sets_text_depth_on_manifest_entry(self, cat_client: TestClient) -> None:
        # _SAMPLE_CATALOG's one control carries a real description, distinct
        # from its title, so the imported entry derives to "full".
        r = cat_client.post("/api/catalog/import", json=_import_payload())
        assert r.status_code == 201, r.text
        w = cat_client.get("/api/catalog/where?framework_id=acme-internal")
        assert w.status_code == 200, w.text
        text_depth = w.json()["text_depth"]
        assert isinstance(text_depth, str)
        assert text_depth == "full"

    def test_content_framework_id_mismatch_uses_path_id(self, cat_client: TestClient) -> None:
        # The path/body framework_id is authoritative for where the file
        # lands; a mismatching framework_id inside the content is rewritten.
        catalog = {**_SAMPLE_CATALOG, "framework_id": "something-else"}
        payload = {
            "framework_id": "acme-internal",
            "content": json.dumps(catalog),
            "format": "json",
        }
        r = cat_client.post("/api/catalog/import", json=payload)
        assert r.status_code == 201, r.text
        assert r.json()["framework_id"] == "acme-internal"


# ════════════════════════════════════════════════════════════════════
# remove
# ════════════════════════════════════════════════════════════════════


class TestRemove:
    def test_remove_imported_returns_204(self, cat_admin_client: TestClient) -> None:
        cat_admin_client.post("/api/catalog/import", json=_import_payload())
        r = cat_admin_client.delete("/api/catalog/acme-internal")
        assert r.status_code == 204, r.text
        # gone from the user dir
        w = cat_admin_client.get("/api/catalog/where?framework_id=acme-internal")
        assert w.status_code == 404

    def test_remove_unknown_returns_404(self, cat_admin_client: TestClient) -> None:
        r = cat_admin_client.delete("/api/catalog/never-imported")
        assert r.status_code == 404, r.text
        detail = r.json()["detail"]
        assert detail["error"] == "not_found"
        assert detail["resource"] == "user_catalog"

    def test_remove_bundled_returns_404(self, cat_admin_client: TestClient) -> None:
        # A bundled catalog is not user-imported, so it cannot be removed.
        r = cat_admin_client.delete("/api/catalog/nist-csf-2.0")
        assert r.status_code == 404, r.text

    def test_remove_path_traversal_rejected(self, cat_admin_client: TestClient) -> None:
        r = cat_admin_client.delete("/api/catalog/..%2Fescape")
        assert r.status_code in (400, 404), r.text


# ════════════════════════════════════════════════════════════════════
# RBAC enforcement (proves the require_role gates bite)
# ════════════════════════════════════════════════════════════════════


class TestCatalogRBAC:
    """Under a read-only policy the write + admin gates must deny.

    The other tests run as an editor or an admin, whom the
    ``require_role`` gates let through. These install a deny-by-default
    (read-only) policy and prove a write (import) → 403, an admin DELETE
    (remove) → 403, while a read (where) still returns 200.
    """

    def test_anonymous_import_denied_403(self, cat_readonly_client: TestClient) -> None:
        r = cat_readonly_client.post("/api/catalog/import", json=_import_payload())
        assert r.status_code == 403, r.text
        assert r.json()["detail"]["error"] == "rbac_denied"

    def test_anonymous_remove_denied_403(self, cat_readonly_client: TestClient) -> None:
        r = cat_readonly_client.delete("/api/catalog/acme-internal")
        assert r.status_code == 403, r.text
        assert r.json()["detail"]["error"] == "rbac_denied"

    def test_anonymous_where_allowed_200(self, cat_readonly_client: TestClient) -> None:
        # The read endpoint carries no require_role gate. The middleware asks
        # for "read", which the read-only policy allows.
        r = cat_readonly_client.get("/api/catalog/where?framework_id=nist-csf-2.0")
        assert r.status_code == 200, r.text


# ════════════════════════════════════════════════════════════════════
# OpenAPI error documentation (2026-07-06 error-shape convergence)
# ════════════════════════════════════════════════════════════════════


class TestCatalogOpenApiErrorDocs:
    """Every deliberate 4xx the catalog router raises is documented on
    its OpenAPI operation. Uses the project-wide app so the schema
    reflects the registered router."""

    def test_catalog_error_statuses_documented_in_openapi(self, api_client: TestClient) -> None:
        schema = api_client.get("/api/openapi.json").json()
        expected: list[tuple[str, str, list[str]]] = [
            ("/api/catalog/where", "get", ["400", "404"]),
            (
                "/api/catalog/license-info/{framework_id}",
                "get",
                ["400", "404"],
            ),
            ("/api/catalog/import", "post", ["400", "403"]),
            (
                "/api/catalog/{framework_id}",
                "delete",
                ["400", "403", "404"],
            ),
        ]
        for path, method, statuses in expected:
            responses = schema["paths"][path][method]["responses"]
            for status in statuses:
                assert status in responses, f"{method.upper()} {path} missing {status}"


def test_import_preserves_currency_in_where_and_license_info(cat_client: TestClient) -> None:
    data = {
        **_SAMPLE_CATALOG,
        "status": "retired",
        "notes": "Use the successor catalog.",
        "verified_on": "2026-09-09",
        "superseded_by": "acme-next",
        "source": "https://example.org/source",
        "license_url": "https://example.org/license",
        "license_required": True,
    }
    payload = {"framework_id": "acme-internal", "content": json.dumps(data), "tier": "C"}
    response = cat_client.post("/api/catalog/import", json=payload)
    assert response.status_code == 201, response.text
    for url in ("/api/catalog/where?framework_id=acme-internal", "/api/catalog/license-info/acme-internal"):
        response = cat_client.get(url)
        assert response.status_code == 200
        body = response.json()
        assert body["status"] == "retired"
        assert body["notes"] == "Use the successor catalog."
        assert body["verified_on"] == "2026-09-09"
        assert body["superseded_by"] == "acme-next"
    body = cat_client.get("/api/catalog/license-info/acme-internal").json()
    assert body["source_url"] == "https://example.org/source"
    assert body["license_url"] == "https://example.org/license"
    assert body["license_required"] is True


def test_yaml_import_preserves_unquoted_nested_dates(cat_client: TestClient, tmp_path: Path) -> None:
    content = (
        yaml.safe_dump(_SAMPLE_CATALOG)
        + """
verified_on: 2026-09-09
audit_contexts:
  US-TX:
    authority: Example CSA
    version: '5.9.5'
    source_url: https://example.org/audit
    verified_on: 2026-09-09
    valid_through: 2027-03-31
publication_notices:
  - id: FUTURE-1
    title: Future publication
    status: approved-future
    source_url: https://example.org/revision
    approved_on: 2026-08-10
    effective_on: 2029-10-01
"""
    )
    response = cat_client.post(
        "/api/catalog/import", json={"framework_id": "acme-internal", "format": "yaml", "content": content}
    )
    assert response.status_code == 201, response.text
    saved = json.loads(_stored_catalog_path(tmp_path).read_text(encoding="utf-8"))
    assert saved["verified_on"] == "2026-09-09"
    assert saved["audit_contexts"]["US-TX"]["valid_through"] == "2027-03-31"
    assert saved["publication_notices"][0]["effective_on"] == "2029-10-01"
    assert cat_client.get("/api/catalog/license-info/acme-internal").json()["verified_on"] == "2026-09-09"


def test_yaml_non_json_value_rejection_preserves_existing_import(cat_client: TestClient, tmp_path: Path) -> None:
    assert cat_client.post("/api/catalog/import", json=_import_payload()).status_code == 201
    folder = tmp_path / "user-catalogs"
    before = {p.name: p.read_bytes() for p in folder.iterdir() if p.is_file()}
    content = yaml.safe_dump(_SAMPLE_CATALOG) + "notes: !!set {one: null, two: null}\n"
    response = cat_client.post(
        "/api/catalog/import",
        json={"framework_id": "acme-internal", "format": "yaml", "content": content, "force": True},
    )
    assert response.status_code == 400, response.text
    assert response.json()["detail"]["error"] == "invalid_body"
    assert {p.name: p.read_bytes() for p in folder.iterdir() if p.is_file()} == before


def _source_row_catalog_payload() -> dict[str, object]:
    from datetime import date

    row = {
        "source_sha256": "b" * 64,
        "sheet": " v6.1 ",
        "row": 1461,
        "source_id": 5.2,
        "source_id_format": "0.00",
        "interpreted_id": "5.20",
        "kind": "fragment",
        "values": {" raw\n": " \u00a0 ", "null": None, "empty": "", "bool": True, "int": 5, "float": 5.0, "U": None},
        "resolved_values": {"U": "Existing", "null": None, "bool": True, "int": 5, "float": 5.0, "zero": -0.0},
        "provenance": {"U:anchor": "U1460", "U:merged_range": "U1460:U1461"},
    }
    dated_row = {
        **row,
        "row": 1462,
        "source_id": date(2026, 7, 23),
        "values": {"date": date(2026, 7, 23), "date_text": "2026-07-23"},
        "resolved_values": {"date": date(2026, 7, 23)},
    }
    return {
        "framework_id": "acme-source-rows",
        "framework_name": "Source rows",
        "source": "test",
        "version": "1",
        "controls": [
            {
                "id": "AC-1",
                "title": "Top",
                "description": "Maintain a policy.",
                "source_rows": [row],
                "enhancements": [
                    {
                        "id": "AC-1(1)",
                        "title": "Child",
                        "description": "Apply the policy.",
                        "enhancements": [
                            {
                                "id": "AC-1(1)(a)",
                                "title": "Leaf",
                                "description": "Review the policy.",
                                "source_rows": [dated_row],
                            }
                        ],
                    }
                ],
            }
        ],
    }


@pytest.mark.parametrize("fmt", ["json", "yaml"])
@pytest.mark.parametrize("source_id", [None, "", "005", 0, 2**80, 5.0, 5.2, -0.0, True, False])
def test_imported_source_rows_survive_saved_reload_and_both_http_responses(
    cat_client: TestClient, fmt: str, source_id: object
) -> None:
    from evidentia_api.routers import frameworks
    from evidentia_core.catalogs.loader import load_evidentia_catalog
    from evidentia_core.catalogs.registry import FrameworkRegistry

    app = cat_client.app
    assert isinstance(app, FastAPI)
    app.include_router(frameworks.router, prefix="/api")
    data = _source_row_catalog_payload()
    data["controls"][0]["source_rows"][0]["source_id"] = source_id
    json_content = json.dumps(data, default=lambda value: value.isoformat())
    expected = json.loads(json_content)
    content = json_content if fmt == "json" else yaml.safe_dump(data, sort_keys=False)
    FrameworkRegistry.reset_instance()
    try:
        imported = cat_client.post(
            "/api/catalog/import", json={"framework_id": "acme-source-rows", "format": fmt, "content": content}
        )
        assert imported.status_code == 201, imported.text
        saved_path = Path(imported.json()["path"])
        saved = json.loads(saved_path.read_text(encoding="utf-8"))
        assert saved["controls"] == expected["controls"]
        loaded = load_evidentia_catalog(saved_path)
        assert loaded.control_count == 3
        assert loaded.get_control("5.20") is None
        top = cat_client.get("/api/frameworks/acme-source-rows")
        leaf = cat_client.get("/api/frameworks/acme-source-rows/controls/AC-1.1.A")
        assert top.status_code == leaf.status_code == 200
        expected_top = expected["controls"][0]
        expected_leaf = expected_top["enhancements"][0]["enhancements"][0]
        assert top.json()["controls"][0]["source_rows"] == expected_top["source_rows"]
        assert leaf.json()["source_rows"] == expected_leaf["source_rows"]
        assert (
            top.json()["controls"][0]["enhancements"][0]["enhancements"][0]["source_rows"]
            == expected_leaf["source_rows"]
        )
        actual_row = top.json()["controls"][0]["source_rows"][0]
        assert type(actual_row["source_id"]) is type(source_id)
        if isinstance(source_id, float) and source_id == 0:
            assert math.copysign(1, actual_row["source_id"]) == math.copysign(1, source_id)
        for mapping in ("values", "resolved_values"):
            for key, expected_value in expected_top["source_rows"][0][mapping].items():
                actual_value = actual_row[mapping][key]
                assert type(actual_value) is type(expected_value)
                if isinstance(expected_value, float) and expected_value == 0:
                    assert math.copysign(1, actual_value) == math.copysign(1, expected_value)
        assert type(top.json()["controls"][0]["source_rows"][0]["values"]["int"]) is int
        assert type(top.json()["controls"][0]["source_rows"][0]["values"]["float"]) is float
        assert cat_client.get("/api/frameworks/acme-source-rows/controls/5.20").status_code == 404
    finally:
        FrameworkRegistry.reset_instance()


@pytest.mark.parametrize("fmt", ["json", "yaml"])
@pytest.mark.parametrize("field", ["source_id", "values", "resolved_values"])
def test_invalid_source_evidence_force_import_preserves_installed_bytes(
    cat_client: TestClient, fmt: str, field: str
) -> None:
    data = _source_row_catalog_payload()
    content = json.dumps(data, default=lambda value: value.isoformat())
    valid_payload = {"framework_id": "acme-source-rows", "format": "json", "content": content}
    created = cat_client.post("/api/catalog/import", json=valid_payload)
    assert created.status_code == 201, created.text
    saved = Path(created.json()["path"])
    before = {path.name: path.read_bytes() for path in saved.parent.iterdir() if path.is_file()}
    changed = json.loads(content)
    row = changed["controls"][0]["source_rows"][0]
    row[field] = float("nan") if field == "source_id" else {"bad": float("nan")}
    invalid_content = json.dumps(changed) if fmt == "json" else yaml.safe_dump(changed, sort_keys=False)
    rejected = cat_client.post(
        "/api/catalog/import",
        json={"framework_id": "acme-source-rows", "format": fmt, "content": invalid_content, "force": True},
    )
    assert rejected.status_code == 400, rejected.text
    assert rejected.json()["detail"]["error"] == "invalid_body"
    assert {path.name: path.read_bytes() for path in saved.parent.iterdir() if path.is_file()} == before
    assert not list(saved.parent.glob(".catalog-import-*"))


@pytest.mark.parametrize("field", ["values", "resolved_values", "provenance"])
@pytest.mark.parametrize("nested", [False, True])
@pytest.mark.parametrize("bad_key", [1, 1.5, False, None])
def test_yaml_non_string_source_keys_reject_before_lossy_json_staging(
    cat_client: TestClient, field: str, nested: bool, bad_key: object
) -> None:
    data = _source_row_catalog_payload()
    created = cat_client.post(
        "/api/catalog/import",
        json={"framework_id": "acme-source-rows", "format": "yaml", "content": yaml.safe_dump(data, sort_keys=False)},
    )
    assert created.status_code == 201, created.text
    saved = Path(created.json()["path"])
    before = {path.name: path.read_bytes() for path in saved.parent.iterdir() if path.is_file()}
    control = data["controls"][0]
    if nested:
        control = control["enhancements"][0]["enhancements"][0]
    control["source_rows"][0][field] = {bad_key: "non-string key cell", str(bad_key): "string key cell"}
    rejected = cat_client.post(
        "/api/catalog/import",
        json={
            "framework_id": "acme-source-rows",
            "format": "yaml",
            "content": yaml.safe_dump(data, sort_keys=False),
            "force": True,
        },
    )
    assert rejected.status_code == 400, rejected.text
    assert rejected.json()["detail"]["error"] == "invalid_body"
    assert {path.name: path.read_bytes() for path in saved.parent.iterdir() if path.is_file()} == before
    assert not list(saved.parent.glob(".catalog-import-*"))


@pytest.mark.asyncio
@pytest.mark.parametrize("role", [Role.READER, Role.DENY])
async def test_native_import_role_refusal_precedes_body(role, monkeypatch, tmp_path):
    from evidentia_api.routers import catalog as catalog_router
    from evidentia_core.catalogs import open_corpora

    monkeypatch.setenv("EVIDENTIA_CATALOG_DIR", str(tmp_path / "catalog-denied-probe"))
    assert (
        Path(catalog_router.__file__).resolve()
        == Path(__file__).resolve().parents[3] / "packages/evidentia-api/src/evidentia_api/routers/catalog.py"
    )
    app = router_app(catalog_router.router, policy=RBACPolicy(default_role=role))
    counts = {"receive": 0, "source": 0}

    def source(*args, **kwargs):
        counts["source"] += 1
        pytest.fail("Denied request processed source values")

    monkeypatch.setattr(open_corpora, "_source_snapshot", source)

    async def receive():
        counts["receive"] += 1
        raise AssertionError("Denied request consumed a body")

    messages = []

    async def send(message):
        messages.append(message)

    await app(
        {
            "type": "http",
            "asgi": {"version": "3.0"},
            "http_version": "1.1",
            "method": "POST",
            "scheme": "http",
            "path": "/api/catalog/import-native",
            "raw_path": b"/api/catalog/import-native",
            "query_string": b"",
            "root_path": "",
            "headers": [
                (b"host", b"127.0.0.1:8000"),
                (b"content-type", b"application/json"),
                (b"content-length", b"not-a-number"),
            ],
            "server": ("127.0.0.1", 8000),
            "client": LOOPBACK_PEER,
        },
        receive,
        send,
    )
    assert next(message["status"] for message in messages if message["type"] == "http.response.start") == 403
    denied = json.loads(b"".join(message.get("body", b"") for message in messages))
    assert "EVIDENTIA_RBAC_POLICY_FILE" in denied["detail"]["message"], "the policy decided, not the caller check"
    assert counts == {"receive": 0, "source": 0}
    assert not (tmp_path / "catalog-denied-probe").exists()


@pytest.mark.parametrize(
    "body,headers,status",
    [
        (b"{}", {"content-type": "text/plain"}, 422),
        (b"{}", {"content-type": "application/json", "content-encoding": "gzip"}, 422),
        (b"{}", {"content-type": "application/json", "content-length": "3"}, 422),
        (b"{}", {"content-type": "application/json", "content-length": "16777217"}, 413),
        (b'{"profile":"unsupported","documents":[]}', {"content-type": "application/json"}, 422),
        (b'{"profile":"x","profile":"x","documents":[]}', {"content-type": "application/json"}, 422),
        (
            b'{"profile":"x","documents":[],"source_dir":"synthetic-private-path"}',
            {"content-type": "application/json"},
            422,
        ),
        (bytes([255]), {"content-type": "application/json"}, 422),
        (b'{"profile":"\\ud800","documents":[]}', {"content-type": "application/json"}, 422),
    ],
)
def test_native_import_closed_body_refusals(body, headers, status, cat_client, monkeypatch, tmp_path):
    from evidentia_api.routers import catalog as catalog_router

    calls = []

    def forbidden(*args, **kwargs):
        calls.append(True)
        pytest.fail("Rejected native body reached publication")

    monkeypatch.setattr(catalog_router.CatalogManifestTransaction, "commit", forbidden)
    result = cat_client.post("/api/catalog/import-native", content=body, headers=headers)
    assert result.status_code == status, result.text
    assert result.json() == {"code": "native_source_invalid"}
    assert calls == []
    assert not (tmp_path / "user-catalogs").exists()


@pytest.mark.asyncio
@pytest.mark.parametrize("extra", [0, 1])
async def test_native_import_counts_actual_stream_bytes(extra, monkeypatch, tmp_path):
    from evidentia_api.routers import catalog as catalog_router
    from evidentia_core.catalogs import loader

    monkeypatch.setenv("EVIDENTIA_CATALOG_DIR", str(tmp_path / "user-catalogs"))
    app = router_app(catalog_router.router)
    parse_sizes = []

    def parser(_path, *, raw_bytes, mode):
        from evidentia_core.models.open_corpora import NativeSourceError

        parse_sizes.append(len(raw_bytes))
        raise NativeSourceError()

    monkeypatch.setattr(loader, "_load_catalog_data", parser)
    chunks = [b" " * 1_048_576] * 16 + ([b" "] if extra else [])
    consumed = 0

    async def receive():
        nonlocal consumed
        body = chunks[consumed]
        consumed += 1
        return {"type": "http.request", "body": body, "more_body": consumed < len(chunks)}

    messages = []

    async def send(message):
        messages.append(message)

    await app(
        {
            "type": "http",
            "asgi": {"version": "3.0"},
            "http_version": "1.1",
            "method": "POST",
            "scheme": "http",
            "path": "/api/catalog/import-native",
            "raw_path": b"/api/catalog/import-native",
            "query_string": b"",
            "root_path": "",
            "headers": [(b"host", b"127.0.0.1:8000"), (b"content-type", b"application/json")],
            "server": ("127.0.0.1", 8000),
            "client": LOOPBACK_PEER,
        },
        receive,
        send,
    )
    assert next(message["status"] for message in messages if message["type"] == "http.response.start") == (
        413 if extra else 422
    )
    assert parse_sizes == ([] if extra else [16_777_216])
    assert not (tmp_path / "user-catalogs").exists()


@pytest.mark.parametrize("after_replace", [False, True])
def test_api_publication_failure_reports_observed_state(after_replace, cat_admin_client, tmp_path, monkeypatch):
    from evidentia_core.catalogs import user_dir
    from evidentia_core.models.open_corpora import CatalogStorageErrorEnvelope

    assert cat_admin_client.post("/api/catalog/import", json=_import_payload()).status_code == 201
    retained = _stored_catalog_path(tmp_path)
    original = user_dir.os.replace

    def fail(src, dst):
        if Path(dst).name == "frameworks.yaml":
            if after_replace:
                original(src, dst)
            raise OSError("synthetic-private-path-must-not-leak")
        return original(src, dst)

    monkeypatch.setattr(user_dir.os, "replace", fail)
    result = cat_admin_client.delete("/api/catalog/acme-internal")
    assert result.status_code == 503
    parsed = CatalogStorageErrorEnvelope.model_validate(result.json())
    assert parsed.code == parsed.publication.error_code == "catalog_publication_failed"
    assert parsed.publication.publication_state == ("committed" if after_replace else "not_committed")
    assert "synthetic-private-path" not in result.text
    assert retained.is_file()


@pytest.mark.parametrize("second", ["import", "remove"])
def test_two_changes_at_the_same_time_both_succeed(cat_admin_client, monkeypatch, second):
    """The storage refuses a change while another one is under way. The requests take turns instead."""
    from evidentia_core.catalogs import user_dir

    assert cat_admin_client.post("/api/catalog/import", json=_import_payload()).status_code == 201
    acquire = user_dir._NativeLock.acquire
    first_holds_it, both_hold_it = threading.Event(), threading.Barrier(2)

    def hold_for_a_second(lock, budget):
        acquire(lock, budget)
        first_holds_it.set()
        with contextlib.suppress(threading.BrokenBarrierError):
            both_hold_it.wait(timeout=1)

    monkeypatch.setattr(user_dir._NativeLock, "acquire", hold_for_a_second)
    changed = _import_payload(license_terms="Changed.") | {"force": True}
    with ThreadPoolExecutor(max_workers=1) as pool:
        first = pool.submit(cat_admin_client.post, "/api/catalog/import", json=changed)
        assert first_holds_it.wait(timeout=10)
        if second == "import":
            answer = cat_admin_client.post("/api/catalog/import", json=_import_payload("acme-other"))
        else:
            answer = cat_admin_client.delete("/api/catalog/acme-internal")
        assert first.result(timeout=10).status_code == 201
    assert answer.status_code == {"import": 201, "remove": 204}[second], answer.text
    left = {"import": ["acme-internal", "acme-other"], "remove": []}[second]
    assert sorted(entry.id for entry in user_dir.load_user_manifest().frameworks) == left


@pytest.mark.asyncio
async def test_native_import_deadline_cancels_a_stalled_body(monkeypatch, tmp_path):
    import asyncio
    import time

    from evidentia_api.routers import catalog as catalog_router
    from evidentia_core.models import open_corpora
    from starlette.requests import Request

    monkeypatch.setenv("EVIDENTIA_CATALOG_DIR", str(tmp_path / "catalogs"))
    original = open_corpora.NativeBudget.__init__

    def short_budget(self):
        original(self)
        self._deadline = time.monotonic() + 10.01

    monkeypatch.setattr(open_corpora.NativeBudget, "__init__", short_budget)
    cancelled = []

    async def receive():
        try:
            await asyncio.Future()
        except asyncio.CancelledError:
            cancelled.append(True)
            raise

    request = Request({"type": "http", "headers": [(b"content-type", b"application/json")]}, receive)
    result = await asyncio.wait_for(catalog_router.import_native_catalog(request), timeout=2)
    assert result.status_code == 503
    assert json.loads(result.body) == {"code": "processing_deadline_exceeded"}
    assert cancelled == [True]
    assert not (tmp_path / "catalogs").exists()


def test_native_import_openapi_describes_closed_inline_request(api_client):
    schema = api_client.get("/api/openapi.json").json()
    operation = schema["paths"]["/api/catalog/import-native"]["post"]
    body = operation["requestBody"]
    assert body["required"] is True
    request_schema = body["content"]["application/json"]["schema"]
    assert request_schema["additionalProperties"] is False
    assert set(request_schema["required"]) == {"profile", "documents"}
    documents = request_schema["properties"]["documents"]
    assert documents["minItems"] == documents["maxItems"] == 3
    assert documents["items"]["additionalProperties"] is False
    assert set(documents["items"]["required"]) == {"source_key", "raw_utf8"}
    assert "$ref" not in json.dumps(request_schema)
    assert set(operation["responses"]) >= {"201", "403", "409", "413", "422", "503"}
    errors = operation["responses"]["503"]["content"]["application/json"]["schema"]["anyOf"]
    assert {item["$ref"].rsplit("/", 1)[-1] for item in errors} == {
        "CatalogNativeCatalogStorageErrorEnvelope",
        "CatalogNativeNativeReadError",
    }


def test_api_cleanup_preserves_active_base_exception(cat_client, monkeypatch):
    from evidentia_api.routers import catalog as catalog_router

    primary = KeyboardInterrupt("synthetic primary")

    def validation(*args, **kwargs):
        raise primary

    def cleanup(*args, **kwargs):
        raise SystemExit("synthetic cleanup")

    monkeypatch.setattr(catalog_router, "load_evidentia_catalog", validation)
    monkeypatch.setattr(catalog_router.shutil, "rmtree", cleanup)
    payload = catalog_router.CatalogImportPayload.model_validate(_import_payload())
    with pytest.raises(KeyboardInterrupt) as caught:
        catalog_router.import_catalog(payload)
    assert caught.value is primary


@pytest.mark.asyncio
async def test_native_import_authentication_denial_never_reads_body(monkeypatch, tmp_path):
    from evidentia_api.auth_middleware import AuthProviderMiddleware
    from evidentia_api.routers import catalog as catalog_router
    from evidentia_core.plugins.auth import AuthResult

    class DeniedProvider:
        def authenticate(self, *, authorization_header):
            return AuthResult(authenticated=False, reason="Synthetic denial")

        def name(self):
            return "synthetic-denied-provider"

    monkeypatch.setenv("EVIDENTIA_CATALOG_DIR", str(tmp_path / "catalogs"))
    app = FastAPI()
    app.state.auth_provider = DeniedProvider()
    app.add_middleware(AuthProviderMiddleware)
    app.include_router(catalog_router.router, prefix="/api")
    receives = []

    async def receive():
        receives.append(True)
        raise AssertionError("Unauthenticated request read the body")

    messages = []

    async def send(message):
        messages.append(message)

    await app(
        {
            "type": "http",
            "asgi": {"version": "3.0", "spec_version": "2.4"},
            "http_version": "1.1",
            "method": "POST",
            "scheme": "http",
            "path": "/api/catalog/import-native",
            "raw_path": b"/api/catalog/import-native",
            "query_string": b"",
            "root_path": "",
            "headers": [(b"content-type", b"application/json")],
            "server": ("testserver", 80),
            "client": ("testclient", 1),
        },
        receive,
        send,
    )
    assert next(item["status"] for item in messages if item["type"] == "http.response.start") == 401
    assert receives == []
    assert not (tmp_path / "catalogs").exists()


def test_legacy_writer_schemas_include_publication_errors(api_client):
    schema = api_client.get("/api/openapi.json").json()
    for path, method in [("/api/catalog/import", "post"), ("/api/catalog/{framework_id}", "delete")]:
        for status in ("409", "503"):
            response = schema["paths"][path][method]["responses"][status]
            assert response["content"]["application/json"]["schema"]["$ref"].endswith(
                "/CatalogNativeCatalogStorageErrorEnvelope"
            )
