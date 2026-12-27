"""Shared fixtures for FastAPI TestClient coverage of the evidentia-api layer.

Each test gets a fresh FastAPI app + TestClient. The gap store is redirected
to a per-test tmp_path so saved reports don't leak between tests or into the
developer's real platformdirs store. The clients are local callers, which is
what a browser or a script on the same machine is.
"""

from __future__ import annotations

from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from loopback import loopback_client


@pytest.fixture
def api_environment(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """A tmp_path gap store, a clean config dir and fresh process-wide state."""
    # Redirect the gap store to tmp_path so save_report/list_reports don't
    # touch the developer's real user-data directory.
    monkeypatch.setenv("EVIDENTIA_GAP_STORE_DIR", str(tmp_path / "gap_store"))
    # Avoid picking up any parent evidentia.yaml during find_config_file().
    # chdir alone is insufficient — the walk still climbs tmp_path's real
    # ancestors (pytest tmp dirs live under $HOME, which may hold a stray
    # evidentia.yaml), so bound the router's config search to tmp_path.
    monkeypatch.chdir(tmp_path)
    import evidentia_api.routers.config as _config_router

    _real_find = _config_router.find_config_file
    monkeypatch.setattr(
        _config_router,
        "find_config_file",
        lambda start=None: _real_find(start=start or Path.cwd(), stop_at=tmp_path),
    )

    # Clear the config loader's LRU cache from previous tests.
    from evidentia_core.config import _load_config_cached

    _load_config_cached.cache_clear()

    # Reset network-guard state so a prior test can't leak offline-mode.
    from evidentia_core.network_guard import set_offline

    set_offline(False)

    # Reset the framework registry singleton — some tests mutate it.
    from evidentia_core.catalogs.registry import FrameworkRegistry

    FrameworkRegistry.reset_instance()


@pytest.fixture
def api_client(api_environment: None) -> TestClient:
    """A local caller with the role it has unless the operator picks another: editor."""
    from evidentia_api.app import create_app

    return loopback_client(create_app())


@pytest.fixture
def admin_client(api_environment: None) -> TestClient:
    """A local caller on a server started with ``--loopback-role admin``, for the admin-only routes."""
    from evidentia_api.app import create_app

    return loopback_client(create_app(loopback_role="admin"))
