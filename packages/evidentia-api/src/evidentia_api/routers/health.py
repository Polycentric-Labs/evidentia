"""Health + version endpoints — minimal dependencies.

These are used by:
- The Playwright e2e-smoke test (`wait-on http://127.0.0.1:8000/api/health`)
- The React UI on load to verify the backend is reachable
- Deployment health probes
"""

from __future__ import annotations

import sys

from fastapi import APIRouter, Request

from evidentia_api import __version__ as api_version
from evidentia_api.auth_middleware import is_auth_configured
from evidentia_api.caller import CallerKind, get_caller
from evidentia_api.roles import local_role
from evidentia_api.schemas import HealthResponse, VersionResponse

router = APIRouter()


@router.get("/health", response_model=HealthResponse)
async def health(request: Request) -> HealthResponse:
    """Liveness probe: returns 200 when the server is serving requests.

    Anybody may ask, because the path is in ``UNAUTHENTICATED_PATHS``. The other
    two fields are for the web console. ``auth_configured`` tells it whether to
    offer credentialed actions, which gives away no more than the 401 of any
    data route does. ``loopback_role`` tells a local caller what it may do
    without a credential. Everybody else gets null, whatever the setting is.
    """
    local = get_caller(request).kind is CallerKind.LOCAL
    return HealthResponse(
        status="ok",
        version=api_version,
        auth_configured=is_auth_configured(request.app),
        loopback_role=local_role(request.app) if local else None,
    )


@router.get("/version", response_model=VersionResponse)
async def version() -> VersionResponse:
    """Return installed Evidentia component versions + Python info."""
    # Imports deferred so health stays dependency-light when cores fail.
    try:
        from evidentia_core import __version__ as core_version
    except ImportError:
        core_version = "unknown"
    try:
        from evidentia_ai import __version__ as ai_version
    except ImportError:
        ai_version = "unknown"

    py = ".".join(str(v) for v in sys.version_info[:3])
    return VersionResponse(
        api_version=api_version,
        core_version=core_version,
        ai_version=ai_version,
        python_version=py,
    )
