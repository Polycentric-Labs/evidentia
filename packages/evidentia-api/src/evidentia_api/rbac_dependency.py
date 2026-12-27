"""The role gate of a route.

A route, or a whole router, names the action it performs::

    from evidentia_api.rbac_dependency import require_role

    @router.post("/poam/items", dependencies=[require_role("write")])
    async def create_poam_item(...): ...

    router = APIRouter(dependencies=[require_role("read")])

A route without a gate is still closed to a caller who may not read: ``AuthProviderMiddleware`` asks
:func:`is_allowed` that question in front of every data route. A gate is for the actions that need more.

Who the caller is comes from :mod:`evidentia_api.caller`. What the caller may do depends on the policy file
that ``EVIDENTIA_RBAC_POLICY_FILE`` names, which is read once, when the application is built:

- with a policy, the policy decides, and it gives ``default_role`` to everybody it does not list;
- without one, an authenticated caller is admin, because the single token is the operator's own credential,
  and a local caller has the loopback role (:mod:`evidentia_api.roles`);
- an unauthenticated caller is refused either way. The middleware has already sent it a 401; the gate says no
  as well for an application that mounts these routers without the middleware.

Under a :class:`TenantRBACPolicy` the tenant comes from the ``@@<tenant>`` suffix of the principal and from
nowhere else. The AuthProvider names the principal after it has checked the credential, so a client cannot
claim a tenant through a header, and the environment variables that the CLI reads have no effect here.

RBAC does not replace authentication: it only maps the identity it is given to a role.
"""

from __future__ import annotations

from typing import Any

from evidentia_core.rbac import (
    RBACPolicy,
    Role,
    TenantRBACPolicy,
    check_permission,
    check_permission_multi_tenant,
)
from fastapi import Depends, HTTPException, Request

from evidentia_api.caller import CallerKind, get_caller, named_identity
from evidentia_api.roles import local_role, rbac_denied


def _get_request_identity(request: Request) -> str | None:
    """Return the authenticated identity, or None for a caller without one.

    1. ``request.state.auth_principal``: what :class:`AuthProviderMiddleware` stored from
       :attr:`AuthResult.principal`. It may carry an ``@@<tenant>`` claim.
    2. The name from a login in front of the API (:func:`~evidentia_api.caller.named_identity`).
    """
    principal = getattr(request.state, "auth_principal", None)
    if principal is not None:
        return principal  # type: ignore[no-any-return]
    return named_identity(request)


def _policy_for(request: Request, identity: str | None) -> RBACPolicy | TenantRBACPolicy:
    """Return the policy that decides about this request.

    It is never ``evidentia_core.rbac.DEFAULT_POLICY``. That one makes everybody an admin, which suits the
    CLI, whose user owns the files anyway.
    """
    kind = CallerKind.AUTHENTICATED if identity is not None else get_caller(request).kind
    if kind is CallerKind.UNAUTHENTICATED:
        return RBACPolicy(default_role=Role.DENY)
    policy: RBACPolicy | TenantRBACPolicy | None = getattr(request.app.state, "rbac_policy", None)
    if policy is not None:
        return policy
    return RBACPolicy(default_role=local_role(request.app) if kind is CallerKind.LOCAL else Role.ADMIN)


def is_allowed(request: Request, action: str) -> bool:
    """Return whether the caller may perform ``action``. The middleware and every gate decide with this."""
    identity = _get_request_identity(request)
    policy = _policy_for(request, identity)
    if isinstance(policy, TenantRBACPolicy):
        return check_permission_multi_tenant(identity, action, policy=policy)
    return check_permission(identity, action, policy=policy)


def require_role(action: str) -> Any:
    """Build the dependency that lets a request through only if its caller may perform ``action``.

    ``action`` is ``"read"``, ``"write"`` or ``"admin"``, the keys of
    :data:`evidentia_core.rbac.policy.ACTION_MIN_ROLE`. A refusal is a 403 with ``error: rbac_denied``.

    The result is already wrapped in ``Depends()``, so it goes into a ``dependencies=[...]`` list as it is.
    """

    def _dependency(request: Request) -> None:
        if not is_allowed(request, action):
            identity = _get_request_identity(request)
            raise HTTPException(status_code=403, detail=rbac_denied(request, action, identity))

    # Typed Any: Depends() is not a Callable, and FastAPI's dependencies list takes it as it is.
    return Depends(_dependency)
