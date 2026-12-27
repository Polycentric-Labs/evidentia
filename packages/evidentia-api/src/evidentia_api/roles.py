"""What a caller without an identity may do.

:mod:`evidentia_api.caller` says who sent a request. A *local* caller sent no credential, so its role is a
setting of the server: the loopback role, which is editor unless the operator picks another. A loaded policy
file takes over from that setting, and its ``default_role`` then applies to a local caller like to anybody
else the policy does not list.
"""

from __future__ import annotations

import os
from typing import TYPE_CHECKING, Any

from evidentia_core.rbac import RBACPolicy, Role, TenantRBACPolicy
from evidentia_core.rbac.policy import ACTION_MIN_ROLE

from evidentia_api.caller import CallerKind, get_caller

if TYPE_CHECKING:
    from starlette.applications import Starlette
    from starlette.requests import Request

LOOPBACK_ROLE_ENV = "EVIDENTIA_API_LOOPBACK_ROLE"
DEFAULT_LOOPBACK_ROLE = Role.EDITOR


def resolve_loopback_role(value: str | None = None) -> Role:
    """Return the loopback role: ``value``, else the environment variable, else editor.

    Anything that is not the name of a role raises ValueError. A typing error has to stop the server, because
    every role it could fall back to is one that the operator did not choose.
    """
    source = "The loopback role"
    if value is None:
        source = LOOPBACK_ROLE_ENV
        value = os.environ.get(LOOPBACK_ROLE_ENV, "").strip()
        if not value:
            return DEFAULT_LOOPBACK_ROLE
    try:
        return Role(value)
    except ValueError:
        names = ", ".join(role.value for role in sorted(Role, key=Role.rank))
        raise ValueError(f"{source} is {value!r}, which is not one of: {names}.") from None


def role_without_identity(policy: RBACPolicy | TenantRBACPolicy) -> Role:
    """Return the role that ``policy`` gives a caller without an identity."""
    if isinstance(policy, TenantRBACPolicy):
        default = policy.policy_for_tenant(None)
        return Role.DENY if default is None else default.role_for(None)
    return policy.role_for(None)


def local_role(app: Starlette) -> Role:
    """Return the role that a local caller has on this server."""
    policy = getattr(app.state, "rbac_policy", None)
    if policy is None:
        return Role(getattr(app.state, "loopback_role", DEFAULT_LOOPBACK_ROLE))
    return role_without_identity(policy)


def rbac_denied(request: Request, action: str, identity: str | None = None) -> dict[str, Any]:
    """Build the ``detail`` of a 403. The message names the setting that decided."""
    if get_caller(request).kind is CallerKind.LOCAL and getattr(request.app.state, "rbac_policy", None) is None:
        message = (
            f"A local caller has the role '{local_role(request.app).value}' on this server, and this action needs "
            f"'{ACTION_MIN_ROLE[action].value}'. The operator sets the role with --loopback-role or "
            f"{LOOPBACK_ROLE_ENV}."
        )
    else:
        message = (
            "Identity does not have permission for this action. "
            "Operators configure RBAC via EVIDENTIA_RBAC_POLICY_FILE."
        )
    return {"error": "rbac_denied", "action": action, "identity": identity or "anonymous", "message": message}
