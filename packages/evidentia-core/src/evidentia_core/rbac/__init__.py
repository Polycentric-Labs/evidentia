"""Role-based access-control primitives (v0.9.5 P3.3).

Introduces a minimal, opt-in RBAC model for Evidentia's CLI + API
surfaces. The primitives are deliberately conservative:

- Three canonical roles: ``reader`` / ``editor`` / ``admin``.
- Config-file-driven identity → role mapping. A file that leaves out
  ``default_role`` denies everybody it does not list.
- Single ``check_permission(identity, action)`` entry point so
  CLI + API enforcement converge on one decision function.
- FastAPI dependency factory ``require_role(action)`` makes
  router-level enforcement a one-liner.

Scope boundaries:

- This is NOT authentication. Identity arrives from a v0.8.1
  :class:`AuthProvider` (token / mTLS / SSO) — RBAC consumes the
  authenticated identity string + maps it to a role.
- The policy file is intentionally simple (YAML or JSON dict of
  ``identity → role``). A file with a ``tenants:`` key holds one such
  dict per tenant, and the ``@@<tenant>`` claim in the identity picks
  it (see :mod:`evidentia_core.rbac.multi_tenant`). There are no
  groups.
- Operators opt in by pointing ``EVIDENTIA_RBAC_POLICY_FILE`` at
  their YAML. Without it the CLI lets its user do everything, because
  that user already owns the files. The API does not: there the kind
  of caller decides (see ``evidentia_api.rbac_dependency``).

Cross-references:

- See :mod:`evidentia_core.plugins.auth` for the identity-
  resolution layer.
- See ``docs/threat-model.md`` v0.9.5 delta for the threat-model
  implications of opt-in RBAC.
"""

from evidentia_core.rbac.multi_tenant import (
    TENANT_CLAIM_SEPARATOR,
    InvalidTenantIdError,
    TenantRBACPolicy,
    check_permission_multi_tenant,
    load_multi_tenant_policy_from_file,
    load_rbac_policy_auto,
    resolve_tenant_from_identity,
    validate_tenant_id,
)
from evidentia_core.rbac.policy import (
    DEFAULT_POLICY,
    RBACPolicy,
    Role,
    check_permission,
    load_policy_from_file,
)

__all__ = [
    "DEFAULT_POLICY",
    "TENANT_CLAIM_SEPARATOR",
    "InvalidTenantIdError",
    "RBACPolicy",
    "Role",
    "TenantRBACPolicy",
    "check_permission",
    "check_permission_multi_tenant",
    "load_multi_tenant_policy_from_file",
    "load_policy_from_file",
    "load_rbac_policy_auto",
    "resolve_tenant_from_identity",
    "validate_tenant_id",
]
