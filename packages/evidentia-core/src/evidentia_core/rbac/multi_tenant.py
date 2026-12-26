"""Multi-tenant RBAC primitives.

Adds a per-tenant layer above the v0.9.5 single-tenant
:class:`evidentia_core.rbac.policy.RBACPolicy`. The single-tenant
surface remains frozen + canonical for single-operator deployments;
multi-tenant is an additive opt-in for organizations that need
distinct authorization domains in one Evidentia instance.

**Policy file format (multi-tenant)**::

    tenants:
      acme-corp:
        identities:
          alice@acme.com: admin
          bob@acme.com: editor
        default_role: reader
      globex:
        identities:
          carol@globex.com: admin
        default_role: deny
    default_tenant: acme-corp  # tenant assigned to identities
                               # without an explicit tenant claim
    cross_tenant_admin_role: deny  # default; "admin" grants
                                   # nothing more yet, see below

**Identity claim format**:
- single-tenant identity (no claim): ``alice@example.com``
- tenant-claim identity: ``alice@example.com@@acme-corp``
  (the ``@@<tenant>`` suffix is the canonical Evidentia tenant claim)

The double-``@`` separator is chosen to (a) be lexically distinct
from any RFC 5322 valid email + (b) avoid collision with the
domain part of normal email addresses.

**What it covers**:

- :class:`TenantRBACPolicy` Pydantic model (root multi-tenant policy)
- :func:`check_permission_multi_tenant(identity, action, policy)`
  decision helper
- :func:`load_multi_tenant_policy_from_file(path)` YAML loader
- :func:`resolve_tenant_from_identity(identity)` parse helper

The CLI and the API load a file with a ``tenants:`` key through
:func:`load_rbac_policy_auto` and decide with
:func:`check_permission_multi_tenant`, in the same places as with a
single-tenant policy. The CLI also takes the tenant from
``--rbac-tenant`` or ``EVIDENTIA_RBAC_TENANT``.

**What it does not cover**:

- Separate data. A tenant decides the role, not which records it
  applies to. All tenants share the same stores; only release
  cadence keeps its evidence under ``tenants/<tenant>/``.
- A tenant claim for the API token. Its principal is always
  ``local-operator``.
- The intended semantic of ``cross_tenant_admin_role``: admin in all
  other tenants for whoever holds the role in a home tenant. That
  needs a claim for the home tenant, which nothing passes on.

Threat-model boundary: multi-tenant RBAC does NOT replace
authentication. Identity (with or without a tenant claim) arrives
from the AuthProvider or from a login in front of the API;
multi-tenant RBAC consumes it. An identity without a claim belongs
to ``default_tenant``, and is denied if there is none.
"""

from __future__ import annotations

import re
from pathlib import Path

from pydantic import Field, field_validator

from evidentia_core.audit import EventAction, EventOutcome, get_logger
from evidentia_core.models.common import EvidentiaModel
from evidentia_core.rbac.policy import (
    ACTION_MIN_ROLE,
    RBACPolicy,
    Role,
    load_policy_from_file,
)

_log = get_logger("evidentia.rbac.multi_tenant")

#: Canonical tenant-claim separator in identity strings.
TENANT_CLAIM_SEPARATOR = "@@"

#: Pattern restricting tenant IDs to a safe slug shape.
#:
#: The canonical convention (per :class:`TenantRBACPolicy.tenants`
#: docstring) is lowercase + hyphenated (``acme-corp``, ``globex-inc``).
#: This pattern accepts the canonical form plus uppercase letters +
#: underscores for operators with legacy naming conventions, while
#: rejecting anything that could escape a filesystem path component
#: (slashes, dots, NUL, etc.). v0.9.8 P1.6 enforces this at the
#: storage-path layer to prevent a tenant-id-as-traversal-attack.
_TENANT_ID_PATTERN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{0,62}$")


class InvalidTenantIdError(ValueError):
    """Raised when a tenant id contains characters that could escape a path component."""


def validate_tenant_id(tenant_id: str) -> str:
    """Validate + return a tenant id as a safe filesystem path component (v0.9.8 P1.6).

    ``get_evidence_store_dir`` and ``get_poam_store_dir`` check the
    tenant with it if a caller gives them one. No command or route
    does. Release cadence, the only part that has a store per tenant,
    checks the same pattern itself. The tenant id is rejected when:

    - Empty / whitespace-only
    - Longer than 63 characters (POSIX path-component soft limit)
    - Contains any character outside ``[A-Za-z0-9_-]``
    - Starts with a non-alphanumeric character (no leading hyphens /
      underscores so the slug stays git-friendly + URL-safe)

    Args:
        tenant_id: Operator-supplied tenant slug.

    Returns:
        The same string, returned for convenience so callers can
        chain :func:`validate_tenant_id` into a path construction.

    Raises:
        InvalidTenantIdError: When the id fails the format check.
    """
    if not isinstance(tenant_id, str) or not _TENANT_ID_PATTERN.match(tenant_id):
        raise InvalidTenantIdError(
            f"Invalid tenant id {tenant_id!r}: must match "
            f"{_TENANT_ID_PATTERN.pattern} (alphanumeric start, "
            f"alphanumeric / hyphen / underscore body, max 63 chars)."
        )
    return tenant_id


def resolve_tenant_from_identity(
    identity: str | None,
) -> tuple[str | None, str | None]:
    """Parse an identity into ``(bare_identity, tenant_claim)``.

    Conventions:

    - ``None`` identity → ``(None, None)`` (anonymous; no tenant).
    - ``alice@example.com`` (no claim) → ``("alice@example.com", None)``.
    - ``alice@example.com@@acme-corp`` → ``("alice@example.com", "acme-corp")``.
    - Empty string → ``(None, None)`` (treated as anonymous, matching
      the v0.9.5 :func:`evidentia.cli._rbac_lifecycle.get_rbac_identity`
      empty-env-var convention).

    Multiple ``@@`` separators are interpreted as: first separator
    splits identity from tenant; the tenant portion may contain
    further ``@@`` (unusual but allowed for forward compat).
    """
    if not identity:
        return None, None
    if TENANT_CLAIM_SEPARATOR not in identity:
        return identity, None
    bare, _, tenant = identity.partition(TENANT_CLAIM_SEPARATOR)
    return bare, tenant or None


class TenantRBACPolicy(EvidentiaModel):
    """Multi-tenant RBAC policy.

    Contains a per-tenant :class:`RBACPolicy` map + a default-tenant
    fallback + an optional cross-tenant admin role. Backward-compat
    with single-tenant: a single-tenant policy file can be wrapped
    via :meth:`from_single_tenant_policy` to use this multi-tenant
    decision path uniformly.
    """

    tenants: dict[str, RBACPolicy] = Field(
        default_factory=dict,
        description=(
            "Map of tenant_id → :class:`RBACPolicy` for that tenant. "
            "Each per-tenant policy is a complete v0.9.5 RBACPolicy "
            "(identities map + default_role). Tenant IDs are operator-"
            "defined slugs; conventionally lowercase + hyphenated "
            "(e.g., 'acme-corp', 'globex-inc')."
        ),
    )
    default_tenant: str | None = Field(
        default=None,
        description=(
            "Tenant assigned to identities arriving WITHOUT an "
            "explicit ``@@tenant`` claim, and to a caller without an "
            "identity. When ``None``, both are denied. Operators wanting "
            "strict tenant-claim enforcement leave this ``None``; operators "
            "wanting backward-compat with v0.9.5 single-tenant "
            "behavior set it to their primary tenant_id."
        ),
    )
    cross_tenant_admin_role: Role = Field(
        default=Role.DENY,
        description=(
            "Reserved for people who look after several tenants: "
            "whoever holds this role in a home tenant would be an admin "
            "in all the others. That needs a claim for the home tenant, "
            "and nothing passes one on yet. "
            ":func:`check_permission_multi_tenant` knows only the tenant "
            "of the call, where an admin may do everything already. So "
            ":attr:`Role.ADMIN` grants nothing more than the default, "
            ":attr:`Role.DENY`. Its one effect is on the audit log: each "
            "call that the tenant's own policy denies emits "
            ":attr:`EventAction.RBAC_TENANT_BOUNDARY_CROSSED`. No other "
            "value is accepted."
        ),
    )

    @field_validator("cross_tenant_admin_role")
    @classmethod
    def _restrict_cross_tenant_admin_role(cls, value: object) -> object:
        """Accept only :attr:`Role.ADMIN` and :attr:`Role.DENY` (F-V98-04).

        With a lower role, everybody who holds it in a tenant could do
        there what only an admin may.
        """
        role = value if isinstance(value, Role) else Role(value)
        if role not in (Role.ADMIN, Role.DENY):
            raise ValueError(
                f"cross_tenant_admin_role must be 'admin' or 'deny'; "
                f"got {role.value!r}. With a lower role, everybody who "
                f"holds it in a tenant could do there what only an "
                f"admin may."
            )
        return value

    @classmethod
    def from_single_tenant_policy(
        cls,
        policy: RBACPolicy,
        tenant_id: str = "default",
    ) -> TenantRBACPolicy:
        """Wrap an :class:`RBACPolicy` as a policy with exactly one tenant.

        That tenant is also the default, so identities without a
        tenant claim belong to it.
        """
        return cls(
            tenants={tenant_id: policy},
            default_tenant=tenant_id,
        )

    def policy_for_tenant(self, tenant_id: str | None) -> RBACPolicy | None:
        """Resolve a tenant_id (or default) to its :class:`RBACPolicy`.

        Returns ``None`` when:
        - ``tenant_id`` is None AND :attr:`default_tenant` is also None
          (operator wants strict tenant-claim enforcement; no-claim →
          no policy → deny)
        - The resolved tenant_id is not in :attr:`tenants`

        Otherwise returns the per-tenant :class:`RBACPolicy`.
        """
        effective_tenant = tenant_id or self.default_tenant
        if effective_tenant is None:
            return None
        return self.tenants.get(effective_tenant)


def check_permission_multi_tenant(
    identity: str | None,
    action: str,
    *,
    policy: TenantRBACPolicy,
) -> bool:
    """Multi-tenant variant of :func:`evidentia_core.rbac.check_permission`.

    Decision sequence:

    1. Parse the identity into ``(bare_identity, tenant_claim)`` via
       :func:`resolve_tenant_from_identity`. ``None`` identity → tenant
       claim is also None.
    2. Resolve the tenant_claim (or :attr:`TenantRBACPolicy.default_tenant`
       if no claim) to a per-tenant :class:`RBACPolicy`. Unknown tenant
       OR no-claim-and-no-default → return False (deny).
    3. Check ``bare_identity``'s role in that tenant's policy via the
       v0.9.5 :func:`evidentia_core.rbac.check_permission`.
    4. If that denies and ``cross_tenant_admin_role`` is ``admin``, emit
       :attr:`EventAction.RBAC_TENANT_BOUNDARY_CROSSED`. The answer
       stays a deny: the setting grants nothing yet (see its
       description).

    Raises ``KeyError`` for unknown ``action`` values — same fail-loud
    semantic as the single-tenant decision function.
    """
    bare_identity, tenant_claim = resolve_tenant_from_identity(identity)
    tenant_policy = policy.policy_for_tenant(tenant_claim)
    if tenant_policy is None:
        return False

    # Per-tenant check.
    role = tenant_policy.role_for(bare_identity)
    if role == Role.DENY:
        # Per-tenant deny; fall through to the audit event below.
        pass
    else:
        min_role = ACTION_MIN_ROLE[action]
        if role.outranks_or_equal(min_role):
            return True

    # :class:`EvidentiaModel` sets ``use_enum_values=True``, so
    # ``policy.cross_tenant_admin_role`` round-trips as the raw
    # string (``'deny'`` / ``'admin'`` / etc.) rather than the
    # :class:`Role` enum. Coerce once so the comparison + method
    # calls below operate on enum instances. Closes a v0.9.7 latent
    # bug where ``outranks_or_equal`` would raise ``AttributeError``
    # on the string. The bug was never triggered in v0.9.7 because
    # most operators leave the field at the default DENY (which
    # short-circuits before any coercion is needed).
    escalation_role = (
        policy.cross_tenant_admin_role
        if isinstance(policy.cross_tenant_admin_role, Role)
        else Role(policy.cross_tenant_admin_role)
    )
    if escalation_role == Role.DENY:
        return False
    # Only the tenant of the call is known here, and an admin of it has
    # already got True above. So this is False for everybody who arrives,
    # until something passes on a claim for the caller's home tenant.
    home_role = tenant_policy.role_for(bare_identity)
    escalation_granted = home_role.outranks_or_equal(escalation_role)
    # The fields go into `evidentia=` as well (F-V98-03), so that a SIEM
    # can filter on them instead of parsing the message.
    _log.warning(
        action=EventAction.RBAC_TENANT_BOUNDARY_CROSSED,
        outcome=(EventOutcome.SUCCESS if escalation_granted else EventOutcome.FAILURE),
        message=(
            f"Cross-tenant escalation {'granted' if escalation_granted else 'denied'} "
            f"for identity {bare_identity!r} (claimed_tenant={tenant_claim!r}, "
            f"action={action!r}, escalation_role={escalation_role.value!r})"
        ),
        evidentia={
            "identity": bare_identity,
            "claimed_tenant": tenant_claim,
            "escalation_role": escalation_role.value,
            "action": action,
        },
    )
    return escalation_granted


def load_multi_tenant_policy_from_file(path: Path) -> TenantRBACPolicy:
    """Load a multi-tenant policy file (YAML / JSON).

    File schema::

        tenants:
          acme-corp:
            identities:
              alice@acme.com: admin
              bob@acme.com: editor
            default_role: reader
          globex:
            identities:
              carol@globex.com: admin
            default_role: deny
        default_tenant: acme-corp
        cross_tenant_admin_role: deny  # default; explicit for clarity

    Raises:
        FileNotFoundError: If ``path`` does not exist.
        ValueError: If the file is not valid YAML/JSON OR the top-level
            structure does not match the schema. The error message
            names the failing field so operators can locate + fix.
    """
    import yaml as yaml_mod

    if not path.exists():
        raise FileNotFoundError(f"Multi-tenant RBAC policy file not found: {path}")
    raw = path.read_text(encoding="utf-8")
    try:
        data = yaml_mod.safe_load(raw)
    except yaml_mod.YAMLError as exc:
        raise ValueError(f"Multi-tenant RBAC policy file {path} is not valid YAML/JSON: {exc}") from exc
    if not isinstance(data, dict):
        raise ValueError(f"Multi-tenant RBAC policy file {path} must be a mapping; got {type(data).__name__}")
    return TenantRBACPolicy.model_validate(data)


def load_rbac_policy_auto(path: Path) -> RBACPolicy | TenantRBACPolicy:
    """Load an RBAC policy file, auto-detecting single- vs multi-tenant (v0.9.8 P1.4).

    A YAML/JSON file with a top-level ``tenants:`` key is a multi-tenant
    policy and loads as :class:`TenantRBACPolicy`; everything else loads
    as a single-tenant :class:`RBACPolicy`.

    This is the single detection point shared by BOTH RBAC enforcement
    surfaces — the CLI process-lifetime loader
    (:mod:`evidentia.cli._rbac_lifecycle`) and the FastAPI app
    (:func:`evidentia_api.app.create_app`). Sharing it guarantees the
    CLI and the REST API classify the same policy file identically;
    a v0.9.8 pre-release review (finding F-V98-02) caught the API side
    silently lacking the detection the CLI had.

    Args:
        path: Path to the policy file.

    Returns:
        :class:`TenantRBACPolicy` when the file has a ``tenants:`` key,
        else :class:`RBACPolicy`. Callers branch on the type to dispatch
        to :func:`check_permission_multi_tenant` vs
        :func:`evidentia_core.rbac.check_permission`.

    Raises:
        FileNotFoundError: ``path`` does not exist.
        ValueError: The file is not valid YAML/JSON, the top-level value
            is not a mapping, or it fails the policy schema. Propagated
            from the underlying single/multi loaders.
    """
    import yaml as yaml_mod

    if not path.exists():
        raise FileNotFoundError(f"RBAC policy file not found: {path}")
    try:
        data = yaml_mod.safe_load(path.read_text(encoding="utf-8"))
    except yaml_mod.YAMLError as exc:
        raise ValueError(f"RBAC policy file {path} is not valid YAML/JSON: {exc}") from exc
    if not isinstance(data, dict):
        raise ValueError(f"RBAC policy file {path} must be a mapping at top level; got {type(data).__name__}")
    if "tenants" in data:
        return load_multi_tenant_policy_from_file(path)
    return load_policy_from_file(path)


__all__ = [
    "TENANT_CLAIM_SEPARATOR",
    "InvalidTenantIdError",
    "TenantRBACPolicy",
    "check_permission_multi_tenant",
    "load_multi_tenant_policy_from_file",
    "load_rbac_policy_auto",
    "resolve_tenant_from_identity",
    "validate_tenant_id",
]
