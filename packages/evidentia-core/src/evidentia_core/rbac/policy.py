"""RBAC policy model + decision helpers (v0.9.5 P3.3).

The decision function is intentionally trivial: a role ranking
(``reader < editor < admin``) and an action → minimum-role table.
The single entry point ``check_permission(identity, action,
policy)`` resolves the identity to a role, looks up the action's
minimum role, and returns the boolean.

Action taxonomy (initial v0.9.5 set; expandable as new surfaces
land):

- ``read``: collect, compute, list and show. Required role:
  ``reader``.
- ``write``: create or change a record (POA&M items, milestones,
  AI registrations), push to an outside system, call a model
  provider. Required role: ``editor``. Deleting such a record is
  ``admin``.
- ``admin``: deleting records, removing an imported catalog,
  saving the project configuration. Required role: ``admin``.

Policy file format (YAML)::

    # /etc/evidentia/rbac.yaml
    identities:
      alice@example.com: admin
      bob@example.com: editor
      reviewer@example.com: reader
    default_role: reader  # role for identities not listed; "deny"
                          # means that they have none

A file that leaves out ``default_role`` denies every identity it does
not list. Giving everybody a role is something the file has to say.

A policy holds only where somebody asks it. The API asks about every
request for data, and the CLI before every command.
:mod:`evidentia_core.operations` lists the action of each, and the few
that are open to everybody.
"""

from __future__ import annotations

from enum import Enum
from pathlib import Path
from typing import TYPE_CHECKING

from pydantic import Field

from evidentia_core.models.common import EvidentiaModel

if TYPE_CHECKING:
    pass


class Role(str, Enum):
    """Canonical RBAC roles, ordered ``reader < editor < admin``.

    String values match the policy-file YAML serialization. The
    ordering is enforced via :meth:`outranks` so callers don't
    hardcode the role hierarchy.
    """

    READER = "reader"
    EDITOR = "editor"
    ADMIN = "admin"
    DENY = "deny"
    """Pseudo-role: identity has NO permission. Used as the
    ``default_role`` value when operators want a deny-by-default
    policy. Never assignable to a real identity."""

    def rank(self) -> int:
        """Return the integer rank of this role (higher = more permissive).

        ``deny`` < ``reader`` < ``editor`` < ``admin``. Used by
        :meth:`outranks` and :func:`check_permission` to compare
        roles against action requirements.
        """
        return {
            Role.DENY: 0,
            Role.READER: 1,
            Role.EDITOR: 2,
            Role.ADMIN: 3,
        }[self]

    def outranks_or_equal(self, other: Role) -> bool:
        """Return True iff ``self`` has equal or greater authority than ``other``."""
        return self.rank() >= other.rank()


#: Mapping of action name → minimum role required. Centralized so
#: every call site uses the same authorization decision.
ACTION_MIN_ROLE: dict[str, Role] = {
    "read": Role.READER,
    "write": Role.EDITOR,
    "admin": Role.ADMIN,
}


class RBACPolicy(EvidentiaModel):
    """Identity → role mapping, and one role for everybody else.

    Loaded from a YAML/JSON file via :func:`load_policy_from_file`
    or constructed in-memory for tests.

    Operators opting into RBAC point ``EVIDENTIA_RBAC_POLICY_FILE``
    at their YAML. Policy files are immutable for the lifetime of
    the process; reloading requires a restart. Without a file the
    CLI uses :data:`DEFAULT_POLICY`, and the API decides by the kind
    of caller.
    """

    identities: dict[str, Role] = Field(
        default_factory=dict,
        description=(
            "Identity-string → Role mapping. Identity strings come "
            "from the v0.8.1 AuthProvider layer (token sub claim, "
            "mTLS subject DN, etc.). Match is exact-equality + "
            "case-sensitive."
        ),
    )
    default_role: Role = Field(
        default=Role.DENY,
        description=(
            "Role of an identity NOT in the ``identities`` map, and "
            "of a caller without an identity. Default "
            ":class:`Role.DENY`."
        ),
    )

    def role_for(self, identity: str | None) -> Role:
        """Resolve an identity string to its role.

        ``None`` identity (anonymous request) returns
        :attr:`default_role`. Identities not in the map also return
        :attr:`default_role`. This is the single resolution path so
        callers don't reimplement the lookup.

        Note: EvidentiaModel's ``use_enum_values=True`` serializes
        Role values as strings, so identities-dict values round-
        trip through Pydantic as raw strings. We coerce back to
        :class:`Role` here so callers always get the enum + can
        call :meth:`Role.outranks_or_equal`.
        """
        raw = self.default_role if identity is None else self.identities.get(identity, self.default_role)
        return Role(raw) if not isinstance(raw, Role) else raw


#: What the CLI uses without a policy file: everyone is admin, because
#: the user who runs the CLI already owns the files that it touches. The
#: API serves other people too and never falls back to this policy.
DEFAULT_POLICY = RBACPolicy(
    identities={},
    default_role=Role.ADMIN,
)


def check_permission(
    identity: str | None,
    action: str,
    *,
    policy: RBACPolicy | None = None,
) -> bool:
    """Return True iff the identity is authorized for the action.

    Args:
        identity: Authenticated identity string (or ``None`` for
            anonymous). Resolved via :meth:`RBACPolicy.role_for`.
        action: One of ``"read"`` / ``"write"`` / ``"admin"``
            (the keys of :data:`ACTION_MIN_ROLE`). Raises
            ``KeyError`` for unknown actions — fail-loud so
            misuse surfaces at call site, not silently as a
            403 in production.
        policy: The policy to decide by. When omitted, it is the
            permissive :data:`DEFAULT_POLICY` of the CLI, so a
            server must always pass one.

    Returns:
        ``True`` if ``policy.role_for(identity)`` outranks or
        equals the action's minimum role; ``False`` otherwise.
        Anonymous identity + deny-by-default policy → always
        False.
    """
    effective_policy = DEFAULT_POLICY if policy is None else policy
    role = effective_policy.role_for(identity)
    if role == Role.DENY:
        return False
    min_role = ACTION_MIN_ROLE[action]
    return role.outranks_or_equal(min_role)


def load_policy_from_file(path: Path) -> RBACPolicy:
    """Load a YAML or JSON policy file into a :class:`RBACPolicy`.

    File format (YAML)::

        identities:
          alice@example.com: admin
          bob@example.com: editor
        default_role: reader

    Raises:
        FileNotFoundError: If ``path`` does not exist.
        ValueError: If the file is not valid YAML/JSON OR the
            top-level structure doesn't match the schema. The
            error message names the failing field so operators
            can locate + fix the issue.
    """
    import yaml as yaml_mod

    if not path.exists():
        raise FileNotFoundError(f"RBAC policy file not found: {path}")
    raw = path.read_text(encoding="utf-8")
    try:
        data = yaml_mod.safe_load(raw)
    except yaml_mod.YAMLError as exc:
        raise ValueError(f"RBAC policy file {path} is not valid YAML/JSON: {exc}") from exc
    if not isinstance(data, dict):
        raise ValueError(f"RBAC policy file {path} must be a mapping; got {type(data).__name__}")
    return RBACPolicy.model_validate(data)
