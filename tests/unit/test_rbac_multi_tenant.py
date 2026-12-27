"""Tests for v0.9.7 P2.3 multi-tenant RBAC primitives.

Covers:

- :func:`resolve_tenant_from_identity` identity parser.
- :class:`TenantRBACPolicy` Pydantic model + helpers.
- :func:`check_permission_multi_tenant` decision function.
- :func:`load_multi_tenant_policy_from_file` YAML loader.

The single-tenant v0.9.5 surface is NOT touched (frozen per
api-stability.md v0.9.7 NORMATIVE). The multi-tenant primitives
are additive opt-in for v1.0-prep.
"""

from __future__ import annotations

from pathlib import Path

import pytest
from evidentia_core.rbac import (
    TENANT_CLAIM_SEPARATOR,
    RBACPolicy,
    Role,
    TenantRBACPolicy,
    check_permission_multi_tenant,
    load_multi_tenant_policy_from_file,
    resolve_tenant_from_identity,
)
from evidentia_core.rbac.policy import ACTION_MIN_ROLE

# ── resolve_tenant_from_identity ───────────────────────────────────


class TestResolveTenant:
    def test_none_identity(self) -> None:
        assert resolve_tenant_from_identity(None) == (None, None)

    def test_empty_string(self) -> None:
        assert resolve_tenant_from_identity("") == (None, None)

    def test_no_claim(self) -> None:
        bare, tenant = resolve_tenant_from_identity("alice@example.com")
        assert bare == "alice@example.com"
        assert tenant is None

    def test_with_claim(self) -> None:
        bare, tenant = resolve_tenant_from_identity("alice@example.com@@acme-corp")
        assert bare == "alice@example.com"
        assert tenant == "acme-corp"

    def test_separator_constant(self) -> None:
        # Stable separator — operators and other tools may depend on it.
        assert TENANT_CLAIM_SEPARATOR == "@@"

    def test_empty_tenant_treated_as_none(self) -> None:
        # 'alice@@' edge case: trailing claim is empty → tenant=None.
        bare, tenant = resolve_tenant_from_identity("alice@@")
        assert bare == "alice"
        assert tenant is None


# ── TenantRBACPolicy model ─────────────────────────────────────────


def _make_acme_policy() -> RBACPolicy:
    return RBACPolicy(
        identities={
            "alice@acme.com": Role.ADMIN,
            "bob@acme.com": Role.EDITOR,
        },
        default_role=Role.READER,
    )


def _make_globex_policy() -> RBACPolicy:
    return RBACPolicy(
        identities={"carol@globex.com": Role.ADMIN},
        default_role=Role.DENY,
    )


class TestTenantRBACPolicy:
    def test_default_policy_empty_tenants(self) -> None:
        policy = TenantRBACPolicy()
        assert policy.tenants == {}
        assert policy.default_tenant is None
        assert policy.cross_tenant_admin_role == Role.DENY

    def test_policy_for_known_tenant(self) -> None:
        policy = TenantRBACPolicy(
            tenants={
                "acme-corp": _make_acme_policy(),
                "globex": _make_globex_policy(),
            },
            default_tenant="acme-corp",
        )
        acme = policy.policy_for_tenant("acme-corp")
        assert acme is not None
        assert acme.role_for("alice@acme.com") == Role.ADMIN

    def test_policy_for_unknown_tenant(self) -> None:
        policy = TenantRBACPolicy(
            tenants={"acme-corp": _make_acme_policy()},
        )
        assert policy.policy_for_tenant("unknown-tenant") is None

    def test_policy_for_none_resolves_to_default_tenant(self) -> None:
        policy = TenantRBACPolicy(
            tenants={"acme-corp": _make_acme_policy()},
            default_tenant="acme-corp",
        )
        resolved = policy.policy_for_tenant(None)
        assert resolved is not None
        assert resolved.role_for("alice@acme.com") == Role.ADMIN

    def test_policy_for_none_no_default_returns_none(self) -> None:
        policy = TenantRBACPolicy(
            tenants={"acme-corp": _make_acme_policy()},
            # No default_tenant set.
        )
        assert policy.policy_for_tenant(None) is None

    def test_from_single_tenant_wraps_v095_policy(self) -> None:
        single = _make_acme_policy()
        wrapped = TenantRBACPolicy.from_single_tenant_policy(single)
        assert "default" in wrapped.tenants
        assert wrapped.default_tenant == "default"
        assert wrapped.tenants["default"].role_for("alice@acme.com") == Role.ADMIN

    def test_from_single_tenant_custom_tenant_id(self) -> None:
        single = _make_acme_policy()
        wrapped = TenantRBACPolicy.from_single_tenant_policy(single, tenant_id="acme-corp")
        assert "acme-corp" in wrapped.tenants
        assert wrapped.default_tenant == "acme-corp"


# ── check_permission_multi_tenant ──────────────────────────────────


@pytest.fixture()
def multi_tenant_policy() -> TenantRBACPolicy:
    return TenantRBACPolicy(
        tenants={
            "acme-corp": _make_acme_policy(),
            "globex": _make_globex_policy(),
        },
        default_tenant="acme-corp",
    )


class TestCheckPermissionMultiTenant:
    def test_alice_admin_in_acme(self, multi_tenant_policy: TenantRBACPolicy) -> None:
        assert check_permission_multi_tenant(
            "alice@acme.com@@acme-corp",
            "admin",
            policy=multi_tenant_policy,
        )

    def test_bob_editor_can_write(self, multi_tenant_policy: TenantRBACPolicy) -> None:
        assert check_permission_multi_tenant(
            "bob@acme.com@@acme-corp",
            "write",
            policy=multi_tenant_policy,
        )

    def test_bob_editor_cannot_admin(self, multi_tenant_policy: TenantRBACPolicy) -> None:
        assert not check_permission_multi_tenant(
            "bob@acme.com@@acme-corp",
            "admin",
            policy=multi_tenant_policy,
        )

    def test_acme_identity_in_globex_tenant_denied(self, multi_tenant_policy: TenantRBACPolicy) -> None:
        # alice's home is acme; globex policy treats her as unknown
        # with default_role=DENY.
        assert not check_permission_multi_tenant(
            "alice@acme.com@@globex",
            "read",
            policy=multi_tenant_policy,
        )

    def test_no_claim_resolves_to_default_tenant(self, multi_tenant_policy: TenantRBACPolicy) -> None:
        # No tenant claim → default_tenant=acme-corp.
        assert check_permission_multi_tenant(
            "alice@acme.com",
            "admin",
            policy=multi_tenant_policy,
        )

    def test_no_claim_no_default_tenant_denies(self) -> None:
        policy = TenantRBACPolicy(
            tenants={"acme-corp": _make_acme_policy()},
            # No default_tenant.
        )
        # alice has no claim + no default → deny.
        assert not check_permission_multi_tenant(
            "alice@acme.com",
            "read",
            policy=policy,
        )

    def test_unknown_tenant_denies(self, multi_tenant_policy: TenantRBACPolicy) -> None:
        assert not check_permission_multi_tenant(
            "alice@acme.com@@unknown-tenant",
            "read",
            policy=multi_tenant_policy,
        )

    def test_anonymous_falls_through_to_default_role(self, multi_tenant_policy: TenantRBACPolicy) -> None:
        # No identity → no tenant claim → default_tenant acme-corp
        # → unknown identity → default_role READER → can read.
        assert check_permission_multi_tenant(
            None,
            "read",
            policy=multi_tenant_policy,
        )
        # READER cannot admin.
        assert not check_permission_multi_tenant(
            None,
            "admin",
            policy=multi_tenant_policy,
        )

    def test_unknown_action_raises_keyerror(self, multi_tenant_policy: TenantRBACPolicy) -> None:
        with pytest.raises(KeyError):
            check_permission_multi_tenant(
                "alice@acme.com@@acme-corp",
                "delete-everything",
                policy=multi_tenant_policy,
            )


class TestCrossTenantAdminEscalation:
    def test_default_cross_tenant_admin_disabled(self) -> None:
        # cross_tenant_admin_role defaults to DENY → no escalation.
        policy = TenantRBACPolicy(
            tenants={
                "acme-corp": _make_acme_policy(),
                "globex": _make_globex_policy(),
            },
            default_tenant="acme-corp",
        )
        # alice is admin in acme. In globex she'd normally be denied.
        # No cross-tenant escalation → still denied.
        assert not check_permission_multi_tenant(
            "alice@acme.com@@globex",
            "read",
            policy=policy,
        )

    def test_admin_of_one_tenant_is_nobody_in_another(self) -> None:
        # Nothing tells the decision function that alice's home tenant is
        # acme-corp, so the setting cannot let her into globex.
        policy = TenantRBACPolicy(
            tenants={
                "acme-corp": _make_acme_policy(),
                "globex": _make_globex_policy(),
            },
            default_tenant="acme-corp",
            cross_tenant_admin_role=Role.ADMIN,
        )
        assert check_permission_multi_tenant("alice@acme.com@@acme-corp", "admin", policy=policy)
        assert not check_permission_multi_tenant("alice@acme.com@@globex", "read", policy=policy)

    @pytest.mark.parametrize("default_tenant", [None, "acme-corp", "unknown"])
    def test_admin_decides_exactly_like_deny(self, default_tenant: str | None) -> None:
        """The setting changes the audit log and no decision."""
        by_role = {f"{role.value}@example.com": role for role in Role}
        tenants = {
            "acme-corp": RBACPolicy(identities=by_role, default_role=Role.DENY),
            "globex": RBACPolicy(default_role=Role.READER),
        }
        off, on = (
            TenantRBACPolicy(tenants=tenants, default_tenant=default_tenant, cross_tenant_admin_role=role)
            for role in (Role.DENY, Role.ADMIN)
        )
        named = [
            caller + claim
            for caller in [*by_role, "stranger@example.com"]
            for claim in ["", "@@acme-corp", "@@globex", "@@unknown"]
        ]
        for identity in [None, *named]:
            for action in ACTION_MIN_ROLE:
                assert check_permission_multi_tenant(identity, action, policy=on) == check_permission_multi_tenant(
                    identity, action, policy=off
                ), (identity, action)

    def test_escalation_role_deny_no_escalation(self) -> None:
        # When cross_tenant_admin_role is DENY (default), no
        # escalation occurs even if the identity is admin in
        # its home tenant.
        policy = TenantRBACPolicy(
            tenants={"acme-corp": _make_acme_policy()},
            default_tenant="acme-corp",
            cross_tenant_admin_role=Role.DENY,
        )
        # alice is admin in acme. Access to a non-existent tenant
        # is still denied.
        assert not check_permission_multi_tenant(
            "alice@acme.com@@globex",
            "read",
            policy=policy,
        )


# ── load_multi_tenant_policy_from_file ─────────────────────────────


class TestLoadMultiTenantPolicy:
    def test_loads_valid_yaml(self, tmp_path: Path) -> None:
        path = tmp_path / "multi-tenant.yaml"
        path.write_text(
            "tenants:\n"
            "  acme-corp:\n"
            "    identities:\n"
            "      alice@acme.com: admin\n"
            "      bob@acme.com: editor\n"
            "    default_role: reader\n"
            "  globex:\n"
            "    identities:\n"
            "      carol@globex.com: admin\n"
            "    default_role: deny\n"
            "default_tenant: acme-corp\n",
            encoding="utf-8",
        )
        policy = load_multi_tenant_policy_from_file(path)
        assert policy.default_tenant == "acme-corp"
        assert "acme-corp" in policy.tenants
        assert "globex" in policy.tenants
        assert policy.tenants["acme-corp"].role_for("alice@acme.com") == Role.ADMIN

    @pytest.mark.parametrize("identity", ["nobody@acme.com", "nobody@acme.com@@acme-corp", None])
    def test_a_tenant_without_default_role_denies_whoever_it_does_not_list(
        self, tmp_path: Path, identity: str | None
    ) -> None:
        path = tmp_path / "multi-tenant.yaml"
        path.write_text(
            "tenants:\n  acme-corp:\n    identities:\n      alice@acme.com: admin\ndefault_tenant: acme-corp\n",
            encoding="utf-8",
        )
        policy = load_multi_tenant_policy_from_file(path)
        assert check_permission_multi_tenant("alice@acme.com", "admin", policy=policy) is True
        assert check_permission_multi_tenant(identity, "read", policy=policy) is False

    def test_missing_file_raises(self, tmp_path: Path) -> None:
        with pytest.raises(FileNotFoundError):
            load_multi_tenant_policy_from_file(tmp_path / "does-not-exist.yaml")

    def test_malformed_yaml_raises(self, tmp_path: Path) -> None:
        path = tmp_path / "bad.yaml"
        path.write_text("not: valid: yaml: at: all\n", encoding="utf-8")
        with pytest.raises(ValueError, match="not valid YAML/JSON"):
            load_multi_tenant_policy_from_file(path)

    def test_non_dict_top_level_raises(self, tmp_path: Path) -> None:
        path = tmp_path / "list.yaml"
        path.write_text("- entry-1\n- entry-2\n", encoding="utf-8")
        with pytest.raises(ValueError, match="must be a mapping"):
            load_multi_tenant_policy_from_file(path)


# ── Backward-compat: single-tenant unchanged ───────────────────────


class TestSingleTenantUntouched:
    """Smoke tests verifying the v0.9.5 single-tenant surface still
    works exactly as before (frozen per api-stability.md NORMATIVE)."""

    def test_single_tenant_rbac_policy_import(self) -> None:
        from evidentia_core.rbac import RBACPolicy

        policy = RBACPolicy(
            identities={"alice@example.com": Role.ADMIN},
            default_role=Role.READER,
        )
        assert policy.role_for("alice@example.com") == Role.ADMIN
        assert policy.role_for("unknown") == Role.READER

    def test_single_tenant_check_permission(self) -> None:
        from evidentia_core.rbac import RBACPolicy, check_permission

        policy = RBACPolicy(
            identities={"alice@example.com": Role.EDITOR},
            default_role=Role.READER,
        )
        assert check_permission("alice@example.com", "write", policy=policy)
        assert not check_permission("alice@example.com", "admin", policy=policy)


# ── RBAC_TENANT_BOUNDARY_CROSSED audit event (v0.9.8 P1.5) ─────────


class TestTenantBoundaryAuditEvent:
    """:attr:`EventAction.RBAC_TENANT_BOUNDARY_CROSSED` records denied calls.

    :func:`check_permission_multi_tenant` emits it when the tenant's
    own policy denies a call and ``cross_tenant_admin_role`` is
    ``admin``. The outcome is a failure each time, because the setting
    grants nothing.
    """

    def _policy_with_escalation(self) -> TenantRBACPolicy:
        return TenantRBACPolicy(
            tenants={
                "acme-corp": RBACPolicy(
                    identities={"alice@example.com": Role.ADMIN},
                    default_role=Role.DENY,
                ),
            },
            default_tenant="acme-corp",
            cross_tenant_admin_role=Role.ADMIN,
        )

    def _policy_without_escalation(self) -> TenantRBACPolicy:
        # cross_tenant_admin_role defaults to Role.DENY → escalation off.
        return TenantRBACPolicy(
            tenants={
                "acme-corp": RBACPolicy(
                    identities={"alice@example.com": Role.ADMIN},
                    default_role=Role.DENY,
                ),
            },
            default_tenant="acme-corp",
        )

    def test_no_event_when_escalation_disabled(self, caplog: pytest.LogCaptureFixture) -> None:
        """Default policy (cross_tenant_admin_role=DENY) never emits."""
        import logging

        policy = self._policy_without_escalation()
        with caplog.at_level(logging.WARNING, logger="evidentia.rbac.multi_tenant"):
            check_permission_multi_tenant(
                "bob@example.com",  # not in identities → DENY
                "read",
                policy=policy,
            )
        boundary_records = [r for r in caplog.records if r.name == "evidentia.rbac.multi_tenant"]
        assert boundary_records == []

    def test_event_fires_when_the_tenant_denies(self, caplog: pytest.LogCaptureFixture) -> None:
        """A denied call leaves one event with the outcome failure."""
        import logging

        policy = self._policy_with_escalation()
        with caplog.at_level(logging.WARNING, logger="evidentia.rbac.multi_tenant"):
            result = check_permission_multi_tenant(
                "bob@example.com",  # not in acme-corp, whose default is DENY
                "read",
                policy=policy,
            )
        assert result is False
        boundary_records = [r for r in caplog.records if r.name == "evidentia.rbac.multi_tenant"]
        assert len(boundary_records) == 1
        assert boundary_records[0].ecs_record["event"]["outcome"] == "failure"  # type: ignore[attr-defined]
        msg = boundary_records[0].getMessage()
        assert "denied" in msg.lower()
        assert "bob@example.com" in msg

    def test_no_event_when_the_tenant_grants(self, caplog: pytest.LogCaptureFixture) -> None:
        """An admin of the tenant may do everything there, so no event follows."""
        import logging

        policy = self._policy_with_escalation()
        with caplog.at_level(logging.WARNING, logger="evidentia.rbac.multi_tenant"):
            result = check_permission_multi_tenant(
                "alice@example.com",
                "admin",
                policy=policy,
            )
        assert result is True
        boundary_records = [r for r in caplog.records if r.name == "evidentia.rbac.multi_tenant"]
        assert boundary_records == []

    def test_event_message_includes_decision_context(self, caplog: pytest.LogCaptureFixture) -> None:
        """Audit event message carries identity + tenant + action + role."""
        import logging

        policy = self._policy_with_escalation()
        with caplog.at_level(logging.WARNING, logger="evidentia.rbac.multi_tenant"):
            check_permission_multi_tenant(
                "carol@globex.com@@acme-corp",
                "write",
                policy=policy,
            )
        boundary_records = [r for r in caplog.records if r.name == "evidentia.rbac.multi_tenant"]
        assert len(boundary_records) == 1
        msg = boundary_records[0].getMessage()
        # Identity (bare) + claimed_tenant + action + escalation_role
        # all appear in the message so auditors can reconstruct the
        # decision from the audit log alone.
        assert "carol@globex.com" in msg
        assert "acme-corp" in msg
        assert "write" in msg
        assert "admin" in msg


# ── v0.9.8 P1.4 — load_rbac_policy_auto (F-V98-02 shared loader) ──


class TestLoadRbacPolicyAuto:
    """The shared single/multi-tenant auto-detecting policy loader.

    F-V98-02: the API previously lacked the multi-tenant detection the
    CLI had. This loader is now the single detection point both use.
    """

    def test_single_tenant_file_loads_as_rbac_policy(self, tmp_path: Path) -> None:
        from evidentia_core.rbac import RBACPolicy, load_rbac_policy_auto

        policy_file = tmp_path / "single.yaml"
        policy_file.write_text(
            "identities:\n  alice@example.com: admin\ndefault_role: reader\n",
            encoding="utf-8",
        )
        policy = load_rbac_policy_auto(policy_file)
        assert isinstance(policy, RBACPolicy)
        assert not isinstance(policy, TenantRBACPolicy)

    def test_multi_tenant_file_loads_as_tenant_policy(self, tmp_path: Path) -> None:
        from evidentia_core.rbac import load_rbac_policy_auto

        policy_file = tmp_path / "multi.yaml"
        policy_file.write_text(
            "tenants:\n"
            "  acme-corp:\n"
            "    identities:\n"
            "      alice@example.com: admin\n"
            "    default_role: deny\n"
            "default_tenant: acme-corp\n",
            encoding="utf-8",
        )
        policy = load_rbac_policy_auto(policy_file)
        assert isinstance(policy, TenantRBACPolicy)
        assert policy.default_tenant == "acme-corp"

    def test_missing_file_raises(self, tmp_path: Path) -> None:
        from evidentia_core.rbac import load_rbac_policy_auto

        with pytest.raises(FileNotFoundError):
            load_rbac_policy_auto(tmp_path / "nope.yaml")

    def test_malformed_yaml_raises_value_error(self, tmp_path: Path) -> None:
        from evidentia_core.rbac import load_rbac_policy_auto

        policy_file = tmp_path / "bad.yaml"
        policy_file.write_text("not: valid: yaml: here\n", encoding="utf-8")
        with pytest.raises(ValueError, match="not valid YAML/JSON"):
            load_rbac_policy_auto(policy_file)

    def test_non_mapping_top_level_raises(self, tmp_path: Path) -> None:
        from evidentia_core.rbac import load_rbac_policy_auto

        policy_file = tmp_path / "list.yaml"
        policy_file.write_text("- just\n- a\n- list\n", encoding="utf-8")
        with pytest.raises(ValueError, match="must be a mapping"):
            load_rbac_policy_auto(policy_file)


# ── v0.9.8 P1.4 — F-V98-04: cross_tenant_admin_role constraint ────


class TestCrossTenantAdminRoleConstraint:
    """cross_tenant_admin_role must be ADMIN or DENY only.

    F-V98-04: with a lower role, everybody who holds it in a tenant
    could do there what only an admin may. The field validator refuses
    it when the policy is built.
    """

    def test_admin_accepted(self) -> None:
        policy = TenantRBACPolicy(cross_tenant_admin_role=Role.ADMIN)
        assert policy.cross_tenant_admin_role == Role.ADMIN

    def test_deny_accepted_and_is_default(self) -> None:
        # Explicit DENY.
        explicit = TenantRBACPolicy(cross_tenant_admin_role=Role.DENY)
        assert explicit.cross_tenant_admin_role == Role.DENY
        # DENY is also the default.
        default = TenantRBACPolicy()
        assert default.cross_tenant_admin_role == Role.DENY

    @pytest.mark.parametrize("bad_role", [Role.EDITOR, Role.READER])
    def test_sub_admin_role_rejected(self, bad_role: Role) -> None:
        from pydantic import ValidationError

        with pytest.raises(ValidationError, match="must be 'admin' or 'deny'") as refused:
            TenantRBACPolicy(cross_tenant_admin_role=bad_role)
        # The reason has to make sense to whoever wrote the policy file.
        assert f"got '{bad_role.value}'" in str(refused.value)
        assert "could do there what only an admin may" in str(refused.value)

    def test_sub_admin_role_rejected_from_yaml(self, tmp_path: Path) -> None:
        """The constraint also fires when loading a policy file."""
        policy_file = tmp_path / "bad.yaml"
        policy_file.write_text(
            "tenants:\n  acme-corp:\n    identities: {}\n    default_role: deny\ncross_tenant_admin_role: editor\n",
            encoding="utf-8",
        )
        with pytest.raises(ValueError, match="must be 'admin' or 'deny'"):
            load_multi_tenant_policy_from_file(policy_file)


# ── v0.9.8 P1.4 — F-V98-03: structured audit payload ─────────────


class TestBoundaryEventStructuredPayload:
    """RBAC_TENANT_BOUNDARY_CROSSED carries the documented evidentia={} payload.

    F-V98-03: the emit previously interpolated identity/tenant/role
    only into the human-readable message. events.py documents a
    structured payload so SIEM filters can pivot on the fields.
    """

    def test_emit_carries_structured_evidentia_fields(self, caplog: pytest.LogCaptureFixture) -> None:
        import logging

        policy = TenantRBACPolicy(
            tenants={
                "acme-corp": RBACPolicy(
                    identities={"alice@example.com": Role.ADMIN},
                    default_role=Role.DENY,
                ),
            },
            default_tenant="acme-corp",
            cross_tenant_admin_role=Role.ADMIN,
        )
        with caplog.at_level(logging.WARNING, logger="evidentia.rbac.multi_tenant"):
            check_permission_multi_tenant("bob@example.com@@acme-corp", "write", policy=policy)
        records = [r for r in caplog.records if r.name == "evidentia.rbac.multi_tenant"]
        assert len(records) == 1
        # The audit logger stashes the full ECS record under
        # `ecs_record`; the evidentia={} payload lands at the
        # `evidentia` key (logger.py _build_ecs_record).
        ecs = records[0].ecs_record  # type: ignore[attr-defined]
        payload = ecs["evidentia"]
        assert payload["identity"] == "bob@example.com"
        assert payload["claimed_tenant"] == "acme-corp"
        assert payload["escalation_role"] == "admin"
        assert payload["action"] == "write"
