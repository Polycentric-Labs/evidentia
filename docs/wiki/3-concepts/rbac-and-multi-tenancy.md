# RBAC and multi-tenancy

Evidentia ships role-based access-control (RBAC) primitives and a multi-tenant extension on top of them. This page explains what those primitives do, how the decision functions work, and what is and is not wired yet. RBAC is enforced on every REST operation that touches data and on every CLI command that does ([What a policy covers](#what-a-policy-covers) names the few that are open to everybody). A **multi-tenant** policy is enforced in the same places. It gives people a role per tenant but does not separate the data: [all tenants share the same stores](#whats-wired-multi-tenant-and-what-is-not). This page is precise about that boundary so you do not overclaim a capability that hasn't shipped.

The code lives in `packages/evidentia-core/src/evidentia_core/rbac/` (`policy.py` for single-tenant, `multi_tenant.py` for multi-tenant).

> **Scope, up front.** RBAC is **not authentication.** Identity arrives from a separate layer, either an `AuthProvider`, which reads the `Authorization` header, or [a login of your own](#a-login-of-your-own) in front of the API. RBAC consumes the authenticated identity string and maps it to a role. Without authentication the REST API knows no names. It lets in callers on its own machine, gives them all the same role, and refuses everybody else (see [Without a policy file](#without-a-policy-file)).

## Single-tenant RBAC (`rbac/policy.py`)

The single-tenant model is deliberately minimal: a small role hierarchy and one action→minimum-role table, with a single decision entry point so the CLI and the REST API converge on the same logic.

### Roles

`Role` is a 4-member string enum, ordered `deny < reader < editor < admin`:

| Member | Value | Rank | Meaning |
|---|---|---|---|
| `DENY` | `deny` | 0 | Pseudo-role — no permission. Used as `default_role` for deny-by-default; never assignable to a real identity. |
| `READER` | `reader` | 1 | collect evidence, compute, list and show. |
| `EDITOR` | `editor` | 2 | create and change records (POA&M items, milestones, AI registrations), push to an outside system, call a model provider. Deleting a record needs `admin`. |
| `ADMIN` | `admin` | 3 | delete records, remove an imported catalog, save the project configuration, clear the cache of explanations. |

The ordering is encoded in `Role.rank()` and compared via `Role.outranks_or_equal(other)`, so callers never hardcode the hierarchy. The action taxonomy is the module-level `ACTION_MIN_ROLE` dict: `read → READER`, `write → EDITOR`, `admin → ADMIN`.

### Policy and decision

`RBACPolicy` (an `EvidentiaModel`) maps identities to roles with an explicit default:

- `identities: dict[str, Role]` — exact-match, case-sensitive identity→role mapping.
- `default_role: Role`: the role for identities not in the map, and for a caller without an identity. **Default `DENY`**, so a policy that leaves it out gives no role to whoever it does not list. (`role_for(identity)` is the single resolution path; it coerces the `use_enum_values` string back to a `Role` so callers always get the enum.)

The decision function:

```python
check_permission(identity, action, *, policy=None) -> bool
```

It resolves the identity to a role, returns `False` immediately if the role is `DENY`, otherwise returns whether the role outranks-or-equals the action's minimum. An **unknown `action`** raises `KeyError`, a deliberate fail-loud choice so misuse surfaces at the call site rather than silently becoming a production 403. When no policy is passed, `DEFAULT_POLICY` applies, which makes everyone an admin. That suits the CLI, whose user already owns the files. A server must always pass a policy, and the REST API does.

Policies load from YAML or JSON via `load_policy_from_file(path)`:

```yaml
# /etc/evidentia/rbac.yaml
identities:
  alice@example.com: admin
  bob@example.com: editor
  reviewer@example.com: reader
default_role: reader   # role for unlisted identities; "deny" = no role
```

If you leave `default_role` out, it is `deny`. A policy gives unknown identities a role only if it says so.

List everybody who needs a role:

- The API token signs in as `local-operator`. Without an entry the token holder gets `default_role`, not `admin`.
- The CLI takes its name from `--rbac-identity` or `EVIDENTIA_RBAC_IDENTITY`. A blank variable counts as no name. A blank option, or a tenant without a name in front of it such as `@@acme`, stops the command with exit code 2.
- A CLI call without a name, and an API caller on the server's machine without a token, have no identity. Both get `default_role`.

### What a policy covers

- **The API asks the policy about every request for data.** A caller whose role is `deny` gets a 403 from all of these routes, reads included. What stays open is what is [open to everybody](web-console-security.md#standing-controls): the liveness probes, the API description and the static files of the console.
- **The CLI asks it before a command does anything.** Only `serve`, `version`, `doctor`, `mcp doctor` and `--help` are open to everybody, and the server that `serve` starts asks about each request. A command needs the same role as the REST operation that does the same. [Commands that can exit 77](../4-reference/exit-codes.md#commands-that-can-exit-77) lists the role of each one, and the options that need a higher one. A denied call exits with code 77 and changes nothing. A policy file that cannot be read stops every command that asks, with code 1.

The CLI believes the name that it is given, and it works with the file permissions of the person who starts it. The policy therefore stops mistakes and jobs that do more than they should. To keep other users of the machine away from the stores, use file permissions.

### If you had a policy file before v0.14.0

Until v0.13.3 the CLI asked the policy in 13 commands: `evidence save`, `evidence show`, `evidence history`, `catalog import`, `catalog remove`, `conmon release-series`, and under `collect` the commands `entra-m365`, `retention`, `enterprise-retention`, `registry`, `incident-clock`, `scap` and `release-cadence`. All the others ran whatever the file said. Without a policy file nothing changes for you. With one, check this wherever `EVIDENTIA_RBAC_POLICY_FILE` is set and somebody runs `evidentia`:

1. Give each person and each job a name, with `EVIDENTIA_RBAC_IDENTITY` or `--rbac-identity`. A call without a name gets `default_role`, which is `deny` if the file leaves it out.
2. Add each name to the file, with the lowest role that covers what it runs. A job that only collects needs `reader`. Three collectors need `editor`, because they can store evidence: `collect nessus` and `collect greenbone`, also with `--no-save-evidence`, and `collect release-cadence` with `--persist`. A job that runs `gap analyze`, `risk generate`, `explain control` or a push to Jira, ServiceNow, Tableau or Power BI needs `editor`, and so does one that signs with Sigstore. Whatever deletes records needs `admin`, and so do `catalog remove`, `explain cache clear` and `mcp cimd-migrate`. [Commands that can exit 77](../4-reference/exit-codes.md#commands-that-can-exit-77) has the role of every command.
3. If the file has tenants, name the tenant too, with `--rbac-tenant`, `EVIDENTIA_RBAC_TENANT` or a `default_tenant` in the file.
4. An MCP client that starts `evidentia mcp serve` needs both variables in its own configuration, and a name with the role `reader`.
5. Let a job that branches on exit codes treat 77 as a refusal.

```yaml
identities:
  alice@example.com: admin
  nightly-collection: reader
  nightly-scan-import: editor   # runs collect nessus
  release-pipeline: editor   # runs gap analyze and pushes to Jira
default_role: deny
```

To try a name, run a command that changes nothing: `evidentia --rbac-identity nightly-collection poam list` exits 77 if the name has no role. That command needs only `reader`, so it does not show whether a job that needs `editor` will run.

### Without a policy file

| Caller | Role |
|---|---|
| The CLI user | `admin` |
| Whoever sends the API token | `admin` |
| Whoever [a login of your own](#a-login-of-your-own) names, while no token is configured | `admin` |
| A program on the server's machine, while no token is configured | The loopback role: `editor`, unless `evidentia serve --loopback-role` or `EVIDENTIA_API_LOOPBACK_ROLE` says otherwise |
| Everybody else at the API | None. The answer is a 401. |

[Web console security](web-console-security.md#default-posture) explains how the server tells its own machine from everybody else.

### A login of your own

An application that embeds the API can sign people in itself, for example with a cookie or a client certificate. Middleware that you add after `create_app()` runs first and passes the name on:

```python
from evidentia_api.app import create_app
from starlette.middleware.base import BaseHTTPMiddleware

app = create_app(loopback_role="deny")


async def sign_in(request, call_next):
    request.state.identity = my_login(request)  # a name, or None for a stranger
    return await call_next(request)


app.add_middleware(BaseHTTPMiddleware, dispatch=sign_in)
```

Whoever has a name counts as authenticated, and the policy file gives the role. Five rules go with that:

- Set the name only for somebody your code has signed in. Without a policy file, that person is an `admin`.
- Keep `loopback_role="deny"`. Otherwise a caller without a name still has the loopback role on the server's own machine, or behind a proxy that looks like it. A policy file overrides the loopback role, and its `default_role` then decides about a caller without a name. So leave `default_role` out or set it to `deny`, and list everybody who may read.
- Refuse names that contain `@@`, unless your own code adds the tenant. If the policy file has tenants, the part after `@@` picks one, so whoever signs in as `alice@@acme` acts as `alice` in `acme`.
- If the login uses a cookie, refuse cross-site requests in the same middleware. The API looks for them only while a caller has no name.
- Do not configure a token as well. Once there is one, every request for data needs it, and a name alone gets a 401.

The release cadence routes and a few collectors need a principal from an `AuthProvider`. Without one they answer 403 `auth_not_configured`.

### What's wired (single-tenant)

The single-tenant layer is enforced at runtime: operators point `EVIDENTIA_RBAC_POLICY_FILE` at their YAML, the CLI accepts a per-invocation `--rbac-identity` override (and the `EVIDENTIA_RBAC_IDENTITY` env var), and the FastAPI side has a `require_role(action)` dependency factory (`evidentia_api.rbac_dependency`) that makes router-level enforcement a one-liner. In front of the routes, `AuthProviderMiddleware` asks for `read`, so a route without a gate of its own is closed to a denied caller too. `Role`, `RBACPolicy`, `check_permission`, and `load_policy_from_file` are all frozen library entry points per [api-stability](../6-project/api-stability.md).

## Multi-tenant RBAC (`rbac/multi_tenant.py`)

The multi-tenant layer puts one policy per tenant *above* the single-tenant one, so that a single Evidentia instance can hold several authorization domains. The CLI and the API decide with it [in the same places](#whats-wired-multi-tenant-and-what-is-not) as with a single-tenant policy. It is an **additive opt-in**: the single-tenant surface stays as it is, frozen and canonical for single-operator deployments.

### Tenant claims and policy shape

Identity strings can carry a tenant claim using the canonical `@@` separator:

- `alice@example.com` — no claim.
- `alice@example.com@@acme-corp` — claims tenant `acme-corp`.

`resolve_tenant_from_identity(identity)` parses an identity into `(bare_identity, tenant_claim)`. The `@@` separator (the `TENANT_CLAIM_SEPARATOR` constant) is chosen to be lexically distinct from any RFC 5322 valid email and not collide with the domain part of normal addresses.

Use short slugs as tenant IDs. Where an ID becomes the name of a folder, it has to match `^[A-Za-z0-9][A-Za-z0-9_-]{0,62}$`, so that it cannot lead out of the store. Today that is the case in release cadence only. `validate_tenant_id` checks the same pattern for applications that embed the stores, and raises `InvalidTenantIdError`. Loading a policy file does not check it.

`TenantRBACPolicy` (an `EvidentiaModel`) holds:

- `tenants: dict[str, RBACPolicy]` — a complete single-tenant `RBACPolicy` per tenant.
- `default_tenant: str | None`: the tenant for whoever arrives *without* a claim. The API token does, because its name is always `local-operator`, and so does a caller without a name. `None` means strict claim-enforcement (no-claim → no policy → deny), so the API then refuses the token as well. Set it to a primary tenant for v0.9.5-style backward compatibility, and give `local-operator` a role there.
- `cross_tenant_admin_role: Role`: default `DENY`. `ADMIN` is the only other value that the model accepts, and it [grants nothing yet](#decision-function-and-cross_tenant_admin_role). With a lower role, everybody who holds it in a tenant could do there what only an admin may (finding F-V98-04).

The loader is `load_multi_tenant_policy_from_file(path)`, and `load_rbac_policy_auto(path)` auto-detects single- versus multi-tenant by the presence of a top-level `tenants:` key — the single detection point shared by both enforcement surfaces (a v0.9.8 review, F-V98-02, caught the API side previously lacking the detection the CLI had).

```yaml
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
cross_tenant_admin_role: deny   # default; explicit for clarity
```

### Decision function and `cross_tenant_admin_role`

`check_permission_multi_tenant(identity, action, *, policy)` parses the identity, takes the policy of its tenant (the claimed one, or `default_tenant`), and decides by the role that the identity has there. A tenant that the file does not define means deny, and so does an identity without a claim if there is no default. Unknown actions raise `KeyError`, same fail-loud semantic as single-tenant.

**`cross_tenant_admin_role` grants nothing yet.** It is reserved for people who look after several tenants: whoever holds the role in a **home** tenant would be an admin in **all others** too. For that, the decision function would have to know the home tenant apart from the tenant of the call, and nothing passes on such a claim. It only ever sees **one** tenant. So `admin` grants nothing more than `deny` does today, because whoever holds `admin` in that tenant may do everything there already. Its one effect is on the audit log: each time the tenant's own policy denies a call, the event `RBAC_TENANT_BOUNDARY_CROSSED` is written, always with the outcome `failure`. Leave the field at its default.

### What's wired (multi-tenant), and what is not

Point `EVIDENTIA_RBAC_POLICY_FILE` at a file with a `tenants:` key. The CLI and the API both load it and decide by tenant, in the same places as with a single-tenant policy.

- **The CLI** takes the tenant from the `@@` claim in the identity, from `--rbac-tenant`, or from `EVIDENTIA_RBAC_TENANT`, which the flag overrides. It believes what it is told, as it does with the identity. If the claim names a different tenant than the flag or the variable, every command that is not open to everybody stops with exit code 77. Without an identity, the flag and the variable have no effect.
- **The API** takes it from the `@@` claim in the name of the authenticated caller, which comes from an `AuthProvider` or from [a login of your own](#a-login-of-your-own). A client cannot claim a tenant with a header.
- **Whoever names no tenant** belongs to `default_tenant`, and is refused if there is none. That includes the API token and every caller without a name.

**A tenant decides the role, not which records it applies to.** All tenants share the same stores, so whoever may read in one tenant also reads what people in another one wrote. Only the release cadence commands and routes keep their evidence apart, under `tenants/<tenant>/` in the evidence store. This is a known limit, and v1.0 will still have it. To separate the data of two organizations, run a server for each, with store directories of its own.

**Not shipped**, and on the [roadmap](../6-project/roadmap.md) for a time after v1.0:

- **A tenant claim for the API token.** Its name is always `local-operator`.
- **Admin rights across tenants**, which `cross_tenant_admin_role` is reserved for.
- **Separate stores per tenant**, beyond release cadence.

## Related reading

- [Evidence integrity](evidence-integrity.md) — the CIMD scope layer (MCP-client tool gating), which complements RBAC's identity→role gating.
- [Frozen surfaces and stability](frozen-surfaces-and-stability.md): what a frozen surface promises, the RBAC entry points included.
- [Architecture](architecture.md) — where authorization sits relative to the rest of the pipeline.
- [`6-project/api-stability.md`](../6-project/api-stability.md) — the frozen RBAC library entry points + env-var contract.
- [`6-project/roadmap.md`](../6-project/roadmap.md): what is still planned for multi-tenant RBAC.
