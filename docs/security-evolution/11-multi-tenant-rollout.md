# ADR-0011 · Multi-tenant rollout

Status: proposed (needs a product decision before code)

## Problem

One ARTEX deployment currently serves one trust domain. The security-evolution
tables already carry `tenant_id` (schema.sql: "所有表都带 tenant_id：首期固定
'default'，为后续多租户预留 (ADR-0005)"), but every query hardcodes
`db.DefaultTenant`, and the rest of the platform (tasks, assets, exploration,
findings, traffic, conversations, skills, MCP) has no tenant column at all.

A real rollout means: two customers' data never appears in one response, one
token cannot read another tenant's task, and an operator's role is scoped to a
tenant.

## Current state (grounded)

- `sec_*` tables: `tenant_id TEXT NOT NULL DEFAULT 'default'`, unique keys are
  per tenant (`UNIQUE (tenant_id, name)`, `UNIQUE (tenant_id, format, external_id)`).
- Queries pass `DefaultTenant` literally (e.g. `db/approvals.go`,
  `db/security_audit.go`).
- `sec_users` is global; RBAC roles are global.
- Tasks/assets/traffic/conversations have no tenant dimension.
- JWT: `sub`, `role`, `ep` (epoch), signed with the admin-password-derived key.

## Options

1. **Tenant only the security domain first.** Low risk, but two tenants would
   still share tasks and assets - not a real isolation.
2. **Tenant everything (recommended).** One tenant column on every
   engagement-owned table plus a request-scoped tenant every query filters on.
   Bigger, but the only version that is actually safe.
3. **Deployment per tenant.** No code change, strong isolation, but defeats the
   point of a shared console.

## Proposed design (option 2)

Data model
- `tenants(id text pk, name, created_at, disabled_at)`.
- `tenant_id` on: tasks, explorations, exploration_nodes/edges/anchors,
  assets, companies, findings, traffic hosts/exchanges, conversations,
  mcp_servers, skills (or global skills marked shared), llm_profiles, settings
  (per-tenant overrides), and `sec_users`.
- Unique keys become per tenant (asset dedup keys, task names, skill names...).

Request context
- JWT gains `tenant` (default `"default"`); the login response includes it.
- `db.WithTenant(ctx, id)` / `tenantFrom(ctx)`; every store method takes the
  tenant from the context (never from a header or body).
- A single SQL helper appends `tenant_id=$n` so no query can forget it.

Auth and roles
- `sec_users.tenant_id`; a user belongs to one tenant (an operator with several
  tenants gets one account per tenant, or a membership table - open question).
- Only a platform admin can create tenants.

UI
- Tenant switcher for platform admins; everything else is implicitly scoped.

Tests
- A cross-tenant test matrix: create A and B, then assert every list/get API of
  A cannot see B (this is the acceptance criterion, not the schema).

## Migration phases

1. Schema: tenants table + nullable `tenant_id` columns with a backfill to
   `'default'`, then NOT NULL.
2. Context plumbing + the SQL helper; convert stores package by package with
   the cross-tenant test enabled per package.
3. Auth: tenant claim, per-tenant users, role scoping.
4. UI switcher and per-tenant settings.
5. Retire the literal `DefaultTenant` call sites; a lint test fails if it
   reappears in a query.

## Open questions

- Can one user belong to several tenants?
- Is the traffic/evidence store per tenant or shared with references?
- Are skills and detection rules global (shared intel) or per tenant?
- What happens to the recording proxy and its CA in a shared deployment?

Until these are answered, changing the code would bake in a model that is
expensive to undo.
