# ADR 0005: Multi-tenancy with shared tables and Postgres row-level security

- Status: accepted
- Date: 2026-12-08

## Context

Cerberus serves many organisations from one deployment. Options:

1. **Shared tables with an `org_id` column** in every tenant-owned table.
2. **Schema per tenant**: strong separation, but migrations run N times and
   connection pools multiply.
3. **Database per tenant**: strongest isolation, highest operational cost.

## Decision

Shared tables (option 1), with two independent layers:

1. **Every query filters by `org_id`** taken from the authenticated principal,
   never from the request body. Lookups by ID are `WHERE org_id = $1 AND id = $2`,
   so another tenant's ID is indistinguishable from a missing one (404).
2. **Row-level security** on every tenant table (migration 00006). The pool's
   `PrepareConn` hook sets `app.current_org` from the request context
   (`tenant.With`), and policies allow only rows of that org. Tables are
   `FORCE ROW LEVEL SECURITY` so the owner role is bound too.

Background services (scheduler, worker, notifier, jobs) run in *system scope*
(`app.current_org` empty) because they legitimately work across orgs.

`memberships` and `sessions` are user-scoped (a user belongs to several
orgs and the login flow runs before an org is chosen), so they stay outside
RLS and are protected by query filters only.

## Consequences

- A forgotten `org_id` filter in an API path still cannot leak data.
- RLS is bypassed by superusers: production must connect as a non-superuser
  role (see docs/tenancy.md). The CI test creates such a role to prove it.
- One extra `set_config` round trip when a pooled connection changes tenant;
  connections remember their last scope, so repeated requests skip it.
- Materialized views (dashboard trend) do not support RLS; their queries keep
  explicit `org_id` filters.
