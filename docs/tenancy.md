# Tenancy, access control and quotas

## Isolation

See [ADR 0005](adr/0005-shared-tables-with-rls.md). In short: every query is
scoped by `org_id`, and Postgres row-level security enforces the same rule
underneath for API requests.

Run the application as a **non-superuser** role, or RLS does nothing:

```sql
CREATE ROLE cerberus_app LOGIN PASSWORD '...' NOSUPERUSER NOBYPASSRLS;
GRANT USAGE ON SCHEMA public TO cerberus_app;
GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO cerberus_app;
GRANT USAGE ON ALL SEQUENCES IN SCHEMA public TO cerberus_app;
```

Run migrations as the owner role and the services as `cerberus_app`.

### IDOR review checklist

Every query reachable from the API was reviewed for insecure direct object
references (step 423):

| Area | Scoping |
|---|---|
| repositories, scans (`queries/repositories.sql`, `scans.sql`) | `org_id = $1` on every read, update and delete |
| findings list / detail / triage / bulk | `f.org_id = $1`; triage resolves the finding with `GetFindingRef(id, org)` first |
| finding events, audit log, API keys, notification settings | `org_id` filter on every statement |
| repository settings and rule toggles | repository looked up with `org_id` before writing |
| scan stream / packages | `ScanState(org, id)` gate before streaming |
| members, invitations, quotas, policies | `org_id` from the principal; target user must be a member of that org |
| memberships at login / org switch | by `user_id` (user-scoped), role re-read on switch |

Tests: `internal/api/tenancy_test.go` (cross-org IDs return 404),
`internal/store/tenancy_test.go` (RLS with unfiltered queries, cross-tenant
insert and update rejected, IDOR on findings, triage and repositories).

## Roles and permissions

`internal/auth/rbac.go` holds the matrix; handlers call
`auth.Authorize(ctx, action)`. `GET /v1/permissions` returns it with what the
caller may do.

| Action | Minimum role | API key scope |
|---|---|---|
| findings:read, policy:read, reports:read, members:read | viewer | read |
| findings:triage, scans:trigger, findings:explain, fixes:create | member | write |
| repos:settings, rules:write, policy:write, notifications:write, keys:manage, audit:read, members:invite, members:remove | admin | admin |
| members:set-owner, quotas:write | owner | admin |

API keys are capped by their scopes whatever the creator's role. Admins
cannot change or remove owners; the last owner cannot be demoted or removed.

## Invitations

Admins invite a GitHub username with a role (viewer, member, admin). The
invitation becomes a membership the next time that user signs in with
GitHub, and expires after 14 days.

## Quotas

| Quota | Default | Enforced |
|---|---|---|
| API requests per minute | 600 | API middleware, per-org token bucket (429 + Retry-After) |
| Scans per rolling 24 h | 500 | manual scans (429) and the scheduler (webhook scans dropped and logged) |
| Repositories | 200 | repository creation (429) |

Owners can override them per org with `PUT /v1/quotas`.

## Fair scheduling

`ORG_JOB_LIMIT` caps concurrently running jobs per org across all workers
(checked atomically in `ClaimJob` under an advisory lock), and jobs from an
org at its limit are re-queued with a delay. So a busy tenant can saturate
at most its own share; others' jobs keep flowing.
`TestOrgJobLimitIsExact` covers the cap.
