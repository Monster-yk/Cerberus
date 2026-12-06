# Security notes: OWASP API Security Top 10 (2023) applied to Cerberus

| Risk | Applies? | What Cerberus does now | Still to do |
|---|---|---|---|
| **API1 Broken Object Level Authorization** | Yes, the biggest risk for a multi-tenant tool | Every query is scoped by `org_id`; another org's ID returns 404, not 403, so IDs can't be probed. Tested in `TestTenantIsolation*`. UUIDs are not guessable. | Postgres Row-Level Security as a second wall (Phase 8). |
| **API2 Broken Authentication** | Yes | No auth yet: one default org. | GitHub OAuth, sessions/API keys (Phase 6). |
| **API3 Broken Object Property Level Authorization** | Yes | Response DTOs are separate structs, so internal fields (e.g. `org_id`, `idempotency_key`) never leak. `DisallowUnknownFields` rejects mass-assignment attempts. | Role checks per field when RBAC arrives. |
| **API4 Unrestricted Resource Consumption** | Yes | 1 MB body limit, page size capped at 200, per-IP rate limit, server read/write/header timeouts, DB pool cap, query contexts. | Per-tenant quotas, scan concurrency limits (Phase 3). |
| **API5 Broken Function Level Authorization** | Later | n/a until roles exist. | Admin-only routes behind RBAC middleware. |
| **API6 Unrestricted Access to Sensitive Business Flows** | Somewhat | Idempotency keys stop accidental duplicate scans. | Rate-limit scan creation per repo. |
| **API7 Server-Side Request Forgery** | Yes, later | Repository URLs are validated (http/https, no credentials) but never fetched yet. | When cloning: allow-list hosts (github.com), block private IP ranges, no redirects to internal addresses. |
| **API8 Security Misconfiguration** | Yes | Security headers, strict CORS allow-list (no `*` with credentials), distroless non-root image, Postgres bound to 127.0.0.1 in compose, generic 500 messages. | TLS termination, CSP for the dashboard. |
| **API9 Improper Inventory Management** | Yes | One versioned prefix (`/v1`) and an OpenAPI spec as the source of truth. | Contract tests against the spec. |
| **API10 Unsafe Consumption of APIs** | Yes, later | `httpx.Get` has timeouts, context, and a response-size cap. | Validate GitHub/OSV responses strictly; verify webhook HMACs (Phase 3). |

## Other rules we follow

- **Never log secrets.** `logx` redacts any attribute whose key looks like a token, password, cookie, DSN or authorization header.
- **Config errors name variables, never values.**
- **SQL is always parameterised** (`$1`, sqlc). No string-built queries.
- **DB errors are never shown to clients.** They're mapped to 404/409/400 or a generic 500, with details logged under the request ID.
- **`X-Forwarded-For` is not trusted** for rate limiting, because any client can forge it.
