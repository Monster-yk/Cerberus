# Architecture v0 (end of Phase 2)

## Binaries

| Binary | Purpose |
|---|---|
| `cmd/api` | REST API for the dashboard and CLI |
| `cmd/migrate` | Applies schema migrations (`up`, `down`, `reset`, `status`) |

Later phases add `cmd/ingest`, `cmd/scheduler`, `cmd/worker`, `cmd/notifier` and the `cmd/cerberus` CLI.

## Packages and layers

```
HTTP request
   │
   ▼
internal/api        handlers: decode + validate input, call a service, encode output
   │                (depends on RepoService / ScanService interfaces it defines)
   ▼
internal/repos      business rules: normalise URLs, pagination, ownership checks
internal/scans      (depend on Store interfaces they define)
   │
   ▼
internal/store      Postgres implementation of those Store interfaces
   │                maps pgx errors -> internal/apperr
   ▼
internal/store/db   sqlc-generated queries (do not edit; run `make sqlc`)
```

Supporting packages:

- `internal/httpx`: middleware (request ID, logging, recovery, rate limit, security headers), JSON and problem helpers, health handlers, safe HTTP client.
- `internal/apperr`: the shared error vocabulary (`ErrNotFound`, `ErrConflict`, `InvalidError`).
- `internal/page`: opaque keyset-pagination cursors.
- `internal/logx`: JSON `slog` logger with secret redaction.
- `internal/config`: environment-based configuration with validation.
- `internal/store/memstore`: in-memory fake of the store for tests.
- `migrations/`: SQL migrations, embedded into binaries.
- `api/openapi.yaml`: the API contract, embedded and served at `/openapi.yaml`.

**Dependency rule:** arrows only point down. Services never import `store` or `pgx`; handlers never import `store`. Interfaces are declared by the consumer ("accept interfaces, return structs"), which is what lets tests swap in `memstore`.

## Request flow: `POST /v1/repositories/{id}/scans`

1. **Middleware chain:** `RequestID` → `WithLogger` (logger tagged with `request_id`) → `RequestLogger` → `Recoverer` → `SecurityHeaders` → CORS → (under `/v1`) rate limiter.
2. **Handler** (`scanHandlers.create`) parses the UUID, decodes the JSON body (1 MB cap, unknown fields rejected), validates it, and reads `Idempotency-Key`.
3. **Service** (`scans.Service.Create`) normalises the SHA, checks the repository belongs to the org, and calls the store.
4. **Store** runs `INSERT ... ON CONFLICT (org_id, idempotency_key) DO NOTHING`. On a conflict it returns the existing scan with `created=false`.
5. **Service** returns 409 if the key was reused for a different commit.
6. **Handler** answers `201` (new) or `200` + `Idempotent-Replayed: true` (replay), with a `Location` header.
7. **Errors** at any layer are mapped by `api.writeError` to problem+json.

## Tenancy

Until authentication (Phase 6), the API runs as one org, created at startup from `DEFAULT_ORG_SLUG`. Every store method still takes `orgID`, so adding auth only changes where that ID comes from.

## Testing strategy

| Layer | Test type | Needs DB? |
|---|---|---|
| `internal/api` | `httptest` table tests over real services + memstore | No |
| `internal/repos`, `internal/scans` | unit tests with memstore, including concurrent idempotency | No |
| `internal/store` | integration tests: CRUD, pagination, tenant isolation, transactions, context cancellation, migrations up/down | Yes: `CERBERUS_TEST_DATABASE_URL` or testcontainers; skipped otherwise |

CI runs everything against a Postgres service container with `-race`.

## Configuration

| Variable | Default | Notes |
|---|---|---|
| `DATABASE_URL` | (required) | Never logged |
| `HTTP_ADDR` | `:8080` | |
| `LOG_LEVEL` | `info` | `debug`, `info`, `warn`, `error` |
| `DEFAULT_ORG_SLUG` | `default` | Tenant used until auth exists |
| `CORS_ALLOWED_ORIGINS` | `http://localhost:5173` | Comma-separated; `*` is rejected |
| `RATE_LIMIT_RPS` / `RATE_LIMIT_BURST` | `10` / `20` | Per client IP on `/v1`; RPS `0` disables |
| `DB_MAX_CONNS` | `10` | Keep the sum across binaries under Postgres `max_connections` |
| `AUTO_MIGRATE` | `false` | Apply migrations on startup (dev) |
