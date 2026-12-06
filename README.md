# Cerberus

Cerberus is a free, open-source DevSecOps platform: it watches GitHub pull requests and scans them for leaked **secrets**, vulnerable **dependencies** (SCA) and insecure **code** (SAST), then reports back on the PR and in a dashboard.

> **Status:** v0.1.0, the Phase 2 checkpoint. The REST API, PostgreSQL storage and dev environment are done. Webhooks, the scan queue and the scanners come next.

## Quick start

Requires Docker and Go (see `go.mod` for the version).

```sh
make dev          # start Postgres + API in Docker, run migrations, tail logs
```

Then, in another terminal:

```sh
curl -s localhost:8080/healthz
curl -s -X POST localhost:8080/v1/repositories \
  -H 'Content-Type: application/json' \
  -d '{"url":"https://github.com/acme/api"}'
curl -s localhost:8080/v1/repositories
```

Interactive API docs: <http://localhost:8080/docs>

### Without Docker

Point `DATABASE_URL` at any Postgres 15+ database:

```sh
export DATABASE_URL='postgres://user:pass@localhost:5432/cerberus?sslmode=disable'
go run ./cmd/migrate up
go run ./cmd/api
```

## API

| Method | Path | Purpose |
|---|---|---|
| GET | `/healthz` | Liveness |
| GET | `/readyz` | Readiness (pings Postgres) |
| GET | `/v1/repositories` | List repositories (`?limit=&cursor=`) |
| POST | `/v1/repositories` | Register a repository |
| GET | `/v1/repositories/{id}` | Get a repository |
| DELETE | `/v1/repositories/{id}` | Delete a repository |
| GET | `/v1/repositories/{id}/scans` | List scans |
| POST | `/v1/repositories/{id}/scans` | Queue a scan (supports `Idempotency-Key`) |
| GET | `/v1/scans/{id}` | Get a scan |

The full contract is in [api/openapi.yaml](api/openapi.yaml). Errors are `application/problem+json`.

## Development

```sh
make test         # all tests with -race (DB tests need Docker or CERBERUS_TEST_DATABASE_URL)
make lint         # golangci-lint
make fmt          # gofmt everything
make sqlc         # regenerate internal/store/db after editing internal/store/queries
make migrate      # apply migrations to the compose database
make psql         # open psql in the Postgres container
make help         # everything else
```

## Docs

- [Architecture v0](docs/architecture-v0.md): layers, request flow, configuration
- [Schema (ERD)](docs/erd.md)
- [Security notes](docs/security-notes.md): OWASP API Top 10 mapping
- [Auth notes](docs/auth-notes.md)
- [ADR 0001: Modular monorepo](docs/adr/0001-modular-monorepo.md)
- [Changelog](CHANGELOG.md)
