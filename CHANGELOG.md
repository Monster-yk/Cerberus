# Changelog

All notable changes to this project are documented here.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and the project uses [Semantic Versioning](https://semver.org/).

## [Unreleased]

## [0.2.0] - 2026-12-06

Phase 3 checkpoint: a pull request flows through the pipeline and comes back
as a check run and a PR comment.

### Added
- GitHub App: HMAC-verified webhooks (`cmd/ingest`), App JWT and cached
  installation tokens, tarball download, check runs with batched annotations,
  and a single PR comment that is updated in place.
- NATS JetStream queue with durable consumers, backoff, dead letters, and
  priority subjects; a transactional outbox with de-duplicated publishing.
- `cmd/scheduler` and `cmd/worker`: scan state machine, superseding older PR
  scans, an exact per-org job limit, heartbeats and cancellation.
- Safe archive extraction (zip-slip, symlinks, size and file-count limits).
- Container sandbox for scanners (no network, read-only, dropped capabilities,
  resource limits), threat model and ADR 0002.
- Findings model with line-independent fingerprints, a baseline against the
  default branch, and changed-line detection from PR diffs.
- `cmd/notifier`, plus the internal gRPC `FindingsService` (buf, interceptors
  for logging, request IDs and bearer auth) served by `cmd/api`.
- End-to-end pipeline test with a fake GitHub and an embedded NATS server.
- Full Compose stack: postgres, nats, minio, migrate, api, ingest,
  scheduler, worker and notifier.
- CI: buf lint/format/breaking and a generated-code drift check, per-service
  image builds, and compose validation.

## [0.1.0] - 2026-12-06

Phase 2 checkpoint: a tested, containerised REST API on PostgreSQL.

### Added
- `cmd/api` service with chi routing, request IDs, structured JSON logging,
  panic recovery, server timeouts and graceful shutdown.
- `/healthz` (liveness) and `/readyz` (Postgres readiness) endpoints.
- Repository and scan endpoints under `/v1` with RFC 9457 problem responses.
- Keyset (cursor) pagination for list endpoints.
- `Idempotency-Key` support for creating scans.
- PostgreSQL schema v1 (orgs, users, memberships, repositories, scans, findings)
  with goose migrations and `cmd/migrate`.
- sqlc-generated, type-safe queries behind a `handler -> service -> store` layering.
- OpenAPI 3.1 spec at `/openapi.yaml` and Swagger UI at `/docs`.
- Log redaction for secret-looking keys, CORS allow-list, per-IP rate limiting,
  security headers.
- Multi-stage distroless Docker image and Docker Compose stack (`make dev`).
- CI: tidy/format checks, vet, race-enabled tests against real Postgres,
  golangci-lint, govulncheck, sqlc drift check, Docker build. Dependabot.
