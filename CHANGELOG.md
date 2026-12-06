# Changelog

All notable changes to this project are documented here.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and the project uses [Semantic Versioning](https://semver.org/).

## [Unreleased]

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
