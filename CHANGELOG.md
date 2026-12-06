# Changelog

All notable changes to this project are documented here.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and the project uses [Semantic Versioning](https://semver.org/).

## [Unreleased]

## [0.4.0] - 2026-12-06

Phase 5 checkpoint: dependency scanning and SBOMs.

### Added
- `deps` scanner (SCA) with lockfile parsers for go.mod, package-lock.json
  (v1–v3), pnpm-lock.yaml (v5/v6/v9), yarn.lock (classic and Berry),
  requirements.txt, poetry.lock, pom.xml (direct, with property resolution)
  and Cargo.lock, behind a pluggable `lockfile.Parser` registry.
- Ecosystem-aware version comparison (SemVer, PEP 440, Maven) and OSV range
  evaluation (`introduced`, `fixed`, `last_affected`, `limit`, explicit
  versions).
- Package URLs (purl), a dependency graph with "introduced via" paths, and
  iterative smallest-safe-version fix suggestions.
- OSV API client (querybatch with paging, caching and retries) and an
  offline Postgres mirror (`vulnerabilities`, `affected_packages`,
  `affected_ranges`), kept fresh by the new `cmd/vulndb` service from OSV
  dumps, FIRST EPSS and CISA KEV.
- A CVSS v3.x base-score calculator; enrichment with EPSS and KEV (KEV
  raises severity to at least high).
- CycloneDX 1.5 SBOMs uploaded to MinIO (`scan_artifacts`), per-scan
  dependency snapshots, and a dependency diff in PR comments.
- A licence policy (deny strong copyleft by default, SPDX expressions with
  OR), typosquat detection (edit distance 1 from popular npm/PyPI names), and
  OSV `MAL-` advisories reported as critical.
- VEX-style suppressions in `.cerberus.yml` (`deps.ignore`) and the
  `vex_statements` table. Suppressed findings are reported but never fail a
  check.
- `cerberus scan deps` (online or `--db` offline, `--sbom`, SARIF), and the
  CI dogfood job scans Cerberus' own dependencies.
- Docs: `lockfiles.md`, `sca-accuracy.md`, an auto-update design note, a
  reachability preview, and a blog draft.

### Changed
- The default `SCANNERS` is now `secrets,deps`. Scanner input carries the
  scan, org and repository IDs.

## [0.3.0] - 2026-12-06

Phase 4 checkpoint: the first real scanner.

### Added
- `secrets` scanner with 16 embedded YAML rules (AWS, GitHub, GitLab, Slack,
  Stripe, Google, npm, SendGrid, private keys, JWTs, database URLs and
  generic assignments), an Aho-Corasick keyword prefilter, Shannon-entropy
  gates, placeholder filtering, and path-based severity.
- Redaction (first 4 + last 2 characters + SHA-256), fingerprints that do not
  depend on line numbers, and `cerberus:ignore secrets` inline suppression.
- `internal/fswalk`: a walker that understands `.gitignore`, skips binaries,
  and caps file size.
- `cerberus` CLI: `scan secrets` with table, JSON and SARIF 2.1.0 output,
  `--staged` (pre-commit), `--since` (every commit in a range) and opt-in
  `--validate` for GitHub tokens.
- `.cerberus.yml` configuration for disabled rules and ignored or
  low-severity paths.
- PR comments include a "How to fix" section with each rule's remediation.
- A labelled corpus with a precision/recall gate (≥ 95%), a fuzz test,
  benchmarks, and `docs/benchmarks.md` with real-repository results.
- CI dogfooding: Cerberus scans its own repository and uploads SARIF.

### Changed
- The default `SCANNERS` is now `secrets`.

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
