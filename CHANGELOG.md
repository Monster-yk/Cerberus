# Changelog

All notable changes to this project are documented here.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and the project uses [Semantic Versioning](https://semver.org/).

## [Unreleased]

## [1.0.0] - 2026-12-08

Phase 10: production readiness.

### Added
- OpenTelemetry tracing: otelhttp on api and ingest, otelpgx (no query
  arguments), producer/consumer spans with W3C context in NATS headers, and
  `outbox.trace_parent` so one trace runs from webhook to notifier.
- Prometheus metrics on an internal `METRICS_ADDR` (default `:9464`): API
  latency by route, job duration and outcomes, queue backlog, retries,
  dead letters, findings, sandbox timeouts, webhooks.
- Observability overlay for compose: OTel collector, Tempo, Prometheus,
  Loki with Alloy, and Grafana with linked data sources, an overview
  dashboard, and alert rules with promtool unit tests.
- Kubernetes manifests (restricted Pod Security, NetworkPolicies) and a
  Helm chart (migration hook, worker HPA on CPU or queue depth, optional
  in-cluster Postgres and NATS).
- Backup, restore and migration rollback drill scripts.
- GoReleaser and a release workflow: cross-platform CLI, GHCR images,
  keyless cosign signatures, SBOMs, and build provenance attestations.
- SECURITY.md, a STRIDE review, k6 load tests, a rewritten README, and an
  MkDocs site published to GitHub Pages.

### Fixed
- The IaC scanner no longer treats `dockerfile.*` source files as
  Dockerfiles, and no longer asks Jobs for probes.

## [0.8.0] - 2026-12-08

Phase 9 checkpoint: beyond source code.

### Added
- IaC scanner (`cerberus scan iac`, worker scanner `iac`): 12 Terraform
  rules on hcl/v2, 8 Dockerfile rules, 10 Kubernetes rules in Go and 7 in
  Rego, with suppression comments and fixtures.
- Container image scanning (`cerberus scan image`): registry, `docker save`
  and OCI layout input; dpkg/apk package databases with whiteouts; source
  package names; dpkg and apk version ordering; release-aware OSV
  ecosystem matching; secrets in every layer, including deleted files;
  CycloneDX SBOM with deb/apk purls.
- Reachability for Go and npm dependencies (not-imported / imported /
  referenced / called) using OSV vulnerable symbols; reported in findings
  and used by the risk score.
- DAST (`cerberus scan dast`): allow-listed scope, ownership verification
  by `/.well-known` file or DNS TXT, rate-limited crawler with
  parameter/form discovery, 9 passive checks, safe active probes (XSS
  marker, SQL error, open redirect) with confidence levels, request budget
  and kill switch (Ctrl-C or kill file); a local Juice Shop/DVWA lab and
  `docs/dast-ethics.md`.
- AI explanations through Ollama with redaction, JSON-schema output and a
  per-org cache (`POST /v1/findings/{id}/explain`).
- Autofix: dependency bumps for go.mod, package.json and requirements.txt,
  one-line templates for 14 rules, and fix pull requests through the GitHub
  App (`GET|POST /v1/findings/{id}/fix`); dashboard panels for both.
- Permissions `findings:explain` and `fixes:create` (member).
- Docs: ADR 0006, IaC, image scanning, reachability, AI assist.

### Changed
- `SCANNERS` defaults to `secrets,deps,sast,iac`.
- OSV matching treats `Debian:12` and `Debian` as compatible and
  `Debian:11` as not.

## [0.7.0] - 2026-12-08

Phase 8 checkpoint: tenancy, policy as code and risk.

### Added
- Postgres row-level security on every tenant table, scoped per connection
  from the request's org; isolation tests with a non-superuser role.
- Permission matrix (`auth.Can`/`Authorize`) used by every handler, members
  and roles API, invitations by GitHub username accepted at login, last-owner
  protection.
- Per-org quotas: API requests per minute, scans per day, repositories.
- Open Policy Agent: built-in Rego policies (secrets, KEV, licences, new SAST
  findings), org policies with an editor and evaluator, repository
  `.cerberus/policy.rego`, sandboxed built-ins and deadlines; policy
  violations fail the check and are listed in the PR comment.
- Risk scores 0-100 with explanations, repository/org aggregation, a
  fix-first list, SLA due dates and overdue flags, repository risk tags.
- CSV and printable HTML reports; Risk, Policies and Members pages.
- Docs: ADR 0005, tenancy, policy and risk model.

## [0.6.0] - 2026-12-07

Phase 7 checkpoint: static analysis (SAST).

### Added
- SAST scanner (`sast`) for JavaScript, TypeScript/TSX and Go built on
  tree-sitter, with per-file size, depth and time limits and panic recovery.
- Semgrep-style patterns (metavariables, ellipsis, alias resolution through
  `require`/imports) and combinators (either, all, not, inside, not-inside,
  metavariable-regex).
- Inter-procedural, cross-file taint analysis: CFG IR, generic dataflow
  solver, function summaries to a fixpoint, sanitizers per sink kind, and
  source-to-sink traces.
- 57 built-in rules (31 JavaScript/TypeScript, 26 Go) with strict YAML
  validation and annotated tests; taint models for Express/Koa/DOM and
  net/http/gin/echo/fiber.
- CLI: `cerberus scan code`, `cerberus rules list`, `cerberus rules test`.
- SARIF `codeFlows` for data-flow findings; traces stored on findings
  (migration 00005) and shown as a "Data flow" panel in the dashboard.
- `cerberus-ignore[: rule-ids]` inline suppressions.
- Docs: SAST design, rule authoring guide, ADR 0004, blog post 03.

### Changed
- Binaries are built with cgo and linked statically (`netgo,osusergo`).
- `SCANNERS` defaults to `secrets,deps,sast`.

## [0.5.0] - 2026-12-07

Phase 6 checkpoint: dashboard, authentication and triage.

### Added
- GitHub OAuth login with state and PKCE, Postgres-backed sessions (only
  hashes stored, idle and absolute timeouts, ID rotation on login), org
  memberships synced from GitHub App installations, and org switching.
- API keys (`cerb_...`, shown once, hashed, scoped, expiring, revocable) and
  roles (viewer, member, admin, owner) enforced per endpoint.
- CSRF protection via a required `X-Requested-By` header on cookie requests.
- Dashboard API: findings list with allow-listed sorting and safe dynamic
  filters, triage (single and bulk, one statement each) with a per-issue
  timeline that carries over to future scans, KPIs, a 30/90-day trend from a
  materialized view, repository summaries, scan history, live scan progress
  over SSE, the dependency graph, rules, repository settings, notification
  settings, API keys and an audit log.
- Strict `.cerberus.yml` validation (unknown keys are errors) with a PR
  finding that explains invalid files; repository settings (scanners,
  ignored paths, disabled rules) applied by the worker.
- Slack (Block Kit) and email alerts when a scan fails policy, with Mailpit in
  the compose stack.
- The React dashboard in `web/`, embedded in the API binary: overview,
  repositories, scans with live progress, findings with URL filters and bulk
  triage, finding detail, dependency table and React Flow graph, rules,
  repository settings, notifications, API keys and audit log. Dark mode,
  responsive layout, code splitting and list virtualisation.
- Tests: auth (sessions, CSRF, API keys, OAuth against a fake GitHub),
  handlers, Postgres integration tests for the new queries, a spec-vs-routes
  drift test, 24 Vitest tests with MSW, and Playwright e2e specs run in CI.
- Docs: `docs/auth.md`, ADR 0003, `docs/configuration.md`,
  `docs/dashboard.md`, `web/README.md`.

### Changed
- Security headers: CSP on every response, HSTS, Permissions-Policy, COOP.
- Findings statuses are now `open, acknowledged, false_positive, wont_fix,
  fixed`; the scanner column accepts any scanner name.
- Handlers take the org from the authenticated principal instead of a
  process-wide default.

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
