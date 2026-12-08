# Devlog

## 2026-11-23

- Built: initialized the project tooling with a Makefile, `.editorconfig`, `.gitignore`, Lefthook, and a GitHub Actions CI workflow.
- Learned: a Go module can expose several binaries later while sharing internal packages; GitHub Actions builds and tests code on pushes and pull requests.
- Confused: initially, shell commands appended to `lefthook.yml` caused YAML parsing errors; Lefthook configuration must contain only valid YAML.

## 2026-12-03

- Built: finished steps 107-110: `slog` request-scoped logging, `application/problem+json`, a safe `httpx.Get` with timeouts and a response cap, and config loading before anything else.
- Learned: lefthook's pre-commit stashes unstaged changes, so it checks the *staged* copy. Run `make fmt` **before** `git add`.

## 2026-12-06

- Built: rest of Phase 2 (steps 111-150, without the `learn/` exercises): handler tests, health endpoints, Docker + Compose, Postgres schema v1 with goose migrations, sqlc store layer, handler → service → store layering, OpenAPI + Swagger UI, cursor pagination, idempotent scan creation, log redaction, CORS, rate limiting, CI with Postgres + govulncheck, Dependabot, changelog.
- Learned: `INSERT ... ON CONFLICT DO NOTHING` + a follow-up `SELECT` makes idempotency race-safe, because the insert waits for any concurrent insert of the same key to commit first.
- Learned: keyset pagination on `(created_at, id)` needs the `id` tie-breaker, otherwise rows with equal timestamps get skipped or repeated between pages.

## 2026-12-06 — Phase 3 checkpoint and retro

- Built: Phase 3 (steps 151-215): GitHub App auth and webhooks, safe tarball extraction, NATS JetStream with a transactional outbox, scheduler, worker with per-org limits, Docker sandbox, notifier with check runs, annotations, baselines and PR comments, the gRPC Findings service with buf, an end-to-end test and the full compose stack.
- Hard: exactly-once *effects* on an at-least-once queue. The fix was layered: outbox + `Nats-Msg-Id` dedupe on the way in, idempotent handlers on the way out, and terminal states that are never reopened.
- Hard: the per-org concurrency limit. Counting running jobs and then claiming one races; a transaction-scoped advisory lock on the org makes check-and-claim atomic.
- Learned: gRPC metadata is the place for request IDs and auth, and interceptors keep them out of business code, just like HTTP middleware.
- Backlog:
  - stream findings (server streaming) instead of offset pages for very large scans;
  - use mTLS between services instead of a shared bearer token;
  - run the Docker escape tests and the E2E test locally (they need Docker or Postgres);
  - do the live demo on a real test repository (step 214) and save a screenshot;
  - switch the outbox relay from polling to `LISTEN/NOTIFY`.

## 2026-12-06 — Phase 4 checkpoint

- Built: the secrets scanner (steps 216-250): rules, prefilter, entropy, redaction, suppression, history scanning, the CLI with SARIF, benchmarks and real-repo runs.
- Learned: profile before optimising. The guess was "regex is slow"; the profile said "map lookups in the keyword automaton". A dense transition table gave 10×.
- Learned: never commit fake secrets as literals. Generating them at test time keeps push protection and other scanners quiet.
- Backlog: more provider rules (Azure, GCP service-account JSON, Twilio); per-rule allowlist regexes; scanning PR commits in the worker via the compare API.

## 2026-12-06 — Phase 5 checkpoint

- Built: SCA end to end (steps 251-295): 8 lockfile formats, version comparators, OSV matching, a Postgres mirror with EPSS/KEV, CVSS scoring, fix suggestions, licences, typosquats, VEX, CycloneDX SBOMs in MinIO, a PR dependency diff, and the CLI.
- Learned: "fixed in X" is not "X is safe". The fix search has to iterate.
- Learned: a fuzz test on the smallest parser (requirements.txt) found the first crash, in under a second.
- Load: 5,000 packages scan in 0.28 s (47 MB allocated). 50,000 take 2.8 s (480 MB allocated, mostly JSON decoding).
- Pending: the osv-scanner comparison (needs the OSV API), and a demo GIF.

## 2026-12-07 — Phase 6 checkpoint

- Built: steps 296-355: GitHub OAuth + PKCE, hashed sessions and API keys, RBAC, CSRF, audit log, triage with history, alerts, strict repo config, and the React dashboard embedded in the API binary.
- Learned: triage has to follow the *issue*, not the row. Keying `finding_triage` by (repository, fingerprint) and copying it onto new rows with a trigger means a false positive stays dismissed on the next scan.
- Learned: an SSE handler fights the server's `WriteTimeout`; `http.ResponseController.SetWriteDeadline` per event fixes it without loosening the timeout for everything else.
- Learned: the libraries moved (TanStack Table v9 registers features explicitly; MSW 3 renamed options). Reading the types in `node_modules` beat guessing.
- Pending: Lighthouse and axe runs, screenshots and the demo GIF (they need a browser against the running stack); running the Playwright suite (CI only, no local Postgres).

## 2026-12-07 — Phase 7 checkpoint

- Built: steps 356-420: tree-sitter AST layer, Semgrep-style pattern matcher with alias resolution, CFG + dataflow solver, inter-procedural cross-file taint with traces, 57 rules with annotated tests, the `sast` scanner, CLI commands, SARIF codeFlows, stored traces and a data-flow panel.
- Learned: the `ok:` test cases are worth more than the `ruleid:` ones. They found `uuid.Parse` matching a template sink, quote styles breaking string equality, and `pattern-either` dropping alternative bindings for the same node.
- Learned: profile again. Walking the whole tree for every pattern dominated; a by-kind index plus cached pattern metadata and parallel model evaluation gave 3.8x.
- Pending: heap/field-sensitive taint, following callbacks, a public playground endpoint, and comparing against Semgrep OSS on a benchmark corpus.

## 2026-12-08 — Phase 8 checkpoint

- Built: steps 421-445: RLS behind every org filter, a permission matrix, members and invitations, per-org quotas, embedded OPA with built-in and repository policies, risk scoring with SLAs, CSV/HTML reports.
- Learned: RLS silently does nothing for superusers. The isolation test has to `SET ROLE` to an ordinary role or it proves nothing.
- Learned: a repository policy is attacker-controlled input on a PR. Evaluating it separately from org policies, and failing closed when it breaks, keeps it from switching off the org's rules.
- Learned: averages are the wrong aggregate for risk; fixing a low finding must never make the score go up.
- Pending: the DB-backed tests (RLS, quotas, invitations) run only in CI here; no local Postgres.

## 2026-12-08 — Phase 9 checkpoint

- Built: steps 446-480: IaC (Terraform, Dockerfile, Kubernetes, with some rules in Rego), image scanning from layers, Go/JS reachability fed into risk, a careful DAST with ownership checks and a kill switch, Ollama explanations, and autofix PRs.
- Learned: distro advisories are keyed by *source* package. Matching `libssl3` instead of `openssl` finds nothing, and silently.
- Learned: "deleted in a later layer" is not deleted. The layer secret scan has to look at every layer, not the flattened filesystem.
- Learned: a regex use-finder needs string literals blanked first. `require('deep-merge')` looked like a use of `merge`.
- Learned: the DAST test app caught the crawler following `/app/logout` because exclusions were prefix-only.
- Pending: Juice Shop/DVWA runs (need Docker), a real Ollama model run, call-graph reachability for Go.

## 2026-12-08 — Phase 10 checkpoint (v1.0.0)

- Built: steps 481-500: traces across HTTP, Postgres and NATS, metrics and alerts, the Grafana stack, Kubernetes and Helm, backups, signed and attested releases, a STRIDE review, k6 scripts, the README and docs site.
- Learned: the outbox breaks trace context. The relay publishes from a background loop, so the traceparent has to be saved with the row.
- Learned: `chi.Walk` in the spec test needs the router itself, so otelhttp goes in as middleware, not as a wrapper.
- Learned: run your own IaC scanner on your own manifests. It found a probe that could never work (`/bin/true` in distroless).
- Pending (needs Docker or a cluster): promtool and kubeconform runs (in CI), kind install, Grafana screenshots, k6 numbers, the demo video, the v1.0.0 tag and the launch.

