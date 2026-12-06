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
