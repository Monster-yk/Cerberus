# Security review of Cerberus (STRIDE)

Date: 2026-12-08. Scope: v1.0 as built in steps 1-500. Complements the
sandbox-focused [threat-model.md](threat-model.md).

## Assets

Customer source code (transient, in workspaces); findings, including masked
secrets; GitHub App private key and installation tokens; session and API-key
hashes; webhook secret; org policies; the vulnerability mirror.

## Trust boundaries

1. Internet → ingest (GitHub webhooks) and → api (browsers, API keys).
2. api/ingest → Postgres and NATS (internal network).
3. worker → untrusted repository contents (the biggest one).
4. Cerberus → GitHub API, OSV/EPSS/KEV feeds, optional Ollama, DAST targets.

## STRIDE

| | Threat | Mitigation | Status |
|---|---|---|---|
| **S**poofing | Forged webhooks | HMAC-SHA256 over the raw body, constant-time compare; unknown event names are not trusted as metric labels | done |
| | Stolen session cookie | `__Host-` cookie, HttpOnly, Secure, SameSite=Lax, idle and absolute timeouts, hashed at rest | done |
| | Stolen API key | Hashed (SHA-256) at rest, shown once, scopes, expiry, revocation, prefix for identification | done |
| | DAST against a host the user does not own | Ownership proof (HMAC token via `/.well-known` or DNS TXT) bound to org and host | done |
| **T**ampering | A PR changes its own pass/fail | `fail_on` is dashboard-only; repository policy is evaluated separately and fails closed | done |
| | Malicious archive writes outside the workspace | Zip-slip and symlink checks, `O_EXCL`, size and count caps (threat-model T3-T5) | done |
| | Autofix PR edits CI or escapes the repo | Paths validated (no `..`, absolute, `.github/`); file re-read and compared before commit; never the default branch | done |
| | Release artifacts swapped | cosign keyless signatures, provenance attestations, checksums | done |
| **R**epudiation | "I didn't dismiss that finding" | Append-only audit log (actor, API key, IP, request ID) for triage, keys, members, policies, explanations, fix PRs | done |
| **I**nformation disclosure | Tenant A reads tenant B | `org_id` filters **and** Postgres RLS (FORCE) set per connection; tests run as a non-superuser role | done (DB tests in CI) |
| | Secrets in findings, logs, traces | Snippets masked; `logx` redacts; otelpgx records no query arguments; collector scrubs auth/cookie headers | done |
| | Secrets sent to an LLM | Secret findings refused; redaction of everything else; local Ollama only (ADR 0006) | done |
| | `/metrics` exposes internals | Served on a separate internal port (9464), not on the public listener | done |
| | Stack traces to clients | RFC 7807 problems with generic 500s; panics recovered and logged server-side | done |
| **D**enial of service | Webhook floods | Rate limiter, 25 MB body cap, dedupe by delivery ID | done |
| | One org starves others | Per-org job limits, API quotas, scan/day quotas, priority queues | done |
| | Pathological inputs (regex, YAML, HCL, images) | RE2 regexes; size caps on every parser; job deadlines; layer and DB-size limits for images; fuzzing | done |
| | Hostile Rego policy | Restricted built-ins (no `http.send`), 64 KiB, 2s deadline | done |
| **E**levation of privilege | Member acts as admin | Single permission matrix (`auth.Can`) checked in every handler; tested | done |
| | Container escape from a scanner | Sandbox: no network, read-only, non-root, CapDrop ALL, PID/memory limits; gVisor optional | done; gVisor recommended |
| | Kubernetes pod compromise spreads | Restricted Pod Security, no SA token, read-only root, NetworkPolicies, no privileged pods (and our IaC scanner checks it in CI) | done |

## Checks run for this review

- `go test -race ./...`, fuzzing of parsers (secrets, lockfiles, dpkg/apk,
  versions).
- `govulncheck ./...` (CI `security` job).
- Cerberus on itself: secrets (pre-commit and CI), SAST (`--fail-on high`),
  IaC on the Dockerfile, the manifests and the rendered Helm chart.
- Tenant isolation: `internal/store/tenancy_test.go` runs every list query
  as org B against org A's data under a non-superuser role.
- Authorisation: the permission matrix test plus a handler test per
  protected route (403 for the wrong role).

## Fixed during the review

- The IaC scanner treated `dockerfile.go` as a Dockerfile; Kubernetes Jobs
  were flagged for missing probes. Both were fixed with tests.
- The migrate Job had an exec probe calling `/bin/true`, which does not
  exist in distroless. Removed.
- Webhook metric labels used the unsigned `X-GitHub-Event` header, which
  allowed unbounded label cardinality. Only parsed event types become
  labels now.
- The DAST scope exclusion only matched path prefixes (`/logout`), so
  `/app/logout` was crawled. It now matches path segments.

## Open items

- Licences of dependencies: generate a report with
  `go-licenses report ./...` before each release (not automated yet).
- Run the gVisor sandbox runtime by default on Linux.
- An external penetration test before offering Cerberus as a hosted service.
