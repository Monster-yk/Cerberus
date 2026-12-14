<h1 align="center">Cerberus</h1>

<p align="center">
  <a href="https://github.com/Monster-yk/cerberus/actions/workflows/ci.yml"><img src="https://github.com/Monster-yk/cerberus/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <a href="https://github.com/Monster-yk/cerberus/releases"><img src="https://img.shields.io/github/v/release/Monster-yk/cerberus?include_prereleases" alt="Release"></a>
  <img src="https://img.shields.io/github/go-mod/go-version/Monster-yk/cerberus" alt="Go version">
  <img src="https://img.shields.io/badge/React-19-61dafb" alt="React 19">
  <img src="https://img.shields.io/badge/Postgres-17-336791" alt="Postgres 17">
</p>

**Self-hosted application security for GitHub. Every pull request gets checked
for leaked secrets, vulnerable dependencies, insecure code and risky
infrastructure, with results on the PR and in a dashboard.**

<p align="center">
  <img src="docs/assets/screenshots/dashboard-dark.png" alt="Cerberus dashboard" width="900">
</p>

- **Secrets**: 16 rules using Aho-Corasick prefiltering, entropy checks and live
  validation for GitHub tokens. About 286 MB/s on one core.
- **Dependencies (SCA)**: 8 lockfile formats, an offline OSV mirror with EPSS and
  CISA KEV, fix versions, licence policy, typosquat detection, VEX and
  CycloneDX SBOMs. **Reachability** for Go and npm marks a vulnerable
  function as *called*, *imported* or *not imported*.
- **SAST**: a tree-sitter engine with Semgrep-style patterns and cross-file
  taint tracking. 57 rules for JavaScript, TypeScript and Go, with the
  source-to-sink trace shown in SARIF and in the UI.
- **IaC**: 37 rules for Terraform, Dockerfiles and Kubernetes, some of them
  written in Rego.
- **Container images**: Debian, Ubuntu and Alpine packages matched against
  distro advisories, plus secrets hidden in image layers.
- **DAST**: polite by design. It only scans hosts whose ownership is verified,
  rate-limits itself and has a kill switch.
- **Governance**: organisations with Postgres row-level security, RBAC,
  quotas, OPA policies as code, risk scores with SLAs, an audit log and
  reports.
- **Assist**: local-LLM explanations (Ollama, with redaction) and autofix pull
  requests for dependency bumps and one-line fixes.
- **Operations**: OpenTelemetry traces from webhook to notifier, Prometheus
  metrics, Grafana dashboards, alert rules, a Helm chart with autoscaling,
  and signed releases.

## Screenshots

| Findings, filtered and triaged | Source-to-sink trace for a SAST finding |
| --- | --- |
| ![Findings](docs/assets/screenshots/findings-light.png) | ![Data-flow trace](docs/assets/screenshots/finding-trace-light.png) |
| **Risk scores and SLAs** | **Scan history** |
| ![Risk](docs/assets/screenshots/risk-dark.png) | ![Scans](docs/assets/screenshots/scans-dark.png) |
| **Repositories** | **Policies as code (OPA)** |
| ![Repositories](docs/assets/screenshots/repositories-light.png) | ![Policies](docs/assets/screenshots/policies-light.png) |

Screenshots come from a seeded demo stack
([web/e2e/demo-seed.sql](web/e2e/demo-seed.sql)). Run the **screenshots**
workflow (Actions tab) to regenerate them, or run locally against a running API:
`psql "$DATABASE_URL" -f web/e2e/demo-seed.sql && cd web && SCREENSHOTS=1 npx playwright test e2e/screenshots.spec.ts --project=chromium`.

## Tech stack

| Area | Tools |
| --- | --- |
| Backend | Go, chi, pgx, sqlc, goose, NATS JetStream (transactional outbox), OPA |
| Analysis | tree-sitter, Aho-Corasick, OSV, EPSS, CISA KEV, CycloneDX, SARIF |
| Frontend | React 19, TypeScript, Vite, TanStack Query, MSW, Vitest, Playwright |
| Data | PostgreSQL 17 with row-level security, materialised views |
| Operations | OpenTelemetry, Prometheus, Grafana, Tempo, Kubernetes, Helm, GoReleaser (signed), k6 |

## Run it in 2 minutes

```sh
git clone https://github.com/Monster-yk/cerberus && cd cerberus
docker compose -f deploy/compose/docker-compose.yml up -d --build
open http://localhost:8080        # dashboard (AUTH_MODE=none for local use)
```

Add the observability stack with
`-f deploy/observability/compose.yaml`, then open Grafana at http://localhost:3001.

### Or just the CLI

```sh
go install github.com/Monster-yk/cerberus/cmd/cerberus@latest   # needs cgo for SAST

cerberus scan secrets .
cerberus scan deps --sbom sbom.cdx.json .
cerberus scan code --format sarif --output code.sarif .
cerberus scan iac .
cerberus scan image alpine:3.19
cerberus scan dast --active http://127.0.0.1:3000/    # only targets you own
```

Exit codes: 0 clean, 1 findings at or above `--fail-on`, 2 error.

## Architecture

```mermaid
flowchart LR
  GH[GitHub] -- webhook --> ingest
  ingest -- outbox --> NATS[(NATS JetStream)]
  NATS --> scheduler --> NATS
  NATS --> worker["worker<br/>secrets · deps · sast · iac"]
  worker --> PG[(Postgres + RLS)]
  worker -- completed --> NATS --> notifier -- check run + comment --> GH
  api["api + dashboard"] --> PG
  notifier -- gRPC --> api
  vulndb -- OSV/EPSS/KEV --> PG
```

Each service is a small Go binary in one image family. Messages go through
a transactional outbox, so no event is lost between a commit and a publish.
Scanners run with per-job deadlines inside a sandboxed workspace. See
[docs/flow.md](docs/flow.md) and the [ADRs](docs/adr/).

## Numbers

| | |
|---|---|
| Secrets scanner | 286 MB/s on 1 core (synthetic); 197 MB/s over the Go standard library on 8 workers |
| SCA | 5,000 packages matched and enriched in 0.28 s |
| SAST | 50 files, all 57 rules with taint analysis, in 272 ms |
| IaC | 37 rules over this repository in ~15 ms |

Methodology is in [docs/benchmarks.md](docs/benchmarks.md). Load-test
scripts (k6) are in [loadtest/](loadtest/).

## Deploy

- Docker Compose: [deploy/compose](deploy/compose)
- Kubernetes: `kubectl apply -k deploy/k8s` (for kind/k3d; validated with kubeconform in CI)
- Helm: `helm install cerberus deploy/helm/cerberus --set existingSecret=cerberus-secrets`
- Backups: [scripts/backup.sh](scripts/backup.sh) and
  [scripts/restore.sh](scripts/restore.sh)

## Docs

Start at [docs/index.md](docs/index.md), or serve the site locally with
`pip install mkdocs-material && mkdocs serve`.

- Scanners: [secrets](docs/secrets-scanner.md), [lockfiles](docs/lockfiles.md),
  [SAST design](docs/sast-design.md), [writing rules](docs/rules.md),
  [IaC](docs/iac.md), [images](docs/image-scanning.md),
  [reachability](docs/reachability.md), [DAST ethics](docs/dast-ethics.md)
- Platform: [configuration](docs/configuration.md), [auth](docs/auth.md),
  [tenancy](docs/tenancy.md), [policy](docs/policy.md),
  [risk model](docs/risk-model.md), [AI assist](docs/ai-assist.md),
  [observability](docs/observability.md)
- Security: [SECURITY.md](SECURITY.md), [threat model](docs/threat-model.md),
  [STRIDE review](docs/security-review.md)
- API: [OpenAPI spec](api/openapi.yaml), served at `/docs`

## Development

```sh
make dev     # Postgres + API in Docker, migrations, logs
make test    # go test -race ./... (DB tests need Docker or CERBERUS_TEST_DATABASE_URL)
make lint    # golangci-lint
cd web && npm ci && npm run dev    # dashboard with hot reload
```

## Roadmap

Call-graph reachability for Go, taint analysis for Python and Java, RPM-based
images, Terraform plan scanning, and a hosted demo. See
[CHANGELOG.md](CHANGELOG.md) for what has shipped.
