# Resume bullets (draft; fill in the k6 numbers after a load test run)

- Built **Cerberus**, a self-hosted DevSecOps platform in Go (8 services,
  NATS JetStream, Postgres with row-level security). It scans GitHub pull
  requests for secrets, vulnerable dependencies, insecure code and IaC
  misconfigurations, and reports through check runs, PR comments and a
  React dashboard.
- Wrote a **SAST engine** on tree-sitter with Semgrep-style patterns and
  cross-file taint analysis (57 rules, source-to-sink traces in SARIF). Cut
  scan time 3.8x by profiling (by-kind AST index, cached pattern metadata,
  parallel evaluation).
- Made the **secrets scanner 9.9x faster** (28.9 MB/s to 286 MB/s per core) by
  replacing map-based Aho-Corasick transitions with dense tables, found by
  pprof.
- Built **SCA with an offline OSV/EPSS/KEV mirror**, 8 lockfile formats,
  dpkg/apk version ordering for container images, and Go/JS reachability
  that lowers the risk of unreachable vulnerabilities. Matches 5,000
  packages in 0.28 s.
- Ran it in production style: OpenTelemetry traces across HTTP, Postgres and
  NATS (through a transactional outbox), Prometheus alerts with unit tests,
  a Helm chart with an HPA, and releases signed with cosign, with SLSA
  provenance and SBOMs. Load-tested with k6: _p95 = __ ms at __ webhooks/s;
  __ scans/min_.
