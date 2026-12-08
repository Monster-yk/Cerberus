# Retrospective

What 500 steps taught me, and what I would do differently.

## What worked

- **Boring infrastructure first.** The transactional outbox, idempotent
  consumers and per-job deadlines were dull to build in Phase 3, and
  nothing since has lost a scan.
- **Fixtures with `ok:` cases.** Every scanner has true-negative fixtures.
  They caught more real bugs (uuid.Parse as a template sink, `dockerfile.go`
  as a Dockerfile, 'deep-merge' as a use of `merge`) than the positive cases
  did.
- **Dogfooding in CI.** Cerberus scans itself with every scanner. This made
  false positives expensive for me, which is the point.
- **Row-level security behind the org_id filters.** Belt and braces. The
  test that `SET ROLE`s to an ordinary role is the one that matters.

## What I would redo

- **Pick the trace and metric names in Phase 3, not Phase 10.**
  Retrofitting `trace_parent` onto the outbox needed a migration; it
  could have been a column from day one.
- **Generate the Kubernetes manifests from one source.** The plain manifests
  and the Helm chart duplicate each other; kustomize overlays on the
  rendered chart would avoid drift.
- **A real call graph for Go reachability.** The syntactic version is fast
  and honest about its limits, but `x/tools` VTA would turn "called" into
  "reachable from main".
- **Less regex in places a parser exists.** JS reachability uses regexes
  where the SAST engine already has a tree-sitter AST. Reusing it would be
  more accurate.
- **Local DB tests.** Without Docker on my machine, the RLS and quota tests
  only ran in CI. An embedded Postgres for tests would have shortened the
  feedback loop.

## Numbers

See the README table and [benchmarks.md](benchmarks.md). Record the k6
results (p95, scans per minute, memory) after a run against the compose
stack.
