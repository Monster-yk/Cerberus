# ADR 0002: In-process scanners vs container sandbox

Status: Accepted

## Context

Scanners read attacker-controlled files. Running everything in a container is the strongest isolation, but each container start costs roughly 0.3–1 s plus image management, and Cerberus's own scanners (secrets, SCA manifest parsing, SAST) are written in Go by us.

## Decision

- **Our own Go scanners run in-process** in the worker, under these rules:
  - they only *read* files; they never execute repository code, run build tools, or follow symlinks;
  - they respect the job context deadline;
  - they skip files over a size limit and binary files;
  - regexes use Go's RE2 engine (linear time, no catastrophic backtracking);
  - parser panics are recovered by the queue layer.
- **External tools and C-based parsers run in the container sandbox** (`internal/sandbox`), through the `ContainerScanner` adapter: any binary we didn't write, anything that may execute code (package managers, build systems), and DAST probes.

## Consequences

- Fast scans for the common case; no Docker dependency for the core three scanners.
- A memory-safety bug in a Go scanner is contained to a recovered panic, but a pathological input can still use the worker's CPU until the deadline. Per-org job limits and deadlines bound the blast radius.
- Adding a third-party tool is a configuration change (image + command), not new isolation code.
