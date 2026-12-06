# Threat model: scanning untrusted code

**Assumption:** whoever opens a pull request controls every byte of the repository we download — file names, sizes, contents, symlinks and archive structure. Webhook senders other than GitHub are also hostile.

| # | Threat | Where | Mitigation |
|---|---|---|---|
| T1 | Forged webhooks trigger scans or poison data | ingest | HMAC-SHA256 over the raw body, compared in constant time (`hmac.Equal`); 25 MB body cap; secret ≥ 16 chars required at startup |
| T2 | Replayed / retried webhooks create duplicate scans | ingest | `webhook_deliveries` primary key on `X-GitHub-Delivery`, recorded in the same transaction as the outbox row |
| T3 | Zip-slip: archive entries like `../../etc/passwd` or `/etc/cron.d/x` | worker | `internal/archive` rejects `..`, absolute paths, drive letters, NUL bytes; final path checked with `filepath.Rel` |
| T4 | Symlink escape: link to `/`, then write through it | worker | Symlinks and hard links are never created; files opened with `O_EXCL` |
| T5 | Decompression bombs / huge repositories | worker | Download capped (`MAX_REPO_BYTES`, checked on Content-Length and while streaming); extraction caps total bytes, per-file bytes and entry count |
| T6 | Parser crashes or infinite loops on crafted files | scanners | Per-job deadline (`JOB_TIMEOUT`) via context; panics in handlers are recovered and dead-lettered; external tools run in the sandbox |
| T7 | Resource exhaustion (CPU, memory, forks, disk) | sandbox | Memory limit with no swap, CPU quota, PID limit, 64 MB noexec tmpfs, read-only root |
| T8 | Exfiltration of other tenants' code or our credentials | sandbox | `NetworkMode: none`; only this job's checkout is mounted, read-only; no secrets in the container env; non-root user, `CapDrop: ALL`, `no-new-privileges` |
| T9 | Leaking discovered secrets | storage, logs | Scanners must mask snippets; `logx` redacts secret-looking keys; findings store masked snippets plus a hash (Phase 4) |
| T10 | Cross-tenant data access | API, store | `org_id` on every row and every query; per-org advisory lock for job limits |
| T11 | One tenant starves others | worker | Per-org running-job limit (`ORG_JOB_LIMIT`), priority queues, `Delay` re-queue instead of busy-waiting |
| T12 | Compromised GitHub App key | ops | Key read from a file path (never in env or repo); `*.pem` ignored by git and Docker; installation tokens cached in memory only, ~1h lifetime |
| T13 | Workspace leftovers expose code on disk | worker | 0700 temp dirs, always removed with `defer` |
| T14 | Malicious tool output (huge or misleading JSON) | sandbox | stdout capped (`ErrOutputTooLarge`); scanner name overwritten by the adapter; findings normalised (severity whitelist, truncation) |

## Residual risks

- A Docker or kernel escape breaks the sandbox. Use gVisor (`SANDBOX_RUNTIME=runsc`) on Linux hosts for a stronger boundary — see [sandbox.md](sandbox.md).
- In-process Go scanners share the worker's memory. They only read files, use bounded regexes (RE2, no backtracking) and size limits, which is the trade-off recorded in [ADR 0002](adr/0002-scanner-isolation.md).
