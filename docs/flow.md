# How a pull request becomes a comment

This document follows one pull request through Cerberus. Each step names the
package that does the work, so you can read the code in the same order.

```mermaid
sequenceDiagram
    autonumber
    participant GH as GitHub
    participant IN as ingest
    participant PG as Postgres
    participant OB as outbox relay
    participant NATS as NATS JetStream
    participant SC as scheduler
    participant WK as worker
    participant API as api (gRPC Findings)
    participant NT as notifier

    GH->>IN: POST /webhooks/github (pull_request, HMAC-signed)
    IN->>IN: verify X-Hub-Signature-256
    IN->>PG: tx: record delivery ID, upsert installation/org/repo, outbox row
    IN-->>GH: 202 Accepted
    OB->>PG: SELECT ... FOR UPDATE SKIP LOCKED
    OB->>NATS: scans.requested (Nats-Msg-Id = outbox id)
    NATS->>SC: deliver ScanRequested
    SC->>PG: tx: create scan, supersede older PR scans, one scan_job per scanner, outbox rows
    OB->>NATS: scans.started + scans.jobs.{high,low}
    NATS->>NT: ScanStarted
    NT->>GH: create check run (in_progress)
    NATS->>WK: ScanJob
    WK->>PG: claim job (advisory lock enforces per-org limit)
    WK->>GH: download tarball (installation token)
    WK->>WK: safe extract, run scanner (optionally in Docker sandbox)
    WK->>PG: tx: store findings, finish job; if last job: finish scan + outbox
    OB->>NATS: scans.completed
    NATS->>NT: ScanCompleted
    NT->>PG: baseline against default branch (is_new)
    NT->>GH: list PR files, map diff hunks
    NT->>API: ListFindings (gRPC, bearer token, x-request-id)
    API->>PG: read findings
    NT->>GH: update check run (conclusion + annotations, 50 per call)
    NT->>GH: create or update the PR comment (hidden marker)
```

## Step by step

1. **Webhook** (`internal/ingest`, `internal/github/webhook.go`). The body is
   read with a size cap and its HMAC is checked in constant time. A wrong
   signature returns 401, and nothing is stored.
2. **Deduplicate and enqueue in one transaction** (`store.ProcessDelivery`).
   The `X-GitHub-Delivery` ID is stored with `ON CONFLICT DO NOTHING`, so a
   redelivered webhook returns "duplicate". The `ScanRequested` message is
   written to the `outbox` table in the same transaction. This means a
   request is never lost when NATS is down, and a message is never published
   for a request that was not stored.
3. **Relay** (`internal/outbox`). It polls the outbox and publishes with
   `Nats-Msg-Id` set to the row ID. JetStream drops a duplicate when the relay
   crashes after publishing but before marking the row.
4. **Schedule** (`internal/scheduler`, `store.ScheduleScan`). It creates the
   scan and one `scan_job` per configured scanner. Older running scans of the
   same PR are cancelled. Jobs go to `scans.jobs.high` for PRs and to
   `scans.jobs.low` for pushes.
5. **Work** (`internal/worker`). A job is claimed under a per-org
   `pg_advisory_xact_lock`, so the limit on concurrent jobs is exact. If the
   org is at its limit, the message is redelivered later with a delay. The
   worker then does the following:
   - downloads the repository tarball;
   - extracts it with limits against zip-slip, symlinks and archive bombs
     (`internal/archive`);
   - runs the scanner;
   - stores the fingerprinted findings with `store.CompleteJob`.

   While the job runs, the worker sends `InProgress` heartbeats and checks
   whether the scan was cancelled.
6. **Finish the scan**. The transaction that completes the last job also
   finishes the scan and queues `ScanCompleted`.
7. **Notify** (`internal/notifier`). The notifier does the following:
   - compares the scan with the latest default-branch scan to set `is_new`;
   - marks findings that are on lines changed in the PR diff;
   - reads the findings through the API's gRPC `FindingsService` (when
     `FINDINGS_ADDR` is set);
   - completes the check run with annotations;
   - creates or updates a single PR comment, found by a hidden HTML marker.

## Failure handling

Every handler returns one of three kinds of result:

- **nil**: the message is acknowledged.
- **`retry.Permanent(err)`**: the message goes to `scans.dead` and is
  acknowledged.
- **Any other error**: the message is negatively acknowledged with backoff.
  After `MaxDeliver` attempts it is dead-lettered.

All writes are idempotent, so delivering a message more than once is safe:

- Findings of a job are replaced, not appended.
- A finished job or scan is never reopened.
- Check runs and comments are updated in place.

## Running it

- `make up` starts the whole stack from `deploy/compose`. Copy `.env.example`
  to `.env` and put the App key in `secrets/`.
- `go test ./test/e2e` with `CERBERUS_TEST_DATABASE_URL` set runs the whole
  flow in one process. It uses a fake GitHub and an embedded NATS server.
