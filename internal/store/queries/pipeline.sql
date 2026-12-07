-- name: GetRepositoryByID :one
SELECT * FROM repositories WHERE id = $1;

-- name: CreatePipelineScan :one
-- idempotency_key carries the originating request ID, so a redelivered
-- ScanRequested message maps to the same scan.
INSERT INTO scans (org_id, repository_id, commit_sha, trigger, idempotency_key,
                   pr_number, head_ref, base_ref, base_sha)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
ON CONFLICT (org_id, idempotency_key) DO NOTHING
RETURNING *;

-- name: GetScanByID :one
SELECT * FROM scans WHERE id = $1;

-- name: LockScan :one
SELECT * FROM scans WHERE id = $1 FOR UPDATE;

-- name: SupersededScans :many
-- Older, unfinished scans of the same pull request.
SELECT id FROM scans
WHERE repository_id = $1 AND pr_number = $2 AND id <> $3
  AND status IN ('queued', 'running');

-- name: SetScanStatus :exec
UPDATE scans
SET status = $2,
    error = $3,
    started_at = CASE WHEN $2 = 'running' AND started_at IS NULL THEN now() ELSE started_at END,
    finished_at = CASE WHEN $2 IN ('succeeded', 'failed', 'cancelled') THEN now() ELSE finished_at END,
    updated_at = now()
WHERE id = $1;

-- name: SetScanCheckRun :exec
UPDATE scans SET check_run_id = $2, updated_at = now() WHERE id = $1;

-- name: CreateScanJob :one
INSERT INTO scan_jobs (org_id, scan_id, scanner) VALUES ($1, $2, $3)
ON CONFLICT (scan_id, scanner) DO UPDATE SET scanner = EXCLUDED.scanner
RETURNING *;

-- name: GetScanJob :one
SELECT * FROM scan_jobs WHERE id = $1;

-- name: LockOrgJobs :exec
-- Serialises job claims per org so the concurrency limit is exact.
SELECT pg_advisory_xact_lock(hashtextextended(sqlc.arg('org_id')::uuid::text, 0));

-- name: CountRunningJobs :one
SELECT count(*) FROM scan_jobs WHERE org_id = $1 AND status = 'running';

-- name: ClaimScanJob :one
-- Moves a job to running. A job already 'running' can be reclaimed: NATS only
-- redelivers it if the previous worker died without acking.
UPDATE scan_jobs
SET status = 'running', attempts = attempts + 1, started_at = now(), updated_at = now()
WHERE id = $1 AND status IN ('queued', 'running')
RETURNING *;

-- name: RequeueScanJob :exec
UPDATE scan_jobs SET status = 'queued', error = $2, updated_at = now()
WHERE id = $1 AND status = 'running';

-- name: FinishScanJob :exec
UPDATE scan_jobs SET status = $2, error = $3, finished_at = now(), updated_at = now()
WHERE id = $1;

-- name: CancelScanJobs :exec
UPDATE scan_jobs SET status = 'cancelled', finished_at = now(), updated_at = now()
WHERE scan_id = $1 AND status IN ('queued', 'running');

-- name: ScanJobCounts :one
SELECT
  count(*) FILTER (WHERE status IN ('queued', 'running'))::int AS pending,
  count(*) FILTER (WHERE status = 'failed')::int AS failed,
  count(*)::int AS total
FROM scan_jobs WHERE scan_id = $1;

-- name: DeleteJobFindings :exec
DELETE FROM findings WHERE job_id = $1;

-- name: ListScanFindings :many
SELECT * FROM findings WHERE scan_id = $1
ORDER BY CASE severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 WHEN 'low' THEN 3 ELSE 4 END,
         file_path, line;

-- name: LatestBaselineScan :one
SELECT * FROM scans
WHERE repository_id = $1 AND pr_number IS NULL AND status = 'succeeded'
ORDER BY created_at DESC
LIMIT 1;

-- name: ScanFingerprints :many
SELECT DISTINCT fingerprint FROM findings WHERE scan_id = $1;

-- name: MarkFindingsBaseline :exec
-- Findings whose fingerprint also exists in the baseline scan are not new.
UPDATE findings f SET is_new = false
WHERE f.scan_id = sqlc.arg('scan_id')
  AND f.fingerprint IN (SELECT b.fingerprint FROM findings b WHERE b.scan_id = sqlc.arg('baseline_scan_id'));

-- name: SetFindingChangedLine :exec
UPDATE findings SET on_changed_line = true WHERE id = ANY(sqlc.arg('ids')::uuid[]);

-- name: InsertFindings :copyfrom
INSERT INTO findings (org_id, scan_id, repository_id, job_id, scanner, rule_id, severity, title,
                      file_path, line, end_line, snippet, message, remediation, cwe, fingerprint, trace)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17);
