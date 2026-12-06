-- name: CreateScan :one
-- On an idempotency-key conflict nothing is inserted and no row is returned.
INSERT INTO scans (org_id, repository_id, commit_sha, trigger, idempotency_key)
VALUES ($1, $2, $3, $4, $5)
ON CONFLICT (org_id, idempotency_key) DO NOTHING
RETURNING *;

-- name: GetScan :one
SELECT * FROM scans
WHERE org_id = $1 AND id = $2;

-- name: GetScanByIdempotencyKey :one
SELECT * FROM scans
WHERE org_id = $1 AND idempotency_key = $2;

-- name: ListScansByRepository :many
SELECT * FROM scans
WHERE org_id = sqlc.arg('org_id')
  AND repository_id = sqlc.arg('repository_id')
  AND (
    sqlc.narg('cursor_created_at')::timestamptz IS NULL
    OR (created_at, id) < (sqlc.narg('cursor_created_at')::timestamptz, sqlc.narg('cursor_id')::uuid)
  )
ORDER BY created_at DESC, id DESC
LIMIT sqlc.arg('lim');
