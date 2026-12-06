-- name: CreateRepository :one
INSERT INTO repositories (org_id, full_name, url, default_branch)
VALUES ($1, $2, $3, $4)
RETURNING *;

-- name: GetRepository :one
SELECT * FROM repositories
WHERE org_id = $1 AND id = $2;

-- name: ListRepositories :many
-- Keyset pagination: newest first, stable under concurrent inserts.
SELECT * FROM repositories
WHERE org_id = sqlc.arg('org_id')
  AND (
    sqlc.narg('cursor_created_at')::timestamptz IS NULL
    OR (created_at, id) < (sqlc.narg('cursor_created_at')::timestamptz, sqlc.narg('cursor_id')::uuid)
  )
ORDER BY created_at DESC, id DESC
LIMIT sqlc.arg('lim');

-- name: DeleteRepository :execrows
DELETE FROM repositories
WHERE org_id = $1 AND id = $2;

-- name: UpdateRepositoryFailOn :one
UPDATE repositories SET fail_on = $3, updated_at = now()
WHERE org_id = $1 AND id = $2
RETURNING *;
