-- name: InsertOutbox :exec
INSERT INTO outbox (msg_id, subject, payload, trace_parent) VALUES ($1, $2, $3, $4)
ON CONFLICT (msg_id) DO NOTHING;

-- name: ClaimOutbox :many
-- SKIP LOCKED lets several relays run without publishing the same row twice.
SELECT id, msg_id, subject, payload, trace_parent FROM outbox
WHERE published_at IS NULL
ORDER BY id
LIMIT $1
FOR UPDATE SKIP LOCKED;

-- name: MarkOutboxPublished :exec
UPDATE outbox SET published_at = now() WHERE id = ANY(sqlc.arg('ids')::bigint[]);

-- name: BumpOutboxAttempts :exec
UPDATE outbox SET attempts = attempts + 1 WHERE id = $1;

-- name: PruneOutbox :execrows
DELETE FROM outbox WHERE published_at < $1;
