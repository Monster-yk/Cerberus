-- name: UpsertGitHubUser :one
INSERT INTO users (email, name, github_id, login, avatar_url)
VALUES ($1, $2, $3, $4, $5)
ON CONFLICT (github_id) DO UPDATE SET
    name = EXCLUDED.name, login = EXCLUDED.login, avatar_url = EXCLUDED.avatar_url, updated_at = now()
RETURNING *;

-- name: GetUser :one
SELECT * FROM users WHERE id = $1;

-- name: EnsureMembership :exec
INSERT INTO memberships (org_id, user_id, role) VALUES ($1, $2, $3)
ON CONFLICT (org_id, user_id) DO NOTHING;

-- name: ListMemberships :many
SELECT o.id, o.slug, o.name, m.role FROM memberships m JOIN orgs o ON o.id = m.org_id
WHERE m.user_id = $1 ORDER BY o.name;

-- name: GetMembership :one
SELECT role FROM memberships WHERE org_id = $1 AND user_id = $2;

-- name: OrgForInstallation :one
SELECT org_id FROM installations WHERE id = $1;

-- name: CreateSession :exec
INSERT INTO sessions (id_hash, user_id, org_id, expires_at, ip, user_agent)
VALUES ($1, $2, $3, $4, $5, $6);

-- name: GetSession :one
SELECT * FROM sessions WHERE id_hash = $1;

-- name: TouchSession :exec
UPDATE sessions SET last_seen_at = now() WHERE id_hash = $1;

-- name: SetSessionOrg :exec
UPDATE sessions SET org_id = $2 WHERE id_hash = $1;

-- name: DeleteSession :exec
DELETE FROM sessions WHERE id_hash = $1;

-- name: DeleteUserSessions :exec
DELETE FROM sessions WHERE user_id = $1;

-- name: PruneSessions :execrows
DELETE FROM sessions WHERE expires_at < now() OR last_seen_at < $1;

-- name: GetFindingRef :one
-- Resolve a finding row to its triage key, scoped to the org.
SELECT id, org_id, repository_id, fingerprint, status, created_at FROM findings WHERE id = $1 AND org_id = $2;

-- name: GetTriage :one
SELECT * FROM finding_triage WHERE repository_id = $1 AND fingerprint = $2;

-- name: UpsertTriage :exec
INSERT INTO finding_triage (repository_id, fingerprint, org_id, status, first_seen_at, updated_by, fixed_at)
VALUES ($1, $2, $3, $4, $5, $6, CASE WHEN $4::text = 'fixed' THEN now() END)
ON CONFLICT (repository_id, fingerprint) DO UPDATE SET
    status = EXCLUDED.status, updated_at = now(), updated_by = EXCLUDED.updated_by,
    fixed_at = CASE WHEN EXCLUDED.status = 'fixed' THEN coalesce(finding_triage.fixed_at, now()) ELSE NULL END;

-- name: SetFindingsStatus :exec
-- Apply a triage status to every stored row with this fingerprint.
UPDATE findings SET status = $3, updated_at = now() WHERE repository_id = $1 AND fingerprint = $2;

-- name: InsertFindingEvent :exec
INSERT INTO finding_events (org_id, repository_id, fingerprint, actor_id, from_status, to_status, comment)
VALUES ($1, $2, $3, $4, $5, $6, $7);

-- name: ListFindingEvents :many
SELECT e.id, e.actor_id, coalesce(u.login, '') AS actor_login, e.from_status, e.to_status, e.comment, e.created_at
FROM finding_events e LEFT JOIN users u ON u.id = e.actor_id
WHERE e.repository_id = $1 AND e.fingerprint = $2
ORDER BY e.created_at, e.id;

-- name: InsertAudit :exec
INSERT INTO audit_log (org_id, actor_id, api_key_id, action, target_type, target_id, metadata, ip, request_id)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9);

-- name: ListAudit :many
SELECT a.id, a.actor_id, coalesce(u.login, '') AS actor_login, a.api_key_id, a.action, a.target_type, a.target_id,
       a.metadata, a.ip, a.request_id, a.created_at
FROM audit_log a LEFT JOIN users u ON u.id = a.actor_id
WHERE a.org_id = $1
  AND (sqlc.narg('action')::text IS NULL OR a.action LIKE sqlc.narg('action') || '%')
  AND (sqlc.narg('before_id')::bigint IS NULL OR a.id < sqlc.narg('before_id'))
ORDER BY a.id DESC
LIMIT $2;

-- name: CreateAPIKey :one
INSERT INTO api_keys (org_id, created_by, name, prefix, hash, scopes, expires_at)
VALUES ($1, $2, $3, $4, $5, $6, $7)
RETURNING id, created_at;

-- name: GetAPIKeyByHash :one
SELECT * FROM api_keys WHERE hash = $1;

-- name: TouchAPIKey :exec
UPDATE api_keys SET last_used_at = now() WHERE id = $1 AND (last_used_at IS NULL OR last_used_at < now() - interval '1 minute');

-- name: ListAPIKeys :many
SELECT id, name, prefix, scopes, last_used_at, expires_at, revoked_at, created_at FROM api_keys
WHERE org_id = $1 ORDER BY created_at DESC;

-- name: RevokeAPIKey :execrows
UPDATE api_keys SET revoked_at = now() WHERE id = $1 AND org_id = $2 AND revoked_at IS NULL;

-- name: GetNotificationSettings :one
SELECT * FROM notification_settings WHERE org_id = $1;

-- name: UpsertNotificationSettings :exec
INSERT INTO notification_settings (org_id, enabled, min_severity, slack_webhook, email_to)
VALUES ($1, $2, $3, $4, $5)
ON CONFLICT (org_id) DO UPDATE SET enabled = EXCLUDED.enabled, min_severity = EXCLUDED.min_severity,
    slack_webhook = EXCLUDED.slack_webhook, email_to = EXCLUDED.email_to, updated_at = now();

-- name: GetRepoSettings :one
SELECT id, fail_on, enabled_scanners, ignored_paths FROM repositories WHERE id = $1 AND org_id = $2;

-- name: UpdateRepoSettings :execrows
UPDATE repositories SET fail_on = $3, enabled_scanners = $4, ignored_paths = $5, updated_at = now()
WHERE id = $1 AND org_id = $2;

-- name: ListRuleSettings :many
SELECT rule_id, enabled FROM rule_settings WHERE repository_id = $1;

-- name: UpsertRuleSetting :exec
INSERT INTO rule_settings (repository_id, rule_id, enabled) VALUES ($1, $2, $3)
ON CONFLICT (repository_id, rule_id) DO UPDATE SET enabled = EXCLUDED.enabled, updated_at = now();

-- name: RefreshFindingStats :exec
REFRESH MATERIALIZED VIEW CONCURRENTLY finding_stats_daily;

-- name: FindingTrend :many
SELECT day, severity, new_count, total_count FROM finding_stats_daily
WHERE org_id = $1 AND day >= $2 ORDER BY day, severity;

-- name: ScanStatus :one
SELECT s.id, s.status, s.error, s.started_at, s.finished_at, s.updated_at,
    (SELECT count(*) FROM scan_jobs j WHERE j.scan_id = s.id)::int AS jobs_total,
    (SELECT count(*) FROM scan_jobs j WHERE j.scan_id = s.id AND j.status IN ('succeeded', 'failed', 'cancelled'))::int AS jobs_done,
    (SELECT count(*) FROM findings f WHERE f.scan_id = s.id)::int AS findings
FROM scans s WHERE s.id = $1 AND s.org_id = $2;

-- name: RecentScanUpdates :many
SELECT s.id, s.repository_id, r.full_name, s.status, s.commit_sha, s.pr_number, s.updated_at
FROM scans s JOIN repositories r ON r.id = s.repository_id
WHERE s.org_id = $1 AND s.updated_at > $2
ORDER BY s.updated_at LIMIT 100;
