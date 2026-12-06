-- name: UpsertOrgForAccount :one
-- One org per GitHub account (user or organisation) that installs the App.
INSERT INTO orgs (slug, name, github_account_id)
VALUES ($1, $2, $3)
ON CONFLICT (github_account_id) DO UPDATE SET name = EXCLUDED.name, updated_at = now()
RETURNING id;

-- name: UpsertInstallation :exec
INSERT INTO installations (id, org_id, account_login, account_type)
VALUES ($1, $2, $3, $4)
ON CONFLICT (id) DO UPDATE
SET org_id = EXCLUDED.org_id, account_login = EXCLUDED.account_login,
    account_type = EXCLUDED.account_type, suspended = false, updated_at = now();

-- name: SetInstallationSuspended :exec
UPDATE installations SET suspended = $2, updated_at = now() WHERE id = $1;

-- name: DeleteInstallation :exec
DELETE FROM installations WHERE id = $1;

-- name: GetInstallation :one
SELECT * FROM installations WHERE id = $1;

-- name: UpsertGitHubRepository :one
INSERT INTO repositories (org_id, full_name, url, default_branch, github_id, installation_id, private)
VALUES ($1, $2, $3, $4, $5, $6, $7)
ON CONFLICT (github_id) WHERE github_id IS NOT NULL DO UPDATE
SET org_id = EXCLUDED.org_id,
    full_name = EXCLUDED.full_name,
    url = EXCLUDED.url,
    default_branch = CASE WHEN EXCLUDED.default_branch = '' THEN repositories.default_branch ELSE EXCLUDED.default_branch END,
    installation_id = EXCLUDED.installation_id,
    private = EXCLUDED.private,
    updated_at = now()
RETURNING *;

-- name: DetachRepository :exec
UPDATE repositories SET installation_id = NULL, updated_at = now() WHERE github_id = $1;

-- name: RecordDelivery :execrows
-- Returns 0 rows affected when this delivery was already processed.
INSERT INTO webhook_deliveries (delivery_id, event) VALUES ($1, $2)
ON CONFLICT (delivery_id) DO NOTHING;

-- name: PruneDeliveries :execrows
DELETE FROM webhook_deliveries WHERE received_at < $1;
