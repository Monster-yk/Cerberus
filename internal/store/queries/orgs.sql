-- name: EnsureOrg :one
-- Creates the org if missing and returns it either way.
INSERT INTO orgs (slug, name)
VALUES ($1, $2)
ON CONFLICT (slug) DO UPDATE SET slug = EXCLUDED.slug
RETURNING *;

-- name: GetOrgBySlug :one
SELECT * FROM orgs WHERE slug = $1;
