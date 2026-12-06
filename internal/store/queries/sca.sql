-- name: UpsertVulnerability :exec
INSERT INTO vulnerabilities (id, modified, published, withdrawn, aliases, summary, cvss_vector, cvss_score, raw)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
ON CONFLICT (id) DO UPDATE SET
    modified = EXCLUDED.modified, published = EXCLUDED.published, withdrawn = EXCLUDED.withdrawn,
    aliases = EXCLUDED.aliases, summary = EXCLUDED.summary, cvss_vector = EXCLUDED.cvss_vector,
    cvss_score = EXCLUDED.cvss_score, raw = EXCLUDED.raw;

-- name: VulnerabilityModified :one
SELECT modified FROM vulnerabilities WHERE id = $1;

-- name: DeleteAffected :exec
DELETE FROM affected_packages WHERE vuln_id = $1;

-- name: InsertAffected :one
INSERT INTO affected_packages (vuln_id, ecosystem, name, versions) VALUES ($1, $2, $3, $4)
RETURNING id;

-- name: InsertAffectedRange :exec
INSERT INTO affected_ranges (affected_id, range_type, introduced, fixed, last_affected)
VALUES ($1, $2, $3, $4, $5);

-- name: VulnsForPackages :many
-- Non-withdrawn advisories for the given ecosystems and names. This is a
-- superset of the exact (ecosystem, name) pairs; callers re-check in Go.
SELECT DISTINCT v.id, v.raw
FROM affected_packages a
JOIN vulnerabilities v ON v.id = a.vuln_id
WHERE a.ecosystem = ANY(sqlc.arg('ecosystems')::text[])
  AND a.name = ANY(sqlc.arg('names')::text[])
  AND v.withdrawn IS NULL;

-- name: CountVulnerabilities :one
SELECT count(*) FROM vulnerabilities;

-- name: GetSyncState :one
SELECT source, etag, last_modified, imported, synced_at FROM vulndb_sync WHERE source = $1;

-- name: SetSyncState :exec
INSERT INTO vulndb_sync (source, etag, last_modified, imported, synced_at)
VALUES ($1, $2, $3, $4, now())
ON CONFLICT (source) DO UPDATE SET
    etag = EXCLUDED.etag, last_modified = EXCLUDED.last_modified,
    imported = EXCLUDED.imported, synced_at = now();

-- name: UpsertEPSS :exec
INSERT INTO epss_scores (cve, score, percentile, scored_on)
SELECT unnest(sqlc.arg('cves')::text[]), unnest(sqlc.arg('scores')::real[]), unnest(sqlc.arg('percentiles')::real[]), sqlc.arg('scored_on')::date
ON CONFLICT (cve) DO UPDATE SET score = EXCLUDED.score, percentile = EXCLUDED.percentile, scored_on = EXCLUDED.scored_on;

-- name: GetEPSS :many
SELECT cve, score, percentile FROM epss_scores WHERE cve = ANY(sqlc.arg('cves')::text[]);

-- name: UpsertKEV :exec
INSERT INTO kev_entries (cve, vendor, product, name, date_added, due_date, ransomware)
VALUES ($1, $2, $3, $4, $5, $6, $7)
ON CONFLICT (cve) DO UPDATE SET vendor = EXCLUDED.vendor, product = EXCLUDED.product, name = EXCLUDED.name,
    date_added = EXCLUDED.date_added, due_date = EXCLUDED.due_date, ransomware = EXCLUDED.ransomware;

-- name: GetKEV :many
SELECT cve, ransomware FROM kev_entries WHERE cve = ANY(sqlc.arg('cves')::text[]);

-- name: DeleteScanPackages :exec
DELETE FROM scan_packages WHERE scan_id = $1;

-- name: InsertScanPackages :copyfrom
INSERT INTO scan_packages (scan_id, ecosystem, name, version, direct, dev, license, source, parents)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9);

-- name: ListScanPackages :many
SELECT ecosystem, name, version, direct, dev, license, source, parents FROM scan_packages
WHERE scan_id = $1 ORDER BY ecosystem, name, version;

-- name: UpsertScanArtifact :one
INSERT INTO scan_artifacts (scan_id, kind, object_key, sha256, size_bytes)
VALUES ($1, $2, $3, $4, $5)
ON CONFLICT (scan_id, kind) DO UPDATE SET object_key = EXCLUDED.object_key, sha256 = EXCLUDED.sha256,
    size_bytes = EXCLUDED.size_bytes, created_at = now()
RETURNING id;

-- name: GetScanArtifact :one
SELECT id, scan_id, kind, object_key, sha256, size_bytes, created_at FROM scan_artifacts
WHERE scan_id = $1 AND kind = $2;

-- name: ActiveVEX :many
-- Statements that apply to a repository (its own plus org-wide), not expired.
SELECT vuln_id, package, status, justification, note FROM vex_statements
WHERE org_id = $1 AND (repository_id IS NULL OR repository_id = $2)
  AND (expires_at IS NULL OR expires_at > now());

-- name: CreateVEX :one
INSERT INTO vex_statements (org_id, repository_id, vuln_id, package, status, justification, note, expires_at)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
RETURNING id, created_at;
