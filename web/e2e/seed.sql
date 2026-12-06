-- Seed data for the Playwright run. The API (AUTH_MODE=none) has already
-- created the "default" org at startup.
WITH o AS (SELECT id FROM orgs WHERE slug = 'default'),
r AS (
    INSERT INTO repositories (org_id, full_name, url)
    SELECT id, 'acme/api', 'https://github.com/acme/api' FROM o
    RETURNING id, org_id
),
s AS (
    INSERT INTO scans (org_id, repository_id, commit_sha, status, trigger, started_at, finished_at)
    SELECT org_id, id, 'abc1234', 'succeeded', 'push', now() - interval '1 minute', now() FROM r
    RETURNING id, org_id, repository_id
)
INSERT INTO findings (org_id, scan_id, repository_id, scanner, rule_id, severity, title, file_path, line, fingerprint, snippet, remediation, cwe)
SELECT s.org_id, s.id, s.repository_id, v.scanner, v.rule, v.sev, v.title, v.file, 3, v.fp, v.snippet, 'Rotate the credential.', 'CWE-798'
FROM s, (VALUES
    ('secrets', 'aws-access-key', 'critical', 'AWS access key', 'config/prod.env', 'fp1', 'AWS_KEY=AKIA****XY'),
    ('secrets', 'github-pat', 'high', 'GitHub token', 'scripts/deploy.sh', 'fp2', 'TOKEN=ghp_****ab'),
    ('secrets', 'generic-api-key', 'medium', '<script>alert(1)</script>', 'web/x.js', 'fp3', '<img src=x onerror=alert(1)>')
) AS v(scanner, rule, sev, title, file, fp, snippet);
