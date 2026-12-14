-- Demo data for README screenshots (web/e2e/screenshots.spec.ts). Not used by
-- the normal e2e run. All values are fake: repos, paths and secrets are made up.
DO $$
DECLARE
    o uuid := (SELECT id FROM orgs WHERE slug = 'default');
    repo record;
    s uuid;
    d int;
BEGIN
    INSERT INTO repositories (org_id, full_name, url, tags) VALUES
        (o, 'acme/payments-api', 'https://github.com/acme/payments-api', '{internet-facing,pci}'),
        (o, 'acme/web-portal',   'https://github.com/acme/web-portal',   '{internet-facing}'),
        (o, 'acme/infra',        'https://github.com/acme/infra',        '{production}'),
        (o, 'acme/data-jobs',    'https://github.com/acme/data-jobs',    '{internal}');

    -- Two weeks of scan history so the trend chart has shape.
    FOR repo IN SELECT id FROM repositories WHERE org_id = o LOOP
        FOR d IN REVERSE 14..1 LOOP
            INSERT INTO scans (org_id, repository_id, commit_sha, status, trigger, started_at, finished_at)
            VALUES (o, repo.id, substr(md5(repo.id::text || d), 1, 7),
                    CASE WHEN d = 6 THEN 'failed' ELSE 'succeeded' END,
                    (ARRAY['push','pull_request','schedule'])[1 + d % 3],
                    now() - make_interval(days => d, mins => 3), now() - make_interval(days => d))
            RETURNING id INTO s;
            INSERT INTO findings (org_id, scan_id, repository_id, scanner, rule_id, severity, title,
                                  file_path, line, fingerprint, status, created_at)
            SELECT o, s, repo.id, 'sca', 'GHSA-demo-' || g, (ARRAY['high','medium','low'])[1 + g % 3],
                   'Historic dependency advisory ' || g, 'package-lock.json', 1,
                   'hist-' || repo.id || '-' || d || '-' || g,
                   CASE WHEN g <= d / 3 THEN 'open' ELSE 'fixed' END,
                   now() - make_interval(days => d)
            FROM generate_series(1, 2 + d % 4) g;
        END LOOP;
    END LOOP;

    -- Latest scan on payments-api with the interesting findings.
    INSERT INTO scans (org_id, repository_id, commit_sha, status, trigger, started_at, finished_at)
    SELECT o, id, '9f3c2e1', 'succeeded', 'pull_request', now() - interval '4 minutes', now() - interval '2 minutes'
    FROM repositories WHERE org_id = o AND full_name = 'acme/payments-api'
    RETURNING id INTO s;

    INSERT INTO findings (org_id, scan_id, repository_id, scanner, rule_id, severity, title, file_path,
                          line, fingerprint, snippet, message, remediation, cwe, is_new, trace)
    SELECT o, s, (SELECT repository_id FROM scans WHERE id = s), v.* FROM (VALUES
        ('sast', 'js-sql-injection', 'critical', 'SQL injection via string concatenation',
         'src/routes/invoices.ts', 42, 'demo-sast-1', 'db.query("SELECT * FROM invoices WHERE id = " + id)',
         'User input from req.query.id reaches db.query without parameterisation.',
         'Use a parameterised query: db.query("... WHERE id = $1", [id]).', 'CWE-89', true,
         '[{"file":"src/routes/invoices.ts","line":18,"kind":"source","snippet":"const id = req.query.id"},
           {"file":"src/routes/invoices.ts","line":21,"kind":"call","snippet":"return loadInvoice(id)"},
           {"file":"src/db/invoices.ts","line":40,"kind":"assign","snippet":"const sql = base + id"},
           {"file":"src/db/invoices.ts","line":42,"kind":"sink","snippet":"db.query(sql)"}]'::jsonb),
        ('secrets', 'aws-access-key', 'critical', 'AWS access key', 'config/prod.env', 3, 'demo-sec-1',
         'AWS_ACCESS_KEY_ID=AKIA****WXYZ', 'High-entropy AWS key committed to the repository.',
         'Revoke the key in IAM and load it from a secrets manager.', 'CWE-798', true, NULL),
        ('sca', 'GHSA-jf85-cpcp-j695', 'high', 'lodash: prototype pollution (reachable)', 'package-lock.json', 1, 'demo-sca-1',
         'lodash@4.17.15', 'Vulnerable function merge() is called from src/util/config.ts.',
         'Upgrade lodash to 4.17.21.', 'CWE-1321', false, NULL),
        ('sast', 'go-command-injection', 'high', 'Command built from request input', 'cmd/worker/export.go', 77, 'demo-sast-2',
         'exec.Command("sh", "-c", "tar czf " + name)', 'Request field name flows into a shell command.',
         'Pass arguments separately to exec.Command and validate name.', 'CWE-78', true, NULL),
        ('iac', 'k8s-privileged-container', 'high', 'Container runs privileged', 'deploy/k8s/api.yaml', 31, 'demo-iac-1',
         'privileged: true', 'securityContext.privileged is true.', 'Remove privileged and drop all capabilities.', 'CWE-250', false, NULL),
        ('iac', 'tf-s3-public-acl', 'medium', 'S3 bucket allows public read', 'terraform/storage.tf', 12, 'demo-iac-2',
         'acl = "public-read"', 'Bucket ACL grants public read access.', 'Use acl = "private" and a bucket policy.', 'CWE-732', false, NULL),
        ('sast', 'js-xss-innerhtml', 'medium', 'Unescaped HTML assigned to innerHTML', 'web/src/receipt.ts', 58, 'demo-sast-3',
         'el.innerHTML = note', 'Untrusted note is written as HTML.', 'Use textContent or a sanitiser.', 'CWE-79', false, NULL),
        ('sca', 'GHSA-c2qf-rxjj-qqgw', 'medium', 'semver: ReDoS in range parsing', 'package-lock.json', 1, 'demo-sca-2',
         'semver@7.5.1', 'Module is imported but the vulnerable function is not called.', 'Upgrade semver to 7.5.2.', 'CWE-1333', false, NULL),
        ('iac', 'dockerfile-latest-tag', 'low', 'Base image uses the latest tag', 'Dockerfile', 1, 'demo-iac-3',
         'FROM node:latest', 'Unpinned base image.', 'Pin the image by version or digest.', 'CWE-1104', false, NULL),
        ('secrets', 'generic-api-key', 'low', 'Generic API key in test fixture', 'test/fixtures/client.json', 7, 'demo-sec-2',
         '"apiKey": "demo****"', 'Possible credential in a fixture.', 'Mark as a test fixture or remove.', 'CWE-798', false, NULL)
    ) AS v(scanner, rule_id, severity, title, file_path, line, fingerprint, snippet, message, remediation, cwe, is_new, trace);

    REFRESH MATERIALIZED VIEW finding_stats_daily;
END $$;
