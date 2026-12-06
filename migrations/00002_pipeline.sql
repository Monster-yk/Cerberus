-- +goose Up
-- Phase 3: GitHub App installations, webhook dedupe, scan jobs, the outbox,
-- and richer findings.

ALTER TABLE orgs ADD COLUMN github_account_id bigint UNIQUE;

CREATE TABLE installations (
    id             bigint PRIMARY KEY,           -- GitHub's installation ID
    org_id         uuid NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
    account_login  text NOT NULL,
    account_type   text NOT NULL DEFAULT '',
    suspended      boolean NOT NULL DEFAULT false,
    created_at     timestamptz NOT NULL DEFAULT now(),
    updated_at     timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX installations_org_idx ON installations (org_id);

ALTER TABLE repositories
    ADD COLUMN github_id        bigint,
    ADD COLUMN installation_id  bigint REFERENCES installations(id) ON DELETE SET NULL,
    ADD COLUMN private          boolean NOT NULL DEFAULT false,
    -- Lowest severity that makes the check fail; 'never' only reports.
    ADD COLUMN fail_on          text NOT NULL DEFAULT 'high'
        CHECK (fail_on IN ('critical', 'high', 'medium', 'low', 'info', 'never'));
CREATE UNIQUE INDEX repositories_github_id_key ON repositories (github_id) WHERE github_id IS NOT NULL;

-- GitHub retries deliveries; the primary key makes each one count once.
CREATE TABLE webhook_deliveries (
    delivery_id  text PRIMARY KEY,
    event        text NOT NULL,
    received_at  timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX webhook_deliveries_received_idx ON webhook_deliveries (received_at);

ALTER TABLE scans
    ADD COLUMN pr_number     integer,
    ADD COLUMN head_ref      text NOT NULL DEFAULT '',
    ADD COLUMN base_ref      text NOT NULL DEFAULT '',
    ADD COLUMN base_sha      text NOT NULL DEFAULT '',
    ADD COLUMN check_run_id  bigint,
    ADD COLUMN error         text NOT NULL DEFAULT '';
CREATE INDEX scans_pr_idx ON scans (repository_id, pr_number) WHERE pr_number IS NOT NULL;
CREATE INDEX scans_baseline_idx ON scans (repository_id, created_at DESC)
    WHERE pr_number IS NULL AND status = 'succeeded';

CREATE TABLE scan_jobs (
    id           uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id       uuid NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
    scan_id      uuid NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    scanner      text NOT NULL,
    status       text NOT NULL DEFAULT 'queued'
                 CHECK (status IN ('queued', 'running', 'succeeded', 'failed', 'cancelled')),
    attempts     integer NOT NULL DEFAULT 0,
    error        text NOT NULL DEFAULT '',
    started_at   timestamptz,
    finished_at  timestamptz,
    created_at   timestamptz NOT NULL DEFAULT now(),
    updated_at   timestamptz NOT NULL DEFAULT now(),
    UNIQUE (scan_id, scanner)
);
CREATE INDEX scan_jobs_org_running_idx ON scan_jobs (org_id) WHERE status = 'running';

-- Transactional outbox: rows are written in the same transaction as the
-- state change, then a relay publishes them to NATS and marks them sent.
CREATE TABLE outbox (
    id            bigserial PRIMARY KEY,
    msg_id        text NOT NULL UNIQUE,
    subject       text NOT NULL,
    payload       jsonb NOT NULL,
    attempts      integer NOT NULL DEFAULT 0,
    created_at    timestamptz NOT NULL DEFAULT now(),
    published_at  timestamptz
);
CREATE INDEX outbox_pending_idx ON outbox (id) WHERE published_at IS NULL;

ALTER TABLE findings
    ADD COLUMN end_line         integer NOT NULL DEFAULT 0 CHECK (end_line >= 0),
    ADD COLUMN snippet          text NOT NULL DEFAULT '',
    ADD COLUMN message          text NOT NULL DEFAULT '',
    ADD COLUMN remediation      text NOT NULL DEFAULT '',
    ADD COLUMN cwe              text NOT NULL DEFAULT '',
    ADD COLUMN job_id           uuid REFERENCES scan_jobs(id) ON DELETE SET NULL,
    -- Not present in the latest baseline scan of the default branch.
    ADD COLUMN is_new           boolean NOT NULL DEFAULT true,
    -- On a line the pull request added or changed.
    ADD COLUMN on_changed_line  boolean NOT NULL DEFAULT false;
CREATE INDEX findings_scan_idx ON findings (scan_id);

-- +goose Down
ALTER TABLE findings
    DROP COLUMN on_changed_line, DROP COLUMN is_new, DROP COLUMN job_id, DROP COLUMN cwe,
    DROP COLUMN remediation, DROP COLUMN message, DROP COLUMN snippet, DROP COLUMN end_line;
DROP INDEX IF EXISTS findings_scan_idx;
DROP TABLE IF EXISTS outbox;
DROP TABLE IF EXISTS scan_jobs;
DROP INDEX IF EXISTS scans_baseline_idx;
DROP INDEX IF EXISTS scans_pr_idx;
ALTER TABLE scans
    DROP COLUMN error, DROP COLUMN check_run_id, DROP COLUMN base_sha,
    DROP COLUMN base_ref, DROP COLUMN head_ref, DROP COLUMN pr_number;
DROP TABLE IF EXISTS webhook_deliveries;
DROP INDEX IF EXISTS repositories_github_id_key;
ALTER TABLE repositories
    DROP COLUMN fail_on, DROP COLUMN private, DROP COLUMN installation_id, DROP COLUMN github_id;
DROP TABLE IF EXISTS installations;
ALTER TABLE orgs DROP COLUMN github_account_id;
