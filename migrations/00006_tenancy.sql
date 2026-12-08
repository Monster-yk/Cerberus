-- +goose Up
-- Phase 8: Postgres row-level security as a second line of defence behind
-- the org_id filters in every query. The application sets app.current_org
-- for connections serving a tenant request; background services (scheduler,
-- worker, notifier, jobs) leave it empty and run in system scope.
--
-- RLS does not apply to superusers or (without FORCE) to table owners. The
-- tables are FORCEd; production must connect as a non-superuser role.

CREATE FUNCTION cerberus_current_org() RETURNS uuid
    LANGUAGE sql STABLE PARALLEL SAFE
    AS $$ SELECT nullif(current_setting('app.current_org', true), '')::uuid $$;

-- +goose StatementBegin
DO $$
DECLARE t text;
BEGIN
    FOREACH t IN ARRAY ARRAY['repositories', 'scans', 'findings', 'installations', 'scan_jobs', 'vex_statements',
                             'finding_triage', 'finding_events', 'audit_log', 'api_keys', 'notification_settings']
    LOOP
        EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY', t);
        EXECUTE format('ALTER TABLE %I FORCE ROW LEVEL SECURITY', t);
        EXECUTE format('CREATE POLICY tenant_isolation ON %I
            USING (cerberus_current_org() IS NULL OR org_id = cerberus_current_org())
            WITH CHECK (cerberus_current_org() IS NULL OR org_id = cerberus_current_org())', t);
    END LOOP;
END $$;
-- +goose StatementEnd

-- Composite indexes that lead with org_id for the tenant-scoped lists.
CREATE INDEX IF NOT EXISTS findings_org_created_idx ON findings (org_id, created_at DESC);
CREATE INDEX IF NOT EXISTS scans_org_created_idx ON scans (org_id, created_at DESC);
CREATE INDEX IF NOT EXISTS audit_log_org_created_idx ON audit_log (org_id, created_at DESC);

-- Invitations (step 428): invite by GitHub login; accepted on next login.
CREATE TABLE invitations (
    id           uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id       uuid NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
    github_login text NOT NULL CHECK (github_login ~ '^[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})$'),
    role         text NOT NULL CHECK (role IN ('viewer', 'member', 'admin')),
    invited_by   uuid REFERENCES users(id) ON DELETE SET NULL,
    created_at   timestamptz NOT NULL DEFAULT now(),
    expires_at   timestamptz NOT NULL DEFAULT now() + interval '14 days',
    accepted_at  timestamptz
);
CREATE UNIQUE INDEX invitations_open_idx ON invitations (org_id, lower(github_login)) WHERE accepted_at IS NULL;
ALTER TABLE invitations ENABLE ROW LEVEL SECURITY;
ALTER TABLE invitations FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON invitations
    USING (cerberus_current_org() IS NULL OR org_id = cerberus_current_org())
    WITH CHECK (cerberus_current_org() IS NULL OR org_id = cerberus_current_org());

-- Quotas (step 429): NULL means the deployment default.
CREATE TABLE org_quotas (
    org_id        uuid PRIMARY KEY REFERENCES orgs(id) ON DELETE CASCADE,
    scans_per_day integer CHECK (scans_per_day > 0),
    max_repos     integer CHECK (max_repos > 0),
    api_rpm       integer CHECK (api_rpm > 0),
    updated_at    timestamptz NOT NULL DEFAULT now()
);

-- Policy as code (steps 433-438): org policies in Rego; a repository's own
-- .cerberus/policy.rego is captured on the scan by the worker.
CREATE TABLE policies (
    org_id     uuid NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
    name       text NOT NULL CHECK (name ~ '^[a-z0-9][a-z0-9_-]{0,62}\.rego$'),
    source     text NOT NULL CHECK (length(source) <= 65536),
    enabled    boolean NOT NULL DEFAULT true,
    updated_by uuid REFERENCES users(id) ON DELETE SET NULL,
    updated_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (org_id, name)
);
ALTER TABLE policies ENABLE ROW LEVEL SECURITY;
ALTER TABLE policies FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON policies
    USING (cerberus_current_org() IS NULL OR org_id = cerberus_current_org())
    WITH CHECK (cerberus_current_org() IS NULL OR org_id = cerberus_current_org());
-- Whether the org's built-in policies are on (default on).
ALTER TABLE orgs ADD COLUMN builtin_policies boolean NOT NULL DEFAULT true;
ALTER TABLE scans ADD COLUMN repo_policy text CHECK (length(repo_policy) <= 65536);
ALTER TABLE scans ADD COLUMN policy_decision jsonb;

-- Risk (steps 439-443): repository tags feed exposure and criticality, and
-- first-seen lookups drive SLAs.
ALTER TABLE repositories ADD COLUMN tags text[] NOT NULL DEFAULT '{}'
    CHECK (cardinality(tags) <= 20);
CREATE INDEX IF NOT EXISTS findings_repo_fp_created_idx ON findings (repository_id, fingerprint, created_at);

-- +goose Down
DROP INDEX IF EXISTS findings_repo_fp_created_idx;
ALTER TABLE repositories DROP COLUMN IF EXISTS tags;
ALTER TABLE scans DROP COLUMN IF EXISTS policy_decision;
ALTER TABLE scans DROP COLUMN IF EXISTS repo_policy;
ALTER TABLE orgs DROP COLUMN IF EXISTS builtin_policies;
DROP TABLE IF EXISTS policies;
DROP TABLE IF EXISTS org_quotas;
DROP TABLE IF EXISTS invitations;
DROP INDEX IF EXISTS findings_org_created_idx;
DROP INDEX IF EXISTS scans_org_created_idx;
DROP INDEX IF EXISTS audit_log_org_created_idx;
-- +goose StatementBegin
DO $$
DECLARE t text;
BEGIN
    FOREACH t IN ARRAY ARRAY['repositories', 'scans', 'findings', 'installations', 'scan_jobs', 'vex_statements',
                             'finding_triage', 'finding_events', 'audit_log', 'api_keys', 'notification_settings']
    LOOP
        EXECUTE format('DROP POLICY IF EXISTS tenant_isolation ON %I', t);
        EXECUTE format('ALTER TABLE %I NO FORCE ROW LEVEL SECURITY', t);
        EXECUTE format('ALTER TABLE %I DISABLE ROW LEVEL SECURITY', t);
    END LOOP;
END $$;
-- +goose StatementEnd
DROP FUNCTION IF EXISTS cerberus_current_org();
