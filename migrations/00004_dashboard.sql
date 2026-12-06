-- +goose Up
-- Phase 6: GitHub login and sessions, triage, audit log, API keys,
-- notification and repository settings, and dashboard aggregates.

-- Scanner names grew past the original list (deps, fake). Keep it open but sane.
ALTER TABLE findings DROP CONSTRAINT IF EXISTS findings_scanner_check;
ALTER TABLE findings ADD CONSTRAINT findings_scanner_check CHECK (scanner ~ '^[a-z][a-z0-9-]{0,31}$');

-- Triage statuses.
ALTER TABLE findings DROP CONSTRAINT IF EXISTS findings_status_check;
UPDATE findings SET status = 'wont_fix' WHERE status = 'ignored';
ALTER TABLE findings ADD CONSTRAINT findings_status_check
    CHECK (status IN ('open', 'acknowledged', 'false_positive', 'wont_fix', 'fixed'));
CREATE INDEX findings_scan_severity_idx ON findings (scan_id, severity);

-- Users come from GitHub.
ALTER TABLE users
    ADD COLUMN github_id  bigint UNIQUE,
    ADD COLUMN login      text NOT NULL DEFAULT '',
    ADD COLUMN avatar_url text NOT NULL DEFAULT '';

-- Server-side sessions. Only the SHA-256 of the session ID is stored.
CREATE TABLE sessions (
    id_hash      bytea PRIMARY KEY CHECK (length(id_hash) = 32),
    user_id      uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    org_id       uuid REFERENCES orgs(id) ON DELETE SET NULL,     -- active org
    created_at   timestamptz NOT NULL DEFAULT now(),
    last_seen_at timestamptz NOT NULL DEFAULT now(),
    expires_at   timestamptz NOT NULL,                             -- absolute timeout
    ip           text NOT NULL DEFAULT '',
    user_agent   text NOT NULL DEFAULT ''
);
CREATE INDEX sessions_user_idx ON sessions (user_id);
CREATE INDEX sessions_expires_idx ON sessions (expires_at);

-- Triage state is per (repository, fingerprint) so it survives re-scans.
CREATE TABLE finding_triage (
    repository_id uuid NOT NULL REFERENCES repositories(id) ON DELETE CASCADE,
    fingerprint   text NOT NULL,
    org_id        uuid NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
    status        text NOT NULL CHECK (status IN ('open', 'acknowledged', 'false_positive', 'wont_fix', 'fixed')),
    first_seen_at timestamptz NOT NULL DEFAULT now(),
    updated_at    timestamptz NOT NULL DEFAULT now(),
    updated_by    uuid REFERENCES users(id) ON DELETE SET NULL,
    fixed_at      timestamptz,
    PRIMARY KEY (repository_id, fingerprint)
);
CREATE INDEX finding_triage_org_idx ON finding_triage (org_id, status);

CREATE TABLE finding_events (
    id            bigserial PRIMARY KEY,
    org_id        uuid NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
    repository_id uuid NOT NULL REFERENCES repositories(id) ON DELETE CASCADE,
    fingerprint   text NOT NULL,
    actor_id      uuid REFERENCES users(id) ON DELETE SET NULL,
    from_status   text NOT NULL,
    to_status     text NOT NULL,
    comment       text NOT NULL DEFAULT '' CHECK (length(comment) <= 4000),
    created_at    timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX finding_events_lookup_idx ON finding_events (repository_id, fingerprint, created_at);

-- New finding rows inherit the triage decision for their fingerprint.
-- +goose StatementBegin
CREATE FUNCTION findings_inherit_triage() RETURNS trigger AS $$
BEGIN
    SELECT t.status INTO NEW.status FROM finding_triage t
    WHERE t.repository_id = NEW.repository_id AND t.fingerprint = NEW.fingerprint;
    IF NEW.status IS NULL THEN
        NEW.status := 'open';
    END IF;
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;
-- +goose StatementEnd
CREATE TRIGGER findings_inherit_triage BEFORE INSERT ON findings
    FOR EACH ROW EXECUTE FUNCTION findings_inherit_triage();

CREATE TABLE audit_log (
    id          bigserial PRIMARY KEY,
    org_id      uuid REFERENCES orgs(id) ON DELETE CASCADE,
    actor_id    uuid REFERENCES users(id) ON DELETE SET NULL,
    api_key_id  uuid,
    action      text NOT NULL,              -- e.g. "finding.status", "auth.login", "PATCH /v1/repositories/{id}"
    target_type text NOT NULL DEFAULT '',
    target_id   text NOT NULL DEFAULT '',
    metadata    jsonb NOT NULL DEFAULT '{}',
    ip          text NOT NULL DEFAULT '',
    request_id  text NOT NULL DEFAULT '',
    created_at  timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX audit_log_org_idx ON audit_log (org_id, created_at DESC, id DESC);

CREATE TABLE api_keys (
    id           uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id       uuid NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
    created_by   uuid REFERENCES users(id) ON DELETE SET NULL,
    name         text NOT NULL CHECK (length(name) BETWEEN 1 AND 100),
    prefix       text NOT NULL,                  -- shown in the UI to recognise the key
    hash         bytea NOT NULL UNIQUE CHECK (length(hash) = 32),
    scopes       text[] NOT NULL DEFAULT '{}',
    last_used_at timestamptz,
    expires_at   timestamptz,
    revoked_at   timestamptz,
    created_at   timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX api_keys_org_idx ON api_keys (org_id);

CREATE TABLE notification_settings (
    org_id        uuid PRIMARY KEY REFERENCES orgs(id) ON DELETE CASCADE,
    enabled       boolean NOT NULL DEFAULT true,
    min_severity  text NOT NULL DEFAULT 'high' CHECK (min_severity IN ('critical', 'high', 'medium', 'low', 'info')),
    slack_webhook text NOT NULL DEFAULT '',     -- secret; never returned in full by the API
    email_to      text[] NOT NULL DEFAULT '{}',
    updated_at    timestamptz NOT NULL DEFAULT now()
);

-- Per-repository scanner and rule settings.
ALTER TABLE repositories
    ADD COLUMN enabled_scanners text[] NOT NULL DEFAULT '{}',   -- empty = all configured scanners
    ADD COLUMN ignored_paths    text[] NOT NULL DEFAULT '{}';

CREATE TABLE rule_settings (
    repository_id uuid NOT NULL REFERENCES repositories(id) ON DELETE CASCADE,
    rule_id       text NOT NULL,
    enabled       boolean NOT NULL,
    updated_at    timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (repository_id, rule_id)
);

-- The dependency graph needs parent links.
ALTER TABLE scan_packages ADD COLUMN parents text[] NOT NULL DEFAULT '{}';

-- Daily finding counts on default-branch scans, for trend charts.
CREATE MATERIALIZED VIEW finding_stats_daily AS
SELECT f.org_id,
       date_trunc('day', f.created_at)::date AS day,
       f.severity,
       count(*) FILTER (WHERE f.is_new) AS new_count,
       count(*)                         AS total_count
FROM findings f
JOIN scans s ON s.id = f.scan_id
WHERE s.pr_number IS NULL
GROUP BY f.org_id, day, f.severity;
CREATE UNIQUE INDEX finding_stats_daily_key ON finding_stats_daily (org_id, day, severity);

-- +goose Down
DROP MATERIALIZED VIEW finding_stats_daily;
ALTER TABLE scan_packages DROP COLUMN parents;
DROP TABLE rule_settings;
ALTER TABLE repositories DROP COLUMN ignored_paths, DROP COLUMN enabled_scanners;
DROP TABLE notification_settings;
DROP TABLE api_keys;
DROP TABLE audit_log;
DROP TRIGGER findings_inherit_triage ON findings;
DROP FUNCTION findings_inherit_triage();
DROP TABLE finding_events;
DROP TABLE finding_triage;
DROP TABLE sessions;
ALTER TABLE users DROP COLUMN avatar_url, DROP COLUMN login, DROP COLUMN github_id;
DROP INDEX findings_scan_severity_idx;
ALTER TABLE findings DROP CONSTRAINT findings_status_check;
UPDATE findings SET status = 'open' WHERE status NOT IN ('open', 'fixed', 'false_positive');
ALTER TABLE findings ADD CONSTRAINT findings_status_check CHECK (status IN ('open', 'fixed', 'ignored', 'false_positive'));
ALTER TABLE findings DROP CONSTRAINT findings_scanner_check;
ALTER TABLE findings ADD CONSTRAINT findings_scanner_check CHECK (scanner IN ('secrets', 'sca', 'sast', 'iac', 'container', 'dast'));
