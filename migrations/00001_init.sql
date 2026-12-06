-- +goose Up
-- Schema v1: tenants, people, repositories, scans and findings.
-- Every tenant-owned table carries org_id so Row-Level Security can be added later.

CREATE TABLE orgs (
    id          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    slug        text NOT NULL UNIQUE CHECK (slug ~ '^[a-z0-9][a-z0-9-]{0,62}$'),
    name        text NOT NULL CHECK (length(name) BETWEEN 1 AND 200),
    created_at  timestamptz NOT NULL DEFAULT now(),
    updated_at  timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE users (
    id          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    email       text NOT NULL UNIQUE CHECK (length(email) BETWEEN 3 AND 320),
    name        text NOT NULL DEFAULT '',
    created_at  timestamptz NOT NULL DEFAULT now(),
    updated_at  timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE memberships (
    org_id      uuid NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
    user_id     uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    role        text NOT NULL CHECK (role IN ('owner', 'admin', 'member', 'viewer')),
    created_at  timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (org_id, user_id)
);
CREATE INDEX memberships_user_id_idx ON memberships (user_id);

CREATE TABLE repositories (
    id              uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id          uuid NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
    full_name       text NOT NULL CHECK (length(full_name) BETWEEN 1 AND 200),
    url             text NOT NULL CHECK (length(url) BETWEEN 1 AND 2048),
    default_branch  text NOT NULL DEFAULT 'main',
    created_at      timestamptz NOT NULL DEFAULT now(),
    updated_at      timestamptz NOT NULL DEFAULT now(),
    UNIQUE (org_id, full_name)
);
-- Supports keyset pagination: WHERE org_id = $1 AND (created_at, id) < (...) ORDER BY created_at DESC, id DESC
CREATE INDEX repositories_org_created_idx ON repositories (org_id, created_at DESC, id DESC);

CREATE TABLE scans (
    id               uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id           uuid NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
    repository_id    uuid NOT NULL REFERENCES repositories(id) ON DELETE CASCADE,
    commit_sha       text NOT NULL CHECK (commit_sha ~ '^[0-9a-f]{7,64}$'),
    status           text NOT NULL DEFAULT 'queued'
                     CHECK (status IN ('queued', 'running', 'succeeded', 'failed', 'cancelled')),
    trigger          text NOT NULL DEFAULT 'manual' CHECK (trigger IN ('manual', 'pull_request', 'push', 'schedule')),
    idempotency_key  text,
    started_at       timestamptz,
    finished_at      timestamptz,
    created_at       timestamptz NOT NULL DEFAULT now(),
    updated_at       timestamptz NOT NULL DEFAULT now(),
    UNIQUE (org_id, idempotency_key)
);
CREATE INDEX scans_repository_created_idx ON scans (repository_id, created_at DESC);

CREATE TABLE findings (
    id             uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id         uuid NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
    scan_id        uuid NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    repository_id  uuid NOT NULL REFERENCES repositories(id) ON DELETE CASCADE,
    scanner        text NOT NULL CHECK (scanner IN ('secrets', 'sca', 'sast', 'iac', 'container', 'dast')),
    rule_id        text NOT NULL,
    severity       text NOT NULL CHECK (severity IN ('critical', 'high', 'medium', 'low', 'info')),
    title          text NOT NULL,
    file_path      text NOT NULL DEFAULT '',
    line           integer NOT NULL DEFAULT 0 CHECK (line >= 0),
    fingerprint    text NOT NULL,
    status         text NOT NULL DEFAULT 'open'
                   CHECK (status IN ('open', 'fixed', 'ignored', 'false_positive')),
    created_at     timestamptz NOT NULL DEFAULT now(),
    updated_at     timestamptz NOT NULL DEFAULT now(),
    UNIQUE (scan_id, fingerprint)
);
CREATE INDEX findings_repository_fingerprint_idx ON findings (repository_id, fingerprint);
CREATE INDEX findings_org_severity_idx ON findings (org_id, severity) WHERE status = 'open';

-- +goose Down
DROP TABLE IF EXISTS findings;
DROP TABLE IF EXISTS scans;
DROP TABLE IF EXISTS repositories;
DROP TABLE IF EXISTS memberships;
DROP TABLE IF EXISTS users;
DROP TABLE IF EXISTS orgs;
