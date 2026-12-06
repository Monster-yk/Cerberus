-- +goose Up
-- Phase 5: an offline vulnerability database (OSV mirror + EPSS + CISA KEV),
-- dependency snapshots per scan, SBOM artifacts and VEX statements.

CREATE TABLE vulnerabilities (
    id          text PRIMARY KEY,               -- GHSA-..., GO-..., PYSEC-..., MAL-...
    modified    timestamptz NOT NULL,
    published   timestamptz,
    withdrawn   timestamptz,
    aliases     text[] NOT NULL DEFAULT '{}',
    summary     text NOT NULL DEFAULT '',
    cvss_vector text NOT NULL DEFAULT '',
    cvss_score  numeric(3,1),
    raw         jsonb NOT NULL                   -- the full OSV document
);
CREATE INDEX vulnerabilities_aliases_idx ON vulnerabilities USING gin (aliases);

CREATE TABLE affected_packages (
    id         bigserial PRIMARY KEY,
    vuln_id    text NOT NULL REFERENCES vulnerabilities(id) ON DELETE CASCADE,
    ecosystem  text NOT NULL,
    name       text NOT NULL,                    -- normalised (PyPI lower-case, dashes)
    versions   text[] NOT NULL DEFAULT '{}'
);
CREATE INDEX affected_packages_lookup_idx ON affected_packages (ecosystem, name);
CREATE INDEX affected_packages_vuln_idx ON affected_packages (vuln_id);

CREATE TABLE affected_ranges (
    affected_id   bigint NOT NULL REFERENCES affected_packages(id) ON DELETE CASCADE,
    range_type    text NOT NULL CHECK (range_type IN ('SEMVER', 'ECOSYSTEM', 'GIT')),
    introduced    text NOT NULL DEFAULT '',
    fixed         text NOT NULL DEFAULT '',
    last_affected text NOT NULL DEFAULT ''
);
CREATE INDEX affected_ranges_affected_idx ON affected_ranges (affected_id);

CREATE TABLE vulndb_sync (
    source      text PRIMARY KEY,                -- "osv:npm", "epss", "kev"
    etag        text NOT NULL DEFAULT '',
    last_modified timestamptz,
    imported    integer NOT NULL DEFAULT 0,
    synced_at   timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE epss_scores (
    cve        text PRIMARY KEY,
    score      real NOT NULL CHECK (score BETWEEN 0 AND 1),
    percentile real NOT NULL CHECK (percentile BETWEEN 0 AND 1),
    scored_on  date NOT NULL
);

CREATE TABLE kev_entries (
    cve        text PRIMARY KEY,
    vendor     text NOT NULL DEFAULT '',
    product    text NOT NULL DEFAULT '',
    name       text NOT NULL DEFAULT '',
    date_added date NOT NULL,
    due_date   date,
    ransomware boolean NOT NULL DEFAULT false
);

-- Dependencies seen by each scan, for SBOM diffs between base and PR.
CREATE TABLE scan_packages (
    scan_id   uuid NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    ecosystem text NOT NULL,
    name      text NOT NULL,
    version   text NOT NULL,
    direct    boolean NOT NULL DEFAULT false,
    dev       boolean NOT NULL DEFAULT false,
    license   text NOT NULL DEFAULT '',
    source    text NOT NULL DEFAULT '',
    PRIMARY KEY (scan_id, ecosystem, name, version)
);

CREATE TABLE scan_artifacts (
    id         uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    scan_id    uuid NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    kind       text NOT NULL CHECK (kind IN ('sbom-cyclonedx', 'sarif', 'report')),
    object_key text NOT NULL,
    sha256     text NOT NULL,
    size_bytes bigint NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE (scan_id, kind)
);

-- VEX-style statements: "this vulnerability does not affect us, because ...".
CREATE TABLE vex_statements (
    id            uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id        uuid NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
    repository_id uuid REFERENCES repositories(id) ON DELETE CASCADE, -- NULL = whole org
    vuln_id       text NOT NULL,
    package       text NOT NULL DEFAULT '',     -- package name; '' = any package
    status        text NOT NULL CHECK (status IN ('not_affected', 'fixed', 'under_investigation', 'affected')),
    justification text NOT NULL CHECK (justification IN (
        'component_not_present', 'vulnerable_code_not_present', 'vulnerable_code_not_in_execute_path',
        'vulnerable_code_cannot_be_controlled_by_adversary', 'inline_mitigations_already_exist', '')),
    note          text NOT NULL DEFAULT '',
    expires_at    timestamptz,
    created_at    timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX vex_statements_lookup_idx ON vex_statements (org_id, vuln_id);

-- +goose Down
DROP TABLE vex_statements;
DROP TABLE scan_artifacts;
DROP TABLE scan_packages;
DROP TABLE kev_entries;
DROP TABLE epss_scores;
DROP TABLE vulndb_sync;
DROP TABLE affected_ranges;
DROP TABLE affected_packages;
DROP TABLE vulnerabilities;
