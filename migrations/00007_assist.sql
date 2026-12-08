-- Phase 9: cached LLM explanations (step 471) and fix pull requests (474).

-- +goose Up
CREATE TABLE llm_explanations (
    org_id     uuid NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
    cache_key  text NOT NULL CHECK (length(cache_key) <= 64),
    body       jsonb NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (org_id, cache_key)
);
ALTER TABLE llm_explanations ENABLE ROW LEVEL SECURITY;
ALTER TABLE llm_explanations FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON llm_explanations
    USING (cerberus_current_org() IS NULL OR org_id = cerberus_current_org())
    WITH CHECK (cerberus_current_org() IS NULL OR org_id = cerberus_current_org());

CREATE TABLE fix_pull_requests (
    id          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id      uuid NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
    finding_id  uuid NOT NULL REFERENCES findings(id) ON DELETE CASCADE,
    number      integer NOT NULL,
    url         text NOT NULL,
    created_by  uuid REFERENCES users(id) ON DELETE SET NULL,
    created_at  timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX fix_pull_requests_finding_idx ON fix_pull_requests (org_id, finding_id);
ALTER TABLE fix_pull_requests ENABLE ROW LEVEL SECURITY;
ALTER TABLE fix_pull_requests FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON fix_pull_requests
    USING (cerberus_current_org() IS NULL OR org_id = cerberus_current_org())
    WITH CHECK (cerberus_current_org() IS NULL OR org_id = cerberus_current_org());

-- +goose Down
DROP TABLE fix_pull_requests;
DROP TABLE llm_explanations;
