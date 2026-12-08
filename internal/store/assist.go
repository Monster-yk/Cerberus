package store

import (
	"context"
	"encoding/json"
	"errors"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/Monster-yk/cerberus/internal/llm"
	"github.com/Monster-yk/cerberus/internal/tenant"
)

// ExplanationCache is an llm.Cache backed by Postgres, scoped to the
// request's tenant (row-level security enforces it too).
type ExplanationCache struct{ S *Store }

var _ llm.Cache = ExplanationCache{}

var errNoTenant = errors.New("store: explanation cache needs a tenant in the context")

// Get implements llm.Cache.
func (c ExplanationCache) Get(ctx context.Context, key string) (llm.Explanation, bool, error) {
	org, ok := tenant.From(ctx)
	if !ok {
		return llm.Explanation{}, false, errNoTenant
	}
	var raw []byte
	err := c.S.pool.QueryRow(ctx, `SELECT body FROM llm_explanations WHERE org_id = $1 AND cache_key = $2`, org, key).Scan(&raw)
	if errors.Is(err, pgx.ErrNoRows) {
		return llm.Explanation{}, false, nil
	}
	if err != nil {
		return llm.Explanation{}, false, mapErr(err)
	}
	var e llm.Explanation
	return e, true, json.Unmarshal(raw, &e)
}

// Put implements llm.Cache.
func (c ExplanationCache) Put(ctx context.Context, key string, e llm.Explanation) error {
	org, ok := tenant.From(ctx)
	if !ok {
		return errNoTenant
	}
	b, err := json.Marshal(e)
	if err != nil {
		return err
	}
	_, err = c.S.pool.Exec(ctx, `INSERT INTO llm_explanations (org_id, cache_key, body) VALUES ($1, $2, $3)
		ON CONFLICT (org_id, cache_key) DO UPDATE SET body = EXCLUDED.body, created_at = now()`, org, key, b)
	return mapErr(err)
}

// FixTarget is what a fix PR needs to know about a repository.
type FixTarget struct {
	FullName       string
	DefaultBranch  string
	InstallationID int64 // 0 = not installed through the GitHub App
}

// RepoFixTarget loads a repository's GitHub coordinates.
func (s *Store) RepoFixTarget(ctx context.Context, org, repo uuid.UUID) (FixTarget, error) {
	var t FixTarget
	var inst *int64
	err := s.pool.QueryRow(ctx, `SELECT full_name, default_branch, installation_id FROM repositories WHERE org_id = $1 AND id = $2`, org, repo).
		Scan(&t.FullName, &t.DefaultBranch, &inst)
	if inst != nil {
		t.InstallationID = *inst
	}
	return t, mapErr(err)
}

// RecordFixPR remembers a fix PR opened for a finding.
func (s *Store) RecordFixPR(ctx context.Context, org, findingID uuid.UUID, number int, url string, by *uuid.UUID) error {
	_, err := s.pool.Exec(ctx, `INSERT INTO fix_pull_requests (org_id, finding_id, number, url, created_by) VALUES ($1, $2, $3, $4, $5)`,
		org, findingID, number, url, by)
	return mapErr(err)
}
