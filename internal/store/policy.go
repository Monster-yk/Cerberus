package store

import (
	"context"
	"encoding/json"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/Monster-yk/cerberus/internal/apperr"
)

// PolicyRow is one org policy file.
type PolicyRow struct {
	Name      string    `json:"name"`
	Source    string    `json:"source"`
	Enabled   bool      `json:"enabled"`
	UpdatedAt time.Time `json:"updated_at"`
}

// ListPolicies returns the org's policies by name.
func (s *Store) ListPolicies(ctx context.Context, org uuid.UUID) ([]PolicyRow, error) {
	rows, err := s.pool.Query(ctx, `SELECT name, source, enabled, updated_at FROM policies WHERE org_id = $1 ORDER BY name`, org)
	if err != nil {
		return nil, mapErr(err)
	}
	out, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (PolicyRow, error) {
		var p PolicyRow
		return p, r.Scan(&p.Name, &p.Source, &p.Enabled, &p.UpdatedAt)
	})
	return out, mapErr(err)
}

// PutPolicy creates or replaces a policy. Callers compile it first.
func (s *Store) PutPolicy(ctx context.Context, org uuid.UUID, name, src string, enabled bool, by *uuid.UUID) error {
	_, err := s.pool.Exec(ctx, `INSERT INTO policies (org_id, name, source, enabled, updated_by) VALUES ($1, $2, $3, $4, $5)
		ON CONFLICT (org_id, name) DO UPDATE SET source = EXCLUDED.source, enabled = EXCLUDED.enabled,
		updated_by = EXCLUDED.updated_by, updated_at = now()`, org, name, src, enabled, by)
	return mapErr(err)
}

// DeletePolicy removes a policy.
func (s *Store) DeletePolicy(ctx context.Context, org uuid.UUID, name string) error {
	tag, err := s.pool.Exec(ctx, `DELETE FROM policies WHERE org_id = $1 AND name = $2`, org, name)
	if err != nil {
		return mapErr(err)
	}
	if tag.RowsAffected() == 0 {
		return apperr.ErrNotFound
	}
	return nil
}

// BuiltinPolicies reports whether the org uses the shipped policies.
func (s *Store) BuiltinPolicies(ctx context.Context, org uuid.UUID) (bool, error) {
	var on bool
	err := s.pool.QueryRow(ctx, `SELECT builtin_policies FROM orgs WHERE id = $1`, org).Scan(&on)
	return on, mapErr(err)
}

// SetBuiltinPolicies turns the shipped policies on or off for an org.
func (s *Store) SetBuiltinPolicies(ctx context.Context, org uuid.UUID, on bool) error {
	_, err := s.pool.Exec(ctx, `UPDATE orgs SET builtin_policies = $2 WHERE id = $1`, org, on)
	return mapErr(err)
}

// SetScanRepoPolicy stores the repository's own policy on its scan.
func (s *Store) SetScanRepoPolicy(ctx context.Context, scanID uuid.UUID, src string) error {
	_, err := s.pool.Exec(ctx, `UPDATE scans SET repo_policy = $2 WHERE id = $1`, scanID, src)
	return mapErr(err)
}

// PolicySources returns everything the notifier needs to build a scan's
// policy engine: enabled org policies, whether built-ins are on, and the
// repository policy captured on the scan (empty if none).
func (s *Store) PolicySources(ctx context.Context, org, scanID uuid.UUID) (modules map[string]string, builtins bool, repoPolicy string, err error) {
	ps, err := s.ListPolicies(ctx, org)
	if err != nil {
		return nil, false, "", err
	}
	modules = map[string]string{}
	for _, p := range ps {
		if p.Enabled {
			modules["org/"+p.Name] = p.Source
		}
	}
	if builtins, err = s.BuiltinPolicies(ctx, org); err != nil {
		return nil, false, "", err
	}
	var rp *string
	if err := s.pool.QueryRow(ctx, `SELECT repo_policy FROM scans WHERE id = $1`, scanID).Scan(&rp); err != nil {
		return nil, false, "", mapErr(err)
	}
	if rp != nil {
		repoPolicy = *rp
	}
	return modules, builtins, repoPolicy, nil
}

// SetScanPolicyDecision records the policy outcome on the scan.
func (s *Store) SetScanPolicyDecision(ctx context.Context, scanID uuid.UUID, decision any) error {
	b, err := json.Marshal(decision)
	if err != nil {
		return err
	}
	_, err = s.pool.Exec(ctx, `UPDATE scans SET policy_decision = $2 WHERE id = $1`, scanID, b)
	return mapErr(err)
}

// SetRepoTags replaces a repository's risk tags.
func (s *Store) SetRepoTags(ctx context.Context, org, repo uuid.UUID, tags []string) error {
	if tags == nil {
		tags = []string{}
	}
	tag, err := s.pool.Exec(ctx, `UPDATE repositories SET tags = $3 WHERE org_id = $1 AND id = $2`, org, repo, tags)
	if err != nil {
		return mapErr(err)
	}
	if tag.RowsAffected() == 0 {
		return apperr.ErrNotFound
	}
	return nil
}
