package store

import (
	"context"
	"errors"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/Monster-yk/cerberus/internal/apperr"
	"github.com/Monster-yk/cerberus/internal/quota"
	"github.com/Monster-yk/cerberus/internal/tenant"
)

// appPool connects like production should: as a non-superuser role, so
// row-level security applies (superusers always bypass it).
func appPool(t *testing.T, admin *pgxpool.Pool) *pgxpool.Pool {
	t.Helper()
	ctx := context.Background()
	for _, q := range []string{
		`DO $$ BEGIN CREATE ROLE cerberus_rls_test NOLOGIN NOSUPERUSER NOBYPASSRLS; EXCEPTION WHEN duplicate_object THEN NULL; END $$`,
		`GRANT USAGE ON SCHEMA public TO cerberus_rls_test`,
		`GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO cerberus_rls_test`,
		`GRANT USAGE ON ALL SEQUENCES IN SCHEMA public TO cerberus_rls_test`,
		`GRANT EXECUTE ON ALL FUNCTIONS IN SCHEMA public TO cerberus_rls_test`,
	} {
		if _, err := admin.Exec(ctx, q); err != nil {
			t.Fatal(q, err)
		}
	}
	cfg, err := pgxpool.ParseConfig(testDBURL)
	if err != nil {
		t.Fatal(err)
	}
	cfg.MaxConns = 2
	cfg.AfterConnect = func(ctx context.Context, c *pgx.Conn) error {
		_, err := c.Exec(ctx, "SET ROLE cerberus_rls_test")
		return err
	}
	cfg.PrepareConn = scopeConn
	cfg.BeforeClose = func(c *pgx.Conn) { connOrg.Delete(c) }
	p, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(p.Close)
	return p
}

func TestRowLevelSecurityIsolatesTenants(t *testing.T) {
	a := newPipeline(t)
	ctx := context.Background()
	b := pipelineFixture{s: a.s, org: mustOrg(t, a.s, "other")}
	b.repo = mustRepo(t, a.s, b.org, "other/api").ID
	a.runScan(t, pushReq(a, "a1"), mkFinding("a.go", "high"))
	b.runScan(t, pushReq(b, "b1"), mkFinding("b.go", "high"), mkFinding("c.go", "low"))

	app := appPool(t, a.s.pool)
	count := func(ctx context.Context, table string) int {
		var n int
		if err := app.QueryRow(ctx, "SELECT count(*) FROM "+pgx.Identifier{table}.Sanitize()).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	// Deliberately unfiltered queries: RLS alone must scope them.
	ctxA, ctxB := tenant.With(ctx, a.org), tenant.With(ctx, b.org)
	if n := count(ctxA, "findings"); n != 1 {
		t.Fatalf("org A sees %d findings", n)
	}
	if n := count(ctxB, "findings"); n != 2 {
		t.Fatalf("org B sees %d findings", n)
	}
	if n := count(ctxA, "repositories"); n != 1 {
		t.Fatalf("org A sees %d repos", n)
	}
	// The same pooled connection switches scope correctly.
	if n := count(ctxA, "scans"); n != 1 {
		t.Fatalf("org A sees %d scans", n)
	}
	// System scope (background services) sees everything.
	if n := count(ctx, "findings"); n != 3 {
		t.Fatalf("system sees %d findings", n)
	}
	// Writes into another tenant are rejected by WITH CHECK.
	_, err := app.Exec(ctxA, `INSERT INTO audit_log (org_id, action) VALUES ($1, 'x')`, b.org)
	if err == nil {
		t.Fatal("cross-tenant insert allowed")
	}
	// Updates can't reach another tenant's rows.
	tag, err := app.Exec(ctxA, `UPDATE findings SET status = 'fixed' WHERE org_id = $1`, b.org)
	if err != nil || tag.RowsAffected() != 0 {
		t.Fatalf("cross-tenant update: %v %d", err, tag.RowsAffected())
	}
}

func TestStoreQueriesAreOrgScoped(t *testing.T) {
	a := newPipeline(t)
	ctx := context.Background()
	b := pipelineFixture{s: a.s, org: mustOrg(t, a.s, "other")}
	b.repo = mustRepo(t, a.s, b.org, "other/api").ID
	b.runScan(t, pushReq(b, "b1"), mkFinding("b.go", "high"))
	rows, _, err := a.s.ListFindings(ctx, FindingFilter{OrgID: b.org, Limit: 10})
	if err != nil || len(rows) != 1 {
		t.Fatal(err, len(rows))
	}
	id := rows[0].ID
	// IDOR: org A asking for org B's finding by ID gets not found.
	if _, err := a.s.GetFinding(ctx, a.org, id); !errors.Is(err, apperr.ErrNotFound) {
		t.Fatalf("GetFinding cross-org: %v", err)
	}
	if _, err := a.s.SetFindingStatus(ctx, TriageChange{OrgID: a.org, FindingID: id, Status: "fixed"}); !errors.Is(err, apperr.ErrNotFound) {
		t.Fatalf("triage cross-org: %v", err)
	}
	if _, err := a.s.GetRepository(ctx, a.org, b.repo); !errors.Is(err, apperr.ErrNotFound) {
		t.Fatalf("repo cross-org: %v", err)
	}
}

func TestQuotasMembersInvitations(t *testing.T) {
	p := newPipeline(t)
	ctx := context.Background()
	s := p.s
	if err := s.CheckRepoQuota(ctx, p.org, quota.Limits{MaxRepos: 1, ScansPerDay: 1}.Merge(quota.Defaults)); !errors.Is(err, quota.ErrExceeded) {
		t.Fatalf("repo quota: %v", err)
	}
	if err := s.SetOrgQuota(ctx, p.org, quota.Limits{MaxRepos: 5, ScansPerDay: 1}); err != nil {
		t.Fatal(err)
	}
	if err := s.CheckRepoQuota(ctx, p.org, quota.Defaults); err != nil {
		t.Fatal(err)
	}
	p.runScan(t, pushReq(p, "q1"))
	if err := s.CheckScanQuota(ctx, p.org, quota.Defaults); !errors.Is(err, quota.ErrExceeded) {
		t.Fatalf("scan quota: %v", err)
	}

	owner := mustUser(t, s, 1, "owner1")
	if err := s.EnsureMembership(ctx, p.org, owner, "owner"); err != nil {
		t.Fatal(err)
	}
	if err := s.SetMemberRole(ctx, p.org, owner, "admin"); !errors.Is(err, ErrLastOwner) {
		t.Fatalf("demote last owner: %v", err)
	}
	if err := s.RemoveMember(ctx, p.org, owner); !errors.Is(err, ErrLastOwner) {
		t.Fatalf("remove last owner: %v", err)
	}
	inv, err := s.CreateInvitation(ctx, p.org, "NewDev", "admin", &owner)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.CreateInvitation(ctx, p.org, "newdev", "member", &owner); !errors.Is(err, apperr.ErrConflict) {
		t.Fatalf("duplicate invite: %v", err)
	}
	dev := mustUser(t, s, 2, "newdev")
	if n, err := s.AcceptInvitations(ctx, dev, "newdev"); err != nil || n != 1 {
		t.Fatalf("accept: %d %v", n, err)
	}
	ms, err := s.ListMembers(ctx, p.org)
	if err != nil || len(ms) != 2 || ms[0].Role != "owner" || ms[1].Role != "admin" {
		t.Fatalf("members %+v %v", ms, err)
	}
	if err := s.RevokeInvitation(ctx, p.org, inv.ID); !errors.Is(err, apperr.ErrNotFound) {
		t.Fatalf("revoke accepted: %v", err)
	}
	if err := s.RemoveMember(ctx, p.org, dev); err != nil {
		t.Fatal(err)
	}
	if err := s.RemoveMember(ctx, p.org, uuid.New()); !errors.Is(err, apperr.ErrNotFound) {
		t.Fatal(err)
	}
}

func mustUser(t *testing.T, s *Store, ghID int64, login string) uuid.UUID {
	t.Helper()
	u, err := s.UpsertGitHubUser(context.Background(), GitHubUser{ID: ghID, Login: login, Email: login + "@example.com"})
	if err != nil {
		t.Fatal(err)
	}
	return u.ID
}
