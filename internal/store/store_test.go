package store

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/Monster-yk/cerberus/internal/apperr"
	"github.com/Monster-yk/cerberus/internal/repos"
	"github.com/Monster-yk/cerberus/internal/scans"
	"github.com/Monster-yk/cerberus/internal/store/db"
)

func mustOrg(t *testing.T, s *Store, slug string) uuid.UUID {
	t.Helper()
	id, err := s.EnsureOrg(context.Background(), slug, slug)
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func mustRepo(t *testing.T, s *Store, org uuid.UUID, name string) repos.Repository {
	t.Helper()
	r, err := s.CreateRepository(context.Background(), org, repos.CreateInput{
		FullName: name, URL: "https://github.com/" + name, DefaultBranch: "main",
	})
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func TestMigrationsUpDownUp(t *testing.T) {
	_, pool := newTestStore(t)
	ctx := context.Background()
	if err := MigrateReset(ctx, pool); err != nil {
		t.Fatalf("down: %v", err)
	}
	if err := MigrateUp(ctx, pool); err != nil {
		t.Fatalf("up again: %v", err)
	}
	var n int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM information_schema.tables
		WHERE table_schema='public' AND table_name IN ('orgs','users','memberships','repositories','scans','findings')`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 6 {
		t.Fatalf("want 6 tables, got %d", n)
	}
}

func TestEnsureOrgIsIdempotent(t *testing.T) {
	s, _ := newTestStore(t)
	a := mustOrg(t, s, "acme")
	b := mustOrg(t, s, "acme")
	if a != b {
		t.Fatalf("EnsureOrg returned different IDs: %s %s", a, b)
	}
}

func TestRepositoryCRUD(t *testing.T) {
	s, _ := newTestStore(t)
	ctx := context.Background()
	org := mustOrg(t, s, "acme")

	created := mustRepo(t, s, org, "acme/api")
	if created.ID == uuid.Nil || created.CreatedAt.IsZero() {
		t.Fatalf("missing generated fields: %+v", created)
	}

	got, err := s.GetRepository(ctx, org, created.ID)
	if err != nil || got.FullName != "acme/api" {
		t.Fatalf("get: %+v %v", got, err)
	}

	if _, err := s.CreateRepository(ctx, org, repos.CreateInput{FullName: "acme/api", URL: "https://x", DefaultBranch: "main"}); !errors.Is(err, apperr.ErrConflict) {
		t.Fatalf("duplicate: want ErrConflict, got %v", err)
	}

	if err := s.DeleteRepository(ctx, org, created.ID); err != nil {
		t.Fatalf("delete: %v", err)
	}
	if _, err := s.GetRepository(ctx, org, created.ID); !errors.Is(err, apperr.ErrNotFound) {
		t.Fatalf("after delete: want ErrNotFound, got %v", err)
	}
	if err := s.DeleteRepository(ctx, org, created.ID); !errors.Is(err, apperr.ErrNotFound) {
		t.Fatalf("delete twice: want ErrNotFound, got %v", err)
	}
}

func TestTenantIsolation(t *testing.T) {
	s, _ := newTestStore(t)
	ctx := context.Background()
	acme, evil := mustOrg(t, s, "acme"), mustOrg(t, s, "evil")
	r := mustRepo(t, s, acme, "acme/secret")

	if _, err := s.GetRepository(ctx, evil, r.ID); !errors.Is(err, apperr.ErrNotFound) {
		t.Fatalf("other org can read repo: %v", err)
	}
	if err := s.DeleteRepository(ctx, evil, r.ID); !errors.Is(err, apperr.ErrNotFound) {
		t.Fatalf("other org can delete repo: %v", err)
	}
	list, err := s.ListRepositories(ctx, evil, nil, 10)
	if err != nil || len(list) != 0 {
		t.Fatalf("other org sees repos: %v %v", list, err)
	}
}

func TestListPaginatesWithoutGapsOrDuplicates(t *testing.T) {
	s, _ := newTestStore(t)
	ctx := context.Background()
	org := mustOrg(t, s, "acme")
	svc := repos.NewService(s)

	const total = 120
	for i := 0; i < total; i++ {
		mustRepo(t, s, org, fmt.Sprintf("acme/r%03d", i))
	}

	seen := map[uuid.UUID]bool{}
	cursor := ""
	for pages := 0; ; pages++ {
		if pages > 10 {
			t.Fatal("pagination did not terminate")
		}
		p, err := svc.List(ctx, org, cursor, 50)
		if err != nil {
			t.Fatal(err)
		}
		for _, r := range p.Items {
			if seen[r.ID] {
				t.Fatalf("duplicate %s", r.FullName)
			}
			seen[r.ID] = true
		}
		if p.NextCursor == "" {
			break
		}
		cursor = p.NextCursor
	}
	if len(seen) != total {
		t.Fatalf("saw %d of %d repos", len(seen), total)
	}
}

func TestCreateScanIdempotency(t *testing.T) {
	s, _ := newTestStore(t)
	ctx := context.Background()
	org := mustOrg(t, s, "acme")
	r := mustRepo(t, s, org, "acme/api")

	in := scans.NewScan{RepositoryID: r.ID, CommitSHA: "abc1234", Trigger: "manual", IdempotencyKey: "key-1"}
	first, created, err := s.CreateScan(ctx, org, in)
	if err != nil || !created {
		t.Fatalf("first: created=%v err=%v", created, err)
	}
	second, created, err := s.CreateScan(ctx, org, in)
	if err != nil || created || second.ID != first.ID {
		t.Fatalf("retry: created=%v id=%s want %s err=%v", created, second.ID, first.ID, err)
	}

	// Without a key, every call creates a row.
	in.IdempotencyKey = ""
	a, _, _ := s.CreateScan(ctx, org, in)
	b, _, _ := s.CreateScan(ctx, org, in)
	if a.ID == b.ID {
		t.Fatal("scans without key should be distinct")
	}

	list, err := s.ListScans(ctx, org, r.ID, nil, 10)
	if err != nil || len(list) != 3 {
		t.Fatalf("want 3 scans, got %d (%v)", len(list), err)
	}
}

func TestCreateScanUnknownRepository(t *testing.T) {
	s, _ := newTestStore(t)
	org := mustOrg(t, s, "acme")
	_, _, err := s.CreateScan(context.Background(), org, scans.NewScan{
		RepositoryID: uuid.New(), CommitSHA: "abc1234", Trigger: "manual",
	})
	if !errors.Is(err, apperr.ErrNotFound) {
		t.Fatalf("want ErrNotFound from FK violation, got %v", err)
	}
}

func TestInTxRollsBackAsAUnit(t *testing.T) {
	s, pool := newTestStore(t)
	ctx := context.Background()
	org := mustOrg(t, s, "acme")

	err := s.InTx(ctx, func(q *db.Queries) error {
		r, err := q.CreateRepository(ctx, db.CreateRepositoryParams{
			OrgID: org, FullName: "acme/tx", Url: "https://x", DefaultBranch: "main",
		})
		if err != nil {
			return err
		}
		// Invalid commit_sha violates a CHECK constraint, so the whole tx must roll back.
		_, err = q.CreateScan(ctx, db.CreateScanParams{
			OrgID: org, RepositoryID: r.ID, CommitSha: "NOT-HEX", Trigger: "manual",
		})
		return err
	})
	if err == nil {
		t.Fatal("expected the second insert to fail")
	}

	var n int
	if err := pool.QueryRow(ctx, "SELECT count(*) FROM repositories").Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 0 {
		t.Fatalf("first insert survived rollback: %d rows", n)
	}
}

func TestCtxCancelsSlowQuery(t *testing.T) {
	_, pool := newTestStore(t)
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()

	start := time.Now()
	_, err := pool.Exec(ctx, "SELECT pg_sleep(5)")
	if err == nil {
		t.Fatal("expected timeout")
	}
	if !errors.Is(err, context.DeadlineExceeded) && ctx.Err() == nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if d := time.Since(start); d > time.Second {
		t.Fatalf("query was not cancelled promptly: %s", d)
	}
}
