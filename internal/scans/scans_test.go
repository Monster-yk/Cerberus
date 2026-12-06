package scans_test

import (
	"context"
	"errors"
	"sync"
	"testing"

	"github.com/google/uuid"

	"github.com/Monster-yk/cerberus/internal/apperr"
	"github.com/Monster-yk/cerberus/internal/repos"
	"github.com/Monster-yk/cerberus/internal/scans"
	"github.com/Monster-yk/cerberus/internal/store/memstore"
)

func setup(t *testing.T) (*scans.Service, uuid.UUID, uuid.UUID) {
	t.Helper()
	st := memstore.New()
	org := uuid.New()
	r, err := repos.NewService(st).Create(context.Background(), org, repos.CreateInput{URL: "https://github.com/acme/api"})
	if err != nil {
		t.Fatal(err)
	}
	return scans.NewService(st, st.RepositoryExists), org, r.ID
}

func TestCreateValidates(t *testing.T) {
	svc, org, repo := setup(t)
	cases := []struct {
		sha, trigger, field string
	}{
		{"xyz", "", "commit_sha"},
		{"abc12", "", "commit_sha"},
		{"abc1234", "cron", "trigger"},
	}
	for _, c := range cases {
		_, _, err := svc.Create(context.Background(), org, scans.NewScan{RepositoryID: repo, CommitSHA: c.sha, Trigger: c.trigger})
		var inv *apperr.InvalidError
		if !errors.As(err, &inv) || inv.Field != c.field {
			t.Errorf("%+v: want invalid %s, got %v", c, c.field, err)
		}
	}
}

func TestCreateNormalisesSHA(t *testing.T) {
	svc, org, repo := setup(t)
	s, created, err := svc.Create(context.Background(), org, scans.NewScan{RepositoryID: repo, CommitSHA: " ABC1234 "})
	if err != nil || !created || s.CommitSHA != "abc1234" || s.Trigger != scans.TriggerManual || s.Status != scans.StatusQueued {
		t.Fatalf("got %+v created=%v err=%v", s, created, err)
	}
}

func TestCreateOtherOrgsRepoIsNotFound(t *testing.T) {
	svc, _, repo := setup(t)
	_, _, err := svc.Create(context.Background(), uuid.New(), scans.NewScan{RepositoryID: repo, CommitSHA: "abc1234"})
	if !errors.Is(err, apperr.ErrNotFound) {
		t.Fatalf("want not found, got %v", err)
	}
}

func TestIdempotencyUnderConcurrency(t *testing.T) {
	svc, org, repo := setup(t)
	in := scans.NewScan{RepositoryID: repo, CommitSHA: "abc1234", IdempotencyKey: "retry-me"}

	var wg sync.WaitGroup
	ids := make(chan uuid.UUID, 20)
	createdCount := make(chan bool, 20)
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			s, created, err := svc.Create(context.Background(), org, in)
			if err != nil {
				t.Error(err)
				return
			}
			ids <- s.ID
			createdCount <- created
		}()
	}
	wg.Wait()
	close(ids)
	close(createdCount)

	unique := map[uuid.UUID]bool{}
	for id := range ids {
		unique[id] = true
	}
	n := 0
	for c := range createdCount {
		if c {
			n++
		}
	}
	if len(unique) != 1 || n != 1 {
		t.Fatalf("want 1 scan created once, got %d ids, %d creations", len(unique), n)
	}
}

func TestIdempotencyKeyReuseWithDifferentBodyConflicts(t *testing.T) {
	svc, org, repo := setup(t)
	ctx := context.Background()
	if _, _, err := svc.Create(ctx, org, scans.NewScan{RepositoryID: repo, CommitSHA: "abc1234", IdempotencyKey: "k"}); err != nil {
		t.Fatal(err)
	}
	_, _, err := svc.Create(ctx, org, scans.NewScan{RepositoryID: repo, CommitSHA: "def5678", IdempotencyKey: "k"})
	if !errors.Is(err, apperr.ErrConflict) {
		t.Fatalf("want conflict, got %v", err)
	}
}

func TestListRequiresRepoInOrg(t *testing.T) {
	svc, _, repo := setup(t)
	if _, err := svc.List(context.Background(), uuid.New(), repo, "", 10); !errors.Is(err, apperr.ErrNotFound) {
		t.Fatalf("want not found, got %v", err)
	}
}
