// Package memstore is an in-memory fake of the Postgres store for tests.
// It mirrors the real store's behaviour (tenant scoping, uniqueness,
// ordering, idempotency) so service and handler tests need no database.
package memstore

import (
	"context"
	"sort"
	"sync"
	"time"

	"github.com/google/uuid"

	"github.com/Monster-yk/cerberus/internal/apperr"
	"github.com/Monster-yk/cerberus/internal/page"
	"github.com/Monster-yk/cerberus/internal/repos"
	"github.com/Monster-yk/cerberus/internal/scans"
)

// Store is safe for concurrent use.
type Store struct {
	mu    sync.Mutex
	now   func() time.Time
	repos map[uuid.UUID]repos.Repository
	scans map[uuid.UUID]scans.Scan
}

var (
	_ repos.Store = (*Store)(nil)
	_ scans.Store = (*Store)(nil)
)

// New returns an empty store. Each insert gets a strictly increasing timestamp
// so ordering is deterministic.
func New() *Store {
	t := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	return &Store{
		now: func() time.Time {
			t = t.Add(time.Millisecond)
			return t
		},
		repos: map[uuid.UUID]repos.Repository{},
		scans: map[uuid.UUID]scans.Scan{},
	}
}

// CreateRepository implements repos.Store.
func (s *Store) CreateRepository(_ context.Context, orgID uuid.UUID, in repos.CreateInput) (repos.Repository, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, r := range s.repos {
		if r.OrgID == orgID && r.FullName == in.FullName {
			return repos.Repository{}, apperr.ErrConflict
		}
	}
	now := s.now()
	r := repos.Repository{
		ID: uuid.New(), OrgID: orgID, FullName: in.FullName, URL: in.URL,
		DefaultBranch: in.DefaultBranch, FailOn: "high", CreatedAt: now, UpdatedAt: now,
	}
	s.repos[r.ID] = r
	return r, nil
}

// GetRepository implements repos.Store.
func (s *Store) GetRepository(_ context.Context, orgID, id uuid.UUID) (repos.Repository, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r, ok := s.repos[id]
	if !ok || r.OrgID != orgID {
		return repos.Repository{}, apperr.ErrNotFound
	}
	return r, nil
}

// RepositoryExists matches store.Store.RepositoryExists.
func (s *Store) RepositoryExists(ctx context.Context, orgID, id uuid.UUID) error {
	_, err := s.GetRepository(ctx, orgID, id)
	return err
}

// ListRepositories implements repos.Store.
func (s *Store) ListRepositories(_ context.Context, orgID uuid.UUID, after *page.Cursor, limit int) ([]repos.Repository, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []repos.Repository
	for _, r := range s.repos {
		if r.OrgID == orgID && before(r.CreatedAt, r.ID, after) {
			out = append(out, r)
		}
	}
	sort.Slice(out, func(i, j int) bool { return newer(out[i].CreatedAt, out[i].ID, out[j].CreatedAt, out[j].ID) })
	return truncate(out, limit), nil
}

// SetFailOn implements repos.Store.
func (s *Store) SetFailOn(_ context.Context, orgID, id uuid.UUID, failOn string) (repos.Repository, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r, ok := s.repos[id]
	if !ok || r.OrgID != orgID {
		return repos.Repository{}, apperr.ErrNotFound
	}
	r.FailOn, r.UpdatedAt = failOn, s.now()
	s.repos[id] = r
	return r, nil
}

// DeleteRepository implements repos.Store, cascading to scans like the real schema.
func (s *Store) DeleteRepository(_ context.Context, orgID, id uuid.UUID) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	r, ok := s.repos[id]
	if !ok || r.OrgID != orgID {
		return apperr.ErrNotFound
	}
	delete(s.repos, id)
	for sid, sc := range s.scans {
		if sc.RepositoryID == id {
			delete(s.scans, sid)
		}
	}
	return nil
}

// CreateScan implements scans.Store.
func (s *Store) CreateScan(_ context.Context, orgID uuid.UUID, in scans.NewScan) (scans.Scan, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if r, ok := s.repos[in.RepositoryID]; !ok || r.OrgID != orgID {
		return scans.Scan{}, false, apperr.ErrNotFound
	}
	if in.IdempotencyKey != "" {
		for _, sc := range s.scans {
			if sc.OrgID == orgID && sc.IdempotencyKey == in.IdempotencyKey {
				return sc, false, nil
			}
		}
	}
	now := s.now()
	sc := scans.Scan{
		ID: uuid.New(), OrgID: orgID, RepositoryID: in.RepositoryID, CommitSHA: in.CommitSHA,
		Status: scans.StatusQueued, Trigger: in.Trigger, IdempotencyKey: in.IdempotencyKey,
		CreatedAt: now, UpdatedAt: now,
	}
	s.scans[sc.ID] = sc
	return sc, true, nil
}

// GetScan implements scans.Store.
func (s *Store) GetScan(_ context.Context, orgID, id uuid.UUID) (scans.Scan, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	sc, ok := s.scans[id]
	if !ok || sc.OrgID != orgID {
		return scans.Scan{}, apperr.ErrNotFound
	}
	return sc, nil
}

// ListScans implements scans.Store.
func (s *Store) ListScans(_ context.Context, orgID, repoID uuid.UUID, after *page.Cursor, limit int) ([]scans.Scan, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []scans.Scan
	for _, sc := range s.scans {
		if sc.OrgID == orgID && sc.RepositoryID == repoID && before(sc.CreatedAt, sc.ID, after) {
			out = append(out, sc)
		}
	}
	sort.Slice(out, func(i, j int) bool { return newer(out[i].CreatedAt, out[i].ID, out[j].CreatedAt, out[j].ID) })
	return truncate(out, limit), nil
}

// newer orders by (created_at DESC, id DESC), matching the SQL.
func newer(ta time.Time, ia uuid.UUID, tb time.Time, ib uuid.UUID) bool {
	if !ta.Equal(tb) {
		return ta.After(tb)
	}
	return ia.String() > ib.String()
}

func before(t time.Time, id uuid.UUID, after *page.Cursor) bool {
	return after == nil || newer(after.CreatedAt, after.ID, t, id)
}

func truncate[T any](s []T, limit int) []T {
	if limit > 0 && len(s) > limit {
		return s[:limit]
	}
	return s
}
