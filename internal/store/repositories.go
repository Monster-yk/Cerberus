package store

import (
	"context"

	"github.com/google/uuid"

	"github.com/Monster-yk/cerberus/internal/apperr"
	"github.com/Monster-yk/cerberus/internal/page"
	"github.com/Monster-yk/cerberus/internal/repos"
	"github.com/Monster-yk/cerberus/internal/store/db"
)

var _ repos.Store = (*Store)(nil)

func toRepo(r db.Repository) repos.Repository {
	return repos.Repository{
		ID:            r.ID,
		OrgID:         r.OrgID,
		FullName:      r.FullName,
		URL:           r.Url,
		DefaultBranch: r.DefaultBranch,
		FailOn:        r.FailOn,
		CreatedAt:     r.CreatedAt,
		UpdatedAt:     r.UpdatedAt,
	}
}

// CreateRepository inserts a repository. A duplicate full_name in the org is apperr.ErrConflict.
func (s *Store) CreateRepository(ctx context.Context, orgID uuid.UUID, in repos.CreateInput) (repos.Repository, error) {
	r, err := s.q.CreateRepository(ctx, db.CreateRepositoryParams{
		OrgID:         orgID,
		FullName:      in.FullName,
		Url:           in.URL,
		DefaultBranch: in.DefaultBranch,
	})
	if err != nil {
		return repos.Repository{}, mapErr(err)
	}
	return toRepo(r), nil
}

// GetRepository fetches one repository scoped to the org.
func (s *Store) GetRepository(ctx context.Context, orgID, id uuid.UUID) (repos.Repository, error) {
	r, err := s.q.GetRepository(ctx, db.GetRepositoryParams{OrgID: orgID, ID: id})
	if err != nil {
		return repos.Repository{}, mapErr(err)
	}
	return toRepo(r), nil
}

// RepositoryExists reports apperr.ErrNotFound if the repository is not in the org.
func (s *Store) RepositoryExists(ctx context.Context, orgID, id uuid.UUID) error {
	_, err := s.GetRepository(ctx, orgID, id)
	return err
}

// ListRepositories returns up to limit repositories older than after.
func (s *Store) ListRepositories(ctx context.Context, orgID uuid.UUID, after *page.Cursor, limit int) ([]repos.Repository, error) {
	p := db.ListRepositoriesParams{OrgID: orgID, Lim: int32(limit)} //nolint:gosec // limit is clamped by the service
	if after != nil {
		p.CursorCreatedAt, p.CursorID = &after.CreatedAt, &after.ID
	}
	rows, err := s.q.ListRepositories(ctx, p)
	if err != nil {
		return nil, mapErr(err)
	}
	out := make([]repos.Repository, len(rows))
	for i, r := range rows {
		out[i] = toRepo(r)
	}
	return out, nil
}

// SetFailOn updates the repository's failure threshold.
func (s *Store) SetFailOn(ctx context.Context, orgID, id uuid.UUID, failOn string) (repos.Repository, error) {
	r, err := s.q.UpdateRepositoryFailOn(ctx, db.UpdateRepositoryFailOnParams{OrgID: orgID, ID: id, FailOn: failOn})
	if err != nil {
		return repos.Repository{}, mapErr(err)
	}
	return toRepo(r), nil
}

// DeleteRepository deletes one repository; apperr.ErrNotFound if nothing matched.
func (s *Store) DeleteRepository(ctx context.Context, orgID, id uuid.UUID) error {
	n, err := s.q.DeleteRepository(ctx, db.DeleteRepositoryParams{OrgID: orgID, ID: id})
	if err != nil {
		return mapErr(err)
	}
	if n == 0 {
		return apperr.ErrNotFound
	}
	return nil
}
