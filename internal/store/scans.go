package store

import (
	"context"
	"errors"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/Monster-yk/cerberus/internal/page"
	"github.com/Monster-yk/cerberus/internal/scans"
	"github.com/Monster-yk/cerberus/internal/store/db"
)

var _ scans.Store = (*Store)(nil)

func toScan(s db.Scan) scans.Scan {
	out := scans.Scan{
		ID:           s.ID,
		OrgID:        s.OrgID,
		RepositoryID: s.RepositoryID,
		CommitSHA:    s.CommitSha,
		Status:       s.Status,
		Trigger:      s.Trigger,
		StartedAt:    s.StartedAt,
		FinishedAt:   s.FinishedAt,
		CreatedAt:    s.CreatedAt,
		UpdatedAt:    s.UpdatedAt,
	}
	if s.IdempotencyKey != nil {
		out.IdempotencyKey = *s.IdempotencyKey
	}
	return out
}

// CreateScan inserts a scan, or returns the existing one for a reused idempotency key.
//
// INSERT ... ON CONFLICT DO NOTHING waits for any concurrent insert of the same
// key to commit, so the follow-up SELECT always finds the winner.
func (s *Store) CreateScan(ctx context.Context, orgID uuid.UUID, in scans.NewScan) (scans.Scan, bool, error) {
	var key *string
	if in.IdempotencyKey != "" {
		key = &in.IdempotencyKey
	}

	row, err := s.q.CreateScan(ctx, db.CreateScanParams{
		OrgID:          orgID,
		RepositoryID:   in.RepositoryID,
		CommitSha:      in.CommitSHA,
		Trigger:        in.Trigger,
		IdempotencyKey: key,
	})
	if err == nil {
		return toScan(row), true, nil
	}
	if !errors.Is(err, pgx.ErrNoRows) || key == nil {
		return scans.Scan{}, false, mapErr(err)
	}

	existing, err := s.q.GetScanByIdempotencyKey(ctx, db.GetScanByIdempotencyKeyParams{OrgID: orgID, IdempotencyKey: key})
	if err != nil {
		return scans.Scan{}, false, mapErr(err)
	}
	return toScan(existing), false, nil
}

// GetScan fetches one scan scoped to the org.
func (s *Store) GetScan(ctx context.Context, orgID, id uuid.UUID) (scans.Scan, error) {
	row, err := s.q.GetScan(ctx, db.GetScanParams{OrgID: orgID, ID: id})
	if err != nil {
		return scans.Scan{}, mapErr(err)
	}
	return toScan(row), nil
}

// ListScans returns up to limit scans of a repository older than after.
func (s *Store) ListScans(ctx context.Context, orgID, repoID uuid.UUID, after *page.Cursor, limit int) ([]scans.Scan, error) {
	p := db.ListScansByRepositoryParams{OrgID: orgID, RepositoryID: repoID, Lim: int32(limit)} //nolint:gosec // clamped by the service
	if after != nil {
		p.CursorCreatedAt, p.CursorID = &after.CreatedAt, &after.ID
	}
	rows, err := s.q.ListScansByRepository(ctx, p)
	if err != nil {
		return nil, mapErr(err)
	}
	out := make([]scans.Scan, len(rows))
	for i, r := range rows {
		out[i] = toScan(r)
	}
	return out, nil
}
