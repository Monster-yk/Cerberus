package store

import (
	"context"

	"github.com/google/uuid"

	"github.com/Monster-yk/cerberus/internal/store/db"
)

// EnsureOrg creates the org with this slug if needed and returns its ID.
// Until authentication exists (Phase 6) the API runs as one default org.
func (s *Store) EnsureOrg(ctx context.Context, slug, name string) (uuid.UUID, error) {
	o, err := s.q.EnsureOrg(ctx, db.EnsureOrgParams{Slug: slug, Name: name})
	if err != nil {
		return uuid.Nil, mapErr(err)
	}
	return o.ID, nil
}
