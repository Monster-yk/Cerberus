// Package repos holds the business rules for repositories Cerberus watches.
package repos

import (
	"context"
	"net/url"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/Monster-yk/cerberus/internal/apperr"
	"github.com/Monster-yk/cerberus/internal/page"
)

// Repository is a source repository registered with an org.
type Repository struct {
	ID            uuid.UUID
	OrgID         uuid.UUID
	FullName      string
	URL           string
	DefaultBranch string
	FailOn        string // lowest severity that fails the PR check, or "never"
	CreatedAt     time.Time
	UpdatedAt     time.Time
}

// CreateInput is what a caller supplies to register a repository.
type CreateInput struct {
	FullName      string
	URL           string
	DefaultBranch string
}

// Store is the persistence the service needs. It is defined here, where it is
// used, so tests can pass a fake and the store package depends on us, not the reverse.
type Store interface {
	CreateRepository(ctx context.Context, orgID uuid.UUID, in CreateInput) (Repository, error)
	GetRepository(ctx context.Context, orgID, id uuid.UUID) (Repository, error)
	ListRepositories(ctx context.Context, orgID uuid.UUID, after *page.Cursor, limit int) ([]Repository, error)
	DeleteRepository(ctx context.Context, orgID, id uuid.UUID) error
	SetFailOn(ctx context.Context, orgID, id uuid.UUID, failOn string) (Repository, error)
}

// Service applies validation and business rules on top of a Store.
type Service struct {
	store Store
	// Quota, when set, is checked before a repository is added (per-org
	// repository limit); it returns a quota.ErrExceeded error.
	Quota func(ctx context.Context, orgID uuid.UUID) error
}

// NewService builds a Service.
func NewService(s Store) *Service {
	return &Service{store: s}
}

// Create validates and normalises the input, then stores the repository.
func (s *Service) Create(ctx context.Context, orgID uuid.UUID, in CreateInput) (Repository, error) {
	in, err := normalise(in)
	if err != nil {
		return Repository{}, err
	}
	if s.Quota != nil {
		if err := s.Quota(ctx, orgID); err != nil {
			return Repository{}, err
		}
	}
	return s.store.CreateRepository(ctx, orgID, in)
}

// Get returns one repository of the org.
func (s *Service) Get(ctx context.Context, orgID, id uuid.UUID) (Repository, error) {
	return s.store.GetRepository(ctx, orgID, id)
}

// List returns one page of the org's repositories, newest first.
func (s *Service) List(ctx context.Context, orgID uuid.UUID, cursor string, limit int) (page.Page[Repository], error) {
	after, err := page.Decode(cursor)
	if err != nil {
		return page.Page[Repository]{}, apperr.Invalid("cursor", "malformed")
	}
	limit = page.ClampLimit(limit)

	rows, err := s.store.ListRepositories(ctx, orgID, after, limit+1)
	if err != nil {
		return page.Page[Repository]{}, err
	}
	return page.Build(rows, limit, func(r Repository) page.Cursor {
		return page.Cursor{CreatedAt: r.CreatedAt, ID: r.ID}
	}), nil
}

// Delete removes a repository and, through cascades, its scans and findings.
func (s *Service) Delete(ctx context.Context, orgID, id uuid.UUID) error {
	return s.store.DeleteRepository(ctx, orgID, id)
}

// SetFailOn changes the severity threshold that fails pull-request checks.
func (s *Service) SetFailOn(ctx context.Context, orgID, id uuid.UUID, failOn string) (Repository, error) {
	switch failOn {
	case "critical", "high", "medium", "low", "info", "never":
	default:
		return Repository{}, apperr.Invalid("fail_on", "must be one of critical, high, medium, low, info, never")
	}
	return s.store.SetFailOn(ctx, orgID, id, failOn)
}

func normalise(in CreateInput) (CreateInput, error) {
	in.FullName = strings.TrimSpace(in.FullName)
	in.URL = strings.TrimSpace(in.URL)
	in.DefaultBranch = strings.TrimSpace(in.DefaultBranch)

	u, err := url.Parse(in.URL)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
		return in, apperr.Invalid("url", "must be an http(s) URL")
	}
	if u.User != nil {
		// Credentials embedded in a URL would end up in the database and logs.
		return in, apperr.Invalid("url", "must not contain credentials")
	}

	if in.FullName == "" {
		in.FullName = strings.TrimSuffix(strings.Trim(u.Path, "/"), ".git")
	}
	if in.FullName == "" {
		return in, apperr.Invalid("name", "required")
	}
	if in.DefaultBranch == "" {
		in.DefaultBranch = "main"
	}
	return in, nil
}
