// Package scans holds the business rules for scans of a repository.
package scans

import (
	"context"
	"regexp"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/Monster-yk/cerberus/internal/apperr"
	"github.com/Monster-yk/cerberus/internal/page"
)

// Status values a scan moves through.
const (
	StatusQueued    = "queued"
	StatusRunning   = "running"
	StatusSucceeded = "succeeded"
	StatusFailed    = "failed"
	StatusCancelled = "cancelled"
)

// Trigger values describing why a scan was started.
const (
	TriggerManual      = "manual"
	TriggerPullRequest = "pull_request"
	TriggerPush        = "push"
	TriggerSchedule    = "schedule"
)

var shaRe = regexp.MustCompile(`^[0-9a-f]{7,64}$`)

// Scan is one run of the scanners against one commit.
type Scan struct {
	ID             uuid.UUID
	OrgID          uuid.UUID
	RepositoryID   uuid.UUID
	CommitSHA      string
	Status         string
	Trigger        string
	IdempotencyKey string
	StartedAt      *time.Time
	FinishedAt     *time.Time
	CreatedAt      time.Time
	UpdatedAt      time.Time
}

// NewScan is the data needed to insert a scan.
type NewScan struct {
	RepositoryID   uuid.UUID
	CommitSHA      string
	Trigger        string
	IdempotencyKey string // "" means no idempotency protection
}

// Store is the persistence the scan service needs.
type Store interface {
	// CreateScan inserts a scan. If IdempotencyKey is set and already used in the
	// org, it returns the existing scan and created=false.
	CreateScan(ctx context.Context, orgID uuid.UUID, in NewScan) (s Scan, created bool, err error)
	GetScan(ctx context.Context, orgID, id uuid.UUID) (Scan, error)
	ListScans(ctx context.Context, orgID, repoID uuid.UUID, after *page.Cursor, limit int) ([]Scan, error)
}

// RepoExistsFunc reports whether a repository exists; it returns apperr.ErrNotFound if not.
type RepoExistsFunc func(ctx context.Context, orgID, repoID uuid.UUID) error

// Service applies scan rules on top of a Store.
type Service struct {
	store      Store
	repoExists RepoExistsFunc
	// Quota, when set, is checked before a scan is created (scans per day).
	Quota func(ctx context.Context, orgID uuid.UUID) error
}

// NewService builds a Service. repoExists guards against scanning another org's repository.
func NewService(s Store, repoExists RepoExistsFunc) *Service {
	return &Service{store: s, repoExists: repoExists}
}

// Create queues a scan. With an idempotency key, retries return the original
// scan (created=false) instead of creating duplicates.
func (s *Service) Create(ctx context.Context, orgID uuid.UUID, in NewScan) (Scan, bool, error) {
	in.CommitSHA = strings.ToLower(strings.TrimSpace(in.CommitSHA))
	if !shaRe.MatchString(in.CommitSHA) {
		return Scan{}, false, apperr.Invalid("commit_sha", "must be 7-64 hex characters")
	}
	if in.Trigger == "" {
		in.Trigger = TriggerManual
	}
	switch in.Trigger {
	case TriggerManual, TriggerPullRequest, TriggerPush, TriggerSchedule:
	default:
		return Scan{}, false, apperr.Invalid("trigger", "unknown trigger")
	}
	if len(in.IdempotencyKey) > 255 {
		return Scan{}, false, apperr.Invalid("Idempotency-Key", "must be at most 255 characters")
	}

	if err := s.repoExists(ctx, orgID, in.RepositoryID); err != nil {
		return Scan{}, false, err
	}
	if s.Quota != nil {
		if err := s.Quota(ctx, orgID); err != nil {
			return Scan{}, false, err
		}
	}

	scan, created, err := s.store.CreateScan(ctx, orgID, in)
	if err != nil {
		return Scan{}, false, err
	}
	// Same key, different request: refuse rather than silently return the wrong scan.
	if !created && (scan.RepositoryID != in.RepositoryID || scan.CommitSHA != in.CommitSHA) {
		return Scan{}, false, apperr.ErrConflict
	}
	return scan, created, nil
}

// Get returns one scan of the org.
func (s *Service) Get(ctx context.Context, orgID, id uuid.UUID) (Scan, error) {
	return s.store.GetScan(ctx, orgID, id)
}

// List returns one page of a repository's scans, newest first.
func (s *Service) List(ctx context.Context, orgID, repoID uuid.UUID, cursor string, limit int) (page.Page[Scan], error) {
	after, err := page.Decode(cursor)
	if err != nil {
		return page.Page[Scan]{}, apperr.Invalid("cursor", "malformed")
	}
	if err := s.repoExists(ctx, orgID, repoID); err != nil {
		return page.Page[Scan]{}, err
	}
	limit = page.ClampLimit(limit)
	rows, err := s.store.ListScans(ctx, orgID, repoID, after, limit+1)
	if err != nil {
		return page.Page[Scan]{}, err
	}
	return page.Build(rows, limit, func(s Scan) page.Cursor {
		return page.Cursor{CreatedAt: s.CreatedAt, ID: s.ID}
	}), nil
}
