// Package scheduler turns ScanRequested messages into scans and scanner jobs.
package scheduler

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/google/uuid"

	"github.com/Monster-yk/cerberus/internal/queue"
	"github.com/Monster-yk/cerberus/internal/quota"
	"github.com/Monster-yk/cerberus/internal/retry"
	"github.com/Monster-yk/cerberus/internal/store"
)

// Store is the persistence the scheduler needs.
type Store interface {
	ScheduleScan(ctx context.Context, req queue.ScanRequested, scanners []string, jobTimeout time.Duration) (store.ScheduleResult, error)
}

// Scheduler handles ScanRequested.
type Scheduler struct {
	Store      Store
	Scanners   []string
	JobTimeout time.Duration
	Logger     *slog.Logger
	// Quota, when set, is checked before scheduling (scans per day). A
	// request over quota is dropped and logged; it is not retried.
	Quota func(ctx context.Context, orgID uuid.UUID) error
}

// Handle implements queue.Handler. Redelivery is safe: the request ID is the
// scan's idempotency key.
func (s *Scheduler) Handle(ctx context.Context, m queue.Msg) error {
	var req queue.ScanRequested
	if err := m.Decode(&req); err != nil {
		return retry.Permanent(fmt.Errorf("decode ScanRequested: %w", err))
	}
	if req.Version != queue.Version {
		return retry.Permanent(fmt.Errorf("unsupported ScanRequested version %d", req.Version))
	}
	if s.Quota != nil {
		if err := s.Quota(ctx, req.OrgID); err != nil {
			if errors.Is(err, quota.ErrExceeded) {
				s.Logger.Warn("scan dropped: org over quota", "org_id", req.OrgID, "repo", req.Repo, "err", err)
				return nil
			}
			return err
		}
	}
	res, err := s.Store.ScheduleScan(ctx, req, s.Scanners, s.JobTimeout)
	if err != nil {
		return err
	}
	s.Logger.Info("scan scheduled",
		"scan_id", res.ScanID, "repo", req.Repo, "commit", req.CommitSHA, "pr", req.PRNumber,
		"jobs", res.Jobs, "duplicate", res.Duplicate, "superseded", len(res.Superseded))
	return nil
}
