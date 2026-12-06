// Package scheduler turns ScanRequested messages into scans and scanner jobs.
package scheduler

import (
	"context"
	"fmt"
	"log/slog"
	"time"

	"github.com/Monster-yk/cerberus/internal/queue"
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
	res, err := s.Store.ScheduleScan(ctx, req, s.Scanners, s.JobTimeout)
	if err != nil {
		return err
	}
	s.Logger.Info("scan scheduled",
		"scan_id", res.ScanID, "repo", req.Repo, "commit", req.CommitSHA, "pr", req.PRNumber,
		"jobs", res.Jobs, "duplicate", res.Duplicate, "superseded", len(res.Superseded))
	return nil
}
