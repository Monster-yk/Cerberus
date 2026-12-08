package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/Monster-yk/cerberus/internal/finding"
	"github.com/Monster-yk/cerberus/internal/queue"
	"github.com/Monster-yk/cerberus/internal/scans"
	"github.com/Monster-yk/cerberus/internal/store/db"
)

// Pipeline errors a worker reacts to.
var (
	ErrJobDone       = errors.New("job already finished")
	ErrScanCancelled = errors.New("scan cancelled")
	ErrOrgBusy       = errors.New("org is at its running-job limit")
)

// ScheduleResult reports what ScheduleScan did.
type ScheduleResult struct {
	ScanID     uuid.UUID
	Duplicate  bool        // the request was already scheduled
	Superseded []uuid.UUID // older scans of the same PR that were cancelled
	Jobs       int
}

// ScheduleScan turns a ScanRequested into a running scan with one job per
// scanner, all in one transaction with the outbox messages that announce it.
// Redelivery of the same request is a no-op (idempotent consumer).
func (s *Store) ScheduleScan(ctx context.Context, req queue.ScanRequested, scanners []string, jobTimeout time.Duration) (ScheduleResult, error) {
	var res ScheduleResult
	err := s.InTx(ctx, func(q *db.Queries) error {
		var pr *int32
		if req.PRNumber > 0 {
			n := int32(req.PRNumber) //nolint:gosec // PR numbers fit in int32
			pr = &n
		}
		key := "req:" + req.RequestID
		scan, err := q.CreatePipelineScan(ctx, db.CreatePipelineScanParams{
			OrgID: req.OrgID, RepositoryID: req.RepositoryID, CommitSha: req.CommitSHA,
			Trigger: req.Trigger, IdempotencyKey: &key, PrNumber: pr,
			HeadRef: req.HeadRef, BaseRef: req.BaseRef, BaseSha: req.BaseSHA,
		})
		if errors.Is(err, pgx.ErrNoRows) {
			existing, err := q.GetScanByIdempotencyKey(ctx, db.GetScanByIdempotencyKeyParams{OrgID: req.OrgID, IdempotencyKey: &key})
			if err != nil {
				return err
			}
			res = ScheduleResult{ScanID: existing.ID, Duplicate: true}
			return nil
		}
		if err != nil {
			return err
		}
		res.ScanID = scan.ID

		// A new push to a PR makes older scans of it pointless.
		if pr != nil {
			old, err := q.SupersededScans(ctx, db.SupersededScansParams{RepositoryID: req.RepositoryID, PrNumber: pr, ID: scan.ID})
			if err != nil {
				return err
			}
			for _, id := range old {
				if err := cancelScan(ctx, q, id, "superseded by a newer push"); err != nil {
					return err
				}
				res.Superseded = append(res.Superseded, id)
			}
		}

		if err := q.SetScanStatus(ctx, db.SetScanStatusParams{ID: scan.ID, Status: scans.StatusRunning}); err != nil {
			return err
		}
		if err := enqueue(ctx, q, queue.SubjectScanStarted, "started-"+scan.ID.String(), queue.ScanEvent{
			Version: queue.Version, ScanID: scan.ID, OrgID: req.OrgID, Status: scans.StatusRunning,
		}); err != nil {
			return err
		}

		// Default-branch baselines jump the queue: PR scans compare against them.
		subject := queue.SubjectJobsLow
		if pr == nil {
			subject = queue.SubjectJobsHigh
		}
		deadline := time.Now().Add(jobTimeout).UTC()
		for _, name := range scanners {
			job, err := q.CreateScanJob(ctx, db.CreateScanJobParams{OrgID: req.OrgID, ScanID: scan.ID, Scanner: name})
			if err != nil {
				return err
			}
			if err := enqueue(ctx, q, subject, "job-"+job.ID.String(), queue.ScanJob{
				Version: queue.Version, JobID: job.ID, ScanID: scan.ID, OrgID: req.OrgID,
				RepositoryID: req.RepositoryID, InstallationID: req.InstallationID, Repo: req.Repo,
				CommitSHA: req.CommitSHA, Scanner: name, Deadline: deadline,
			}); err != nil {
				return err
			}
			res.Jobs++
		}
		if len(scanners) == 0 {
			return finishScan(ctx, q, scan.ID, req.OrgID, scans.StatusSucceeded, "no scanners enabled")
		}
		return nil
	})
	return res, mapErr(err)
}

func cancelScan(ctx context.Context, q *db.Queries, scanID uuid.UUID, reason string) error {
	sc, err := q.LockScan(ctx, scanID)
	if err != nil {
		return err
	}
	if scans.IsTerminal(sc.Status) {
		return nil
	}
	if err := q.CancelScanJobs(ctx, scanID); err != nil {
		return err
	}
	return finishScan(ctx, q, scanID, sc.OrgID, scans.StatusCancelled, reason)
}

func finishScan(ctx context.Context, q *db.Queries, scanID, orgID uuid.UUID, status, reason string) error {
	if err := q.SetScanStatus(ctx, db.SetScanStatusParams{ID: scanID, Status: status, Error: reason}); err != nil {
		return err
	}
	return enqueue(ctx, q, queue.SubjectScanCompleted, "done-"+scanID.String(), queue.ScanEvent{
		Version: queue.Version, ScanID: scanID, OrgID: orgID, Status: status,
	})
}

// ClaimJob marks a job running. It enforces the per-org running-job limit
// exactly by taking a transaction-scoped advisory lock on the org first.
func (s *Store) ClaimJob(ctx context.Context, jobID, orgID uuid.UUID, limit int) error {
	err := s.InTx(ctx, func(q *db.Queries) error {
		if err := q.LockOrgJobs(ctx, orgID); err != nil {
			return err
		}
		job, err := q.GetScanJob(ctx, jobID)
		if err != nil {
			return err
		}
		if scans.IsTerminal(job.Status) {
			if job.Status == scans.StatusCancelled {
				return ErrScanCancelled
			}
			return ErrJobDone
		}
		scan, err := q.GetScanByID(ctx, job.ScanID)
		if err != nil {
			return err
		}
		if scan.Status == scans.StatusCancelled {
			return ErrScanCancelled
		}
		if job.Status == scans.StatusQueued {
			running, err := q.CountRunningJobs(ctx, orgID)
			if err != nil {
				return err
			}
			if running >= int64(limit) {
				return ErrOrgBusy
			}
		}
		_, err = q.ClaimScanJob(ctx, jobID)
		return err
	})
	if errors.Is(err, ErrJobDone) || errors.Is(err, ErrScanCancelled) || errors.Is(err, ErrOrgBusy) {
		return err
	}
	return mapErr(err)
}

// RequeueJob returns a running job to the queue after a transient failure.
func (s *Store) RequeueJob(ctx context.Context, jobID uuid.UUID, reason string) error {
	return mapErr(s.q.RequeueScanJob(ctx, db.RequeueScanJobParams{ID: jobID, Error: reason}))
}

// IsScanCancelled lets a running job stop early when its scan was superseded.
func (s *Store) IsScanCancelled(ctx context.Context, scanID uuid.UUID) (bool, error) {
	sc, err := s.q.GetScanByID(ctx, scanID)
	if err != nil {
		return false, mapErr(err)
	}
	return sc.Status == scans.StatusCancelled, nil
}

// CompleteJob stores a job's findings (replacing any from an earlier attempt)
// and its final status. When it is the scan's last job, the scan is finished
// and ScanCompleted is queued, all atomically. jobErr != nil marks it failed.
func (s *Store) CompleteJob(ctx context.Context, job queue.ScanJob, fs []finding.Finding, jobErr error) (scanDone bool, err error) {
	err = s.InTx(ctx, func(q *db.Queries) error {
		current, err := q.GetScanJob(ctx, job.JobID)
		if err != nil {
			return err
		}
		if scans.IsTerminal(current.Status) {
			return nil // already completed by an earlier delivery
		}
		if err := q.DeleteJobFindings(ctx, &job.JobID); err != nil {
			return err
		}

		status, msg := scans.StatusSucceeded, ""
		if jobErr != nil {
			status, msg = scans.StatusFailed, truncateErr(jobErr)
		} else if len(fs) > 0 {
			rows := make([]db.InsertFindingsParams, 0, len(fs))
			for _, f := range fs {
				rows = append(rows, db.InsertFindingsParams{
					OrgID: job.OrgID, ScanID: job.ScanID, RepositoryID: job.RepositoryID, JobID: &job.JobID,
					Scanner: f.Scanner, RuleID: f.RuleID, Severity: f.Severity, Title: f.Title,
					FilePath: f.File, Line: int32(f.StartLine), EndLine: int32(f.EndLine), //nolint:gosec // line numbers fit
					Snippet: f.Snippet, Message: f.Message, Remediation: f.Remediation,
					Cwe: f.CWE, Fingerprint: f.Fingerprint, Trace: traceJSON(f.Trace),
				})
			}
			if _, err := q.InsertFindings(ctx, rows); err != nil {
				return fmt.Errorf("insert findings: %w", err)
			}
		}
		if err := q.FinishScanJob(ctx, db.FinishScanJobParams{ID: job.JobID, Status: status, Error: msg}); err != nil {
			return err
		}

		counts, err := q.ScanJobCounts(ctx, job.ScanID)
		if err != nil {
			return err
		}
		if counts.Pending > 0 {
			return nil
		}
		sc, err := q.LockScan(ctx, job.ScanID)
		if err != nil {
			return err
		}
		if scans.IsTerminal(sc.Status) {
			return nil
		}
		final, reason := scans.StatusSucceeded, ""
		if counts.Failed > 0 {
			final, reason = scans.StatusFailed, fmt.Sprintf("%d of %d scanner jobs failed", counts.Failed, counts.Total)
		}
		scanDone = true
		return finishScan(ctx, q, job.ScanID, job.OrgID, final, reason)
	})
	return scanDone, mapErr(err)
}

func truncateErr(err error) string {
	s := err.Error()
	if len(s) > 1000 {
		s = s[:1000]
	}
	return s
}

// ScanReport is everything the notifier needs about a scan.
type ScanReport struct {
	Scan           db.Scan
	RepoFullName   string
	InstallationID int64
	FailOn         string
	RepoTags       []string
}

// GetScanReport loads a scan with its repository settings.
func (s *Store) GetScanReport(ctx context.Context, scanID uuid.UUID) (ScanReport, error) {
	sc, err := s.q.GetScanByID(ctx, scanID)
	if err != nil {
		return ScanReport{}, mapErr(err)
	}
	repo, err := s.q.GetRepositoryByID(ctx, sc.RepositoryID)
	if err != nil {
		return ScanReport{}, mapErr(err)
	}
	r := ScanReport{Scan: sc, RepoFullName: repo.FullName, FailOn: repo.FailOn, RepoTags: repo.Tags}
	if repo.InstallationID != nil {
		r.InstallationID = *repo.InstallationID
	}
	return r, nil
}

// SetCheckRun remembers the GitHub check run created for a scan.
func (s *Store) SetCheckRun(ctx context.Context, scanID uuid.UUID, checkRunID int64) error {
	return mapErr(s.q.SetScanCheckRun(ctx, db.SetScanCheckRunParams{ID: scanID, CheckRunID: &checkRunID}))
}

// ApplyBaseline marks findings that also exist in the repository's latest
// successful default-branch scan as not new. ok=false means no baseline yet.
func (s *Store) ApplyBaseline(ctx context.Context, scanID, repoID uuid.UUID) (ok bool, err error) {
	base, err := s.q.LatestBaselineScan(ctx, repoID)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, mapErr(err)
	}
	if base.ID == scanID {
		return true, nil
	}
	return true, mapErr(s.q.MarkFindingsBaseline(ctx, db.MarkFindingsBaselineParams{ScanID: scanID, BaselineScanID: base.ID}))
}

// MarkChangedLines flags findings that sit on lines the PR touched.
func (s *Store) MarkChangedLines(ctx context.Context, ids []uuid.UUID) error {
	if len(ids) == 0 {
		return nil
	}
	return mapErr(s.q.SetFindingChangedLine(ctx, ids))
}

// ListScanFindings returns a scan's findings, most severe first.
func (s *Store) ListScanFindings(ctx context.Context, scanID uuid.UUID) ([]db.Finding, error) {
	rows, err := s.q.ListScanFindings(ctx, scanID)
	return rows, mapErr(err)
}

// JobRef rebuilds the queue message for a job so findings submitted out of
// band (over gRPC) can be stored with CompleteJob.
func (s *Store) JobRef(ctx context.Context, jobID uuid.UUID) (queue.ScanJob, error) {
	job, err := s.q.GetScanJob(ctx, jobID)
	if err != nil {
		return queue.ScanJob{}, mapErr(err)
	}
	sc, err := s.q.GetScan(ctx, db.GetScanParams{OrgID: job.OrgID, ID: job.ScanID})
	if err != nil {
		return queue.ScanJob{}, mapErr(err)
	}
	return queue.ScanJob{
		Version: queue.Version, JobID: job.ID, ScanID: job.ScanID, OrgID: job.OrgID,
		RepositoryID: sc.RepositoryID, Scanner: job.Scanner,
	}, nil
}

// BaselineScanID returns the latest successful default-branch scan of a
// repository, other than scanID (ok=false if there is none).
func (s *Store) BaselineScanID(ctx context.Context, scanID, repoID uuid.UUID) (uuid.UUID, bool, error) {
	base, err := s.q.LatestBaselineScan(ctx, repoID)
	if errors.Is(err, pgx.ErrNoRows) || (err == nil && base.ID == scanID) {
		return uuid.Nil, false, nil
	}
	if err != nil {
		return uuid.Nil, false, mapErr(err)
	}
	return base.ID, true, nil
}

// maxTraceSteps matches the findings_trace_check constraint.
const maxTraceSteps = 32

// traceJSON encodes a data-flow trace for the jsonb column; nil stays NULL.
func traceJSON(tr []finding.TraceStep) []byte {
	if len(tr) == 0 {
		return nil
	}
	if len(tr) > maxTraceSteps {
		tr = append(tr[:2:2], tr[len(tr)-maxTraceSteps+2:]...)
	}
	b, err := json.Marshal(tr)
	if err != nil {
		return nil
	}
	return b
}
