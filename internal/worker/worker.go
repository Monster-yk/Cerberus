// Package worker executes scanner jobs: claim, download, extract, scan, store.
package worker

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"time"

	"github.com/google/uuid"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/trace"

	"github.com/Monster-yk/cerberus/internal/archive"
	"github.com/Monster-yk/cerberus/internal/finding"
	"github.com/Monster-yk/cerberus/internal/github"
	"github.com/Monster-yk/cerberus/internal/queue"
	"github.com/Monster-yk/cerberus/internal/repoconfig"
	"github.com/Monster-yk/cerberus/internal/retry"
	"github.com/Monster-yk/cerberus/internal/scanner"
	"github.com/Monster-yk/cerberus/internal/store"
	"github.com/Monster-yk/cerberus/internal/telemetry"
	"github.com/Monster-yk/cerberus/internal/workspace"
)

// Store is the persistence the worker needs.
type Store interface {
	ClaimJob(ctx context.Context, jobID, orgID uuid.UUID, limit int) error
	RequeueJob(ctx context.Context, jobID uuid.UUID, reason string) error
	CompleteJob(ctx context.Context, job queue.ScanJob, fs []finding.Finding, jobErr error) (bool, error)
	IsScanCancelled(ctx context.Context, scanID uuid.UUID) (bool, error)
}

// RepoPolicySink stores a repository-supplied policy on its scan.
type RepoPolicySink interface {
	SetScanRepoPolicy(ctx context.Context, scanID uuid.UUID, src string) error
}

// RepoPolicyPath is where a repository keeps its own Rego policy.
const RepoPolicyPath = ".cerberus/policy.rego"

// readRepoPolicy reads the repository's policy file. The checkout is
// hostile: only a regular file (not a symlink) under the size cap counts.
func readRepoPolicy(dir string) (string, bool) {
	p := filepath.Join(dir, filepath.FromSlash(RepoPolicyPath))
	fi, err := os.Lstat(p)
	if err != nil || !fi.Mode().IsRegular() || fi.Size() > 64<<10 {
		return "", false
	}
	b, err := os.ReadFile(p) //nolint:gosec // path is fixed under the job's workspace
	if err != nil {
		return "", false
	}
	return string(b), true
}

// Settings loads per-repository settings from the dashboard (optional).
type Settings interface {
	GetRepoSettings(ctx context.Context, orgID, repoID uuid.UUID) (store.RepoSettings, error)
}

// Fetcher puts the repository at a commit into dir.
type Fetcher interface {
	Fetch(ctx context.Context, job queue.ScanJob, ws *workspace.Workspace) error
}

// Worker handles ScanJob messages.
type Worker struct {
	Store    Store
	Fetcher  Fetcher
	Scanners *scanner.Registry
	Settings Settings // nil = no dashboard settings, only .cerberus.yml
	// RepoPolicy, when set, receives the repository's .cerberus/policy.rego
	// (once per scan) so the notifier can evaluate it.
	RepoPolicy  RepoPolicySink
	Logger      *slog.Logger
	OrgJobLimit int
	MaxDeliver  int           // must match the consumer's MaxDeliver
	WorkDir     string        // parent for workspaces ("" = OS temp)
	PollCancel  time.Duration // how often to check for cancellation; default 5s
}

// Handle implements queue.Handler.
func (w *Worker) Handle(ctx context.Context, m queue.Msg) error {
	var job queue.ScanJob
	if err := m.Decode(&job); err != nil {
		return retry.Permanent(fmt.Errorf("decode ScanJob: %w", err))
	}
	if job.Version != queue.Version {
		return retry.Permanent(fmt.Errorf("unsupported ScanJob version %d", job.Version))
	}
	log := w.Logger.With("job_id", job.JobID, "scan_id", job.ScanID, "scanner", job.Scanner, "repo", job.Repo)
	log.Info("job received", "delivery", m.Deliveries)

	switch err := w.Store.ClaimJob(ctx, job.JobID, job.OrgID, w.OrgJobLimit); {
	case errors.Is(err, store.ErrJobDone), errors.Is(err, store.ErrScanCancelled):
		log.Info("job skipped", "reason", err)
		return nil
	case errors.Is(err, store.ErrOrgBusy):
		// Not a failure: try again shortly so other tenants get their turn.
		return &queue.Delay{After: 2 * time.Second}
	case err != nil:
		return err
	}

	start := time.Now()
	ctx, span := telemetry.Tracer().Start(ctx, "scan "+job.Scanner, trace.WithAttributes(
		attribute.String("cerberus.scanner", job.Scanner), attribute.String("cerberus.scan_id", job.ScanID.String()),
		attribute.String("cerberus.repo", job.Repo)))
	findings, runErr := w.run(ctx, job, log)
	observe(job.Scanner, time.Since(start), findings, runErr)
	if runErr != nil {
		span.RecordError(runErr)
		span.SetStatus(codes.Error, runErr.Error())
	}
	span.SetAttributes(attribute.Int("cerberus.findings", len(findings)))
	span.End()

	if runErr != nil && retryable(runErr) && m.Deliveries < uint64(w.maxDeliver()) {
		log.Warn("job failed, will retry", "err", runErr)
		if err := w.Store.RequeueJob(context.WithoutCancel(ctx), job.JobID, runErr.Error()); err != nil {
			log.Error("requeue failed", "err", err)
		}
		return runErr
	}

	scanDone, err := w.Store.CompleteJob(context.WithoutCancel(ctx), job, findings, runErr)
	if err != nil {
		return err
	}
	log.Info("job finished", "findings", len(findings), "err", runErr, "duration", time.Since(start), "scan_done", scanDone)
	return nil
}

// observe records job metrics.
func observe(scannerName string, d time.Duration, fs []finding.Finding, err error) {
	outcome := "succeeded"
	switch {
	case errors.Is(err, errTimeout):
		outcome = "timeout"
		telemetry.SandboxTimeouts.WithLabelValues(scannerName).Inc()
	case errors.Is(err, errCancelled):
		outcome = "cancelled"
	case err != nil:
		outcome = "failed"
	}
	telemetry.ScanJobs.WithLabelValues(scannerName, outcome).Inc()
	telemetry.ScanJobDuration.WithLabelValues(scannerName, outcome).Observe(d.Seconds())
	for _, f := range fs {
		telemetry.Findings.WithLabelValues(scannerName, f.Severity).Inc()
	}
}

func (w *Worker) maxDeliver() int {
	if w.MaxDeliver <= 0 {
		return 5
	}
	return w.MaxDeliver
}

// errTimeout and errUnknownScanner are final: retrying won't help.
var (
	errTimeout        = errors.New("job exceeded its deadline")
	errUnknownScanner = errors.New("unknown scanner")
	errCancelled      = errors.New("scan cancelled while running")
)

func retryable(err error) bool {
	return !errors.Is(err, errTimeout) && !errors.Is(err, errUnknownScanner) &&
		!errors.Is(err, errCancelled) && !retry.IsPermanent(err)
}

func (w *Worker) run(ctx context.Context, job queue.ScanJob, log *slog.Logger) ([]finding.Finding, error) {
	sc, err := w.Scanners.Get(job.Scanner)
	if err != nil {
		return nil, fmt.Errorf("%w: %s", errUnknownScanner, job.Scanner)
	}

	ctx, cancel := context.WithDeadline(ctx, job.Deadline)
	defer cancel()
	cancelled := w.watchCancel(ctx, cancel, job.ScanID)

	ws, err := workspace.New(w.WorkDir, "cerberus-job-")
	if err != nil {
		return nil, err
	}
	defer func() {
		if err := ws.Remove(); err != nil {
			log.Warn("workspace cleanup failed", "err", err)
		}
	}()

	if err := w.Fetcher.Fetch(ctx, job, ws); err != nil {
		return nil, classify(ctx, cancelled, fmt.Errorf("fetch: %w", err))
	}
	eff, cfgErr := w.policy(ctx, job, ws.Src)
	if w.RepoPolicy != nil && job.Scanner == "secrets" { // once per scan, from the always-on scanner
		if src, ok := readRepoPolicy(ws.Src); ok {
			if err := w.RepoPolicy.SetScanRepoPolicy(ctx, job.ScanID, src); err != nil {
				log.Warn("save repository policy failed", "err", err)
			}
		}
	}
	if eff.Scanners != nil && !eff.Scanners[job.Scanner] {
		log.Info("scanner disabled for repository")
		return nil, nil
	}
	fs, err := sc.Scan(ctx, scanner.Input{
		Dir: ws.Src, Repo: job.Repo, Commit: job.CommitSHA,
		ScanID: job.ScanID, OrgID: job.OrgID, RepositoryID: job.RepositoryID,
	})
	if err != nil {
		return nil, classify(ctx, cancelled, fmt.Errorf("scan: %w", err))
	}
	if err := classify(ctx, cancelled, nil); err != nil {
		return nil, err
	}

	fs = eff.Filter(fs)
	if cfgErr != nil && job.Scanner == "secrets" { // report once per scan, from the always-on scanner
		fs = append(fs, repoconfig.ConfigFinding(cfgErr))
	}
	for i := range fs {
		fs[i] = finding.Normalise(fs[i])
		if fs[i].Scanner == "" {
			fs[i].Scanner = job.Scanner
		}
	}
	finding.AssignFingerprints(fs)
	return fs, nil
}

func classify(ctx context.Context, cancelled func() bool, err error) error {
	switch {
	case cancelled():
		return errCancelled
	case errors.Is(ctx.Err(), context.DeadlineExceeded):
		return errTimeout
	}
	return err
}

// watchCancel polls the scan status and cancels the job's context if the
// scan was superseded. The returned func reports whether that happened.
func (w *Worker) watchCancel(ctx context.Context, cancel context.CancelFunc, scanID uuid.UUID) func() bool {
	every := w.PollCancel
	if every <= 0 {
		every = 5 * time.Second
	}
	done := make(chan struct{})
	var flagged bool
	go func() {
		defer close(done)
		t := time.NewTicker(every)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				if c, err := w.Store.IsScanCancelled(ctx, scanID); err == nil && c {
					flagged = true
					cancel()
					return
				}
			}
		}
	}()
	return func() bool {
		select {
		case <-done:
			return flagged
		default:
			return false
		}
	}
}

// policy merges dashboard settings with the repository's .cerberus.yml. An
// invalid file is returned as an error to report, never fatal to the scan.
func (w *Worker) policy(ctx context.Context, job queue.ScanJob, dir string) (repoconfig.Effective, error) {
	var dbScanners, dbIgnore []string
	var disabled map[string]bool
	if w.Settings != nil && job.RepositoryID != uuid.Nil {
		rs, err := w.Settings.GetRepoSettings(ctx, job.OrgID, job.RepositoryID)
		if err != nil {
			w.Logger.Warn("load repository settings", "err", err)
		} else {
			dbScanners, dbIgnore, disabled = rs.EnabledScanners, rs.IgnoredPaths, rs.DisabledRules
		}
	}
	file, _, _, err := repoconfig.Load(dir)
	if err != nil {
		file = repoconfig.Config{}
	}
	return repoconfig.Merge(dbScanners, dbIgnore, disabled, file), err
}

// GitHubFetcher downloads a commit's tarball and extracts it safely.
type GitHubFetcher struct {
	Client   *github.Client
	MaxBytes int64
	Limits   archive.Limits
}

// Fetch implements Fetcher.
func (f GitHubFetcher) Fetch(ctx context.Context, job queue.ScanJob, ws *workspace.Workspace) error {
	tarPath := ws.Path("repo.tar.gz")
	out, err := os.OpenFile(tarPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	_, err = f.Client.DownloadTarball(ctx, job.InstallationID, job.Repo, job.CommitSHA, out, f.MaxBytes)
	if cerr := out.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		if errors.Is(err, github.ErrTooLarge) {
			return retry.Permanent(err)
		}
		return err
	}

	in, err := os.Open(tarPath) //nolint:gosec // path is inside our own workspace
	if err != nil {
		return err
	}
	defer func() { _ = in.Close() }()
	if _, err := archive.ExtractTarGz(in, ws.Src, f.Limits, true); err != nil {
		return retry.Permanent(fmt.Errorf("extract: %w", err))
	}
	return os.Remove(tarPath)
}
