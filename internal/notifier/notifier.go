// Package notifier reports scans back to GitHub: a check run that goes from
// in_progress to a conclusion with line annotations, plus one PR comment
// that is edited on every push.
package notifier

import (
	"context"
	"fmt"
	"log/slog"
	"time"

	"github.com/google/uuid"

	"github.com/Monster-yk/cerberus/internal/alert"
	"github.com/Monster-yk/cerberus/internal/diff"
	"github.com/Monster-yk/cerberus/internal/finding"
	"github.com/Monster-yk/cerberus/internal/github"
	"github.com/Monster-yk/cerberus/internal/policy"
	"github.com/Monster-yk/cerberus/internal/queue"
	"github.com/Monster-yk/cerberus/internal/report"
	"github.com/Monster-yk/cerberus/internal/retry"
	"github.com/Monster-yk/cerberus/internal/sca/deps"
	"github.com/Monster-yk/cerberus/internal/sca/sbom"
	"github.com/Monster-yk/cerberus/internal/store"
)

// Stored is a persisted finding with its database ID.
type Stored struct {
	ID uuid.UUID
	report.Item
}

// Store is the persistence the notifier needs.
type Store interface {
	GetScanReport(ctx context.Context, scanID uuid.UUID) (store.ScanReport, error)
	SetCheckRun(ctx context.Context, scanID uuid.UUID, checkRunID int64) error
	ApplyBaseline(ctx context.Context, scanID, repoID uuid.UUID) (bool, error)
	MarkChangedLines(ctx context.Context, ids []uuid.UUID) error
}

// Findings reads a scan's findings (from Postgres or the gRPC Findings service).
type Findings interface {
	ListScanFindings(ctx context.Context, scanID uuid.UUID) ([]Stored, error)
}

// GitHub is the subset of the GitHub client the notifier uses.
type GitHub interface {
	CreateCheckRun(ctx context.Context, installationID int64, repo string, run github.CheckRun) (int64, error)
	UpdateCheckRun(ctx context.Context, installationID int64, repo string, id int64, run github.CheckRun) error
	UpsertComment(ctx context.Context, installationID int64, repo string, number int, marker, body string) (int64, error)
	ListPullRequestFiles(ctx context.Context, installationID int64, repo string, number int) ([]github.PRFile, error)
}

// Alerter delivers policy-failure alerts.
type Alerter interface {
	Notify(ctx context.Context, ev alert.Event) error
}

// Notifier handles ScanStarted and ScanCompleted.
type Notifier struct {
	Store     Store
	Findings  Findings
	GitHub    GitHub
	CheckName string
	// Alerter, when set, is told about scans that fail policy (Slack/email).
	Alerter   Alerter
	PublicURL string // dashboard base URL for links in alerts
	// Policies, when set, evaluates Rego policies; violations fail the check.
	Policies *Policies
	Logger   *slog.Logger
	Now      func() time.Time
}

// Handle implements queue.Handler. Both events are safe to redeliver.
func (n *Notifier) Handle(ctx context.Context, m queue.Msg) error {
	var ev queue.ScanEvent
	if err := m.Decode(&ev); err != nil {
		return retry.Permanent(fmt.Errorf("decode ScanEvent: %w", err))
	}
	if ev.Version != queue.Version {
		return retry.Permanent(fmt.Errorf("unsupported ScanEvent version %d", ev.Version))
	}
	rep, err := n.Store.GetScanReport(ctx, ev.ScanID)
	if err != nil {
		return err
	}
	if rep.InstallationID == 0 {
		return nil // manual/API scan of a repo without the App: nothing to report to
	}
	switch m.Subject {
	case queue.SubjectScanStarted:
		_, err = n.ensureCheckRun(ctx, rep)
		return err
	case queue.SubjectScanCompleted:
		return n.completed(ctx, rep)
	}
	return nil
}

func (n *Notifier) now() time.Time {
	if n.Now != nil {
		return n.Now()
	}
	return time.Now()
}

func (n *Notifier) ensureCheckRun(ctx context.Context, rep store.ScanReport) (int64, error) {
	if rep.Scan.CheckRunID != nil {
		return *rep.Scan.CheckRunID, nil
	}
	started := n.now().UTC()
	id, err := n.GitHub.CreateCheckRun(ctx, rep.InstallationID, rep.RepoFullName, github.CheckRun{
		Name: n.CheckName, HeadSHA: rep.Scan.CommitSha, Status: "in_progress",
		ExternalID: rep.Scan.ID.String(), StartedAt: &started,
		Output: &github.CheckOutput{Title: "Scanning…", Summary: "Cerberus is scanning this commit."},
	})
	if err != nil {
		return 0, err
	}
	if err := n.Store.SetCheckRun(ctx, rep.Scan.ID, id); err != nil {
		return 0, err
	}
	return id, nil
}

func (n *Notifier) completed(ctx context.Context, rep store.ScanReport) error {
	checkID, err := n.ensureCheckRun(ctx, rep)
	if err != nil {
		return err
	}
	scan := rep.Scan
	pr := 0
	if scan.PrNumber != nil {
		pr = int(*scan.PrNumber)
	}

	haveDiff := false
	if pr > 0 && scan.Status != "cancelled" {
		haveDiff, err = n.classify(ctx, rep, pr)
		if err != nil {
			return err
		}
	}

	stored, err := n.Findings.ListScanFindings(ctx, scan.ID)
	if err != nil {
		return err
	}
	items := make([]report.Item, len(stored))
	for i, s := range stored {
		items[i] = s.Item
	}
	var changes []report.DepChange
	if pr > 0 {
		if changes, err = n.depChanges(ctx, rep); err != nil {
			n.Logger.Warn("dependency diff failed", "scan_id", scan.ID, "err", err)
		}
	}
	var decision *policy.Decision
	if n.Policies != nil && scan.Status == "succeeded" {
		if decision, err = n.Policies.Decide(ctx, rep, items, pr, haveDiff); err != nil {
			n.Logger.Warn("policy evaluation failed", "scan_id", scan.ID, "err", err)
		}
	}
	r := report.Build(report.Input{
		Repo: rep.RepoFullName, CommitSHA: scan.CommitSha, PRNumber: pr,
		ScanStatus: scan.Status, ScanError: scan.Error, FailOn: rep.FailOn,
		HaveDiff: haveDiff, Items: items, DepChanges: changes, Policy: decision,
	})

	done := n.now().UTC()
	if err := n.GitHub.UpdateCheckRun(ctx, rep.InstallationID, rep.RepoFullName, checkID, github.CheckRun{
		Status: "completed", Conclusion: r.Conclusion, CompletedAt: &done,
		Output: &github.CheckOutput{Title: r.Title, Summary: r.Summary, Annotations: r.Annotations},
	}); err != nil {
		return err
	}
	if pr > 0 && scan.Status != "cancelled" {
		if _, err := n.GitHub.UpsertComment(ctx, rep.InstallationID, rep.RepoFullName, pr, report.Marker, r.Summary); err != nil {
			return err
		}
	}
	if r.Conclusion == "failure" && n.Alerter != nil {
		var blocking []finding.Finding
		for _, it := range items {
			if it.Introduced(haveDiff) && finding.AtLeast(it.Severity, rep.FailOn) {
				blocking = append(blocking, it.Finding)
			}
		}
		ev := alert.Event{OrgID: scan.OrgID, Repo: rep.RepoFullName, CommitSHA: scan.CommitSha, PRNumber: pr, Title: r.Title, Findings: blocking}
		if n.PublicURL != "" {
			ev.DetailsURL = n.PublicURL + "/scans/" + scan.ID.String()
		}
		if err := n.Alerter.Notify(ctx, ev); err != nil {
			n.Logger.Warn("alert failed", "scan_id", scan.ID, "err", err) // never fail the report over an alert
		}
	}
	n.Logger.Info("scan reported", "scan_id", scan.ID, "repo", rep.RepoFullName, "pr", pr,
		"conclusion", r.Conclusion, "introduced", r.Introduced, "existing", r.Existing)
	return nil
}

// classify marks findings on changed lines and those already in the
// baseline. It returns whether diff information was available.
func (n *Notifier) classify(ctx context.Context, rep store.ScanReport, pr int) (bool, error) {
	if _, err := n.Store.ApplyBaseline(ctx, rep.Scan.ID, rep.Scan.RepositoryID); err != nil {
		return false, err
	}
	files, err := n.GitHub.ListPullRequestFiles(ctx, rep.InstallationID, rep.RepoFullName, pr)
	if err != nil {
		return false, err
	}
	changed := diff.Changed{}
	for _, f := range files {
		lines, err := diff.AddedLines(f.Patch)
		if err != nil {
			n.Logger.Warn("unparseable patch", "file", f.Filename, "err", err)
			continue
		}
		changed[f.Filename] = lines
	}

	stored, err := n.Findings.ListScanFindings(ctx, rep.Scan.ID)
	if err != nil {
		return false, err
	}
	var ids []uuid.UUID
	for _, s := range stored {
		if changed.ContainsRange(s.File, s.StartLine, s.EndLine) {
			ids = append(ids, s.ID)
		}
	}
	return true, n.Store.MarkChangedLines(ctx, ids)
}

// DepStore is optionally implemented by the Store to enable dependency diffs.
type DepStore interface {
	BaselineScanID(ctx context.Context, scanID, repoID uuid.UUID) (uuid.UUID, bool, error)
	ListScanPackages(ctx context.Context, scanID uuid.UUID) ([]deps.Package, error)
}

// depChanges diffs this scan's dependencies against the default branch.
func (n *Notifier) depChanges(ctx context.Context, rep store.ScanReport) ([]report.DepChange, error) {
	ds, ok := n.Store.(DepStore)
	if !ok {
		return nil, nil
	}
	head, err := ds.ListScanPackages(ctx, rep.Scan.ID)
	if err != nil || len(head) == 0 {
		return nil, err
	}
	baseID, ok, err := ds.BaselineScanID(ctx, rep.Scan.ID, rep.Scan.RepositoryID)
	if err != nil || !ok {
		return nil, err
	}
	base, err := ds.ListScanPackages(ctx, baseID)
	if err != nil {
		return nil, err
	}
	var out []report.DepChange
	for _, c := range sbom.Diff(base, head) {
		out = append(out, report.DepChange{Ecosystem: c.Ecosystem, Name: c.Name, From: c.From, To: c.To, Kind: c.Kind(c.Ecosystem), Direct: c.Direct})
	}
	return out, nil
}

// PGFindings reads findings straight from Postgres.
type PGFindings struct{ Store *store.Store }

// ListScanFindings implements Findings.
func (p PGFindings) ListScanFindings(ctx context.Context, scanID uuid.UUID) ([]Stored, error) {
	rows, err := p.Store.ListScanFindings(ctx, scanID)
	if err != nil {
		return nil, err
	}
	out := make([]Stored, len(rows))
	for i, r := range rows {
		out[i] = Stored{ID: r.ID, Item: report.Item{
			Finding: findingFromRow(r.Scanner, r.RuleID, r.Title, r.Severity, r.FilePath, int(r.Line), int(r.EndLine),
				r.Snippet, r.Message, r.Remediation, r.Cwe, r.Fingerprint),
			IsNew: r.IsNew, OnChangedLine: r.OnChangedLine,
		}}
	}
	return out, nil
}
