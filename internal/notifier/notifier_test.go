package notifier

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"strings"
	"sync"
	"testing"

	"github.com/google/uuid"

	"github.com/Monster-yk/cerberus/internal/alert"
	"github.com/Monster-yk/cerberus/internal/finding"
	"github.com/Monster-yk/cerberus/internal/github"
	"github.com/Monster-yk/cerberus/internal/github/githubtest"
	"github.com/Monster-yk/cerberus/internal/queue"
	"github.com/Monster-yk/cerberus/internal/report"
	"github.com/Monster-yk/cerberus/internal/store"
	"github.com/Monster-yk/cerberus/internal/store/db"
)

type fakeStore struct {
	mu       sync.Mutex
	rep      store.ScanReport
	findings []Stored
	baseline map[string]bool // fingerprints in the baseline
}

func (f *fakeStore) GetScanReport(context.Context, uuid.UUID) (store.ScanReport, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.rep, nil
}
func (f *fakeStore) SetCheckRun(_ context.Context, _ uuid.UUID, id int64) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.rep.Scan.CheckRunID = &id
	return nil
}
func (f *fakeStore) ApplyBaseline(context.Context, uuid.UUID, uuid.UUID) (bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for i := range f.findings {
		if f.baseline[f.findings[i].Fingerprint] {
			f.findings[i].IsNew = false
		}
	}
	return true, nil
}
func (f *fakeStore) MarkChangedLines(_ context.Context, ids []uuid.UUID) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, id := range ids {
		for i := range f.findings {
			if f.findings[i].ID == id {
				f.findings[i].OnChangedLine = true
			}
		}
	}
	return nil
}
func (f *fakeStore) ListScanFindings(context.Context, uuid.UUID) ([]Stored, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]Stored(nil), f.findings...), nil
}

func stored(sev, file string, line int, fp string) Stored {
	return Stored{ID: uuid.New(), Item: report.Item{
		Finding: finding.Finding{Scanner: "x", RuleID: "r", Title: "t", Severity: sev, File: file, StartLine: line, EndLine: line, Fingerprint: fp},
		IsNew:   true,
	}}
}

func setup(t *testing.T, pr int) (*Notifier, *fakeStore, *githubtest.Server) {
	t.Helper()
	fake := githubtest.New()
	t.Cleanup(fake.Close)
	auth := github.NewAppAuth(1, fake.Key, fake.URL, fake.Client())
	gh := github.NewClient(auth, fake.URL, fake.Client())

	var prNum *int32
	if pr > 0 {
		n := int32(pr)
		prNum = &n
	}
	st := &fakeStore{rep: store.ScanReport{
		Scan:         db.Scan{ID: uuid.New(), RepositoryID: uuid.New(), CommitSha: "abc1234", Status: "succeeded", PrNumber: prNum},
		RepoFullName: "acme/api", InstallationID: 7, FailOn: "high",
	}, baseline: map[string]bool{}}
	n := &Notifier{Store: st, Findings: st, GitHub: gh, CheckName: "Cerberus", Logger: slog.New(slog.NewTextHandler(io.Discard, nil))}
	return n, st, fake
}

func event(t *testing.T, subject string, scanID uuid.UUID) queue.Msg {
	t.Helper()
	b, _ := json.Marshal(queue.ScanEvent{Version: queue.Version, ScanID: scanID})
	return queue.Msg{Subject: subject, Data: b}
}

func TestPRLifecycle(t *testing.T) {
	n, st, fake := setup(t, 5)
	ctx := context.Background()
	fake.SetPRFiles("acme/api", 5, map[string]string{"app.go": "@@ -1,2 +1,3 @@\n a\n+b\n c"})
	st.findings = []Stored{
		stored("critical", "app.go", 2, "fp-new"),   // new, on changed line -> blocks
		stored("critical", "old.go", 9, "fp-base"),  // in baseline -> pre-existing
		stored("high", "app.go", 3, "fp-untouched"), // new but untouched line -> pre-existing
	}
	st.baseline["fp-base"] = true

	if err := n.Handle(ctx, event(t, queue.SubjectScanStarted, st.rep.Scan.ID)); err != nil {
		t.Fatal(err)
	}
	runs := fake.CheckRuns()
	if len(runs) != 1 || runs[0].Status != "in_progress" || runs[0].Name != "Cerberus" {
		t.Fatalf("%+v", runs)
	}
	// Redelivered start: no second check run.
	_ = n.Handle(ctx, event(t, queue.SubjectScanStarted, st.rep.Scan.ID))

	if err := n.Handle(ctx, event(t, queue.SubjectScanCompleted, st.rep.Scan.ID)); err != nil {
		t.Fatal(err)
	}
	runs = fake.CheckRuns()
	if len(runs) != 1 || runs[0].Status != "completed" || runs[0].Conclusion != "failure" || len(runs[0].Annotations) != 1 {
		t.Fatalf("%+v", runs)
	}
	comments := fake.Comments()
	if len(comments) != 1 || !strings.Contains(comments[0].Body, report.Marker) || !strings.Contains(comments[0].Body, "2 pre-existing") {
		t.Fatalf("%+v", comments)
	}

	// Next push: same scan reported again edits the same comment.
	if err := n.Handle(ctx, event(t, queue.SubjectScanCompleted, st.rep.Scan.ID)); err != nil {
		t.Fatal(err)
	}
	if len(fake.Comments()) != 1 {
		t.Fatal("comment duplicated")
	}
}

func TestPushReportsWithoutComment(t *testing.T) {
	n, st, fake := setup(t, 0)
	st.findings = []Stored{stored("medium", "a.go", 1, "f")}
	if err := n.Handle(context.Background(), event(t, queue.SubjectScanCompleted, st.rep.Scan.ID)); err != nil {
		t.Fatal(err)
	}
	runs := fake.CheckRuns()
	if len(runs) != 1 || runs[0].Conclusion != "neutral" || len(fake.Comments()) != 0 {
		t.Fatalf("runs %+v comments %d", runs, len(fake.Comments()))
	}
}

func TestCancelledScan(t *testing.T) {
	n, st, fake := setup(t, 5)
	st.rep.Scan.Status = "cancelled"
	if err := n.Handle(context.Background(), event(t, queue.SubjectScanCompleted, st.rep.Scan.ID)); err != nil {
		t.Fatal(err)
	}
	if runs := fake.CheckRuns(); runs[0].Conclusion != "cancelled" || len(fake.Comments()) != 0 {
		t.Fatalf("%+v", runs)
	}
}

func TestNoInstallationIsSkipped(t *testing.T) {
	n, st, fake := setup(t, 5)
	st.rep.InstallationID = 0
	if err := n.Handle(context.Background(), event(t, queue.SubjectScanCompleted, st.rep.Scan.ID)); err != nil {
		t.Fatal(err)
	}
	if len(fake.CheckRuns()) != 0 {
		t.Fatal("reported a scan with no installation")
	}
}

type fakeAlerter struct{ events []alert.Event }

func (f *fakeAlerter) Notify(_ context.Context, ev alert.Event) error {
	f.events = append(f.events, ev)
	return errors.New("slack down") // must not fail the report
}

func TestAlertsOnlyOnPolicyFailure(t *testing.T) {
	n, st, fake := setup(t, 0)
	al := &fakeAlerter{}
	n.Alerter, n.PublicURL = al, "https://cerberus.example"
	st.findings = []Stored{stored("critical", "a.go", 1, "f1"), stored("low", "b.go", 1, "f2")}
	if err := n.Handle(context.Background(), event(t, queue.SubjectScanCompleted, st.rep.Scan.ID)); err != nil {
		t.Fatal(err)
	}
	if fake.CheckRuns()[0].Conclusion != "failure" || len(al.events) != 1 {
		t.Fatalf("events %d", len(al.events))
	}
	ev := al.events[0]
	if len(ev.Findings) != 1 || ev.Findings[0].Severity != "critical" || !strings.HasSuffix(ev.DetailsURL, st.rep.Scan.ID.String()) {
		t.Fatalf("%+v", ev)
	}

	// Below the threshold: no alert.
	n2, st2, _ := setup(t, 0)
	al2 := &fakeAlerter{}
	n2.Alerter = al2
	st2.findings = []Stored{stored("medium", "a.go", 1, "f")}
	_ = n2.Handle(context.Background(), event(t, queue.SubjectScanCompleted, st2.rep.Scan.ID))
	if len(al2.events) != 0 {
		t.Fatal("alerted on a passing scan")
	}
}
