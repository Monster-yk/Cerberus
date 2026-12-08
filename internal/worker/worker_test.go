package worker

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/Monster-yk/cerberus/internal/finding"
	"github.com/Monster-yk/cerberus/internal/queue"
	"github.com/Monster-yk/cerberus/internal/scanner"
	"github.com/Monster-yk/cerberus/internal/scanner/fake"
	"github.com/Monster-yk/cerberus/internal/store"
	"github.com/Monster-yk/cerberus/internal/workspace"
)

type fakeStore struct {
	mu        sync.Mutex
	claimErr  error
	requeued  int
	completed []completion
	cancelled bool
}

type completion struct {
	findings []finding.Finding
	err      error
}

func (s *fakeStore) ClaimJob(context.Context, uuid.UUID, uuid.UUID, int) error { return s.claimErr }
func (s *fakeStore) RequeueJob(context.Context, uuid.UUID, string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.requeued++
	return nil
}
func (s *fakeStore) CompleteJob(_ context.Context, _ queue.ScanJob, fs []finding.Finding, err error) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.completed = append(s.completed, completion{fs, err})
	return true, nil
}
func (s *fakeStore) IsScanCancelled(context.Context, uuid.UUID) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.cancelled, nil
}

type fakeFetcher struct {
	err   error
	files map[string]string
	dirs  []string
}

func (f *fakeFetcher) Fetch(_ context.Context, _ queue.ScanJob, ws *workspace.Workspace) error {
	f.dirs = append(f.dirs, ws.Root)
	if f.err != nil {
		return f.err
	}
	for name, body := range f.files {
		if err := os.WriteFile(filepath.Join(ws.Src, name), []byte(body), 0o600); err != nil {
			return err
		}
	}
	return nil
}

type slowScanner struct{}

func (slowScanner) Name() string { return "slow" }
func (slowScanner) Scan(ctx context.Context, _ scanner.Input) ([]finding.Finding, error) {
	<-ctx.Done()
	return nil, ctx.Err()
}

func newWorker(st *fakeStore, f *fakeFetcher) *Worker {
	return &Worker{
		Store: st, Fetcher: f,
		Scanners:    scanner.NewRegistry(fake.Scanner{}, slowScanner{}),
		Logger:      slog.New(slog.NewTextHandler(io.Discard, nil)),
		OrgJobLimit: 2, MaxDeliver: 3, PollCancel: 10 * time.Millisecond,
	}
}

func msg(t *testing.T, scannerName string, deadline time.Duration, delivery uint64) queue.Msg {
	t.Helper()
	m := queue.ScanJob{
		Version: queue.Version, JobID: uuid.New(), ScanID: uuid.New(), OrgID: uuid.New(),
		Repo: "acme/api", CommitSHA: "abc1234", Scanner: scannerName, Deadline: time.Now().Add(deadline),
	}
	return queue.Msg{Data: mustJSON(t, m), Deliveries: delivery}
}

func TestSuccessStoresFingerprintedFindings(t *testing.T) {
	st := &fakeStore{}
	f := &fakeFetcher{files: map[string]string{"main.go": "package main"}}
	if err := newWorker(st, f).Handle(context.Background(), msg(t, "fake", time.Minute, 1)); err != nil {
		t.Fatal(err)
	}
	if len(st.completed) != 1 || st.completed[0].err != nil || len(st.completed[0].findings) != 1 {
		t.Fatalf("%+v", st.completed)
	}
	if fp := st.completed[0].findings[0].Fingerprint; len(fp) != 32 {
		t.Fatalf("fingerprint %q", fp)
	}
	if _, err := os.Stat(f.dirs[0]); !os.IsNotExist(err) {
		t.Fatal("workspace was not removed")
	}
}

func TestOrgBusyDelays(t *testing.T) {
	st := &fakeStore{claimErr: store.ErrOrgBusy}
	err := newWorker(st, &fakeFetcher{}).Handle(context.Background(), msg(t, "fake", time.Minute, 1))
	var d *queue.Delay
	if !errors.As(err, &d) {
		t.Fatalf("want Delay, got %v", err)
	}
}

func TestDoneOrCancelledJobsAreAcked(t *testing.T) {
	for _, e := range []error{store.ErrJobDone, store.ErrScanCancelled} {
		st := &fakeStore{claimErr: e}
		if err := newWorker(st, &fakeFetcher{}).Handle(context.Background(), msg(t, "fake", time.Minute, 1)); err != nil {
			t.Fatalf("%v: %v", e, err)
		}
		if len(st.completed) != 0 {
			t.Fatal("skipped job should not complete")
		}
	}
}

func TestTransientFailureRequeuesThenFailsOnLastDelivery(t *testing.T) {
	st := &fakeStore{}
	w := newWorker(st, &fakeFetcher{err: errors.New("connection reset")})
	if err := w.Handle(context.Background(), msg(t, "fake", time.Minute, 1)); err == nil {
		t.Fatal("first delivery should return an error to trigger retry")
	}
	if st.requeued != 1 || len(st.completed) != 0 {
		t.Fatalf("requeued=%d completed=%d", st.requeued, len(st.completed))
	}
	// Last allowed delivery: record the failure so the scan can finish.
	if err := w.Handle(context.Background(), msg(t, "fake", time.Minute, 3)); err != nil {
		t.Fatal(err)
	}
	if len(st.completed) != 1 || st.completed[0].err == nil {
		t.Fatalf("%+v", st.completed)
	}
}

func TestTimeoutIsFinal(t *testing.T) {
	st := &fakeStore{}
	if err := newWorker(st, &fakeFetcher{}).Handle(context.Background(), msg(t, "slow", 50*time.Millisecond, 1)); err != nil {
		t.Fatal(err)
	}
	if len(st.completed) != 1 || !errors.Is(st.completed[0].err, errTimeout) {
		t.Fatalf("%+v", st.completed)
	}
}

func TestCancellationStopsRunningJob(t *testing.T) {
	st := &fakeStore{cancelled: true}
	start := time.Now()
	if err := newWorker(st, &fakeFetcher{}).Handle(context.Background(), msg(t, "slow", time.Hour, 1)); err != nil {
		t.Fatal(err)
	}
	if time.Since(start) > 2*time.Second || !errors.Is(st.completed[0].err, errCancelled) {
		t.Fatalf("err=%v after %s", st.completed[0].err, time.Since(start))
	}
}

func TestUnknownScannerIsFinal(t *testing.T) {
	st := &fakeStore{}
	if err := newWorker(st, &fakeFetcher{}).Handle(context.Background(), msg(t, "nope", time.Minute, 1)); err != nil {
		t.Fatal(err)
	}
	if !errors.Is(st.completed[0].err, errUnknownScanner) {
		t.Fatalf("%v", st.completed[0].err)
	}
}

func TestReadRepoPolicyIgnoresSymlinksAndBigFiles(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, ".cerberus"), 0o750); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(dir, ".cerberus", "policy.rego")
	if _, ok := readRepoPolicy(dir); ok {
		t.Fatal("missing file read")
	}
	if err := os.Symlink("/etc/passwd", p); err != nil {
		t.Fatal(err)
	}
	if _, ok := readRepoPolicy(dir); ok {
		t.Fatal("symlink followed")
	}
	_ = os.Remove(p)
	if err := os.WriteFile(p, make([]byte, 70<<10), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, ok := readRepoPolicy(dir); ok {
		t.Fatal("oversized file read")
	}
	if err := os.WriteFile(p, []byte("package cerberus.repo"), 0o600); err != nil {
		t.Fatal(err)
	}
	if src, ok := readRepoPolicy(dir); !ok || src != "package cerberus.repo" {
		t.Fatal("regular file not read")
	}
}
