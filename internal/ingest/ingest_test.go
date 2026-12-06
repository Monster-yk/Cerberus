package ingest

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/google/uuid"

	"github.com/Monster-yk/cerberus/internal/github"
	"github.com/Monster-yk/cerberus/internal/httpx"
	"github.com/Monster-yk/cerberus/internal/queue"
	"github.com/Monster-yk/cerberus/internal/store"
)

// fakeStore mimics the transactional semantics: a failing fn records nothing.
type fakeStore struct {
	mu         sync.Mutex
	deliveries map[string]bool
	insts      map[int64]uuid.UUID
	suspended  map[int64]bool
	repos      map[int64]string
	outbox     []queue.ScanRequested
	failNext   bool
}

func newFake() *fakeStore {
	return &fakeStore{deliveries: map[string]bool{}, insts: map[int64]uuid.UUID{}, suspended: map[int64]bool{}, repos: map[int64]string{}}
}

func (f *fakeStore) ProcessDelivery(_ context.Context, id, _ string, fn func(Tx) error) (bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.failNext {
		f.failNext = false
		return false, errors.New("db down")
	}
	if f.deliveries[id] {
		return true, nil
	}
	tx := &fakeTx{f: f, insts: map[int64]uuid.UUID{}, repos: map[int64]string{}}
	if err := fn(tx); err != nil {
		return false, err
	}
	f.deliveries[id] = true
	for k, v := range tx.insts {
		f.insts[k] = v
	}
	for k, v := range tx.repos {
		f.repos[k] = v
	}
	f.outbox = append(f.outbox, tx.outbox...)
	return false, nil
}

type fakeTx struct {
	f      *fakeStore
	insts  map[int64]uuid.UUID
	repos  map[int64]string
	outbox []queue.ScanRequested
}

func (t *fakeTx) UpsertInstallation(_ context.Context, id int64, _ store.GitHubAccount) (uuid.UUID, error) {
	if org, ok := t.f.insts[id]; ok {
		return org, nil
	}
	org := uuid.New()
	t.insts[id] = org
	return org, nil
}
func (t *fakeTx) SetInstallationSuspended(_ context.Context, id int64, s bool) error {
	t.f.suspended[id] = s
	return nil
}
func (t *fakeTx) DeleteInstallation(_ context.Context, id int64) error {
	delete(t.f.insts, id)
	return nil
}
func (t *fakeTx) InstallationOrg(_ context.Context, id int64) (uuid.UUID, bool, error) {
	org, ok := t.f.insts[id]
	if !ok {
		return uuid.Nil, false, nil
	}
	return org, !t.f.suspended[id], nil
}
func (t *fakeTx) UpsertRepo(_ context.Context, _ uuid.UUID, _ int64, r store.GitHubRepo) (uuid.UUID, error) {
	t.repos[r.ID] = r.FullName
	return uuid.NewSHA1(uuid.Nil, []byte(r.FullName)), nil
}
func (t *fakeTx) DetachRepo(_ context.Context, id int64) error {
	delete(t.f.repos, id)
	return nil
}
func (t *fakeTx) Enqueue(_ context.Context, subject, _ string, v any) error {
	if subject != queue.SubjectScanRequested {
		return errors.New("unexpected subject")
	}
	t.outbox = append(t.outbox, v.(queue.ScanRequested))
	return nil
}

var secret = []byte("whsec")

func send(t *testing.T, h http.Handler, event, delivery string, payload any, sig string) *httptest.ResponseRecorder {
	t.Helper()
	body, _ := json.Marshal(payload)
	req := httptest.NewRequest(http.MethodPost, "/webhooks/github", strings.NewReader(string(body)))
	req.Header.Set("X-GitHub-Event", event)
	req.Header.Set("X-GitHub-Delivery", delivery)
	if sig == "" {
		sig = github.Sign(secret, body)
	}
	req.Header.Set("X-Hub-Signature-256", sig)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func handler(f *fakeStore) http.Handler {
	l := slog.New(slog.NewTextHandler(io.Discard, nil))
	return httpx.RequestID(httpx.WithLogger(l)(Handler{Secret: secret, Store: f}))
}

func prPayload(action string) map[string]any {
	return map[string]any{
		"action": action, "number": 7,
		"pull_request": map[string]any{
			"number": 7,
			"head":   map[string]any{"ref": "feat", "sha": "abc1234"},
			"base":   map[string]any{"ref": "main", "sha": "def5678"},
		},
		"repository": map[string]any{
			"id": 42, "full_name": "acme/api", "default_branch": "main",
			"owner": map[string]any{"id": 9, "login": "acme", "type": "Organization"},
		},
		"installation": map[string]any{"id": 99},
	}
}

func TestBadSignatureIs401(t *testing.T) {
	f := newFake()
	rec := send(t, handler(f), "pull_request", "d1", prPayload("opened"), "sha256=deadbeef")
	if rec.Code != http.StatusUnauthorized || len(f.outbox) != 0 {
		t.Fatalf("code %d outbox %d", rec.Code, len(f.outbox))
	}
}

func TestPullRequestEnqueuesScan(t *testing.T) {
	f := newFake()
	rec := send(t, handler(f), "pull_request", "d1", prPayload("opened"), "")
	if rec.Code != http.StatusAccepted {
		t.Fatalf("code %d %s", rec.Code, rec.Body)
	}
	if len(f.outbox) != 1 {
		t.Fatalf("outbox = %d", len(f.outbox))
	}
	m := f.outbox[0]
	if m.Version != queue.Version || m.RequestID != "d1" || m.CommitSHA != "abc1234" || m.PRNumber != 7 ||
		m.BaseSHA != "def5678" || m.Repo != "acme/api" || m.InstallationID != 99 || m.OrgID == uuid.Nil {
		t.Fatalf("%+v", m)
	}
}

func TestRedeliveryIsDeduplicated(t *testing.T) {
	f := newFake()
	h := handler(f)
	send(t, h, "pull_request", "d1", prPayload("synchronize"), "")
	rec := send(t, h, "pull_request", "d1", prPayload("synchronize"), "")
	if !strings.Contains(rec.Body.String(), "duplicate") || len(f.outbox) != 1 {
		t.Fatalf("body %s outbox %d", rec.Body, len(f.outbox))
	}
}

func TestIgnoredActions(t *testing.T) {
	f := newFake()
	h := handler(f)
	for i, a := range []string{"closed", "labeled", "edited"} {
		rec := send(t, h, "pull_request", "d"+string(rune('a'+i)), prPayload(a), "")
		if rec.Code != http.StatusAccepted || !strings.Contains(rec.Body.String(), "ignored") {
			t.Fatalf("%s: %d %s", a, rec.Code, rec.Body)
		}
	}
	if rec := send(t, h, "star", "dz", map[string]any{}, ""); !strings.Contains(rec.Body.String(), "ignored") {
		t.Fatalf("unknown event: %s", rec.Body)
	}
	if len(f.outbox) != 0 {
		t.Fatal("ignored events enqueued scans")
	}
}

func TestDBFailureIs500SoGitHubRetries(t *testing.T) {
	f := newFake()
	f.failNext = true
	h := handler(f)
	if rec := send(t, h, "pull_request", "d1", prPayload("opened"), ""); rec.Code != http.StatusInternalServerError {
		t.Fatalf("code %d", rec.Code)
	}
	if rec := send(t, h, "pull_request", "d1", prPayload("opened"), ""); rec.Code != http.StatusAccepted || len(f.outbox) != 1 {
		t.Fatalf("retry: code %d outbox %d", rec.Code, len(f.outbox))
	}
}

func TestPushToDefaultBranchOnly(t *testing.T) {
	f := newFake()
	h := handler(f)
	push := func(ref, after string) map[string]any {
		p := prPayload("")
		delete(p, "pull_request")
		p["ref"], p["after"] = ref, after
		return p
	}
	send(t, h, "push", "p1", push("refs/heads/main", "1234567abc"), "")
	send(t, h, "push", "p2", push("refs/heads/feature", "1234567abc"), "")
	send(t, h, "push", "p3", push("refs/heads/main", "0000000000000000000000000000000000000000"), "")
	if len(f.outbox) != 1 || f.outbox[0].Trigger != "push" || f.outbox[0].PRNumber != 0 {
		t.Fatalf("%+v", f.outbox)
	}
}

func TestInstallationLifecycle(t *testing.T) {
	f := newFake()
	h := handler(f)
	inst := map[string]any{"id": 99, "account": map[string]any{"id": 9, "login": "acme", "type": "Organization"}}
	send(t, h, "installation", "i1", map[string]any{
		"action": "created", "installation": inst,
		"repositories": []map[string]any{{"id": 1, "full_name": "acme/a"}, {"id": 2, "full_name": "acme/b"}},
	}, "")
	if len(f.insts) != 1 || len(f.repos) != 2 {
		t.Fatalf("insts %v repos %v", f.insts, f.repos)
	}
	send(t, h, "installation_repositories", "i2", map[string]any{
		"action": "removed", "installation": inst,
		"repositories_removed": []map[string]any{{"id": 2, "full_name": "acme/b"}},
	}, "")
	if len(f.repos) != 1 {
		t.Fatalf("repo not detached: %v", f.repos)
	}

	// Suspended installations don't scan.
	send(t, h, "installation", "i3", map[string]any{"action": "suspend", "installation": inst}, "")
	send(t, h, "pull_request", "pr1", prPayload("opened"), "")
	if len(f.outbox) != 0 {
		t.Fatal("suspended installation enqueued a scan")
	}
}
