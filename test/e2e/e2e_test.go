// Package e2e runs the whole pipeline in one process against real Postgres,
// an embedded NATS server and a fake GitHub:
//
//	webhook -> ingest -> outbox -> scheduler -> worker (fake scanner)
//	        -> notifier (findings over gRPC) -> check run + PR comment
//
// It needs CERBERUS_TEST_DATABASE_URL (CI provides one) and is skipped otherwise.
package e2e

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"google.golang.org/grpc"

	"github.com/Monster-yk/cerberus/internal/archive"
	findingsv1 "github.com/Monster-yk/cerberus/internal/gen/cerberus/findings/v1"
	"github.com/Monster-yk/cerberus/internal/github"
	"github.com/Monster-yk/cerberus/internal/github/githubtest"
	"github.com/Monster-yk/cerberus/internal/grpcx"
	"github.com/Monster-yk/cerberus/internal/httpx"
	"github.com/Monster-yk/cerberus/internal/ingest"
	"github.com/Monster-yk/cerberus/internal/notifier"
	"github.com/Monster-yk/cerberus/internal/outbox"
	"github.com/Monster-yk/cerberus/internal/queue"
	"github.com/Monster-yk/cerberus/internal/queue/natstest"
	"github.com/Monster-yk/cerberus/internal/report"
	"github.com/Monster-yk/cerberus/internal/scanner"
	"github.com/Monster-yk/cerberus/internal/scanner/fake"
	"github.com/Monster-yk/cerberus/internal/scanner/secrets"
	"github.com/Monster-yk/cerberus/internal/scheduler"
	"github.com/Monster-yk/cerberus/internal/store"
	"github.com/Monster-yk/cerberus/internal/worker"
)

const (
	secret = "e2e-secret"
	token  = "e2e-internal-token"
	repo   = "acme/api"
	sha    = "abc1234abc1234abc1234abc1234abc1234abc12"
)

func TestPullRequestToCheckRun(t *testing.T) {
	dbURL := os.Getenv("CERBERUS_TEST_DATABASE_URL")
	if dbURL == "" {
		t.Skip("set CERBERUS_TEST_DATABASE_URL to run the end-to-end test")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	if testing.Verbose() {
		log = slog.New(slog.NewTextHandler(os.Stderr, nil))
	}

	// Postgres, fresh schema.
	pool, err := store.NewPool(ctx, dbURL, store.PoolOptions{MaxConns: 10})
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	if err := store.MigrateReset(ctx, pool); err != nil {
		t.Fatal(err)
	}
	if err := store.MigrateUp(ctx, pool); err != nil {
		t.Fatal(err)
	}
	st := store.New(pool)

	// NATS.
	q, err := queue.Connect(ctx, natstest.Start(t), "e2e")
	if err != nil {
		t.Fatal(err)
	}
	defer q.Close()

	// Fake GitHub with the repository contents and the PR diff.
	gh := githubtest.New()
	defer gh.Close()
	fakeKey := "AK" + "IA" + "Z7Q2M4K8P1X9R3T6" // built at runtime so no key-shaped literal is committed
	gh.SetTarball(repo, sha, map[string]string{"main.go": "package main\n\nfunc main() {}\n", "config.env": "AWS_KEY=" + fakeKey + "\n"})
	gh.SetPRFiles(repo, 7, map[string]string{"main.go": "@@ -0,0 +1,3 @@\n+package main\n+\n+func main() {}\n", "config.env": "@@ -0,0 +1 @@\n+AWS_KEY=" + fakeKey + "\n"})
	ghClient := github.NewClient(github.NewAppAuth(1, gh.Key, gh.URL, httpx.NewClient(10*time.Second)), gh.URL, httpx.NewClient(0))

	// gRPC Findings service (as the API runs it).
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	gsrv := grpc.NewServer(grpcx.ServerInterceptors(log, token))
	findingsv1.RegisterFindingsServiceServer(gsrv, &grpcx.Server{Findings: notifier.PGFindings{Store: st}, Store: st})
	go func() { _ = gsrv.Serve(lis) }()
	defer gsrv.Stop()
	cc, err := grpcx.Dial(lis.Addr().String(), token)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = cc.Close() }()

	// Background services.
	go (&outbox.Relay{Store: st, Publisher: q, Logger: log, Interval: 50 * time.Millisecond}).Run(ctx)
	sched := &scheduler.Scheduler{Store: st, Scanners: []string{"fake", "secrets"}, JobTimeout: time.Minute, Logger: log}
	w := &worker.Worker{
		Store:       st,
		Fetcher:     worker.GitHubFetcher{Client: ghClient, MaxBytes: 10 << 20, Limits: archive.DefaultLimits},
		Scanners:    scanner.NewRegistry(fake.Scanner{}, secrets.New(nil)),
		Logger:      log,
		OrgJobLimit: 4,
		MaxDeliver:  3,
		WorkDir:     t.TempDir(),
	}
	n := &notifier.Notifier{Store: st, Findings: grpcx.NewClient(cc), GitHub: ghClient, CheckName: "Cerberus", Logger: log}
	consume := func(specs []queue.ConsumerSpec, h queue.Handler) {
		go func() {
			if err := q.Consume(ctx, queue.ConsumeOptions{Consumers: specs, Concurrency: 2, Logger: log}, h); err != nil && ctx.Err() == nil {
				t.Errorf("consumer stopped: %v", err)
			}
		}()
	}
	consume([]queue.ConsumerSpec{{Durable: "scheduler", Subject: queue.SubjectScanRequested, MaxDeliver: 5}}, sched.Handle)
	consume([]queue.ConsumerSpec{
		{Durable: "worker-high", Subject: queue.SubjectJobsHigh, MaxDeliver: 3, AckWait: time.Minute},
		{Durable: "worker-low", Subject: queue.SubjectJobsLow, MaxDeliver: 3, AckWait: time.Minute},
	}, w.Handle)
	consume([]queue.ConsumerSpec{
		{Durable: "notifier-started", Subject: queue.SubjectScanStarted, MaxDeliver: 5},
		{Durable: "notifier-completed", Subject: queue.SubjectScanCompleted, MaxDeliver: 5},
	}, n.Handle)

	// The webhook.
	ing := httptest.NewServer(httpx.RequestID(httpx.WithLogger(log)(ingest.Handler{Secret: []byte(secret), Store: ingest.PGStore{Store: st}})))
	defer ing.Close()
	body, _ := json.Marshal(map[string]any{
		"action": "opened", "number": 7,
		"pull_request": map[string]any{
			"number": 7,
			"head":   map[string]any{"ref": "feat", "sha": sha},
			"base":   map[string]any{"ref": "main", "sha": "def5678def5678def5678def5678def5678def56"},
		},
		"repository": map[string]any{
			"id": 42, "full_name": repo, "default_branch": "main",
			"owner": map[string]any{"id": 9, "login": "acme", "type": "Organization"},
		},
		"installation": map[string]any{"id": 99},
	})
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, ing.URL, bytes.NewReader(body))
	req.Header.Set("X-GitHub-Event", "pull_request")
	req.Header.Set("X-GitHub-Delivery", "e2e-delivery-1")
	req.Header.Set("X-Hub-Signature-256", github.Sign([]byte(secret), body))
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusAccepted {
		t.Fatalf("webhook status %d", resp.StatusCode)
	}

	// Wait for the completed check run and the PR comment.
	for {
		var done *githubtest.CheckRun
		for _, cr := range gh.CheckRuns() {
			if cr.Repo == repo && cr.HeadSHA == sha && cr.Status == "completed" {
				done = &cr
			}
		}
		comments := gh.Comments()
		if done != nil && len(comments) > 0 {
			if done.Conclusion == "" {
				t.Fatalf("check run has no conclusion: %+v", done)
			}
			if !strings.Contains(comments[0].Body, report.Marker) || comments[0].Number != 7 {
				t.Fatalf("unexpected comment: %+v", comments[0])
			}
			if !strings.Contains(comments[0].Body, "aws-access-key-id") || strings.Contains(comments[0].Body, fakeKey) {
				t.Fatalf("comment should name the leaked key's rule without the key:\n%s", comments[0].Body)
			}
			if done.Conclusion != "failure" {
				t.Fatalf("a new high-severity secret should fail the check, got %s", done.Conclusion)
			}
			var stored int
			if err := pool.QueryRow(ctx, `SELECT count(*) FROM findings WHERE rule_id = 'aws-access-key-id' AND snippet NOT LIKE '%' || $1 || '%'`, fakeKey).Scan(&stored); err != nil || stored != 1 {
				t.Fatalf("stored redacted findings = %d (%v)", stored, err)
			}
			return
		}
		select {
		case <-ctx.Done():
			t.Fatalf("timed out; check runs %+v comments %d", gh.CheckRuns(), len(comments))
		case <-time.After(100 * time.Millisecond):
		}
	}
}
