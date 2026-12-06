package grpcx_test

import (
	"context"
	"io"
	"log/slog"
	"net"
	"testing"

	"github.com/google/uuid"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/grpc/test/bufconn"

	"github.com/Monster-yk/cerberus/internal/apperr"
	"github.com/Monster-yk/cerberus/internal/finding"
	findingsv1 "github.com/Monster-yk/cerberus/internal/gen/cerberus/findings/v1"
	"github.com/Monster-yk/cerberus/internal/grpcx"
	"github.com/Monster-yk/cerberus/internal/httpx"
	"github.com/Monster-yk/cerberus/internal/notifier"
	"github.com/Monster-yk/cerberus/internal/queue"
	"github.com/Monster-yk/cerberus/internal/report"
)

type fakeFindings struct{ items []notifier.Stored }

func (f fakeFindings) ListScanFindings(context.Context, uuid.UUID) ([]notifier.Stored, error) {
	return f.items, nil
}

type fakeStore struct {
	job      queue.ScanJob
	got      []finding.Finding
	gotErr   error
	sawReqID string
}

func (f *fakeStore) JobRef(ctx context.Context, id uuid.UUID) (queue.ScanJob, error) {
	f.sawReqID = httpx.RequestIDFrom(ctx)
	if id != f.job.JobID {
		return queue.ScanJob{}, apperr.ErrNotFound
	}
	return f.job, nil
}

func (f *fakeStore) CompleteJob(_ context.Context, _ queue.ScanJob, fs []finding.Finding, err error) (bool, error) {
	f.got, f.gotErr = fs, err
	return true, nil
}

func setup(t *testing.T, items []notifier.Stored, st *fakeStore, serverToken, clientToken string) *grpc.ClientConn {
	t.Helper()
	lis := bufconn.Listen(1 << 20)
	srv := grpc.NewServer(grpcx.ServerInterceptors(slog.New(slog.NewTextHandler(io.Discard, nil)), serverToken))
	findingsv1.RegisterFindingsServiceServer(srv, &grpcx.Server{Findings: fakeFindings{items}, Store: st})
	go func() { _ = srv.Serve(lis) }()
	t.Cleanup(srv.Stop)
	cc, err := grpcx.Dial("passthrough:///bufnet", clientToken,
		grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) { return lis.DialContext(ctx) }))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cc.Close() })
	return cc
}

func TestListPagesThroughEverything(t *testing.T) {
	items := make([]notifier.Stored, 1500)
	for i := range items {
		items[i] = notifier.Stored{ID: uuid.New(), Item: report.Item{
			Finding: finding.Finding{Scanner: "fake", RuleID: "r", Severity: finding.High, File: "a.go", StartLine: i},
			IsNew:   i%2 == 0,
		}}
	}
	c := grpcx.NewClient(setup(t, items, &fakeStore{}, "", ""))
	got, err := c.ListScanFindings(context.Background(), uuid.New())
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != len(items) || got[1499].ID != items[1499].ID || got[2].Severity != finding.High || !got[2].IsNew {
		t.Fatalf("round trip mismatch: %d items", len(got))
	}
}

func TestUpsertValidatesAndStores(t *testing.T) {
	st := &fakeStore{job: queue.ScanJob{JobID: uuid.New(), Scanner: "secrets"}}
	c := grpcx.NewClient(setup(t, nil, st, "", ""))
	ctx := httpx.WithRequestID(context.Background(), "req-123")

	_, err := c.UpsertFindings(ctx, &findingsv1.UpsertFindingsRequest{JobId: st.job.JobID.String(),
		Findings: []*findingsv1.Finding{{RuleId: "r", File: "x"}}})
	if status.Code(err) != codes.InvalidArgument {
		t.Fatalf("missing severity: want InvalidArgument, got %v", err)
	}

	resp, err := c.UpsertFindings(ctx, &findingsv1.UpsertFindingsRequest{JobId: st.job.JobID.String(),
		Findings: []*findingsv1.Finding{{Scanner: "spoofed", RuleId: "r", File: "x", Severity: findingsv1.Severity_SEVERITY_LOW}}})
	if err != nil {
		t.Fatal(err)
	}
	if resp.GetStored() != 1 || !resp.GetScanCompleted() {
		t.Fatalf("resp = %v", resp)
	}
	if st.got[0].Scanner != "secrets" || st.got[0].Fingerprint == "" {
		t.Fatalf("scanner not forced or no fingerprint: %+v", st.got[0])
	}
	if st.sawReqID != "req-123" {
		t.Fatalf("request id not propagated: %q", st.sawReqID)
	}

	_, err = c.UpsertFindings(ctx, &findingsv1.UpsertFindingsRequest{JobId: uuid.NewString()})
	if status.Code(err) != codes.NotFound {
		t.Fatalf("unknown job: want NotFound, got %v", err)
	}
}

func TestAuth(t *testing.T) {
	bad := findingsv1.NewFindingsServiceClient(setup(t, nil, &fakeStore{}, "s3cret", "wrong"))
	_, err := bad.ListFindings(context.Background(), &findingsv1.ListFindingsRequest{ScanId: uuid.NewString()})
	if status.Code(err) != codes.Unauthenticated {
		t.Fatalf("want Unauthenticated, got %v", err)
	}
	good := findingsv1.NewFindingsServiceClient(setup(t, nil, &fakeStore{}, "s3cret", "s3cret"))
	var hdr metadata.MD
	if _, err := good.ListFindings(context.Background(), &findingsv1.ListFindingsRequest{ScanId: uuid.NewString()}, grpc.Header(&hdr)); err != nil {
		t.Fatal(err)
	}
	if len(hdr.Get("x-request-id")) == 0 {
		t.Fatal("server should return a request id")
	}
}
