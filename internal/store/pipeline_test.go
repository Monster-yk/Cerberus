package store

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/Monster-yk/cerberus/internal/finding"
	"github.com/Monster-yk/cerberus/internal/queue"
	"github.com/Monster-yk/cerberus/internal/scans"
)

type pipelineFixture struct {
	s    *Store
	org  uuid.UUID
	repo uuid.UUID
}

func newPipeline(t *testing.T) pipelineFixture {
	t.Helper()
	s, _ := newTestStore(t)
	org := mustOrg(t, s, "acme")
	r := mustRepo(t, s, org, "acme/api")
	return pipelineFixture{s, org, r.ID}
}

func (p pipelineFixture) request(id string, pr int) queue.ScanRequested {
	return queue.ScanRequested{
		Version: queue.Version, RequestID: id, OrgID: p.org, RepositoryID: p.repo,
		InstallationID: 1, Repo: "acme/api", CommitSHA: "abc1234", Trigger: "pull_request", PRNumber: pr,
	}
}

func (p pipelineFixture) jobsOf(t *testing.T, scanID uuid.UUID) []queue.ScanJob {
	t.Helper()
	rows, err := p.s.pool.Query(context.Background(), `SELECT id, scanner FROM scan_jobs WHERE scan_id = $1 ORDER BY scanner`, scanID)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var out []queue.ScanJob
	for rows.Next() {
		j := queue.ScanJob{ScanID: scanID, OrgID: p.org, RepositoryID: p.repo}
		if err := rows.Scan(&j.JobID, &j.Scanner); err != nil {
			t.Fatal(err)
		}
		out = append(out, j)
	}
	return out
}

func (p pipelineFixture) status(t *testing.T, scanID uuid.UUID) string {
	t.Helper()
	sc, err := p.s.q.GetScanByID(context.Background(), scanID)
	if err != nil {
		t.Fatal(err)
	}
	return sc.Status
}

func TestScheduleIsIdempotentAndQueuesJobs(t *testing.T) {
	p := newPipeline(t)
	ctx := context.Background()
	res, err := p.s.ScheduleScan(ctx, p.request("d1", 7), []string{"fake", "secrets"}, time.Minute)
	if err != nil || res.Jobs != 2 || res.Duplicate {
		t.Fatalf("%+v %v", res, err)
	}
	again, err := p.s.ScheduleScan(ctx, p.request("d1", 7), []string{"fake", "secrets"}, time.Minute)
	if err != nil || !again.Duplicate || again.ScanID != res.ScanID {
		t.Fatalf("%+v %v", again, err)
	}
	var started, jobs int
	_ = p.s.pool.QueryRow(ctx, `SELECT count(*) FILTER (WHERE subject = $1), count(*) FILTER (WHERE subject = $2) FROM outbox`,
		queue.SubjectScanStarted, queue.SubjectJobsLow).Scan(&started, &jobs)
	if started != 1 || jobs != 2 {
		t.Fatalf("outbox started=%d jobs=%d", started, jobs)
	}
	if p.status(t, res.ScanID) != scans.StatusRunning {
		t.Fatal("scan should be running")
	}
}

func TestNewPushSupersedesOlderScan(t *testing.T) {
	p := newPipeline(t)
	ctx := context.Background()
	first, _ := p.s.ScheduleScan(ctx, p.request("d1", 7), []string{"fake"}, time.Minute)
	second, err := p.s.ScheduleScan(ctx, p.request("d2", 7), []string{"fake"}, time.Minute)
	if err != nil || len(second.Superseded) != 1 || second.Superseded[0] != first.ScanID {
		t.Fatalf("%+v %v", second, err)
	}
	if p.status(t, first.ScanID) != scans.StatusCancelled {
		t.Fatal("first scan not cancelled")
	}
	job := p.jobsOf(t, first.ScanID)[0]
	if err := p.s.ClaimJob(ctx, job.JobID, p.org, 10); !errors.Is(err, ErrScanCancelled) {
		t.Fatalf("claiming a cancelled job: %v", err)
	}
	// A different PR is untouched.
	other, _ := p.s.ScheduleScan(ctx, p.request("d3", 8), []string{"fake"}, time.Minute)
	if len(other.Superseded) != 0 {
		t.Fatal("other PR superseded")
	}
}

func TestOrgJobLimitIsExact(t *testing.T) {
	p := newPipeline(t)
	ctx := context.Background()
	res, _ := p.s.ScheduleScan(ctx, p.request("d1", 1), []string{"a", "b", "c"}, time.Minute)
	jobs := p.jobsOf(t, res.ScanID)

	errs := make(chan error, len(jobs))
	for _, j := range jobs {
		go func(j queue.ScanJob) { errs <- p.s.ClaimJob(ctx, j.JobID, p.org, 2) }(j)
	}
	ok, busy := 0, 0
	for range jobs {
		switch err := <-errs; {
		case err == nil:
			ok++
		case errors.Is(err, ErrOrgBusy):
			busy++
		default:
			t.Fatal(err)
		}
	}
	if ok != 2 || busy != 1 {
		t.Fatalf("ok=%d busy=%d, want 2/1", ok, busy)
	}
}

func TestCompleteJobFinishesScanOnce(t *testing.T) {
	p := newPipeline(t)
	ctx := context.Background()
	res, _ := p.s.ScheduleScan(ctx, p.request("d1", 1), []string{"a", "b"}, time.Minute)
	jobs := p.jobsOf(t, res.ScanID)
	for _, j := range jobs {
		if err := p.s.ClaimJob(ctx, j.JobID, p.org, 10); err != nil {
			t.Fatal(err)
		}
	}
	fs := []finding.Finding{{Scanner: "a", RuleID: "r", Title: "t", Severity: "high", File: "x.go", StartLine: 1}}
	finding.AssignFingerprints(fs)

	done, err := p.s.CompleteJob(ctx, jobs[0], fs, nil)
	if err != nil || done {
		t.Fatalf("first job: done=%v err=%v", done, err)
	}
	// Redelivery of a completed job is a no-op.
	if done, err := p.s.CompleteJob(ctx, jobs[0], fs, nil); err != nil || done {
		t.Fatalf("replay: done=%v err=%v", done, err)
	}
	done, err = p.s.CompleteJob(ctx, jobs[1], nil, errors.New("boom"))
	if err != nil || !done {
		t.Fatalf("last job: done=%v err=%v", done, err)
	}
	if p.status(t, res.ScanID) != scans.StatusFailed {
		t.Fatal("scan with a failed job should fail")
	}
	got, _ := p.s.ListScanFindings(ctx, res.ScanID)
	if len(got) != 1 {
		t.Fatalf("findings = %d", len(got))
	}
	if err := p.s.ClaimJob(ctx, jobs[0].JobID, p.org, 10); !errors.Is(err, ErrJobDone) {
		t.Fatalf("claim after done: %v", err)
	}
}

func TestBaselineMarksExistingFindings(t *testing.T) {
	p := newPipeline(t)
	ctx := context.Background()
	mk := func(file string) finding.Finding {
		f := finding.Finding{Scanner: "a", RuleID: "r", Title: "t", Severity: "high", File: file, Snippet: file}
		f.Fingerprint = finding.Fingerprint(f, 0)
		return f
	}
	run := func(req queue.ScanRequested, fs ...finding.Finding) uuid.UUID {
		res, err := p.s.ScheduleScan(ctx, req, []string{"a"}, time.Minute)
		if err != nil {
			t.Fatal(err)
		}
		j := p.jobsOf(t, res.ScanID)[0]
		if err := p.s.ClaimJob(ctx, j.JobID, p.org, 10); err != nil {
			t.Fatal(err)
		}
		if _, err := p.s.CompleteJob(ctx, j, fs, nil); err != nil {
			t.Fatal(err)
		}
		return res.ScanID
	}
	base := p.request("push1", 0)
	base.Trigger = "push"
	run(base, mk("old.go"))
	prScan := run(p.request("pr1", 5), mk("old.go"), mk("new.go"))

	ok, err := p.s.ApplyBaseline(ctx, prScan, p.repo)
	if err != nil || !ok {
		t.Fatalf("ok=%v err=%v", ok, err)
	}
	got, _ := p.s.ListScanFindings(ctx, prScan)
	newCount := 0
	for _, f := range got {
		if f.IsNew {
			newCount++
			if f.FilePath != "new.go" {
				t.Fatalf("wrong finding marked new: %s", f.FilePath)
			}
		}
	}
	if newCount != 1 {
		t.Fatalf("new findings = %d", newCount)
	}
}

func TestBulkInsert10kFindings(t *testing.T) {
	p := newPipeline(t)
	ctx := context.Background()
	res, _ := p.s.ScheduleScan(ctx, p.request("bulk", 1), []string{"a"}, time.Minute)
	j := p.jobsOf(t, res.ScanID)[0]
	_ = p.s.ClaimJob(ctx, j.JobID, p.org, 10)

	fs := make([]finding.Finding, 10_000)
	for i := range fs {
		fs[i] = finding.Finding{Scanner: "a", RuleID: "r", Title: "t", Severity: "low", File: fmt.Sprintf("f%d.go", i), StartLine: i}
	}
	finding.AssignFingerprints(fs)

	start := time.Now()
	if _, err := p.s.CompleteJob(ctx, j, fs, nil); err != nil {
		t.Fatal(err)
	}
	if d := time.Since(start); d > 2*time.Second {
		t.Fatalf("10k findings took %s", d)
	} else {
		t.Logf("10k findings stored in %s", d)
	}
}
