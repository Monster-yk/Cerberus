package store

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/Monster-yk/cerberus/internal/apperr"
	"github.com/Monster-yk/cerberus/internal/finding"
	"github.com/Monster-yk/cerberus/internal/queue"
)

// runScan schedules, claims and completes a one-job scan with fs.
func (p pipelineFixture) runScan(t *testing.T, req queue.ScanRequested, fs ...finding.Finding) uuid.UUID {
	t.Helper()
	ctx := context.Background()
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

func mkFinding(file, sev string) finding.Finding {
	f := finding.Finding{Scanner: "a", RuleID: "r-" + sev, Title: "title " + file, Severity: sev, File: file, Snippet: file, StartLine: 1}
	f.Fingerprint = finding.Fingerprint(f, 0)
	return f
}

func pushReq(p pipelineFixture, id string) queue.ScanRequested {
	r := p.request(id, 0)
	r.Trigger = "push"
	return r
}

func TestListFindingsFiltersSortsAndUsesLatestBaseline(t *testing.T) {
	p := newPipeline(t)
	ctx := context.Background()
	p.runScan(t, pushReq(p, "old"), mkFinding("gone.go", "low"))
	latest := p.runScan(t, pushReq(p, "new"), mkFinding("a.go", "critical"), mkFinding("b.go", "low"), mkFinding("c.go", "high"))
	p.runScan(t, p.request("pr", 3), mkFinding("pr-only.go", "critical")) // PR scans are not in the default view

	rows, total, err := p.s.ListFindings(ctx, FindingFilter{OrgID: p.org})
	if err != nil {
		t.Fatal(err)
	}
	if total != 3 || len(rows) != 3 || rows[0].Severity != "critical" || rows[2].Severity != "low" {
		t.Fatalf("total=%d rows=%+v", total, rows)
	}
	for _, r := range rows {
		if r.ScanID != latest || r.Repository != "acme/api" {
			t.Fatalf("row from wrong scan: %+v", r)
		}
	}

	rows, total, _ = p.s.ListFindings(ctx, FindingFilter{OrgID: p.org, Severity: []string{"high", "low"}, Sort: "-file"})
	if total != 2 || rows[0].File != "c.go" {
		t.Fatalf("filtered: %d %+v", total, rows)
	}
	rows, _, _ = p.s.ListFindings(ctx, FindingFilter{OrgID: p.org, Query: "b.g"})
	if len(rows) != 1 || rows[0].File != "b.go" {
		t.Fatalf("search: %+v", rows)
	}
	// LIKE metacharacters are literal.
	if rows, _, _ := p.s.ListFindings(ctx, FindingFilter{OrgID: p.org, Query: "%"}); len(rows) != 0 {
		t.Fatalf("%% matched everything: %d", len(rows))
	}
	if _, _, err := p.s.ListFindings(ctx, FindingFilter{OrgID: p.org, Sort: "id; DROP TABLE findings"}); err == nil {
		t.Fatal("unknown sort accepted")
	}
	// Other orgs see nothing.
	other := mustOrg(t, p.s, "other")
	if _, total, _ := p.s.ListFindings(ctx, FindingFilter{OrgID: other}); total != 0 {
		t.Fatal("tenant leak")
	}
}

func TestTriageIsRecordedAndInherited(t *testing.T) {
	p := newPipeline(t)
	ctx := context.Background()
	first := p.runScan(t, pushReq(p, "s1"), mkFinding("a.go", "high"), mkFinding("b.go", "low"))
	rows, _, _ := p.s.ListFindings(ctx, FindingFilter{OrgID: p.org, ScanID: &first, Sort: "file"})
	from, err := p.s.SetFindingStatus(ctx, TriageChange{OrgID: p.org, FindingID: rows[0].ID, Status: "false_positive", Comment: "fixture"})
	if err != nil || from != "open" {
		t.Fatalf("from=%q err=%v", from, err)
	}
	if _, err := p.s.SetFindingStatus(ctx, TriageChange{OrgID: p.org, FindingID: rows[0].ID, Status: "closed"}); err == nil {
		t.Fatal("bad status accepted")
	}
	other := mustOrg(t, p.s, "other")
	if _, err := p.s.SetFindingStatus(ctx, TriageChange{OrgID: other, FindingID: rows[0].ID, Status: "fixed"}); !errors.Is(err, apperr.ErrNotFound) {
		t.Fatalf("cross-tenant triage: %v", err)
	}
	ev, err := p.s.FindingEvents(ctx, p.org, rows[0].ID)
	if err != nil || len(ev) != 1 || ev[0].ToStatus != "false_positive" || ev[0].Comment != "fixture" {
		t.Fatalf("events %+v err=%v", ev, err)
	}

	// The same issue in the next scan arrives already triaged.
	second := p.runScan(t, pushReq(p, "s2"), mkFinding("a.go", "high"), mkFinding("b.go", "low"))
	rows, _, _ = p.s.ListFindings(ctx, FindingFilter{OrgID: p.org, ScanID: &second, Sort: "file"})
	if rows[0].Status != "false_positive" || rows[1].Status != "open" {
		t.Fatalf("not inherited: %s %s", rows[0].Status, rows[1].Status)
	}
}

func TestBulkTriage(t *testing.T) {
	p := newPipeline(t)
	ctx := context.Background()
	fs := make([]finding.Finding, 100)
	for i := range fs {
		fs[i] = mkFinding(string(rune('a'+i%26))+uuid.NewString()+".go", "medium")
	}
	scan := p.runScan(t, pushReq(p, "bulk"), fs...)
	rows, _, _ := p.s.ListFindings(ctx, FindingFilter{OrgID: p.org, ScanID: &scan, Limit: 500})
	ids := make([]uuid.UUID, len(rows))
	for i, r := range rows {
		ids[i] = r.ID
	}
	n, err := p.s.BulkSetFindingStatus(ctx, p.org, ids, nil, "wont_fix", "accepted risk")
	if err != nil || n != 100 {
		t.Fatalf("n=%d err=%v", n, err)
	}
	if n, _ := p.s.BulkSetFindingStatus(ctx, p.org, ids, nil, "wont_fix", ""); n != 0 {
		t.Fatalf("no-op bulk changed %d", n)
	}
	other := mustOrg(t, p.s, "other")
	if n, _ := p.s.BulkSetFindingStatus(ctx, other, ids, nil, "open", ""); n != 0 {
		t.Fatal("cross-tenant bulk triage")
	}
	_, total, _ := p.s.ListFindings(ctx, FindingFilter{OrgID: p.org, Status: []string{"wont_fix"}})
	if total != 100 {
		t.Fatalf("total=%d", total)
	}
}

func TestOverviewSummariesAndScanState(t *testing.T) {
	p := newPipeline(t)
	ctx := context.Background()
	scan := p.runScan(t, pushReq(p, "o"), mkFinding("a.go", "critical"), mkFinding("b.go", "high"), mkFinding("c.go", "high"))
	mustRepo(t, p.s, p.org, "acme/unscanned")

	o, err := p.s.Overview(ctx, p.org)
	if err != nil {
		t.Fatal(err)
	}
	if o.OpenCritical != 1 || o.OpenHigh != 2 || o.ReposCovered != 1 || o.ReposTotal != 2 || o.MeanTimeToFixH != nil {
		t.Fatalf("%+v", o)
	}
	rs, err := p.s.RepoSummaries(ctx, p.org)
	if err != nil || len(rs) != 2 || rs[0].Name != "acme/api" || rs[0].Critical != 1 || rs[1].LastScanAt != nil {
		t.Fatalf("%+v err=%v", rs, err)
	}
	st, err := p.s.ScanState(ctx, p.org, scan)
	if err != nil || st.Status != "succeeded" || st.JobsDone != 1 || st.JobsTotal != 1 || st.Findings != 3 {
		t.Fatalf("%+v err=%v", st, err)
	}
	hist, err := p.s.ListScanRows(ctx, p.org, nil, "succeeded", 10, 0)
	if err != nil || len(hist) != 1 || hist[0].Findings != 3 {
		t.Fatalf("%+v err=%v", hist, err)
	}
	if err := p.s.RefreshStats(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := p.s.Trend(ctx, p.org, time.Now().AddDate(0, 0, -30)); err != nil {
		t.Fatal(err)
	}
}

func TestSessionsAPIKeysAuditSettings(t *testing.T) {
	p := newPipeline(t)
	ctx := context.Background()
	u, err := p.s.UpsertGitHubUser(ctx, GitHubUser{ID: 42, Login: "octo"})
	if err != nil {
		t.Fatal(err)
	}
	if u2, _ := p.s.UpsertGitHubUser(ctx, GitHubUser{ID: 42, Login: "octo-renamed"}); u2.ID != u.ID || u2.Login != "octo-renamed" {
		t.Fatal("upsert created a second user")
	}
	if err := p.s.EnsureMembership(ctx, p.org, u.ID, "member"); err != nil {
		t.Fatal(err)
	}
	if role, _ := p.s.Role(ctx, p.org, u.ID); role != "member" {
		t.Fatalf("role %q", role)
	}

	if err := p.s.CreateSession(ctx, "raw-id", u.ID, &p.org, time.Now().Add(time.Hour), "127.0.0.1", "test"); err != nil {
		t.Fatal(err)
	}
	var stored []byte
	_ = p.s.pool.QueryRow(ctx, `SELECT id_hash FROM sessions`).Scan(&stored)
	if string(stored) == "raw-id" || len(stored) != 32 {
		t.Fatal("session ID stored in clear")
	}
	if sess, err := p.s.GetSession(ctx, "raw-id"); err != nil || sess.UserID != u.ID {
		t.Fatal(err)
	}
	_ = p.s.DeleteSession(ctx, "raw-id")
	if _, err := p.s.GetSession(ctx, "raw-id"); !errors.Is(err, apperr.ErrNotFound) {
		t.Fatal("deleted session still valid")
	}

	id, _, err := p.s.CreateAPIKey(ctx, p.org, &u.ID, "ci", "cerb_secret", "cerb_sec", []string{"read"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	k, err := p.s.APIKeyByHash(ctx, HashToken("cerb_secret"))
	if err != nil || k.ID != id {
		t.Fatal(err)
	}
	if err := p.s.RevokeAPIKey(ctx, p.org, id); err != nil {
		t.Fatal(err)
	}
	if k, _ := p.s.APIKeyByHash(ctx, HashToken("cerb_secret")); k.RevokedAt == nil {
		t.Fatal("not revoked")
	}

	if err := p.s.Audit(ctx, AuditEntry{OrgID: &p.org, ActorID: &u.ID, Action: "api_key.create", Metadata: map[string]any{"n": 1}}); err != nil {
		t.Fatal(err)
	}
	if rows, _ := p.s.ListAudit(ctx, p.org, "api_key.create", nil, 10); len(rows) != 1 || rows[0].ActorLogin != "octo-renamed" {
		t.Fatalf("%+v", rows)
	}

	ns, _ := p.s.GetNotificationSettings(ctx, p.org)
	if ns.Enabled || ns.MinSeverity != "high" {
		t.Fatalf("defaults %+v", ns)
	}
	_ = p.s.SaveNotificationSettings(ctx, p.org, NotificationSettings{Enabled: true, MinSeverity: "critical", EmailTo: []string{"a@b.c"}})
	if ns, _ := p.s.GetNotificationSettings(ctx, p.org); !ns.Enabled || ns.EmailTo[0] != "a@b.c" {
		t.Fatalf("%+v", ns)
	}

	if err := p.s.SaveRepoSettings(ctx, p.org, p.repo, RepoSettings{FailOn: "critical", EnabledScanners: []string{"secrets"}, IgnoredPaths: []string{"vendor/"}}); err != nil {
		t.Fatal(err)
	}
	_ = p.s.SetRule(ctx, p.org, p.repo, "generic-api-key", false)
	rs, err := p.s.GetRepoSettings(ctx, p.org, p.repo)
	if err != nil || rs.FailOn != "critical" || !rs.DisabledRules["generic-api-key"] || rs.IgnoredPaths[0] != "vendor/" {
		t.Fatalf("%+v err=%v", rs, err)
	}
	if err := p.s.SetRule(ctx, mustOrg(t, p.s, "other"), p.repo, "x", false); !errors.Is(err, apperr.ErrNotFound) {
		t.Fatal("cross-tenant rule toggle")
	}
}
