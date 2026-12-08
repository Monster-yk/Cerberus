package api

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/Monster-yk/cerberus/internal/apperr"
	"github.com/Monster-yk/cerberus/internal/store"
)

type fakeGov struct {
	*fakeTenancy
	policies map[string]string
	builtin  bool
	tags     map[uuid.UUID][]string
	rows     []store.FindingRow
}

func (f *fakeGov) ListFindings(_ context.Context, ff store.FindingFilter) ([]store.FindingRow, int, error) {
	if ff.Offset >= len(f.rows) {
		return nil, len(f.rows), nil
	}
	return f.rows[ff.Offset:min(len(f.rows), ff.Offset+ff.Limit)], len(f.rows), nil
}

func (f *fakeGov) ListPolicies(context.Context, uuid.UUID) ([]store.PolicyRow, error) {
	var out []store.PolicyRow
	for n, s := range f.policies {
		out = append(out, store.PolicyRow{Name: n, Source: s, Enabled: true})
	}
	return out, nil
}

func (f *fakeGov) PutPolicy(_ context.Context, _ uuid.UUID, name, src string, _ bool, _ *uuid.UUID) error {
	f.policies[name] = src
	return nil
}

func (f *fakeGov) DeletePolicy(_ context.Context, _ uuid.UUID, name string) error {
	if _, ok := f.policies[name]; !ok {
		return apperr.ErrNotFound
	}
	delete(f.policies, name)
	return nil
}

func (f *fakeGov) BuiltinPolicies(context.Context, uuid.UUID) (bool, error) { return f.builtin, nil }

func (f *fakeGov) SetBuiltinPolicies(_ context.Context, _ uuid.UUID, on bool) error {
	f.builtin = on
	return nil
}

func (f *fakeGov) SetRepoTags(_ context.Context, _, repo uuid.UUID, tags []string) error {
	f.tags[repo] = tags
	return nil
}

func newFakeGov() *fakeGov {
	t, _, _, _ := newFakeTenancy()
	return &fakeGov{fakeTenancy: t, policies: map[string]string{}, builtin: true, tags: map[uuid.UUID][]string{}}
}

func TestPolicyEditorEndpoints(t *testing.T) {
	f := newFakeGov()
	h := dashRouterFor(f, f.org, "admin")
	good := `{"source":"package cerberus.team\nimport rego.v1\ndeny contains \"stop\" if input.branch == \"main\""}`
	if rec := dreq(h, "PUT", "/policies/team.rego", good); rec.Code != http.StatusNoContent {
		t.Fatalf("put: %d %s", rec.Code, rec.Body)
	}
	rec := dreq(h, "PUT", "/policies/team.rego", `{"source":"package cerberus.team\ndeny {"}`)
	if rec.Code != http.StatusUnprocessableEntity || !strings.Contains(rec.Body.String(), `"line"`) {
		t.Fatalf("bad policy: %d %s", rec.Code, rec.Body)
	}
	if rec := dreq(h, "PUT", "/policies/..%2fetc.rego", good); rec.Code != http.StatusBadRequest {
		t.Fatalf("bad name: %d", rec.Code)
	}
	if rec := dreq(dashRouterFor(f, f.org, "member"), "PUT", "/policies/x.rego", good); rec.Code != http.StatusForbidden {
		t.Fatalf("member put: %d", rec.Code)
	}
	// Editor evaluation works for viewers and returns the decision.
	rec = dreq(dashRouterFor(f, f.org, "viewer"), "POST", "/policies/evaluate",
		`{"source":"package cerberus.t\nimport rego.v1\ndeny contains \"main\" if input.branch == \"main\"","input":{"branch":"main"}}`)
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), `"allow":false`) {
		t.Fatalf("evaluate: %d %s", rec.Code, rec.Body)
	}
	rec = dreq(h, "GET", "/policies", "")
	if !strings.Contains(rec.Body.String(), "secrets.rego") || !strings.Contains(rec.Body.String(), "team.rego") {
		t.Fatalf("list: %s", rec.Body)
	}
	if rec := dreq(h, "PUT", "/policy-settings", `{"builtin_enabled":false}`); rec.Code != http.StatusNoContent || f.builtin {
		t.Fatalf("settings: %d", rec.Code)
	}
}

func TestRiskTagsAndReports(t *testing.T) {
	f := newFakeGov()
	repo := uuid.New()
	old := time.Now().Add(-60 * 24 * time.Hour)
	due := old.Add(7 * 24 * time.Hour)
	f.rows = []store.FindingRow{
		{ID: uuid.New(), RepositoryID: repo, Repository: "o/api", Scanner: "deps", RuleID: "CVE-1", Severity: "critical", Status: "open",
			Title: "=HYPERLINK(\"http://evil\")", RiskScore: 95, Overdue: true, DueAt: &due, FirstSeenAt: old, Remediation: "bump"},
		{ID: uuid.New(), RepositoryID: repo, Repository: "o/api", Scanner: "sast", RuleID: "js.x", Severity: "low", Status: "open", Title: "<script>x</script>", RiskScore: 15},
	}
	h := dashRouterFor(f, f.org, "viewer")
	rec := dreq(h, "GET", "/risk", "")
	var out struct {
		OrgScore int `json:"org_score"`
		Overdue  int `json:"overdue"`
		FixFirst []struct {
			Priority float64 `json:"priority"`
		} `json:"fix_first"`
		Repositories []struct{ Score int } `json:"repositories"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil || out.OrgScore < 85 || out.Overdue != 1 || len(out.FixFirst) != 2 || out.FixFirst[0].Priority != 95 {
		t.Fatalf("risk: %s", rec.Body)
	}

	rec = dreq(h, "GET", "/reports/findings.csv", "")
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), `'=HYPERLINK`) {
		t.Fatalf("csv: %s", rec.Body)
	}
	rec = dreq(h, "GET", "/reports/summary.html", "")
	if rec.Code != 200 || strings.Contains(rec.Body.String(), "<script>x") || !strings.Contains(rec.Header().Get("Content-Security-Policy"), "default-src 'none'") {
		t.Fatalf("html: %s", rec.Body)
	}

	if rec := dreq(h, "PUT", "/repositories/"+repo.String()+"/tags", `{"tags":["internet-facing"]}`); rec.Code != http.StatusForbidden {
		t.Fatalf("viewer tags: %d", rec.Code)
	}
	ha := dashRouterFor(f, f.org, "admin")
	if rec := dreq(ha, "PUT", "/repositories/"+repo.String()+"/tags", `{"tags":["Internet-Facing","internet-facing"," critical-asset "]}`); rec.Code != http.StatusNoContent {
		t.Fatalf("tags: %d %s", rec.Code, rec.Body)
	}
	if strings.Join(f.tags[repo], ",") != "internet-facing,critical-asset" {
		t.Fatal(f.tags[repo])
	}
	if rec := dreq(ha, "PUT", "/repositories/"+repo.String()+"/tags", `{"tags":["bad tag!"]}`); rec.Code != http.StatusBadRequest {
		t.Fatalf("bad tag: %d", rec.Code)
	}
}
