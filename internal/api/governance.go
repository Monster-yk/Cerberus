package api

import (
	"context"
	"encoding/csv"
	"errors"
	"fmt"
	"html/template"
	"net/http"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"

	"github.com/Monster-yk/cerberus/internal/apperr"
	"github.com/Monster-yk/cerberus/internal/auth"
	"github.com/Monster-yk/cerberus/internal/finding"
	"github.com/Monster-yk/cerberus/internal/httpx"
	"github.com/Monster-yk/cerberus/internal/policy"
	"github.com/Monster-yk/cerberus/internal/risk"
	"github.com/Monster-yk/cerberus/internal/store"
)

// GovernanceStore backs policies, risk and reports.
type GovernanceStore interface {
	ListPolicies(ctx context.Context, org uuid.UUID) ([]store.PolicyRow, error)
	PutPolicy(ctx context.Context, org uuid.UUID, name, src string, enabled bool, by *uuid.UUID) error
	DeletePolicy(ctx context.Context, org uuid.UUID, name string) error
	BuiltinPolicies(ctx context.Context, org uuid.UUID) (bool, error)
	SetBuiltinPolicies(ctx context.Context, org uuid.UUID, on bool) error
	SetRepoTags(ctx context.Context, org, repo uuid.UUID, tags []string) error
}

type governance struct {
	dash
	gs GovernanceStore
}

func (h governance) mount(r chi.Router) {
	r.Get("/policies", h.policies)
	r.Put("/policies/{name}", h.putPolicy)
	r.Delete("/policies/{name}", h.deletePolicy)
	r.Put("/policy-settings", h.putPolicySettings)
	r.Post("/policies/evaluate", h.evaluate)
	r.Put("/repositories/{id}/tags", h.putTags)
	r.Get("/risk", h.risk)
	r.Get("/reports/findings.csv", h.csvReport)
	r.Get("/reports/summary.html", h.htmlReport)
}

var policyNameRE = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,62}\.rego$`)

func (h governance) policies(w http.ResponseWriter, r *http.Request) {
	if err := auth.Authorize(r.Context(), auth.PolicyRead); err != nil {
		writeError(w, r, err)
		return
	}
	org := auth.OrgID(r.Context())
	ps, err := h.gs.ListPolicies(r.Context(), org)
	if err != nil {
		writeError(w, r, err)
		return
	}
	on, err := h.gs.BuiltinPolicies(r.Context(), org)
	if err != nil {
		writeError(w, r, err)
		return
	}
	type named struct {
		Name   string `json:"name"`
		Source string `json:"source"`
	}
	var builtins []named
	for n, src := range policy.Builtin() {
		builtins = append(builtins, named{n, src})
	}
	sort.Slice(builtins, func(i, j int) bool { return builtins[i].Name < builtins[j].Name })
	httpx.WriteJSON(w, http.StatusOK, map[string]any{"builtin_enabled": on, "builtin": builtins, "items": nonNil(ps)})
}

// compileProblem writes a 422 with positioned errors for the editor.
func compileProblem(w http.ResponseWriter, err error) bool {
	var ce *policy.CompileError
	if errors.As(err, &ce) {
		httpx.WriteJSON(w, http.StatusUnprocessableEntity, map[string]any{"title": "Policy does not compile", "errors": ce.Errors})
		return true
	}
	return false
}

func (h governance) putPolicy(w http.ResponseWriter, r *http.Request) {
	if err := auth.Authorize(r.Context(), auth.PolicyWrite); err != nil {
		writeError(w, r, err)
		return
	}
	name := chi.URLParam(r, "name")
	if !policyNameRE.MatchString(name) {
		writeError(w, r, apperr.Invalid("name", "must look like my-policy.rego (lowercase, digits, - and _)"))
		return
	}
	var in struct {
		Source  string `json:"source"`
		Enabled *bool  `json:"enabled"`
	}
	if err := httpx.DecodeJSON(w, r, &in); err != nil {
		httpx.BadRequest(w, r, err.Error(), nil)
		return
	}
	enabled := in.Enabled == nil || *in.Enabled
	if _, err := policy.Compile(r.Context(), map[string]string{name: in.Source}); err != nil {
		if !compileProblem(w, err) {
			writeError(w, r, apperr.Invalid("source", err.Error()))
		}
		return
	}
	p := principal(r)
	if err := h.gs.PutPolicy(r.Context(), p.OrgID, name, in.Source, enabled, p.UserID); err != nil {
		writeError(w, r, err)
		return
	}
	h.audit1(r, "policy.put", "policy", name, map[string]any{"enabled": enabled})
	w.WriteHeader(http.StatusNoContent)
}

func (h governance) deletePolicy(w http.ResponseWriter, r *http.Request) {
	if err := auth.Authorize(r.Context(), auth.PolicyWrite); err != nil {
		writeError(w, r, err)
		return
	}
	name := chi.URLParam(r, "name")
	if err := h.gs.DeletePolicy(r.Context(), auth.OrgID(r.Context()), name); err != nil {
		writeError(w, r, err)
		return
	}
	h.audit1(r, "policy.delete", "policy", name, nil)
	w.WriteHeader(http.StatusNoContent)
}

func (h governance) putPolicySettings(w http.ResponseWriter, r *http.Request) {
	if err := auth.Authorize(r.Context(), auth.PolicyWrite); err != nil {
		writeError(w, r, err)
		return
	}
	var in struct {
		BuiltinEnabled bool `json:"builtin_enabled"`
	}
	if err := httpx.DecodeJSON(w, r, &in); err != nil {
		httpx.BadRequest(w, r, err.Error(), nil)
		return
	}
	if err := h.gs.SetBuiltinPolicies(r.Context(), auth.OrgID(r.Context()), in.BuiltinEnabled); err != nil {
		writeError(w, r, err)
		return
	}
	h.audit1(r, "policy.builtin", "org", auth.OrgID(r.Context()).String(), map[string]any{"enabled": in.BuiltinEnabled})
	w.WriteHeader(http.StatusNoContent)
}

// evaluate runs a policy against sample input for the editor. It compiles
// the submitted source alone (or the built-ins when source is empty), so it
// never touches stored data and is safe for any policy reader.
func (h governance) evaluate(w http.ResponseWriter, r *http.Request) {
	if err := auth.Authorize(r.Context(), auth.PolicyRead); err != nil {
		writeError(w, r, err)
		return
	}
	var in struct {
		Source string       `json:"source"`
		Input  policy.Input `json:"input"`
	}
	if err := httpx.DecodeJSON(w, r, &in); err != nil {
		httpx.BadRequest(w, r, err.Error(), nil)
		return
	}
	if len(in.Input.Findings) > 1000 {
		writeError(w, r, apperr.Invalid("input.findings", "at most 1000 findings"))
		return
	}
	mods := map[string]string{"editor.rego": in.Source}
	if strings.TrimSpace(in.Source) == "" {
		mods = policy.Builtin()
	}
	e, err := policy.Compile(r.Context(), mods)
	if err != nil {
		if !compileProblem(w, err) {
			writeError(w, r, apperr.Invalid("source", err.Error()))
		}
		return
	}
	d, err := e.Evaluate(r.Context(), in.Input)
	if err != nil {
		httpx.WriteJSON(w, http.StatusUnprocessableEntity, map[string]any{"title": "Policy evaluation failed",
			"errors": []policy.Error{{File: "editor.rego", Message: err.Error()}}})
		return
	}
	httpx.WriteJSON(w, http.StatusOK, d)
}

var tagRE = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,39}$`)

func (h governance) putTags(w http.ResponseWriter, r *http.Request) {
	if err := auth.Authorize(r.Context(), auth.ReposSettings); err != nil {
		writeError(w, r, err)
		return
	}
	id, err := uuidParam(r, "id")
	if err != nil {
		writeError(w, r, err)
		return
	}
	var in struct {
		Tags []string `json:"tags"`
	}
	if err := httpx.DecodeJSON(w, r, &in); err != nil {
		httpx.BadRequest(w, r, err.Error(), nil)
		return
	}
	if len(in.Tags) > 20 {
		writeError(w, r, apperr.Invalid("tags", "at most 20 tags"))
		return
	}
	seen := map[string]bool{}
	tags := []string{}
	for _, t := range in.Tags {
		t = strings.ToLower(strings.TrimSpace(t))
		if !tagRE.MatchString(t) {
			writeError(w, r, apperr.Invalid("tags", fmt.Sprintf("%q: use lowercase letters, digits and -", t)))
			return
		}
		if !seen[t] {
			seen[t] = true
			tags = append(tags, t)
		}
	}
	if err := h.gs.SetRepoTags(r.Context(), auth.OrgID(r.Context()), id, tags); err != nil {
		writeError(w, r, err)
		return
	}
	h.audit1(r, "repository.tags", "repository", id.String(), map[string]any{"tags": tags})
	w.WriteHeader(http.StatusNoContent)
}

// openFindings loads up to max open findings of the latest scans.
func (h governance) openFindings(ctx context.Context, org uuid.UUID, repo *uuid.UUID, limit int) ([]store.FindingRow, error) {
	var all []store.FindingRow
	for off := 0; off < limit; off += 500 {
		rows, total, err := h.st.ListFindings(ctx, store.FindingFilter{OrgID: org, RepositoryID: repo, Status: []string{"open"}, Limit: 500, Offset: off})
		if err != nil {
			return nil, err
		}
		all = append(all, rows...)
		if off+500 >= total {
			break
		}
	}
	return all, nil
}

type repoRisk struct {
	RepositoryID uuid.UUID `json:"repository_id"`
	Repository   string    `json:"repository"`
	Score        int       `json:"score"`
	Open         int       `json:"open"`
	Overdue      int       `json:"overdue"`
}

func (h governance) risk(w http.ResponseWriter, r *http.Request) {
	if err := auth.Authorize(r.Context(), auth.ReportsRead); err != nil {
		writeError(w, r, err)
		return
	}
	repo, err := optUUID(r, "repository_id")
	if err != nil {
		writeError(w, r, err)
		return
	}
	rows, err := h.openFindings(r.Context(), auth.OrgID(r.Context()), repo, 5000)
	if err != nil {
		writeError(w, r, err)
		return
	}
	byRepo := map[uuid.UUID]*repoRisk{}
	scores := map[uuid.UUID][]int{}
	var all []int
	overdue := 0
	for _, f := range rows {
		rr := byRepo[f.RepositoryID]
		if rr == nil {
			rr = &repoRisk{RepositoryID: f.RepositoryID, Repository: f.Repository}
			byRepo[f.RepositoryID] = rr
		}
		rr.Open++
		if f.Overdue {
			rr.Overdue++
			overdue++
		}
		scores[f.RepositoryID] = append(scores[f.RepositoryID], f.RiskScore)
		all = append(all, f.RiskScore)
	}
	repos := make([]repoRisk, 0, len(byRepo))
	for id, rr := range byRepo {
		rr.Score = risk.Aggregate(scores[id])
		repos = append(repos, *rr)
	}
	sort.Slice(repos, func(i, j int) bool { return repos[i].Score > repos[j].Score })
	fix := risk.FixFirst(rows,
		func(f store.FindingRow) risk.Score { return risk.Score{Total: f.RiskScore} },
		func(f store.FindingRow) float64 {
			return risk.Effort(finding.Finding{Scanner: f.Scanner, RuleID: f.RuleID, Remediation: f.Remediation})
		}, 10)
	httpx.WriteJSON(w, http.StatusOK, map[string]any{
		"org_score": risk.Aggregate(all), "open": len(rows), "overdue": overdue,
		"repositories": repos, "fix_first": fix, "sla_days": slaDays(),
	})
}

func slaDays() map[string]int {
	out := map[string]int{}
	for sev, d := range risk.SLA {
		out[sev] = int(d.Hours() / 24)
	}
	return out
}

func (h governance) reportRows(w http.ResponseWriter, r *http.Request) ([]store.FindingRow, bool) {
	if err := auth.Authorize(r.Context(), auth.ReportsRead); err != nil {
		writeError(w, r, err)
		return nil, false
	}
	f, err := findingFilter(r)
	if err != nil {
		writeError(w, r, err)
		return nil, false
	}
	var all []store.FindingRow
	for off := 0; off < 10000; off += 500 {
		f.Limit, f.Offset = 500, off
		rows, total, err := h.st.ListFindings(r.Context(), f)
		if err != nil {
			writeError(w, r, err)
			return nil, false
		}
		all = append(all, rows...)
		if off+500 >= total {
			break
		}
	}
	return all, true
}

// csvCell neutralises spreadsheet formula injection (=, +, -, @ prefixes).
func csvCell(s string) string {
	if s != "" && strings.ContainsRune("=+-@\t\r", rune(s[0])) {
		return "'" + s
	}
	return s
}

func (h governance) csvReport(w http.ResponseWriter, r *http.Request) {
	rows, ok := h.reportRows(w, r)
	if !ok {
		return
	}
	w.Header().Set("Content-Type", "text/csv; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="cerberus-findings.csv"`)
	cw := csv.NewWriter(w)
	_ = cw.Write([]string{"id", "repository", "scanner", "rule_id", "severity", "risk_score", "status", "title", "file", "line", "cwe", "first_seen", "due", "overdue"})
	for _, f := range rows {
		due := ""
		if f.DueAt != nil {
			due = f.DueAt.Format(time.DateOnly)
		}
		_ = cw.Write([]string{f.ID.String(), csvCell(f.Repository), f.Scanner, csvCell(f.RuleID), f.Severity, strconv.Itoa(f.RiskScore), f.Status,
			csvCell(f.Title), csvCell(f.File), strconv.Itoa(int(f.Line)), f.CWE, f.FirstSeenAt.Format(time.DateOnly), due, strconv.FormatBool(f.Overdue)})
	}
	cw.Flush()
}

var reportTmpl = template.Must(template.New("r").Parse(`<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>Cerberus security report</title>
<style>
body{font:14px/1.45 system-ui,sans-serif;margin:2rem;color:#111}
h1{font-size:1.5rem;margin:0 0 .25rem}table{border-collapse:collapse;width:100%;margin-top:1rem}
th,td{border-bottom:1px solid #ddd;padding:.35rem .5rem;text-align:left;vertical-align:top}
th{background:#f5f5f5}.sev-critical{color:#b91c1c;font-weight:600}.sev-high{color:#c2410c;font-weight:600}
.kpi{display:inline-block;margin-right:2rem}.kpi b{font-size:1.4rem;display:block}.overdue{color:#b91c1c}
@media print{body{margin:0}a{color:inherit;text-decoration:none}}
</style></head><body>
<h1>Security report</h1>
<p>Generated {{.Generated}} · {{len .Rows}} finding(s)</p>
<div><span class="kpi"><b>{{.Score}}</b>risk score</span><span class="kpi"><b>{{.Critical}}</b>critical</span>
<span class="kpi"><b>{{.High}}</b>high</span><span class="kpi"><b>{{.Overdue}}</b>overdue</span></div>
<table><thead><tr><th>Severity</th><th>Risk</th><th>Repository</th><th>Finding</th><th>Location</th><th>Status</th><th>Due</th></tr></thead><tbody>
{{range .Rows}}<tr><td class="sev-{{.Severity}}">{{.Severity}}</td><td>{{.RiskScore}}</td><td>{{.Repository}}</td>
<td>{{.Title}}<br><small>{{.RuleID}} {{.CWE}}</small></td><td><code>{{.File}}:{{.Line}}</code></td><td>{{.Status}}</td>
<td{{if .Overdue}} class="overdue"{{end}}>{{if .DueAt}}{{.DueAt.Format "2006-01-02"}}{{end}}</td></tr>
{{end}}</tbody></table></body></html>`))

func (h governance) htmlReport(w http.ResponseWriter, r *http.Request) {
	rows, ok := h.reportRows(w, r)
	if !ok {
		return
	}
	sort.SliceStable(rows, func(i, j int) bool { return rows[i].RiskScore > rows[j].RiskScore })
	data := struct {
		Generated                      string
		Rows                           []store.FindingRow
		Score, Critical, High, Overdue int
	}{Generated: time.Now().UTC().Format("2006-01-02 15:04 UTC"), Rows: rows}
	var scores []int
	for _, f := range rows {
		if f.Status == "open" {
			scores = append(scores, f.RiskScore)
		}
		switch f.Severity {
		case finding.Critical:
			data.Critical++
		case finding.High:
			data.High++
		}
		if f.Overdue {
			data.Overdue++
		}
	}
	data.Score = risk.Aggregate(scores)
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	// The report is static: no scripts at all.
	w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'")
	if err := reportTmpl.Execute(w, data); err != nil {
		httpx.LoggerFrom(r.Context()).Error("report render", "err", err)
	}
}
