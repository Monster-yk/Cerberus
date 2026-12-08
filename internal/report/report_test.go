package report

import (
	"strings"
	"testing"

	"github.com/Monster-yk/cerberus/internal/finding"
	"github.com/Monster-yk/cerberus/internal/policy"
)

func item(sev, file string, line int, isNew, changed bool) Item {
	return Item{Finding: finding.Finding{RuleID: "r", Title: "t", Severity: sev, File: file, StartLine: line}, IsNew: isNew, OnChangedLine: changed}
}

func TestConclusions(t *testing.T) {
	cases := []struct {
		name   string
		in     Input
		want   string
		intros int
	}{
		{"clean", Input{PRNumber: 1, FailOn: "high", HaveDiff: true}, "success", 0},
		{"blocking", Input{PRNumber: 1, FailOn: "high", HaveDiff: true, Items: []Item{item("critical", "a", 1, true, true)}}, "failure", 1},
		{"below threshold", Input{PRNumber: 1, FailOn: "high", HaveDiff: true, Items: []Item{item("medium", "a", 1, true, true)}}, "neutral", 1},
		{"only pre-existing", Input{PRNumber: 1, FailOn: "high", HaveDiff: true, Items: []Item{item("critical", "a", 1, false, true)}}, "success", 0},
		{"new but untouched line", Input{PRNumber: 1, FailOn: "high", HaveDiff: true, Items: []Item{item("critical", "a", 1, true, false)}}, "success", 0},
		{"no diff info", Input{PRNumber: 1, FailOn: "high", Items: []Item{item("high", "a", 1, true, false)}}, "failure", 1},
		{"never blocks", Input{PRNumber: 1, FailOn: "never", HaveDiff: true, Items: []Item{item("critical", "a", 1, true, true)}}, "neutral", 1},
		{"push counts all", Input{FailOn: "high", Items: []Item{item("high", "a", 1, false, false)}}, "failure", 1},
		{"cancelled", Input{PRNumber: 1, ScanStatus: "cancelled"}, "cancelled", 0},
		{"failed scan", Input{PRNumber: 1, ScanStatus: "failed", FailOn: "high"}, "neutral", 0},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r := Build(c.in)
			if r.Conclusion != c.want || r.Introduced != c.intros {
				t.Fatalf("conclusion=%s introduced=%d", r.Conclusion, r.Introduced)
			}
			if !strings.HasPrefix(r.Summary, Marker) {
				t.Fatal("summary must start with the marker")
			}
		})
	}
}

func TestAnnotationLevels(t *testing.T) {
	r := Build(Input{FailOn: "high", Items: []Item{
		item("critical", "a.go", 3, true, true), item("medium", "b.go", 0, true, true), item("info", "c.go", 5, true, true),
	}})
	levels := map[string]string{}
	for _, a := range r.Annotations {
		levels[a.Path] = a.AnnotationLevel
		if a.StartLine < 1 || a.EndLine < a.StartLine {
			t.Fatalf("bad range %+v", a)
		}
	}
	if levels["a.go"] != "failure" || levels["b.go"] != "warning" || levels["c.go"] != "notice" {
		t.Fatalf("%v", levels)
	}
}

func TestSummaryEscapesRepositoryText(t *testing.T) {
	evil := item("high", "x|<img src=x onerror=alert(1)>.go", 1, true, true)
	evil.Title = "line1\n## injected"
	r := Build(Input{FailOn: "high", Items: []Item{evil}})
	if strings.Contains(r.Summary, "<img") || strings.Contains(r.Summary, "\n## injected") {
		t.Fatalf("unescaped content:\n%s", r.Summary)
	}
}

func TestSummaryCapsRows(t *testing.T) {
	var items []Item
	for i := 0; i < 500; i++ {
		items = append(items, item("low", "f.go", i, true, true))
	}
	r := Build(Input{FailOn: "high", Items: items})
	if !strings.Contains(r.Summary, "and 450 more") || len(r.Summary) > 60000 {
		t.Fatalf("len=%d", len(r.Summary))
	}
}

func TestSummaryShowsRemediationOncePerRule(t *testing.T) {
	a, b := item("high", "a.go", 1, true, true), item("high", "b.go", 2, true, true)
	a.Remediation, b.Remediation = "Rotate the key.", "Rotate the key."
	r := Build(Input{PRNumber: 1, HaveDiff: true, FailOn: "high", Items: []Item{a, b}})
	if !strings.Contains(r.Summary, "How to fix") || strings.Count(r.Summary, "Rotate the key.") != 1 {
		t.Fatalf("summary:\n%s", r.Summary)
	}
}

func TestSummaryListsDependencyChanges(t *testing.T) {
	r := Build(Input{PRNumber: 1, FailOn: "high", DepChanges: []DepChange{
		{Ecosystem: "npm", Name: "axios", To: "1.6.0", Kind: "added", Direct: true},
		{Ecosystem: "npm", Name: "qs", From: "6.7.0", To: "6.11.0", Kind: "upgraded"},
	}})
	if !strings.Contains(r.Summary, "2 dependency changes (1 new)") || !strings.Contains(r.Summary, "**axios**") || !strings.Contains(r.Summary, "| ⬆️ upgraded | qs (npm) | 6.7.0 | 6.11.0 |") {
		t.Fatalf("summary:\n%s", r.Summary)
	}
}

func TestPolicyViolationsFailTheCheck(t *testing.T) {
	r := Build(Input{Repo: "o/r", PRNumber: 1, ScanStatus: "succeeded", FailOn: "never",
		Policy: &policy.Decision{Allow: false, Violations: []policy.Violation{{Policy: "no-kev", Message: "x@1 is <b>exploited</b>"}}}})
	if r.Conclusion != "failure" || r.Title != "1 policy violation" {
		t.Fatalf("%s / %s", r.Conclusion, r.Title)
	}
	if !strings.Contains(r.Summary, "### Policy violations") || strings.Contains(r.Summary, "<b>") {
		t.Fatalf("summary: %s", r.Summary)
	}
	r = Build(Input{Repo: "o/r", ScanStatus: "succeeded", FailOn: "never", Policy: &policy.Decision{Allow: true}})
	if r.Conclusion != "success" {
		t.Fatal(r.Conclusion)
	}
}
