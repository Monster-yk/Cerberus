// Package report turns a finished scan's findings into what GitHub shows:
// a check-run conclusion, line annotations, and a Markdown PR comment.
package report

import (
	"fmt"
	"github.com/Monster-yk/cerberus/internal/policy"
	"sort"
	"strings"

	"github.com/Monster-yk/cerberus/internal/finding"
	"github.com/Monster-yk/cerberus/internal/github"
)

// Marker identifies Cerberus's PR comment so it is edited, not duplicated.
const Marker = "<!-- cerberus:report -->"

// Item is one stored finding with its PR context.
type Item struct {
	finding.Finding
	IsNew         bool // absent from the default-branch baseline
	OnChangedLine bool // on a line this PR added
}

// Introduced reports whether the PR is responsible for the item: new
// relative to the baseline and (when diff info exists) on a changed line.
func (i Item) Introduced(haveDiff bool) bool {
	return i.IsNew && (!haveDiff || i.OnChangedLine)
}

// Input describes a finished scan.
type Input struct {
	Repo       string
	CommitSHA  string
	PRNumber   int
	ScanStatus string // succeeded, failed, cancelled
	ScanError  string
	FailOn     string // lowest severity that fails the check; "never" to only report
	HaveDiff   bool   // changed-line info was available
	Items      []Item
	DashURL    string // optional link to the scan in the dashboard
	// DepChanges lists dependencies added/removed/changed versus the
	// default branch (empty when no dependency scan ran or nothing changed).
	DepChanges []DepChange
	// Policy is the Rego policy decision; nil when policies are not configured.
	Policy *policy.Decision
}

// DepChange is one dependency difference between the base and this scan.
type DepChange struct {
	Ecosystem, Name, From, To string
	Kind                      string // added, removed, upgraded, downgraded
	Direct                    bool
}

// Report is the rendered result.
type Report struct {
	Conclusion  string // success, neutral, failure, cancelled
	Title       string
	Summary     string // Markdown for the check run and the PR comment
	Annotations []github.Annotation
	Introduced  int
	Existing    int
}

// Build computes the conclusion, annotations and summary.
func Build(in Input) Report {
	var introduced, existing []Item
	for _, it := range in.Items {
		if in.PRNumber == 0 || it.Introduced(in.HaveDiff) {
			introduced = append(introduced, it)
		} else {
			existing = append(existing, it)
		}
	}
	sortItems(introduced)
	sortItems(existing)

	r := Report{Introduced: len(introduced), Existing: len(existing)}
	blocking := 0
	for _, it := range introduced {
		if finding.AtLeast(it.Severity, in.FailOn) {
			blocking++
		}
		r.Annotations = append(r.Annotations, annotation(it, in.FailOn))
	}

	switch {
	case in.ScanStatus == "cancelled":
		r.Conclusion, r.Title = "cancelled", "Scan cancelled (superseded by a newer push)"
	case in.ScanStatus == "failed":
		// Don't block merges on our own failures, but make them visible.
		r.Conclusion, r.Title = "neutral", "Scan incomplete"
	case in.Policy != nil && !in.Policy.Allow:
		r.Conclusion = "failure"
		n := len(in.Policy.Violations)
		r.Title = fmt.Sprintf("%d policy violation%s", n, plural(n))
		if blocking > 0 {
			r.Title += fmt.Sprintf(", %d blocking finding%s", blocking, plural(blocking))
		}
	case blocking > 0:
		r.Conclusion = "failure"
		r.Title = fmt.Sprintf("%d blocking finding%s", blocking, plural(blocking))
	case len(introduced) > 0:
		r.Conclusion = "neutral"
		r.Title = fmt.Sprintf("%d finding%s below the failure threshold", len(introduced), plural(len(introduced)))
	default:
		r.Conclusion, r.Title = "success", "No new findings"
	}
	r.Summary = summary(in, r, introduced, existing, blocking)
	return r
}

func sortItems(items []Item) {
	sort.SliceStable(items, func(i, j int) bool {
		a, b := items[i], items[j]
		if finding.Rank(a.Severity) != finding.Rank(b.Severity) {
			return finding.Rank(a.Severity) > finding.Rank(b.Severity)
		}
		if a.File != b.File {
			return a.File < b.File
		}
		return a.StartLine < b.StartLine
	})
}

func annotation(it Item, failOn string) github.Annotation {
	level := "warning"
	switch {
	case finding.AtLeast(it.Severity, failOn):
		level = "failure"
	case it.Severity == finding.Info || it.Severity == finding.Low:
		level = "notice"
	}
	start := max(it.StartLine, 1)
	msg := it.Message
	if msg == "" {
		msg = it.Title
	}
	if it.Remediation != "" {
		msg += "\n\nFix: " + it.Remediation
	}
	return github.Annotation{
		Path: it.File, StartLine: start, EndLine: max(it.EndLine, start),
		AnnotationLevel: level,
		Title:           fmt.Sprintf("[%s] %s", strings.ToUpper(it.Severity), it.Title),
		Message:         msg,
	}
}

var severityIcon = map[string]string{
	finding.Critical: "🔴", finding.High: "🟠", finding.Medium: "🟡", finding.Low: "🔵", finding.Info: "⚪",
}

// maxRows keeps the comment well under GitHub's 65,536-character limit.
const maxRows = 50

func summary(in Input, r Report, introduced, existing []Item, blocking int) string {
	var b strings.Builder
	b.WriteString(Marker + "\n")
	fmt.Fprintf(&b, "## 🐺 Cerberus: %s\n\n", r.Title)

	if in.ScanStatus == "failed" && in.ScanError != "" {
		fmt.Fprintf(&b, "> ⚠️ Some scanners did not finish: %s\n\n", escape(in.ScanError))
	}

	counts := map[string]int{}
	for _, it := range introduced {
		counts[it.Severity]++
	}
	b.WriteString("| Severity | New |\n|---|---|\n")
	for _, s := range []string{finding.Critical, finding.High, finding.Medium, finding.Low, finding.Info} {
		fmt.Fprintf(&b, "| %s %s | %d |\n", severityIcon[s], s, counts[s])
	}
	b.WriteString("\n")

	threshold := in.FailOn
	if threshold == "never" {
		b.WriteString("Merges are never blocked for this repository (`fail_on: never`).\n\n")
	} else if blocking > 0 {
		fmt.Fprintf(&b, "**%d** finding%s at or above `%s` must be fixed before merging.\n\n", blocking, plural(blocking), threshold)
	}

	if in.Policy != nil && len(in.Policy.Violations) > 0 {
		b.WriteString("### Policy violations\n\n")
		for _, v := range in.Policy.Violations {
			fmt.Fprintf(&b, "- **%s**: %s\n", escape(nonEmptyStr(v.Policy, "policy")), escape(v.Message))
		}
		b.WriteString("\n")
	}

	if len(introduced) > 0 {
		b.WriteString("### Introduced by this change\n\n")
		table(&b, introduced)
		fixes(&b, introduced)
	}
	if len(existing) > 0 {
		fmt.Fprintf(&b, "<details><summary>%d pre-existing finding%s (not introduced here)</summary>\n\n", len(existing), plural(len(existing)))
		table(&b, existing)
		b.WriteString("</details>\n\n")
	}
	depChanges(&b, in.DepChanges)
	if in.DashURL != "" {
		fmt.Fprintf(&b, "[View the full report](%s)\n\n", in.DashURL)
	}
	fmt.Fprintf(&b, "<sub>Commit `%s`</sub>\n", short(in.CommitSHA))
	return b.String()
}

var depIcon = map[string]string{"added": "➕", "removed": "➖", "upgraded": "⬆️", "downgraded": "⬇️"}

// depChanges renders the dependency diff, direct dependencies first.
func depChanges(b *strings.Builder, cs []DepChange) {
	if len(cs) == 0 {
		return
	}
	added := 0
	for _, c := range cs {
		if c.Kind == "added" {
			added++
		}
	}
	fmt.Fprintf(b, "<details><summary>📦 %d dependency change%s (%d new)</summary>\n\n", len(cs), plural(len(cs)), added)
	b.WriteString("| | Package | From | To |\n|---|---|---|---|\n")
	for i, c := range cs {
		if i == maxRows {
			fmt.Fprintf(b, "\n…and %d more.\n", len(cs)-maxRows)
			break
		}
		name := escape(c.Name)
		if c.Direct {
			name = "**" + name + "**"
		}
		fmt.Fprintf(b, "| %s %s | %s (%s) | %s | %s |\n", depIcon[c.Kind], c.Kind, name, escape(c.Ecosystem), escape(dash(c.From)), escape(dash(c.To)))
	}
	b.WriteString("\n**Bold** = direct dependency.\n\n</details>\n\n")
}

func dash(s string) string {
	if s == "" {
		return "—"
	}
	return s
}

// fixes lists remediation advice once per rule.
func fixes(b *strings.Builder, items []Item) {
	seen := map[string]bool{}
	var lines []string
	for _, it := range items {
		if it.Remediation == "" || seen[it.RuleID] {
			continue
		}
		seen[it.RuleID] = true
		lines = append(lines, fmt.Sprintf("- **`%s`**: %s", escape(it.RuleID), escape(it.Remediation)))
	}
	if len(lines) == 0 {
		return
	}
	b.WriteString("#### How to fix\n\n")
	b.WriteString(strings.Join(lines, "\n"))
	b.WriteString("\n\n")
}

func table(b *strings.Builder, items []Item) {
	b.WriteString("| | Rule | Location | Title |\n|---|---|---|---|\n")
	for i, it := range items {
		if i == maxRows {
			fmt.Fprintf(b, "\n…and %d more.\n", len(items)-maxRows)
			break
		}
		fmt.Fprintf(b, "| %s | `%s` | `%s:%d` | %s |\n",
			severityIcon[it.Severity], escape(it.RuleID), escape(it.File), it.StartLine, escape(it.Title))
	}
	b.WriteString("\n")
}

// escape stops repository-controlled text (file names, titles) from breaking
// the table or injecting Markdown/HTML into the comment.
func escape(s string) string {
	r := strings.NewReplacer("|", `\|`, "\n", " ", "\r", " ", "<", "&lt;", ">", "&gt;", "`", "'")
	if len(s) > 200 {
		s = s[:200] + "…"
	}
	return r.Replace(s)
}

func short(sha string) string {
	if len(sha) > 7 {
		return sha[:7]
	}
	return sha
}

func plural(n int) string {
	if n == 1 {
		return ""
	}
	return "s"
}

func nonEmptyStr(a, b string) string {
	if a == "" {
		return b
	}
	return a
}
