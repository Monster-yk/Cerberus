// Package iac checks infrastructure-as-code for risky configuration:
// Terraform (HCL), Dockerfiles and Kubernetes manifests. It never runs
// anything; files are parsed as data.
package iac

import (
	"context"
	"os"
	"path"
	"sort"
	"strings"

	"github.com/Monster-yk/cerberus/internal/finding"
	"github.com/Monster-yk/cerberus/internal/fswalk"
	"github.com/Monster-yk/cerberus/internal/scanner"
)

// Name is the scanner name.
const Name = "iac"

// Rule describes one check.
type Rule struct {
	ID          string
	Title       string
	Severity    string
	CWE         string
	Remediation string
}

// Scanner implements scanner.Scanner.
type Scanner struct{}

var _ scanner.Scanner = Scanner{}

// Name implements scanner.Scanner.
func (Scanner) Name() string { return Name }

// Kind classifies a file; "" means not IaC.
func Kind(rel string, head []byte) string {
	base := strings.ToLower(path.Base(rel))
	switch {
	case strings.HasSuffix(base, ".tf"):
		return "terraform"
	case base == "dockerfile" || base == "containerfile" || strings.HasSuffix(base, ".dockerfile") ||
		((strings.HasPrefix(base, "dockerfile.") || strings.HasPrefix(base, "containerfile.")) && !codeExt[path.Ext(base)]):
		return "dockerfile"
	case strings.HasSuffix(base, ".yaml") || strings.HasSuffix(base, ".yml"):
		s := string(head)
		if strings.Contains(s, "apiVersion:") && strings.Contains(s, "kind:") {
			return "kubernetes"
		}
	}
	return ""
}

// codeExt are extensions that make "dockerfile.x" a source file, not a
// Dockerfile variant (Dockerfile.prod is a Dockerfile; dockerfile.go is not).
var codeExt = map[string]bool{".go": true, ".js": true, ".ts": true, ".py": true, ".rs": true, ".java": true, ".rb": true,
	".md": true, ".txt": true, ".json": true, ".yml": true, ".yaml": true, ".sh": true, ".bak": true, ".orig": true}

// Scan implements scanner.Scanner.
func (Scanner) Scan(ctx context.Context, in scanner.Input) ([]finding.Finding, error) {
	var out []finding.Finding
	err := fswalk.Walk(ctx, in.Dir, fswalk.Options{MaxFileBytes: 1 << 20}, func(f fswalk.File) error {
		if fixture(f.Rel) {
			return nil
		}
		b, err := os.ReadFile(f.Path)
		if err != nil {
			return nil //nolint:nilerr // unreadable files are skipped
		}
		out = append(out, ScanFile(f.Rel, b)...)
		return nil
	})
	if err != nil {
		return nil, err
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].File != out[j].File {
			return out[i].File < out[j].File
		}
		return out[i].StartLine < out[j].StartLine
	})
	finding.AssignFingerprints(out)
	return out, nil
}

// fixture reports test-data paths (deliberately insecure examples).
func fixture(rel string) bool {
	for _, seg := range strings.Split(rel, "/") {
		switch seg {
		case "testdata", "__fixtures__", "node_modules", "vendor":
			return true
		}
	}
	return false
}

// ScanFile checks one file's contents.
func ScanFile(rel string, b []byte) []finding.Finding {
	var hits []hit
	switch Kind(rel, b) {
	case "terraform":
		hits = checkTerraform(rel, b)
	case "dockerfile":
		hits = checkDockerfile(b)
	case "kubernetes":
		hits = checkKubernetes(b)
	default:
		return nil
	}
	lines := strings.Split(string(b), "\n")
	out := make([]finding.Finding, 0, len(hits))
	for _, h := range hits {
		r := Rules[h.rule]
		snip := ""
		if h.line >= 1 && h.line <= len(lines) {
			snip = strings.TrimSpace(lines[h.line-1])
		}
		if suppressed(lines, h.line, r.ID) {
			continue
		}
		out = append(out, finding.Finding{
			Scanner: Name, RuleID: r.ID, Title: r.Title, Severity: r.Severity, File: rel,
			StartLine: h.line, EndLine: h.line, Snippet: snip, Message: h.msg, Remediation: r.Remediation, CWE: r.CWE,
		})
	}
	return out
}

func suppressed(lines []string, ln int, id string) bool {
	for _, i := range []int{ln - 1, ln - 2} {
		if i >= 0 && i < len(lines) && strings.Contains(lines[i], "cerberus-ignore") {
			l := lines[i]
			if !strings.Contains(l, "cerberus-ignore:") || strings.Contains(l, id) {
				return true
			}
		}
	}
	return false
}

type hit struct {
	rule string
	line int
	msg  string
}

// Rules is the catalogue, keyed by ID.
var Rules = map[string]Rule{}

func rule(id, title, sev, cwe, fix string) string {
	Rules[id] = Rule{ID: id, Title: title, Severity: sev, CWE: cwe, Remediation: fix}
	return id
}
