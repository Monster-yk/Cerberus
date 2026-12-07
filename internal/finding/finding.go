// Package finding defines the result every scanner produces and the stable
// fingerprint that lets Cerberus recognise the same issue across scans.
package finding

import (
	"crypto/sha256"
	"encoding/hex"
	"strconv"
	"strings"
)

// Severity levels, most to least severe.
const (
	Critical = "critical"
	High     = "high"
	Medium   = "medium"
	Low      = "low"
	Info     = "info"
)

var rank = map[string]int{Critical: 4, High: 3, Medium: 2, Low: 1, Info: 0}

// ValidSeverity reports whether s is a known severity.
func ValidSeverity(s string) bool {
	_, ok := rank[s]
	return ok
}

// Rank orders severities (higher is worse); unknown values rank lowest.
func Rank(s string) int {
	if r, ok := rank[s]; ok {
		return r
	}
	return -1
}

// AtLeast reports whether sev is as severe as threshold. A threshold of
// "never" (or anything unknown) is never reached.
func AtLeast(sev, threshold string) bool {
	t, ok := rank[threshold]
	return ok && Rank(sev) >= t
}

// Finding is one issue reported by a scanner.
type Finding struct {
	Scanner     string `json:"scanner"`
	RuleID      string `json:"rule_id"`
	Title       string `json:"title"`
	Severity    string `json:"severity"`
	File        string `json:"file"` // path relative to the repository root, slash-separated
	StartLine   int    `json:"start_line"`
	EndLine     int    `json:"end_line"`
	Snippet     string `json:"snippet,omitempty"` // must be masked for secrets
	Message     string `json:"message,omitempty"`
	Remediation string `json:"remediation,omitempty"`
	CWE         string `json:"cwe,omitempty"`
	Fingerprint string `json:"fingerprint"`
	// Trace is the source-to-sink path for data-flow findings (SAST taint).
	Trace []TraceStep `json:"trace,omitempty"`
}

// TraceStep is one hop of a data-flow trace.
type TraceStep struct {
	File    string `json:"file"`
	Line    int    `json:"line"`
	Col     int    `json:"col,omitempty"`
	Kind    string `json:"kind"` // source, assign, call, return, sink
	Snippet string `json:"snippet"`
}

// normalise strips whitespace differences so re-indenting or reformatting a
// line keeps its fingerprint.
func normalise(s string) string {
	return strings.Join(strings.Fields(s), " ")
}

// Fingerprint hashes (scanner, rule, file, normalised snippet). Line numbers
// are deliberately excluded: inserting code above a finding moves it but it
// is still the same finding. occurrence separates identical snippets in one
// file (the 2nd copy of the same leaked key is a different finding).
func Fingerprint(f Finding, occurrence int) string {
	content := f.Snippet
	if content == "" {
		content = f.Message
	}
	h := sha256.New()
	for _, part := range []string{f.Scanner, f.RuleID, f.File, normalise(content), strconv.Itoa(occurrence)} {
		h.Write([]byte(part))
		h.Write([]byte{0})
	}
	return hex.EncodeToString(h.Sum(nil))[:32]
}

// AssignFingerprints fills Fingerprint on each finding, numbering repeats of
// the same (scanner, rule, file, snippet) in input order.
func AssignFingerprints(fs []Finding) {
	seen := map[string]int{}
	for i := range fs {
		base := Fingerprint(fs[i], 0)
		n := seen[base]
		seen[base] = n + 1
		if n == 0 {
			fs[i].Fingerprint = base
		} else {
			fs[i].Fingerprint = Fingerprint(fs[i], n)
		}
	}
}

// Normalise clamps fields to sane values before storage: unknown severities
// become info, lines are non-negative, and long text is truncated.
func Normalise(f Finding) Finding {
	if !ValidSeverity(f.Severity) {
		f.Severity = Info
	}
	f.StartLine = max(f.StartLine, 0)
	f.EndLine = max(f.EndLine, f.StartLine)
	f.File = strings.TrimPrefix(strings.ReplaceAll(f.File, `\`, "/"), "/")
	f.Title = truncate(f.Title, 300)
	f.Snippet = truncate(f.Snippet, 1000)
	f.Message = truncate(f.Message, 4000)
	f.Remediation = truncate(f.Remediation, 4000)
	return f
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	// Cut on a rune boundary.
	for n > 0 && n < len(s) && (s[n]&0xC0) == 0x80 {
		n--
	}
	return s[:n] + "…"
}
