// Package risk turns findings into a 0-100 risk score with an explanation,
// aggregates scores per repository and organisation, ranks a "fix first"
// list and computes remediation deadlines (SLAs). See docs/risk-model.md.
package risk

import (
	"fmt"
	"math"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/Monster-yk/cerberus/internal/finding"
)

// Reachability of a vulnerable dependency (see internal/reach).
const (
	ReachUnknown     = ""
	ReachReachable   = "reachable"
	ReachUnreachable = "unreachable"
)

// Repository tags that change exposure and criticality.
const (
	TagInternetFacing = "internet-facing"
	TagInternal       = "internal"
	TagCritical       = "critical-asset"
)

// Signals are everything the model looks at for one finding.
type Signals struct {
	Severity     string
	Scanner      string
	RuleID       string
	KEV          bool
	EPSS         float64 // 0..1
	Reachability string
	HasTrace     bool     // SAST data-flow finding with a source-to-sink path
	HasFix       bool     // a fixed version or a known remediation exists
	RepoTags     []string // e.g. internet-facing, critical-asset
}

// Factor is one line of the explanation.
type Factor struct {
	Name   string  `json:"name"`
	Points float64 `json:"points"`
	Reason string  `json:"reason"`
}

// Score is a finding's risk with its breakdown; the factors sum to Total
// before clamping to 0..100.
type Score struct {
	Total   int      `json:"total"`
	Factors []Factor `json:"factors"`
}

var base = map[string]float64{
	finding.Critical: 80, finding.High: 60, finding.Medium: 35, finding.Low: 15, finding.Info: 3,
}

// Compute scores one finding. It is a pure function: same signals, same score.
func Compute(s Signals) Score {
	var fs []Factor
	add := func(name string, pts float64, reason string) {
		if pts != 0 {
			fs = append(fs, Factor{Name: name, Points: math.Round(pts*10) / 10, Reason: reason})
		}
	}
	b := base[s.Severity]
	add("severity", b, fmt.Sprintf("%s severity", nonEmpty(s.Severity, "unknown")))

	if s.KEV {
		add("exploited", 20, "listed in CISA KEV: exploited in the wild")
	}
	if s.EPSS > 0 {
		add("epss", 15*s.EPSS, fmt.Sprintf("EPSS %.1f%% chance of exploitation in 30 days", s.EPSS*100))
	}
	switch s.Reachability {
	case ReachReachable:
		add("reachability", 10, "the vulnerable code is called by this repository")
	case ReachUnreachable:
		add("reachability", -0.5*b, "the vulnerable code is never called (halves the severity weight)")
	}
	if s.HasTrace {
		add("confidence", 5, "a data-flow trace connects untrusted input to the sink")
	}
	if s.Scanner == "secrets" {
		add("secret", 10, "leaked credentials are usable immediately, without an exploit")
	}
	if slices.Contains(s.RepoTags, TagInternetFacing) {
		add("exposure", 10, "repository is tagged internet-facing")
	} else if slices.Contains(s.RepoTags, TagInternal) {
		add("exposure", -10, "repository is tagged internal")
	}
	if slices.Contains(s.RepoTags, TagCritical) {
		add("criticality", 10, "repository is tagged critical-asset")
	}
	total := 0.0
	for _, f := range fs {
		total += f.Points
	}
	return Score{Total: int(math.Round(math.Max(0, math.Min(100, total)))), Factors: fs}
}

func nonEmpty(a, b string) string {
	if a == "" {
		return b
	}
	return a
}

var (
	epssRE  = regexp.MustCompile(`EPSS ([0-9.]+)%`)
	reachRE = regexp.MustCompile(`Reachability: ([a-z-]+)`)
)

// ReachFromLevel maps a reach.Level string onto the model's buckets: a call
// is reachable, a package that is never imported is unreachable, and
// imported/referenced stay unknown (a reference may still be called
// indirectly).
func ReachFromLevel(level string) string {
	switch level {
	case "called":
		return ReachReachable
	case "not-imported":
		return ReachUnreachable
	}
	return ReachUnknown
}

// FromFinding extracts signals from a stored finding. Dependency findings
// carry KEV and EPSS in their message (written by the SCA scanner).
func FromFinding(f finding.Finding, repoTags []string) Signals {
	s := Signals{Severity: f.Severity, Scanner: f.Scanner, RuleID: f.RuleID, RepoTags: repoTags,
		HasTrace: len(f.Trace) > 0, HasFix: f.Remediation != ""}
	if f.Scanner == "deps" {
		s.KEV = strings.Contains(f.Message, "CISA KEV")
		if m := epssRE.FindStringSubmatch(f.Message); m != nil {
			if v, err := strconv.ParseFloat(m[1], 64); err == nil {
				s.EPSS = v / 100
			}
		}
		if m := reachRE.FindStringSubmatch(f.Message); m != nil {
			s.Reachability = ReachFromLevel(m[1])
		}
	}
	return s
}

// Aggregate combines finding scores into one 0-100 score. It is not an
// average (ten lows must not outweigh one critical, and fixing a low must
// never raise the score): each score is squared to emphasise the worst,
// then combined as independent probabilities.
func Aggregate(scores []int) int {
	keep := 1.0
	for _, s := range scores {
		p := float64(max(0, min(100, s))) / 100
		keep *= 1 - p*p
	}
	return int(math.Round(100 * (1 - keep)))
}

// Effort estimates relative remediation effort (1 = trivial).
func Effort(f finding.Finding) float64 {
	switch {
	case f.Scanner == "deps" && f.RuleID == "license-policy":
		return 5 // replace a package
	case f.Scanner == "deps" && f.RuleID == "typosquat":
		return 1
	case f.Scanner == "deps" && f.Remediation != "":
		return 1 // version bump
	case f.Scanner == "deps":
		return 4 // no fix available: mitigate or replace
	case f.Scanner == "secrets":
		return 2 // rotate and remove
	case f.Scanner == "sast":
		return 3
	}
	return 3
}

// Ranked is a finding with its priority.
type Ranked[T any] struct {
	Item     T       `json:"item"`
	Score    Score   `json:"score"`
	Effort   float64 `json:"effort"`
	Priority float64 `json:"priority"` // risk reduced per unit of effort
}

// FixFirst orders items by risk reduction per effort and returns the top n.
func FixFirst[T any](items []T, score func(T) Score, effort func(T) float64, n int) []Ranked[T] {
	out := make([]Ranked[T], 0, len(items))
	for _, it := range items {
		sc := score(it)
		e := math.Max(effort(it), 0.5)
		out = append(out, Ranked[T]{Item: it, Score: sc, Effort: e, Priority: math.Round(float64(sc.Total)/e*10) / 10})
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Priority != out[j].Priority {
			return out[i].Priority > out[j].Priority
		}
		return out[i].Score.Total > out[j].Score.Total
	})
	if len(out) > n {
		out = out[:n]
	}
	return out
}

// SLA is the time allowed to fix a finding of each severity.
var SLA = map[string]time.Duration{
	finding.Critical: 7 * 24 * time.Hour,
	finding.High:     30 * 24 * time.Hour,
	finding.Medium:   90 * 24 * time.Hour,
	finding.Low:      180 * 24 * time.Hour,
}

// Due returns when a finding first seen at seen must be fixed; ok is false
// for severities without an SLA (info).
func Due(severity string, seen time.Time) (time.Time, bool) {
	d, ok := SLA[severity]
	if !ok {
		return time.Time{}, false
	}
	return seen.Add(d), true
}

// Overdue reports whether an open finding has passed its SLA at now.
func Overdue(severity, status string, seen, now time.Time) bool {
	due, ok := Due(severity, seen)
	return ok && status == "open" && now.After(due)
}
