package risk

import (
	"testing"
	"time"

	"github.com/Monster-yk/cerberus/internal/finding"
)

func TestCompute(t *testing.T) {
	cases := []struct {
		name string
		s    Signals
		want int
	}{
		{"critical alone", Signals{Severity: "critical"}, 80},
		{"low alone", Signals{Severity: "low"}, 15},
		{"kev + full epss", Signals{Severity: "high", Scanner: "deps", KEV: true, EPSS: 1}, 95},
		{"clamped at 100", Signals{Severity: "critical", KEV: true, EPSS: 1, RepoTags: []string{TagInternetFacing, TagCritical}}, 100},
		{"unreachable halves severity", Signals{Severity: "high", Reachability: ReachUnreachable}, 30},
		{"reachable adds", Signals{Severity: "high", Reachability: ReachReachable}, 70},
		{"internal repo lowers", Signals{Severity: "medium", RepoTags: []string{TagInternal}}, 25},
		{"secret bonus", Signals{Severity: "high", Scanner: "secrets"}, 70},
		{"trace bonus", Signals{Severity: "high", Scanner: "sast", HasTrace: true}, 65},
		{"never negative", Signals{Severity: "info", RepoTags: []string{TagInternal}}, 0},
	}
	for _, c := range cases {
		got := Compute(c.s)
		if got.Total != c.want {
			t.Errorf("%s: %d want %d (%+v)", c.name, got.Total, c.want, got.Factors)
		}
		sum := 0.0
		for _, f := range got.Factors {
			sum += f.Points
			if f.Reason == "" {
				t.Errorf("%s: factor %s has no reason", c.name, f.Name)
			}
		}
		if c.want > 0 && c.want < 100 && int(sum+0.5) != got.Total {
			t.Errorf("%s: factors sum %.1f != %d", c.name, sum, got.Total)
		}
	}
}

func TestFromFinding(t *testing.T) {
	f := finding.Finding{Scanner: "deps", Severity: "high", Message: "x. EPSS 42.5% (percentile 97). 🔥 Exploited in the wild (CISA KEV).", Remediation: "upgrade"}
	s := FromFinding(f, nil)
	if !s.KEV || s.EPSS < 0.42 || s.EPSS > 0.43 || !s.HasFix {
		t.Fatalf("%+v", s)
	}
	if FromFinding(finding.Finding{Scanner: "sast", Trace: []finding.TraceStep{{}}}, nil).HasTrace != true {
		t.Fatal("trace")
	}
}

func TestAggregate(t *testing.T) {
	if Aggregate(nil) != 0 {
		t.Fatal("empty")
	}
	one := Aggregate([]int{95})
	lows := Aggregate([]int{15, 15, 15, 15, 15, 15, 15, 15, 15, 15})
	if one < 85 || lows > 25 || lows >= one {
		t.Fatalf("one critical %d, ten lows %d", one, lows)
	}
	// Monotonic: removing any finding never raises the score.
	all := []int{80, 60, 35, 15}
	for i := range all {
		rest := append(append([]int{}, all[:i]...), all[i+1:]...)
		if Aggregate(rest) > Aggregate(all) {
			t.Fatalf("removing %d raised the score", all[i])
		}
	}
}

func TestFixFirstAndSLA(t *testing.T) {
	fs := []finding.Finding{
		{RuleID: "a", Scanner: "sast", Severity: "high"},                        // 60 / 3 = 20
		{RuleID: "b", Scanner: "deps", Severity: "high", Remediation: "bump"},   // 60 / 1 = 60
		{RuleID: "c", Scanner: "deps", Severity: "medium", Remediation: "bump"}, // 35 / 1 = 35
		{RuleID: "d", Scanner: "secrets", Severity: "critical"},                 // 90 / 2 = 45
	}
	r := FixFirst(fs, func(f finding.Finding) Score { return Compute(FromFinding(f, nil)) }, Effort, 3)
	got := ""
	for _, x := range r {
		got += x.Item.RuleID
	}
	if got != "bdc" {
		t.Fatalf("order %s", got)
	}
	seen := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	if !Overdue("critical", "open", seen, seen.Add(8*24*time.Hour)) || Overdue("critical", "fixed", seen, seen.Add(30*24*time.Hour)) ||
		Overdue("high", "open", seen, seen.Add(29*24*time.Hour)) || Overdue("info", "open", seen, seen.Add(9999*time.Hour)) {
		t.Fatal("sla")
	}
}

func TestFromFindingReachability(t *testing.T) {
	for msg, want := range map[string]string{
		"GO-1 affects x@1. Reachability: called (main.go:3).": ReachReachable,
		"GO-1 affects x@1. Reachability: not-imported.":       ReachUnreachable,
		"GO-1 affects x@1. Reachability: imported (a.go:1).":  ReachUnknown,
		"GO-1 affects x@1.": ReachUnknown,
	} {
		s := FromFinding(finding.Finding{Scanner: "deps", Severity: "high", Message: msg}, nil)
		if s.Reachability != want {
			t.Errorf("%q: got %q want %q", msg, s.Reachability, want)
		}
	}
	hi := Compute(Signals{Severity: "high", Reachability: ReachReachable}).Total
	lo := Compute(Signals{Severity: "high", Reachability: ReachUnreachable}).Total
	if hi <= lo {
		t.Errorf("reachable %d <= unreachable %d", hi, lo)
	}
}
