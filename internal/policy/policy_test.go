package policy

import (
	"context"
	"errors"
	"strings"
	"testing"
)

func eval(t *testing.T, e *Engine, in Input) Decision {
	t.Helper()
	d, err := e.Evaluate(context.Background(), in)
	if err != nil {
		t.Fatal(err)
	}
	return d
}

func TestBuiltinPolicies(t *testing.T) {
	e, err := Default(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if d := eval(t, e, Input{}); !d.Allow || len(d.Violations) != 0 {
		t.Fatalf("empty: %+v", d)
	}
	pr := PRInput{Number: 7}
	cases := []struct {
		name   string
		in     Input
		policy string
	}{
		{"new critical secret", Input{Findings: []FindingInput{{Scanner: "secrets", Severity: "critical", IsNew: true, Status: "open", RuleID: "aws", File: "a", Line: 1}}}, "no-new-secrets"},
		{"kev dependency", Input{Findings: []FindingInput{{Scanner: "deps", KEV: true, Status: "open", RuleID: "CVE-1", Title: "x@1"}}}, "no-kev-vulnerabilities"},
		{"denied licence", Input{Findings: []FindingInput{{Scanner: "deps", RuleID: "license-policy", IsNew: true, Status: "open", Title: "agpl"}}}, "denied-licenses"},
		{"new high sast on PR", Input{PR: pr, Findings: []FindingInput{{Scanner: "sast", Severity: "high", IsNew: true, Status: "open", RuleID: "js.sql-injection"}}}, "no-new-high-sast"},
	}
	for _, c := range cases {
		d := eval(t, e, c.in)
		if d.Allow || len(d.Violations) != 1 || d.Violations[0].Policy != c.policy {
			t.Errorf("%s: %+v", c.name, d)
		}
	}
	// Not new, triaged, or low severity: allowed.
	for _, f := range []FindingInput{
		{Scanner: "secrets", Severity: "critical", IsNew: false, Status: "open"},
		{Scanner: "secrets", Severity: "critical", IsNew: true, Status: "false_positive"},
		{Scanner: "sast", Severity: "medium", IsNew: true, Status: "open"},
		{Scanner: "deps", KEV: false, Status: "open"},
	} {
		if d := eval(t, e, Input{PR: pr, Findings: []FindingInput{f}}); !d.Allow {
			t.Errorf("%+v denied: %+v", f, d)
		}
	}
}

func TestCustomPolicyAndErrors(t *testing.T) {
	ctx := context.Background()
	good := `package cerberus.team
import rego.v1
deny contains "no criticals on main" if {
	input.branch == "main"
	some f in input.findings
	f.severity == "critical"
}`
	e, err := Compile(ctx, map[string]string{"team.rego": good})
	if err != nil {
		t.Fatal(err)
	}
	d := eval(t, e, Input{Branch: "main", Findings: []FindingInput{{Severity: "critical"}}})
	if d.Allow || d.Violations[0].Message != "no criticals on main" {
		t.Fatalf("%+v", d)
	}

	var ce *CompileError
	_, err = Compile(ctx, map[string]string{"bad.rego": "package cerberus.x\nimport rego.v1\ndeny contains 1 if {\n  input.x ==\n}"})
	if !errors.As(err, &ce) || ce.Errors[0].File != "bad.rego" || ce.Errors[0].Line == 0 {
		t.Fatalf("syntax error: %v", err)
	}
	_, err = Compile(ctx, map[string]string{"pkg.rego": "package other\nimport rego.v1\ndeny contains 1 if { true }"})
	if err == nil || !strings.Contains(err.Error(), "under cerberus") {
		t.Fatalf("package: %v", err)
	}
	_, err = Compile(ctx, map[string]string{"net.rego": "package cerberus.x\nimport rego.v1\ndeny contains r.body if { r := http.send({\"method\": \"get\", \"url\": \"http://169.254.169.254/\"}) }"})
	if err == nil || !strings.Contains(err.Error(), "http.send") {
		t.Fatalf("http.send allowed: %v", err)
	}
	_, err = Compile(ctx, map[string]string{"big.rego": strings.Repeat("#", MaxModuleBytes+1)})
	if err == nil || !strings.Contains(err.Error(), "larger") {
		t.Fatalf("size: %v", err)
	}
}

func TestEvaluationDeadline(t *testing.T) {
	// A policy that does a lot of work must stop at the deadline.
	slow := `package cerberus.slow
import rego.v1
deny contains n if {
	some a in numbers.range(1, 3000)
	some b in numbers.range(1, 3000)
	n := a * b
	n < 0
}`
	e, err := Compile(context.Background(), map[string]string{"slow.rego": slow})
	if err != nil {
		t.Fatal(err)
	}
	e.timeout = 50_000_000 // 50ms
	if _, err := e.Evaluate(context.Background(), Input{}); err == nil || !strings.Contains(err.Error(), "exceeded") {
		t.Fatalf("want deadline error, got %v", err)
	}
}
