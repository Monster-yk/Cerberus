package sarif

import (
	"bytes"
	"encoding/json"
	"testing"

	"github.com/Monster-yk/cerberus/internal/finding"
)

// TestBuildIsValidSARIF checks the parts of the SARIF 2.1.0 schema that
// consumers (GitHub code scanning) rely on.
func TestBuildIsValidSARIF(t *testing.T) {
	fs := []finding.Finding{
		{Scanner: "secrets", RuleID: "github-pat", Title: "GitHub token", Severity: finding.High, File: "a.go", StartLine: 3, CWE: "CWE-798", Fingerprint: "abc", Remediation: "Revoke it."},
		{Scanner: "secrets", RuleID: "github-pat", Severity: finding.Critical, File: "b.go", StartLine: 1},
		{Scanner: "secrets", RuleID: "jwt", Severity: finding.Medium, File: "c.go"},
	}
	var buf bytes.Buffer
	if err := Write(&buf, Build("cerberus", "1.0.0", fs)); err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(buf.Bytes(), &doc); err != nil {
		t.Fatalf("not JSON: %v", err)
	}
	if doc["version"] != "2.1.0" || doc["$schema"] != Schema {
		t.Fatal("version/schema")
	}
	run := doc["runs"].([]any)[0].(map[string]any)
	driver := run["tool"].(map[string]any)["driver"].(map[string]any)
	if driver["name"] != "cerberus" {
		t.Fatal("driver name")
	}
	rules := driver["rules"].([]any)
	if len(rules) != 2 {
		t.Fatalf("rules = %d", len(rules))
	}
	r0 := rules[0].(map[string]any)
	if r0["id"] != "github-pat" || r0["defaultConfiguration"].(map[string]any)["level"] != "error" ||
		r0["properties"].(map[string]any)["security-severity"] != "9.5" {
		t.Fatalf("rule 0 = %v", r0)
	}
	results := run["results"].([]any)
	if len(results) != 3 {
		t.Fatal("results")
	}
	allowed := map[string]bool{"none": true, "note": true, "warning": true, "error": true}
	for i, ri := range results {
		r := ri.(map[string]any)
		if !allowed[r["level"].(string)] || r["message"].(map[string]any)["text"] == "" {
			t.Fatalf("result %d invalid: %v", i, r)
		}
		pl := r["locations"].([]any)[0].(map[string]any)["physicalLocation"].(map[string]any)
		if pl["artifactLocation"].(map[string]any)["uri"] == "" {
			t.Fatal("uri")
		}
		if reg, ok := pl["region"].(map[string]any); ok && reg["startLine"].(float64) < 1 {
			t.Fatal("startLine must be >= 1")
		}
		if int(r["ruleIndex"].(float64)) >= len(rules) {
			t.Fatal("ruleIndex out of range")
		}
	}
	if _, has := results[2].(map[string]any)["locations"].([]any)[0].(map[string]any)["physicalLocation"].(map[string]any)["region"]; has {
		t.Fatal("line 0 must omit region")
	}
}
