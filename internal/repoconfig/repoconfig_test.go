package repoconfig

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Monster-yk/cerberus/internal/finding"
)

func TestParseValid(t *testing.T) {
	cfg, err := Parse(".cerberus.yml", []byte(`
version: 1
scanners: [secrets, deps]
ignore_paths: [vendor/]
rules:
  disable: [generic-api-key]
secrets:
  ignore_paths: [testdata/]
deps:
  deny_licenses: [AGPL-3.0]
  ignore:
    - id: CVE-2020-1
      justification: vulnerable_code_not_present
`))
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.Scanners) != 2 || cfg.Rules.Disable[0] != "generic-api-key" || cfg.Deps.Ignore[0].VulnID != "CVE-2020-1" {
		t.Fatalf("%+v", cfg)
	}
}

func TestParseRejects(t *testing.T) {
	for name, doc := range map[string]string{
		"unknown key":     "scaners: [secrets]\n",
		"nested unknown":  "secrets:\n  ignore_path: [x]\n",
		"fail_on in file": "fail_on: high\n", // set in the dashboard, not the file
		"bad scanner":     "scanners: [secrets, magic]\n",
		"escaping path":   "ignore_paths: [../etc]\n",
		"bad version":     "version: 3\n",
		"bad justif":      "deps:\n  ignore:\n    - id: X\n      justification: trust_me\n",
		"wrong type":      "scanners: secrets\n",
	} {
		if _, err := Parse(".cerberus.yml", []byte(doc)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	_, err := Parse(".cerberus.yml", []byte("scaners: [secrets]\n"))
	if !strings.Contains(err.Error(), "line 1") || !strings.Contains(err.Error(), "scaners") {
		t.Fatalf("unhelpful error: %v", err)
	}
}

func TestEmptyFileIsValid(t *testing.T) {
	if _, err := Parse("x", nil); err != nil {
		t.Fatal(err)
	}
}

func TestLoad(t *testing.T) {
	dir := t.TempDir()
	if _, _, found, err := Load(dir); found || err != nil {
		t.Fatal("found config in empty dir")
	}
	_ = os.WriteFile(filepath.Join(dir, ".sentinel.yml"), []byte("scanners: [deps]\n"), 0o600)
	cfg, file, found, err := Load(dir)
	if err != nil || !found || file != ".sentinel.yml" || cfg.Scanners[0] != "deps" {
		t.Fatal(cfg, file, found, err)
	}
}

func TestMergeAndFilter(t *testing.T) {
	e := Merge([]string{"secrets"}, []string{"vendor/"}, map[string]bool{"r1": true, "r2": false}, Config{IgnorePaths: []string{"gen/"}, Rules: Rules{Disable: []string{"r3"}}})
	if !e.Scanners["secrets"] || e.Scanners["deps"] {
		t.Fatal(e.Scanners)
	}
	fs := []finding.Finding{
		{RuleID: "r1", File: "a.go"}, {RuleID: "r2", File: "a.go"}, {RuleID: "r3", File: "a.go"},
		{RuleID: "x", File: "vendor/a/b.go"}, {RuleID: "x", File: "gen/z.go"}, {RuleID: "x", File: "main.go"},
	}
	got := e.Filter(fs)
	if len(got) != 2 || got[0].RuleID != "r2" || got[1].File != "main.go" {
		t.Fatalf("%+v", got)
	}
}
