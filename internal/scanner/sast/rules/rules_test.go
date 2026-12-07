package rules

import (
	"strings"
	"testing"
	"testing/fstest"
)

func TestBuiltinLoads(t *testing.T) {
	s, err := LoadBuiltin()
	if err != nil {
		t.Fatal(err)
	}
	var js, goRules int
	for _, r := range s.Rules {
		if r.Applies("javascript") {
			js++
		}
		if r.Applies("go") {
			goRules++
		}
	}
	if js < 30 || goRules < 10 {
		t.Fatalf("js=%d go=%d", js, goRules)
	}
	if s.Models["js"] == nil || s.Models["go"] == nil {
		t.Fatal("missing models")
	}
	if len(s.ForKind("sql")) != 2 {
		t.Fatalf("sql rules: %d", len(s.ForKind("sql")))
	}
}

func TestValidationErrors(t *testing.T) {
	cases := map[string]string{
		"rules:\n  - id: Bad Id\n    message: m\n    severity: high\n    languages: [go]\n    pattern: f()\n":                                                                            "id must be dotted",
		"rules:\n  - id: a.b\n    message: m\n    severity: urgent\n    languages: [go]\n    pattern: f()\n":                                                                             `severity "urgent"`,
		"rules:\n  - id: a.b\n    message: m\n    severity: high\n    languages: [cobol]\n    pattern: f()\n":                                                                            `unknown language "cobol"`,
		"rules:\n  - id: a.b\n    message: m\n    severity: high\n    languages: [go]\n    patern: f()\n":                                                                                `unknown key "patern"`,
		"rules:\n  - id: a.b\n    message: m\n    severity: high\n    languages: [go]\n":                                                                                                 "needs pattern",
		"rules:\n  - id: a.b\n    message: m\n    severity: high\n    languages: [go]\n    pattern-not: f()\n":                                                                           "only valid inside patterns",
		"rules:\n  - id: a.b\n    message: m\n    severity: high\n    languages: [go]\n    patterns:\n      - pattern-not: f()\n":                                                        "at least one pattern",
		"rules:\n  - id: a.b\n    message: m\n    severity: high\n    languages: [go]\n    mode: taint\n":                                                                                "needs kinds",
		"rules:\n  - id: a.b\n    message: m\n    severity: high\n    languages: [go]\n    pattern: 'f('\n":                                                                              "does not parse",
		"rules:\n  - id: a.b\n    message: m\n    severity: high\n    languages: [go]\n    patterns:\n      - pattern: f($X)\n      - metavariable-regex: {metavariable: X, regex: a}\n": "is not a metavariable",
		"other: 1\n":  `unknown key "other"`,
		"rules: []\n": "no rules",
	}
	for src, want := range cases {
		_, err := ParseRules("r.yml", []byte(src))
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%q: got %v, want %q", src, err, want)
		}
	}
}

func TestLoadDuplicatesAndMissingModel(t *testing.T) {
	rule := "rules:\n  - id: a.b\n    message: m\n    severity: high\n    languages: [go]\n    mode: taint\n    kinds: [sql]\n"
	_, err := Load(fstest.MapFS{"x/a.yml": {Data: []byte(rule)}, "x/b.yml": {Data: []byte(rule)}})
	if err == nil || !strings.Contains(err.Error(), "already defined") {
		t.Fatalf("dup: %v", err)
	}
	_, err = Load(fstest.MapFS{"x/a.yml": {Data: []byte(rule)}})
	if err == nil || !strings.Contains(err.Error(), "no go model") {
		t.Fatalf("model: %v", err)
	}
	model := "language: go\nsinks:\n  - kind: sql\n    pattern: db.Query($SINK)\n"
	s, err := Load(fstest.MapFS{"x/a.yml": {Data: []byte(rule)}, "models/go.yml": {Data: []byte(model)}})
	if err != nil || len(s.Models["go"].Sinks) != 1 {
		t.Fatalf("ok case: %v", err)
	}
	if s.Get("a.b") == nil || s.Get("nope") != nil {
		t.Fatal("Get")
	}
}
