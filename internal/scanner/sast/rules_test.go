package sast

import (
	"context"
	"os"
	"strings"
	"testing"

	"github.com/Monster-yk/cerberus/internal/scanner/sast/rules"
)

func TestBuiltinRules(t *testing.T) {
	rs, err := rules.LoadBuiltin()
	if err != nil {
		t.Fatal(err)
	}
	res, err := TestRules(context.Background(), rs, os.DirFS("rules"))
	if err != nil {
		t.Fatal(err)
	}
	if len(res) == 0 {
		t.Fatal("no rule test files found")
	}
	tested := map[string]bool{}
	for _, r := range res {
		for _, f := range r.Failures {
			t.Error(f)
		}
		b, _ := os.ReadFile("rules/" + r.File)
		for _, m := range annotRE.FindAllStringSubmatch(string(b), -1) {
			if m[1] == "ruleid" {
				tested[m[2]] = true
			}
		}
	}
	var untested []string
	for _, r := range rs.Rules {
		if !tested[r.ID] {
			untested = append(untested, r.ID)
		}
	}
	if len(untested) > 0 {
		t.Errorf("rules without a ruleid test: %s", strings.Join(untested, ", "))
	}
}
