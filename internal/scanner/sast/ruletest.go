package sast

import (
	"context"
	"fmt"
	"io/fs"
	"path"
	"regexp"
	"sort"
	"strings"

	"github.com/Monster-yk/cerberus/internal/scanner/sast/ast"
	"github.com/Monster-yk/cerberus/internal/scanner/sast/rules"
)

// RuleTestResult is the outcome for one annotated test file.
type RuleTestResult struct {
	File     string
	Checked  int      // annotations verified
	Failures []string // human-readable mismatches
}

var annotRE = regexp.MustCompile(`\b(ruleid|ok):\s*([a-z0-9][a-z0-9.-]*)`)

// TestRules runs every source file under a testdata/ directory in fsys
// against rs and checks its annotations. A comment containing
// "ruleid: <id>" expects a finding for <id> on the next code line;
// "ok: <id>" expects none. Findings for annotated rules on unannotated
// lines are failures too, so tests catch false positives.
func TestRules(ctx context.Context, rs *rules.Set, fsys fs.FS) ([]RuleTestResult, error) {
	var paths []string
	err := fs.WalkDir(fsys, ".", func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if !d.IsDir() && path.Base(path.Dir(p)) == "testdata" {
			if _, ok := ast.Detect(p); ok {
				paths = append(paths, p)
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	sort.Strings(paths)
	sc := New(rs, Options{})
	var out []RuleTestResult
	for _, p := range paths {
		b, err := fs.ReadFile(fsys, p)
		if err != nil {
			return nil, err
		}
		out = append(out, sc.testFile(ctx, p, b))
	}
	return out, nil
}

func (s *Scanner) testFile(ctx context.Context, p string, b []byte) RuleTestResult {
	res := RuleTestResult{File: p}
	lines := strings.Split(string(b), "\n")
	want := map[int]map[string]bool{} // 1-based line -> rule -> expect finding
	mentioned := map[string]bool{}
	var pending []([2]string)
	for i, l := range lines {
		ms := annotRE.FindAllStringSubmatch(l, -1)
		code := strings.TrimSpace(annotRE.ReplaceAllString(l, ""))
		code = strings.Trim(code, "/*{} \t#")
		if len(ms) > 0 && code == "" {
			for _, m := range ms {
				pending = append(pending, [2]string{m[1], m[2]})
			}
			continue
		}
		if len(pending) > 0 && strings.TrimSpace(l) != "" {
			for _, a := range pending {
				if want[i+1] == nil {
					want[i+1] = map[string]bool{}
				}
				want[i+1][a[1]] = a[0] == "ruleid"
				mentioned[a[1]] = true
			}
			pending = nil
		}
	}
	for id := range mentioned {
		if s.rules.Get(id) == nil {
			res.Failures = append(res.Failures, fmt.Sprintf("annotation names unknown rule %q", id))
		}
	}
	fs, st, err := s.ScanSources(ctx, []Source{{Path: p, Src: b}})
	if err != nil {
		res.Failures = append(res.Failures, err.Error())
		return res
	}
	res.Failures = append(res.Failures, st.Errors...)
	got := map[int]map[string]bool{}
	for _, f := range fs {
		if got[f.StartLine] == nil {
			got[f.StartLine] = map[string]bool{}
		}
		got[f.StartLine][f.RuleID] = true
		if mentioned[f.RuleID] && !want[f.StartLine][f.RuleID] {
			if _, annotated := want[f.StartLine][f.RuleID]; annotated {
				res.Failures = append(res.Failures, fmt.Sprintf("%s:%d: false positive for %s (marked ok)", p, f.StartLine, f.RuleID))
			} else {
				res.Failures = append(res.Failures, fmt.Sprintf("%s:%d: unexpected %s", p, f.StartLine, f.RuleID))
			}
		}
	}
	for ln, rs := range want {
		for id, expect := range rs {
			res.Checked++
			if expect && !got[ln][id] {
				res.Failures = append(res.Failures, fmt.Sprintf("%s:%d: missed %s", p, ln, id))
			}
		}
	}
	sort.Strings(res.Failures)
	return res
}
