package sast

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Monster-yk/cerberus/internal/finding"
	"github.com/Monster-yk/cerberus/internal/scanner"
	"github.com/Monster-yk/cerberus/internal/scanner/sast/rules"
)

func scanSrc(t *testing.T, opt Options, srcs ...Source) []finding.Finding {
	t.Helper()
	fs, _, err := New(rules.MustBuiltin(), opt).ScanSources(context.Background(), srcs)
	if err != nil {
		t.Fatal(err)
	}
	return fs
}

func ids(fs []finding.Finding) string {
	var out []string
	for _, f := range fs {
		out = append(out, f.RuleID)
	}
	return strings.Join(out, ",")
}

func TestCrossFileTraceAndSuppression(t *testing.T) {
	route := Source{Path: "routes/user.js", Src: []byte(`const repo = require('../db/repo')
module.exports = (req, res) => {
  repo.find(req.query.id)
}`)}
	repo := Source{Path: "db/repo.js", Src: []byte(`exports.find = function (id) {
  return db.query("SELECT * FROM u WHERE id = " + id)
}`)}
	fs := scanSrc(t, Options{}, route, repo)
	var sql *finding.Finding
	for i := range fs {
		if fs[i].RuleID == "js.sql-injection" {
			sql = &fs[i]
		}
	}
	if sql == nil {
		t.Fatalf("no sql finding: %s", ids(fs))
	}
	if len(sql.Trace) < 3 || sql.Trace[0].File != "routes/user.js" || sql.Trace[len(sql.Trace)-1].File != "db/repo.js" {
		t.Fatalf("trace %+v", sql.Trace)
	}
	if sql.Fingerprint == "" || sql.Scanner != "sast" || sql.CWE != "CWE-89" {
		t.Fatalf("%+v", sql)
	}

	repo.Src = []byte(strings.Replace(string(repo.Src), "return db", "// cerberus-ignore: js.sql-injection\n  return db", 1))
	if fs := scanSrc(t, Options{}, route, repo); strings.Contains(ids(fs), "js.sql-injection") {
		t.Fatalf("not suppressed: %s", ids(fs))
	}
	other := Source{Path: "a.js", Src: []byte("eval(x) // cerberus-ignore: js.something-else\neval(y) // cerberus-ignore\n")}
	if got := ids(scanSrc(t, Options{}, other)); got != "js.eval-dynamic" {
		t.Fatalf("got %s", got)
	}
}

func TestOnlyAndNoTaint(t *testing.T) {
	src := Source{Path: "a.js", Src: []byte("app.get('/', (req, res) => { eval(req.query.x) })\n")}
	if got := ids(scanSrc(t, Options{Only: []string{"js.code-injection"}}, src)); got != "js.code-injection" {
		t.Fatalf("only: %s", got)
	}
	if got := ids(scanSrc(t, Options{NoTaint: true}, src)); got != "js.eval-dynamic" {
		t.Fatalf("notaint: %s", got)
	}
}

func TestLimitsSkipFiles(t *testing.T) {
	big := Source{Path: "big.js", Src: []byte(strings.Repeat("eval(x)\n", 1000))}
	deep := Source{Path: "deep.js", Src: []byte(strings.Repeat("(", 3000) + "1" + strings.Repeat(")", 3000))}
	sc := New(rules.MustBuiltin(), Options{})
	sc.opt.Limits.MaxBytes = 1000
	fs, st, err := sc.ScanSources(context.Background(), []Source{big, deep, {Path: "ok.js", Src: []byte("eval(x)\n")}})
	if err != nil {
		t.Fatal(err)
	}
	if st.Skipped != 2 || st.Files != 1 || ids(fs) != "js.eval-dynamic" {
		t.Fatalf("stats %+v findings %s", st, ids(fs))
	}
}

func TestScanDirectory(t *testing.T) {
	dir := t.TempDir()
	must := func(p, s string) {
		if err := os.MkdirAll(filepath.Dir(filepath.Join(dir, p)), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, p), []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	must("src/a.ts", "const x: string = location.hash\ndocument.write(x)\n")
	must("node_modules/lib/b.js", "eval(x)\n")
	must("dist/app.min.js", "eval(x)\n")
	must("main.go", "package main\nimport \"crypto/md5\"\nfunc main() { md5.New() }\n")
	fs, err := New(rules.MustBuiltin(), Options{}).Scan(context.Background(), scanner.Input{Dir: dir})
	if err != nil {
		t.Fatal(err)
	}
	if got := ids(fs); got != "go.weak-hash,js.reflected-xss" {
		t.Fatalf("got %s", got)
	}
	if fs[1].File != "src/a.ts" || fs[1].StartLine != 2 {
		t.Fatalf("%+v", fs[1])
	}
}

func TestCancelled(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, _, err := New(rules.MustBuiltin(), Options{}).ScanSources(ctx, []Source{{Path: "a.js", Src: []byte("eval(x)")}}); err == nil {
		t.Fatal("want error")
	}
}

func FuzzScan(f *testing.F) {
	f.Add("a.js", "app.get('/', (req, res) => { db.query('x' + req.query.id) })")
	f.Add("a.go", "package p\nfunc f(r *http.Request) { db.Query(r.FormValue(\"a\")) }")
	f.Add("a.ts", "for (;;) { while (x) { try { y() } catch { z = w } } }")
	sc := New(rules.MustBuiltin(), Options{Parallelism: 1})
	f.Fuzz(func(_ *testing.T, name, src string) {
		if !strings.HasSuffix(name, ".js") && !strings.HasSuffix(name, ".go") && !strings.HasSuffix(name, ".ts") {
			name = "f.js"
		}
		_, _, _ = sc.ScanSources(context.Background(), []Source{{Path: name, Src: []byte(src)}})
	})
}

func BenchmarkScanJS(b *testing.B) {
	body, err := os.ReadFile("rules/js/testdata/taint.js")
	if err != nil {
		b.Fatal(err)
	}
	var srcs []Source
	for i := 0; i < 50; i++ {
		srcs = append(srcs, Source{Path: "f" + string(rune('a'+i%26)) + string(rune('a'+i/26)) + ".js", Src: body})
	}
	sc := New(rules.MustBuiltin(), Options{})
	b.SetBytes(int64(len(body) * len(srcs)))
	b.ResetTimer()
	for b.Loop() {
		if _, _, err := sc.ScanSources(context.Background(), srcs); err != nil {
			b.Fatal(err)
		}
	}
}
