package pattern

import (
	"context"
	"regexp"
	"testing"

	"github.com/Monster-yk/cerberus/internal/scanner/sast/ast"
)

func file(t *testing.T, lang ast.Language, src string) *ast.File {
	t.Helper()
	f, err := ast.Parse(context.Background(), "x", lang, []byte(src), ast.Limits{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(f.Close)
	return f
}

func compile(t *testing.T, src string, lang ast.Language) *Pattern {
	t.Helper()
	p, err := Compile(src, lang)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func lines(ms []Match) []int {
	var out []int
	for _, m := range ms {
		out = append(out, m.Node.Start.Line)
	}
	return out
}

func eq(a, b []int) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func TestMetavariables(t *testing.T) {
	f := file(t, ast.JavaScript, `exec("ls " + name)
exec("ls")
exec(a - b)
exec(x + x)
exec(x + y)`)
	if got := lines(compile(t, "exec($X + $Y)", ast.JavaScript).Find(f, nil)); !eq(got, []int{1, 4, 5}) {
		t.Fatalf("got %v", got)
	}
	// The same metavariable twice must bind equal text.
	if got := lines(compile(t, "exec($X + $X)", ast.JavaScript).Find(f, nil)); !eq(got, []int{4}) {
		t.Fatalf("got %v", got)
	}
	ms := compile(t, "exec($X + $Y)", ast.JavaScript).Find(f, nil)
	if ms[0].Bindings["$X"].Text() != `"ls "` || ms[0].Bindings["$Y"].Text() != "name" {
		t.Fatal(ms[0].Bindings)
	}
}

func TestEllipsis(t *testing.T) {
	f := file(t, ast.JavaScript, `md5()
md5(a)
md5(a, b, c)
crypto.createHash("md5")
crypto.createHash(alg)
foo(a, secret, b)`)
	if got := lines(compile(t, "md5(...)", ast.JavaScript).Find(f, nil)); !eq(got, []int{1, 2, 3}) {
		t.Fatalf("args: %v", got)
	}
	if got := lines(compile(t, `crypto.createHash("...")`, ast.JavaScript).Find(f, nil)); !eq(got, []int{4}) {
		t.Fatalf("string: %v", got)
	}
	if got := lines(compile(t, "foo(..., secret, ...)", ast.JavaScript).Find(f, nil)); !eq(got, []int{6}) {
		t.Fatalf("middle: %v", got)
	}
}

func TestObjectProperties(t *testing.T) {
	f := file(t, ast.JavaScript, `https.request({host: h, rejectUnauthorized: false})
https.request({rejectUnauthorized: true})
new Agent({ rejectUnauthorized: false })`)
	got := lines(compile(t, "rejectUnauthorized: false", ast.JavaScript).Find(f, nil))
	if !eq(got, []int{1, 3}) {
		t.Fatalf("got %v", got)
	}
}

func TestAliases(t *testing.T) {
	f := file(t, ast.JavaScript, `const cp = require('child_process')
const { exec: run } = require('child_process')
import * as proc from 'child_process'
cp.exec(cmd)
run(cmd)
proc.exec(cmd)
other.exec(cmd)
app.get('/x', (request, response) => { response.send(request.query.q) })`)
	al := FileAliases(f)
	if got := lines(compile(t, "child_process.exec($C)", ast.JavaScript).Find(f, al)); !eq(got, []int{4, 5, 6}) {
		t.Fatalf("got %v (aliases %v)", got, al)
	}
	if got := lines(compile(t, "res.send(req.query.$P)", ast.JavaScript).Find(f, al)); !eq(got, []int{8}) {
		t.Fatalf("handler params: %v", got)
	}
}

func TestOperatorsMustMatch(t *testing.T) {
	f := file(t, ast.JavaScript, "a == b; a === b")
	if got := lines(compile(t, "$X == $Y", ast.JavaScript).Find(f, nil)); len(got) != 1 {
		t.Fatalf("got %v", got)
	}
}

func TestGoPatterns(t *testing.T) {
	f := file(t, ast.Go, `package main
import (
	ex "os/exec"
	"crypto/md5"
	"net/http"
)
func h(w http.ResponseWriter, req *http.Request) {
	ex.Command("sh", "-c", req.FormValue("c"))
	md5.Sum(b)
	_ = &tls.Config{InsecureSkipVerify: true}
}`)
	al := FileAliases(f)
	if got := lines(compile(t, "exec.Command(...)", ast.Go).Find(f, al)); !eq(got, []int{8}) {
		t.Fatalf("exec: %v", got)
	}
	if got := lines(compile(t, "r.FormValue($X)", ast.Go).Find(f, al)); !eq(got, []int{8}) {
		t.Fatalf("request alias: %v", got)
	}
	if got := lines(compile(t, "md5.Sum(...)", ast.Go).Find(f, al)); !eq(got, []int{9}) {
		t.Fatalf("md5: %v", got)
	}
	if got := lines(compile(t, "tls.Config{..., InsecureSkipVerify: true, ...}", ast.Go).Find(f, al)); !eq(got, []int{10}) {
		t.Fatalf("tls: %v", got)
	}
}

func TestCompileErrors(t *testing.T) {
	for _, src := range []string{"", "$X", "...", "foo(("} {
		if _, err := Compile(src, ast.JavaScript); err == nil {
			t.Errorf("%q compiled", src)
		}
	}
}

func TestCombinators(t *testing.T) {
	f := file(t, ast.JavaScript, `function handler() {
  exec(cmd)
  exec("ls")
}
exec(top)
describe("x", () => { exec(inTest) })`)
	p := func(s string) *Formula { return &Formula{Op: OpPattern, P: compile(t, s, ast.JavaScript)} }
	all := &Formula{Op: OpAll, Subs: []*Formula{
		p("exec($X)"),
		{Op: OpNot, Subs: []*Formula{p(`exec("...")`)}},
		{Op: OpNotInside, Subs: []*Formula{p("describe(...)")}},
	}}
	if got := lines(all.Eval(f, nil)); !eq(got, []int{2, 5}) {
		t.Fatalf("all: %v", got)
	}
	inside := &Formula{Op: OpAll, Subs: []*Formula{p("exec($X)"), {Op: OpInside, Subs: []*Formula{p("function $F(...) { ... }")}}}}
	if got := lines(inside.Eval(f, nil)); !eq(got, []int{2, 3}) {
		t.Fatalf("inside: %v", got)
	}
	either := &Formula{Op: OpEither, Subs: []*Formula{p("exec(cmd)"), p("exec(top)"), p("exec(cmd)")}}
	if got := lines(either.Eval(f, nil)); !eq(got, []int{2, 5}) {
		t.Fatalf("either: %v", got)
	}
	re := &Formula{Op: OpAll, Subs: []*Formula{p("exec($X)"), {Op: OpRegex, MV: "$X", Re: regexp.MustCompile("^in")}}}
	if got := lines(re.Eval(f, nil)); !eq(got, []int{6}) {
		t.Fatalf("regex: %v", got)
	}
}
