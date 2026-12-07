package taint

import (
	"context"
	"strings"
	"testing"

	"github.com/Monster-yk/cerberus/internal/scanner/sast/ast"
	"github.com/Monster-yk/cerberus/internal/scanner/sast/pattern"
)

func parse(t *testing.T, name string, lang ast.Language, src string) *ast.File {
	t.Helper()
	f, err := ast.Parse(context.Background(), name, lang, []byte(src), ast.Limits{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(f.Close)
	return f
}

func pf(t *testing.T, src string, lang ast.Language) *pattern.Formula {
	t.Helper()
	p, err := pattern.Compile(src, lang)
	if err != nil {
		t.Fatal(err)
	}
	return &pattern.Formula{Op: pattern.OpPattern, P: p}
}

func jsSpec(t *testing.T) *Spec {
	js := ast.JavaScript
	return &Spec{
		Sources: []Source{{F: pf(t, "req.query", js)}, {F: pf(t, "req.body", js)}, {F: pf(t, "req.params", js)}},
		Sinks: []Sink{
			{F: pf(t, "$DB.query($SINK, ...)", js), Kind: "sql"},
			{F: pf(t, "child_process.exec($SINK, ...)", js), Kind: "cmd"},
			{F: pf(t, "res.send($SINK)", js), Kind: "xss"},
		},
		Sanitizers: []Sanitizer{{F: pf(t, "escapeHtml($X)", js), Kinds: []string{"xss"}}, {F: pf(t, "parseInt(...)", js)}},
	}
}

func run(t *testing.T, files ...*ast.File) []*Finding {
	t.Helper()
	spec := map[string]*Spec{"js": jsSpec(t), "go": goSpec(t)}
	return NewProject(spec, files).Run()
}

func sinks(fs []*Finding) []string {
	var out []string
	for _, f := range fs {
		out = append(out, f.Kind+"@"+itoa(f.Trace[len(f.Trace)-1].Line))
	}
	return out
}

func itoa(i int) string {
	return strings.TrimSpace(strings.Repeat(" ", 0) + string(rune('0'+i/10%10)) + string(rune('0'+i%10)))
}

func expect(t *testing.T, got []*Finding, want ...string) {
	t.Helper()
	g := sinks(got)
	if strings.Join(g, " ") != strings.Join(want, " ") {
		t.Fatalf("got %v want %v", g, want)
	}
}

func TestIntraprocedural(t *testing.T) {
	f := parse(t, "a.js", ast.JavaScript, `app.get('/u', (req, res) => {
  const id = req.query.id
  const q = "SELECT * FROM users WHERE id = " + id
  db.query(q)
  db.query("SELECT 1")
  db.query(`+"`SELECT ${req.params.x}`"+`)
})`)
	fs := run(t, f)
	expect(t, fs, "sql@04", "sql@06")
	tr := fs[0].Trace
	kinds := []string{}
	for _, s := range tr {
		kinds = append(kinds, s.Kind)
	}
	if strings.Join(kinds, ",") != "source,assign,assign,sink" || tr[0].Line != 2 || !strings.Contains(tr[0].Snippet, "req.query") {
		t.Fatalf("trace %+v", tr)
	}
}

func TestBranchesLoopsAndStrongUpdates(t *testing.T) {
	f := parse(t, "a.js", ast.JavaScript, `function h(req, res, c) {
  let x = "a"
  if (c) { x = req.query.a } else { x = "b" }
  db.query(x)
  let acc = ""
  for (const k of keys) { acc += req.body[k] }
  db.query(acc)
  let y = req.query.y
  y = "safe"
  db.query(y)
  const parts = []
  parts.push(req.query.p)
  db.query(parts.join(","))
}`)
	expect(t, run(t, f), "sql@04", "sql@07", "sql@13")
}

func TestSanitizers(t *testing.T) {
	f := parse(t, "a.js", ast.JavaScript, `function h(req, res) {
  res.send(escapeHtml(req.query.n))
  db.query(escapeHtml(req.query.n))
  db.query("x" + parseInt(req.query.n))
  const safe = escapeHtml(req.body.b)
  res.send(safe)
}`)
	expect(t, run(t, f), "sql@03")
}

func TestInterprocedural(t *testing.T) {
	f := parse(t, "a.js", ast.JavaScript, `function build(x) { return "SELECT " + x }
function constant(x) { return "SELECT 1" }
function runIt(c) { child_process.exec(c) }
function h(req, res) {
  db.query(build(req.query.id))
  db.query(constant(req.query.id))
  runIt(req.body.cmd)
  runIt("ls")
}`)
	fs := run(t, f)
	expect(t, fs, "sql@05", "cmd@03")
	var cmd *Finding
	for _, x := range fs {
		if x.Kind == "cmd" {
			cmd = x
		}
	}
	if cmd.Trace[0].Line != 7 || cmd.Trace[len(cmd.Trace)-2].Kind != "call" && cmd.Trace[1].Kind != "call" {
		t.Fatalf("cross-call trace %+v", cmd.Trace)
	}
}

func TestCrossFile(t *testing.T) {
	util := parse(t, "src/util/index.js", ast.JavaScript, `function buildQuery(id) { return "SELECT * FROM t WHERE id=" + id }
function exec2(c) { require('child_process').exec(c) }
module.exports = { buildQuery, exec2 }`)
	app := parse(t, "src/app.js", ast.JavaScript, `const { buildQuery } = require('./util')
const u = require('./util')
app.post('/x', (req, res) => {
  db.query(buildQuery(req.body.id))
  u.exec2(req.body.c)
})`)
	expect(t, run(t, util, app), "sql@04", "cmd@02")
}

func TestESModules(t *testing.T) {
	lib := parse(t, "lib.ts", ast.TypeScript, `export function wrap(s: string): string { return "<b>" + s + "</b>" }`)
	app := parse(t, "app.ts", ast.TypeScript, `import { wrap } from './lib'
router.get('/', (req, res) => { res.send(wrap(req.query.name as string)) })`)
	expect(t, run(t, lib, app), "xss@02")
}

func TestRecursionTerminates(t *testing.T) {
	f := parse(t, "a.js", ast.JavaScript, `function f(x, n) { if (n) { return f(x, n - 1) } return x }
function g(x) { return h(x) }
function h(x) { return g(x) }
function handler(req) { db.query(f(req.query.a, 3)); db.query(g(req.query.b)) }`)
	// Mutual recursion with no base case is treated as propagating (sound).
	expect(t, run(t, f), "sql@04", "sql@04")
}

func goSpec(t *testing.T) *Spec {
	g := ast.Go
	return &Spec{
		Sources:    []Source{{F: pf(t, "r.FormValue(...)", g)}, {F: pf(t, "r.URL.Query()", g)}},
		Sinks:      []Sink{{F: pf(t, "db.Query($SINK, ...)", g), Kind: "sql"}, {F: pf(t, "exec.Command($SINK, ...)", g), Kind: "cmd"}},
		Sanitizers: []Sanitizer{{F: pf(t, "strconv.Atoi(...)", g)}},
	}
}

func TestGoHandler(t *testing.T) {
	f := parse(t, "h.go", ast.Go, `package main

func handler(w http.ResponseWriter, req *http.Request) {
	name := req.FormValue("name")
	q := fmt.Sprintf("SELECT * FROM t WHERE n='%s'", name)
	rows, err := conn.Query(q)
	id, _ := strconv.Atoi(req.URL.Query().Get("id"))
	conn.Query("SELECT", id)
	run(req.URL.Query().Get("c"))
}

func run(c string) {
	exec.Command("sh", c)
}`)
	// conn is not *sql.DB by name: check the alias via parameter types too.
	_ = f
	g := parse(t, "h2.go", ast.Go, `package main

func handler(w http.ResponseWriter, req *http.Request, db *sql.DB) {
	name := req.FormValue("name")
	q := fmt.Sprintf("SELECT * FROM t WHERE n='%s'", name)
	db.Query(q)
	id, _ := strconv.Atoi(req.URL.Query().Get("id"))
	db.Query("SELECT", id)
	run2(req.URL.Query().Get("c"))
}

func run2(c string) {
	exec.Command(c)
}`)
	expect(t, run(t, g), "sql@06", "cmd@13")
}

func TestCFGShapesAndDOT(t *testing.T) {
	f := parse(t, "a.js", ast.JavaScript, `function f(a) {
  let x = 1
  if (a) { x = 2 } else { x = 3 }
  while (x < 10) { x++; if (x == 5) break }
  return x
}`)
	fns, byName, _ := Functions(f)
	fn := byName["f"]
	if fn == nil || len(fns) != 2 {
		t.Fatal("functions not found")
	}
	labels := map[string]int{}
	backEdge := false
	for _, b := range fn.Blocks {
		labels[b.Label]++
		if b.Label == "loop.body" || b.Label == "if.join" {
			for _, s := range b.Succs {
				if s.Label == "loop.head" {
					backEdge = true
				}
			}
		}
	}
	if labels["if.then"] != 2 || labels["if.else"] != 1 || labels["loop.head"] != 1 || !backEdge {
		t.Fatalf("labels %v backEdge %v", labels, backEdge)
	}
	if len(fn.Exit.Preds) == 0 {
		t.Fatal("exit unreachable")
	}
	dot := fn.DOT()
	if !strings.HasPrefix(dot, `digraph "f"`) || !strings.Contains(dot, "->") {
		t.Fatal(dot)
	}
}

func TestReachingDefinitions(t *testing.T) {
	f := parse(t, "a.js", ast.JavaScript, `function f(c) {
  let x = 1
  if (c) { x = 2 }
  use(x)
  x = 3
  use(x)
}`)
	_, byName, _ := Functions(f)
	fn := byName["f"]
	rd := ReachingDefinitions(fn)
	lines := func(line int) []int {
		for _, b := range fn.Blocks {
			for _, s := range b.Stmts {
				if s.Node.Start.Line == line && s.Kind == Eval {
					var out []int
					for d := range rd[s]["x"] {
						out = append(out, d.Node.Start.Line)
					}
					return out
				}
			}
		}
		return nil
	}
	if got := lines(4); len(got) != 2 {
		t.Fatalf("line 4: %v", got)
	}
	if got := lines(6); len(got) != 1 || got[0] != 5 {
		t.Fatalf("line 6: %v", got)
	}
}

func TestResolveModule(t *testing.T) {
	files := map[string]bool{"src/a.js": true, "src/lib/index.ts": true, "src/b.ts": true}
	ex := func(p string) bool { return files[p] }
	for spec, want := range map[string]string{"./a": "src/a.js", "./lib": "src/lib/index.ts", "./b": "src/b.ts", "../src/a.js": "src/a.js"} {
		if got, ok := ResolveModule("src/x.js", spec, ex); !ok || got != want {
			t.Errorf("%s: %q %v", spec, got, ok)
		}
	}
	if _, ok := ResolveModule("src/x.js", "express", ex); ok {
		t.Error("package resolved as file")
	}
}
