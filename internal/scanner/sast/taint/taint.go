package taint

import (
	"path"
	"runtime"
	"sort"
	"strings"
	"sync"

	"github.com/Monster-yk/cerberus/internal/scanner/sast/ast"
	"github.com/Monster-yk/cerberus/internal/scanner/sast/pattern"
)

// Model entries come from the language models (rules/models/*.yml).
type (
	// Source marks attacker-controlled values.
	Source struct {
		F     *pattern.Formula
		Label string
	}
	// Sink is a dangerous call; $SINK binds the argument that must be clean.
	Sink struct {
		F    *pattern.Formula
		Kind string // sql, cmd, xss, path, ssrf, redirect, code, ...
	}
	// Sanitizer makes a value safe for some sink kinds.
	Sanitizer struct {
		F     *pattern.Formula
		Kinds []string // the sink kinds it protects against; empty = all
	}
)

// Spec is the taint model for one language family.
type Spec struct {
	Sources    []Source
	Sinks      []Sink
	Sanitizers []Sanitizer
}

// Step is one hop of a trace.
type Step struct {
	File    string `json:"file"`
	Line    int    `json:"line"`
	Col     int    `json:"col"`
	Kind    string `json:"kind"` // source, assign, call, return, sink
	Snippet string `json:"snippet"`
}

// Finding is a source-to-sink flow.
type Finding struct {
	Kind  string
	File  *ast.File
	Sink  *ast.Node
	Trace []Step
}

// Limits keep the analysis bounded.
const (
	maxFlowsPerVar = 6
	maxTrace       = 24
	maxRounds      = 4 // summary fixpoint rounds (recursion, call chains)
	maxEvalDepth   = 200
)

type flow struct {
	param     int // -1 = a real source
	sanitized map[string]bool
	trace     []Step
}

func (f flow) key() string {
	ks := make([]string, 0, len(f.sanitized))
	for k := range f.sanitized {
		ks = append(ks, k)
	}
	sort.Strings(ks)
	return string(rune(f.param+2)) + strings.Join(ks, ",")
}

func (f flow) safeFor(kind string) bool { return f.sanitized["*"] || f.sanitized[kind] }

func (f flow) with(s Step, extraSan []string) flow {
	out := flow{param: f.param, sanitized: f.sanitized}
	if len(extraSan) > 0 {
		out.sanitized = map[string]bool{}
		for k := range f.sanitized {
			out.sanitized[k] = true
		}
		for _, k := range extraSan {
			out.sanitized[k] = true
		}
	}
	tr := f.trace
	if len(tr) >= maxTrace {
		tr = tr[:maxTrace-1]
	}
	out.trace = append(append(make([]Step, 0, len(tr)+1), tr...), s)
	return out
}

type taintSet []flow

func union(a, b taintSet) taintSet {
	if len(b) == 0 {
		return a
	}
	if len(a) == 0 {
		return b
	}
	out := append(taintSet{}, a...)
outer:
	for _, fb := range b {
		for i, fa := range out {
			if fa.key() == fb.key() {
				if len(fb.trace) < len(fa.trace) {
					out[i] = fb
				}
				continue outer
			}
		}
		if len(out) < maxFlowsPerVar {
			out = append(out, fb)
		}
	}
	return out
}

type state map[string]taintSet

type lattice struct{ a *analysis }

func (lattice) Bottom() state { return state{} }

func (lattice) Join(x, y state) state {
	out := make(state, len(x)+len(y))
	for k, v := range x {
		out[k] = v
	}
	for k, v := range y {
		out[k] = union(out[k], v)
	}
	return out
}

func (lattice) Equal(x, y state) bool {
	if len(x) != len(y) {
		return false
	}
	for k, a := range x {
		b, ok := y[k]
		if !ok || len(a) != len(b) {
			return false
		}
		keys := map[string]bool{}
		for _, f := range a {
			keys[f.key()] = true
		}
		for _, f := range b {
			if !keys[f.key()] {
				return false
			}
		}
	}
	return true
}

func (l lattice) Transfer(b *Block, in state) state {
	st := l.Join(in, state{})
	for _, s := range b.Stmts {
		l.a.transfer(s, st)
	}
	return st
}

// summary describes a function to its callers.
type summary struct {
	paramToReturn map[int][]flow    // flows from param i to the return value (trace inside the callee)
	paramToSink   map[int][]sinkHit // param i reaches a sink inside the callee
	returnsSource []flow            // the return value carries a real source
}

type sinkHit struct {
	kind  string
	trace []Step
}

func (s *summary) signature() string {
	var parts []string
	for p, fs := range s.paramToReturn {
		for _, f := range fs {
			parts = append(parts, "r"+string(rune(p+'0'))+f.key())
		}
	}
	for p, hs := range s.paramToSink {
		for _, h := range hs {
			parts = append(parts, "s"+string(rune(p+'0'))+h.kind)
		}
	}
	if len(s.returnsSource) > 0 {
		parts = append(parts, "src")
	}
	sort.Strings(parts)
	return strings.Join(parts, "|")
}

type fileInfo struct {
	f        *ast.File
	al       pattern.Aliases
	fns      []*Func
	byName   map[string]*Func
	exports  map[string]*Func
	sources  map[[2]int]bool
	sanit    map[[2]int][]string
	sinks    []sinkSite
	fnOfNode map[*ast.Node]*Func
}

type sinkSite struct {
	node, arg *ast.Node
	kind      string
}

// Project analyses a set of files together so flows can cross files.
type Project struct {
	spec      map[string]*Spec // by language family
	files     map[string]*fileInfo
	order     []string
	summaries map[*Func]*summary
	fileOf    map[*Func]*fileInfo
	findings  map[findingKey]*Finding
	dirFuncs  map[string]map[string]*Func // Go: package (directory) scope
}

// NewProject builds an analysis over files with a spec per family ("js", "go").
func NewProject(spec map[string]*Spec, files []*ast.File) *Project {
	p := &Project{spec: spec, files: map[string]*fileInfo{}, summaries: map[*Func]*summary{}, fileOf: map[*Func]*fileInfo{},
		findings: map[findingKey]*Finding{}, dirFuncs: map[string]map[string]*Func{}}
	// Evaluating the models is the expensive part and is independent per
	// file, so do it in parallel; the cross-file wiring below is serial.
	infos := make([]*fileInfo, len(files))
	var wg sync.WaitGroup
	sem := make(chan struct{}, runtime.GOMAXPROCS(0))
	for i, f := range files {
		sp := spec[f.Lang.Family()]
		if sp == nil {
			continue
		}
		wg.Add(1)
		sem <- struct{}{}
		go func() {
			defer func() { <-sem; wg.Done() }()
			infos[i] = modelFile(f, sp)
		}()
	}
	wg.Wait()
	for i, fi := range infos {
		if fi == nil {
			continue
		}
		f := files[i]
		for _, fn := range fi.fns {
			p.fileOf[fn] = fi
		}
		p.files[f.Path] = fi
		p.order = append(p.order, f.Path)
		if f.Lang == ast.Go {
			dir := path.Dir(f.Path)
			if p.dirFuncs[dir] == nil {
				p.dirFuncs[dir] = map[string]*Func{}
			}
			for name, fn := range fi.byName {
				p.dirFuncs[dir][name] = fn
			}
		}
	}
	sort.Strings(p.order)
	return p
}

func modelFile(f *ast.File, sp *Spec) *fileInfo {
	fi := &fileInfo{f: f, al: pattern.FileAliases(f), sources: map[[2]int]bool{}, sanit: map[[2]int][]string{}, fnOfNode: map[*ast.Node]*Func{}}
	fi.fns, fi.byName, fi.exports = Functions(f)
	for _, fn := range fi.fns {
		if fn.Node != nil {
			fi.fnOfNode[fn.Node] = fn
		}
	}
	for _, s := range sp.Sources {
		for _, m := range s.F.Eval(f, fi.al) {
			fi.sources[rng(m.Node)] = true
		}
	}
	for _, s := range sp.Sanitizers {
		kinds := s.Kinds
		if len(kinds) == 0 {
			kinds = []string{"*"}
		}
		for _, m := range s.F.Eval(f, fi.al) {
			fi.sanit[rng(m.Node)] = append(fi.sanit[rng(m.Node)], kinds...)
		}
	}
	for _, s := range sp.Sinks {
		for _, m := range s.F.Eval(f, fi.al) {
			arg := m.Bindings["$SINK"]
			if arg == nil {
				arg = m.Node
			}
			fi.sinks = append(fi.sinks, sinkSite{node: m.Node, arg: arg, kind: s.Kind})
		}
	}
	return fi
}

func rng(n *ast.Node) [2]int { return [2]int{n.StartByte, n.EndByte} }

// Run computes summaries to a fixpoint, then reports flows.
func (p *Project) Run() []*Finding {
	for round := 0; round < maxRounds; round++ {
		changed := false
		for _, path := range p.order {
			for _, fn := range p.files[path].fns {
				before := ""
				if s := p.summaries[fn]; s != nil {
					before = s.signature()
				}
				s := p.analyze(fn, false)
				p.summaries[fn] = s
				if s.signature() != before {
					changed = true
				}
			}
		}
		if !changed {
			break
		}
	}
	for _, path := range p.order {
		for _, fn := range p.files[path].fns {
			p.analyze(fn, true)
		}
	}
	out := make([]*Finding, 0, len(p.findings))
	for _, f := range p.findings {
		out = append(out, f)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].File.Path != out[j].File.Path {
			return out[i].File.Path < out[j].File.Path
		}
		return out[i].Sink.StartByte < out[j].Sink.StartByte
	})
	return out
}

type analysis struct {
	p      *Project
	fi     *fileInfo
	fn     *Func
	sum    *summary
	report bool
	depth  int
}

func (p *Project) analyze(fn *Func, report bool) *summary {
	fi := p.fileOf[fn]
	a := &analysis{p: p, fi: fi, fn: fn, report: report,
		sum: &summary{paramToReturn: map[int][]flow{}, paramToSink: map[int][]sinkHit{}}}
	entry := state{}
	for i, names := range fn.Params {
		for _, name := range strings.Split(names, ",") {
			if name != "" && name != "_" {
				entry[name] = taintSet{{param: i, trace: []Step{a.step(fn.Node, "param")}}}
			}
		}
	}
	l := lattice{a: a}
	ins := Solve[state](fn, l, entry)
	// Re-run each block from its fixpoint state, checking sinks and returns.
	for _, b := range fn.Blocks {
		st := l.Join(ins[b], state{})
		for _, s := range b.Stmts {
			a.check(s, st)
			a.transfer(s, st)
		}
	}
	return a.sum
}

func (a *analysis) step(n *ast.Node, kind string) Step {
	if n == nil {
		return Step{File: a.fi.f.Path, Kind: kind}
	}
	return Step{File: a.fi.f.Path, Line: n.Start.Line, Col: n.Start.Col, Kind: kind, Snippet: oneLine(n.Text(), 120)}
}

var mutators = map[string]bool{"push": true, "unshift": true, "append": true, "set": true, "add": true, "write": true,
	"Write": true, "WriteString": true, "Set": true, "Add": true, "concat": true}

func (a *analysis) transfer(s *Stmt, st state) {
	switch s.Kind {
	case Assign:
		fs := a.eval(s.Value, st)
		var stepped taintSet
		for _, f := range fs {
			stepped = append(stepped, f.with(a.step(s.Node, "assign"), nil))
		}
		for _, t := range s.Targets {
			if s.Weak {
				st[t] = union(st[t], stepped)
			} else {
				st[t] = stepped
			}
		}
		a.mutatorCalls(s.Value, st)
	case Eval:
		if s.Value != nil {
			a.mutatorCalls(s.Value, st)
		}
	}
}

// mutatorCalls: arr.push(x) / sb.WriteString(x) taint the receiver.
func (a *analysis) mutatorCalls(n *ast.Node, st state) {
	a.walkOwn(n, func(x *ast.Node) {
		if x.Kind != "call_expression" {
			return
		}
		fn := x.ChildByField("function")
		if fn == nil {
			return
		}
		var recv, prop *ast.Node
		switch fn.Kind {
		case "member_expression":
			recv, prop = fn.ChildByField("object"), fn.ChildByField("property")
		case "selector_expression":
			recv, prop = fn.ChildByField("operand"), fn.ChildByField("field")
		default:
			return
		}
		if recv == nil || prop == nil || recv.Kind != "identifier" || !mutators[prop.Text()] {
			return
		}
		if args := x.ChildByField("arguments"); args != nil {
			fs := a.eval(args, st)
			if len(fs) > 0 {
				var stepped taintSet
				for _, f := range fs {
					stepped = append(stepped, f.with(a.step(x, "assign"), nil))
				}
				st[recv.Text()] = union(st[recv.Text()], stepped)
			}
		}
	})
}

// walkOwn visits nodes under n that belong to the current function (not to
// nested functions, which are analysed on their own).
func (a *analysis) walkOwn(n *ast.Node, fn func(*ast.Node)) {
	n.Walk(func(x *ast.Node) bool {
		if x != n && isFunction(x) {
			return false
		}
		fn(x)
		return true
	})
}

func (a *analysis) check(s *Stmt, st state) {
	if s.Kind == Return && s.Value != nil {
		for _, f := range a.eval(s.Value, st) {
			if f.param >= 0 {
				a.sum.paramToReturn[f.param] = append(a.sum.paramToReturn[f.param], f.with(a.step(s.Node, "return"), nil))
			} else if len(a.sum.returnsSource) < maxFlowsPerVar {
				a.sum.returnsSource = append(a.sum.returnsSource, f.with(a.step(s.Node, "return"), nil))
			}
		}
	}
	if s.Node == nil {
		return
	}
	// Direct sinks inside this statement.
	for _, sk := range a.fi.sinks {
		if !s.Node.Contains(sk.node) || a.owner(sk.node) != a.fn.Node {
			continue
		}
		if s.Kind == Assign && s.Value != nil && !s.Value.Contains(sk.node) && !sk.node.Contains(s.Value) && sk.node != s.Node {
			// e.g. a sink in the declaration's name; ignore
			continue
		}
		for _, f := range a.eval(sk.arg, st) {
			if f.safeFor(sk.kind) {
				continue
			}
			tr := f.with(a.step(sk.node, "sink"), nil).trace
			a.hit(f.param, sk.kind, sk.node, tr)
		}
	}
	// Sinks reached through calls to analysed functions.
	a.walkOwn(s.Node, func(x *ast.Node) {
		if x.Kind != "call_expression" && x.Kind != "new_expression" {
			return
		}
		callee := a.resolve(x)
		if callee == nil {
			return
		}
		sum := a.p.summaries[callee]
		if sum == nil {
			return
		}
		args := argList(x)
		for i, hits := range sum.paramToSink {
			if i >= len(args) {
				continue
			}
			for _, f := range a.eval(args[i], st) {
				for _, h := range hits {
					if f.safeFor(h.kind) {
						continue
					}
					tr := f.with(a.step(x, "call"), nil).trace
					tr = append(tr, h.trace...)
					if len(tr) > maxTrace {
						tr = append(tr[:2], tr[len(tr)-maxTrace+2:]...)
					}
					a.hit(f.param, h.kind, x, tr)
				}
			}
		}
	})
}

func (a *analysis) hit(param int, kind string, sinkNode *ast.Node, trace []Step) {
	if param >= 0 {
		hs := a.sum.paramToSink[param]
		for _, h := range hs {
			if h.kind == kind {
				return
			}
		}
		a.sum.paramToSink[param] = append(hs, sinkHit{kind: kind, trace: trimParam(trace)})
		return
	}
	if !a.report {
		return
	}
	last := trace[len(trace)-1]
	key := findingKey{file: last.File, line: last.Line, col: last.Col, kind: kind}
	if prev, ok := a.p.findings[key]; ok && len(prev.Trace) <= len(trace) {
		return
	}
	a.p.findings[key] = &Finding{Kind: kind, File: a.fi.f, Sink: sinkNode, Trace: trace}
}

// trimParam drops the leading "param" pseudo-step from callee traces.
func trimParam(tr []Step) []Step {
	if len(tr) > 0 && tr[0].Kind == "param" {
		return tr[1:]
	}
	return tr
}

type findingKey struct {
	file      string
	line, col int
	kind      string
}

// owner returns the function node that encloses n (nil = module level).
func (a *analysis) owner(n *ast.Node) *ast.Node {
	for p := n.Parent; p != nil; p = p.Parent {
		if isFunction(p) && p.Kind != "class_declaration" && p.Kind != "class" {
			return p
		}
	}
	return nil
}

func argList(call *ast.Node) []*ast.Node {
	args := call.ChildByField("arguments")
	if args == nil {
		return nil
	}
	return args.NamedChildren()
}

// resolve maps a call to an analysed function: same file, Go package,
// require/import of a project file, or this.method().
func (a *analysis) resolve(call *ast.Node) *Func {
	fn := call.ChildByField("function")
	if fn == nil {
		fn = call.ChildByField("constructor")
	}
	if fn == nil {
		return nil
	}
	fi := a.fi
	switch fn.Kind {
	case "identifier":
		name := fn.Text()
		if f := fi.byName[name]; f != nil {
			return f
		}
		if fi.f.Lang == ast.Go {
			return a.p.dirFuncs[path.Dir(fi.f.Path)][name]
		}
		if target, ok := fi.al[name]; ok {
			return a.p.importTarget(fi, target)
		}
	case "member_expression":
		obj, prop := fn.ChildByField("object"), fn.ChildByField("property")
		if obj == nil || prop == nil {
			return nil
		}
		if obj.Kind == "this" {
			return fi.byName[prop.Text()]
		}
		if obj.Kind == "identifier" {
			if target, ok := fi.al[obj.Text()]; ok {
				return a.p.importTarget(fi, target+"."+prop.Text())
			}
		}
	case "selector_expression":
		if fld := fn.ChildByField("field"); fld != nil {
			if f := a.p.dirFuncs[path.Dir(fi.f.Path)][fld.Text()]; f != nil && f.Node != nil && f.Node.Kind == "method_declaration" {
				return f
			}
		}
	}
	return nil
}

// importTarget resolves "./util" (the module itself) or "./util.buildQuery"
// (a named export) to an analysed function.
func (p *Project) importTarget(fi *fileInfo, target string) *Func {
	if file, ok := ResolveModule(fi.f.Path, target, p.exists); ok {
		return p.files[file].exports[""]
	}
	i := strings.LastIndexByte(target, '.')
	if i <= 0 || strings.Contains(target[i+1:], "/") {
		return nil
	}
	file, ok := ResolveModule(fi.f.Path, target[:i], p.exists)
	if !ok {
		return nil
	}
	return p.files[file].exports[target[i+1:]]
}

func (p *Project) exists(f string) bool { _, ok := p.files[f]; return ok }

// eval returns the taint of expression n in state st.
func (a *analysis) eval(n *ast.Node, st state) taintSet {
	if n == nil || a.depth > maxEvalDepth {
		return nil
	}
	a.depth++
	defer func() { a.depth-- }()
	if a.fi.sources[rng(n)] {
		return taintSet{{param: -1, trace: []Step{a.step(n, "source")}}}
	}
	if isFunction(n) {
		return nil
	}
	switch n.Kind {
	case "identifier":
		return st[n.Text()]
	case "string", "number", "true", "false", "null", "undefined", "interpreted_string_literal", "raw_string_literal",
		"int_literal", "float_literal", "nil", "regex", "string_fragment", "type_identifier", "property_identifier", "field_identifier":
		return nil
	case "member_expression", "subscript_expression":
		return a.eval(n.ChildByField("object"), st)
	case "selector_expression":
		return a.eval(n.ChildByField("operand"), st)
	case "index_expression":
		return a.eval(n.ChildByField("operand"), st)
	case "call_expression", "new_expression":
		return a.evalCall(n, st)
	}
	var out taintSet
	for _, c := range n.NamedChildren() {
		if c.Field == "type" || c.Kind == "type_annotation" {
			continue
		}
		out = union(out, a.eval(c, st))
	}
	return out
}

func (a *analysis) evalCall(n *ast.Node, st state) taintSet {
	args := argList(n)
	if kinds, ok := a.fi.sanit[rng(n)]; ok {
		var out taintSet
		for _, arg := range args {
			for _, f := range a.eval(arg, st) {
				out = union(out, taintSet{f.with(a.step(n, "call"), kinds)})
			}
		}
		return out
	}
	if callee := a.resolve(n); callee != nil {
		if sum := a.p.summaries[callee]; sum != nil {
			var out taintSet
			for i, rets := range sum.paramToReturn {
				if i >= len(args) {
					continue
				}
				for _, f := range a.eval(args[i], st) {
					for _, r := range rets {
						g := f.with(a.step(n, "call"), keys(r.sanitized))
						out = union(out, taintSet{g})
					}
				}
			}
			for _, r := range sum.returnsSource {
				out = union(out, taintSet{r})
			}
			return out
		}
	}
	// Unknown function: assume the result carries its inputs' taint
	// (receiver and arguments), the usual propagator default.
	var out taintSet
	fn := n.ChildByField("function")
	if fn != nil {
		switch fn.Kind {
		case "member_expression":
			out = a.eval(fn.ChildByField("object"), st)
		case "selector_expression":
			out = a.eval(fn.ChildByField("operand"), st)
		case "call_expression", "parenthesized_expression":
			out = a.eval(fn, st)
		}
	}
	for _, arg := range args {
		out = union(out, a.eval(arg, st))
	}
	return out
}

func keys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	return out
}
