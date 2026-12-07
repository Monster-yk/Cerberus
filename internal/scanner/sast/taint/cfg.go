// Package taint tracks untrusted data from sources to sinks. Each function
// is lowered to a control-flow graph of simple statements; a forward
// data-flow analysis runs to a fixpoint; per-function summaries carry flows
// across calls and files.
package taint

import (
	"fmt"
	"sort"
	"strings"

	"github.com/Monster-yk/cerberus/internal/scanner/sast/ast"
)

// StmtKind classifies IR statements.
type StmtKind int

// Statement kinds.
const (
	Assign StmtKind = iota // Targets = Value
	Eval                   // evaluate Value (calls, sinks)
	Return                 // return Value
)

// Stmt is one IR statement. Value is an AST expression evaluated for taint.
type Stmt struct {
	Kind    StmtKind
	Targets []string  // assigned variable names (all get Value's taint)
	Weak    bool      // obj.f = v / x += v: union with the old taint
	Value   *ast.Node // may be nil (e.g. bare return)
	Node    *ast.Node // the source construct, for positions and sink lookup
}

// Block is a basic block: straight-line statements.
type Block struct {
	ID    int
	Stmts []*Stmt
	Succs []*Block
	Preds []*Block
	Label string // "entry", "exit", "if.then", ...
}

// Func is a function lowered to a CFG.
type Func struct {
	Name   string
	Params []string
	Node   *ast.Node
	File   *ast.File
	Entry  *Block
	Exit   *Block
	Blocks []*Block
}

type builder struct {
	fn     *Func
	cur    *Block
	loops  []loopCtx
	family string
}

type loopCtx struct{ head, exit *Block }

func (b *builder) newBlock(label string) *Block {
	blk := &Block{ID: len(b.fn.Blocks), Label: label}
	b.fn.Blocks = append(b.fn.Blocks, blk)
	return blk
}

func edge(from, to *Block) {
	if from == nil || to == nil {
		return
	}
	for _, s := range from.Succs {
		if s == to {
			return
		}
	}
	from.Succs = append(from.Succs, to)
	to.Preds = append(to.Preds, from)
}

func (b *builder) emit(s *Stmt) {
	if b.cur == nil { // unreachable code after return/throw
		b.cur = b.newBlock("dead")
	}
	b.cur.Stmts = append(b.cur.Stmts, s)
}

// Build lowers a function-like node (or a whole file for top-level code).
func Build(f *ast.File, name string, node *ast.Node, params []string, body *ast.Node) *Func {
	b := &builder{fn: &Func{Name: name, Params: params, Node: node, File: f}, family: f.Lang.Family()}
	b.fn.Entry = b.newBlock("entry")
	b.fn.Exit = b.newBlock("exit")
	b.cur = b.newBlock("body")
	edge(b.fn.Entry, b.cur)
	if body != nil {
		if isStatement(body) || body.Kind == "program" || body.Kind == "source_file" {
			b.stmt(body)
		} else { // arrow function with an expression body
			b.emit(&Stmt{Kind: Return, Value: body, Node: body})
		}
	}
	edge(b.cur, b.fn.Exit)
	return b.fn
}

func isStatement(n *ast.Node) bool {
	return strings.HasSuffix(n.Kind, "statement") || strings.HasSuffix(n.Kind, "declaration") ||
		n.Kind == "statement_block" || n.Kind == "block" || n.Kind == "statement_list"
}

// isFunction reports nodes whose bodies are analysed as separate functions.
func isFunction(n *ast.Node) bool {
	if !n.Named { // the "function" keyword token shares the kind name
		return false
	}
	switch n.Kind {
	case "function_declaration", "function", "function_expression", "arrow_function", "method_definition",
		"generator_function_declaration", "generator_function", "func_literal", "method_declaration", "class_declaration", "class":
		return true
	}
	return false
}

func (b *builder) stmt(n *ast.Node) {
	if n == nil {
		return
	}
	switch n.Kind {
	case "program", "source_file", "statement_block", "block", "statement_list", "else_clause":
		for _, c := range n.NamedChildren() {
			b.stmt(c)
		}
	case "expression_statement":
		for _, c := range n.NamedChildren() {
			b.expr(c)
		}
	case "lexical_declaration", "variable_declaration", "var_declaration", "const_declaration":
		n.Walk(func(x *ast.Node) bool {
			switch x.Kind {
			case "variable_declarator":
				b.declare(x.ChildByField("name"), x.ChildByField("value"), x)
				return false
			case "var_spec", "const_spec":
				var names []*ast.Node
				for _, c := range x.Children {
					if c.Field == "name" {
						names = append(names, c)
					}
				}
				if v := x.ChildByField("value"); v != nil {
					b.multiAssign(names, v.NamedChildren(), x)
				}
				return false
			}
			return x == n || !isFunction(x)
		})
	case "short_var_declaration", "assignment_statement":
		left, right := n.ChildByField("left"), n.ChildByField("right")
		if left != nil && right != nil {
			weak := false
			for _, c := range n.Children {
				if !c.Named && c.Kind != "=" && c.Kind != ":=" && strings.HasSuffix(c.Kind, "=") {
					weak = true // +=
				}
			}
			b.multiAssignWeak(left.NamedChildren(), right.NamedChildren(), n, weak)
		}
	case "inc_statement", "dec_statement", "empty_statement", "break_statement_go":
	case "return_statement":
		var v *ast.Node
		if kids := n.NamedChildren(); len(kids) > 0 {
			v = kids[0]
			if v.Kind == "expression_list" && len(v.NamedChildren()) > 0 {
				v = v.NamedChildren()[0]
			}
		}
		b.emit(&Stmt{Kind: Return, Value: v, Node: n})
		edge(b.cur, b.fn.Exit)
		b.cur = nil
	case "throw_statement":
		for _, c := range n.NamedChildren() {
			b.emit(&Stmt{Kind: Eval, Value: c, Node: n})
		}
		edge(b.cur, b.fn.Exit)
		b.cur = nil
	case "if_statement":
		if init := n.ChildByField("initializer"); init != nil {
			b.stmt(init)
		}
		if c := n.ChildByField("condition"); c != nil {
			b.emit(&Stmt{Kind: Eval, Value: c, Node: c})
		}
		cond := b.cur
		join := b.newBlock("if.join")
		b.cur = b.newBlock("if.then")
		edge(cond, b.cur)
		b.stmt(n.ChildByField("consequence"))
		edge(b.cur, join)
		if alt := n.ChildByField("alternative"); alt != nil {
			b.cur = b.newBlock("if.else")
			edge(cond, b.cur)
			b.stmt(alt)
			edge(b.cur, join)
		} else {
			edge(cond, join)
		}
		b.cur = join
	case "for_statement", "for_in_statement", "while_statement", "do_statement", "for_of_statement":
		b.loop(n)
	case "try_statement":
		b.try(n)
	case "switch_statement", "expression_switch_statement", "type_switch_statement", "select_statement":
		if v := n.ChildByField("value"); v != nil {
			b.emit(&Stmt{Kind: Eval, Value: v, Node: v})
		}
		head := b.cur
		join := b.newBlock("switch.join")
		b.loops = append(b.loops, loopCtx{head: nil, exit: join})
		for _, c := range casesOf(n) {
			b.cur = b.newBlock("switch.case")
			edge(head, b.cur)
			for _, s := range c.NamedChildren() {
				if s.Field == "value" || s.Kind == "expression_list" {
					continue
				}
				b.stmt(s)
			}
			edge(b.cur, join)
		}
		edge(head, join)
		b.loops = b.loops[:len(b.loops)-1]
		b.cur = join
	case "break_statement":
		if l := b.innermost(); l != nil {
			edge(b.cur, l.exit)
		}
		b.cur = nil
	case "continue_statement":
		if l := b.innermostLoop(); l != nil {
			edge(b.cur, l.head)
		}
		b.cur = nil
	case "labeled_statement":
		for _, c := range n.NamedChildren() {
			if c.Kind != "statement_identifier" && c.Kind != "label_name" {
				b.stmt(c)
			}
		}
	case "go_statement", "defer_statement":
		for _, c := range n.NamedChildren() {
			b.expr(c)
		}
	default:
		if isFunction(n) || n.Kind == "import_statement" || n.Kind == "import_declaration" || n.Kind == "package_clause" ||
			n.Kind == "type_declaration" || n.Kind == "interface_declaration" || n.Kind == "type_alias_declaration" {
			return
		}
		if n.Kind == "export_statement" {
			for _, c := range n.NamedChildren() {
				b.stmt(c)
			}
			return
		}
		if isStatement(n) {
			for _, c := range n.NamedChildren() {
				b.stmt(c)
			}
			return
		}
		b.expr(n)
	}
}

func casesOf(n *ast.Node) []*ast.Node {
	var out []*ast.Node
	n.Walk(func(x *ast.Node) bool {
		if x != n && (x.Kind == "switch_case" || x.Kind == "switch_default" || x.Kind == "expression_case" ||
			x.Kind == "default_case" || x.Kind == "type_case" || x.Kind == "communication_case") {
			out = append(out, x)
			return false
		}
		return x == n || !isFunction(x)
	})
	return out
}

func (b *builder) innermost() *loopCtx {
	if len(b.loops) == 0 {
		return nil
	}
	return &b.loops[len(b.loops)-1]
}

func (b *builder) innermostLoop() *loopCtx {
	for i := len(b.loops) - 1; i >= 0; i-- {
		if b.loops[i].head != nil {
			return &b.loops[i]
		}
	}
	return nil
}

func (b *builder) loop(n *ast.Node) {
	// Initialiser runs once before the loop.
	for _, f := range []string{"initializer", "init"} {
		if c := n.ChildByField(f); c != nil {
			b.stmt(c)
		}
	}
	for _, c := range n.NamedChildren() {
		if c.Kind == "for_clause" {
			if init := c.ChildByField("initializer"); init != nil {
				b.stmt(init)
			}
		}
	}
	head := b.newBlock("loop.head")
	edge(b.cur, head)
	exit := b.newBlock("loop.exit")
	b.cur = head
	// for (x of xs) / for k, v := range xs: the loop variables take the
	// collection's taint on every iteration.
	if left, right := n.ChildByField("left"), n.ChildByField("right"); left != nil && right != nil {
		b.assign(namesIn(left), right, n, false)
	}
	for _, c := range n.NamedChildren() {
		if c.Kind == "range_clause" {
			if l, r := c.ChildByField("left"), c.ChildByField("right"); l != nil && r != nil {
				b.assign(namesIn(l), r, c, false)
			}
		}
	}
	if c := n.ChildByField("condition"); c != nil {
		b.emit(&Stmt{Kind: Eval, Value: c, Node: c})
	}
	edge(b.cur, exit)
	b.loops = append(b.loops, loopCtx{head: head, exit: exit})
	b.cur = b.newBlock("loop.body")
	edge(head, b.cur)
	b.stmt(n.ChildByField("body"))
	if inc := n.ChildByField("increment"); inc != nil {
		b.expr(inc)
	}
	if n.Kind == "do_statement" {
		if c := n.ChildByField("condition"); c != nil {
			b.emit(&Stmt{Kind: Eval, Value: c, Node: c})
		}
	}
	edge(b.cur, head) // back edge
	b.loops = b.loops[:len(b.loops)-1]
	b.cur = exit
}

func (b *builder) try(n *ast.Node) {
	before := b.cur
	join := b.newBlock("try.join")
	b.cur = b.newBlock("try.body")
	edge(before, b.cur)
	tryStart := b.cur
	b.stmt(n.ChildByField("body"))
	edge(b.cur, join)
	if h := n.ChildByField("handler"); h != nil {
		// Any point in the body may throw: approximate with edges from the
		// body's start and end into the handler.
		b.cur = b.newBlock("try.catch")
		edge(tryStart, b.cur)
		for _, blk := range b.fn.Blocks[tryStart.ID:] {
			if blk.Label == "try.body" || strings.HasPrefix(blk.Label, "if.") || strings.HasPrefix(blk.Label, "loop.") {
				edge(blk, b.cur)
			}
		}
		b.stmt(h.ChildByField("body"))
		edge(b.cur, join)
	}
	b.cur = join
	if fin := n.ChildByField("finalizer"); fin != nil {
		b.stmt(fin)
	}
}

// expr lowers an expression statement; assignments become Assign.
func (b *builder) expr(n *ast.Node) {
	switch n.Kind {
	case "assignment_expression", "augmented_assignment_expression":
		left, right := n.ChildByField("left"), n.ChildByField("right")
		if left == nil || right == nil {
			break
		}
		weak := n.Kind == "augmented_assignment_expression" || left.Kind != "identifier"
		b.assign(namesIn(left), right, n, weak)
		return
	case "sequence_expression":
		for _, c := range n.NamedChildren() {
			b.expr(c)
		}
		return
	}
	b.emit(&Stmt{Kind: Eval, Value: n, Node: n})
}

func (b *builder) declare(name, value, node *ast.Node) {
	if name == nil {
		return
	}
	if value == nil {
		return
	}
	b.assign(namesIn(name), value, node, false)
}

func (b *builder) assign(names []string, value, node *ast.Node, weak bool) {
	b.emit(&Stmt{Kind: Assign, Targets: names, Weak: weak, Value: value, Node: node})
}

func (b *builder) multiAssign(left []*ast.Node, right []*ast.Node, node *ast.Node) {
	b.multiAssignWeak(left, right, node, false)
}

func (b *builder) multiAssignWeak(left []*ast.Node, right []*ast.Node, node *ast.Node, weak bool) {
	if len(left) == len(right) {
		for i := range left {
			w := weak || (left[i].Kind != "identifier")
			b.assign(namesIn(left[i]), right[i], node, w)
		}
		return
	}
	// a, err := f(x): every name gets the call's taint.
	var names []string
	w := weak
	for _, l := range left {
		names = append(names, namesIn(l)...)
		if l.Kind != "identifier" {
			w = true
		}
	}
	if len(right) > 0 {
		b.assign(names, right[0], node, w)
	}
}

// namesIn returns the variables written by an assignment target:
// x, {a, b: c}, [d, e], obj.f (-> obj), arr[i] (-> arr).
func namesIn(n *ast.Node) []string {
	switch n.Kind {
	case "identifier", "shorthand_property_identifier_pattern":
		if n.Text() == "_" {
			return nil
		}
		return []string{n.Text()}
	case "member_expression", "subscript_expression", "selector_expression", "index_expression":
		obj := n.ChildByField("object")
		if obj == nil {
			obj = n.ChildByField("operand")
		}
		if obj != nil {
			return namesIn(obj)
		}
	case "pair_pattern":
		if v := n.ChildByField("value"); v != nil {
			return namesIn(v)
		}
	case "assignment_pattern", "object_assignment_pattern":
		if l := n.ChildByField("left"); l != nil {
			return namesIn(l)
		}
	}
	var out []string
	for _, c := range n.NamedChildren() {
		out = append(out, namesIn(c)...)
	}
	return out
}

// DOT renders the CFG in Graphviz format.
func (fn *Func) DOT() string {
	var b strings.Builder
	fmt.Fprintf(&b, "digraph %q {\n  node [shape=box, fontname=monospace];\n", fn.Name)
	for _, blk := range fn.Blocks {
		var lines []string
		for _, s := range blk.Stmts {
			lines = append(lines, dotEscape(oneLine(s.Node.Text(), 60)))
		}
		label := fmt.Sprintf("B%d %s", blk.ID, blk.Label)
		if len(lines) > 0 {
			label += "\\l" + strings.Join(lines, "\\l") + "\\l"
		}
		fmt.Fprintf(&b, "  b%d [label=\"%s\"];\n", blk.ID, label)
	}
	for _, blk := range fn.Blocks {
		succ := append([]*Block(nil), blk.Succs...)
		sort.Slice(succ, func(i, j int) bool { return succ[i].ID < succ[j].ID })
		for _, s := range succ {
			fmt.Fprintf(&b, "  b%d -> b%d;\n", blk.ID, s.ID)
		}
	}
	b.WriteString("}\n")
	return b.String()
}

func oneLine(s string, n int) string {
	s = strings.Join(strings.Fields(s), " ")
	if len(s) > n {
		s = s[:n-1] + "…"
	}
	return s
}

func dotEscape(s string) string {
	return strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(s)
}
