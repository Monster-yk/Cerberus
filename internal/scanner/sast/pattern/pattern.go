// Package pattern compiles code-like patterns ("exec($CMD)", "md5(...)") into
// structural matchers over ast trees, Semgrep style:
//
//   - $NAME is a metavariable: it matches any expression or name and binds it;
//     a second $NAME must match the same text;
//   - ... matches any sequence (arguments, statements, properties) and "..."
//     matches any string literal;
//   - names are compared after resolving imports and framework conventions,
//     so "child_process.exec(...)" also matches cp.exec(x) when
//     cp = require('child_process'), and exec(x) after a destructuring import.
package pattern

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strings"

	"github.com/Monster-yk/cerberus/internal/scanner/sast/ast"
)

const (
	mvPrefix = "__MV_"
	ellipsis = "__ELLIPSIS__"
)

var mvRE = regexp.MustCompile(`\$([A-Z_][A-Z0-9_]*)`)

// Pattern is a compiled pattern.
type Pattern struct {
	Source string
	Lang   ast.Language
	root   *ast.Node
	file   *ast.File
	meta   map[*ast.Node]*pmeta // per pattern node, computed once at compile
}

// pmeta caches facts about a pattern node that matching asks repeatedly.
type pmeta struct {
	mv, ell, hasMV, chain bool
	canon                 string
}

func buildMeta(root *ast.Node) map[*ast.Node]*pmeta {
	m := map[*ast.Node]*pmeta{}
	root.Walk(func(n *ast.Node) bool {
		x := &pmeta{mv: isMetavar(n), ell: isEllipsis(n), hasMV: containsMetavar(n), chain: isNameChain(n)}
		if x.chain {
			x.canon = canonical(n)
		}
		m[n] = x
		return true
	})
	return m
}

// Compile parses src as code in lang.
func Compile(src string, lang ast.Language) (*Pattern, error) {
	if strings.TrimSpace(src) == "" {
		return nil, errors.New("empty pattern")
	}
	code := mvRE.ReplaceAllString(src, mvPrefix+"$1")
	code = strings.ReplaceAll(code, "...", ellipsis)
	var attempts []string
	if lang == ast.Go {
		attempts = []string{"package p\nfunc _() {\n" + code + "\n}\n", "package p\n" + code + "\n"}
	} else {
		attempts = []string{code, "(" + code + ")", "x = {" + code + "}"}
	}
	last := errors.New("does not parse")
	for i, a := range attempts {
		f, err := ast.Parse(context.Background(), "pattern", lang, []byte(a), ast.Limits{})
		if err != nil {
			last = err
			continue
		}
		if f.HasError {
			f.Close()
			continue
		}
		root := unwrap(f.Root, lang, i)
		if root != nil && root.Kind == "labeled_statement" {
			root = nil // "key: value" is meant as an object property, tried next
		}
		if root == nil {
			f.Close()
			last = errors.New("pattern must be a single expression or statement")
			continue
		}
		if isMetavar(root) || isEllipsis(root) {
			f.Close()
			return nil, errors.New("pattern matches everything; add structure around the metavariable")
		}
		return &Pattern{Source: src, Lang: lang, root: root, file: f, meta: buildMeta(root)}, nil
	}
	return nil, fmt.Errorf("pattern %q: %w", src, last)
}

// unwrap digs the pattern node out of the scaffolding added by Compile.
func unwrap(root *ast.Node, lang ast.Language, attempt int) *ast.Node {
	n := root
	if lang == ast.Go {
		if attempt == 0 {
			fn := firstNamed(n, "function_declaration")
			if fn == nil {
				return nil
			}
			n = fn.ChildByField("body")
			stmts := n.NamedChildren()
			if len(stmts) != 1 {
				return nil
			}
			n = stmts[0]
		} else {
			decls := n.NamedChildren()
			if len(decls) != 2 {
				return nil
			}
			n = decls[1]
		}
	} else {
		stmts := n.NamedChildren()
		if len(stmts) != 1 {
			return nil
		}
		n = stmts[0]
		if attempt == 2 { // x = {PROPERTY}
			n = firstNamed(n, "object")
			if n == nil || len(n.NamedChildren()) == 0 {
				return nil
			}
			props := n.NamedChildren()
			if len(props) == 1 {
				return props[0]
			}
			return n
		}
	}
	if n.Kind == "expression_statement" {
		if kids := n.NamedChildren(); len(kids) == 1 {
			n = kids[0]
		}
	}
	if attempt == 1 && lang != ast.Go && n.Kind == "parenthesized_expression" {
		if kids := n.NamedChildren(); len(kids) == 1 {
			n = kids[0]
		}
	}
	return n
}

func firstNamed(n *ast.Node, kind string) *ast.Node {
	var out *ast.Node
	n.Walk(func(x *ast.Node) bool {
		if out != nil {
			return false
		}
		if x.Kind == kind {
			out = x
			return false
		}
		return true
	})
	return out
}

var nameKinds = map[string]bool{
	"identifier": true, "property_identifier": true, "shorthand_property_identifier": true,
	"shorthand_property_identifier_pattern": true, "type_identifier": true, "field_identifier": true,
	"package_identifier": true, "statement_identifier": true,
}

func isMetavar(n *ast.Node) bool {
	return nameKinds[n.Kind] && strings.HasPrefix(n.Text(), mvPrefix)
}

func mvName(n *ast.Node) string { return "$" + strings.TrimPrefix(n.Text(), mvPrefix) }

// isEllipsis reports whether n stands for "..." in the pattern.
func isEllipsis(n *ast.Node) bool {
	switch {
	case nameKinds[n.Kind]:
		return n.Text() == ellipsis
	case n.Kind == "expression_statement" || n.Kind == "expression_list" || n.Kind == "spread_element" || n.Kind == "literal_element":
		kids := n.NamedChildren()
		return len(kids) == 1 && isEllipsis(kids[0])
	}
	return false
}

func isStringKind(k string) bool {
	switch k {
	case "string", "template_string", "interpreted_string_literal", "raw_string_literal":
		return true
	}
	return false
}

// Match is one match: the matched node and the metavariable bindings.
type Match struct {
	Node     *ast.Node
	Bindings map[string]*ast.Node
}

// Find returns every node in f matching the pattern, outermost first.
func (p *Pattern) Find(f *ast.File, al Aliases) []Match {
	if f.Lang.Family() != p.Lang.Family() {
		return nil
	}
	kinds := []string{p.root.Kind}
	if p.meta[p.root].chain {
		kinds = nameChainKinds
	}
	var cands []*ast.Node
	for _, k := range kinds {
		cands = append(cands, f.ByKind(k)...)
	}
	if len(kinds) > 1 {
		sort.Slice(cands, func(i, j int) bool {
			a, b := cands[i], cands[j]
			if a.StartByte != b.StartByte {
				return a.StartByte < b.StartByte
			}
			return a.EndByte > b.EndByte
		})
	}
	var out []Match
	m := &matcher{al: al, meta: p.meta}
	for _, n := range cands {
		if p.root.Kind != n.Kind && (!p.meta[p.root].chain || !isNameChain(n)) {
			continue
		}
		b := map[string]*ast.Node{}
		if m.node(p.root, n, b) {
			out = append(out, Match{Node: n, Bindings: b})
		}
	}
	return out
}

var nameChainKinds = []string{"identifier", "property_identifier", "field_identifier", "package_identifier",
	"type_identifier", "member_expression", "selector_expression", "call_expression"}

type matcher struct {
	al   Aliases
	meta map[*ast.Node]*pmeta
}

func (m *matcher) node(p, t *ast.Node, b map[string]*ast.Node) bool {
	mt := m.meta[p]
	if mt.mv {
		if !t.Named {
			return false
		}
		name := mvName(p)
		if prev, ok := b[name]; ok {
			return normalize(prev.Text()) == normalize(t.Text())
		}
		b[name] = t
		return true
	}
	if isStringKind(p.Kind) && strings.Contains(p.Text(), ellipsis) && strings.Trim(p.Text(), "\"'`") == ellipsis {
		return isStringKind(t.Kind)
	}
	if isStringKind(p.Kind) && isStringKind(t.Kind) && !mt.hasMV {
		// 'x', "x" and `x` are the same string.
		return strings.Trim(p.Text(), "\"'`") == strings.Trim(t.Text(), "\"'`")
	}
	if mt.chain && !mt.hasMV && isNameChain(t) {
		r, cp := m.al.Resolve(t), mt.canon
		return r == cp || r == Conventional(cp)
	}
	if p.Kind != t.Kind {
		return false
	}
	pk, tk := significant(p), significant(t)
	if len(pk) == 0 && len(tk) == 0 {
		return p.Text() == t.Text()
	}
	return m.seq(pk, tk, b)
}

// seq matches child lists, letting ellipsis absorb any run of children.
func (m *matcher) seq(ps, ts []*ast.Node, b map[string]*ast.Node) bool {
	if len(ps) == 0 {
		return len(ts) == 0
	}
	if m.meta[ps[0]].ell {
		for i := 0; i <= len(ts); i++ {
			nb := clone(b)
			if m.seq(ps[1:], ts[i:], nb) {
				copyInto(b, nb)
				return true
			}
		}
		return false
	}
	if len(ts) == 0 {
		return false
	}
	if ps[0].Field != ts[0].Field {
		return false
	}
	nb := clone(b)
	if !m.node(ps[0], ts[0], nb) || !m.seq(ps[1:], ts[1:], nb) {
		return false
	}
	copyInto(b, nb)
	return true
}

var punctuation = map[string]bool{"(": true, ")": true, "{": true, "}": true, "[": true, "]": true, ",": true, ";": true, ":": true, ".": true, "\n": true}

// significant drops punctuation; operators and keywords stay so "a + b"
// does not match "a - b".
func significant(n *ast.Node) []*ast.Node {
	out := make([]*ast.Node, 0, len(n.Children))
	for _, c := range n.Children {
		if c.Named || !punctuation[c.Kind] {
			out = append(out, c)
		}
	}
	return out
}

func clone(b map[string]*ast.Node) map[string]*ast.Node {
	c := make(map[string]*ast.Node, len(b))
	for k, v := range b {
		c[k] = v
	}
	return c
}

func copyInto(dst, src map[string]*ast.Node) {
	for k, v := range src {
		dst[k] = v
	}
}

func normalize(s string) string { return strings.Join(strings.Fields(s), "") }

// isNameChain: an identifier or a.b.c member/selector chain of names.
func isNameChain(n *ast.Node) bool {
	switch n.Kind {
	case "identifier", "property_identifier", "field_identifier", "package_identifier", "type_identifier":
		return true
	case "member_expression":
		obj, prop := n.ChildByField("object"), n.ChildByField("property")
		return obj != nil && prop != nil && isNameChain(obj) && nameKinds[prop.Kind]
	case "selector_expression":
		op, fld := n.ChildByField("operand"), n.ChildByField("field")
		return op != nil && fld != nil && isNameChain(op) && nameKinds[fld.Kind]
	case "call_expression":
		return requireTarget(n) != "" // require('m') stands for the module m
	}
	return false
}

func containsMetavar(n *ast.Node) bool {
	found := false
	n.Walk(func(x *ast.Node) bool {
		if isMetavar(x) || x.Text() == ellipsis {
			found = true
		}
		return !found
	})
	return found
}

// canonical renders a name chain without alias resolution.
func canonical(n *ast.Node) string {
	switch n.Kind {
	case "member_expression":
		return canonical(n.ChildByField("object")) + "." + n.ChildByField("property").Text()
	case "selector_expression":
		return canonical(n.ChildByField("operand")) + "." + n.ChildByField("field").Text()
	case "call_expression":
		if m := requireTarget(n); m != "" {
			return m
		}
	}
	return n.Text()
}
