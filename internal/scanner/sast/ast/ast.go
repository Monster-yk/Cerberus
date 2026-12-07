// Package ast parses source files with tree-sitter and converts the result
// into a small, language-neutral tree that the rest of the SAST engine uses.
// Keeping tree-sitter (cgo) behind this package means patterns, data flow
// and taint analysis are plain Go that can be unit-tested and fuzzed.
package ast

import (
	"context"
	"errors"
	"fmt"
	"path"
	"strings"
	"sync"
	"time"

	sitter "github.com/smacker/go-tree-sitter"
	"github.com/smacker/go-tree-sitter/golang"
	"github.com/smacker/go-tree-sitter/javascript"
	"github.com/smacker/go-tree-sitter/typescript/tsx"
	"github.com/smacker/go-tree-sitter/typescript/typescript"
)

// Language identifies a grammar.
type Language string

// Supported languages.
const (
	JavaScript Language = "javascript"
	TypeScript Language = "typescript"
	TSX        Language = "tsx"
	Go         Language = "go"
)

// Family groups languages that share rules: TypeScript and TSX run the
// JavaScript rules too.
func (l Language) Family() string {
	if l == Go {
		return "go"
	}
	return "js"
}

var byExt = map[string]Language{
	".js": JavaScript, ".mjs": JavaScript, ".cjs": JavaScript, ".jsx": JavaScript,
	".ts": TypeScript, ".mts": TypeScript, ".cts": TypeScript,
	".tsx": TSX,
	".go":  Go,
}

// Detect picks the language from a file name; ok is false for unsupported
// files and for minified bundles and type declarations, which are noise.
func Detect(name string) (Language, bool) {
	base := path.Base(strings.ReplaceAll(name, `\`, "/"))
	if strings.HasSuffix(base, ".min.js") || strings.HasSuffix(base, ".d.ts") || strings.HasSuffix(base, ".bundle.js") {
		return "", false
	}
	l, ok := byExt[strings.ToLower(path.Ext(base))]
	return l, ok
}

// ParseLanguage maps a rule's language name to a Language.
func ParseLanguage(s string) (Language, bool) {
	switch strings.ToLower(s) {
	case "javascript", "js":
		return JavaScript, true
	case "typescript", "ts":
		return TypeScript, true
	case "tsx":
		return TSX, true
	case "go", "golang":
		return Go, true
	}
	return "", false
}

func grammar(l Language) *sitter.Language {
	switch l {
	case JavaScript:
		return javascript.GetLanguage()
	case TypeScript:
		return typescript.GetLanguage()
	case TSX:
		return tsx.GetLanguage()
	case Go:
		return golang.GetLanguage()
	}
	return nil
}

// Point is a 1-based line and 1-based column.
type Point struct {
	Line int `json:"line"`
	Col  int `json:"col"`
}

// Node is one syntax node.
type Node struct {
	Kind      string // tree-sitter node type, e.g. "call_expression"
	Field     string // field name in the parent, e.g. "function"; "" if none
	Named     bool   // false for punctuation and keywords
	Start     Point
	End       Point
	StartByte int
	EndByte   int
	Children  []*Node
	Parent    *Node
	src       []byte
}

// Text is the node's source text.
func (n *Node) Text() string {
	if n == nil {
		return ""
	}
	return string(n.src[n.StartByte:n.EndByte])
}

// ChildByField returns the first child with the given field name.
func (n *Node) ChildByField(field string) *Node {
	if n == nil {
		return nil
	}
	for _, c := range n.Children {
		if c.Field == field {
			return c
		}
	}
	return nil
}

// NamedChildren returns the named children.
func (n *Node) NamedChildren() []*Node {
	out := make([]*Node, 0, len(n.Children))
	for _, c := range n.Children {
		if c.Named {
			out = append(out, c)
		}
	}
	return out
}

// Walk visits n and its descendants depth-first, pre-order. Returning false
// from fn skips the node's children.
func (n *Node) Walk(fn func(*Node) bool) {
	if n == nil || !fn(n) {
		return
	}
	for _, c := range n.Children {
		c.Walk(fn)
	}
}

// Ancestor returns the closest ancestor of one of the kinds, or nil.
func (n *Node) Ancestor(kinds ...string) *Node {
	for p := n.Parent; p != nil; p = p.Parent {
		for _, k := range kinds {
			if p.Kind == k {
				return p
			}
		}
	}
	return nil
}

// Contains reports whether m lies within n.
func (n *Node) Contains(m *Node) bool {
	return n.StartByte <= m.StartByte && m.EndByte <= n.EndByte
}

// String renders the tree as an S-expression of named nodes (for tests).
func (n *Node) String() string {
	var b strings.Builder
	var rec func(*Node)
	rec = func(x *Node) {
		if x.Field != "" {
			b.WriteString(x.Field + ": ")
		}
		b.WriteString("(" + x.Kind)
		for _, c := range x.Children {
			if c.Named {
				b.WriteByte(' ')
				rec(c)
			}
		}
		b.WriteByte(')')
	}
	rec(n)
	return b.String()
}

// File is a parsed source file.
type File struct {
	Path     string
	Lang     Language
	Src      []byte
	Root     *Node
	HasError bool // the parser recovered from syntax errors
	tree     *sitter.Tree
	index    map[[3]int]*Node
	kindIDs  map[string]int

	byKindOnce sync.Once
	byKind     map[string][]*Node
}

// ByKind returns every node of the given kind in pre-order. The index is
// built on first use; pattern matching uses it to avoid walking the whole
// tree once per pattern.
func (f *File) ByKind(kind string) []*Node {
	f.byKindOnce.Do(func() {
		f.byKind = map[string][]*Node{}
		f.Root.Walk(func(n *Node) bool {
			f.byKind[n.Kind] = append(f.byKind[n.Kind], n)
			return true
		})
	})
	return f.byKind[kind]
}

// Limits bound the work for one file.
type Limits struct {
	MaxBytes int           // default 1 MiB
	MaxDepth int           // default 1500
	Timeout  time.Duration // default 5s
}

// DefaultLimits are used when a field is zero.
var DefaultLimits = Limits{MaxBytes: 1 << 20, MaxDepth: 1500, Timeout: 5 * time.Second}

// Errors returned by Parse.
var (
	ErrTooLarge = errors.New("file exceeds the size limit")
	ErrTooDeep  = errors.New("syntax tree exceeds the depth limit")
	ErrTimeout  = errors.New("parse timed out")
)

// Parse parses src. Call Close when done to free the C tree.
func Parse(ctx context.Context, name string, lang Language, src []byte, lim Limits) (*File, error) {
	if lim.MaxBytes == 0 {
		lim.MaxBytes = DefaultLimits.MaxBytes
	}
	if lim.MaxDepth == 0 {
		lim.MaxDepth = DefaultLimits.MaxDepth
	}
	if lim.Timeout == 0 {
		lim.Timeout = DefaultLimits.Timeout
	}
	if len(src) > lim.MaxBytes {
		return nil, ErrTooLarge
	}
	g := grammar(lang)
	if g == nil {
		return nil, fmt.Errorf("unsupported language %q", lang)
	}
	p := sitter.NewParser()
	defer p.Close()
	p.SetLanguage(g)
	ctx, cancel := context.WithTimeout(ctx, lim.Timeout)
	defer cancel()
	tree, err := p.ParseCtx(ctx, nil, src)
	if err != nil {
		if ctx.Err() != nil {
			return nil, ErrTimeout
		}
		return nil, err
	}
	f := &File{Path: name, Lang: lang, Src: src, tree: tree}
	root := tree.RootNode()
	f.HasError = root.HasError()
	f.Root, err = convert(root, "", nil, src, 0, lim.MaxDepth)
	if err != nil {
		tree.Close()
		return nil, err
	}
	return f, nil
}

// Close frees the underlying tree-sitter tree.
func (f *File) Close() {
	if f.tree != nil {
		f.tree.Close()
		f.tree = nil
	}
}

func convert(sn *sitter.Node, field string, parent *Node, src []byte, depth, maxDepth int) (*Node, error) {
	if depth > maxDepth {
		return nil, ErrTooDeep
	}
	sp, ep := sn.StartPoint(), sn.EndPoint()
	n := &Node{
		Kind: sn.Type(), Field: field, Named: sn.IsNamed(), Parent: parent, src: src,
		Start:     Point{Line: int(sp.Row) + 1, Col: int(sp.Column) + 1},
		End:       Point{Line: int(ep.Row) + 1, Col: int(ep.Column) + 1},
		StartByte: int(sn.StartByte()), EndByte: int(sn.EndByte()),
	}
	cnt := int(sn.ChildCount())
	if cnt > 0 {
		n.Children = make([]*Node, 0, cnt)
	}
	for i := 0; i < cnt; i++ {
		c := sn.Child(i)
		if c == nil || c.Type() == "comment" {
			continue
		}
		cn, err := convert(c, sn.FieldNameForChild(i), n, src, depth+1, maxDepth)
		if err != nil {
			return nil, err
		}
		n.Children = append(n.Children, cn)
	}
	return n, nil
}

// NodeAt returns the converted node with the same kind and byte range.
func (f *File) NodeAt(kind string, start, end int) *Node {
	if f.index == nil {
		f.index = map[[3]int]*Node{}
		kinds := map[string]int{}
		f.Root.Walk(func(n *Node) bool {
			k, ok := kinds[n.Kind]
			if !ok {
				k = len(kinds) + 1
				kinds[n.Kind] = k
			}
			f.index[[3]int{k, n.StartByte, n.EndByte}] = n
			return true
		})
		f.kindIDs = kinds
	}
	return f.index[[3]int{f.kindIDs[kind], start, end}]
}
