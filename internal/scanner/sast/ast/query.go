package ast

import (
	"fmt"

	sitter "github.com/smacker/go-tree-sitter"
)

// Query is a compiled tree-sitter query (S-expression pattern).
type Query struct {
	q    *sitter.Query
	lang Language
}

// CompileQuery compiles src for lang.
func CompileQuery(src string, lang Language) (*Query, error) {
	g := grammar(lang)
	if g == nil {
		return nil, fmt.Errorf("unsupported language %q", lang)
	}
	q, err := sitter.NewQuery([]byte(src), g)
	if err != nil {
		return nil, fmt.Errorf("query: %w", err)
	}
	return &Query{q: q, lang: lang}, nil
}

// QueryMatch is one match: captures by name.
type QueryMatch map[string]*Node

// Run executes the query on f, honouring #eq? and #match? predicates.
func (q *Query) Run(f *File) []QueryMatch {
	if f.tree == nil || q.lang != f.Lang {
		return nil
	}
	cur := sitter.NewQueryCursor()
	defer cur.Close()
	cur.Exec(q.q, f.tree.RootNode())
	var out []QueryMatch
	for {
		m, ok := cur.NextMatch()
		if !ok {
			break
		}
		m = cur.FilterPredicates(m, f.Src)
		if len(m.Captures) == 0 {
			continue
		}
		qm := QueryMatch{}
		for _, c := range m.Captures {
			if n := f.NodeAt(c.Node.Type(), int(c.Node.StartByte()), int(c.Node.EndByte())); n != nil {
				qm[q.q.CaptureNameForId(c.Index)] = n
			}
		}
		out = append(out, qm)
	}
	return out
}
