package pattern

import (
	"fmt"
	"regexp"
	"sort"
	"strings"

	"github.com/Monster-yk/cerberus/internal/scanner/sast/ast"
)

// Op is a formula operator.
type Op int

// Operators, mirroring Semgrep's rule keys.
const (
	OpPattern   Op = iota // pattern
	OpEither              // pattern-either: union
	OpAll                 // patterns: intersection, then filters
	OpNot                 // pattern-not (inside OpAll)
	OpInside              // pattern-inside (inside OpAll)
	OpNotInside           // pattern-not-inside (inside OpAll)
	OpRegex               // metavariable-regex (inside OpAll)
)

// Formula combines patterns.
type Formula struct {
	Op   Op
	P    *Pattern
	Subs []*Formula
	MV   string         // OpRegex: the metavariable, e.g. "$X"
	Re   *regexp.Regexp // OpRegex
}

// Eval returns the matches of the formula in f.
func (fm *Formula) Eval(f *ast.File, al Aliases) []Match {
	switch fm.Op {
	case OpPattern:
		return fm.P.Find(f, al)
	case OpEither:
		var out []Match
		// The same node can match several alternatives with different
		// bindings (exec.Command($SINK, ...) vs exec.Command($B, ..., $SINK));
		// keep each distinct binding.
		seen := map[string]bool{}
		for _, s := range fm.Subs {
			for _, m := range s.Eval(f, al) {
				k := bindingKey(m)
				if !seen[k] {
					seen[k] = true
					out = append(out, m)
				}
			}
		}
		return out
	case OpAll:
		return fm.all(f, al)
	}
	return nil
}

func (fm *Formula) all(f *ast.File, al Aliases) []Match {
	var res []Match
	first := true
	for _, s := range fm.Subs {
		if s.Op != OpPattern && s.Op != OpEither && s.Op != OpAll {
			continue
		}
		ms := s.Eval(f, al)
		if first {
			res, first = ms, false
			continue
		}
		var next []Match
		for _, r := range res {
			for _, m := range ms {
				if sameRange(r.Node, m.Node) {
					if b, ok := merge(r.Bindings, m.Bindings); ok {
						next = append(next, Match{Node: r.Node, Bindings: b})
						break
					}
				}
			}
		}
		res = next
	}
	for _, s := range fm.Subs {
		if len(res) == 0 {
			break
		}
		switch s.Op {
		case OpNot:
			ms := s.Subs[0].Eval(f, al)
			res = filter(res, func(r Match) (Match, bool) {
				for _, m := range ms {
					if sameRange(r.Node, m.Node) {
						return r, false
					}
				}
				return r, true
			})
		case OpInside:
			ms := s.Subs[0].Eval(f, al)
			res = filter(res, func(r Match) (Match, bool) {
				for _, m := range ms {
					if m.Node.Contains(r.Node) {
						if b, ok := merge(r.Bindings, m.Bindings); ok {
							return Match{Node: r.Node, Bindings: b}, true
						}
					}
				}
				return r, false
			})
		case OpNotInside:
			ms := s.Subs[0].Eval(f, al)
			res = filter(res, func(r Match) (Match, bool) {
				for _, m := range ms {
					if m.Node.Contains(r.Node) {
						return r, false
					}
				}
				return r, true
			})
		case OpRegex:
			res = filter(res, func(r Match) (Match, bool) {
				n, ok := r.Bindings[s.MV]
				return r, ok && s.Re.MatchString(n.Text())
			})
		}
	}
	return res
}

func filter(ms []Match, keep func(Match) (Match, bool)) []Match {
	out := ms[:0:0]
	for _, m := range ms {
		if m2, ok := keep(m); ok {
			out = append(out, m2)
		}
	}
	return out
}

func sameRange(a, b *ast.Node) bool { return a.StartByte == b.StartByte && a.EndByte == b.EndByte }

// merge unifies two binding sets; same name must bind the same text.
func merge(a, b map[string]*ast.Node) (map[string]*ast.Node, bool) {
	out := clone(a)
	for k, v := range b {
		if prev, ok := out[k]; ok && normalize(prev.Text()) != normalize(v.Text()) {
			return nil, false
		}
		out[k] = v
	}
	return out, true
}

func bindingKey(m Match) string {
	names := make([]string, 0, len(m.Bindings))
	for k := range m.Bindings {
		names = append(names, k)
	}
	sort.Strings(names)
	var b strings.Builder
	fmt.Fprintf(&b, "%d:%d", m.Node.StartByte, m.Node.EndByte)
	for _, k := range names {
		n := m.Bindings[k]
		fmt.Fprintf(&b, "|%s=%d:%d", k, n.StartByte, n.EndByte)
	}
	return b.String()
}
