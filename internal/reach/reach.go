// Package reach estimates whether a vulnerable dependency is actually used:
// not imported, imported, referenced (a symbol is named) or called. It is a
// syntactic analysis — fast, no build needed — so "called" means "a call
// to the vulnerable symbol appears in non-test code", not a proven path
// from main. See docs/reachability.md for the limits.
package reach

import (
	"context"
	"os"
	"path"
	"slices"
	"strings"

	"github.com/Monster-yk/cerberus/internal/fswalk"
)

// Level is how close the repository gets to the vulnerable code.
type Level string

// Levels, weakest to strongest.
const (
	Unknown     Level = ""
	NotImported Level = "not-imported"
	Imported    Level = "imported"
	Referenced  Level = "referenced"
	Called      Level = "called"
)

var rank = map[Level]int{Unknown: 0, NotImported: 1, Imported: 2, Referenced: 3, Called: 4}

// Stronger reports whether a is a stronger level than b.
func Stronger(a, b Level) bool { return rank[a] > rank[b] }

// Location is one piece of evidence.
type Location struct {
	File   string `json:"file"`
	Line   int    `json:"line"`
	Symbol string `json:"symbol,omitempty"`
}

// Result for one vulnerable package.
type Result struct {
	Level    Level      `json:"level"`
	Evidence []Location `json:"evidence,omitempty"`
}

// Target is a vulnerable package. For Go, Imports lists the vulnerable
// package paths and symbols (OSV's ecosystem_specific.imports); when empty
// any use of the module counts.
type Target struct {
	Ecosystem string
	Package   string
	Imports   []Import
}

// Import is a vulnerable package path and, optionally, its symbols
// ("Func" or "Type.Method").
type Import struct {
	Path    string
	Symbols []string
}

// use is one syntactic reference to an imported module.
type use struct {
	module string // import path / module specifier
	symbol string // selector or named import ("" = the module itself)
	called bool
	loc    Location
}

// Index is the syntactic facts of one repository.
type Index struct {
	goImports map[string][]Location // import path -> import sites
	goUses    []use
	jsImports map[string][]Location // module specifier -> import sites
	jsUses    []use
	hasGo     bool
	hasJS     bool
}

const maxFile = 2 << 20

// Build indexes every non-test Go and JavaScript/TypeScript file under dir.
func Build(ctx context.Context, dir string) (*Index, error) {
	ix := &Index{goImports: map[string][]Location{}, jsImports: map[string][]Location{}}
	err := fswalk.Walk(ctx, dir, fswalk.Options{MaxFileBytes: maxFile}, func(f fswalk.File) error {
		rel := f.Rel
		if skip(rel) {
			return nil
		}
		switch ext := path.Ext(rel); ext {
		case ".go":
			if strings.HasSuffix(rel, "_test.go") {
				return nil
			}
			b, err := os.ReadFile(f.Path)
			if err == nil {
				ix.hasGo = true
				ix.addGo(rel, b)
			}
		case ".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".mts", ".cts":
			if isJSTest(rel) {
				return nil
			}
			b, err := os.ReadFile(f.Path)
			if err == nil {
				ix.hasJS = true
				ix.addJS(rel, b)
			}
		}
		return nil
	})
	return ix, err
}

func skip(rel string) bool {
	for _, seg := range strings.Split(rel, "/") {
		switch seg {
		case "node_modules", "vendor", "testdata", "dist", "build", "__tests__", "__mocks__":
			return true
		}
	}
	return false
}

func isJSTest(rel string) bool {
	b := path.Base(rel)
	return strings.Contains(b, ".test.") || strings.Contains(b, ".spec.")
}

// Analyze reports the reachability of t.
func (ix *Index) Analyze(t Target) Result {
	switch t.Ecosystem {
	case "Go":
		if !ix.hasGo {
			return Result{}
		}
		return ix.analyzeGo(t)
	case "npm":
		if !ix.hasJS {
			return Result{}
		}
		return ix.analyzeJS(t)
	}
	return Result{}
}

func underModule(importPath, module string) bool {
	return importPath == module || strings.HasPrefix(importPath, module+"/")
}

func (ix *Index) analyzeGo(t Target) Result {
	var res Result
	res.Level = NotImported
	paths := map[string][]string{} // vulnerable package path -> symbols
	for _, im := range t.Imports {
		paths[im.Path] = im.Symbols
	}
	matchPath := func(p string) (syms []string, ok bool) {
		if len(paths) == 0 {
			return nil, underModule(p, t.Package)
		}
		s, ok := paths[p]
		return s, ok
	}
	for p, locs := range ix.goImports {
		if _, ok := matchPath(p); ok {
			res.raise(Imported, locs[0])
		}
	}
	for _, u := range ix.goUses {
		syms, ok := matchPath(u.module)
		if !ok {
			continue
		}
		hit := len(syms) == 0
		for _, s := range syms {
			// "Type.Method": method calls are resolved by name only.
			fn := s
			if i := strings.LastIndexByte(s, '.'); i >= 0 {
				fn = s[i+1:]
			}
			if u.symbol == s || u.symbol == fn {
				hit = true
				break
			}
		}
		if !hit {
			continue
		}
		lvl := Referenced
		if u.called {
			lvl = Called
		}
		res.raise(lvl, u.loc)
	}
	return res
}

func (ix *Index) analyzeJS(t Target) Result {
	var res Result
	res.Level = NotImported
	var syms []string
	for _, im := range t.Imports {
		syms = append(syms, im.Symbols...)
	}
	for spec, locs := range ix.jsImports {
		if underModule(spec, t.Package) {
			res.raise(Imported, locs[0])
		}
	}
	for _, u := range ix.jsUses {
		if !underModule(u.module, t.Package) {
			continue
		}
		if len(syms) > 0 && !slices.Contains(syms, u.symbol) {
			continue
		}
		lvl := Referenced
		if u.called {
			lvl = Called
		}
		res.raise(lvl, u.loc)
	}
	return res
}

func (r *Result) raise(l Level, loc Location) {
	if Stronger(l, r.Level) {
		r.Level = l
		r.Evidence = r.Evidence[:0]
	}
	if l == r.Level && len(r.Evidence) < 5 {
		r.Evidence = append(r.Evidence, loc)
	}
}
