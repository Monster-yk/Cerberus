package reach

import (
	"go/ast"
	"go/parser"
	"go/token"
	"path"
	"strconv"
)

func (ix *Index) addGo(rel string, src []byte) {
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, rel, src, parser.SkipObjectResolution)
	if err != nil {
		return
	}
	names := map[string]string{} // local name -> import path
	for _, im := range f.Imports {
		p, err := strconv.Unquote(im.Path.Value)
		if err != nil {
			continue
		}
		loc := Location{File: rel, Line: fset.Position(im.Pos()).Line}
		ix.goImports[p] = append(ix.goImports[p], loc)
		local := path.Base(p)
		if im.Name != nil {
			local = im.Name.Name
		} else if v := path.Base(p); len(v) > 1 && v[0] == 'v' && v[1] >= '0' && v[1] <= '9' {
			local = path.Base(path.Dir(p)) // gopkg.in/yaml.v3, example.com/x/v2
		}
		if local == "_" {
			continue
		}
		names[local] = p
	}
	if len(names) == 0 {
		return
	}
	called := map[ast.Expr]bool{}
	ast.Inspect(f, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.CallExpr:
			called[x.Fun] = true
		case *ast.SelectorExpr:
			id, ok := x.X.(*ast.Ident)
			if ok {
				if p, ok := names[id.Name]; ok {
					ix.goUses = append(ix.goUses, use{module: p, symbol: x.Sel.Name, called: called[x],
						loc: Location{File: rel, Line: fset.Position(x.Pos()).Line, Symbol: id.Name + "." + x.Sel.Name}})
					return true
				}
			}
			// Method call on a value: v.Method(...). Recorded against every
			// imported package in the file, matched by name in analyzeGo.
			if called[x] {
				for _, p := range names {
					ix.goUses = append(ix.goUses, use{module: p, symbol: x.Sel.Name, called: true,
						loc: Location{File: rel, Line: fset.Position(x.Pos()).Line, Symbol: x.Sel.Name}})
				}
			}
		}
		return true
	})
}
