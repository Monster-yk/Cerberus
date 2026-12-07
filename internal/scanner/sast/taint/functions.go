package taint

import (
	"fmt"
	"path"
	"strings"

	"github.com/Monster-yk/cerberus/internal/scanner/sast/ast"
)

// Functions lowers every function in f, plus a "<module>" function for
// top-level code. Exports maps exported names to functions ("" = the
// module itself, e.g. module.exports = fn).
func Functions(f *ast.File) (fns []*Func, byName map[string]*Func, exports map[string]*Func) {
	byName, exports = map[string]*Func{}, map[string]*Func{}
	mod := Build(f, "<module>", nil, nil, f.Root)
	fns = append(fns, mod)
	byNode := map[*ast.Node]*Func{}

	f.Root.Walk(func(n *ast.Node) bool {
		if !isFunction(n) || n.Kind == "class_declaration" || n.Kind == "class" {
			return true
		}
		name := functionName(n)
		params := paramNames(n)
		body := n.ChildByField("body")
		fn := Build(f, name, n, params, body)
		fns = append(fns, fn)
		byNode[n] = fn
		if !strings.HasPrefix(name, "<") {
			if _, dup := byName[name]; !dup {
				byName[name] = fn
			}
		}
		return true
	})
	if f.Lang == ast.Go {
		for name, fn := range byName {
			if name != "" && strings.ToUpper(name[:1]) == name[:1] {
				exports[name] = fn
			}
		}
		return fns, byName, exports
	}
	jsExports(f, byName, byNode, exports)
	return fns, byName, exports
}

func functionName(n *ast.Node) string {
	if name := n.ChildByField("name"); name != nil {
		return name.Text()
	}
	// const f = () => ..., exports.f = function () {}, {f: function () {}}
	if p := n.Parent; p != nil {
		switch p.Kind {
		case "variable_declarator":
			if name := p.ChildByField("name"); name != nil && name.Kind == "identifier" {
				return name.Text()
			}
		case "assignment_expression":
			if l := p.ChildByField("left"); l != nil {
				if prop := l.ChildByField("property"); prop != nil {
					return prop.Text()
				}
				return l.Text()
			}
		case "pair":
			if k := p.ChildByField("key"); k != nil {
				return strings.Trim(k.Text(), "\"'")
			}
		}
	}
	return fmt.Sprintf("<anon:%d>", n.Start.Line)
}

func paramNames(n *ast.Node) []string {
	ps := n.ChildByField("parameters")
	if ps == nil {
		if p := n.ChildByField("parameter"); p != nil { // x => ...
			return []string{p.Text()}
		}
		return nil
	}
	var out []string
	for _, p := range ps.NamedChildren() {
		switch p.Kind {
		case "parameter_declaration", "variadic_parameter_declaration":
			// Go: a, b string declares two parameters.
			cnt := 0
			for _, c := range p.Children {
				if c.Field == "name" {
					out = append(out, c.Text())
					cnt++
				}
			}
			if cnt == 0 {
				out = append(out, "_")
			}
		case "required_parameter", "optional_parameter":
			if pat := p.ChildByField("pattern"); pat != nil {
				out = append(out, strings.Join(namesIn(pat), ","))
			} else {
				out = append(out, "_")
			}
		default:
			out = append(out, strings.Join(namesIn(p), ","))
		}
	}
	return out
}

func jsExports(f *ast.File, byName map[string]*Func, byNode map[*ast.Node]*Func, exports map[string]*Func) {
	resolve := func(v *ast.Node) *Func {
		if v == nil {
			return nil
		}
		if fn, ok := byNode[v]; ok {
			return fn
		}
		if v.Kind == "identifier" {
			return byName[v.Text()]
		}
		return nil
	}
	f.Root.Walk(func(n *ast.Node) bool {
		switch n.Kind {
		case "assignment_expression":
			l, r := n.ChildByField("left"), n.ChildByField("right")
			if l == nil || r == nil {
				return true
			}
			lt := l.Text()
			switch {
			case lt == "module.exports":
				if r.Kind == "object" {
					for _, p := range r.NamedChildren() {
						switch p.Kind {
						case "shorthand_property_identifier":
							if fn := byName[p.Text()]; fn != nil {
								exports[p.Text()] = fn
							}
						case "pair":
							if fn := resolve(p.ChildByField("value")); fn != nil {
								exports[strings.Trim(p.ChildByField("key").Text(), "\"'")] = fn
							}
						case "method_definition":
							if fn := byNode[p]; fn != nil {
								exports[fn.Name] = fn
							}
						}
					}
				} else if fn := resolve(r); fn != nil {
					exports[""] = fn
				}
			case strings.HasPrefix(lt, "exports.") || strings.HasPrefix(lt, "module.exports."):
				if fn := resolve(r); fn != nil {
					exports[lt[strings.LastIndexByte(lt, '.')+1:]] = fn
				}
			}
		case "export_statement":
			isDefault := false
			for _, c := range n.Children {
				if c.Kind == "default" {
					isDefault = true
				}
			}
			for _, c := range n.NamedChildren() {
				switch c.Kind {
				case "function_declaration", "generator_function_declaration":
					if fn := byNode[c]; fn != nil {
						exports[fn.Name] = fn
						if isDefault {
							exports[""] = fn
						}
					}
				case "lexical_declaration":
					c.Walk(func(x *ast.Node) bool {
						if x.Kind == "variable_declarator" {
							if fn := resolve(x.ChildByField("value")); fn != nil {
								exports[x.ChildByField("name").Text()] = fn
							}
							return false
						}
						return true
					})
				case "export_clause":
					for _, s := range c.NamedChildren() {
						name, alias := s.ChildByField("name"), s.ChildByField("alias")
						if name == nil {
							continue
						}
						if fn := byName[name.Text()]; fn != nil {
							key := name.Text()
							if alias != nil {
								key = alias.Text()
							}
							exports[key] = fn
						}
					}
				default:
					if isDefault {
						if fn := resolve(c); fn != nil {
							exports[""] = fn
						}
					}
				}
			}
		}
		return true
	})
}

// ResolveModule maps an import specifier to a project file, following Node's
// rules for relative paths: exact, then extensions, then index files.
func ResolveModule(fromFile, spec string, exists func(string) bool) (string, bool) {
	if !strings.HasPrefix(spec, "./") && !strings.HasPrefix(spec, "../") {
		return "", false // a package, not a project file
	}
	base := path.Clean(path.Join(path.Dir(fromFile), spec))
	cands := []string{base}
	for _, ext := range []string{".js", ".ts", ".mjs", ".cjs", ".jsx", ".tsx"} {
		cands = append(cands, base+ext)
	}
	for _, idx := range []string{"index.js", "index.ts", "index.mjs", "index.jsx", "index.tsx"} {
		cands = append(cands, path.Join(base, idx))
	}
	for _, c := range cands {
		if exists(c) {
			return c, true
		}
	}
	return "", false
}
