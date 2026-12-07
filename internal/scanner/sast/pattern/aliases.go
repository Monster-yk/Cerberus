package pattern

import (
	"strings"

	"github.com/Monster-yk/cerberus/internal/scanner/sast/ast"
)

// Aliases maps local names to canonical names for one file: imports
// ("cp" -> "child_process", "exec" -> "child_process.exec") and framework
// conventions (an Express handler's first parameter -> "req").
type Aliases map[string]string

// Resolve renders a name chain with its first segment replaced by its alias.
func (a Aliases) Resolve(n *ast.Node) string {
	s := canonical(n)
	head, rest, _ := strings.Cut(s, ".")
	if c, ok := a[head]; ok {
		if rest == "" {
			return c
		}
		return c + "." + rest
	}
	return s
}

// conventional maps the names modules are usually imported as to the module,
// so a rule can say jwt.verify and still match
// `const jsonwebtoken = require('jsonwebtoken')` or `import jwt from ...`.
var conventional = map[string]string{
	"jwt": "jsonwebtoken", "yaml": "js-yaml", "session": "express-session", "DOMPurify": "dompurify",
	"serialize": "node-serialize", "nodeSerialize": "node-serialize", "shellQuote": "shell-quote",
	"SqlString": "sqlstring", "he": "he", "sanitizeHtml": "sanitize-html", "mongoSanitize": "express-mongo-sanitize",
	"cp": "child_process", "childProcess": "child_process",
}

// Conventional rewrites the head of a pattern's name chain to its module.
func Conventional(chain string) string {
	head, rest, found := strings.Cut(chain, ".")
	m, ok := conventional[head]
	if !ok {
		return chain
	}
	if !found {
		return m
	}
	return m + "." + rest
}

var routeMethods = map[string]bool{"get": true, "post": true, "put": true, "delete": true, "patch": true, "all": true, "use": true, "head": true, "options": true}

// FileAliases computes the aliases of f.
func FileAliases(f *ast.File) Aliases {
	a := Aliases{}
	if f.Lang == ast.Go {
		goAliases(f, a)
	} else {
		jsAliases(f, a)
	}
	return a
}

func unquote(s string) string { return strings.Trim(s, "\"'`") }

func jsAliases(f *ast.File, a Aliases) {
	set := func(local, canon string) {
		if local != "" && local != canon {
			a[local] = canon
		}
	}
	f.Root.Walk(func(n *ast.Node) bool {
		switch n.Kind {
		case "variable_declarator":
			name, val := n.ChildByField("name"), n.ChildByField("value")
			mod := requireTarget(val)
			if name == nil || mod == "" {
				return true
			}
			switch name.Kind {
			case "identifier":
				set(name.Text(), mod)
			case "object_pattern":
				for _, p := range name.NamedChildren() {
					switch p.Kind {
					case "shorthand_property_identifier_pattern":
						set(p.Text(), mod+"."+p.Text())
					case "pair_pattern":
						k, v := p.ChildByField("key"), p.ChildByField("value")
						if k != nil && v != nil {
							set(v.Text(), mod+"."+k.Text())
						}
					}
				}
			}
		case "import_statement":
			src := n.ChildByField("source")
			if src == nil {
				return false
			}
			mod := unquote(src.Text())
			n.Walk(func(x *ast.Node) bool {
				switch x.Kind {
				case "import_clause":
					for _, c := range x.NamedChildren() {
						if c.Kind == "identifier" { // default import
							set(c.Text(), mod)
						}
					}
				case "namespace_import":
					if id := firstNamed(x, "identifier"); id != nil {
						set(id.Text(), mod)
					}
				case "import_specifier":
					name, alias := x.ChildByField("name"), x.ChildByField("alias")
					if name != nil {
						local := name.Text()
						if alias != nil {
							local = alias.Text()
						}
						set(local, mod+"."+name.Text())
					}
				}
				return true
			})
			return false
		case "call_expression":
			// app.get('/x', (req, res) => ...) and router.post(...): name the
			// handler's parameters req/res whatever they are called.
			fn := n.ChildByField("function")
			if fn == nil || fn.Kind != "member_expression" || !routeMethods[fn.ChildByField("property").Text()] {
				return true
			}
			args := n.ChildByField("arguments")
			if args == nil {
				return true
			}
			for _, arg := range args.NamedChildren() {
				if arg.Kind != "arrow_function" && arg.Kind != "function_expression" && arg.Kind != "function" {
					continue
				}
				params := arg.ChildByField("parameters")
				if params == nil {
					if p := arg.ChildByField("parameter"); p != nil { // x => ...
						set(p.Text(), "req")
					}
					continue
				}
				ps := params.NamedChildren()
				for i, canon := range []string{"req", "res", "next"} {
					if i < len(ps) && ps[i].Kind == "identifier" {
						set(ps[i].Text(), canon)
					}
				}
			}
		}
		return true
	})
}

// requireTarget returns "m" for require('m') (also require('m').x -> "m.x").
func requireTarget(n *ast.Node) string {
	if n == nil {
		return ""
	}
	if n.Kind == "member_expression" {
		if base := requireTarget(n.ChildByField("object")); base != "" {
			return base + "." + n.ChildByField("property").Text()
		}
		return ""
	}
	if n.Kind == "await_expression" {
		if kids := n.NamedChildren(); len(kids) == 1 {
			return requireTarget(kids[0])
		}
	}
	if n.Kind != "call_expression" {
		return ""
	}
	fn, args := n.ChildByField("function"), n.ChildByField("arguments")
	if fn == nil || args == nil || (fn.Text() != "require" && fn.Kind != "import") {
		return ""
	}
	kids := args.NamedChildren()
	if len(kids) != 1 || kids[0].Kind != "string" {
		return ""
	}
	return unquote(kids[0].Text())
}

var goParamTypes = map[string]string{
	"*http.Request": "r", "http.ResponseWriter": "w", "*gin.Context": "c", "echo.Context": "c", "*fiber.Ctx": "c", "*sql.DB": "db", "*sql.Tx": "db", "*sqlx.DB": "db",
}

func goAliases(f *ast.File, a Aliases) {
	f.Root.Walk(func(n *ast.Node) bool {
		switch n.Kind {
		case "import_spec":
			path := n.ChildByField("path")
			if path == nil {
				return false
			}
			p := unquote(path.Text())
			last := p[strings.LastIndex(p, "/")+1:]
			if name := n.ChildByField("name"); name != nil && name.Kind == "package_identifier" && name.Text() != last {
				a[name.Text()] = last
			}
			return false
		case "parameter_declaration":
			typ := n.ChildByField("type")
			if typ == nil {
				return true
			}
			canon, ok := goParamTypes[normalize(typ.Text())]
			if !ok {
				return true
			}
			for _, c := range n.Children {
				if c.Field == "name" && c.Text() != canon {
					a[c.Text()] = canon
				}
			}
		}
		return true
	})
}
