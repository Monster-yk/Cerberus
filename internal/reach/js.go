package reach

import (
	"regexp"
	"strings"
)

var (
	jsImportFrom = regexp.MustCompile(`(?m)^\s*import\s+(?:type\s+)?([\w$*{}\s,]+?)\s+from\s+['"]([^'"]+)['"]`)
	jsImportBare = regexp.MustCompile(`(?m)^\s*import\s+['"]([^'"]+)['"]`)
	jsRequire    = regexp.MustCompile(`(?:(?:const|let|var)\s+([\w$]+|\{[^}]*\})\s*=\s*)?require\(\s*['"]([^'"]+)['"]\s*\)(?:\.([\w$]+))?`)
	jsDynImport  = regexp.MustCompile(`import\(\s*['"]([^'"]+)['"]\s*\)`)
	ident        = regexp.MustCompile(`^[A-Za-z_$][\w$]*$`)
)

type binding struct {
	local  string
	symbol string // "" = default/namespace (module object)
}

func parseBindings(clause string) []binding {
	clause = strings.TrimSpace(clause)
	var out []binding
	if i := strings.Index(clause, "{"); i >= 0 {
		j := strings.Index(clause, "}")
		if j > i {
			for _, part := range strings.Split(clause[i+1:j], ",") {
				part = strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(part), "type "))
				if part == "" {
					continue
				}
				name, alias, ok := strings.Cut(part, " as ")
				if !ok {
					name, alias, ok = strings.Cut(part, ":") // const { a: b } = require()
				}
				name = strings.TrimSpace(name)
				alias = strings.TrimSpace(alias)
				if !ok {
					alias = name
				}
				if ident.MatchString(alias) {
					out = append(out, binding{alias, name})
				}
			}
			clause = clause[:i] + clause[j+1:]
		}
	}
	for _, part := range strings.Split(clause, ",") {
		part = strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(part), "* as "))
		if ident.MatchString(part) {
			out = append(out, binding{part, ""})
		}
	}
	return out
}

func lineAt(src string, off int) int { return strings.Count(src[:off], "\n") + 1 }

func (ix *Index) addJS(rel string, b []byte) {
	src := string(b)
	var binds []struct {
		binding
		module string
	}
	add := func(mod string, off int, bs []binding) {
		ix.jsImports[mod] = append(ix.jsImports[mod], Location{File: rel, Line: lineAt(src, off)})
		for _, x := range bs {
			binds = append(binds, struct {
				binding
				module string
			}{x, mod})
		}
	}
	for _, m := range jsImportFrom.FindAllStringSubmatchIndex(src, -1) {
		add(src[m[4]:m[5]], m[0], parseBindings(src[m[2]:m[3]]))
	}
	for _, m := range jsImportBare.FindAllStringSubmatchIndex(src, -1) {
		add(src[m[2]:m[3]], m[0], nil)
	}
	for _, m := range jsDynImport.FindAllStringSubmatchIndex(src, -1) {
		add(src[m[2]:m[3]], m[0], nil)
	}
	for _, m := range jsRequire.FindAllStringSubmatchIndex(src, -1) {
		mod := src[m[4]:m[5]]
		var bs []binding
		if m[2] >= 0 {
			bs = parseBindings(src[m[2]:m[3]])
			if m[6] >= 0 && len(bs) == 1 && bs[0].symbol == "" { // const f = require('x').f
				bs[0].symbol = src[m[6]:m[7]]
			}
		} else if m[6] >= 0 {
			// require('x').f(...) used inline
			ix.jsUses = append(ix.jsUses, use{module: mod, symbol: src[m[6]:m[7]], called: strings.HasPrefix(strings.TrimSpace(src[m[1]:min(len(src), m[1]+3)]), "("),
				loc: Location{File: rel, Line: lineAt(src, m[0]), Symbol: src[m[6]:m[7]]}})
		}
		add(mod, m[0], bs)
	}
	// Uses: local(...), local.sym(...), local.sym — searched in code with
	// string literals blanked so 'deep-merge' is not a use of merge.
	code := blankStrings(src)
	for _, bd := range binds {
		re := regexp.MustCompile(`(?:^|[^\w$.])` + regexp.QuoteMeta(bd.local) + `(?:\s*\.\s*([\w$]+))?(\s*\()?`)
		for _, m := range re.FindAllStringSubmatchIndex(code, -1) {
			// Skip the import/require line itself.
			ln := lineAt(src, m[0])
			if isDeclLine(src, m[0]) {
				continue
			}
			sym := bd.symbol
			if sym == "" && m[2] >= 0 {
				sym = src[m[2]:m[3]]
			}
			ix.jsUses = append(ix.jsUses, use{module: bd.module, symbol: sym, called: m[4] >= 0,
				loc: Location{File: rel, Line: ln, Symbol: strings.TrimLeft(src[m[0]:m[1]], " \t\n(;,=!&|")}})
		}
	}
}

// isDeclLine reports whether off is in the binding part of an import or
// require declaration (the name being declared, not a use of it).
func isDeclLine(src string, off int) bool {
	start := strings.LastIndexByte(src[:off], '\n') + 1
	end := strings.IndexByte(src[off:], '\n')
	if end < 0 {
		end = len(src) - off
	}
	l := src[start : off+end]
	if strings.HasPrefix(strings.TrimSpace(l), "import ") {
		return true
	}
	eq, req := strings.Index(l, "="), strings.Index(l, "require(")
	return req >= 0 && eq >= 0 && eq < req && off-start < eq
}

// blankStrings replaces the contents of '...', "..." and `...` literals
// and // comments with spaces, keeping byte offsets.
func blankStrings(src string) string {
	b := []byte(src)
	for i := 0; i < len(b); i++ {
		c := b[i]
		switch {
		case c == '/' && i+1 < len(b) && b[i+1] == '/':
			for ; i < len(b) && b[i] != '\n'; i++ {
				b[i] = ' '
			}
		case c == '\'' || c == '"' || c == '`':
			for i++; i < len(b) && b[i] != c; i++ {
				if b[i] == '\\' && i+1 < len(b) {
					b[i] = ' '
					i++
				}
				if b[i] != '\n' {
					b[i] = ' '
				}
			}
		}
	}
	return string(b)
}
