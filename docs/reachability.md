# Reachability

A vulnerable dependency matters most when the vulnerable code is used.
After matching, the dependency scanner indexes the repository's Go and
JavaScript/TypeScript source once and labels each Go and npm match:

| Level | Meaning | Effect on risk |
|---|---|---|
| `called` | a call to the vulnerable symbol (or, with no symbol list, to the package) appears in non-test code | +10 ("reachable") |
| `referenced` | the symbol is named but not called directly (passed as a value, type use) | none |
| `imported` | the package is imported, but the vulnerable symbols are not used | none |
| `not-imported` | no non-test file imports it (e.g. only a transitive dependency of a tool) | severity weight halved ("unreachable") |

The level and the first evidence location go into the finding message
(`Reachability: called (cmd/api/main.go:42).`), and `risk.FromFinding`
reads them back.

## How

- **Go**: `go/parser` on every non-test file. Import paths are resolved to
  local names (aliases, `gopkg.in/yaml.v3` → `yaml`, `/v2` suffixes).
  `pkg.Symbol` selectors are uses; inside a `CallExpr` they are calls. The
  vulnerable package paths and symbols come from OSV's
  `affected[].ecosystem_specific.imports` (the Go vulndb format, the same
  data `govulncheck` uses). Method symbols (`Type.Method`) are matched by
  method name in files that import the package.
- **JavaScript/TypeScript**: `import ... from`, bare and dynamic `import()`,
  and `require()` (with destructuring and `require('x').f`). Bindings are
  then searched in the source with string literals and comments blanked
  out, so `'deep-merge'` is not a use of `merge`.

Test files (`_test.go`, `*.test.*`, `*.spec.*`, `__tests__/`) and
`vendor/`, `node_modules/`, `testdata/` do not count: a vulnerability only
reachable from tests is not reachable in production.

## Limits (why "called" is not "proven")

This is a syntactic analysis, not a call graph from `main`. It can say
"called" for code that is itself dead, and it can miss calls through
reflection, interfaces, callbacks, `eval`, or re-exports. That is why only
`not-imported` lowers the score, and `imported`/`referenced` leave it alone.
A call-graph analysis (`golang.org/x/tools/go/callgraph/vta`, as
govulncheck does) is the next step for Go.
