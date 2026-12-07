# SAST engine design

Cerberus's static analyser (`internal/scanner/sast`) finds injection bugs and
dangerous APIs in **JavaScript, TypeScript (incl. TSX) and Go**. It is a
small Semgrep-style engine: tree-sitter for parsing, structural patterns for
"this call is dangerous", and an inter-procedural taint analysis for "this
input reaches that call".

```
files ──► ast.Parse (tree-sitter, limits) ──► *ast.File (pure-Go tree)
                                               │
              ┌────────────────────────────────┼─────────────────────────┐
              ▼                                ▼                         ▼
   pattern rules (per file, parallel)   models: sources/sinks/    taint.Functions
   rules/<lang>/*.yml                   sanitizers (per file,      + CFG per function
              │                         parallel)                        │
              │                                └──────► taint.Project ◄──┘
              │                                         summaries to a fixpoint,
              │                                         cross-file resolution
              ▼                                                  ▼
          findings  ◄──────── suppression (cerberus-ignore) ◄── flows + traces
```

## Layers

| Package | Job |
|---|---|
| `ast` | Parse with tree-sitter (cgo), convert to our own `Node` tree so everything above is pure Go. Enforces size (1 MiB), depth (1500) and time (5 s) limits per file. Comments are dropped. `ByKind` indexes nodes so a pattern only visits candidates of its root kind. |
| `pattern` | Compile a code snippet into a pattern (`$X` metavariables, `...` ellipsis, `"..."` any string). Matching is structural: punctuation is ignored, operators must match, `'a'`/`"a"` are equal, metavariables bind once and must agree. Name chains (`child_process.exec`) are compared after **alias resolution** (`const cp = require('child_process')`, `import { exec } from ...`, Go import aliases, Express/net-http parameter names). `Formula` adds `pattern-either`, `patterns`, `pattern-not`, `pattern-inside`, `pattern-not-inside`, `metavariable-regex`. |
| `taint` | Build a CFG IR per function (assign / eval / return statements; if, loops with back edges, try/catch, switch, break/continue, destructuring). A generic worklist solver (`Solve[S]`) runs a may-taint lattice; each flow carries its sanitised kinds and a trace. Per-function **summaries** (param→return, param→sink, returns-source) are iterated to a fixpoint (4 rounds) so recursion and call chains converge. Calls resolve through same-file names, `require`/`import` of local modules, and Go same-package functions. |
| `rules` | Strict YAML loader for rules and models; embedded built-ins. |
| `sast` | The `scanner.Scanner`: walk, parse in parallel with `recover()` per file, run rules, run taint, suppress, fingerprint. Also the rule test harness. |

## Choices

- **tree-sitter over hand-written parsers or `go/ast`**: one interface for
  three languages, error recovery on half-written code, and fast C parsing.
  The cost is cgo (see [ADR 0004](adr/0004-tree-sitter-cgo.md)).
- **Our own tree**: tree-sitter nodes are C handles; copying once lets the
  matcher and the taint engine use plain pointers, maps and goroutines.
- **Summaries, not inlining**: a function is analysed once per round no
  matter how many callers it has. Traces are stitched from the caller's
  prefix and the callee's recorded path.
- **May-analysis, flow-sensitive, field-insensitive**: `x = req.query.a; x =
  "safe"` is a strong update; `obj.a = tainted` taints `obj`. Arrays and
  builders become tainted through known mutators (`push`, `WriteString`).
  Calls to unknown functions propagate taint from receiver and arguments
  (sound-ish, some false positives); a sanitizer list stops it.

## Limits and known gaps

- No type inference: `db` is whatever the model says; Go's alias pass maps
  parameters typed `*sql.DB` to `db`, `*http.Request` to `r`, etc.
- No heap model: taint through object fields stored in one function and read
  in another is not tracked.
- Callbacks passed as values (`arr.map(fn)`) are not followed into `fn`.
- Dynamic `require(variable)` and re-exports through index files beyond one
  hop are not resolved.
- Recursion is bounded by the 4 summary rounds.

## Performance

`BenchmarkScanJS` (50 Express files, 57 rules, taint on) runs in about
0.27 s on 8 cores. Two profiles drove the design: walking every node for
every pattern (fixed by the `ByKind` index and cached pattern metadata) and
evaluating ~300 model patterns serially (now per-file parallel). The whole
Cerberus repository (Go + the TypeScript dashboard) scans in about 1.4 s.

## Safety

The scanner never executes repository code. Every file is parsed under
limits; a parser or rule panic skips that file and is logged, not fatal.
Trace snippets are untrusted text and the UI renders them as text.
