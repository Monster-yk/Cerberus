# ADR 0004: tree-sitter via cgo for SAST parsing

- Status: accepted
- Date: 2026-12-07

## Context

The SAST engine needs syntax trees for JavaScript, TypeScript/TSX and Go,
with error recovery (code under review is often half-written), source
positions, and speed. Until now every Cerberus binary was pure Go
(`CGO_ENABLED=0`) and ran on `distroless/static`.

Options:

1. **Pure-Go parsers per language** (`go/parser` for Go; esbuild's or goja's
   parser for JS). No cgo, but three different tree shapes, no TSX in most,
   and weak error recovery.
2. **tree-sitter through `github.com/smacker/go-tree-sitter` (cgo)**. One API
   and tree shape for all languages, battle-tested grammars, incremental and
   error-tolerant.
3. **tree-sitter compiled to WASM, run with wazero**. Pure Go, but slower and
   more moving parts.

## Decision

Use option 2. The `ast` package converts each tree-sitter tree into our own
Go `Node` tree right after parsing and frees the C tree, so cgo is confined
to one package and everything above (patterns, taint) is plain Go.

Binaries are built with `CGO_ENABLED=1 -tags netgo,osusergo` and linked
statically (`-linkmode external -extldflags "-static"`), so images stay on
`distroless/static` with no libc.

## Consequences

- Builds need a C compiler (present in `golang:` images and CI runners).
  Cross-compiling needs a cross C toolchain (zig cc works).
- A parser crash in C cannot be recovered with `recover()`. Mitigations:
  file size/depth/time limits before and during parsing, fuzzing in CI, and
  running scans inside the worker (one job crash = one retried job, not a
  down service).
- The API binary links the rules package (for the rule catalogue) and so
  also needs cgo; this is acceptable for a single static binary.
- If cgo becomes a problem, option 3 can replace the `ast` package without
  touching the layers above it.
