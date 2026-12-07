# Taint analysis from scratch: how Cerberus finds the bug three files away

A regex can tell you that a file calls `db.query`. It cannot tell you that
the string passed to it was built from `req.query.id` in a different file,
two function calls earlier, and that nobody escaped it on the way. That is
what taint analysis does. This post walks through how Cerberus does it, in
about 2,000 lines of Go.

## 1. Get a real tree

We parse with tree-sitter (JavaScript, TypeScript, TSX, Go) and immediately
copy its C tree into a Go struct. Everything after that is plain Go, which
means maps keyed by `*Node`, goroutines, and the race detector.

## 2. Patterns that look like code

Rules are written as code with holes:

```yaml
pattern: child_process.exec($CMD, ...)
```

The pattern is parsed with the same grammar, then matched against the file's
tree node by node. `$CMD` binds to whatever expression is there, `...` soaks
up the rest of the arguments. Before comparing names we resolve aliases, so
`const { exec } = require('child_process'); exec(x)` matches too.

## 3. A control-flow graph per function

Taint is a question about *paths*: is there a path from source to sink on
which the value is never cleaned? So each function becomes a small IR:
assignments, evaluations and returns in basic blocks, with edges for `if`,
loops (including the back edge), `try/catch`, `switch`, `break` and
`continue`.

## 4. A dataflow solver

The state at each block is "which variables are tainted, by which flows". A
generic worklist solver runs the transfer function over the blocks until
nothing changes. Join is set union (taint on *any* incoming path counts), and
assigning a clean value to a variable removes its taint (a strong update):

```js
let y = req.query.y
y = "safe"
db.query(y)        // no finding
```

Each flow also records which sink kinds it has been sanitised for:
`escapeHtml(x)` makes `x` safe for HTML, not for SQL.

## 5. Summaries for calls

When `handler` calls `build(id)`, we don't re-analyse `build` for every
caller. Instead each function gets a **summary**: "parameter 0 flows to the
return value" and "parameter 1 reaches a SQL sink at repo.js:2". Summaries
are recomputed in rounds until none change, which handles call chains and
recursion. At a call site we apply the callee's summary to the caller's
taint, and stitch the traces together:

```
routes/user.js:3  source  req.query
routes/user.js:3  call    repo.find(req.query.id)
db/repo.js:2      sink    db.query("SELECT * FROM u WHERE id = " + id)
```

Cross-file calls resolve through `require('../db/repo')`, ES imports and Go
same-package functions.

## 6. Trust the tests, not the demo

Every rule ships with an annotated file:

```js
// ruleid: js.sql-injection
db.query('SELECT * FROM users WHERE id = ' + id)
// ok: js.sql-injection
db.query('SELECT * FROM users WHERE id = $1', [id])
```

The harness fails on misses, on false positives at `ok` lines, and on
findings for that rule anywhere it didn't expect one. Writing the `ok` cases
found more bugs in the engine than the `ruleid` ones: `uuid.Parse` matching
a template-injection sink, `'*'` not equalling `"*"`, and `pattern-either`
dropping a second binding for the same call.

## What it doesn't do

No heap model, no type inference, callbacks aren't followed. Those are the
next steps, and they are where commercial tools spend most of their effort.
But a summary-based taint engine over a real CFG already catches the classic
injection bugs, with a trace a reviewer can follow, in about a second for a
mid-sized repository.
