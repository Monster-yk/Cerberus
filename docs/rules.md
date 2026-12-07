# SAST rules

Built-in rules live in `internal/scanner/sast/rules/` and are embedded in the
binary. `cerberus rules list` prints them; the dashboard's Rules page shows
them too.

```
rules/
  models/javascript.yml   taint sources, sinks, sanitizers (JS/TS)
  models/go.yml           ... for Go
  js/*.yml                JavaScript/TypeScript rules
  js/testdata/*.js|ts|tsx annotated tests
  go/*.yml, go/testdata/*.go
```

## Writing a rule

### Search rules (a dangerous construct)

```yaml
rules:
  - id: js.weak-hash                  # dotted, lowercase, unique
    title: Weak hash algorithm
    languages: [javascript]           # javascript also covers typescript and tsx
    severity: medium                  # critical | high | medium | low | info
    cwe: CWE-328
    owasp: A02:2021                   # optional
    message: MD5 and SHA-1 are broken for security uses.
    remediation: Use SHA-256 or better.
    patterns:
      - pattern: crypto.createHash($ALG)
      - metavariable-regex:
          metavariable: $ALG
          regex: (?i)^['"`](md5|sha1)['"`]$
```

Pattern syntax:

| Syntax | Meaning |
|---|---|
| `$X` | any expression; repeated `$X` must be the same text |
| `...` | any number of arguments, statements, elements or properties |
| `"..."` | any string literal |
| `child_process.exec` | matches through `require`, ES imports and aliases |

Operators: `pattern`, `pattern-either` (any), `patterns` (all; needs at least
one positive pattern), and inside `patterns` only: `pattern-not`,
`pattern-inside`, `pattern-not-inside`, `metavariable-regex`.
`$X` in `message` is replaced with the bound code.

Quote patterns that contain `{`, `:` or start with `'` or `"` in YAML:
`pattern: 'cors({..., origin: "*", ...})'`.

### Taint rules (input reaches a sink)

```yaml
  - id: js.sql-injection
    mode: taint
    kinds: [sql]                      # sink kinds from the model
    languages: [javascript]
    severity: high
    cwe: CWE-89
    message: User input reaches a SQL query without parameterisation.
```

Sources, sinks and sanitizers are shared per language in `models/`. A sink
binds `$SINK` to the dangerous argument (otherwise the whole call):

```yaml
sinks:
  - kind: sql
    pattern-either:
      - pattern: $DB.query($SINK, ...)
sanitizers:
  - kinds: [xss]                      # omit kinds to protect against all
    pattern: escapeHtml(...)
```

## Testing a rule

Put an annotated file in `<lang>/testdata/`. A comment containing
`ruleid: <id>` expects a finding on the next code line; `ok: <id>` expects
none. Findings for an annotated rule on unannotated lines also fail.

```js
// ruleid: js.weak-hash
crypto.createHash('md5')
// ok: js.weak-hash
crypto.createHash('sha256')
```

```
$ cerberus rules test internal/scanner/sast/rules
4 file(s), 105 annotation(s), 0 failure(s)
```

`go test ./internal/scanner/sast` runs the same check and also fails if any
rule has no `ruleid` test.

## Using your own rules

`cerberus scan code --rules ./my-rules .` loads a directory with the same
layout instead of the built-ins (copy `models/` to keep taint rules working).
`--only id1,id2` runs a subset, `--no-taint` skips data-flow analysis.

## Suppressing a finding

Add a comment on the line or the line above:

```js
db.query(sql) // cerberus-ignore: js.sql-injection  reviewed: sql is a constant
```

`cerberus-ignore` with no ids silences every rule on that line. For data-flow
findings the comment also works at the sink line in another file. Prefer
fixing the code or adding a sanitizer to the model; suppressions show up in
review like any other change. Repository-wide, `.cerberus.yml` can disable
rules (`rules: { disable: [...] }`) and ignore paths. Files under `testdata/`,
`__fixtures__/` and `__mocks__/` are not scanned.

## Rule catalogue

| Area | JavaScript / TypeScript | Go |
|---|---|---|
| Injection (taint) | sql, nosql, command, code, template, regex, log, header injection; XSS; path traversal; SSRF; open redirect; unsafe deserialisation | sql, command, template injection; XSS; path traversal; SSRF; open redirect |
| Crypto | weak hash, weak cipher, createCipher, Math.random for secrets, JWT none / decode / hard-coded secret | weak hash, weak cipher, math/rand for secrets, InsecureSkipVerify, old TLS |
| Web config | TLS rejectUnauthorized, insecure cookies, CORS wildcard, x-powered-by, hard-coded session secret, postMessage `*` | ListenAndServe without timeouts |
| Dangerous APIs | eval, new Function, exec with a variable, spawn shell:true, innerHTML, dangerouslySetInnerHTML, js-yaml unsafe load, new Buffer, vm as sandbox, RegExp from a variable, SQL in template literals, prototype pollution | Sprintf SQL, template.HTML, world-writable perms, unsafe.Pointer |
| Secrets | hard-coded passwords | hard-coded passwords |
