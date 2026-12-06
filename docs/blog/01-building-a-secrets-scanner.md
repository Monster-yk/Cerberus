# Building a fast, quiet secrets scanner in Go

*Draft.*

Leaked credentials are the cheapest attack on a company. A token pushed to a
public repository is often used by a bot within minutes. Cerberus' first real
scanner had two goals: it must not miss real keys, and it must not cry wolf.

## Three layers

1. **Shape.** Each kind of credential has a regex rule. Go's RE2 engine
   guarantees linear-time matching, so a malicious 1 MB single-line file
   cannot hang the scanner.
2. **Speed.** A regex is expensive, and almost no line contains a secret. An
   Aho-Corasick automaton over each rule's keywords rejects most lines in one
   pass. Profiling showed that the first version spent 93% of its time in Go
   map lookups inside that automaton. Compiling it into a dense transition
   table made a single core 10× faster (29 → 286 MB/s). Eight workers reach
   1.2 GB/s.
3. **Signal.** Generic rules such as `password = "..."` need high Shannon
   entropy. Placeholders (`changeme`, `${VAR}`, `your_key_here`) are
   discarded. When a generic rule and a specific rule match the same value,
   the specific rule wins.

## Measuring it

A labelled corpus of 125 samples drives a precision/recall test in CI. The
fake keys are generated at test time, so the repository never contains a
string that looks like a key. On six popular open-source repositories (about
60 MB), every finding was an intentional test fixture. The run also taught me
to treat Python's `tests/` directories like Go's `_test.go` files.

## Never store the secret

Findings keep the first 4 and last 2 characters plus a SHA-256 prefix. That
is enough to say "this is the same key as last week" and to build a stable
fingerprint, and not enough to use the key.

## Try it

```sh
go install github.com/Monster-yk/cerberus/cmd/cerberus@latest
cerberus scan secrets .                       # table
cerberus scan secrets --format sarif . > out.sarif
cerberus scan secrets --staged                # as a pre-commit hook
```
