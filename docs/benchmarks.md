# Benchmarks

Machine: 8 logical CPUs, Linux, Go 1.27. Reproduce with
`go test ./internal/scanner/secrets -run XXX -bench . -benchtime 3x`.

## Secrets scanner

### Profile-guided optimisation (step 241)

The first profile of a single-worker scan put **93% of CPU time** in
`prefilter.candidates`. Nearly all of it was `mapaccess2` and memhash: the
Aho-Corasick automaton stored its transitions in `map[byte]int32` and
followed failure links one byte at a time. I resolved the failure links
ahead of time into a dense `[256]int32` table per state. The hot loop is now
one array index per byte.

| Benchmark | Before | After | Speed-up |
|---|---:|---:|---:|
| 200 synthetic files, 1 worker | 28.9 MB/s | 286.0 MB/s | 9.9× |
| `$GOROOT/src` (Go standard library), 8 workers | 94.0 MB/s | 196.7 MB/s | 2.1× |
| Loading and compiling the rules | | 0.77 ms | |

Line buffers come from a `sync.Pool`, and each goroutine reuses one
`lineScanner` scratch space.

### Scaling with workers (step 240)

| Workers | Throughput |
|---:|---:|
| 1 | 286 MB/s |
| 2 | 534 MB/s |
| 4 | 843 MB/s |
| 8 | 1200 MB/s |

Files go through a bounded channel (4 × workers), so memory does not grow
with repository size.

## Real repositories (step 249)

I took shallow clones of public repositories and ran `cerberus scan secrets`.
Only counts were recorded, and secret values are never printed (the scanner
redacts them anyway).

| Repository | Files | Size | Time | Findings | Above `low` |
|---|---:|---:|---:|---:|---:|
| spf13/cobra | 64 | 0.6 MB | 7 ms | 0 | 0 |
| expressjs/express | 213 | 0.7 MB | 9 ms | 0 | 0 |
| gin-gonic/gin | 129 | 0.9 MB | 8 ms | 2 | 0 |
| pallets/flask | 227 | 1.4 MB | 24 ms | 6 | 0 |
| prometheus/prometheus | 1756 | 20.5 MB | 68 ms | 8 | 0 |
| django/django | 5015 | 36.8 MB | 207 ms | 16 | 1 |

I triaged every hit by hand. All of them are intentional:

- test TLS keys (`testdata/*.key`, `key.pem`);
- example passwords in docs (`docs/config.rst`);
- fixture credentials in test suites.

No live credentials were found.

### Lessons

- The first run flagged 13 medium findings in Django's `tests/` directory.
  Python projects keep tests in `tests/` and `test_*.py`, not `*_test.go`.
  The default low-severity paths now cover `tests/**`, `test/**`,
  `test_*.py`, `*_test.py`, `*.spec.*`, `*.test.*` and `*.rst`.
- PEM private-key headers in `testdata` are the most common true-but-harmless
  hit. They stay reported, at low severity, because people do commit real keys
  under names like `testdata`.
- The generic `password = "..."` rule produces most of the noise. The entropy
  gate (3.5 bits per character) and the stopwords remove the obvious
  placeholders. What remains is mostly a judgement call, and inline
  suppression is the right tool for it.

## Dependency scanner (step 292)

These numbers are from synthetic package-lock.json v3 monorepos where each
package depends on the next three, and come from
`go test ./internal/sca -run Load -v` and `-bench 50000`. They cover
parsing, the graph, matching against an in-memory source, findings and the
SBOM.

| Packages | Time | Allocated |
|---:|---:|---:|
| 5,000 | 0.28 s | 47 MB |
| 50,000 | 2.8 s | 477 MB |

Limits: a single lockfile is capped at 64 MiB (`lockfile.MaxBytes`).
Decoding JSON dominates memory. A streaming decoder for package-lock.json
is the next optimisation if 100k+ package monorepos show up.
