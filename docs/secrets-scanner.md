# Secrets scanner

`internal/scanner/secrets` finds leaked credentials. It runs as the
`secrets` job in the worker and locally as `cerberus scan secrets`.

## How detection works

The scanner combines three techniques:

1. **Regex rules with keywords.** Each rule in `rules/secrets.yaml` matches
   the shape of one credential, such as `ghp_` + 36 characters. The capture
   group is the secret itself. The rules are embedded with `go:embed` and
   compiled once at startup. Go's RE2 engine runs in linear time, so a
   hostile file cannot cause catastrophic backtracking.
2. **A keyword prefilter.** Every rule lists cheap lowercase keywords. An
   Aho-Corasick automaton, compiled to a dense table, finds all keywords on
   a line in one pass. A line without a keyword, which is almost every line,
   never reaches a regex.
3. **Entropy and placeholder filtering.** Generic rules (`password = "..."`)
   require a minimum Shannon entropy, H = −Σ p·log₂p. A value is also
   discarded when it contains a stopword (`example`, `changeme`,
   `your_`, `${`, …), when one character makes up most of it, or when it is
   a sequential run. When a generic rule and a specific rule match the same
   value, the specific rule wins.

## Safety

- **Redaction.** The raw value never leaves the package. Findings store
  only the first 4 and last 2 characters plus a 16-hex-character SHA-256.
  A test asserts that a finding never contains the raw secret.
- **Fingerprints.** The fingerprint uses rule, file and the hash of the
  secret, never the line number. Reformatting a file or moving the secret
  keeps the same fingerprint.
- **Live validation (`--validate`).** This is off by default and exists only
  for GitHub tokens. It calls `GET https://api.github.com/user` with the
  token, at most once per second, and caches the result. Using it sends the
  token to GitHub and may appear in the token owner's audit log, so only use
  it on repositories you own.

## Configuration: `.cerberus.yml`

```yaml
secrets:
  disable_rules: [jwt]
  ignore_paths: ["third_party/", "**/*.snap"]
  low_severity_paths: ["samples/**"]   # added to the defaults
```

Default low-severity paths are `docs/**`, `testdata/**`, `*_test.go`, `*.md`,
`fixtures/**` and `examples/**`. Findings there are reported as `low`.

Directories such as `.git`, `node_modules`, `vendor` and `dist` are always
skipped. So are lockfiles, minified files, binaries (detected by sniffing the
first 8 KiB), files over 2 MiB, symlinks and anything in `.gitignore`.

## Inline suppression

```go
apiKey := "..." // cerberus:ignore secrets rotated 2026-01-02, test account
```

The marker works on the same line or on the line above. Suppressed matches
are counted in the CLI summary.

## Git history

A secret deleted in a later commit is still in history. To scan every added
line of every commit, use `cerberus scan secrets --since <base>`, which runs
`git log -p <base>..HEAD`. A secret that one commit adds and the next one
removes is still reported.

## Pre-commit hook

To block commits that add a secret, add this to `lefthook.yml`:

```yaml
pre-commit:
  commands:
    secrets:
      run: cerberus scan secrets --staged --fail-on low
```

Or use a plain git hook, `.git/hooks/pre-commit` (make it executable):

```sh
#!/bin/sh
exec cerberus scan secrets --staged --fail-on low
```

`--staged` scans only the lines added in the index (`git diff --cached`).
It exits with code 1 when it finds something, which aborts the commit. To
commit anyway, add a `cerberus:ignore secrets <reason>` comment, or use
`git commit --no-verify` in an emergency.

## Output

`--format table` (the default), `json` or `sarif`. To upload SARIF to GitHub
code scanning:

```yaml
- run: cerberus scan secrets --format sarif --output cerberus.sarif --fail-on never
- uses: github/codeql-action/upload-sarif@v3
  with: { sarif_file: cerberus.sarif }
```

## Quality

`TestPrecisionRecall` scans a labelled corpus. The corpus is
`testdata/corpus.tsv` plus values generated per rule at test time, so no
secret-shaped literal is committed. The test fails if precision or recall
drops below 95%. On the current corpus, 125 samples give TP=90, FP=0, FN=0,
so precision and recall are both 1.00. `FuzzScanLine` has run for 30
seconds (637k executions) with no crash.
