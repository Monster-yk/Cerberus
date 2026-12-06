# SCA accuracy versus osv-scanner

## Status

**The comparison has not been run yet.** During development the automated
run was blocked, because it sends each fixture's dependency list to
api.osv.dev. Run the procedure below on a machine where that is acceptable,
then fill in the table.

## What is compared

Both tools query the same OSV data, so any difference comes from lockfile
parsing, name normalisation, version comparison or range evaluation. Those
are exactly the parts Cerberus implements itself.

## Procedure

```sh
go install github.com/google/osv-scanner/v2/cmd/osv-scanner@latest
go build -o /tmp/cerberus ./cmd/cerberus
for d in internal/sca/lockfile/testdata/*/; do
  /tmp/cerberus scan deps --format json --fail-on never "$d" > "/tmp/$(basename $d).cerberus.json"
  osv-scanner scan source -r "$d" --format json > "/tmp/$(basename $d).osv.json"
done
```

For each directory, compare the sets of `(package@version, advisory ID)`.
osv-scanner groups aliases (GHSA, CVE and PYSEC for the same issue) and
Cerberus reports every advisory ID, so compare after expanding aliases.

## Results

| Fixture | Cerberus | osv-scanner | Agreement | Explained differences |
|---|---:|---:|---:|---|
| _to be filled in_ | | | | |

## Differences we expect, and why

- **pom.xml.** Cerberus reads direct dependencies only. osv-scanner can
  resolve transitive Maven dependencies over the network. Expect osv-scanner
  to find more.
- **Unpinned requirements.txt lines.** Both tools skip them.
- **go.mod `stdlib`.** Cerberus matches the `go` directive's version, while
  osv-scanner uses the toolchain version. The two can differ by a patch
  release.
- **Withdrawn advisories.** Cerberus drops them, as osv-scanner does.

## Correctness tests that do not need the network

- `internal/sca/version`: 33 ordering cases across SemVer, PEP 440 and
  Maven, plus a fuzz test for antisymmetry.
- `internal/sca/osv`: 22 range-evaluation cases. They cover `introduced: 0`,
  `last_affected`, several ranges, unsorted events, explicit version lists
  and ecosystem suffixes.
- `internal/sca/cvss`: 13 vectors that match the FIRST calculator.
- `internal/sca/lockfile`: one fixture per format, plus a fuzz test. The
  fuzz test found a crash on `name==` lines, which is now fixed.
