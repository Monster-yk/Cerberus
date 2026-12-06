# Repository configuration: `.cerberus.yml`

Cerberus reads the first of `.cerberus.yml`, `.cerberus.yaml` or
`.sentinel.yml` at the repository root. Parsing is **strict**: unknown keys,
wrong types and bad values are errors, so a typo never silently turns a check
off. An invalid file does not stop the scan. Cerberus scans with the
dashboard settings and reports a `cerberus.config.invalid` finding (medium),
which appears in the PR comment with the exact problems and line numbers.

```yaml
version: 1

# Which scanners run (default: all configured). Overrides the dashboard.
scanners: [secrets, deps]

# gitignore-style patterns; findings in these paths are dropped.
# Added to the dashboard's ignored paths.
ignore_paths:
  - vendor/
  - "**/*.min.js"

rules:
  disable: [generic-api-key]       # by rule ID, any scanner

secrets:
  ignore_paths: [testdata/]        # not even read by the secrets scanner
  disable_rules: []
  low_severity_paths: [examples/]  # findings here drop to low

deps:
  include_dev: false
  deny_licenses: [AGPL-3.0-only]
  no_typosquat: false
  ignore:                          # VEX-style statements
    - id: CVE-2020-8203
      justification: vulnerable_code_not_present
```

Limits: 64 KiB, regular file (symlinks are refused), relative patterns
without `..`.

## Precedence

| Setting | Dashboard | File |
|---|---|---|
| Failure threshold (`fail_on`) | yes | no (it decides merges, so it is kept out of the PR's control) |
| Scanners | yes | replaces the dashboard list |
| Ignored paths | yes | added |
| Disabled rules | yes (Rules page) | added |
