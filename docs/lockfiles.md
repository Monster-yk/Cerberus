# Supported lockfiles

`internal/sca/lockfile` turns each format into `deps.Package{Ecosystem, Name,
Version, PURL, Direct, Dev, Parents, License}`. `deps.Graph` then links
parents to children, which drives the "introduced via" paths and the SBOM's
`dependencies` section.

| Ecosystem | File | Direct deps | Graph edges | Licences |
|---|---|---|---|---|
| Go | `go.mod` | lines without `// indirect` | — (go.mod has none) | — |
| npm | `package-lock.json`, `npm-shrinkwrap.json` (v1–v3) | root `dependencies`/`devDependencies` | yes | yes (`license`) |
| npm | `pnpm-lock.yaml` (v5, v6, v9) | `importers` / top-level | yes (`snapshots` in v9) | — |
| npm | `yarn.lock` (classic and Berry) | from sibling `package.json` | yes | — |
| PyPI | `requirements*.txt` (pinned `==`/`===` only) | all | — | — |
| PyPI | `poetry.lock` | from sibling `pyproject.toml` | yes | — |
| Maven | `pom.xml` | `<dependencies>` | — (direct deps only) | — |
| crates.io | `Cargo.lock` (v1–v4) | dependencies of workspace crates | yes | — |

## Notes per format

- **go.mod.** Since Go 1.17, `go.mod` lists the whole build list, so `go.sum`
  is not needed. A `replace` that points at a local directory drops the
  module. The `go` directive becomes `stdlib@vX.Y.Z`, so standard-library
  advisories match too.
- **package-lock.json v2/v3.** The `packages` map is keyed by install path.
  Each edge is resolved the way Node resolves it: look in the nearest
  `node_modules`, then walk up. So `node_modules/debug/node_modules/ms` is
  the `ms` that `debug` gets, and other packages get the hoisted `ms`.
  Workspace `link` entries are skipped.
- **package-lock.json v1.** Nesting shows only conflicting versions. The
  edges come from `requires`.
- **pnpm.** Keys look like `/name@1.0.0(peer@2)` in v6, `/name/1.0.0_peer`
  in v5, and `name@1.0.0` in v9. Peer suffixes are stripped.
- **yarn.lock.** One line-based parser reads both the classic format and
  Berry, since both put the specs on an unindented line and the version on
  an indented line. Workspace entries are skipped. Without a `package.json`
  next to it, packages that nothing depends on count as direct.
- **requirements.txt.** Unpinned requirements (`>=`, `~=`, `*`) are skipped
  because they cannot be matched reliably. Pin with `pip-compile` or
  `pip freeze`. Names are normalised per PEP 503 (`Flask_Cors` becomes
  `flask-cors`).
- **pom.xml.** `${properties}` (including nested ones), `${project.version}`
  and `<dependencyManagement>` versions are resolved. `test` and `provided`
  scopes count as dev. Transitive dependencies would need the Maven
  repository, so `pom.xml` gives direct dependencies only. For a full graph,
  check in `mvn dependency:tree -DoutputType=json` output (planned).

## Adding an ecosystem

1. Implement `lockfile.Parser`: `Name()`, `Match(base)` and `Parse(File)`.
   Use `File.ReadSibling` for manifest files that sit next to the lockfile.
2. Add it to `lockfile.Registry`.
3. If the ecosystem has its own version ordering, add a comparator in
   `internal/sca/version`. OSV `ECOSYSTEM` ranges depend on it.
4. Add a fixture under `testdata/<name>/` and a test, and add the format to
   `FuzzParsers`.

**Gradle (planned).** Parse `gradle.lockfile`. It is a flat list of
`group:artifact:version=configurations`, so Gradle gets the Maven version
rules. **NuGet (planned).** Parse `packages.lock.json`. Its `dependencies`
map per target framework has a `type` of `Direct` or `Transitive`, and
NuGet versions are SemVer 2.
