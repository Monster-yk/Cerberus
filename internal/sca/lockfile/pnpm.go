package lockfile

import (
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/Monster-yk/cerberus/internal/sca/deps"
)

// pnpmLock reads pnpm-lock.yaml (lockfile v5, v6 and v9).
type pnpmLock struct{}

func (pnpmLock) Name() string           { return "pnpm-lock.yaml" }
func (pnpmLock) Match(base string) bool { return base == "pnpm-lock.yaml" }

type pnpmFile struct {
	LockfileVersion any                     `yaml:"lockfileVersion"`
	Importers       map[string]pnpmImporter `yaml:"importers"`
	pnpmImporter    `yaml:",inline"`
	Packages        map[string]pnpmPackage `yaml:"packages"`
	Snapshots       map[string]pnpmPackage `yaml:"snapshots"`
}

type pnpmImporter struct {
	Dependencies         map[string]any `yaml:"dependencies"`
	DevDependencies      map[string]any `yaml:"devDependencies"`
	OptionalDependencies map[string]any `yaml:"optionalDependencies"`
}

type pnpmPackage struct {
	Name                 string            `yaml:"name"`
	Version              string            `yaml:"version"`
	Dev                  *bool             `yaml:"dev"`
	Dependencies         map[string]string `yaml:"dependencies"`
	OptionalDependencies map[string]string `yaml:"optionalDependencies"`
}

// pnpmKey parses "/@scope/name@1.2.3(peer@1)", "/name/1.2.3_peer" or "name@1.2.3".
func pnpmKey(k string) (name, version string) {
	k = strings.TrimPrefix(k, "/")
	if i := strings.IndexByte(k, '('); i >= 0 {
		k = k[:i]
	}
	at := strings.LastIndex(k, "@")
	if at > 0 {
		name, version = k[:at], k[at+1:]
	} else if sl := strings.LastIndex(k, "/"); sl > 0 { // v5: /name/1.2.3
		name, version = k[:sl], k[sl+1:]
	}
	if i := strings.IndexByte(version, '_'); i >= 0 {
		version = version[:i]
	}
	return name, version
}

// pnpmVersion strips peer suffixes from a dependency reference.
func pnpmVersion(v string) string {
	if i := strings.IndexByte(v, '('); i >= 0 {
		v = v[:i]
	}
	if i := strings.IndexByte(v, '_'); i >= 0 {
		v = v[:i]
	}
	return v
}

func importerVersion(v any) string {
	switch x := v.(type) {
	case string:
		return pnpmVersion(x)
	case map[string]any:
		if s, ok := x["version"].(string); ok {
			return pnpmVersion(s)
		}
	}
	return ""
}

func (pnpmLock) Parse(f File) ([]deps.Package, error) {
	var lf pnpmFile
	if err := yaml.Unmarshal(f.Data, &lf); err != nil {
		return nil, errf("pnpm-lock.yaml: %w", err)
	}
	direct := map[string]bool{}
	importers := lf.Importers
	if len(importers) == 0 {
		importers = map[string]pnpmImporter{".": lf.pnpmImporter}
	}
	for _, imp := range importers {
		for _, m := range []map[string]any{imp.Dependencies, imp.DevDependencies, imp.OptionalDependencies} {
			for name, v := range m {
				direct[deps.Key(deps.NPM, name, importerVersion(v))] = true
			}
		}
	}
	// v9 keeps edges in snapshots; earlier versions in packages.
	edges := lf.Snapshots
	if len(edges) == 0 {
		edges = lf.Packages
	}
	parents := map[string][]string{}
	for k, p := range edges {
		n, v := pnpmKey(k)
		from := deps.Key(deps.NPM, n, v)
		for _, m := range []map[string]string{p.Dependencies, p.OptionalDependencies} {
			for dn, dv := range m {
				child := deps.Key(deps.NPM, dn, pnpmVersion(dv))
				parents[child] = append(parents[child], from)
			}
		}
	}
	seen := map[string]bool{}
	var out []deps.Package
	for k, p := range lf.Packages {
		n, v := pnpmKey(k)
		if p.Name != "" {
			n = p.Name
		}
		if p.Version != "" && !strings.Contains(p.Version, "/") {
			v = p.Version
		}
		if n == "" || v == "" {
			continue
		}
		key := deps.Key(deps.NPM, n, v)
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, deps.Package{
			Ecosystem: deps.NPM, Name: n, Version: v, Direct: direct[key],
			Dev: p.Dev != nil && *p.Dev, Parents: parents[key],
		})
	}
	return out, nil
}
