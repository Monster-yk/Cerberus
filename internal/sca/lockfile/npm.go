package lockfile

import (
	"encoding/json"
	"strings"

	"github.com/Monster-yk/cerberus/internal/sca/deps"
)

// packageLock reads package-lock.json / npm-shrinkwrap.json, v1 to v3.
type packageLock struct{}

func (packageLock) Name() string { return "package-lock.json" }
func (packageLock) Match(base string) bool {
	return base == "package-lock.json" || base == "npm-shrinkwrap.json"
}

type npmLockV2 struct {
	LockfileVersion int                 `json:"lockfileVersion"`
	Packages        map[string]npmPkgV2 `json:"packages"`
	Dependencies    map[string]npmDepV1 `json:"dependencies"`
}

type npmPkgV2 struct {
	Name                 string            `json:"name"`
	Version              string            `json:"version"`
	Dev                  bool              `json:"dev"`
	Link                 bool              `json:"link"`
	License              json.RawMessage   `json:"license"`
	Dependencies         map[string]string `json:"dependencies"`
	OptionalDependencies map[string]string `json:"optionalDependencies"`
	DevDependencies      map[string]string `json:"devDependencies"`
	PeerDependencies     map[string]string `json:"peerDependencies"`
}

type npmDepV1 struct {
	Version      string              `json:"version"`
	Dev          bool                `json:"dev"`
	Requires     map[string]string   `json:"requires"`
	Dependencies map[string]npmDepV1 `json:"dependencies"`
}

func (packageLock) Parse(f File) ([]deps.Package, error) {
	var lock npmLockV2
	if err := json.Unmarshal(f.Data, &lock); err != nil {
		return nil, errf("package-lock.json: %w", err)
	}
	if len(lock.Packages) > 0 {
		return parseNPMv2(lock), nil
	}
	return parseNPMv1(lock.Dependencies), nil
}

// nameFromPath turns "node_modules/a/node_modules/@s/b" into "@s/b".
func nameFromPath(p string) string {
	i := strings.LastIndex(p, "node_modules/")
	if i < 0 {
		return p
	}
	return p[i+len("node_modules/"):]
}

// resolve finds which installed path satisfies dependency name for the
// package at from, using Node's lookup: nearest node_modules walking up.
func resolve(pkgs map[string]npmPkgV2, from, name string) (string, bool) {
	base := from
	for {
		cand := "node_modules/" + name
		if base != "" {
			cand = base + "/node_modules/" + name
		}
		if _, ok := pkgs[cand]; ok {
			return cand, true
		}
		if base == "" {
			return "", false
		}
		i := strings.LastIndex(base, "/node_modules/")
		if i < 0 {
			base = ""
		} else {
			base = base[:i]
		}
	}
}

func parseNPMv2(lock npmLockV2) []deps.Package {
	key := func(p string) string {
		pk := lock.Packages[p]
		n := pk.Name
		if n == "" {
			n = nameFromPath(p)
		}
		return deps.Key(deps.NPM, n, pk.Version)
	}
	parents := map[string][]string{}
	direct := map[string]bool{}
	for p, pk := range lock.Packages {
		if pk.Link {
			continue
		}
		groups := []map[string]string{pk.Dependencies, pk.OptionalDependencies, pk.PeerDependencies}
		if p == "" {
			groups = append(groups, pk.DevDependencies) // only the project's own dev deps are installed
		}
		for _, m := range groups {
			for name := range m {
				child, ok := resolve(lock.Packages, p, name)
				if !ok {
					continue
				}
				if p == "" {
					direct[child] = true
				} else {
					parents[child] = append(parents[child], key(p))
				}
			}
		}
	}
	var out []deps.Package
	for p, pk := range lock.Packages {
		if p == "" || pk.Link || pk.Version == "" || !strings.Contains(p, "node_modules/") {
			continue // the root project and workspace links are not dependencies
		}
		name := pk.Name
		if name == "" {
			name = nameFromPath(p)
		}
		out = append(out, deps.Package{
			Ecosystem: deps.NPM, Name: name, Version: pk.Version, Dev: pk.Dev,
			Direct: direct[p], Parents: parents[p], License: npmLicense(pk.License),
		})
	}
	return out
}

func npmLicense(raw json.RawMessage) string {
	if len(raw) == 0 {
		return ""
	}
	var s string
	if json.Unmarshal(raw, &s) == nil {
		return s
	}
	var obj struct {
		Type string `json:"type"`
	}
	if json.Unmarshal(raw, &obj) == nil {
		return obj.Type
	}
	return ""
}

func parseNPMv1(top map[string]npmDepV1) []deps.Package {
	var out []deps.Package
	var walk func(m map[string]npmDepV1, parent string, depth int)
	walk = func(m map[string]npmDepV1, parent string, depth int) {
		for name, d := range m {
			p := deps.Package{Ecosystem: deps.NPM, Name: name, Version: d.Version, Dev: d.Dev, Direct: depth == 0}
			if parent != "" {
				p.Parents = []string{parent}
			}
			out = append(out, p)
			walk(d.Dependencies, p.Key(), depth+1)
		}
	}
	walk(top, "", 0)
	// v1 nests only conflicting versions; "requires" gives the real edges.
	byName := map[string]string{}
	for _, p := range out {
		byName[p.Name] = p.Key()
	}
	var edges func(m map[string]npmDepV1)
	idx := map[string]int{}
	for i, p := range out {
		idx[p.Key()] = i
	}
	edges = func(m map[string]npmDepV1) {
		for name, d := range m {
			from := deps.Key(deps.NPM, name, d.Version)
			for req := range d.Requires {
				if k, ok := byName[req]; ok {
					i := idx[k]
					out[i].Parents = append(out[i].Parents, from)
				}
			}
			edges(d.Dependencies)
		}
	}
	edges(top)
	return out
}
