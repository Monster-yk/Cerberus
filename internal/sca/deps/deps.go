// Package deps is the ecosystem-neutral dependency model: packages from any
// lockfile, and the graph that links parents to children.
package deps

import (
	"sort"

	"github.com/Monster-yk/cerberus/internal/sca/purl"
)

// Ecosystems, named as OSV names them.
const (
	Go     = "Go"
	NPM    = "npm"
	PyPI   = "PyPI"
	Maven  = "Maven"
	Cargo  = "crates.io"
	NuGet  = "NuGet"
	Gems   = "RubyGems"
	Compos = "Packagist"
)

// Package is one resolved dependency.
type Package struct {
	Ecosystem string   `json:"ecosystem"`
	Name      string   `json:"name"`
	Version   string   `json:"version"`
	PURL      string   `json:"purl"`
	Direct    bool     `json:"direct"`
	Dev       bool     `json:"dev,omitempty"`
	Parents   []string `json:"parents,omitempty"` // Keys of packages that depend on this one
	License   string   `json:"license,omitempty"` // SPDX expression when known
	Source    string   `json:"source"`            // lockfile path, relative to the repo root
}

// Key identifies a package within one ecosystem.
func (p Package) Key() string { return Key(p.Ecosystem, p.Name, p.Version) }

// Key builds a package key.
func Key(eco, name, version string) string { return eco + ":" + name + "@" + version }

// Fill sets PURL if empty.
func (p *Package) Fill() {
	if p.PURL == "" {
		p.PURL = purl.For(p.Ecosystem, p.Name, p.Version).String()
	}
}

// Graph is a directed dependency graph.
type Graph struct {
	Pkgs     map[string]*Package
	Children map[string][]string
}

// NewGraph builds a graph from packages (duplicates are merged).
func NewGraph(pkgs []Package) *Graph {
	g := &Graph{Pkgs: map[string]*Package{}, Children: map[string][]string{}}
	for i := range pkgs {
		p := pkgs[i]
		p.Fill()
		k := p.Key()
		if old, ok := g.Pkgs[k]; ok {
			old.Direct = old.Direct || p.Direct
			old.Dev = old.Dev && p.Dev
			old.Parents = appendUnique(old.Parents, p.Parents...)
			if old.License == "" {
				old.License = p.License
			}
			continue
		}
		g.Pkgs[k] = &p
	}
	for k, p := range g.Pkgs {
		for _, parent := range p.Parents {
			g.Children[parent] = appendUnique(g.Children[parent], k)
		}
	}
	return g
}

func appendUnique(dst []string, vals ...string) []string {
outer:
	for _, v := range vals {
		for _, d := range dst {
			if d == v {
				continue outer
			}
		}
		dst = append(dst, v)
	}
	return dst
}

// Sorted returns the packages ordered by ecosystem, name, version.
func (g *Graph) Sorted() []*Package {
	out := make([]*Package, 0, len(g.Pkgs))
	for _, p := range g.Pkgs {
		out = append(out, p)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Key() < out[j].Key() })
	return out
}

// Descendants lists every package reachable from key.
func (g *Graph) Descendants(key string) []string {
	seen := map[string]bool{key: true}
	queue := []string{key}
	var out []string
	for len(queue) > 0 {
		k := queue[0]
		queue = queue[1:]
		for _, c := range g.Children[k] {
			if !seen[c] {
				seen[c] = true
				out = append(out, c)
				queue = append(queue, c)
			}
		}
	}
	sort.Strings(out)
	return out
}

// IntroducedVia returns the shortest chain of package names from a direct
// dependency down to key (BFS up the parent links), e.g. [express, qs].
// A direct dependency returns just itself.
func (g *Graph) IntroducedVia(key string) []string {
	target, ok := g.Pkgs[key]
	if !ok {
		return nil
	}
	prev := map[string]string{key: ""}
	queue := []string{key}
	for len(queue) > 0 {
		k := queue[0]
		queue = queue[1:]
		p := g.Pkgs[k]
		if p != nil && p.Direct {
			var chain []string
			for c := k; c != ""; c = prev[c] {
				chain = append(chain, g.Pkgs[c].Name)
			}
			return chain
		}
		if p == nil {
			continue
		}
		parents := append([]string(nil), p.Parents...)
		sort.Strings(parents)
		for _, par := range parents {
			if _, seen := prev[par]; !seen {
				prev[par] = k
				queue = append(queue, par)
			}
		}
	}
	return []string{target.Name}
}
