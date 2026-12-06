package lockfile

import (
	"strings"

	"github.com/BurntSushi/toml"

	"github.com/Monster-yk/cerberus/internal/sca/deps"
)

// cargoLock reads Cargo.lock (v1-v4).
type cargoLock struct{}

func (cargoLock) Name() string           { return "Cargo.lock" }
func (cargoLock) Match(base string) bool { return base == "Cargo.lock" }

func (cargoLock) Parse(f File) ([]deps.Package, error) {
	var lf struct {
		Package []struct {
			Name         string   `toml:"name"`
			Version      string   `toml:"version"`
			Source       string   `toml:"source"`
			Dependencies []string `toml:"dependencies"`
		} `toml:"package"`
	}
	if _, err := toml.Decode(string(f.Data), &lf); err != nil {
		return nil, errf("Cargo.lock: %w", err)
	}
	// A dependency entry is "name" or "name version" or "name version (source)".
	byName := map[string][]string{}
	for _, p := range lf.Package {
		byName[p.Name] = append(byName[p.Name], p.Version)
	}
	parents := map[string][]string{}
	direct := map[string]bool{}
	for _, p := range lf.Package {
		local := p.Source == ""
		from := deps.Key(deps.Cargo, p.Name, p.Version)
		for _, d := range p.Dependencies {
			fs := strings.Fields(d)
			ver := ""
			if len(fs) > 1 {
				ver = fs[1]
			} else if vs := byName[fs[0]]; len(vs) == 1 {
				ver = vs[0]
			}
			child := deps.Key(deps.Cargo, fs[0], ver)
			if local {
				direct[child] = true
			} else {
				parents[child] = append(parents[child], from)
			}
		}
	}
	var out []deps.Package
	for _, p := range lf.Package {
		if p.Source == "" {
			continue // workspace crates
		}
		k := deps.Key(deps.Cargo, p.Name, p.Version)
		out = append(out, deps.Package{Ecosystem: deps.Cargo, Name: p.Name, Version: p.Version, Direct: direct[k], Parents: parents[k]})
	}
	return out, nil
}
