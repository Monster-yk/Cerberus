package lockfile

import (
	"bufio"
	"bytes"
	"strings"

	"github.com/BurntSushi/toml"

	"github.com/Monster-yk/cerberus/internal/sca/deps"
)

// requirements reads pinned requirements files (name==version).
type requirements struct{}

func (requirements) Name() string { return "requirements.txt" }
func (requirements) Match(base string) bool {
	return strings.HasPrefix(base, "requirements") && strings.HasSuffix(base, ".txt")
}

func (requirements) Parse(f File) ([]deps.Package, error) {
	var out []deps.Package
	sc := bufio.NewScanner(bytes.NewReader(f.Data))
	for sc.Scan() {
		line := sc.Text()
		if i := strings.Index(line, " #"); i >= 0 {
			line = line[:i]
		}
		line = strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(line), "\\"))
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "-") {
			continue // comments, -r includes, --hash continuation, options
		}
		if i := strings.IndexByte(line, ';'); i >= 0 {
			line = strings.TrimSpace(line[:i]) // environment markers
		}
		op := "=="
		if strings.Contains(line, "===") {
			op = "==="
		}
		name, ver, ok := strings.Cut(line, op)
		if !ok {
			continue // unpinned ranges cannot be matched reliably
		}
		if i := strings.IndexByte(name, '['); i >= 0 {
			name = name[:i] // extras
		}
		fields := strings.Fields(ver)
		if len(fields) == 0 {
			continue // "name==" with no version
		}
		ver = fields[0]
		if strings.ContainsAny(ver, "*,<>") {
			continue
		}
		out = append(out, deps.Package{Ecosystem: deps.PyPI, Name: NormalizePyPI(name), Version: ver, Direct: true})
	}
	return out, sc.Err()
}

// poetryLock reads poetry.lock.
type poetryLock struct{}

func (poetryLock) Name() string           { return "poetry.lock" }
func (poetryLock) Match(base string) bool { return base == "poetry.lock" }

func (poetryLock) Parse(f File) ([]deps.Package, error) {
	var lf struct {
		Package []struct {
			Name         string         `toml:"name"`
			Version      string         `toml:"version"`
			Category     string         `toml:"category"`
			Groups       []string       `toml:"groups"`
			Dependencies map[string]any `toml:"dependencies"`
		} `toml:"package"`
	}
	if _, err := toml.Decode(string(f.Data), &lf); err != nil {
		return nil, errf("poetry.lock: %w", err)
	}
	versions := map[string]string{}
	for _, p := range lf.Package {
		versions[NormalizePyPI(p.Name)] = p.Version
	}
	parents := map[string][]string{}
	for _, p := range lf.Package {
		from := deps.Key(deps.PyPI, NormalizePyPI(p.Name), p.Version)
		for dn := range p.Dependencies {
			n := NormalizePyPI(dn)
			if v, ok := versions[n]; ok {
				child := deps.Key(deps.PyPI, n, v)
				parents[child] = append(parents[child], from)
			}
		}
	}
	direct := pyprojectDirect(f.ReadSibling("pyproject.toml"))
	var out []deps.Package
	for _, p := range lf.Package {
		n := NormalizePyPI(p.Name)
		dev := p.Category == "dev"
		if len(p.Groups) > 0 {
			dev = true
			for _, g := range p.Groups {
				if g == "main" {
					dev = false
				}
			}
		}
		pk := deps.Package{Ecosystem: deps.PyPI, Name: n, Version: p.Version, Dev: dev, Parents: parents[deps.Key(deps.PyPI, n, p.Version)]}
		if direct != nil {
			pk.Direct = direct[n]
		}
		out = append(out, pk)
	}
	if direct == nil {
		markRoots(out)
	}
	return out, nil
}

func pyprojectDirect(b []byte) map[string]bool {
	if b == nil {
		return nil
	}
	var pp struct {
		Project struct {
			Dependencies []string `toml:"dependencies"`
		} `toml:"project"`
		Tool struct {
			Poetry struct {
				Dependencies    map[string]any            `toml:"dependencies"`
				DevDependencies map[string]any            `toml:"dev-dependencies"`
				Group           map[string]map[string]any `toml:"group"`
			} `toml:"poetry"`
		} `toml:"tool"`
	}
	if _, err := toml.Decode(string(b), &pp); err != nil {
		return nil
	}
	out := map[string]bool{}
	for n := range pp.Tool.Poetry.Dependencies {
		out[NormalizePyPI(n)] = true
	}
	for n := range pp.Tool.Poetry.DevDependencies {
		out[NormalizePyPI(n)] = true
	}
	for _, g := range pp.Tool.Poetry.Group {
		if d, ok := g["dependencies"].(map[string]any); ok {
			for n := range d {
				out[NormalizePyPI(n)] = true
			}
		}
	}
	for _, req := range pp.Project.Dependencies {
		n := req
		if i := strings.IndexAny(n, " <>=!~;[("); i >= 0 {
			n = n[:i]
		}
		out[NormalizePyPI(n)] = true
	}
	delete(out, "python")
	return out
}
