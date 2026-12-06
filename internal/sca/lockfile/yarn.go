package lockfile

import (
	"bufio"
	"bytes"
	"encoding/json"
	"strings"

	"github.com/Monster-yk/cerberus/internal/sca/deps"
)

// yarnLock reads yarn.lock, both classic (v1) and Berry (v2+), with one
// line-based parser: both put the specs on an unindented line ending in
// ":" and the resolved version on an indented "version" line.
type yarnLock struct{}

func (yarnLock) Name() string           { return "yarn.lock" }
func (yarnLock) Match(base string) bool { return base == "yarn.lock" }

type yarnEntry struct {
	specs   []string
	name    string
	version string
	deps    map[string]string // name -> range
}

func unquote(s string) string { return strings.Trim(strings.TrimSpace(s), `"'`) }

// specName extracts the package name from "@scope/pkg@^1.0.0" or "pkg@npm:^1".
func specName(spec string) string {
	spec = unquote(spec)
	at := strings.Index(spec[min(1, len(spec)):], "@")
	if at < 0 {
		return spec
	}
	return spec[:at+1]
}

func (yarnLock) Parse(f File) ([]deps.Package, error) {
	var entries []*yarnEntry
	var cur *yarnEntry
	inDeps := false
	sc := bufio.NewScanner(bytes.NewReader(f.Data))
	sc.Buffer(make([]byte, 64<<10), MaxBytes)
	for sc.Scan() {
		line := sc.Text()
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		indent := len(line) - len(strings.TrimLeft(line, " "))
		switch {
		case indent == 0 && strings.HasSuffix(trimmed, ":"):
			head := strings.TrimSuffix(trimmed, ":")
			if unquote(head) == "__metadata" {
				cur = nil
				continue
			}
			cur = &yarnEntry{deps: map[string]string{}}
			for _, s := range strings.Split(head, ",") {
				s = unquote(s)
				cur.specs = append(cur.specs, s)
			}
			cur.name = specName(cur.specs[0])
			entries = append(entries, cur)
			inDeps = false
		case cur == nil:
			continue
		case indent == 2:
			inDeps = false
			key, val, _ := strings.Cut(trimmed, " ")
			key = strings.TrimSuffix(key, ":")
			switch key {
			case "version":
				cur.version = unquote(val)
			case "dependencies", "optionalDependencies":
				inDeps = true
			}
		case indent >= 4 && inDeps:
			name, rng, ok := strings.Cut(trimmed, " ")
			if ok {
				cur.deps[unquote(strings.TrimSuffix(name, ":"))] = unquote(rng)
			}
		}
	}
	if err := sc.Err(); err != nil {
		return nil, errf("yarn.lock: %w", err)
	}

	// spec ("name@range") -> resolved key
	resolved := map[string]string{}
	for _, e := range entries {
		for _, s := range e.specs {
			resolved[s] = deps.Key(deps.NPM, e.name, e.version)
			// Berry writes "pkg@npm:^1.0.0"; dependency lists say "^1.0.0".
			resolved[strings.Replace(s, "@npm:", "@", 1)] = resolved[s]
		}
	}
	parents := map[string][]string{}
	for _, e := range entries {
		from := deps.Key(deps.NPM, e.name, e.version)
		for n, r := range e.deps {
			if child, ok := resolved[n+"@"+r]; ok {
				parents[child] = append(parents[child], from)
			} else if child, ok := resolved[n+"@npm:"+r]; ok {
				parents[child] = append(parents[child], from)
			}
		}
	}
	direct, haveManifest := packageJSONDirect(f.ReadSibling("package.json"))
	seen := map[string]bool{}
	var out []deps.Package
	for _, e := range entries {
		if e.version == "" || strings.Contains(e.specs[0], "@workspace:") || strings.Contains(e.specs[0], "@link:") {
			continue
		}
		key := deps.Key(deps.NPM, e.name, e.version)
		if seen[key] {
			continue
		}
		seen[key] = true
		p := deps.Package{Ecosystem: deps.NPM, Name: e.name, Version: e.version, Parents: parents[key]}
		if haveManifest {
			for _, s := range e.specs {
				if direct[strings.Replace(s, "@npm:", "@", 1)] {
					p.Direct = true
				}
			}
		}
		out = append(out, p)
	}
	if !haveManifest {
		markRoots(out)
	}
	return out, nil
}

// packageJSONDirect returns the "name@range" specs a package.json asks for.
func packageJSONDirect(b []byte) (map[string]bool, bool) {
	if b == nil {
		return nil, false
	}
	var pj struct {
		Dependencies         map[string]string `json:"dependencies"`
		DevDependencies      map[string]string `json:"devDependencies"`
		OptionalDependencies map[string]string `json:"optionalDependencies"`
	}
	if json.Unmarshal(b, &pj) != nil {
		return nil, false
	}
	out := map[string]bool{}
	for _, m := range []map[string]string{pj.Dependencies, pj.DevDependencies, pj.OptionalDependencies} {
		for n, r := range m {
			out[n+"@"+r] = true
		}
	}
	return out, true
}
