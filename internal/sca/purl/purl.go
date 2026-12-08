// Package purl builds and parses Package URLs
// (https://github.com/package-url/purl-spec), e.g. pkg:npm/%40babel/core@7.0.0.
package purl

import (
	"errors"
	"fmt"
	"net/url"
	"sort"
	"strings"
)

// PURL is a parsed package URL.
type PURL struct {
	Type       string
	Namespace  string
	Name       string
	Version    string
	Qualifiers map[string]string
	Subpath    string
}

// String renders the canonical form.
func (p PURL) String() string {
	var b strings.Builder
	b.WriteString("pkg:")
	b.WriteString(strings.ToLower(p.Type))
	b.WriteString("/")
	if p.Namespace != "" {
		segs := strings.Split(p.Namespace, "/")
		for i, s := range segs {
			segs[i] = escape(s)
		}
		b.WriteString(strings.Join(segs, "/"))
		b.WriteString("/")
	}
	b.WriteString(escape(p.Name))
	if p.Version != "" {
		b.WriteString("@")
		b.WriteString(escape(p.Version))
	}
	if len(p.Qualifiers) > 0 {
		keys := make([]string, 0, len(p.Qualifiers))
		for k, v := range p.Qualifiers {
			if v != "" {
				keys = append(keys, strings.ToLower(k))
			}
		}
		sort.Strings(keys)
		parts := make([]string, len(keys))
		for i, k := range keys {
			parts[i] = k + "=" + escape(p.Qualifiers[k])
		}
		if len(parts) > 0 {
			b.WriteString("?" + strings.Join(parts, "&"))
		}
	}
	if p.Subpath != "" {
		b.WriteString("#" + strings.Trim(p.Subpath, "/"))
	}
	return b.String()
}

// escape percent-encodes everything but unreserved characters (":" is kept
// readable as the spec allows).
func escape(s string) string {
	return strings.ReplaceAll(strings.ReplaceAll(url.PathEscape(s), "%3A", ":"), "@", "%40")
}

// Parse reads a package URL.
func Parse(s string) (PURL, error) {
	rest, ok := strings.CutPrefix(s, "pkg:")
	if !ok {
		return PURL{}, errors.New("purl: missing pkg: scheme")
	}
	rest = strings.TrimLeft(rest, "/")
	var p PURL
	if i := strings.LastIndex(rest, "#"); i >= 0 {
		p.Subpath = strings.Trim(rest[i+1:], "/")
		rest = rest[:i]
	}
	if i := strings.LastIndex(rest, "?"); i >= 0 {
		p.Qualifiers = map[string]string{}
		for _, kv := range strings.Split(rest[i+1:], "&") {
			k, v, _ := strings.Cut(kv, "=")
			uv, err := url.PathUnescape(v)
			if err != nil {
				return PURL{}, fmt.Errorf("purl: qualifier %q: %w", k, err)
			}
			p.Qualifiers[strings.ToLower(k)] = uv
		}
		rest = rest[:i]
	}
	if i := strings.LastIndex(rest, "@"); i >= 0 && i > strings.LastIndex(rest, "/") {
		v, err := url.PathUnescape(rest[i+1:])
		if err != nil {
			return PURL{}, fmt.Errorf("purl: version: %w", err)
		}
		p.Version = v
		rest = rest[:i]
	}
	typ, path, ok := strings.Cut(rest, "/")
	if !ok || typ == "" || path == "" {
		return PURL{}, errors.New("purl: need type and name")
	}
	p.Type = strings.ToLower(typ)
	segs := strings.Split(strings.Trim(path, "/"), "/")
	for i, seg := range segs {
		u, err := url.PathUnescape(seg)
		if err != nil {
			return PURL{}, fmt.Errorf("purl: %w", err)
		}
		segs[i] = u
	}
	p.Name = segs[len(segs)-1]
	p.Namespace = strings.Join(segs[:len(segs)-1], "/")
	if p.Name == "" {
		return PURL{}, errors.New("purl: empty name")
	}
	return p, nil
}

// typeFor maps OSV/Cerberus ecosystems to purl types.
var typeFor = map[string]string{
	"Go": "golang", "npm": "npm", "PyPI": "pypi", "Maven": "maven", "crates.io": "cargo",
	"NuGet": "nuget", "RubyGems": "gem", "Packagist": "composer",
}

// For builds the purl of a package in an OSV ecosystem.
func For(ecosystem, name, version string) PURL {
	base, release, _ := strings.Cut(ecosystem, ":")
	switch base {
	case "Debian", "Ubuntu", "Alpine":
		p := PURL{Type: "deb", Namespace: strings.ToLower(base), Name: name, Version: version}
		if base == "Alpine" {
			p.Type = "apk"
		}
		if release != "" {
			p.Qualifiers = map[string]string{"distro": strings.ToLower(base) + "-" + strings.TrimPrefix(release, "v")}
		}
		return p
	}
	p := PURL{Type: typeFor[ecosystem], Version: version}
	if p.Type == "" {
		p.Type = strings.ToLower(ecosystem)
	}
	switch p.Type {
	case "maven":
		if g, a, ok := strings.Cut(name, ":"); ok {
			p.Namespace, p.Name = g, a
			return p
		}
	case "npm", "golang", "composer":
		if i := strings.LastIndex(name, "/"); i >= 0 {
			p.Namespace, p.Name = name[:i], name[i+1:]
			return p
		}
	}
	p.Name = name
	return p
}
