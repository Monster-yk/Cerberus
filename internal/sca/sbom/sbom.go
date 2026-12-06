// Package sbom writes CycloneDX 1.5 JSON software bills of materials and
// diffs dependency sets between two scans.
package sbom

import (
	"encoding/json"
	"io"
	"sort"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/Monster-yk/cerberus/internal/sca/deps"
	"github.com/Monster-yk/cerberus/internal/sca/purl"
	"github.com/Monster-yk/cerberus/internal/sca/version"
)

// BOM is a CycloneDX document (the subset Cerberus produces).
type BOM struct {
	BOMFormat       string          `json:"bomFormat"`
	SpecVersion     string          `json:"specVersion"`
	SerialNumber    string          `json:"serialNumber"`
	Version         int             `json:"version"`
	Metadata        Metadata        `json:"metadata"`
	Components      []Component     `json:"components"`
	Dependencies    []Dependency    `json:"dependencies"`
	Vulnerabilities []Vulnerability `json:"vulnerabilities,omitempty"`
}

// Metadata describes the BOM itself.
type Metadata struct {
	Timestamp string    `json:"timestamp"`
	Tools     Tools     `json:"tools"`
	Component Component `json:"component"`
}

// Tools lists the generator.
type Tools struct {
	Components []Component `json:"components"`
}

// Component is a library or the application.
type Component struct {
	Type     string    `json:"type"`
	BOMRef   string    `json:"bom-ref,omitempty"`
	Group    string    `json:"group,omitempty"`
	Name     string    `json:"name"`
	Version  string    `json:"version,omitempty"`
	PURL     string    `json:"purl,omitempty"`
	Scope    string    `json:"scope,omitempty"`
	Licenses []License `json:"licenses,omitempty"`
}

// License is either an SPDX id or a free-text name / expression.
type License struct {
	License    *LicenseID `json:"license,omitempty"`
	Expression string     `json:"expression,omitempty"`
}

// LicenseID is one licence.
type LicenseID struct {
	ID   string `json:"id,omitempty"`
	Name string `json:"name,omitempty"`
}

// Dependency is one node of the dependency graph.
type Dependency struct {
	Ref       string   `json:"ref"`
	DependsOn []string `json:"dependsOn"`
}

// Vulnerability is a known issue affecting components.
type Vulnerability struct {
	ID      string    `json:"id"`
	Source  VulnSrc   `json:"source"`
	Ratings []Rating  `json:"ratings,omitempty"`
	Affects []Affects `json:"affects"`
}

// VulnSrc names the advisory database.
type VulnSrc struct {
	Name string `json:"name"`
	URL  string `json:"url"`
}

// Rating is a severity rating.
type Rating struct {
	Score    float64 `json:"score,omitempty"`
	Severity string  `json:"severity"`
	Method   string  `json:"method,omitempty"`
	Vector   string  `json:"vector,omitempty"`
}

// Affects references a component.
type Affects struct {
	Ref string `json:"ref"`
}

// VulnRef is the minimal vulnerability info the BOM records.
type VulnRef struct {
	ID       string
	PURL     string
	Severity string
	Score    float64
	Vector   string
}

// Options describe the subject of the BOM.
type Options struct {
	Name, Version string // the scanned application (repo, commit)
	Tool          string
	ToolVersion   string
	Now           time.Time
}

// Build makes a CycloneDX 1.5 document from a dependency graph.
func Build(g *deps.Graph, vulns []VulnRef, o Options) BOM {
	if o.Now.IsZero() {
		o.Now = time.Now().UTC()
	}
	rootRef := "app:" + o.Name
	b := BOM{
		BOMFormat: "CycloneDX", SpecVersion: "1.5", Version: 1,
		SerialNumber: "urn:uuid:" + uuid.NewString(),
		Metadata: Metadata{
			Timestamp: o.Now.Format(time.RFC3339),
			Tools:     Tools{Components: []Component{{Type: "application", Name: o.Tool, Version: o.ToolVersion}}},
			Component: Component{Type: "application", BOMRef: rootRef, Name: o.Name, Version: o.Version},
		},
		Components:   []Component{},
		Dependencies: []Dependency{},
	}
	var direct []string
	for _, p := range g.Sorted() {
		c := Component{Type: "library", BOMRef: p.PURL, Name: p.Name, Version: p.Version, PURL: p.PURL, Scope: "required"}
		if pp, err := purl.Parse(p.PURL); err == nil {
			c.Group, c.Name = pp.Namespace, pp.Name
		}
		if p.Dev {
			c.Scope = "optional"
		}
		if p.License != "" {
			if strings.ContainsAny(p.License, " ()") {
				c.Licenses = []License{{Expression: p.License}}
			} else {
				c.Licenses = []License{{License: &LicenseID{ID: p.License}}}
			}
		}
		b.Components = append(b.Components, c)
		dep := Dependency{Ref: p.PURL, DependsOn: []string{}}
		for _, ck := range g.Children[p.Key()] {
			if cp := g.Pkgs[ck]; cp != nil {
				dep.DependsOn = append(dep.DependsOn, cp.PURL)
			}
		}
		sort.Strings(dep.DependsOn)
		b.Dependencies = append(b.Dependencies, dep)
		if p.Direct {
			direct = append(direct, p.PURL)
		}
	}
	b.Dependencies = append([]Dependency{{Ref: rootRef, DependsOn: append([]string{}, direct...)}}, b.Dependencies...)
	for _, v := range vulns {
		vv := Vulnerability{ID: v.ID, Source: VulnSrc{Name: "OSV", URL: "https://osv.dev/vulnerability/" + v.ID}, Affects: []Affects{{Ref: v.PURL}}}
		r := Rating{Severity: v.Severity}
		if v.Vector != "" {
			r.Score, r.Method, r.Vector = v.Score, "CVSSv31", v.Vector
			if strings.HasPrefix(v.Vector, "CVSS:3.0") {
				r.Method = "CVSSv3"
			}
		}
		vv.Ratings = []Rating{r}
		b.Vulnerabilities = append(b.Vulnerabilities, vv)
	}
	return b
}

// Write encodes the BOM as indented JSON.
func Write(w io.Writer, b BOM) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(b)
}

// Change is one dependency difference.
type Change struct {
	Ecosystem, Name string
	From, To        string // From "" = added, To "" = removed
	Direct          bool
}

// Kind is "added", "removed", "upgraded" or "downgraded".
func (c Change) Kind(eco string) string {
	switch {
	case c.From == "":
		return "added"
	case c.To == "":
		return "removed"
	case version.Compare(eco, c.To, c.From) > 0:
		return "upgraded"
	default:
		return "downgraded"
	}
}

// Diff compares dependency sets by (ecosystem, name). A package present in
// several versions is compared by its highest version.
func Diff(base, head []deps.Package) []Change {
	type entry struct {
		ver    string
		direct bool
	}
	index := func(ps []deps.Package) map[[2]string]entry {
		m := map[[2]string]entry{}
		for _, p := range ps {
			k := [2]string{p.Ecosystem, p.Name}
			e, ok := m[k]
			if !ok || version.Compare(p.Ecosystem, p.Version, e.ver) > 0 {
				e.ver = p.Version
			}
			e.direct = e.direct || p.Direct
			m[k] = e
		}
		return m
	}
	b, h := index(base), index(head)
	var out []Change
	for k, he := range h {
		be, ok := b[k]
		switch {
		case !ok:
			out = append(out, Change{Ecosystem: k[0], Name: k[1], To: he.ver, Direct: he.direct})
		case be.ver != he.ver:
			out = append(out, Change{Ecosystem: k[0], Name: k[1], From: be.ver, To: he.ver, Direct: he.direct})
		}
	}
	for k, be := range b {
		if _, ok := h[k]; !ok {
			out = append(out, Change{Ecosystem: k[0], Name: k[1], From: be.ver, Direct: be.direct})
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Direct != out[j].Direct {
			return out[i].Direct
		}
		return out[i].Ecosystem+out[i].Name < out[j].Ecosystem+out[j].Name
	})
	return out
}
