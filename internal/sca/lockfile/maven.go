package lockfile

import (
	"encoding/xml"
	"regexp"
	"strings"

	"github.com/Monster-yk/cerberus/internal/sca/deps"
)

// pom reads direct dependencies from pom.xml, resolving ${properties} and
// versions inherited from <dependencyManagement>. Transitive resolution needs
// the remote repository and is out of scope (see docs/lockfiles.md).
type pom struct{}

func (pom) Name() string           { return "pom.xml" }
func (pom) Match(base string) bool { return base == "pom.xml" }

type pomDep struct {
	GroupID    string `xml:"groupId"`
	ArtifactID string `xml:"artifactId"`
	Version    string `xml:"version"`
	Scope      string `xml:"scope"`
}

type pomProject struct {
	GroupID string `xml:"groupId"`
	Version string `xml:"version"`
	Parent  struct {
		GroupID string `xml:"groupId"`
		Version string `xml:"version"`
	} `xml:"parent"`
	Properties struct {
		Items []struct {
			XMLName xml.Name
			Value   string `xml:",chardata"`
		} `xml:",any"`
	} `xml:"properties"`
	DependencyManagement struct {
		Dependencies []pomDep `xml:"dependencies>dependency"`
	} `xml:"dependencyManagement"`
	Dependencies []pomDep `xml:"dependencies>dependency"`
	Licenses     []struct {
		Name string `xml:"name"`
	} `xml:"licenses>license"`
}

var propRe = regexp.MustCompile(`\$\{([^}]+)\}`)

func (pom) Parse(f File) ([]deps.Package, error) {
	var p pomProject
	if err := xml.Unmarshal(f.Data, &p); err != nil {
		return nil, errf("pom.xml: %w", err)
	}
	props := map[string]string{
		"project.version": p.Version, "project.groupId": p.GroupID,
		"project.parent.version": p.Parent.Version, "project.parent.groupId": p.Parent.GroupID,
		"version": p.Version, "pom.version": p.Version,
	}
	if props["project.version"] == "" {
		props["project.version"] = p.Parent.Version
	}
	if props["project.groupId"] == "" {
		props["project.groupId"] = p.Parent.GroupID
	}
	for _, it := range p.Properties.Items {
		props[it.XMLName.Local] = strings.TrimSpace(it.Value)
	}
	expand := func(s string) string {
		for range 5 { // properties may reference properties
			n := propRe.ReplaceAllStringFunc(s, func(m string) string {
				if v, ok := props[m[2:len(m)-1]]; ok {
					return v
				}
				return m
			})
			if n == s {
				break
			}
			s = n
		}
		return strings.TrimSpace(s)
	}
	managed := map[string]string{}
	for _, d := range p.DependencyManagement.Dependencies {
		managed[expand(d.GroupID)+":"+expand(d.ArtifactID)] = expand(d.Version)
	}
	var out []deps.Package
	for _, d := range p.Dependencies {
		name := expand(d.GroupID) + ":" + expand(d.ArtifactID)
		ver := expand(d.Version)
		if ver == "" {
			ver = managed[name]
		}
		ver = strings.Trim(ver, "[]") // a pinned range "[1.2.3]"
		if ver == "" || strings.ContainsAny(ver, "${,()") {
			continue // unresolved: cannot match
		}
		out = append(out, deps.Package{
			Ecosystem: deps.Maven, Name: name, Version: ver, Direct: true,
			Dev: d.Scope == "test" || d.Scope == "provided",
		})
	}
	return out, nil
}
