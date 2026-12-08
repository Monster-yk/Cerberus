// Package osv models OSV advisories (https://ossf.github.io/osv-schema/),
// decides whether a package version is affected, and talks to the OSV API.
package osv

import (
	"sort"
	"strings"
	"time"

	"github.com/Monster-yk/cerberus/internal/sca/version"
)

// Vuln is an OSV advisory.
type Vuln struct {
	ID               string         `json:"id"`
	Modified         time.Time      `json:"modified"`
	Published        time.Time      `json:"published,omitempty"`
	Withdrawn        *time.Time     `json:"withdrawn,omitempty"`
	Aliases          []string       `json:"aliases,omitempty"`
	Summary          string         `json:"summary,omitempty"`
	Details          string         `json:"details,omitempty"`
	Severity         []Severity     `json:"severity,omitempty"`
	Affected         []Affected     `json:"affected,omitempty"`
	References       []Reference    `json:"references,omitempty"`
	DatabaseSpecific map[string]any `json:"database_specific,omitempty"`
}

// Severity is a scored severity, e.g. {CVSS_V3, "CVSS:3.1/AV:N/..."}.
type Severity struct {
	Type  string `json:"type"`
	Score string `json:"score"`
}

// Reference is a link.
type Reference struct {
	Type string `json:"type"`
	URL  string `json:"url"`
}

// Package identifies the affected package.
type Package struct {
	Ecosystem string `json:"ecosystem"`
	Name      string `json:"name"`
	PURL      string `json:"purl,omitempty"`
}

// Affected is one affected package with its version ranges.
type Affected struct {
	Package           Package        `json:"package"`
	Ranges            []Range        `json:"ranges,omitempty"`
	Versions          []string       `json:"versions,omitempty"`
	EcosystemSpecific map[string]any `json:"ecosystem_specific,omitempty"`
	DatabaseSpecific  map[string]any `json:"database_specific,omitempty"`
}

// Range is a sequence of events in one version scheme.
type Range struct {
	Type   string  `json:"type"` // SEMVER, ECOSYSTEM or GIT
	Events []Event `json:"events"`
}

// Event is one point in a range.
type Event struct {
	Introduced   string `json:"introduced,omitempty"`
	Fixed        string `json:"fixed,omitempty"`
	LastAffected string `json:"last_affected,omitempty"`
	Limit        string `json:"limit,omitempty"`
}

// BaseEcosystem strips a release suffix: "Debian:11" -> "Debian".
func BaseEcosystem(eco string) string {
	if i := strings.IndexByte(eco, ':'); i >= 0 {
		return eco[:i]
	}
	return eco
}

// NormalizeName applies ecosystem name rules (PyPI is case- and
// separator-insensitive).
func NormalizeName(eco, name string) string {
	if BaseEcosystem(eco) == "PyPI" {
		name = strings.ToLower(name)
		r := strings.NewReplacer("_", "-", ".", "-")
		return r.Replace(name)
	}
	return name
}

// Matches reports whether version v of this package is affected.
func (a Affected) Matches(v string) bool {
	eco := BaseEcosystem(a.Package.Ecosystem)
	for _, listed := range a.Versions {
		if version.Compare(eco, listed, v) == 0 {
			return true
		}
	}
	for _, r := range a.Ranges {
		if r.Type == "GIT" {
			continue // commit ranges need the repository history
		}
		cmpEco := eco
		if r.Type == "SEMVER" {
			cmpEco = "semver"
		}
		if r.contains(cmpEco, v) {
			return true
		}
	}
	return false
}

// contains evaluates the OSV event algorithm: walk the events in version
// order; "introduced" switches affected on, "fixed" and "last_affected"
// (exclusive after) switch it off. "0" means "the beginning of time".
func (r Range) contains(eco, v string) bool {
	type point struct {
		ver  string
		kind int // 0 introduced, 1 fixed, 2 last_affected, 3 limit
	}
	var pts []point
	for _, e := range r.Events {
		switch {
		case e.Introduced != "":
			pts = append(pts, point{e.Introduced, 0})
		case e.Fixed != "":
			pts = append(pts, point{e.Fixed, 1})
		case e.LastAffected != "":
			pts = append(pts, point{e.LastAffected, 2})
		case e.Limit != "":
			pts = append(pts, point{e.Limit, 3})
		}
	}
	cmp := func(a, b string) int {
		switch {
		case a == "0" && b == "0":
			return 0
		case a == "0":
			return -1
		case b == "0":
			return 1
		}
		return version.Compare(eco, a, b)
	}
	sort.SliceStable(pts, func(i, j int) bool { return cmp(pts[i].ver, pts[j].ver) < 0 })
	affected := false
	for _, p := range pts {
		c := cmp(v, p.ver)
		switch p.kind {
		case 0:
			if p.ver == "0" || c >= 0 {
				affected = true
			}
		case 1:
			if c >= 0 {
				affected = false
			}
		case 2:
			if c > 0 {
				affected = false
			}
		case 3:
			if c >= 0 {
				return false
			}
		}
	}
	return affected
}

// FixedVersions lists the "fixed" versions of this affected entry.
func (a Affected) FixedVersions() []string {
	var out []string
	for _, r := range a.Ranges {
		for _, e := range r.Events {
			if e.Fixed != "" {
				out = append(out, e.Fixed)
			}
		}
	}
	return out
}

// AffectedFor returns the entries of v that cover (ecosystem, name).
func (v Vuln) AffectedFor(eco, name string) []Affected {
	var out []Affected
	n := NormalizeName(eco, name)
	base := BaseEcosystem(eco)
	for _, a := range v.Affected {
		ae := a.Package.Ecosystem
		// "Debian:12" matches advisories for Debian:12 and release-less
		// "Debian" ones, but not Debian:11.
		if BaseEcosystem(ae) != base || (eco != base && ae != base && ae != eco) {
			continue
		}
		if NormalizeName(eco, a.Package.Name) == n {
			out = append(out, a)
		}
	}
	return out
}

// AffectsVersion reports whether v affects (ecosystem, name, version).
func (v Vuln) AffectsVersion(eco, name, ver string) bool {
	if v.Withdrawn != nil {
		return false
	}
	for _, a := range v.AffectedFor(eco, name) {
		if a.Matches(ver) {
			return true
		}
	}
	return false
}

// CVEs returns the CVE IDs among the ID and aliases.
func (v Vuln) CVEs() []string {
	var out []string
	for _, id := range append([]string{v.ID}, v.Aliases...) {
		if strings.HasPrefix(id, "CVE-") {
			out = append(out, id)
		}
	}
	return out
}

// IsMalicious reports an OSV malicious-package advisory.
func (v Vuln) IsMalicious() bool { return strings.HasPrefix(v.ID, "MAL-") }
