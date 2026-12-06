package sca

import (
	"bufio"
	_ "embed"
	"slices"
	"strings"

	"github.com/Monster-yk/cerberus/internal/sca/deps"
)

//go:embed data/popular-npm.txt
var popularNPM string

//go:embed data/popular-pypi.txt
var popularPyPI string

// Policy configures licence and typosquat checks (".cerberus.yml" deps section).
type Policy struct {
	// DenyLicenses are SPDX ID prefixes that produce a finding; nil means
	// DefaultDenyLicenses. Use an empty, non-nil slice to disable.
	DenyLicenses []string `yaml:"deny_licenses"`
	// IncludeDev also checks dev-only dependencies.
	IncludeDev bool `yaml:"include_dev"`
	// NoTyposquat turns the name-similarity check off.
	NoTyposquat bool `yaml:"no_typosquat"`
}

// DefaultDenyLicenses are strong copyleft licences that most companies
// review before shipping (weak copyleft such as LGPL/MPL is allowed).
var DefaultDenyLicenses = []string{"AGPL", "GPL", "SSPL", "EUPL", "OSL", "CPAL"}

// LicenseIssue is a dependency whose licence violates the policy.
type LicenseIssue struct {
	Package *deps.Package
	SPDX    string
	Rule    string // the deny entry that matched
}

// spdxAliases maps common free-text licence names to SPDX IDs.
var spdxAliases = map[string]string{
	"mit license": "MIT", "the mit license": "MIT", "mit": "MIT",
	"apache 2.0": "Apache-2.0", "apache-2": "Apache-2.0", "apache license 2.0": "Apache-2.0",
	"apache license, version 2.0": "Apache-2.0", "the apache software license, version 2.0": "Apache-2.0", "asl 2.0": "Apache-2.0",
	"bsd": "BSD-3-Clause", "new bsd": "BSD-3-Clause", "bsd license": "BSD-3-Clause", "simplified bsd": "BSD-2-Clause",
	"isc license": "ISC", "gplv2": "GPL-2.0-only", "gplv3": "GPL-3.0-only", "gpl-2.0": "GPL-2.0-only", "gpl-3.0": "GPL-3.0-only",
	"gnu general public license v3 (gplv3)": "GPL-3.0-only", "agplv3": "AGPL-3.0-only", "agpl-3.0": "AGPL-3.0-only",
	"lgplv3": "LGPL-3.0-only", "lgpl-2.1": "LGPL-2.1-only", "mpl 2.0": "MPL-2.0", "mozilla public license 2.0": "MPL-2.0",
	"unlicense": "Unlicense", "cc0": "CC0-1.0", "public domain": "Unlicense",
}

// NormalizeLicense maps a licence string to an SPDX ID when it can.
func NormalizeLicense(s string) string {
	s = strings.TrimSpace(strings.Trim(s, "()"))
	if id, ok := spdxAliases[strings.ToLower(s)]; ok {
		return id
	}
	return s
}

// CheckLicenses returns dependencies whose licence matches a deny entry.
// An SPDX expression ("MIT OR GPL-3.0") is acceptable if any OR branch is.
func (p Policy) CheckLicenses(pkgs []*deps.Package) []LicenseIssue {
	deny := p.DenyLicenses
	if deny == nil {
		deny = DefaultDenyLicenses
	}
	var out []LicenseIssue
	for _, pk := range pkgs {
		if pk.License == "" || (pk.Dev && !p.IncludeDev) {
			continue
		}
		spdx := NormalizeLicense(pk.License)
		rule, bad := "", true
		for _, branch := range strings.Split(spdx, " OR ") {
			r := deniedBy(NormalizeLicense(branch), deny)
			if r == "" {
				bad = false
				break
			}
			rule = r
		}
		if bad {
			out = append(out, LicenseIssue{Package: pk, SPDX: spdx, Rule: rule})
		}
	}
	return out
}

func deniedBy(spdx string, deny []string) string {
	u := strings.ToUpper(spdx)
	for _, d := range deny {
		du := strings.ToUpper(d)
		// "GPL" must not match "LGPL": require a prefix match.
		if strings.HasPrefix(u, du) {
			return d
		}
	}
	return ""
}

// Suspect is a package whose name is suspiciously close to a popular one.
type Suspect struct {
	Package   *deps.Package
	LooksLike string
}

// popular lists well-known names per ecosystem, in file order (most
// popular first), so the first lookalike found is deterministic.
var popular = map[string][]string{
	deps.NPM:  lines(popularNPM),
	deps.PyPI: lines(popularPyPI),
}

func lines(s string) []string {
	var out []string
	sc := bufio.NewScanner(strings.NewReader(s))
	for sc.Scan() {
		if l := strings.TrimSpace(sc.Text()); l != "" {
			out = append(out, l)
		}
	}
	return out
}

// CheckTyposquats flags names one edit (insert, delete, substitute or swap
// adjacent characters) away from a popular package in the same ecosystem.
func (p Policy) CheckTyposquats(pkgs []*deps.Package) []Suspect {
	if p.NoTyposquat {
		return nil
	}
	var out []Suspect
	for _, pk := range pkgs {
		pop := popular[pk.Ecosystem]
		if pop == nil || slices.Contains(pop, pk.Name) || len(pk.Name) < 4 {
			continue
		}
		for _, name := range pop {
			if len(name) >= 4 && damerau(pk.Name, name) == 1 {
				out = append(out, Suspect{Package: pk, LooksLike: name})
				break
			}
		}
	}
	return out
}

// damerau is the optimal-string-alignment edit distance, capped at 2.
func damerau(a, b string) int {
	if d := len(a) - len(b); d > 1 || d < -1 {
		return 2
	}
	ra, rb := []rune(a), []rune(b)
	prev2 := make([]int, len(rb)+1)
	prev := make([]int, len(rb)+1)
	cur := make([]int, len(rb)+1)
	for j := range prev {
		prev[j] = j
	}
	for i := 1; i <= len(ra); i++ {
		cur[0] = i
		for j := 1; j <= len(rb); j++ {
			cost := 1
			if ra[i-1] == rb[j-1] {
				cost = 0
			}
			cur[j] = min(prev[j]+1, cur[j-1]+1, prev[j-1]+cost)
			if i > 1 && j > 1 && ra[i-1] == rb[j-2] && ra[i-2] == rb[j-1] {
				cur[j] = min(cur[j], prev2[j-2]+1)
			}
		}
		prev2, prev, cur = prev, cur, prev2
	}
	return min(prev[len(rb)], 2)
}
