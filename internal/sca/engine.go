// Package sca is software composition analysis: it matches dependencies
// against vulnerability advisories and enriches each match with CVSS, EPSS,
// CISA KEV, the dependency path and the smallest safe upgrade.
package sca

import (
	"context"
	"fmt"
	"sort"
	"strings"

	"github.com/Monster-yk/cerberus/internal/reach"
	"github.com/Monster-yk/cerberus/internal/sca/cvss"
	"github.com/Monster-yk/cerberus/internal/sca/deps"
	"github.com/Monster-yk/cerberus/internal/sca/osv"
	"github.com/Monster-yk/cerberus/internal/sca/version"
	"github.com/Monster-yk/cerberus/internal/store"
)

// Source finds advisories affecting package versions: the OSV API
// (osv.Client) or the local mirror (store.Store.LookupVulns).
type Source interface {
	Lookup(ctx context.Context, qs []osv.Query) ([][]osv.Vuln, error)
}

// SourceFunc adapts a function to Source.
type SourceFunc func(ctx context.Context, qs []osv.Query) ([][]osv.Vuln, error)

// Lookup implements Source.
func (f SourceFunc) Lookup(ctx context.Context, qs []osv.Query) ([][]osv.Vuln, error) {
	return f(ctx, qs)
}

// Exploits provides EPSS and KEV data (optional).
type Exploits interface {
	GetExploitation(ctx context.Context, cves []string) (store.Exploitation, error)
}

// Match is one vulnerable package, fully enriched.
type Match struct {
	Package    *deps.Package
	Vuln       osv.Vuln
	Via        []string // direct dependency -> ... -> this package
	FixVersion string   // smallest version with no known advisories ("" = none known)
	Fixed      []string // every fixed version listed by the advisory
	Severity   string   // critical/high/medium/low
	CVSS       float64
	Vector     string
	EPSS       float64 // probability of exploitation in the next 30 days
	EPSSPct    float64
	KEV        bool // in CISA's Known Exploited Vulnerabilities catalogue
	Ransomware bool
	CWEs       []string
	Suppressed *Statement   // non-nil when a VEX statement covers it
	Reach      reach.Result // filled by the scanner when source is available
}

// Engine runs matching and enrichment.
type Engine struct {
	Source   Source
	Exploits Exploits    // nil = no EPSS/KEV
	Policy   Policy      // licence and typosquat policy
	VEX      []Statement // suppressions
}

// Result is everything SCA found.
type Result struct {
	Graph      *deps.Graph
	Matches    []Match
	Licenses   []LicenseIssue
	Typosquats []Suspect
}

// Analyze matches packages and enriches the results.
func (e *Engine) Analyze(ctx context.Context, pkgs []deps.Package) (Result, error) {
	g := deps.NewGraph(pkgs)
	sorted := g.Sorted()
	qs := make([]osv.Query, len(sorted))
	for i, p := range sorted {
		qs[i] = osv.Query{Ecosystem: p.Ecosystem, Name: p.Name, Version: p.Version}
	}
	res := Result{Graph: g}
	var hits [][]osv.Vuln
	if len(qs) > 0 {
		var err error
		if hits, err = e.Source.Lookup(ctx, qs); err != nil {
			return res, fmt.Errorf("vulnerability lookup: %w", err)
		}
	}
	for i, p := range sorted {
		for _, v := range hits[i] {
			if v.Withdrawn != nil {
				continue
			}
			m := Match{Package: p, Vuln: v, Via: g.IntroducedVia(p.Key())}
			for _, a := range v.AffectedFor(p.Ecosystem, p.Name) {
				m.Fixed = append(m.Fixed, a.FixedVersions()...)
			}
			m.Severity, m.CVSS, m.Vector = severityOf(v)
			m.CWEs = cwesOf(v)
			m.Suppressed = matchVEX(e.VEX, v, p.Name)
			res.Matches = append(res.Matches, m)
		}
	}
	if err := e.suggestFixes(ctx, res.Matches); err != nil {
		return res, err
	}
	if err := e.enrich(ctx, res.Matches); err != nil {
		return res, err
	}
	sort.SliceStable(res.Matches, func(i, j int) bool {
		a, b := res.Matches[i], res.Matches[j]
		if ra, rb := sevRank(a.Severity), sevRank(b.Severity); ra != rb {
			return ra > rb
		}
		if a.KEV != b.KEV {
			return a.KEV
		}
		return a.Package.Key()+a.Vuln.ID < b.Package.Key()+b.Vuln.ID
	})
	res.Licenses = e.Policy.CheckLicenses(sorted)
	res.Typosquats = e.Policy.CheckTyposquats(sorted)
	return res, nil
}

var sevOrder = map[string]int{"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}

func sevRank(s string) int { return sevOrder[s] }

// severityOf derives severity from CVSS v3, then the GHSA label, then a default.
func severityOf(v osv.Vuln) (sev string, score float64, vector string) {
	if v.IsMalicious() {
		return "critical", 10, ""
	}
	for _, s := range v.Severity {
		if s.Type == "CVSS_V3" {
			if sc, err := cvss.Parse(s.Score); err == nil {
				r := sc.Severity()
				if r == "none" {
					r = "low"
				}
				return r, sc.Base, s.Score
			}
		}
	}
	if label, ok := v.DatabaseSpecific["severity"].(string); ok {
		switch strings.ToLower(label) {
		case "critical":
			return "critical", 0, ""
		case "high":
			return "high", 0, ""
		case "moderate", "medium":
			return "medium", 0, ""
		case "low":
			return "low", 0, ""
		}
	}
	return "medium", 0, ""
}

func cwesOf(v osv.Vuln) []string {
	raw, _ := v.DatabaseSpecific["cwe_ids"].([]any)
	var out []string
	for _, c := range raw {
		if s, ok := c.(string); ok {
			out = append(out, s)
		}
	}
	return out
}

// suggestFixes picks, per vulnerable package, the smallest version above
// the current one that has no known advisories. It starts from the fixed
// versions of the current advisories; when a candidate is itself vulnerable,
// the fixed versions of *its* advisories become new candidates. Each round
// is one batched lookup, and rounds are capped.
func (e *Engine) suggestFixes(ctx context.Context, ms []Match) error {
	type state struct {
		pkg   *deps.Package
		tried map[string]bool
		cands []string
		best  string // highest version tried, used if nothing is clean
		safe  string
	}
	states := map[string]*state{}
	for _, m := range ms {
		k := m.Package.Key()
		st := states[k]
		if st == nil {
			st = &state{pkg: m.Package, tried: map[string]bool{}}
			states[k] = st
		}
		st.cands = append(st.cands, m.Fixed...)
	}
	for round := 0; round < 4; round++ {
		type q struct {
			st  *state
			ver string
		}
		var batch []q
		for _, st := range states {
			if st.safe != "" {
				continue
			}
			var next []string
			for _, v := range st.cands {
				if !st.tried[v] && version.Compare(st.pkg.Ecosystem, v, st.pkg.Version) > 0 {
					st.tried[v] = true
					next = append(next, v)
				}
			}
			st.cands = nil
			for _, v := range next {
				batch = append(batch, q{st, v})
			}
		}
		if len(batch) == 0 {
			break
		}
		qs := make([]osv.Query, len(batch))
		for i, b := range batch {
			qs[i] = osv.Query{Ecosystem: b.st.pkg.Ecosystem, Name: b.st.pkg.Name, Version: b.ver}
		}
		hits, err := e.Source.Lookup(ctx, qs)
		if err != nil {
			return fmt.Errorf("fix lookup: %w", err)
		}
		// Within a package, accept the smallest clean candidate of this round.
		cleanBy := map[*state][]string{}
		for i, b := range batch {
			eco := b.st.pkg.Ecosystem
			if b.st.best == "" || version.Compare(eco, b.ver, b.st.best) > 0 {
				b.st.best = b.ver
			}
			clean := true
			for _, v := range hits[i] {
				if v.Withdrawn != nil {
					continue
				}
				clean = false
				for _, a := range v.AffectedFor(eco, b.st.pkg.Name) {
					b.st.cands = append(b.st.cands, a.FixedVersions()...)
				}
			}
			if clean {
				cleanBy[b.st] = append(cleanBy[b.st], b.ver)
			}
		}
		for st, vs := range cleanBy {
			sort.Slice(vs, func(i, j int) bool { return version.Less(st.pkg.Ecosystem, vs[i], vs[j]) })
			st.safe = vs[0]
		}
	}
	for i := range ms {
		st := states[ms[i].Package.Key()]
		ms[i].FixVersion = st.safe
		if ms[i].FixVersion == "" {
			ms[i].FixVersion = st.best
		}
	}
	return nil
}

// enrich attaches EPSS and KEV data and raises KEV matches to at least high.
func (e *Engine) enrich(ctx context.Context, ms []Match) error {
	if e.Exploits == nil || len(ms) == 0 {
		return nil
	}
	set := map[string]bool{}
	for _, m := range ms {
		for _, c := range m.Vuln.CVEs() {
			set[c] = true
		}
	}
	cves := make([]string, 0, len(set))
	for c := range set {
		cves = append(cves, c)
	}
	ex, err := e.Exploits.GetExploitation(ctx, cves)
	if err != nil {
		return fmt.Errorf("enrichment: %w", err)
	}
	for i := range ms {
		for _, c := range ms[i].Vuln.CVEs() {
			ms[i].EPSS = max(ms[i].EPSS, ex.EPSS[c])
			ms[i].EPSSPct = max(ms[i].EPSSPct, ex.Percentile[c])
			if ex.KEV[c] {
				ms[i].KEV = true
				ms[i].Ransomware = ms[i].Ransomware || ex.Ransomware[c]
			}
		}
		if ms[i].KEV && sevRank(ms[i].Severity) < sevRank("high") {
			ms[i].Severity = "high"
		}
	}
	return nil
}
