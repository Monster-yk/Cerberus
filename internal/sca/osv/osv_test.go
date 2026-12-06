package osv

import "testing"

func rng(typ string, evs ...Event) Affected {
	return Affected{Package: Package{Ecosystem: "npm", Name: "x"}, Ranges: []Range{{Type: typ, Events: evs}}}
}

func TestRangeMatching(t *testing.T) {
	intro := func(v string) Event { return Event{Introduced: v} }
	fixed := func(v string) Event { return Event{Fixed: v} }
	last := func(v string) Event { return Event{LastAffected: v} }
	cases := []struct {
		name string
		a    Affected
		v    string
		want bool
	}{
		{"before intro", rng("SEMVER", intro("1.0.0"), fixed("1.2.0")), "0.9.0", false},
		{"at intro", rng("SEMVER", intro("1.0.0"), fixed("1.2.0")), "1.0.0", true},
		{"inside", rng("SEMVER", intro("1.0.0"), fixed("1.2.0")), "1.1.9", true},
		{"at fixed", rng("SEMVER", intro("1.0.0"), fixed("1.2.0")), "1.2.0", false},
		{"after fixed", rng("SEMVER", intro("1.0.0"), fixed("1.2.0")), "1.10.0", false},
		{"zero intro", rng("SEMVER", intro("0"), fixed("4.17.21")), "4.17.20", true},
		{"zero intro fixed", rng("SEMVER", intro("0"), fixed("4.17.21")), "4.17.21", false},
		{"prerelease before fix", rng("SEMVER", intro("0"), fixed("2.0.0")), "2.0.0-rc.1", true},
		{"last_affected incl", rng("SEMVER", intro("1.0.0"), last("1.5.0")), "1.5.0", true},
		{"last_affected after", rng("SEMVER", intro("1.0.0"), last("1.5.0")), "1.5.1", false},
		{"no fix yet", rng("SEMVER", intro("2.0.0")), "9.9.9", true},
		{"two ranges low", rng("SEMVER", intro("1.0.0"), fixed("1.1.0"), intro("2.0.0"), fixed("2.0.5")), "1.0.5", true},
		{"two ranges gap", rng("SEMVER", intro("1.0.0"), fixed("1.1.0"), intro("2.0.0"), fixed("2.0.5")), "1.5.0", false},
		{"two ranges high", rng("SEMVER", intro("1.0.0"), fixed("1.1.0"), intro("2.0.0"), fixed("2.0.5")), "2.0.4", true},
		{"unsorted events", rng("SEMVER", fixed("2.0.5"), intro("2.0.0"), fixed("1.1.0"), intro("1.0.0")), "1.0.5", true},
		{"git ignored", rng("GIT", intro("0")), "1.0.0", false},
		{"explicit versions", Affected{Package: Package{Ecosystem: "npm"}, Versions: []string{"1.2.3"}}, "1.2.3", true},
		{"explicit miss", Affected{Package: Package{Ecosystem: "npm"}, Versions: []string{"1.2.3"}}, "1.2.4", false},
		{"pypi ecosystem order", Affected{Package: Package{Ecosystem: "PyPI"}, Ranges: []Range{{Type: "ECOSYSTEM", Events: []Event{intro("0"), fixed("2.0.0")}}}}, "2.0.0rc1", true},
		{"maven ecosystem", Affected{Package: Package{Ecosystem: "Maven"}, Ranges: []Range{{Type: "ECOSYSTEM", Events: []Event{intro("2.0-beta9"), fixed("2.15.0")}}}}, "2.14.1", true},
		{"go v prefix", Affected{Package: Package{Ecosystem: "Go"}, Ranges: []Range{{Type: "SEMVER", Events: []Event{intro("0"), fixed("1.9.1")}}}}, "v1.9.0", true},
		{"debian suffix", Affected{Package: Package{Ecosystem: "Debian:11"}, Ranges: []Range{{Type: "ECOSYSTEM", Events: []Event{intro("0"), fixed("1.2")}}}}, "1.1", true},
	}
	for _, c := range cases {
		if got := c.a.Matches(c.v); got != c.want {
			t.Errorf("%s: Matches(%s) = %v", c.name, c.v, got)
		}
	}
}

func TestVulnHelpers(t *testing.T) {
	v := Vuln{ID: "GHSA-x", Aliases: []string{"CVE-2021-1", "PYSEC-1"}, Affected: []Affected{{
		Package: Package{Ecosystem: "PyPI", Name: "Flask_Cors"},
		Ranges:  []Range{{Type: "ECOSYSTEM", Events: []Event{{Introduced: "0"}, {Fixed: "3.0.9"}}}},
	}}}
	if !v.AffectsVersion("PyPI", "flask-cors", "3.0.8") || v.AffectsVersion("PyPI", "flask-cors", "3.0.9") {
		t.Fatal("PyPI normalised match")
	}
	if cves := v.CVEs(); len(cves) != 1 || cves[0] != "CVE-2021-1" {
		t.Fatal(cves)
	}
	if fv := v.Affected[0].FixedVersions(); len(fv) != 1 || fv[0] != "3.0.9" {
		t.Fatal(fv)
	}
}
