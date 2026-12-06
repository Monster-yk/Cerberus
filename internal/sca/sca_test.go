package sca

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/Monster-yk/cerberus/internal/artifacts"
	"github.com/Monster-yk/cerberus/internal/finding"
	"github.com/Monster-yk/cerberus/internal/sca/deps"
	"github.com/Monster-yk/cerberus/internal/sca/osv"
	"github.com/Monster-yk/cerberus/internal/scanner"
	"github.com/Monster-yk/cerberus/internal/store"
)

func ev(intro, fixed string) []osv.Event {
	return []osv.Event{{Introduced: intro}, {Fixed: fixed}}
}

func adv(id, eco, name string, cve string, sevVector string, events ...[]osv.Event) osv.Vuln {
	v := osv.Vuln{ID: id, Summary: "Bad thing in " + name}
	if cve != "" {
		v.Aliases = []string{cve}
	}
	if sevVector != "" {
		v.Severity = []osv.Severity{{Type: "CVSS_V3", Score: sevVector}}
	}
	a := osv.Affected{Package: osv.Package{Ecosystem: eco, Name: name}}
	for _, e := range events {
		a.Ranges = append(a.Ranges, osv.Range{Type: "ECOSYSTEM", Events: e})
	}
	v.Affected = []osv.Affected{a}
	return v
}

// memSource answers lookups from a fixed advisory list, like the OSV mirror.
type memSource struct{ vulns []osv.Vuln }

func (m memSource) Lookup(_ context.Context, qs []osv.Query) ([][]osv.Vuln, error) {
	out := make([][]osv.Vuln, len(qs))
	for i, q := range qs {
		for _, v := range m.vulns {
			if v.AffectsVersion(q.Ecosystem, q.Name, q.Version) {
				out[i] = append(out[i], v)
			}
		}
	}
	return out, nil
}

type fakeExploits struct{}

func (fakeExploits) GetExploitation(_ context.Context, cves []string) (store.Exploitation, error) {
	ex := store.Exploitation{EPSS: map[string]float64{}, Percentile: map[string]float64{}, KEV: map[string]bool{}, Ransomware: map[string]bool{}}
	for _, c := range cves {
		if c == "CVE-2021-44228" {
			ex.EPSS[c], ex.Percentile[c], ex.KEV[c] = 0.97, 0.999, true
		}
	}
	return ex, nil
}

var advisories = memSource{vulns: []osv.Vuln{
	// qs: fixed in 6.7.3, but 6.7.3 has another issue fixed in 6.11.0.
	adv("GHSA-qs-1", "npm", "qs", "CVE-2022-24999", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H", ev("6.7.0", "6.7.3"), ev("6.10.0", "6.10.3")),
	adv("GHSA-qs-2", "npm", "qs", "", "", ev("6.7.3", "6.11.0")),
	adv("GHSA-lodash", "npm", "lodash", "CVE-2020-8203", "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:H/A:H", ev("0", "4.17.21")),
	adv("GHSA-log4j", "Maven", "org.apache.logging.log4j:log4j-core", "CVE-2021-44228", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", ev("2.0-beta9", "2.15.0")),
	adv("GHSA-low", "npm", "debug", "CVE-2017-1", "", ev("0", "2.6.9")),
	{ID: "MAL-2024-1", Affected: []osv.Affected{{Package: osv.Package{Ecosystem: "PyPI", Name: "reqeusts"}, Ranges: []osv.Range{{Type: "ECOSYSTEM", Events: []osv.Event{{Introduced: "0"}}}}}}},
}}

func pkgs() []deps.Package {
	k := func(n, v string) string { return deps.Key(deps.NPM, n, v) }
	return []deps.Package{
		{Ecosystem: deps.NPM, Name: "express", Version: "4.17.1", Direct: true, License: "MIT"},
		{Ecosystem: deps.NPM, Name: "body-parser", Version: "1.19.0", Parents: []string{k("express", "4.17.1")}},
		{Ecosystem: deps.NPM, Name: "qs", Version: "6.7.0", Parents: []string{k("body-parser", "1.19.0")}},
		{Ecosystem: deps.NPM, Name: "lodash", Version: "4.17.20", Direct: true, License: "GPL-3.0-only"},
		{Ecosystem: deps.NPM, Name: "debug", Version: "2.6.9", Direct: true},
		{Ecosystem: deps.Maven, Name: "org.apache.logging.log4j:log4j-core", Version: "2.14.1", Direct: true},
		{Ecosystem: deps.PyPI, Name: "reqeusts", Version: "1.0.0", Direct: true},
		{Ecosystem: deps.NPM, Name: "lodahs", Version: "1.0.0", Direct: true, License: "MIT OR GPL-3.0"},
	}
}

func TestAnalyze(t *testing.T) {
	e := Engine{Source: advisories, Exploits: fakeExploits{}}
	res, err := e.Analyze(context.Background(), pkgs())
	if err != nil {
		t.Fatal(err)
	}
	byID := map[string]Match{}
	for _, m := range res.Matches {
		byID[m.Vuln.ID] = m
	}
	if len(res.Matches) != 4 {
		t.Fatalf("matches = %d: %v", len(res.Matches), byID)
	}
	if _, ok := byID["GHSA-low"]; ok {
		t.Fatal("debug@2.6.9 is at the fixed version and must not match")
	}
	qs := byID["GHSA-qs-1"]
	if strings.Join(qs.Via, " → ") != "express → body-parser → qs" || qs.Severity != "high" || qs.CVSS != 7.5 {
		t.Fatalf("qs match = %+v", qs)
	}
	if qs.FixVersion != "6.11.0" {
		t.Fatalf("fix = %s (6.7.3 is itself vulnerable)", qs.FixVersion)
	}
	l4 := byID["GHSA-log4j"]
	if !l4.KEV || l4.EPSS != 0.97 || l4.Severity != "critical" || l4.FixVersion != "2.15.0" {
		t.Fatalf("log4j = %+v", l4)
	}
	if res.Matches[0].Vuln.ID != "MAL-2024-1" && res.Matches[0].Vuln.ID != "GHSA-log4j" {
		t.Fatalf("criticals first, got %s", res.Matches[0].Vuln.ID)
	}
	if len(res.Licenses) != 1 || res.Licenses[0].Package.Name != "lodash" {
		t.Fatalf("licences = %+v (an OR with MIT is allowed)", res.Licenses)
	}
	var squats []string
	for _, s := range res.Typosquats {
		squats = append(squats, s.Package.Name+"~"+s.LooksLike)
	}
	if strings.Join(squats, ",") != "reqeusts~requests,lodahs~lodash" {
		t.Fatalf("typosquats = %v", squats)
	}
}

func TestVEXSuppresses(t *testing.T) {
	e := Engine{Source: advisories, VEX: []Statement{
		{VulnID: "CVE-2020-8203", Status: "not_affected", Justification: "vulnerable_code_not_in_execute_path"},
		{VulnID: "GHSA-qs-1", Status: "not_affected", Expires: ptr(time.Now().Add(-time.Hour))}, // expired
	}}
	res, err := e.Analyze(context.Background(), pkgs())
	if err != nil {
		t.Fatal(err)
	}
	fs := Findings(res, "")
	for _, f := range fs {
		switch f.RuleID {
		case "GHSA-lodash":
			if f.Severity != finding.Info || !strings.HasPrefix(f.Title, "[suppressed]") {
				t.Fatalf("suppressed finding = %+v", f)
			}
		case "GHSA-qs-1":
			if f.Severity != finding.High {
				t.Fatal("expired statement must not suppress")
			}
		}
	}
}

func ptr[T any](v T) *T { return &v }

type fakeStore struct {
	pkgs     []deps.Package
	artifact string
}

func (f *fakeStore) SaveScanPackages(_ context.Context, _ uuid.UUID, p []deps.Package) error {
	f.pkgs = p
	return nil
}
func (f *fakeStore) SaveArtifact(_ context.Context, _ uuid.UUID, kind, key, _ string, _ int64) (uuid.UUID, error) {
	f.artifact = kind + ":" + key
	return uuid.New(), nil
}
func (f *fakeStore) ActiveVEX(context.Context, uuid.UUID, uuid.UUID) ([]store.VEX, error) {
	return []store.VEX{{VulnID: "GHSA-qs-1", Status: "not_affected", Justification: "inline_mitigations_already_exist"}}, nil
}

func TestScannerEndToEnd(t *testing.T) {
	dir := t.TempDir()
	lock := `{"lockfileVersion":3,"packages":{"":{"dependencies":{"express":"4.17.1"}},
"node_modules/express":{"version":"4.17.1","dependencies":{"qs":"6.7.0"}},
"node_modules/qs":{"version":"6.7.0"},
"node_modules/lodash":{"version":"4.17.20"}}}`
	if err := os.WriteFile(filepath.Join(dir, "package-lock.json"), []byte(lock), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, ".cerberus.yml"), []byte("deps:\n  ignore:\n    - id: CVE-2020-8203\n      justification: vulnerable_code_not_present\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	st := &fakeStore{}
	blobs := artifacts.Dir{Root: t.TempDir()}
	s := &Scanner{Source: advisories, Store: st, Blobs: blobs, Version: "test"}
	in := scanner.Input{Dir: dir, Repo: "acme/api", Commit: "abc", ScanID: uuid.New(), OrgID: uuid.New(), RepositoryID: uuid.New()}
	rep, err := s.Run(context.Background(), in)
	if err != nil {
		t.Fatal(err)
	}
	if len(st.pkgs) != 3 || !strings.HasPrefix(st.artifact, "sbom-cyclonedx:sboms/") {
		t.Fatalf("pkgs=%d artifact=%q", len(st.pkgs), st.artifact)
	}
	if _, err := os.Stat(filepath.Join(blobs.Root, strings.TrimPrefix(st.artifact, "sbom-cyclonedx:"))); err != nil {
		t.Fatal("SBOM file not written")
	}
	sev := map[string]string{}
	line := map[string]int{}
	for _, f := range rep.Findings {
		sev[f.RuleID], line[f.RuleID] = f.Severity, f.StartLine
		if f.Fingerprint == "" || f.File != "package-lock.json" {
			t.Fatalf("finding %+v", f)
		}
	}
	// qs suppressed by the DB VEX statement, lodash by .cerberus.yml.
	if sev["GHSA-qs-1"] != finding.Info || sev["GHSA-lodash"] != finding.Info || line["GHSA-qs-1"] == 0 {
		t.Fatalf("severities %v lines %v", sev, line)
	}
	if len(rep.SBOM.Components) != 3 {
		t.Fatal("sbom components")
	}
}

func TestLoadConfigRejectsBadJustification(t *testing.T) {
	dir := t.TempDir()
	_ = os.WriteFile(filepath.Join(dir, ".cerberus.yml"), []byte("deps:\n  ignore:\n    - id: X\n      justification: because\n"), 0o600)
	if _, err := LoadConfig(dir); err == nil {
		t.Fatal("expected error")
	}
}

func TestDamerau(t *testing.T) {
	for _, c := range []struct {
		a, b string
		d    int
	}{{"reqeusts", "requests", 1}, {"requests", "requests", 0}, {"lodash", "lodahs", 1}, {"expres", "express", 1}, {"react", "preact", 1}, {"abc", "xyz", 2}} {
		if got := damerau(c.a, c.b); got != c.d {
			t.Errorf("damerau(%s,%s)=%d", c.a, c.b, got)
		}
	}
}
