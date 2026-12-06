package store

import (
	"context"
	"testing"
	"time"

	"github.com/Monster-yk/cerberus/internal/sca/osv"
)

func TestVulnMirrorRoundTrip(t *testing.T) {
	s, _ := newTestStore(t)
	ctx := context.Background()
	t1 := time.Date(2024, 1, 1, 0, 0, 0, 0, time.UTC)
	v := osv.Vuln{
		ID: "GHSA-test", Modified: t1, Aliases: []string{"CVE-2021-44228"},
		Severity: []osv.Severity{{Type: "CVSS_V3", Score: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H"}},
		Affected: []osv.Affected{{
			Package: osv.Package{Ecosystem: "PyPI", Name: "Flask_Cors"},
			Ranges:  []osv.Range{{Type: "ECOSYSTEM", Events: []osv.Event{{Introduced: "0"}, {Fixed: "3.0.9"}}}},
		}},
	}
	if n, err := s.ImportVulns(ctx, []osv.Vuln{v}); err != nil || n != 1 {
		t.Fatalf("import: %d %v", n, err)
	}
	// Same modified time: skipped. Newer: rewritten.
	if n, _ := s.ImportVulns(ctx, []osv.Vuln{v}); n != 0 {
		t.Fatal("unchanged advisory should be skipped")
	}
	v.Modified = t1.Add(time.Hour)
	if n, _ := s.ImportVulns(ctx, []osv.Vuln{v}); n != 1 {
		t.Fatal("newer advisory should be written")
	}
	res, err := s.LookupVulns(ctx, []osv.Query{
		{Ecosystem: "PyPI", Name: "flask-cors", Version: "3.0.8"},
		{Ecosystem: "PyPI", Name: "flask-cors", Version: "3.0.9"},
		{Ecosystem: "npm", Name: "flask-cors", Version: "1.0.0"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(res[0]) != 1 || len(res[1]) != 0 || len(res[2]) != 0 {
		t.Fatalf("lookup = %d %d %d", len(res[0]), len(res[1]), len(res[2]))
	}
	if err := s.ImportEPSS(ctx, t1, []EPSSRow{{CVE: "CVE-2021-44228", Score: 0.97, Percentile: 0.99}}); err != nil {
		t.Fatal(err)
	}
	if err := s.ImportKEV(ctx, []KEVRow{{CVE: "CVE-2021-44228", DateAdded: t1, Ransomware: true}}); err != nil {
		t.Fatal(err)
	}
	ex, err := s.GetExploitation(ctx, []string{"CVE-2021-44228", "CVE-0000-0"})
	if err != nil || !ex.KEV["CVE-2021-44228"] || ex.EPSS["CVE-2021-44228"] < 0.96 || !ex.Ransomware["CVE-2021-44228"] {
		t.Fatalf("exploitation = %+v %v", ex, err)
	}
	if err := s.SetSyncState(ctx, "osv:PyPI", `"etag"`, &t1, 1); err != nil {
		t.Fatal(err)
	}
	if st, err := s.GetSyncState(ctx, "osv:PyPI"); err != nil || st.ETag != `"etag"` {
		t.Fatalf("sync state %+v %v", st, err)
	}
	if st, err := s.GetSyncState(ctx, "missing"); err != nil || st.ETag != "" {
		t.Fatal("missing state should be zero")
	}
}
