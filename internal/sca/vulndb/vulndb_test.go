package vulndb

import (
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Monster-yk/cerberus/internal/sca/osv"
	"github.com/Monster-yk/cerberus/internal/store"
)

type memStore struct {
	vulns map[string]osv.Vuln
	state map[string]store.SyncState
	epss  []store.EPSSRow
	kev   []store.KEVRow
}

func newMem() *memStore {
	return &memStore{vulns: map[string]osv.Vuln{}, state: map[string]store.SyncState{}}
}

func (m *memStore) ImportVulns(_ context.Context, vs []osv.Vuln) (int, error) {
	n := 0
	for _, v := range vs {
		if old, ok := m.vulns[v.ID]; ok && !old.Modified.Before(v.Modified) {
			continue
		}
		m.vulns[v.ID] = v
		n++
	}
	return n, nil
}
func (m *memStore) GetSyncState(_ context.Context, s string) (store.SyncState, error) {
	return m.state[s], nil
}
func (m *memStore) SetSyncState(_ context.Context, s, etag string, lm *time.Time, _ int) error {
	m.state[s] = store.SyncState{ETag: etag, LastModified: lm}
	return nil
}
func (m *memStore) ImportEPSS(_ context.Context, _ time.Time, r []store.EPSSRow) error {
	m.epss = r
	return nil
}
func (m *memStore) ImportKEV(_ context.Context, r []store.KEVRow) error {
	m.kev = r
	return nil
}

func osvZip(t *testing.T, docs map[string]string) []byte {
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for name, body := range docs {
		w, err := zw.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.WriteString(w, body)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func gz(s string) []byte {
	var b bytes.Buffer
	w := gzip.NewWriter(&b)
	_, _ = w.Write([]byte(s))
	_ = w.Close()
	return b.Bytes()
}

func TestSyncAllIncremental(t *testing.T) {
	zipData := osvZip(t, map[string]string{
		"GHSA-1.json": `{"id":"GHSA-1","modified":"2024-01-01T00:00:00Z","affected":[{"package":{"ecosystem":"npm","name":"lodash"},"ranges":[{"type":"SEMVER","events":[{"introduced":"0"},{"fixed":"4.17.21"}]}]}]}`,
		"GHSA-2.json": `{"id":"GHSA-2","modified":"2024-01-01T00:00:00Z"}`,
		"bad.json":    `{not json`,
		"README":      `ignored`,
	})
	gets := map[string]int{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gets[r.URL.Path]++
		if r.Header.Get("If-None-Match") == `"v1"` {
			w.WriteHeader(http.StatusNotModified)
			return
		}
		w.Header().Set("ETag", `"v1"`)
		switch r.URL.Path {
		case "/osv/npm/all.zip":
			_, _ = w.Write(zipData)
		case "/epss.csv.gz":
			_, _ = w.Write(gz("#model_version:v2025.03.14,score_date:2026-02-03T00:00:00+0000\ncve,epss,percentile\nCVE-2021-44228,0.97,0.999\nCVE-2020-1,0.001,0.1\n"))
		case "/kev.json":
			_, _ = io.WriteString(w, `{"vulnerabilities":[{"cveID":"CVE-2021-44228","vendorProject":"Apache","product":"Log4j","vulnerabilityName":"Log4Shell","dateAdded":"2021-12-10","dueDate":"2021-12-24","knownRansomwareCampaignUse":"Known"}]}`)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()
	m := newMem()
	s := &Syncer{Store: m, HTTP: srv.Client(), Logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
		Ecosystems: []string{"npm"}, OSVBase: srv.URL + "/osv", EPSS: srv.URL + "/epss.csv.gz", KEV: srv.URL + "/kev.json"}
	if err := s.SyncAll(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(m.vulns) != 2 || len(m.epss) != 2 || len(m.kev) != 1 || !m.kev[0].Ransomware {
		t.Fatalf("vulns=%d epss=%d kev=%+v", len(m.vulns), len(m.epss), m.kev)
	}
	if m.epss[0].CVE != "CVE-2021-44228" || m.epss[0].Score < 0.96 {
		t.Fatalf("epss = %+v", m.epss[0])
	}
	if got := m.state["epss"].LastModified; got == nil || got.Format(time.DateOnly) != "2026-02-03" {
		t.Fatalf("epss date = %v", got)
	}
	// Second run: ETags match, nothing is downloaded again.
	if err := s.SyncAll(context.Background()); err != nil {
		t.Fatal(err)
	}
	if gets["/osv/npm/all.zip"] != 2 || len(m.vulns) != 2 {
		t.Fatal("expected a conditional request")
	}
}

func TestParseEPSSRejectsBadHeader(t *testing.T) {
	if _, _, err := ParseEPSS(bytes.NewReader(gz("a,b,c\n"))); err == nil || !strings.Contains(err.Error(), "header") {
		t.Fatal(err)
	}
}
