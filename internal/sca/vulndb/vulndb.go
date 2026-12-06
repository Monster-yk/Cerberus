// Package vulndb keeps the local vulnerability mirror fresh: OSV per-
// ecosystem dumps, FIRST EPSS scores and the CISA KEV catalogue. Scans then
// match offline against Postgres.
package vulndb

import (
	"archive/zip"
	"bufio"
	"compress/gzip"
	"context"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/Monster-yk/cerberus/internal/sca/osv"
	"github.com/Monster-yk/cerberus/internal/store"
)

// Default feed locations.
const (
	OSVBucket = "https://osv-vulnerabilities.storage.googleapis.com"
	EPSSURL   = "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz"
	KEVURL    = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
)

// DefaultEcosystems are mirrored unless configured otherwise.
var DefaultEcosystems = []string{"Go", "npm", "PyPI", "Maven", "crates.io"}

// Store is the persistence the syncer needs.
type Store interface {
	ImportVulns(ctx context.Context, vulns []osv.Vuln) (int, error)
	GetSyncState(ctx context.Context, source string) (store.SyncState, error)
	SetSyncState(ctx context.Context, source, etag string, lastModified *time.Time, imported int) error
	ImportEPSS(ctx context.Context, day time.Time, rows []store.EPSSRow) error
	ImportKEV(ctx context.Context, rows []store.KEVRow) error
}

// Syncer downloads and imports feeds.
type Syncer struct {
	Store      Store
	HTTP       *http.Client
	Logger     *slog.Logger
	Ecosystems []string
	OSVBase    string
	EPSS, KEV  string
	MaxBytes   int64 // per download; default 2 GiB
	Batch      int   // advisories per transaction; default 500
}

func (s *Syncer) defaults() {
	if s.HTTP == nil {
		s.HTTP = &http.Client{Timeout: 30 * time.Minute}
	}
	if s.Logger == nil {
		s.Logger = slog.Default()
	}
	if len(s.Ecosystems) == 0 {
		s.Ecosystems = DefaultEcosystems
	}
	if s.OSVBase == "" {
		s.OSVBase = OSVBucket
	}
	if s.EPSS == "" {
		s.EPSS = EPSSURL
	}
	if s.KEV == "" {
		s.KEV = KEVURL
	}
	if s.MaxBytes <= 0 {
		s.MaxBytes = 2 << 30
	}
	if s.Batch <= 0 {
		s.Batch = 500
	}
}

// Run syncs now and then every interval until ctx ends.
func (s *Syncer) Run(ctx context.Context, every time.Duration) {
	s.defaults()
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		if err := s.SyncAll(ctx); err != nil && ctx.Err() == nil {
			s.Logger.Error("vulndb sync failed", "err", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// SyncAll imports every feed; one failing feed does not stop the others.
func (s *Syncer) SyncAll(ctx context.Context) error {
	s.defaults()
	var errs []error
	for _, eco := range s.Ecosystems {
		if err := s.SyncOSV(ctx, eco); err != nil {
			errs = append(errs, fmt.Errorf("osv %s: %w", eco, err))
		}
	}
	if err := s.SyncEPSS(ctx); err != nil {
		errs = append(errs, fmt.Errorf("epss: %w", err))
	}
	if err := s.SyncKEV(ctx); err != nil {
		errs = append(errs, fmt.Errorf("kev: %w", err))
	}
	return errors.Join(errs...)
}

// download fetches url to a temp file, honouring the stored ETag. It returns
// ("", nil) when the feed has not changed.
func (s *Syncer) download(ctx context.Context, source, url string) (path, etag string, err error) {
	st, err := s.Store.GetSyncState(ctx, source)
	if err != nil {
		return "", "", err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return "", "", err
	}
	if st.ETag != "" {
		req.Header.Set("If-None-Match", st.ETag)
	}
	resp, err := s.HTTP.Do(req)
	if err != nil {
		return "", "", err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode == http.StatusNotModified {
		return "", st.ETag, nil
	}
	if resp.StatusCode != http.StatusOK {
		return "", "", fmt.Errorf("GET %s: %d", url, resp.StatusCode)
	}
	f, err := os.CreateTemp("", "cerberus-vulndb-*")
	if err != nil {
		return "", "", err
	}
	n, err := io.Copy(f, io.LimitReader(resp.Body, s.MaxBytes+1))
	closeErr := f.Close()
	if err == nil {
		err = closeErr
	}
	if err == nil && n > s.MaxBytes {
		err = fmt.Errorf("download larger than %d bytes", s.MaxBytes)
	}
	if err != nil {
		_ = os.Remove(f.Name())
		return "", "", err
	}
	return f.Name(), resp.Header.Get("ETag"), nil
}

// SyncOSV imports one ecosystem's all.zip. Advisories already stored with
// the same "modified" time are skipped by the store, so this is incremental.
func (s *Syncer) SyncOSV(ctx context.Context, eco string) error {
	s.defaults()
	source := "osv:" + eco
	path, etag, err := s.download(ctx, source, s.OSVBase+"/"+eco+"/all.zip")
	if err != nil || path == "" {
		if err == nil {
			s.Logger.Info("osv feed unchanged", "ecosystem", eco)
		}
		return err
	}
	defer func() { _ = os.Remove(path) }()
	n, err := s.ImportZip(ctx, path)
	if err != nil {
		return err
	}
	now := time.Now()
	s.Logger.Info("imported advisories", "ecosystem", eco, "count", n)
	return s.Store.SetSyncState(ctx, source, etag, &now, n)
}

// ImportZip imports every *.json advisory in an OSV zip file.
func (s *Syncer) ImportZip(ctx context.Context, path string) (int, error) {
	s.defaults()
	zr, err := zip.OpenReader(path)
	if err != nil {
		return 0, err
	}
	defer func() { _ = zr.Close() }()
	total := 0
	batch := make([]osv.Vuln, 0, s.Batch)
	flush := func() error {
		if len(batch) == 0 {
			return nil
		}
		n, err := s.Store.ImportVulns(ctx, batch)
		total += n
		batch = batch[:0]
		return err
	}
	for _, f := range zr.File {
		if ctx.Err() != nil {
			return total, ctx.Err()
		}
		if !strings.HasSuffix(f.Name, ".json") || f.UncompressedSize64 > 16<<20 {
			continue
		}
		rc, err := f.Open()
		if err != nil {
			return total, err
		}
		var v osv.Vuln
		err = json.NewDecoder(io.LimitReader(rc, 16<<20)).Decode(&v)
		_ = rc.Close()
		if err != nil {
			s.Logger.Warn("skipping malformed advisory", "file", f.Name, "err", err)
			continue
		}
		batch = append(batch, v)
		if len(batch) == s.Batch {
			if err := flush(); err != nil {
				return total, err
			}
		}
	}
	return total, flush()
}

// SyncEPSS imports today's EPSS scores.
func (s *Syncer) SyncEPSS(ctx context.Context) error {
	s.defaults()
	path, etag, err := s.download(ctx, "epss", s.EPSS)
	if err != nil || path == "" {
		return err
	}
	defer func() { _ = os.Remove(path) }()
	f, err := os.Open(path) //nolint:gosec // our temp file
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	day, rows, err := ParseEPSS(f)
	if err != nil {
		return err
	}
	if err := s.Store.ImportEPSS(ctx, day, rows); err != nil {
		return err
	}
	s.Logger.Info("imported EPSS scores", "count", len(rows), "date", day.Format(time.DateOnly))
	return s.Store.SetSyncState(ctx, "epss", etag, &day, len(rows))
}

// ParseEPSS reads the gzipped EPSS CSV:
//
//	#model_version:v2025.03.14,score_date:2026-01-02T00:00:00+0000
//	cve,epss,percentile
//	CVE-1999-0001,0.0123,0.456
func ParseEPSS(r io.Reader) (time.Time, []store.EPSSRow, error) {
	gz, err := gzip.NewReader(r)
	if err != nil {
		return time.Time{}, nil, err
	}
	br := bufio.NewReader(gz)
	day := time.Now().UTC().Truncate(24 * time.Hour)
	first, err := br.Peek(1)
	if err == nil && first[0] == '#' {
		meta, _ := br.ReadString('\n')
		if i := strings.Index(meta, "score_date:"); i >= 0 {
			if t, err := time.Parse("2006-01-02", strings.TrimSpace(meta[i+11:])[:10]); err == nil {
				day = t
			}
		}
	}
	cr := csv.NewReader(br)
	cr.ReuseRecord = true
	header, err := cr.Read()
	if err != nil {
		return day, nil, err
	}
	if len(header) < 3 || header[0] != "cve" {
		return day, nil, fmt.Errorf("unexpected EPSS header %v", header)
	}
	var rows []store.EPSSRow
	for {
		rec, err := cr.Read()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return day, nil, err
		}
		score, err1 := strconv.ParseFloat(rec[1], 32)
		pct, err2 := strconv.ParseFloat(rec[2], 32)
		if err1 != nil || err2 != nil || !strings.HasPrefix(rec[0], "CVE-") {
			continue
		}
		rows = append(rows, store.EPSSRow{CVE: rec[0], Score: float32(score), Percentile: float32(pct)})
	}
	return day, rows, nil
}

// SyncKEV imports the CISA KEV catalogue.
func (s *Syncer) SyncKEV(ctx context.Context) error {
	s.defaults()
	path, etag, err := s.download(ctx, "kev", s.KEV)
	if err != nil || path == "" {
		return err
	}
	defer func() { _ = os.Remove(path) }()
	f, err := os.Open(path) //nolint:gosec // our temp file
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	rows, err := ParseKEV(f)
	if err != nil {
		return err
	}
	if err := s.Store.ImportKEV(ctx, rows); err != nil {
		return err
	}
	now := time.Now()
	s.Logger.Info("imported KEV entries", "count", len(rows))
	return s.Store.SetSyncState(ctx, "kev", etag, &now, len(rows))
}

// ParseKEV reads known_exploited_vulnerabilities.json.
func ParseKEV(r io.Reader) ([]store.KEVRow, error) {
	var doc struct {
		Vulnerabilities []struct {
			CVE        string `json:"cveID"`
			Vendor     string `json:"vendorProject"`
			Product    string `json:"product"`
			Name       string `json:"vulnerabilityName"`
			DateAdded  string `json:"dateAdded"`
			DueDate    string `json:"dueDate"`
			Ransomware string `json:"knownRansomwareCampaignUse"`
		} `json:"vulnerabilities"`
	}
	if err := json.NewDecoder(io.LimitReader(r, 256<<20)).Decode(&doc); err != nil {
		return nil, err
	}
	rows := make([]store.KEVRow, 0, len(doc.Vulnerabilities))
	for _, v := range doc.Vulnerabilities {
		added, err := time.Parse(time.DateOnly, v.DateAdded)
		if err != nil || v.CVE == "" {
			continue
		}
		row := store.KEVRow{CVE: v.CVE, Vendor: v.Vendor, Product: v.Product, Name: v.Name, DateAdded: added, Ransomware: v.Ransomware == "Known"}
		if due, err := time.Parse(time.DateOnly, v.DueDate); err == nil {
			row.DueDate = &due
		}
		rows = append(rows, row)
	}
	return rows, nil
}
