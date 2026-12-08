package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/Monster-yk/cerberus/internal/sca/cvss"
	"github.com/Monster-yk/cerberus/internal/sca/deps"
	"github.com/Monster-yk/cerberus/internal/sca/osv"
	"github.com/Monster-yk/cerberus/internal/store/db"
)

// ImportVulns upserts advisories in one transaction. An advisory whose
// stored "modified" is not older than the incoming one is skipped, so
// re-importing a dump is cheap. Returns how many were written.
func (s *Store) ImportVulns(ctx context.Context, vulns []osv.Vuln) (int, error) {
	written := 0
	err := s.InTx(ctx, func(q *db.Queries) error {
		for _, v := range vulns {
			if v.ID == "" {
				continue
			}
			prev, err := q.VulnerabilityModified(ctx, v.ID)
			if err == nil && !prev.Before(v.Modified) {
				continue
			} else if err != nil && !errors.Is(err, pgx.ErrNoRows) {
				return err
			}
			raw, err := json.Marshal(v)
			if err != nil {
				return err
			}
			vector, score := vulnCVSS(v)
			var pub *time.Time
			if !v.Published.IsZero() {
				p := v.Published
				pub = &p
			}
			if err := q.UpsertVulnerability(ctx, db.UpsertVulnerabilityParams{
				ID: v.ID, Modified: v.Modified, Published: pub, Withdrawn: v.Withdrawn,
				Aliases: nonNil(v.Aliases), Summary: v.Summary, CvssVector: vector, CvssScore: score, Raw: raw,
			}); err != nil {
				return fmt.Errorf("upsert %s: %w", v.ID, err)
			}
			if err := q.DeleteAffected(ctx, v.ID); err != nil {
				return err
			}
			for _, a := range v.Affected {
				eco := osv.BaseEcosystem(a.Package.Ecosystem)
				id, err := q.InsertAffected(ctx, db.InsertAffectedParams{
					VulnID: v.ID, Ecosystem: eco, Name: osv.NormalizeName(eco, a.Package.Name), Versions: nonNil(a.Versions),
				})
				if err != nil {
					return err
				}
				for _, r := range a.Ranges {
					for _, e := range r.Events {
						if e.Introduced == "" && e.Fixed == "" && e.LastAffected == "" {
							continue
						}
						if err := q.InsertAffectedRange(ctx, db.InsertAffectedRangeParams{
							AffectedID: id, RangeType: r.Type, Introduced: e.Introduced, Fixed: e.Fixed, LastAffected: e.LastAffected,
						}); err != nil {
							return err
						}
					}
				}
			}
			written++
		}
		return nil
	})
	return written, mapErr(err)
}

func nonNil(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

// vulnCVSS returns the first parseable CVSS v3 vector and its score.
func vulnCVSS(v osv.Vuln) (string, pgtype.Numeric) {
	for _, sev := range v.Severity {
		if sev.Type != "CVSS_V3" {
			continue
		}
		sc, err := cvss.Parse(sev.Score)
		if err != nil {
			continue
		}
		n := pgtype.Numeric{Int: big.NewInt(int64(sc.Base*10 + 0.5)), Exp: -1, Valid: true}
		return sev.Score, n
	}
	return "", pgtype.Numeric{}
}

// LookupVulns implements the SCA vulnerability source from the local mirror.
func (s *Store) LookupVulns(ctx context.Context, qs []osv.Query) ([][]osv.Vuln, error) {
	ecoSet, nameSet := map[string]bool{}, map[string]bool{}
	for _, q := range qs {
		ecoSet[osv.BaseEcosystem(q.Ecosystem)] = true
		nameSet[osv.NormalizeName(q.Ecosystem, q.Name)] = true
	}
	ecos, names := keys(ecoSet), keys(nameSet)
	rows, err := s.q.VulnsForPackages(ctx, db.VulnsForPackagesParams{Ecosystems: ecos, Names: names})
	if err != nil {
		return nil, mapErr(err)
	}
	vulns := make([]osv.Vuln, 0, len(rows))
	for _, r := range rows {
		var v osv.Vuln
		if err := json.Unmarshal(r.Raw, &v); err != nil {
			return nil, fmt.Errorf("decode %s: %w", r.ID, err)
		}
		vulns = append(vulns, v)
	}
	out := make([][]osv.Vuln, len(qs))
	for i, q := range qs {
		for _, v := range vulns {
			if v.AffectsVersion(q.Ecosystem, q.Name, q.Version) {
				out[i] = append(out[i], v)
			}
		}
	}
	return out, nil
}

func keys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	return out
}

// CountVulns returns the number of advisories in the mirror.
func (s *Store) CountVulns(ctx context.Context) (int64, error) {
	n, err := s.q.CountVulnerabilities(ctx)
	return n, mapErr(err)
}

// SyncState is the last import of one feed.
type SyncState struct {
	ETag         string
	LastModified *time.Time
	SyncedAt     time.Time
}

// GetSyncState returns the state of a feed; a missing feed is a zero state.
func (s *Store) GetSyncState(ctx context.Context, source string) (SyncState, error) {
	r, err := s.q.GetSyncState(ctx, source)
	if errors.Is(err, pgx.ErrNoRows) {
		return SyncState{}, nil
	}
	if err != nil {
		return SyncState{}, mapErr(err)
	}
	return SyncState{ETag: r.Etag, LastModified: r.LastModified, SyncedAt: r.SyncedAt}, nil
}

// SetSyncState records a finished import.
func (s *Store) SetSyncState(ctx context.Context, source, etag string, lastModified *time.Time, imported int) error {
	return mapErr(s.q.SetSyncState(ctx, db.SetSyncStateParams{
		Source: source, Etag: etag, LastModified: lastModified, Imported: int32(min(imported, 1<<30)), //nolint:gosec // clamped
	}))
}

// EPSSRow is one EPSS score.
type EPSSRow struct {
	CVE               string
	Score, Percentile float32
}

// ImportEPSS upserts scores in chunks.
func (s *Store) ImportEPSS(ctx context.Context, day time.Time, rows []EPSSRow) error {
	const chunk = 10000
	for i := 0; i < len(rows); i += chunk {
		part := rows[i:min(i+chunk, len(rows))]
		p := db.UpsertEPSSParams{ScoredOn: pgtype.Date{Time: day, Valid: true}}
		for _, r := range part {
			p.Cves = append(p.Cves, r.CVE)
			p.Scores = append(p.Scores, r.Score)
			p.Percentiles = append(p.Percentiles, r.Percentile)
		}
		if err := s.q.UpsertEPSS(ctx, p); err != nil {
			return mapErr(err)
		}
	}
	return nil
}

// KEVRow is one CISA Known Exploited Vulnerability.
type KEVRow struct {
	CVE, Vendor, Product, Name string
	DateAdded                  time.Time
	DueDate                    *time.Time
	Ransomware                 bool
}

// ImportKEV upserts the catalogue.
func (s *Store) ImportKEV(ctx context.Context, rows []KEVRow) error {
	return s.InTx(ctx, func(q *db.Queries) error {
		for _, r := range rows {
			due := pgtype.Date{}
			if r.DueDate != nil {
				due = pgtype.Date{Time: *r.DueDate, Valid: true}
			}
			if err := q.UpsertKEV(ctx, db.UpsertKEVParams{
				Cve: r.CVE, Vendor: r.Vendor, Product: r.Product, Name: r.Name,
				DateAdded: pgtype.Date{Time: r.DateAdded, Valid: true}, DueDate: due, Ransomware: r.Ransomware,
			}); err != nil {
				return err
			}
		}
		return nil
	})
}

// Exploitation is EPSS and KEV data for a set of CVEs.
type Exploitation struct {
	EPSS       map[string]float64 // CVE -> probability (0-1)
	Percentile map[string]float64
	KEV        map[string]bool // CVE -> listed (true = also used by ransomware campaigns is in Ransomware)
	Ransomware map[string]bool
}

// GetExploitation loads EPSS and KEV data for cves.
func (s *Store) GetExploitation(ctx context.Context, cves []string) (Exploitation, error) {
	ex := Exploitation{EPSS: map[string]float64{}, Percentile: map[string]float64{}, KEV: map[string]bool{}, Ransomware: map[string]bool{}}
	if len(cves) == 0 {
		return ex, nil
	}
	epss, err := s.q.GetEPSS(ctx, cves)
	if err != nil {
		return ex, mapErr(err)
	}
	for _, r := range epss {
		ex.EPSS[r.Cve] = float64(r.Score)
		ex.Percentile[r.Cve] = float64(r.Percentile)
	}
	kev, err := s.q.GetKEV(ctx, cves)
	if err != nil {
		return ex, mapErr(err)
	}
	for _, r := range kev {
		ex.KEV[r.Cve] = true
		ex.Ransomware[r.Cve] = r.Ransomware
	}
	return ex, nil
}

// SaveScanPackages replaces the dependency snapshot of a scan.
func (s *Store) SaveScanPackages(ctx context.Context, scanID uuid.UUID, pkgs []deps.Package) error {
	return s.InTx(ctx, func(q *db.Queries) error {
		if err := q.DeleteScanPackages(ctx, scanID); err != nil {
			return err
		}
		seen := map[string]bool{}
		rows := make([]db.InsertScanPackagesParams, 0, len(pkgs))
		for _, p := range pkgs {
			if seen[p.Key()] {
				continue
			}
			seen[p.Key()] = true
			rows = append(rows, db.InsertScanPackagesParams{
				ScanID: scanID, Ecosystem: p.Ecosystem, Name: p.Name, Version: p.Version,
				Direct: p.Direct, Dev: p.Dev, License: p.License, Source: p.Source, Parents: nonNil(p.Parents),
			})
		}
		if len(rows) == 0 {
			return nil
		}
		_, err := q.InsertScanPackages(ctx, rows)
		return err
	})
}

// ListScanPackages returns a scan's dependency snapshot.
func (s *Store) ListScanPackages(ctx context.Context, scanID uuid.UUID) ([]deps.Package, error) {
	rows, err := s.q.ListScanPackages(ctx, scanID)
	if err != nil {
		return nil, mapErr(err)
	}
	out := make([]deps.Package, len(rows))
	for i, r := range rows {
		out[i] = deps.Package{Ecosystem: r.Ecosystem, Name: r.Name, Version: r.Version, Direct: r.Direct, Dev: r.Dev, License: r.License, Source: r.Source, Parents: r.Parents}
		out[i].Fill()
	}
	return out, nil
}

// SaveArtifact records an uploaded artifact for a scan.
func (s *Store) SaveArtifact(ctx context.Context, scanID uuid.UUID, kind, key, sha string, size int64) (uuid.UUID, error) {
	id, err := s.q.UpsertScanArtifact(ctx, db.UpsertScanArtifactParams{ScanID: scanID, Kind: kind, ObjectKey: key, Sha256: sha, SizeBytes: size})
	return id, mapErr(err)
}

// GetArtifact returns a scan's artifact of a kind.
func (s *Store) GetArtifact(ctx context.Context, scanID uuid.UUID, kind string) (db.ScanArtifact, error) {
	a, err := s.q.GetScanArtifact(ctx, db.GetScanArtifactParams{ScanID: scanID, Kind: kind})
	return a, mapErr(err)
}

// VEX is one active VEX statement.
type VEX = db.ActiveVEXRow

// ActiveVEX lists statements that apply to a repository.
func (s *Store) ActiveVEX(ctx context.Context, orgID, repoID uuid.UUID) ([]VEX, error) {
	rows, err := s.q.ActiveVEX(ctx, db.ActiveVEXParams{OrgID: orgID, RepositoryID: &repoID})
	return rows, mapErr(err)
}

// CreateVEX stores a statement.
func (s *Store) CreateVEX(ctx context.Context, p db.CreateVEXParams) (uuid.UUID, error) {
	r, err := s.q.CreateVEX(ctx, p)
	return r.ID, mapErr(err)
}
