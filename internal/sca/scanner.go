package sca

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/google/uuid"
	"gopkg.in/yaml.v3"

	"github.com/Monster-yk/cerberus/internal/artifacts"
	"github.com/Monster-yk/cerberus/internal/finding"
	"github.com/Monster-yk/cerberus/internal/reach"
	"github.com/Monster-yk/cerberus/internal/sca/deps"
	"github.com/Monster-yk/cerberus/internal/sca/lockfile"
	"github.com/Monster-yk/cerberus/internal/sca/osv"
	"github.com/Monster-yk/cerberus/internal/sca/sbom"
	"github.com/Monster-yk/cerberus/internal/scanner"
	"github.com/Monster-yk/cerberus/internal/store"
)

// Name is the scanner's registry name.
const Name = "deps"

// Config is the "deps" section of .cerberus.yml.
type Config struct {
	Policy `yaml:",inline"`
	Ignore []Statement `yaml:"ignore"`
}

// LoadConfig reads root/.cerberus.yml; a missing file is fine.
func LoadConfig(root string) (Config, error) {
	for _, name := range []string{".cerberus.yml", ".cerberus.yaml", ".sentinel.yml"} {
		b, err := os.ReadFile(filepath.Join(root, name)) //nolint:gosec // fixed names under root
		if err != nil {
			continue
		}
		var doc struct {
			Deps Config `yaml:"deps"`
		}
		if err := yaml.Unmarshal(b, &doc); err != nil {
			return Config{}, fmt.Errorf("%s: %w", name, err)
		}
		for i, st := range doc.Deps.Ignore {
			if st.VulnID == "" {
				return Config{}, fmt.Errorf("%s: deps.ignore[%d] needs an id", name, i)
			}
			if st.Status == "" {
				doc.Deps.Ignore[i].Status = "not_affected"
			}
			if j := doc.Deps.Ignore[i].Justification; j != "" && !ValidJustifications[j] {
				return Config{}, fmt.Errorf("%s: deps.ignore[%d]: unknown justification %q", name, i, j)
			}
		}
		return doc.Deps, nil
	}
	return Config{}, nil
}

// Store is the persistence the scanner uses inside the worker (optional).
type Store interface {
	SaveScanPackages(ctx context.Context, scanID uuid.UUID, pkgs []deps.Package) error
	SaveArtifact(ctx context.Context, scanID uuid.UUID, kind, key, sha string, size int64) (uuid.UUID, error)
	ActiveVEX(ctx context.Context, orgID, repoID uuid.UUID) ([]store.VEX, error)
}

// Scanner is the dependency scanner.
type Scanner struct {
	Source   Source
	Exploits Exploits
	Store    Store           // nil in the CLI
	Blobs    artifacts.Store // nil = do not upload the SBOM
	Version  string
	Logger   *slog.Logger
}

// Name implements scanner.Scanner.
func (s *Scanner) Name() string { return Name }

// Scan implements scanner.Scanner.
func (s *Scanner) Scan(ctx context.Context, in scanner.Input) ([]finding.Finding, error) {
	rep, err := s.Run(ctx, in)
	return rep.Findings, err
}

// Report is the full outcome of a dependency scan.
type Report struct {
	Result
	Lockfiles lockfile.Found
	Findings  []finding.Finding
	SBOM      sbom.BOM
}

// Run scans in.Dir: find lockfiles, match, enrich, build findings and the
// SBOM, and (in the worker) persist the dependency snapshot and SBOM.
func (s *Scanner) Run(ctx context.Context, in scanner.Input) (Report, error) {
	cfg, err := LoadConfig(in.Dir)
	if err != nil {
		return Report{}, err
	}
	found, err := lockfile.FindAll(ctx, in.Dir)
	if err != nil {
		return Report{}, err
	}
	vex := cfg.Ignore
	if s.Store != nil && in.OrgID != uuid.Nil {
		rows, err := s.Store.ActiveVEX(ctx, in.OrgID, in.RepositoryID)
		if err != nil {
			return Report{}, err
		}
		for _, r := range rows {
			vex = append(vex, Statement{VulnID: r.VulnID, Package: r.Package, Status: r.Status, Justification: r.Justification, Note: r.Note})
		}
	}
	eng := Engine{Source: s.Source, Exploits: s.Exploits, Policy: cfg.Policy, VEX: vex}
	res, err := eng.Analyze(ctx, found.Packages)
	if err != nil {
		return Report{}, err
	}
	rep := Report{Result: res, Lockfiles: found}
	if len(res.Matches) > 0 {
		if err := AddReachability(ctx, in.Dir, res.Matches); err != nil {
			s.logger().Warn("reachability failed", "err", err)
		}
	}
	rep.Findings = Findings(res, in.Dir)
	var vrefs []sbom.VulnRef
	for _, m := range res.Matches {
		vrefs = append(vrefs, sbom.VulnRef{ID: m.Vuln.ID, PURL: m.Package.PURL, Severity: m.Severity, Score: m.CVSS, Vector: m.Vector})
	}
	rep.SBOM = sbom.Build(res.Graph, vrefs, sbom.Options{Name: nonEmpty(in.Repo, filepath.Base(in.Dir)), Version: in.Commit, Tool: "cerberus", ToolVersion: s.Version})

	if s.Store != nil && in.ScanID != uuid.Nil {
		var pkgs []deps.Package
		for _, p := range res.Graph.Sorted() {
			pkgs = append(pkgs, *p)
		}
		if err := s.Store.SaveScanPackages(ctx, in.ScanID, pkgs); err != nil {
			return rep, fmt.Errorf("save packages: %w", err)
		}
		if s.Blobs != nil {
			if err := s.uploadSBOM(ctx, in, rep.SBOM); err != nil {
				// The scan result is still valid without the SBOM file.
				s.logger().Warn("sbom upload failed", "scan_id", in.ScanID, "err", err)
			}
		}
	}
	return rep, nil
}

func (s *Scanner) logger() *slog.Logger {
	if s.Logger != nil {
		return s.Logger
	}
	return slog.Default()
}

func (s *Scanner) uploadSBOM(ctx context.Context, in scanner.Input, b sbom.BOM) error {
	var buf bytes.Buffer
	if err := sbom.Write(&buf, b); err != nil {
		return err
	}
	key := fmt.Sprintf("sboms/%s/%s.cdx.json", in.OrgID, in.ScanID)
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	if err := s.Blobs.Put(ctx, key, buf.Bytes(), "application/vnd.cyclonedx+json"); err != nil {
		return err
	}
	sum := sha256.Sum256(buf.Bytes())
	_, err := s.Store.SaveArtifact(ctx, in.ScanID, "sbom-cyclonedx", key, hex.EncodeToString(sum[:]), int64(buf.Len()))
	return err
}

func nonEmpty(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

// Findings converts a Result into findings, locating each package's line in
// its lockfile so annotations land in the right place.
func Findings(res Result, root string) []finding.Finding {
	loc := newLocator(root)
	var out []finding.Finding
	for _, m := range res.Matches {
		p := m.Package
		title := m.Vuln.Summary
		if title == "" {
			title = m.Vuln.ID
		}
		f := finding.Finding{
			Scanner:   Name,
			RuleID:    m.Vuln.ID,
			Title:     fmt.Sprintf("%s@%s: %s", p.Name, p.Version, title),
			Severity:  m.Severity,
			File:      p.Source,
			StartLine: loc.line(p.Source, p.Name, p.Version),
			Snippet:   p.Name + "@" + p.Version,
			Message:   matchMessage(m),
		}
		f.EndLine = f.StartLine
		if len(m.CWEs) > 0 {
			f.CWE = m.CWEs[0]
		}
		switch {
		case m.Vuln.IsMalicious():
			f.Remediation = fmt.Sprintf("%s is a known malicious package. Remove it, rotate any credentials on machines that installed it, and audit for compromise.", p.Name)
		case m.FixVersion != "":
			f.Remediation = fmt.Sprintf("Upgrade %s to %s or later.", p.Name, m.FixVersion)
			if len(m.Via) > 1 {
				f.Remediation += fmt.Sprintf(" It comes in through %s; upgrade that dependency or add an override/resolution.", m.Via[0])
			}
		default:
			f.Remediation = "No fixed version is published. Consider replacing the package or mitigating the issue, and record the decision as a VEX statement."
		}
		if m.Suppressed != nil {
			f.Severity = finding.Info
			f.Title = "[suppressed] " + f.Title
		}
		out = append(out, finding.Normalise(f))
	}
	for _, l := range res.Licenses {
		out = append(out, finding.Normalise(finding.Finding{
			Scanner: Name, RuleID: "license-policy", Severity: finding.Medium,
			Title:     fmt.Sprintf("%s@%s is licensed %s", l.Package.Name, l.Package.Version, l.SPDX),
			File:      l.Package.Source,
			StartLine: loc.line(l.Package.Source, l.Package.Name, l.Package.Version),
			Snippet:   l.Package.Name + "@" + l.Package.Version + " " + l.SPDX,
			Message:   fmt.Sprintf("The licence %s matches the denied family %q in the dependency policy.", l.SPDX, l.Rule),
			Remediation: "Check the licence obligations with your legal team, replace the package, or allow the licence " +
				"in .cerberus.yml (deps.deny_licenses).",
		}))
	}
	for _, sp := range res.Typosquats {
		out = append(out, finding.Normalise(finding.Finding{
			Scanner: Name, RuleID: "typosquat", Severity: finding.High,
			Title:     fmt.Sprintf("%q looks like the popular package %q", sp.Package.Name, sp.LooksLike),
			File:      sp.Package.Source,
			StartLine: loc.line(sp.Package.Source, sp.Package.Name, sp.Package.Version),
			Snippet:   sp.Package.Name + "@" + sp.Package.Version,
			Message:   "Typosquatting packages imitate popular names to get installed by mistake and often run malware at install time.",
			Remediation: fmt.Sprintf("Confirm you meant %q. If not, remove it, install %q, and check the machine for compromise.",
				sp.Package.Name, sp.LooksLike),
		}))
	}
	finding.AssignFingerprints(out)
	return out
}

func matchMessage(m Match) string {
	var b strings.Builder
	fmt.Fprintf(&b, "%s affects %s@%s.", m.Vuln.ID, m.Package.Name, m.Package.Version)
	if len(m.Via) > 1 {
		fmt.Fprintf(&b, " Introduced via %s.", strings.Join(m.Via, " → "))
	} else {
		b.WriteString(" Direct dependency.")
	}
	if m.CVSS > 0 {
		fmt.Fprintf(&b, " CVSS %.1f.", m.CVSS)
	}
	if m.EPSS > 0 {
		fmt.Fprintf(&b, " EPSS %.1f%% (percentile %.0f).", m.EPSS*100, m.EPSSPct*100)
	}
	if m.KEV {
		b.WriteString(" 🔥 Exploited in the wild (CISA KEV).")
		if m.Ransomware {
			b.WriteString(" Used in ransomware campaigns.")
		}
	}
	if aliases := m.Vuln.Aliases; len(aliases) > 0 {
		fmt.Fprintf(&b, " Aliases: %s.", strings.Join(aliases, ", "))
	}
	if lvl := m.Reach.Level; lvl != reach.Unknown {
		fmt.Fprintf(&b, " Reachability: %s", lvl)
		if len(m.Reach.Evidence) > 0 {
			e := m.Reach.Evidence[0]
			fmt.Fprintf(&b, " (%s:%d)", e.File, e.Line)
		}
		b.WriteString(".")
	}
	if m.Suppressed != nil {
		fmt.Fprintf(&b, " Suppressed: %s (%s). %s", m.Suppressed.Status, m.Suppressed.Justification, m.Suppressed.Note)
	}
	return b.String()
}

// locator finds the line declaring a package in a lockfile.
type locator struct {
	root  string
	cache map[string][]string
}

func newLocator(root string) *locator { return &locator{root: root, cache: map[string][]string{}} }

func (l *locator) line(file, name, ver string) int {
	if file == "" || l.root == "" {
		return 0
	}
	lines, ok := l.cache[file]
	if !ok {
		b, err := os.ReadFile(filepath.Join(l.root, filepath.FromSlash(file))) //nolint:gosec // lockfile found by our walk
		if err == nil && len(b) < lockfile.MaxBytes {
			lines = strings.Split(string(b), "\n")
		}
		l.cache[file] = lines
	}
	plain := strings.TrimPrefix(ver, "v")
	for i, ln := range lines {
		if !strings.Contains(ln, name) {
			continue
		}
		// The version is on the same line or within the next few lines.
		for j := i; j < min(i+4, len(lines)); j++ {
			if strings.Contains(lines[j], plain) {
				return i + 1
			}
		}
	}
	return 0
}

// AddReachability fills Match.Reach for Go and npm matches by indexing the
// repository's source once.
func AddReachability(ctx context.Context, dir string, ms []Match) error {
	need := false
	for _, m := range ms {
		if m.Package.Ecosystem == deps.Go || m.Package.Ecosystem == deps.NPM {
			need = true
		}
	}
	if !need {
		return nil
	}
	ix, err := reach.Build(ctx, dir)
	if err != nil {
		return err
	}
	for i := range ms {
		m := &ms[i]
		t := reach.Target{Ecosystem: m.Package.Ecosystem, Package: m.Package.Name}
		for _, a := range m.Vuln.AffectedFor(m.Package.Ecosystem, m.Package.Name) {
			t.Imports = append(t.Imports, osvImports(a)...)
		}
		m.Reach = ix.Analyze(t)
	}
	return nil
}

// osvImports reads ecosystem_specific.imports (Go vulndb format).
func osvImports(a osv.Affected) []reach.Import {
	raw, _ := a.EcosystemSpecific["imports"].([]any)
	var out []reach.Import
	for _, r := range raw {
		obj, _ := r.(map[string]any)
		p, _ := obj["path"].(string)
		var syms []string
		if ss, ok := obj["symbols"].([]any); ok {
			for _, s := range ss {
				if str, ok := s.(string); ok {
					syms = append(syms, str)
				}
			}
		}
		if p != "" {
			out = append(out, reach.Import{Path: p, Symbols: syms})
		}
	}
	return out
}
