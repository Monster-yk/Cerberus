package image

import (
	"context"

	v1 "github.com/google/go-containerregistry/pkg/v1"

	"github.com/Monster-yk/cerberus/internal/finding"
	"github.com/Monster-yk/cerberus/internal/sca"
	"github.com/Monster-yk/cerberus/internal/sca/sbom"
	"github.com/Monster-yk/cerberus/internal/scanner/secrets"
)

// Result is a full image scan.
type Result struct {
	Report
	Matches  []sca.Match
	Findings []finding.Finding
	SBOM     sbom.BOM
}

// Scanner matches image packages against OSV.
type Scanner struct {
	Source   sca.Source
	Exploits sca.Exploits
	Secrets  *secrets.Scanner // nil = skip the layer secret scan
	Version  string
}

// Scan analyzes img and matches its OS packages.
func (s *Scanner) Scan(ctx context.Context, ref string, img v1.Image) (Result, error) {
	rep, err := Analyze(ctx, ref, img, s.Secrets)
	if err != nil {
		return Result{Report: rep}, err
	}
	// Distro packages: licences are the distro's business and names are not
	// typed by hand, so both npm-style policies are off.
	eng := sca.Engine{Source: s.Source, Exploits: s.Exploits, Policy: sca.Policy{DenyLicenses: []string{}, NoTyposquat: true}}
	res, err := eng.Analyze(ctx, rep.Packages)
	if err != nil {
		return Result{Report: rep}, err
	}
	out := Result{Report: rep, Matches: res.Matches}
	out.Findings = sca.Findings(res, "")
	for i := range out.Findings {
		out.Findings[i].Scanner = "image"
	}
	out.Findings = append(out.Findings, rep.Secrets...)
	finding.AssignFingerprints(out.Findings)
	var vrefs []sbom.VulnRef
	for _, m := range res.Matches {
		vrefs = append(vrefs, sbom.VulnRef{ID: m.Vuln.ID, PURL: m.Package.PURL, Severity: m.Severity, Score: m.CVSS, Vector: m.Vector})
	}
	ver := rep.Digest
	out.SBOM = sbom.Build(res.Graph, vrefs, sbom.Options{Name: ref, Version: ver, Tool: "cerberus", ToolVersion: s.Version})
	return out, nil
}
