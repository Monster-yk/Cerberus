package autofix

import (
	"context"
	"fmt"
	"path"
	"regexp"
	"strings"

	"github.com/Monster-yk/cerberus/internal/finding"
	"github.com/Monster-yk/cerberus/internal/github"
)

// Target is the repository a fix applies to.
type Target struct {
	Repo           string // owner/name
	Branch         string // usually the default branch
	InstallationID int64
}

// Service computes fixes from findings and opens PRs.
type Service struct {
	GH GitHub
}

var upgradeRE = regexp.MustCompile(`^Upgrade (\S+) to (\S+?) or later\.`)

// manifestFor maps a lockfile to the manifest that declares the version.
func manifestFor(lock string) (eco, manifest string) {
	dir, base := path.Split(lock)
	switch {
	case base == "go.mod" || base == "go.sum":
		return "Go", dir + "go.mod"
	case base == "package-lock.json" || base == "yarn.lock" || base == "pnpm-lock.yaml" || base == "package.json":
		return "npm", dir + "package.json"
	case strings.HasPrefix(base, "requirements") && strings.HasSuffix(base, ".txt"):
		return "PyPI", lock
	}
	return "", ""
}

// Compute reads the affected file from the target branch and builds the fix.
func (s Service) Compute(ctx context.Context, t Target, f finding.Finding) (Fix, error) {
	if f.Scanner == "deps" {
		m := upgradeRE.FindStringSubmatch(f.Remediation)
		if m == nil {
			return Fix{}, fmt.Errorf("%w: no fixed version is known", ErrNoFix)
		}
		eco, manifest := manifestFor(f.File)
		if eco == "" {
			return Fix{}, fmt.Errorf("%w: %s lockfiles are not supported yet", ErrNoFix, path.Base(f.File))
		}
		from := ""
		if _, v, ok := strings.Cut(f.Snippet, "@"); ok {
			from = v
		}
		file, err := s.GH.GetFile(ctx, t.InstallationID, t.Repo, manifest, t.Branch)
		if err != nil {
			return Fix{}, fmt.Errorf("read %s: %w", manifest, err)
		}
		b := Bump{Ecosystem: eco, Name: m[1], From: from, To: m[2]}
		out, err := BumpManifest(manifest, file.Content, b)
		if err != nil {
			return Fix{}, err
		}
		return Fix{
			Title: fmt.Sprintf("fix(deps): bump %s to %s (%s)", b.Name, b.To, f.RuleID),
			Description: fmt.Sprintf("Upgrades **%s** from %s to %s, the first version without %s.\n\nAfter merging, refresh the lockfile: `%s`.",
				b.Name, nonEmpty(from, "the current version"), b.To, f.RuleID, LockfileHint(eco)),
			Edits: []Edit{{Path: manifest, Old: file.Content, New: out}},
		}, nil
	}
	if _, ok := Templates[f.RuleID]; !ok {
		return Fix{}, ErrNoFix
	}
	file, err := s.GH.GetFile(ctx, t.InstallationID, t.Repo, f.File, t.Branch)
	if err != nil {
		return Fix{}, fmt.Errorf("read %s: %w", f.File, err)
	}
	return TemplateFix(f, file.Content)
}

// Open computes the fix and opens a PR for it.
func (s Service) Open(ctx context.Context, t Target, f finding.Finding) (Fix, github.PullRequest, error) {
	fix, err := s.Compute(ctx, t, f)
	if err != nil {
		return fix, github.PullRequest{}, err
	}
	pr, err := PRCreator(s).Open(ctx, t.InstallationID, t.Repo, t.Branch, fix,
		fmt.Sprintf("Fixes Cerberus finding `%s` (%s) at `%s:%d`.", f.RuleID, f.Severity, f.File, f.StartLine))
	return fix, pr, err
}

func nonEmpty(a, b string) string {
	if a != "" {
		return a
	}
	return b
}
