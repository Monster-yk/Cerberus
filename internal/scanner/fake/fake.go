// Package fake is a placeholder scanner that proves the pipeline works end to
// end: it counts files and reports one informational "hello scan" finding.
package fake

import (
	"context"
	"fmt"
	"io/fs"
	"path/filepath"

	"github.com/Monster-yk/cerberus/internal/finding"
	"github.com/Monster-yk/cerberus/internal/scanner"
)

// Scanner is the fake scanner.
type Scanner struct{}

// Name implements scanner.Scanner.
func (Scanner) Name() string { return "fake" }

// Scan walks the checkout (without following symlinks) and returns one finding.
func (Scanner) Scan(ctx context.Context, in scanner.Input) ([]finding.Finding, error) {
	files, first := 0, ""
	err := filepath.WalkDir(in.Dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if d.Type().IsRegular() {
			files++
			if first == "" {
				first, _ = filepath.Rel(in.Dir, path)
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return []finding.Finding{{
		Scanner:  "fake",
		RuleID:   "hello-scan",
		Title:    "Cerberus hello scan",
		Severity: finding.Info,
		File:     filepath.ToSlash(first),
		Message:  fmt.Sprintf("Scanned %d files at %s.", files, in.Commit),
	}}, nil
}
