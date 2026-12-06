package sandbox

import (
	"context"
	"encoding/json"
	"fmt"

	"github.com/Monster-yk/cerberus/internal/finding"
	"github.com/Monster-yk/cerberus/internal/scanner"
)

// ContainerScanner adapts a tool that prints a JSON array of findings to
// stdout into a scanner.Scanner. The tool sees the checkout at /src (read-only).
type ContainerScanner struct {
	ScannerName string
	Runner      *Runner
	Spec        Spec // Image, Cmd and limits; SrcDir is filled per scan
}

// Name implements scanner.Scanner.
func (c ContainerScanner) Name() string { return c.ScannerName }

// Scan implements scanner.Scanner.
func (c ContainerScanner) Scan(ctx context.Context, in scanner.Input) ([]finding.Finding, error) {
	spec := c.Spec
	spec.SrcDir = in.Dir
	res, err := c.Runner.Run(ctx, spec)
	if err != nil {
		return nil, err
	}
	if res.ExitCode != 0 {
		return nil, fmt.Errorf("%s exited with %d: %s", c.ScannerName, res.ExitCode, res.Stderr)
	}
	return ParseFindings(c.ScannerName, res.Stdout)
}

// ParseFindings decodes tool output. Empty output means no findings.
func ParseFindings(scannerName string, out []byte) ([]finding.Finding, error) {
	if len(out) == 0 {
		return nil, nil
	}
	var fs []finding.Finding
	if err := json.Unmarshal(out, &fs); err != nil {
		return nil, fmt.Errorf("%s: invalid JSON output: %w", scannerName, err)
	}
	for i := range fs {
		fs[i].Scanner = scannerName // a tool can't impersonate another scanner
	}
	return fs, nil
}
