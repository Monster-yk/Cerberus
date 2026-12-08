// Package cli implements the `cerberus` command-line tool: local scans with
// no server, printing a table, JSON or SARIF.
package cli

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"text/tabwriter"

	"github.com/Monster-yk/cerberus/internal/finding"
	"github.com/Monster-yk/cerberus/internal/sarif"
	"github.com/Monster-yk/cerberus/internal/scanner/secrets"
)

// Version is set at build time with -ldflags "-X .../cli.Version=v1.2.3".
var Version = "dev"

// Exit codes.
const (
	ExitOK       = 0
	ExitFindings = 1 // findings at or above --fail-on
	ExitError    = 2
)

// Run executes the CLI and returns the process exit code.
func Run(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		usage(stderr)
		return ExitError
	}
	switch args[0] {
	case "version", "--version", "-v":
		_, _ = fmt.Fprintln(stdout, "cerberus", Version)
		return ExitOK
	case "help", "-h", "--help":
		usage(stdout)
		return ExitOK
	case "rules":
		return runRules(ctx, args[1:], stdout, stderr)
	case "scan":
		if len(args) < 2 {
			usage(stderr)
			return ExitError
		}
		if s, ok := scanners[args[1]]; ok {
			return s(ctx, args[2:], stdout, stderr)
		}
		_, _ = fmt.Fprintf(stderr, "unknown scanner %q\n", args[1])
		return ExitError
	}
	_, _ = fmt.Fprintf(stderr, "unknown command %q\n", args[0])
	usage(stderr)
	return ExitError
}

// scanners maps `cerberus scan <name>` to its implementation. Other phases
// register more (deps, sast, iac).
var scanners = map[string]func(context.Context, []string, io.Writer, io.Writer) int{}

func init() { Register("secrets", scanSecrets) }

// Register adds a `cerberus scan <name>` subcommand.
func Register(name string, fn func(context.Context, []string, io.Writer, io.Writer) int) {
	scanners[name] = fn
}

func usage(w io.Writer) {
	_, _ = fmt.Fprint(w, `cerberus — security scanner

Usage:
  cerberus scan secrets [flags] [path]
  cerberus scan deps [flags] [path]      (online via api.osv.dev, or --db for the offline mirror)
  cerberus scan code [flags] [path]      (SAST: JavaScript, TypeScript, Go)
  cerberus scan iac [flags] [path]       (Terraform, Dockerfile, Kubernetes)
  cerberus scan image [flags] <ref|tar|oci-dir>
  cerberus scan dast [flags] <url>       (only targets you own: docs/dast-ethics.md)
  cerberus rules list [--rules dir]
  cerberus rules test <dir>              (check // ruleid: and // ok: annotations)
  cerberus scan <scanner> --help
  cerberus version

Exit codes: 0 clean, 1 findings at or above --fail-on, 2 error.
`)
}

// Output holds the output flags shared by every scan subcommand.
type Output struct {
	Format string
	File   string
	FailOn string
}

// Bind registers --format, --output and --fail-on.
func (o *Output) Bind(fs *flag.FlagSet) {
	fs.StringVar(&o.Format, "format", "table", "output format: table, json or sarif")
	fs.StringVar(&o.File, "output", "", "write the report to this file instead of stdout")
	fs.StringVar(&o.FailOn, "fail-on", "low", "exit 1 if a finding is at least this severe (critical, high, medium, low, info, never)")
}

// Emit writes the report and returns the exit code for the findings.
func (o *Output) Emit(stdout io.Writer, fs []finding.Finding, summary string) (int, error) {
	w := stdout
	if o.File != "" {
		f, err := os.Create(o.File)
		if err != nil {
			return ExitError, err
		}
		defer func() { _ = f.Close() }()
		w = f
	}
	var err error
	switch o.Format {
	case "table":
		err = writeTable(w, fs, summary)
	case "json":
		enc := json.NewEncoder(w)
		enc.SetIndent("", "  ")
		if fs == nil {
			fs = []finding.Finding{}
		}
		err = enc.Encode(fs)
	case "sarif":
		err = sarif.Write(w, sarif.Build("cerberus", Version, fs))
	default:
		return ExitError, fmt.Errorf("unknown --format %q", o.Format)
	}
	if err != nil {
		return ExitError, err
	}
	for _, f := range fs {
		if finding.AtLeast(f.Severity, o.FailOn) {
			return ExitFindings, nil
		}
	}
	return ExitOK, nil
}

func writeTable(w io.Writer, fs []finding.Finding, summary string) error {
	if len(fs) == 0 {
		_, err := fmt.Fprintf(w, "No findings. %s\n", summary)
		return err
	}
	tw := tabwriter.NewWriter(w, 0, 4, 2, ' ', 0)
	_, _ = fmt.Fprintln(tw, "SEVERITY\tRULE\tLOCATION\tDETAIL")
	for _, f := range fs {
		loc := f.File
		if f.StartLine > 0 {
			loc = fmt.Sprintf("%s:%d", f.File, f.StartLine)
		}
		_, _ = fmt.Fprintf(tw, "%s\t%s\t%s\t%s\n", strings.ToUpper(f.Severity), f.RuleID, loc, nonEmpty(f.Snippet, f.Title))
	}
	if err := tw.Flush(); err != nil {
		return err
	}
	_, err := fmt.Fprintf(w, "\n%d finding(s). %s\n", len(fs), summary)
	return err
}

func nonEmpty(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

func scanSecrets(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("cerberus scan secrets", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var out Output
	out.Bind(fs)
	staged := fs.Bool("staged", false, "scan only lines added in the git index (for a pre-commit hook)")
	since := fs.String("since", "", "scan lines added by every commit in <ref>..HEAD, including ones later deleted")
	validate := fs.Bool("validate", false, "check found GitHub tokens against the GitHub API (sends the token to GitHub; off by default)")
	if err := fs.Parse(args); err != nil {
		return ExitError
	}
	root := "."
	if fs.NArg() > 0 {
		root = fs.Arg(0)
	}
	if *staged && *since != "" {
		_, _ = fmt.Fprintln(stderr, "--staged and --since cannot be combined")
		return ExitError
	}

	s := secrets.New(nil)
	if *validate {
		_, _ = fmt.Fprintln(stderr, "warning: --validate sends found GitHub tokens to api.github.com to check them")
		s.Validator = &secrets.GitHubValidator{}
	}

	var (
		res secrets.Result
		err error
	)
	switch {
	case *staged:
		res, err = scanGit(ctx, s, root, "diff", "--cached", "--no-color", "--no-ext-diff", "-U0")
	case *since != "":
		if strings.HasPrefix(*since, "-") {
			_, _ = fmt.Fprintln(stderr, "--since must be a git ref")
			return ExitError
		}
		res, err = scanGit(ctx, s, root, "log", "-p", "--no-color", "--no-ext-diff", "--format=commit %H", *since+"..HEAD")
	default:
		res, err = s.ScanDir(ctx, root)
	}
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "error:", err)
		return ExitError
	}
	summary := fmt.Sprintf("Scanned %d file(s), %.1f MB; %d suppressed inline.", res.FilesScanned, float64(res.Bytes)/1e6, res.Suppressed)
	code, err := out.Emit(stdout, res.Findings, summary)
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "error:", err)
	}
	return code
}

func scanGit(ctx context.Context, s *secrets.Scanner, root string, args ...string) (secrets.Result, error) {
	cfg, err := secrets.LoadConfig(root)
	if err != nil {
		return secrets.Result{}, err
	}
	abs, err := filepath.Abs(root)
	if err != nil {
		return secrets.Result{}, err
	}
	cmd := exec.CommandContext(ctx, "git", append([]string{"-C", abs}, args...)...) //nolint:gosec // fixed git subcommands
	cmd.Stderr = os.Stderr
	pipe, err := cmd.StdoutPipe()
	if err != nil {
		return secrets.Result{}, err
	}
	if err := cmd.Start(); err != nil {
		return secrets.Result{}, fmt.Errorf("run git: %w", err)
	}
	res, scanErr := s.ScanPatch(ctx, pipe, cfg)
	_, _ = io.Copy(io.Discard, pipe)
	if err := cmd.Wait(); err != nil {
		return secrets.Result{}, fmt.Errorf("git %s: %w", args[0], err)
	}
	return res, scanErr
}
