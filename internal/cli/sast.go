package cli

import (
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/Monster-yk/cerberus/internal/scanner"
	"github.com/Monster-yk/cerberus/internal/scanner/sast"
	"github.com/Monster-yk/cerberus/internal/scanner/sast/rules"
)

func init() { Register("code", scanCode) }

// loadRules returns the built-in rules, or the rules in dir when set.
func loadRules(dir string) (*rules.Set, error) {
	if dir == "" {
		return rules.LoadBuiltin()
	}
	return rules.Load(os.DirFS(dir))
}

func scanCode(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("cerberus scan code", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var out Output
	out.Bind(fs)
	rulesDir := fs.String("rules", "", "directory of rule YAML (with models/) to use instead of the built-in rules")
	only := fs.String("only", "", "comma-separated rule ids to run")
	noTaint := fs.Bool("no-taint", false, "skip the data-flow analysis (pattern rules only)")
	if err := fs.Parse(args); err != nil {
		return ExitError
	}
	root := "."
	if fs.NArg() > 0 {
		root = fs.Arg(0)
	}
	rs, err := loadRules(*rulesDir)
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "error: rules:", err)
		return ExitError
	}
	var ids []string
	if *only != "" {
		for _, id := range strings.Split(*only, ",") {
			id = strings.TrimSpace(id)
			if rs.Get(id) == nil {
				_, _ = fmt.Fprintf(stderr, "error: unknown rule %q (see `cerberus rules list`)\n", id)
				return ExitError
			}
			ids = append(ids, id)
		}
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Minute)
	defer cancel()
	start := time.Now()
	sc := sast.New(rs, sast.Options{Only: ids, NoTaint: *noTaint})
	findings, err := sc.Scan(ctx, scanner.Input{Dir: root})
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "error:", err)
		return ExitError
	}
	summary := fmt.Sprintf("%d rule(s), scanned in %s.", len(rs.Rules), time.Since(start).Round(time.Millisecond))
	code, err := out.Emit(stdout, findings, summary)
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "error:", err)
		return ExitError
	}
	return code
}

// runRules implements `cerberus rules list|test`.
func runRules(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 || (args[0] != "list" && args[0] != "test") {
		_, _ = fmt.Fprintln(stderr, "usage: cerberus rules list [--rules dir] | cerberus rules test [dir]")
		return ExitError
	}
	fs := flag.NewFlagSet("cerberus rules "+args[0], flag.ContinueOnError)
	fs.SetOutput(stderr)
	rulesDir := fs.String("rules", "", "rule directory (default: built-in rules)")
	if err := fs.Parse(args[1:]); err != nil {
		return ExitError
	}
	if args[0] == "test" && fs.NArg() > 0 {
		*rulesDir = fs.Arg(0)
	}
	rs, err := loadRules(*rulesDir)
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "error: rules:", err)
		return ExitError
	}
	if args[0] == "list" {
		tw := tabwriter.NewWriter(stdout, 0, 0, 2, ' ', 0)
		_, _ = fmt.Fprintln(tw, "ID\tSEVERITY\tMODE\tCWE\tTITLE")
		for _, r := range rs.Rules {
			_, _ = fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\n", r.ID, r.Severity, r.Mode, r.CWE, r.Title)
		}
		_ = tw.Flush()
		return ExitOK
	}
	if *rulesDir == "" {
		_, _ = fmt.Fprintln(stderr, "error: rules test needs the rule directory (test files live in <lang>/testdata/)")
		return ExitError
	}
	res, err := sast.TestRules(ctx, rs, os.DirFS(*rulesDir))
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "error:", err)
		return ExitError
	}
	failed, checked := 0, 0
	for _, r := range res {
		checked += r.Checked
		for _, f := range r.Failures {
			failed++
			_, _ = fmt.Fprintln(stdout, "FAIL", f)
		}
	}
	_, _ = fmt.Fprintf(stdout, "%d file(s), %d annotation(s), %d failure(s)\n", len(res), checked, failed)
	if failed > 0 || len(res) == 0 {
		return ExitFindings
	}
	return ExitOK
}
