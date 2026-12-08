package cli

import (
	"context"
	"flag"
	"fmt"
	"io"
	"time"

	"github.com/Monster-yk/cerberus/internal/scanner"
	"github.com/Monster-yk/cerberus/internal/scanner/iac"
)

func init() { Register("iac", scanIaC) }

func scanIaC(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("cerberus scan iac", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var out Output
	out.Bind(fs)
	if err := fs.Parse(args); err != nil {
		return ExitError
	}
	root := "."
	if fs.NArg() > 0 {
		root = fs.Arg(0)
	}
	start := time.Now()
	findings, err := iac.Scanner{}.Scan(ctx, scanner.Input{Dir: root})
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "error:", err)
		return ExitError
	}
	code, err := out.Emit(stdout, findings, fmt.Sprintf("%d IaC rule(s), scanned in %s.", len(iac.Rules), time.Since(start).Round(time.Millisecond)))
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "error:", err)
		return ExitError
	}
	return code
}
