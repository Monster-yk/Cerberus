package cli

import (
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"time"

	"github.com/Monster-yk/cerberus/internal/dast"
)

func init() { Register("dast", scanDAST) }

func scanDAST(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("cerberus scan dast", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var out Output
	out.Bind(fs)
	hosts := fs.String("allow", "", "comma-separated hosts in scope (default: the target host); *.example.com wildcards allowed")
	prefix := fs.String("path-prefix", "", "only request paths under this prefix")
	exclude := fs.String("exclude", "", "comma-separated path prefixes never to request (added to /logout, /delete, ...)")
	token := fs.String("token", os.Getenv("CERBERUS_DAST_TOKEN"), "ownership verification token (published via /.well-known or DNS TXT)")
	rps := fs.Float64("rps", 5, "maximum requests per second")
	budget := fs.Int64("max-requests", 2000, "stop after this many requests")
	pages := fs.Int("max-pages", 200, "maximum pages to crawl")
	active := fs.Bool("active", false, "run safe active probes (XSS marker, SQL error, open redirect)")
	killFile := fs.String("kill-file", "", "stop immediately when this file exists")
	if err := fs.Parse(args); err != nil {
		return ExitError
	}
	if fs.NArg() != 1 {
		_, _ = fmt.Fprintln(stderr, "usage: cerberus scan dast [flags] <https://target/>\nOnly scan systems you own or are authorised to test. See docs/dast-ethics.md.")
		return ExitError
	}
	o := dast.Options{Target: fs.Arg(0), Token: *token, RPS: *rps, MaxRequests: *budget, MaxPages: *pages, Active: *active, KillFile: *killFile}
	o.Scope.PathPrefix = *prefix
	o.Scope.Hosts = split(*hosts)
	o.Scope.Exclude = split(*exclude)

	ctx, cancel := context.WithTimeout(ctx, time.Hour)
	defer cancel()
	// Ctrl-C is the kill switch: in-flight requests are cancelled at once.
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt)
	defer signal.Stop(sig)
	go func() {
		select {
		case <-sig:
			_, _ = fmt.Fprintln(stderr, "kill switch: stopping")
			cancel()
		case <-ctx.Done():
		}
	}()
	start := time.Now()
	rep, err := dast.Run(ctx, o, nil)
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "error:", err)
		return ExitError
	}
	if rep.Stopped != nil {
		_, _ = fmt.Fprintln(stderr, "warning: scan stopped early:", rep.Stopped)
	}
	summary := fmt.Sprintf("verified by %s; %d page(s), %d request(s) in %s.", rep.Verified, rep.Pages, rep.Requests, time.Since(start).Round(time.Millisecond))
	code, err := out.Emit(stdout, dast.Findings(rep.Alerts), summary)
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "error:", err)
		return ExitError
	}
	return code
}

func split(s string) []string {
	var out []string
	for _, x := range strings.Split(s, ",") {
		if x = strings.TrimSpace(x); x != "" {
			out = append(out, x)
		}
	}
	return out
}
