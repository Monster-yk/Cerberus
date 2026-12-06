package cli

import (
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/Monster-yk/cerberus/internal/sca"
	"github.com/Monster-yk/cerberus/internal/sca/osv"
	"github.com/Monster-yk/cerberus/internal/sca/sbom"
	"github.com/Monster-yk/cerberus/internal/scanner"
	"github.com/Monster-yk/cerberus/internal/store"
)

func init() { Register("deps", scanDeps) }

func scanDeps(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("cerberus scan deps", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var out Output
	out.Bind(fs)
	offline := fs.String("db", os.Getenv("CERBERUS_VULNDB_URL"), "Postgres URL of a Cerberus vulnerability mirror; match offline instead of calling api.osv.dev")
	sbomFile := fs.String("sbom", "", "also write a CycloneDX SBOM to this file")
	api := fs.String("osv-api", osv.DefaultAPI, "OSV API base URL (online mode)")
	if err := fs.Parse(args); err != nil {
		return ExitError
	}
	root := "."
	if fs.NArg() > 0 {
		root = fs.Arg(0)
	}

	s := &sca.Scanner{Version: Version}
	if *offline != "" {
		pool, err := store.NewPool(ctx, *offline, store.PoolOptions{MaxConns: 4})
		if err != nil {
			_, _ = fmt.Fprintln(stderr, "error: vulnerability DB:", err)
			return ExitError
		}
		defer pool.Close()
		st := store.New(pool)
		s.Source = sca.SourceFunc(st.LookupVulns)
		s.Exploits = st
	} else {
		c := osv.NewClient()
		c.BaseURL = *api
		s.Source = c
	}

	ctx, cancel := context.WithTimeout(ctx, 10*time.Minute)
	defer cancel()
	rep, err := s.Run(ctx, scanner.Input{Dir: root})
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "error:", err)
		return ExitError
	}
	for file, perr := range rep.Lockfiles.Errors {
		_, _ = fmt.Fprintf(stderr, "warning: %s: %s\n", file, perr)
	}
	if *sbomFile != "" {
		f, err := os.Create(*sbomFile)
		if err != nil {
			_, _ = fmt.Fprintln(stderr, "error:", err)
			return ExitError
		}
		werr := sbom.Write(f, rep.SBOM)
		if cerr := f.Close(); werr == nil {
			werr = cerr
		}
		if werr != nil {
			_, _ = fmt.Fprintln(stderr, "error:", werr)
			return ExitError
		}
	}
	summary := fmt.Sprintf("%d lockfile(s), %d package(s), %d vulnerable match(es).",
		len(rep.Lockfiles.Files), len(rep.Graph.Pkgs), len(rep.Matches))
	code, err := out.Emit(stdout, rep.Findings, summary)
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "error:", err)
	}
	return code
}
