package cli

import (
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/Monster-yk/cerberus/internal/image"
	"github.com/Monster-yk/cerberus/internal/sca"
	"github.com/Monster-yk/cerberus/internal/sca/osv"
	"github.com/Monster-yk/cerberus/internal/sca/sbom"
	"github.com/Monster-yk/cerberus/internal/scanner/secrets"
	"github.com/Monster-yk/cerberus/internal/store"
)

func init() { Register("image", scanImage) }

func scanImage(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("cerberus scan image", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var out Output
	out.Bind(fs)
	offline := fs.String("db", os.Getenv("CERBERUS_VULNDB_URL"), "Postgres URL of a Cerberus vulnerability mirror (sync the Debian/Alpine ecosystems first)")
	api := fs.String("osv-api", osv.DefaultAPI, "OSV API base URL (online mode)")
	sbomFile := fs.String("sbom", "", "also write a CycloneDX SBOM of the image to this file")
	noSecrets := fs.Bool("no-secrets", false, "skip the per-layer secret scan")
	if err := fs.Parse(args); err != nil {
		return ExitError
	}
	if fs.NArg() != 1 {
		_, _ = fmt.Fprintln(stderr, "usage: cerberus scan image [flags] <ref | image.tar | oci-layout-dir>")
		return ExitError
	}
	ref := fs.Arg(0)
	ctx, cancel := context.WithTimeout(ctx, 20*time.Minute)
	defer cancel()

	s := &image.Scanner{Version: Version}
	if !*noSecrets {
		s.Secrets = secrets.New(nil)
	}
	if *offline != "" {
		pool, err := store.NewPool(ctx, *offline, store.PoolOptions{MaxConns: 4})
		if err != nil {
			_, _ = fmt.Fprintln(stderr, "error: vulnerability DB:", err)
			return ExitError
		}
		defer pool.Close()
		st := store.New(pool)
		s.Source, s.Exploits = sca.SourceFunc(st.LookupVulns), st
	} else {
		c := osv.NewClient()
		c.BaseURL = *api
		s.Source = c
	}
	start := time.Now()
	img, err := image.Load(ctx, ref)
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "error: load image:", err)
		return ExitError
	}
	res, err := s.Scan(ctx, ref, img)
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "error:", err)
		return ExitError
	}
	if res.OS.Ecosystem() == "" {
		_, _ = fmt.Fprintf(stderr, "warning: OS %q is not supported for package matching (Debian, Ubuntu and Alpine are)\n", res.OS.ID)
	}
	if *sbomFile != "" {
		f, err := os.Create(*sbomFile)
		if err != nil {
			_, _ = fmt.Fprintln(stderr, "error:", err)
			return ExitError
		}
		werr := sbom.Write(f, res.SBOM)
		if cerr := f.Close(); werr == nil {
			werr = cerr
		}
		if werr != nil {
			_, _ = fmt.Fprintln(stderr, "error:", werr)
			return ExitError
		}
	}
	summary := fmt.Sprintf("%s %s, %d layer(s), %d OS package(s), %d vulnerable, %d secret(s), %s.",
		res.OS.ID, res.OS.VersionID, res.Layers, len(res.Packages), len(res.Matches), len(res.Secrets), time.Since(start).Round(time.Millisecond))
	code, err := out.Emit(stdout, res.Findings, summary)
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "error:", err)
		return ExitError
	}
	return code
}
