package image

import (
	"archive/tar"
	"bytes"
	"context"
	"io"
	"strings"
	"testing"

	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/empty"
	"github.com/google/go-containerregistry/pkg/v1/mutate"
	"github.com/google/go-containerregistry/pkg/v1/tarball"

	"github.com/Monster-yk/cerberus/internal/sca"
	"github.com/Monster-yk/cerberus/internal/sca/osv"
	"github.com/Monster-yk/cerberus/internal/scanner/secrets"
)

const dpkgStatus = `Package: libssl3
Status: install ok installed
Source: openssl (3.0.11-1~deb12u1)
Version: 3.0.11-1~deb12u1
Description: SSL
 continuation line

Package: bash
Status: install ok installed
Version: 5.2.15-2+b2
Source: bash (5.2.15-2)

Package: removed
Status: deinstall ok config-files
Version: 1.0
`

const apkDB = `P:musl
V:1.2.4-r2
o:musl
L:MIT

P:libcrypto3
V:3.1.4-r1
o:openssl
L:Apache-2.0
`

func layer(t *testing.T, files map[string]string) v1.Layer {
	t.Helper()
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	for name, body := range files {
		if err := tw.WriteHeader(&tar.Header{Name: name, Mode: 0o644, Size: int64(len(body)), Typeflag: tar.TypeReg}); err != nil {
			t.Fatal(err)
		}
		_, _ = tw.Write([]byte(body))
	}
	_ = tw.Close()
	b := buf.Bytes()
	l, err := tarball.LayerFromOpener(func() (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader(b)), nil })
	if err != nil {
		t.Fatal(err)
	}
	return l
}

func img(t *testing.T, ls ...v1.Layer) v1.Image {
	t.Helper()
	i, err := mutate.AppendLayers(empty.Image, ls...)
	if err != nil {
		t.Fatal(err)
	}
	return i
}

func TestAnalyzeDebian(t *testing.T) {
	key := "AKIA" + "Q3MZ7R2LKX9WJ4TB"
	im := img(t,
		layer(t, map[string]string{
			"etc/os-release":      "ID=debian\nVERSION_ID=\"12\"\nPRETTY_NAME=\"Debian GNU/Linux 12 (bookworm)\"\n",
			"var/lib/dpkg/status": dpkgStatus,
			"app/.env":            "AWS_ACCESS_KEY_ID=" + key + "\n",
		}),
		layer(t, map[string]string{"app/.wh..env": ""}), // deleted later: still in the image
	)
	rep, err := Analyze(context.Background(), "test", im, secrets.New(nil))
	if err != nil {
		t.Fatal(err)
	}
	if rep.OS.Ecosystem() != "Debian:12" || rep.Layers != 2 {
		t.Fatalf("os %+v layers %d", rep.OS, rep.Layers)
	}
	names := map[string]string{}
	for _, p := range rep.Packages {
		names[p.Name] = p.Version
	}
	if names["openssl"] != "3.0.11-1~deb12u1" || names["bash"] != "5.2.15-2" || names["removed"] != "" || len(names) != 2 {
		t.Errorf("packages %v", names)
	}
	if !strings.HasPrefix(rep.Packages[0].PURL, "pkg:deb/debian/") {
		t.Errorf("purl %s", rep.Packages[0].PURL)
	}
	if len(rep.Secrets) == 0 || rep.Secrets[0].File != "/app/.env" {
		t.Errorf("secrets %+v", rep.Secrets)
	}
}

func TestAnalyzeAlpineWhiteoutDB(t *testing.T) {
	im := img(t,
		layer(t, map[string]string{"etc/os-release": "ID=alpine\nVERSION_ID=3.19.1\n", "lib/apk/db/installed": apkDB}),
	)
	rep, err := Analyze(context.Background(), "a", im, nil)
	if err != nil {
		t.Fatal(err)
	}
	if rep.OS.Ecosystem() != "Alpine:v3.19" || len(rep.Packages) != 2 || rep.Packages[1].Name != "openssl" {
		t.Fatalf("%+v", rep)
	}
	// A whiteout of the package DB removes it.
	im2 := img(t,
		layer(t, map[string]string{"lib/apk/db/installed": apkDB}),
		layer(t, map[string]string{"lib/apk/db/.wh.installed": ""}),
	)
	rep2, _ := Analyze(context.Background(), "b", im2, nil)
	if len(rep2.Packages) != 0 {
		t.Errorf("whiteout ignored: %+v", rep2.Packages)
	}
}

func TestScanMatches(t *testing.T) {
	im := img(t, layer(t, map[string]string{"etc/os-release": "ID=debian\nVERSION_ID=12\n", "var/lib/dpkg/status": dpkgStatus}))
	adv := osv.Vuln{ID: "DSA-0001-1", Summary: "openssl bug", Affected: []osv.Affected{{
		Package: osv.Package{Ecosystem: "Debian:12", Name: "openssl"},
		Ranges:  []osv.Range{{Type: "ECOSYSTEM", Events: []osv.Event{{Introduced: "0"}, {Fixed: "3.0.13-1~deb12u1"}}}},
	}, {
		Package: osv.Package{Ecosystem: "Debian:11", Name: "bash"},
		Ranges:  []osv.Range{{Type: "ECOSYSTEM", Events: []osv.Event{{Introduced: "0"}, {Fixed: "9"}}}},
	}}}
	src := sca.SourceFunc(func(_ context.Context, qs []osv.Query) ([][]osv.Vuln, error) {
		out := make([][]osv.Vuln, len(qs))
		for i, q := range qs {
			if adv.AffectsVersion(q.Ecosystem, q.Name, q.Version) {
				out[i] = []osv.Vuln{adv}
			}
		}
		return out, nil
	})
	s := &Scanner{Source: src}
	res, err := s.Scan(context.Background(), "debian:12", im)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Matches) != 1 || res.Matches[0].Package.Name != "openssl" || res.Matches[0].FixVersion == "" && len(res.Matches[0].Fixed) == 0 {
		t.Fatalf("matches %+v", res.Matches)
	}
	if len(res.Findings) != 1 || res.Findings[0].Scanner != "image" || len(res.SBOM.Components) == 0 {
		t.Errorf("findings %+v sbom %d", res.Findings, len(res.SBOM.Components))
	}
}

func TestParsers(t *testing.T) {
	if o := ParseOSRelease([]byte("ID=ubuntu\nVERSION_ID=\"22.04\"\n")); o.Ecosystem() != "Ubuntu:22.04" {
		t.Error(o)
	}
	if (OS{ID: "fedora"}).Ecosystem() != "" {
		t.Error("fedora unsupported")
	}
	if ps := ParseDpkg([]byte("garbage\n\n\n"), ""); len(ps) != 0 {
		t.Error(ps)
	}
}

func FuzzParseDpkg(f *testing.F) {
	f.Add([]byte(dpkgStatus))
	f.Fuzz(func(_ *testing.T, b []byte) {
		_ = ParseDpkg(b, "Debian:12")
		_ = ParseApk(b, "Alpine:v3.19")
	})
}
