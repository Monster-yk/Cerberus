// Package image scans container images without running them: it reads the
// layer tarballs, finds the OS package database (dpkg or apk), matches the
// packages against OSV distro advisories, and looks for secrets in every
// layer (including files a later layer deleted, which are still in the
// image).
package image

import (
	"archive/tar"
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"sort"
	"strings"

	"github.com/google/go-containerregistry/pkg/authn"
	"github.com/google/go-containerregistry/pkg/name"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/layout"
	"github.com/google/go-containerregistry/pkg/v1/remote"
	"github.com/google/go-containerregistry/pkg/v1/tarball"

	"github.com/Monster-yk/cerberus/internal/finding"
	"github.com/Monster-yk/cerberus/internal/sca/deps"
	"github.com/Monster-yk/cerberus/internal/scanner/secrets"
)

// Limits keep a hostile image from exhausting memory or time.
const (
	maxDBBytes     = 64 << 20 // package database files
	maxSecretBytes = 1 << 20  // files checked for secrets
	maxLayers      = 256
)

// OS identifies the distribution from /etc/os-release.
type OS struct {
	ID        string `json:"id"`         // debian, ubuntu, alpine, ...
	VersionID string `json:"version_id"` // 12, 22.04, 3.20.1
	Pretty    string `json:"pretty_name,omitempty"`
}

// Ecosystem is the OSV ecosystem for the distribution ("" if unsupported).
func (o OS) Ecosystem() string {
	switch o.ID {
	case "debian":
		major, _, _ := strings.Cut(o.VersionID, ".")
		if major == "" {
			return "Debian"
		}
		return "Debian:" + major
	case "ubuntu":
		return "Ubuntu:" + o.VersionID
	case "alpine":
		parts := strings.SplitN(o.VersionID, ".", 3)
		if len(parts) >= 2 {
			return "Alpine:v" + parts[0] + "." + parts[1]
		}
		return "Alpine"
	}
	return ""
}

// Report is what Analyze found.
type Report struct {
	Ref      string            `json:"ref"`
	Digest   string            `json:"digest"`
	OS       OS                `json:"os"`
	Packages []deps.Package    `json:"packages"`
	Secrets  []finding.Finding `json:"secrets"`
	Layers   int               `json:"layers"`
}

// Load opens an image: a `docker save` tarball, an OCI layout directory,
// or a registry reference (using the local Docker credentials).
func Load(ctx context.Context, ref string) (v1.Image, error) {
	if st, err := os.Stat(ref); err == nil {
		if st.IsDir() {
			idx, err := layout.ImageIndexFromPath(ref)
			if err != nil {
				return nil, fmt.Errorf("oci layout: %w", err)
			}
			m, err := idx.IndexManifest()
			if err != nil {
				return nil, err
			}
			if len(m.Manifests) == 0 {
				return nil, errors.New("oci layout: empty index")
			}
			return idx.Image(m.Manifests[0].Digest)
		}
		return tarball.ImageFromPath(ref, nil)
	}
	r, err := name.ParseReference(ref)
	if err != nil {
		return nil, err
	}
	return remote.Image(r, remote.WithContext(ctx), remote.WithAuthFromKeychain(authn.DefaultKeychain))
}

type fileState struct {
	data  []byte
	layer int
}

// Analyze reads every layer of img.
func Analyze(ctx context.Context, ref string, img v1.Image, sec *secrets.Scanner) (Report, error) {
	rep := Report{Ref: ref}
	if d, err := img.Digest(); err == nil {
		rep.Digest = d.String()
	}
	layers, err := img.Layers()
	if err != nil {
		return rep, err
	}
	if len(layers) > maxLayers {
		return rep, fmt.Errorf("image has %d layers (max %d)", len(layers), maxLayers)
	}
	rep.Layers = len(layers)
	files := map[string]fileState{} // interesting paths, last writer wins
	for i, l := range layers {
		if err := ctx.Err(); err != nil {
			return rep, err
		}
		rc, err := l.Uncompressed()
		if err != nil {
			return rep, fmt.Errorf("layer %d: %w", i, err)
		}
		digest, _ := l.Digest()
		err = readLayer(rc, i, digest.String(), files, sec, &rep)
		_ = rc.Close()
		if err != nil {
			return rep, fmt.Errorf("layer %d: %w", i, err)
		}
	}
	if f, ok := files["etc/os-release"]; ok {
		rep.OS = ParseOSRelease(f.data)
	} else if f, ok := files["usr/lib/os-release"]; ok {
		rep.OS = ParseOSRelease(f.data)
	}
	eco := rep.OS.Ecosystem()
	var pkgs []deps.Package
	if f, ok := files["var/lib/dpkg/status"]; ok {
		pkgs = append(pkgs, ParseDpkg(f.data, eco)...)
	}
	for p, f := range files {
		if strings.HasPrefix(p, "var/lib/dpkg/status.d/") { // distroless
			pkgs = append(pkgs, ParseDpkg(f.data, eco)...)
		}
	}
	if f, ok := files["lib/apk/db/installed"]; ok {
		pkgs = append(pkgs, ParseApk(f.data, eco)...)
	}
	sort.Slice(pkgs, func(i, j int) bool { return pkgs[i].Key() < pkgs[j].Key() })
	rep.Packages = dedupe(pkgs)
	finding.AssignFingerprints(rep.Secrets)
	return rep, nil
}

func dedupe(ps []deps.Package) []deps.Package {
	out := ps[:0]
	seen := map[string]bool{}
	for _, p := range ps {
		if !seen[p.Key()] {
			seen[p.Key()] = true
			out = append(out, p)
		}
	}
	return out
}

func interesting(p string) bool {
	switch p {
	case "etc/os-release", "usr/lib/os-release", "var/lib/dpkg/status", "lib/apk/db/installed":
		return true
	}
	return strings.HasPrefix(p, "var/lib/dpkg/status.d/") && !strings.HasSuffix(p, ".md5sums")
}

// skipSecrets: paths where matches are almost always vendor test data.
func skipSecrets(p string) bool {
	for _, pre := range []string{"usr/share/", "usr/lib/python", "usr/local/lib/python", "usr/include/", "proc/", "sys/", "var/lib/dpkg/", "lib/apk/", "etc/ssl/certs/", "usr/share/ca-certificates/"} {
		if strings.HasPrefix(p, pre) {
			return true
		}
	}
	return strings.Contains(p, "/node_modules/") || strings.Contains(p, "/site-packages/") || strings.Contains(p, "/testdata/")
}

func readLayer(r io.Reader, idx int, digest string, files map[string]fileState, sec *secrets.Scanner, rep *Report) error {
	tr := tar.NewReader(r)
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
		p := strings.TrimPrefix(path.Clean("/"+h.Name), "/")
		dir, base := path.Split(p)
		if strings.HasPrefix(base, ".wh.") { // whiteout: a later layer deleted it
			if base == ".wh..wh..opq" {
				for k := range files {
					if strings.HasPrefix(k, dir) {
						delete(files, k)
					}
				}
			} else {
				delete(files, dir+strings.TrimPrefix(base, ".wh."))
			}
			continue
		}
		if h.Typeflag != tar.TypeReg {
			continue
		}
		wantDB := interesting(p) && h.Size <= maxDBBytes
		wantSec := sec != nil && h.Size <= maxSecretBytes && !skipSecrets(p)
		if !wantDB && !wantSec {
			continue
		}
		limit := int64(maxSecretBytes)
		if wantDB {
			limit = maxDBBytes
		}
		b, err := io.ReadAll(io.LimitReader(tr, limit))
		if err != nil {
			return err
		}
		if wantDB {
			files[p] = fileState{data: b, layer: idx}
		}
		if wantSec && !binary(b) {
			rep.Secrets = append(rep.Secrets, scanSecrets(sec, p, b, idx, digest)...)
		}
	}
}

func binary(b []byte) bool {
	n := min(len(b), 8000)
	return bytes.IndexByte(b[:n], 0) >= 0
}

func scanSecrets(sec *secrets.Scanner, p string, b []byte, layer int, digest string) []finding.Finding {
	var out []finding.Finding
	sc := bufio.NewScanner(bytes.NewReader(b))
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	ln := 0
	for sc.Scan() {
		ln++
		for _, id := range sec.ScanLine(sc.Bytes()) {
			out = append(out, finding.Finding{
				Scanner: "image", RuleID: "image.secret." + id, Title: "Secret in image layer",
				Severity: finding.High, File: "/" + p, StartLine: ln, EndLine: ln,
				Message:     fmt.Sprintf("%s matched in layer %d (%s). Deleting the file in a later layer does not remove it from the image.", id, layer, short(digest)),
				Remediation: "Rotate the credential, then rebuild without it (use build secrets: RUN --mount=type=secret).",
				CWE:         "CWE-798",
			})
		}
	}
	return out
}

func short(d string) string {
	if len(d) > 19 {
		return d[:19]
	}
	return d
}

// ParseOSRelease reads an os-release(5) file.
func ParseOSRelease(b []byte) OS {
	var o OS
	for _, l := range strings.Split(string(b), "\n") {
		k, v, ok := strings.Cut(strings.TrimSpace(l), "=")
		if !ok {
			continue
		}
		v = strings.Trim(v, `"'`)
		switch k {
		case "ID":
			o.ID = v
		case "VERSION_ID":
			o.VersionID = v
		case "PRETTY_NAME":
			o.Pretty = v
		}
	}
	return o
}

func pkg(eco, name, ver, src, license string) deps.Package {
	p := deps.Package{Ecosystem: eco, Name: name, Version: ver, Direct: true, Source: src, License: license}
	p.Fill()
	return p
}

// ParseDpkg reads /var/lib/dpkg/status. OSV's Debian advisories are keyed
// by *source* package, so binary packages are reported under their source
// name and version (libssl3 -> openssl).
func ParseDpkg(b []byte, eco string) []deps.Package {
	if eco == "" {
		eco = "Debian"
	}
	var out []deps.Package
	for _, stanza := range strings.Split(strings.ReplaceAll(string(b), "\r\n", "\n"), "\n\n") {
		f := map[string]string{}
		var last string
		for _, l := range strings.Split(stanza, "\n") {
			if strings.HasPrefix(l, " ") || strings.HasPrefix(l, "\t") {
				continue // continuation (Description, Conffiles)
			}
			k, v, ok := strings.Cut(l, ":")
			if ok {
				last = k
				f[k] = strings.TrimSpace(v)
			}
		}
		_ = last
		if f["Package"] == "" || f["Version"] == "" {
			continue
		}
		if st := f["Status"]; st != "" && !strings.HasSuffix(st, " installed") {
			continue
		}
		name, ver := f["Package"], f["Version"]
		if src := f["Source"]; src != "" {
			s, sv, hasV := strings.Cut(src, " ")
			name = s
			if hasV {
				ver = strings.Trim(strings.TrimSpace(sv), "()")
			}
		}
		out = append(out, pkg(eco, name, ver, "/var/lib/dpkg/status", ""))
	}
	return out
}

// ParseApk reads /lib/apk/db/installed (P: name, V: version, o: origin).
func ParseApk(b []byte, eco string) []deps.Package {
	if eco == "" {
		eco = "Alpine"
	}
	var out []deps.Package
	for _, stanza := range strings.Split(string(b), "\n\n") {
		f := map[string]string{}
		for _, l := range strings.Split(stanza, "\n") {
			if len(l) > 2 && l[1] == ':' {
				if _, dup := f[l[:1]]; !dup {
					f[l[:1]] = l[2:]
				}
			}
		}
		name := f["o"]
		if name == "" {
			name = f["P"]
		}
		if name == "" || f["V"] == "" {
			continue
		}
		out = append(out, pkg(eco, name, f["V"], "/lib/apk/db/installed", f["L"]))
	}
	return out
}
