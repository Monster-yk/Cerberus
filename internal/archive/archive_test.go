package archive

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type entry struct {
	name     string
	typ      byte
	body     string
	size     int64 // header size; defaults to len(body)
	linkname string
}

func build(t *testing.T, entries ...entry) *bytes.Buffer {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for _, e := range entries {
		typ := e.typ
		if typ == 0 {
			typ = tar.TypeReg
		}
		size := e.size
		if size == 0 && typ == tar.TypeReg {
			size = int64(len(e.body))
		}
		if err := tw.WriteHeader(&tar.Header{Name: e.name, Typeflag: typ, Size: size, Mode: 0o644, Linkname: e.linkname}); err != nil {
			t.Fatal(err)
		}
		if typ == tar.TypeReg {
			if _, err := tw.Write([]byte(e.body)); err != nil && !errors.Is(err, tar.ErrWriteTooLong) {
				t.Fatal(err)
			}
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	return &buf
}

func TestExtractsGitHubTarball(t *testing.T) {
	dest := t.TempDir()
	buf := build(t,
		entry{name: "acme-api-abc123/", typ: tar.TypeDir},
		entry{name: "acme-api-abc123/main.go", body: "package main"},
		entry{name: "acme-api-abc123/internal/x/x.go", body: "package x"},
	)
	res, err := ExtractTarGz(buf, dest, DefaultLimits, true)
	if err != nil {
		t.Fatal(err)
	}
	if res.Files != 2 {
		t.Fatalf("files = %d", res.Files)
	}
	b, err := os.ReadFile(filepath.Join(dest, "internal", "x", "x.go"))
	if err != nil || string(b) != "package x" {
		t.Fatalf("content: %q %v", b, err)
	}
}

func TestRejectsHostileArchives(t *testing.T) {
	cases := []struct {
		name    string
		entries []entry
		lim     Limits
		wantErr error
	}{
		{"zip-slip dotdot", []entry{{name: "../../etc/passwd", body: "x"}}, DefaultLimits, ErrUnsafePath},
		{"zip-slip nested", []entry{{name: "a/../../escape.txt", body: "x"}}, DefaultLimits, ErrUnsafePath},
		{"absolute path", []entry{{name: "/etc/cron.d/evil", body: "x"}}, DefaultLimits, ErrUnsafePath},
		{"windows drive", []entry{{name: `C:\Windows\evil`, body: "x"}}, DefaultLimits, ErrUnsafePath},
		{"backslash slip", []entry{{name: `..\..\evil`, body: "x"}}, DefaultLimits, ErrUnsafePath},
		{"total bomb", []entry{{name: "a", body: strings.Repeat("A", 600)}, {name: "b", body: strings.Repeat("B", 600)}}, Limits{MaxTotalBytes: 1000}, ErrTooLarge},
		{"single file bomb", []entry{{name: "big", body: strings.Repeat("A", 2000)}}, Limits{MaxFileBytes: 1000}, ErrTooLarge},
		{"too many files", []entry{{name: "a", body: "1"}, {name: "b", body: "2"}, {name: "c", body: "3"}}, Limits{MaxFiles: 2}, ErrTooMany},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			parent := t.TempDir()
			dest := filepath.Join(parent, "dest")
			if err := os.Mkdir(dest, 0o755); err != nil {
				t.Fatal(err)
			}
			_, err := ExtractTarGz(build(t, tc.entries...), dest, tc.lim, false)
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("want %v, got %v", tc.wantErr, err)
			}
			// Nothing may appear outside dest.
			items, _ := os.ReadDir(parent)
			if len(items) != 1 {
				t.Fatalf("files escaped: %v", items)
			}
		})
	}
}

func TestSymlinksAreNeverCreated(t *testing.T) {
	parent := t.TempDir()
	dest := filepath.Join(parent, "dest")
	if err := os.Mkdir(dest, 0o755); err != nil {
		t.Fatal(err)
	}
	// Classic two-step escape: link "evil" -> parent dir, then write evil/pwned.
	buf := build(t,
		entry{name: "evil", typ: tar.TypeSymlink, linkname: parent},
		entry{name: "evil/pwned", body: "owned"},
		entry{name: "hard", typ: tar.TypeLink, linkname: "/etc/passwd"},
	)
	res, err := ExtractTarGz(buf, dest, DefaultLimits, false)
	if err != nil {
		t.Fatal(err)
	}
	if res.SkippedLinks != 2 {
		t.Errorf("skipped links = %d", res.SkippedLinks)
	}
	if _, err := os.Stat(filepath.Join(parent, "pwned")); err == nil {
		t.Fatal("wrote through symlink")
	}
	if fi, err := os.Lstat(filepath.Join(dest, "evil")); err == nil && fi.Mode()&os.ModeSymlink != 0 {
		t.Fatal("symlink was created")
	}
}

func TestLyingHeaderCannotWriteMore(t *testing.T) {
	dest := t.TempDir()
	buf := build(t, entry{name: "f", body: "abc", size: 3})
	res, err := ExtractTarGz(buf, dest, DefaultLimits, false)
	if err != nil || res.Bytes != 3 {
		t.Fatalf("res=%+v err=%v", res, err)
	}
}

func TestNotGzip(t *testing.T) {
	if _, err := ExtractTarGz(strings.NewReader("plain text"), t.TempDir(), DefaultLimits, false); err == nil {
		t.Fatal("want error")
	}
}

func FuzzSafeJoin(f *testing.F) {
	for _, s := range []string{"a/b", "../x", "/abs", `..\x`, "a/../../b", "C:/x", "ok/./file"} {
		f.Add(s)
	}
	root := f.TempDir()
	f.Fuzz(func(t *testing.T, name string) {
		target, err := safeJoin(root, name)
		if err != nil {
			return
		}
		rel, err := filepath.Rel(root, target)
		if err != nil || strings.HasPrefix(rel, "..") {
			t.Fatalf("%q escaped to %q", name, target)
		}
	})
}
