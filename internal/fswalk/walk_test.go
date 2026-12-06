package fswalk

import (
	"context"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

func write(t *testing.T, root, rel string, data []byte) {
	t.Helper()
	p := filepath.Join(root, rel)
	if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, data, 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestWalkSkips(t *testing.T) {
	root := t.TempDir()
	write(t, root, "main.go", []byte("package main\n"))
	write(t, root, "node_modules/x/index.js", []byte("x"))
	write(t, root, ".git/config", []byte("x"))
	write(t, root, "app.min.js", []byte("x"))
	write(t, root, "logo.png", []byte("\x89PNG\r\n\x1a\n\x00\x00"))
	write(t, root, "big.txt", []byte(strings.Repeat("a", 5000)))
	write(t, root, "secret/keep.txt", []byte("keep"))
	write(t, root, "gen/out.go", []byte("x"))
	write(t, root, "gen/keep.go", []byte("x"))
	write(t, root, ".gitignore", []byte("gen/*\n!gen/keep.go\n*.log\n"))
	write(t, root, "a/b/debug.log", []byte("x"))
	if err := os.Symlink("/etc/passwd", filepath.Join(root, "link")); err != nil {
		t.Fatal(err)
	}

	var got []string
	err := Walk(context.Background(), root, Options{MaxFileBytes: 4096}, func(f File) error {
		got = append(got, f.Rel)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	sort.Strings(got)
	want := []string{".gitignore", "gen/keep.go", "main.go", "secret/keep.txt"}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("got %v want %v", got, want)
	}
}

func TestIsBinary(t *testing.T) {
	for _, tc := range []struct {
		in   string
		want bool
	}{
		{"hello\nworld\n", false},
		{"héllo ünïcode", false},
		{"a\x00b", true},
		{"\xff\xfe\xfd\xfc\xfb\xfa\xf9\xf8\xf7\xf6", true},
		{"", false},
	} {
		if got := IsBinary([]byte(tc.in)); got != tc.want {
			t.Errorf("IsBinary(%q) = %v", tc.in, got)
		}
	}
}

func TestMatcherDoubleStar(t *testing.T) {
	m := NewMatcher([]string{"docs/**/*.md", "/root.txt", "tmp/"})
	cases := map[string]bool{"docs/a/b/c.md": true, "docs/c.md": true, "x/docs/c.md": false, "root.txt": true, "a/root.txt": false}
	for p, want := range cases {
		if got := m.Match(p, false); got != want {
			t.Errorf("%s: %v", p, got)
		}
	}
	if !m.Match("a/tmp", true) || m.Match("a/tmp", false) {
		t.Error("dir-only pattern")
	}
}

func TestMatchPathChecksParents(t *testing.T) {
	m := NewMatcher([]string{"internal/x/testdata/", "build/"})
	if !m.MatchPath("internal/x/testdata/a.tsv") || !m.MatchPath("a/build/out.txt") || m.MatchPath("internal/x/a.go") {
		t.Fatal("MatchPath")
	}
}
