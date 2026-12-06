package workspace

import (
	"os"
	"path/filepath"
	"testing"
)

func TestNoLeftoversAfter100Jobs(t *testing.T) {
	base := t.TempDir()
	for i := 0; i < 100; i++ {
		ws, err := New(base, "job-")
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(ws.Src, "f"), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := ws.Remove(); err != nil {
			t.Fatal(err)
		}
	}
	entries, _ := os.ReadDir(base)
	if len(entries) != 0 {
		t.Fatalf("%d directories left behind", len(entries))
	}
}

func TestPrivatePermissions(t *testing.T) {
	ws, err := New(t.TempDir(), "job-")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ws.Remove() }()
	for _, p := range []string{ws.Root, ws.Src} {
		fi, err := os.Stat(p)
		if err != nil {
			t.Fatal(err)
		}
		if fi.Mode().Perm()&0o077 != 0 {
			t.Fatalf("%s is accessible to others: %v", p, fi.Mode())
		}
	}
}
