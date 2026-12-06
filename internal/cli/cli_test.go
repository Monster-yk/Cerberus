package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// fakeKey builds a fake AWS key ID at runtime so none is committed.
func fakeKey() string { return "AK" + "IA" + "Z7Q2M4K8P1X9R3T6" }

func run(t *testing.T, args ...string) (int, string, string) {
	t.Helper()
	var out, errb bytes.Buffer
	code := Run(context.Background(), args, &out, &errb)
	return code, out.String(), errb.String()
}

func TestScanSecretsFormats(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "app.env"), []byte("AWS_KEY="+fakeKey()+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	code, out, _ := run(t, "scan", "secrets", dir)
	if code != ExitFindings || !strings.Contains(out, "aws-access-key-id") || strings.Contains(out, fakeKey()) {
		t.Fatalf("table: code=%d out=%s", code, out)
	}
	code, out, _ = run(t, "scan", "secrets", "--format", "json", dir)
	var fs []map[string]any
	if code != ExitFindings || json.Unmarshal([]byte(out), &fs) != nil || len(fs) != 1 {
		t.Fatalf("json: code=%d out=%s", code, out)
	}
	code, out, _ = run(t, "scan", "secrets", "--format", "sarif", "--fail-on", "critical", dir)
	var doc map[string]any
	if code != ExitOK || json.Unmarshal([]byte(out), &doc) != nil || doc["version"] != "2.1.0" {
		t.Fatalf("sarif: code=%d", code)
	}
	if code, _, _ := run(t, "scan", "secrets", "--format", "xml", dir); code != ExitError {
		t.Fatal("bad format should be an error")
	}
	clean := t.TempDir()
	if code, out, _ := run(t, "scan", "secrets", clean); code != ExitOK || !strings.Contains(out, "No findings") {
		t.Fatalf("clean: %d %s", code, out)
	}
}

func TestStagedBlocksCommit(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}
	dir := t.TempDir()
	git := func(args ...string) {
		cmd := exec.Command("git", append([]string{"-C", dir, "-c", "user.email=t@example.invalid", "-c", "user.name=t"}, args...)...)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v %s", args, err, out)
		}
	}
	git("init", "-q")
	if err := os.WriteFile(filepath.Join(dir, "ok.txt"), []byte("hello\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	git("add", "ok.txt")
	if code, _, errs := run(t, "scan", "secrets", "--staged", dir); code != ExitOK {
		t.Fatalf("clean index: %d %s", code, errs)
	}
	git("commit", "-q", "-m", "init")
	if err := os.WriteFile(filepath.Join(dir, "cfg.env"), []byte("KEY="+fakeKey()+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	git("add", "cfg.env")
	if code, out, _ := run(t, "scan", "secrets", "--staged", dir); code != ExitFindings || !strings.Contains(out, "cfg.env:1") {
		t.Fatalf("staged key: %d %s", code, out)
	}
	// Commit it, delete it, and --since still finds it in history.
	git("commit", "-q", "-m", "oops")
	if err := os.Remove(filepath.Join(dir, "cfg.env")); err != nil {
		t.Fatal(err)
	}
	git("commit", "-q", "-am", "remove")
	if code, out, _ := run(t, "scan", "secrets", "--since", "HEAD~2", dir); code != ExitFindings || !strings.Contains(out, "cfg.env") {
		t.Fatalf("history: %d %s", code, out)
	}
	if code, _, _ := run(t, "scan", "secrets", "--since", "--output=/tmp/x", dir); code != ExitError {
		t.Fatal("ref injection should be rejected")
	}
}

func TestVersionAndUsage(t *testing.T) {
	if code, out, _ := run(t, "version"); code != ExitOK || !strings.Contains(out, "cerberus") {
		t.Fatal(out)
	}
	if code, _, _ := run(t); code != ExitError {
		t.Fatal("no args")
	}
	if code, _, _ := run(t, "scan", "nope"); code != ExitError {
		t.Fatal("unknown scanner")
	}
}
