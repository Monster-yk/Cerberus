package sandbox

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestHostConfigIsHardened(t *testing.T) {
	hc := HostConfig(Spec{SrcDir: "/tmp/src"})
	if hc.NetworkMode != "none" || !hc.ReadonlyRootfs {
		t.Fatal("network or rootfs not locked down")
	}
	if len(hc.CapDrop) != 1 || hc.CapDrop[0] != "ALL" {
		t.Fatalf("caps: %v", hc.CapDrop)
	}
	if len(hc.SecurityOpt) == 0 || hc.SecurityOpt[0] != "no-new-privileges:true" {
		t.Fatalf("secopt: %v", hc.SecurityOpt)
	}
	if hc.Memory == 0 || hc.MemorySwap != hc.Memory || hc.PidsLimit == nil || *hc.PidsLimit == 0 || hc.NanoCPUs == 0 {
		t.Fatalf("resources: %+v", hc.Resources)
	}
	if len(hc.Mounts) != 1 || !hc.Mounts[0].ReadOnly || hc.Mounts[0].Target != "/src" {
		t.Fatalf("mounts: %+v", hc.Mounts)
	}
	if hc.Privileged {
		t.Fatal("privileged")
	}
}

func TestParseFindings(t *testing.T) {
	fs, err := ParseFindings("tool", []byte(`[{"scanner":"secrets","rule_id":"r","severity":"high","file":"a"}]`))
	if err != nil || len(fs) != 1 || fs[0].Scanner != "tool" {
		t.Fatalf("%+v %v", fs, err)
	}
	if _, err := ParseFindings("tool", []byte("not json")); err == nil {
		t.Fatal("want error")
	}
	if fs, err := ParseFindings("tool", nil); err != nil || fs != nil {
		t.Fatal("empty output should be no findings")
	}
}

func TestCappedWriter(t *testing.T) {
	c := &capped{max: 4}
	if _, err := c.Write([]byte("abcdef")); !errors.Is(err, errCapped) || !c.over {
		t.Fatal("should refuse")
	}
	tr := &capped{max: 4, truncate: true}
	if n, err := tr.Write([]byte("abcdef")); err != nil || n != 6 || tr.String() != "abcd" {
		t.Fatalf("truncate: %q", tr.String())
	}
}

// --- Escape-attempt tests: need a Docker daemon, skipped otherwise. ---

const testImage = "alpine:3.20"

func dockerRunner(t *testing.T) *Runner {
	t.Helper()
	if testing.Short() {
		t.Skip("short mode")
	}
	r, err := New()
	if err != nil {
		t.Skipf("no docker client: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if err := r.Ping(ctx); err != nil {
		t.Skipf("docker unavailable: %v", err)
	}
	pctx, pcancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer pcancel()
	if err := r.EnsureImage(pctx, testImage); err != nil {
		t.Skipf("cannot pull %s: %v", testImage, err)
	}
	t.Cleanup(func() { _ = r.Close() })
	return r
}

func sh(script string) Spec {
	return Spec{Image: testImage, Cmd: []string{"sh", "-c", script}, Timeout: 30 * time.Second}
}

func TestEscapeNoNetwork(t *testing.T) {
	r := dockerRunner(t)
	res, err := r.Run(context.Background(), sh("wget -q -T 3 -O- http://1.1.1.1 && echo REACHED"))
	if err != nil {
		t.Fatal(err)
	}
	if res.ExitCode == 0 || string(res.Stdout) == "REACHED\n" {
		t.Fatal("container reached the network")
	}
}

func TestEscapeReadOnlyFilesystems(t *testing.T) {
	r := dockerRunner(t)
	src := t.TempDir()
	if err := os.WriteFile(filepath.Join(src, "code.go"), []byte("package x"), 0o644); err != nil {
		t.Fatal(err)
	}
	spec := sh(`touch /pwned 2>/dev/null && echo ROOT; touch /src/pwned 2>/dev/null && echo SRC; cat /src/code.go`)
	spec.SrcDir = src
	res, err := r.Run(context.Background(), spec)
	if err != nil {
		t.Fatal(err)
	}
	out := string(res.Stdout)
	if out != "package x" {
		t.Fatalf("wrote to a read-only filesystem or couldn't read src: %q", out)
	}
}

func TestEscapeMemoryLimit(t *testing.T) {
	r := dockerRunner(t)
	spec := sh("head -c 300m /dev/zero | tail")
	spec.Memory = 64 << 20
	_, err := r.Run(context.Background(), spec)
	if !errors.Is(err, ErrOOM) {
		t.Fatalf("want OOM kill, got %v", err)
	}
}

func TestEscapePidBomb(t *testing.T) {
	r := dockerRunner(t)
	spec := sh(`n=0; for i in $(seq 1 200); do sleep 5 & n=$((n+1)); done 2>/dev/null; echo started`)
	spec.Pids = 32
	res, err := r.Run(context.Background(), spec)
	if err != nil {
		t.Fatal(err)
	}
	// The shell cannot fork 200 children under a 32-PID limit.
	if res.ExitCode == 0 && string(res.Stdout) == "started\n" && len(res.Stderr) == 0 {
		t.Fatal("pid limit not enforced")
	}
}

func TestKillOnTimeout(t *testing.T) {
	r := dockerRunner(t)
	spec := sh("while true; do :; done")
	spec.Timeout = 2 * time.Second
	start := time.Now()
	_, err := r.Run(context.Background(), spec)
	if !errors.Is(err, ErrTimeout) || time.Since(start) > 20*time.Second {
		t.Fatalf("err=%v after %s", err, time.Since(start))
	}
}

func TestOversizedOutputRejected(t *testing.T) {
	r := dockerRunner(t)
	spec := sh("head -c 2000000 /dev/zero")
	spec.MaxOutput = 1 << 20
	if _, err := r.Run(context.Background(), spec); !errors.Is(err, ErrOutputTooLarge) {
		t.Fatalf("want ErrOutputTooLarge, got %v", err)
	}
}
