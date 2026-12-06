package sca

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/Monster-yk/cerberus/internal/sca/osv"
	"github.com/Monster-yk/cerberus/internal/scanner"
)

// monorepoLock writes a package-lock.json with n packages, each depending on
// the next few, like a big monorepo.
func monorepoLock(t testing.TB, n int) string {
	t.Helper()
	pkgs := map[string]any{"": map[string]any{"dependencies": map[string]string{"pkg-0": "1.0.0", "pkg-1": "1.0.0"}}}
	for i := range n {
		d := map[string]string{}
		for j := 1; j <= 3 && i+j < n; j++ {
			d[fmt.Sprintf("pkg-%d", i+j)] = "1.0.0"
		}
		pkgs[fmt.Sprintf("node_modules/pkg-%d", i)] = map[string]any{"version": fmt.Sprintf("1.%d.0", i%50), "license": "MIT", "dependencies": d}
	}
	b, err := json.Marshal(map[string]any{"lockfileVersion": 3, "packages": pkgs})
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "package-lock.json"), b, 0o600); err != nil {
		t.Fatal(err)
	}
	return dir
}

// slowSource matches a few packages, like a real advisory DB would.
var loadSource = memSource{vulns: []osv.Vuln{
	adv("GHSA-load", "npm", "pkg-42", "", "", ev("0", "1.43.0")),
}}

func TestLoad5000Packages(t *testing.T) {
	if testing.Short() {
		t.Skip("load test")
	}
	dir := monorepoLock(t, 5000)
	var before runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	start := time.Now()
	rep, err := (&Scanner{Source: loadSource}).Run(context.Background(), scanner.Input{Dir: dir})
	if err != nil {
		t.Fatal(err)
	}
	elapsed := time.Since(start)
	var after runtime.MemStats
	runtime.ReadMemStats(&after)
	t.Logf("5000 packages: %v, %.1f MB allocated, %d findings", elapsed, float64(after.TotalAlloc-before.TotalAlloc)/1e6, len(rep.Findings))
	if len(rep.Graph.Pkgs) != 5000 || len(rep.Matches) != 1 {
		t.Fatalf("pkgs=%d matches=%d", len(rep.Graph.Pkgs), len(rep.Matches))
	}
	if elapsed > 10*time.Second {
		t.Fatalf("too slow: %v", elapsed)
	}
}

func BenchmarkScan50000Packages(b *testing.B) {
	dir := monorepoLock(b, 50000)
	for b.Loop() {
		if _, err := (&Scanner{Source: loadSource}).Run(context.Background(), scanner.Input{Dir: dir}); err != nil {
			b.Fatal(err)
		}
	}
}
