package secrets

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func BenchmarkRuleLoading(b *testing.B) {
	for b.Loop() {
		if _, err := ParseRules(defaultRules); err != nil {
			b.Fatal(err)
		}
	}
}

// BenchmarkScanLine measures the hot path on ordinary code lines.
func BenchmarkScanLine(b *testing.B) {
	lines := [][]byte{
		[]byte(`	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {`),
		[]byte(`	return fmt.Errorf("load config: %w", err)`),
		[]byte(`	password := os.Getenv("DB_PASSWORD")`),
	}
	ls := newLineScanner(sc)
	var n int64
	for _, l := range lines {
		n += int64(len(l))
	}
	b.SetBytes(n)
	for b.Loop() {
		for _, l := range lines {
			ls.scan(l)
		}
	}
}

// BenchmarkScanGoRoot scans $GOROOT/src (the Go standard library) and reports MB/s.
func BenchmarkScanGoRoot(b *testing.B) {
	out, err := exec.Command("go", "env", "GOROOT").Output()
	if err != nil {
		b.Skip("go env GOROOT failed")
	}
	root := filepath.Join(strings.TrimSpace(string(out)), "src")
	if _, err := os.Stat(root); err != nil {
		b.Skip("GOROOT/src not available")
	}
	var bytes int64
	for b.Loop() {
		res, err := sc.ScanDir(context.Background(), root)
		if err != nil {
			b.Fatal(err)
		}
		bytes = res.Bytes
	}
	b.SetBytes(bytes)
}

// BenchmarkScanDirWorkers shows throughput scaling with worker count.
func BenchmarkScanDirWorkers(b *testing.B) {
	root := b.TempDir()
	line := strings.Repeat("const x = compute(a, b) // regular code line\n", 2000)
	for i := range 200 {
		if err := os.WriteFile(filepath.Join(root, "f"+string(rune('a'+i%26))+strings.Repeat("x", i/26)+".go"), []byte(line), 0o600); err != nil {
			b.Fatal(err)
		}
	}
	for _, w := range []int{1, 2, 4, runtime.NumCPU()} {
		b.Run("workers="+itoa(w), func(b *testing.B) {
			s := New(nil)
			s.Workers = w
			var bytes int64
			for b.Loop() {
				res, err := s.ScanDir(context.Background(), root)
				if err != nil {
					b.Fatal(err)
				}
				bytes = res.Bytes
			}
			b.SetBytes(bytes)
		})
	}
}

func itoa(i int) string {
	if i < 10 {
		return string(rune('0' + i))
	}
	return itoa(i/10) + string(rune('0'+i%10))
}
