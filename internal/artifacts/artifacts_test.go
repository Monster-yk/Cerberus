package artifacts

import (
	"context"
	"os"
	"strings"
	"testing"
	"time"
)

func TestDir(t *testing.T) {
	d := Dir{Root: t.TempDir()}
	ctx := context.Background()
	if err := d.Put(ctx, "sboms/org/scan.cdx.json", []byte("{}"), "application/json"); err != nil {
		t.Fatal(err)
	}
	u, err := d.URL(ctx, "sboms/org/scan.cdx.json", time.Hour)
	if err != nil || !strings.HasPrefix(u, "file://") {
		t.Fatal(u, err)
	}
	b, err := os.ReadFile(strings.TrimPrefix(u, "file://"))
	if err != nil || string(b) != "{}" {
		t.Fatal(err)
	}
	for _, bad := range []string{"", "/etc/passwd", "../x", "a/../../b", `a\b`} {
		if err := d.Put(ctx, bad, nil, ""); err == nil {
			t.Errorf("key %q accepted", bad)
		}
	}
}

// TestMinIO runs against a real MinIO when CERBERUS_TEST_MINIO=host:port is set.
func TestMinIO(t *testing.T) {
	ep := os.Getenv("CERBERUS_TEST_MINIO")
	if ep == "" {
		t.Skip("set CERBERUS_TEST_MINIO to run")
	}
	ctx := context.Background()
	m, err := NewMinIO(ctx, MinIOConfig{Endpoint: ep, AccessKey: "minioadmin", SecretKey: "minioadmin", Bucket: "cerberus-test"})
	if err != nil {
		t.Fatal(err)
	}
	if err := m.Put(ctx, "t/a.json", []byte("{}"), "application/json"); err != nil {
		t.Fatal(err)
	}
	if u, err := m.URL(ctx, "t/a.json", time.Minute); err != nil || !strings.Contains(u, "X-Amz-Signature") {
		t.Fatal(u, err)
	}
}
