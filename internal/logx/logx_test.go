package logx

import (
	"bytes"
	"log/slog"
	"strings"
	"testing"
)

func TestRedactsSensitiveKeys(t *testing.T) {
	var buf bytes.Buffer
	l := New(&buf, "debug")
	l.Info("login",
		"user", "alice",
		"password", "hunter2",
		"GitHub_Token", "ghp_abc",
		"Authorization", "Bearer xyz",
		slog.Group("req", "api_key", "k-123", "path", "/v1"),
	)
	out := buf.String()
	for _, secret := range []string{"hunter2", "ghp_abc", "Bearer xyz", "k-123"} {
		if strings.Contains(out, secret) {
			t.Errorf("secret %q leaked: %s", secret, out)
		}
	}
	for _, keep := range []string{"alice", "/v1", Redacted} {
		if !strings.Contains(out, keep) {
			t.Errorf("expected %q in output: %s", keep, out)
		}
	}
}

func TestParseLevel(t *testing.T) {
	cases := map[string]slog.Level{"debug": slog.LevelDebug, "WARN": slog.LevelWarn, "": slog.LevelInfo, "nonsense": slog.LevelInfo}
	for in, want := range cases {
		if got := ParseLevel(in); got != want {
			t.Errorf("ParseLevel(%q) = %v want %v", in, got, want)
		}
	}
}

func TestLevelFilters(t *testing.T) {
	var buf bytes.Buffer
	New(&buf, "warn").Info("hidden")
	if buf.Len() != 0 {
		t.Fatalf("info logged at warn level: %s", buf.String())
	}
}
