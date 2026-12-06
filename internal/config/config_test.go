package config

import (
	"strings"
	"testing"
)

func TestLoadDefaults(t *testing.T) {
	t.Setenv("DATABASE_URL", "postgres://x")
	c, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	if c.HTTPAddr != ":8080" || c.LogLevel != "info" || c.DefaultOrgSlug != "default" || c.RateLimitBurst != 20 {
		t.Fatalf("bad defaults: %+v", c)
	}
}

func TestLoadReportsAllErrorsWithoutValues(t *testing.T) {
	t.Setenv("DATABASE_URL", "")
	t.Setenv("RATE_LIMIT_RPS", "fast")
	t.Setenv("CORS_ALLOWED_ORIGINS", "*")
	t.Setenv("DB_MAX_CONNS", "s3cr3t-looking-value")

	_, err := Load()
	if err == nil {
		t.Fatal("want error")
	}
	msg := err.Error()
	for _, want := range []string{"DATABASE_URL", "RATE_LIMIT_RPS", "CORS_ALLOWED_ORIGINS", "DB_MAX_CONNS"} {
		if !strings.Contains(msg, want) {
			t.Errorf("error should mention %s: %s", want, msg)
		}
	}
	if strings.Contains(msg, "s3cr3t") {
		t.Errorf("error leaks a value: %s", msg)
	}
}

func TestCORSList(t *testing.T) {
	t.Setenv("DATABASE_URL", "postgres://x")
	t.Setenv("CORS_ALLOWED_ORIGINS", " https://a.example , http://localhost:5173 ,")
	c, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	if len(c.CORSOrigins) != 2 || c.CORSOrigins[0] != "https://a.example" {
		t.Fatalf("got %v", c.CORSOrigins)
	}
}
