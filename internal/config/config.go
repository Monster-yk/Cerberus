// Package config loads process configuration from environment variables.
package config

import (
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
)

// Config holds the configuration values for the API service.
type Config struct {
	HTTPAddr    string
	DatabaseURL string
	LogLevel    string

	// DefaultOrgSlug is the tenant used until authentication exists.
	DefaultOrgSlug string
	// CORSOrigins are the browser origins allowed to call the API.
	CORSOrigins []string
	// RateLimitRPS and RateLimitBurst configure the per-IP token bucket; RPS 0 disables it.
	RateLimitRPS   float64
	RateLimitBurst int
	// DBMaxConns caps this process's share of Postgres connections.
	DBMaxConns int32
	// AutoMigrate applies pending migrations at startup (handy in dev).
	AutoMigrate bool
}

// Load reads the environment, applies defaults, and reports every problem at
// once. Error messages name variables, never their values.
func Load() (Config, error) {
	var errs []error

	c := Config{
		HTTPAddr:       getenv("HTTP_ADDR", ":8080"),
		DatabaseURL:    os.Getenv("DATABASE_URL"),
		LogLevel:       getenv("LOG_LEVEL", "info"),
		DefaultOrgSlug: getenv("DEFAULT_ORG_SLUG", "default"),
		CORSOrigins:    splitList(getenv("CORS_ALLOWED_ORIGINS", "http://localhost:5173")),
	}

	if c.DatabaseURL == "" {
		errs = append(errs, errors.New("DATABASE_URL is required"))
	}

	var err error
	if c.RateLimitRPS, err = strconv.ParseFloat(getenv("RATE_LIMIT_RPS", "10"), 64); err != nil || c.RateLimitRPS < 0 {
		errs = append(errs, errors.New("RATE_LIMIT_RPS must be a non-negative number"))
	}
	if c.RateLimitBurst, err = strconv.Atoi(getenv("RATE_LIMIT_BURST", "20")); err != nil || c.RateLimitBurst < 1 {
		errs = append(errs, errors.New("RATE_LIMIT_BURST must be a positive integer"))
	}
	maxConns, err := strconv.ParseInt(getenv("DB_MAX_CONNS", "10"), 10, 32)
	if err != nil || maxConns < 1 {
		errs = append(errs, errors.New("DB_MAX_CONNS must be a positive integer"))
	}
	c.DBMaxConns = int32(maxConns)
	if c.AutoMigrate, err = strconv.ParseBool(getenv("AUTO_MIGRATE", "false")); err != nil {
		errs = append(errs, errors.New("AUTO_MIGRATE must be true or false"))
	}

	for _, o := range c.CORSOrigins {
		if o == "*" {
			errs = append(errs, errors.New("CORS_ALLOWED_ORIGINS must not be * (credentials are allowed)"))
		} else if !strings.HasPrefix(o, "http://") && !strings.HasPrefix(o, "https://") {
			errs = append(errs, fmt.Errorf("CORS_ALLOWED_ORIGINS entry %q must start with http:// or https://", o))
		}
	}

	return c, errors.Join(errs...)
}

func getenv(key, def string) string {
	if v, ok := os.LookupEnv(key); ok && v != "" {
		return v
	}
	return def
}

func splitList(s string) []string {
	var out []string
	for _, p := range strings.Split(s, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}
