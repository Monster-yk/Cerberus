// Package config loads process configuration from environment variables.
package config

import (
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"
)

// Config holds configuration for every Cerberus binary; each one checks the parts it needs.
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

	// Pipeline services (Phase 3).
	NATSURL              string
	GRPCAddr             string // API's internal gRPC listener
	FindingsAddr         string // where workers/notifier reach the gRPC Findings service; empty = read Postgres directly
	InternalToken        string // shared bearer token for internal gRPC calls
	GitHubAPIURL         string
	GitHubAppID          int64
	GitHubPrivateKeyPath string
	GitHubWebhookSecret  string
	CheckName            string
	Scanners             []string      // scanners the scheduler fans out to
	WorkerConcurrency    int           // jobs per worker process
	OrgJobLimit          int           // running jobs per org across all workers
	JobTimeout           time.Duration // deadline for one scanner job
	MaxRepoBytes         int64         // cap on a downloaded repository tarball
	SandboxImage         string        // image for container-isolated scanners

	// Dependency scanning (Phase 5).
	VulnSource       string        // "mirror" (Postgres) or "osv" (api.osv.dev)
	VulnSyncInterval time.Duration // how often cmd/vulndb refreshes feeds
	VulnEcosystems   []string      // OSV ecosystems to mirror
	MinIOEndpoint    string        // host:port; empty disables artifact upload
	MinIOAccessKey   string
	MinIOSecretKey   string
	MinIOBucket      string
	MinIOSecure      bool

	// MetricsAddr serves Prometheus /metrics on an internal port ("" = off).
	MetricsAddr string

	// AI assistance and autofix (Phase 9).
	LLMProvider string // "" (off) or "ollama"
	LLMURL      string // Ollama base URL
	LLMModel    string
	Autofix     bool // open fix PRs through the GitHub App

	// Dashboard and auth (Phase 6).
	AuthMode           string // "github" (sessions + API keys) or "none" (single static org; dev only)
	PublicURL          string // external base URL, used for the OAuth redirect
	GitHubClientID     string
	GitHubClientSecret string
	SessionInsecure    bool          // allow cookies over plain http (localhost dev)
	SessionIdle        time.Duration // idle timeout
	SessionMaxAge      time.Duration // absolute lifetime
	SMTPAddr           string        // host:port for email alerts; empty disables
	SMTPFrom           string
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

	c.NATSURL = getenv("NATS_URL", "nats://localhost:4222")
	c.GRPCAddr = getenv("GRPC_ADDR", ":9090")
	c.FindingsAddr = os.Getenv("FINDINGS_ADDR")
	c.InternalToken = os.Getenv("INTERNAL_TOKEN")
	c.GitHubAPIURL = getenv("GITHUB_API_URL", "https://api.github.com")
	c.GitHubPrivateKeyPath = os.Getenv("GITHUB_APP_PRIVATE_KEY_PATH")
	c.GitHubWebhookSecret = os.Getenv("GITHUB_WEBHOOK_SECRET")
	c.CheckName = getenv("CHECK_NAME", "Cerberus")
	c.Scanners = splitList(getenv("SCANNERS", "secrets,deps,sast,iac"))
	c.SandboxImage = getenv("SANDBOX_IMAGE", "alpine:3.20")
	if v := os.Getenv("GITHUB_APP_ID"); v != "" {
		if c.GitHubAppID, err = strconv.ParseInt(v, 10, 64); err != nil || c.GitHubAppID <= 0 {
			errs = append(errs, errors.New("GITHUB_APP_ID must be a positive integer"))
		}
	}
	if c.WorkerConcurrency, err = strconv.Atoi(getenv("WORKER_CONCURRENCY", "4")); err != nil || c.WorkerConcurrency < 1 {
		errs = append(errs, errors.New("WORKER_CONCURRENCY must be a positive integer"))
	}
	if c.OrgJobLimit, err = strconv.Atoi(getenv("ORG_JOB_LIMIT", "4")); err != nil || c.OrgJobLimit < 1 {
		errs = append(errs, errors.New("ORG_JOB_LIMIT must be a positive integer"))
	}
	if c.JobTimeout, err = time.ParseDuration(getenv("JOB_TIMEOUT", "10m")); err != nil || c.JobTimeout <= 0 {
		errs = append(errs, errors.New("JOB_TIMEOUT must be a positive duration like 10m"))
	}
	if c.MaxRepoBytes, err = strconv.ParseInt(getenv("MAX_REPO_BYTES", "524288000"), 10, 64); err != nil || c.MaxRepoBytes <= 0 {
		errs = append(errs, errors.New("MAX_REPO_BYTES must be a positive integer"))
	}

	c.VulnSource = getenv("VULN_SOURCE", "mirror")
	if c.VulnSource != "mirror" && c.VulnSource != "osv" {
		errs = append(errs, errors.New("VULN_SOURCE must be mirror or osv"))
	}
	if c.VulnSyncInterval, err = time.ParseDuration(getenv("VULNDB_SYNC_INTERVAL", "6h")); err != nil || c.VulnSyncInterval < time.Minute {
		errs = append(errs, errors.New("VULNDB_SYNC_INTERVAL must be a duration of at least 1m"))
	}
	c.VulnEcosystems = splitList(getenv("VULNDB_ECOSYSTEMS", "Go,npm,PyPI,Maven,crates.io"))
	c.MetricsAddr = getenv("METRICS_ADDR", ":9464")
	c.LLMProvider = os.Getenv("LLM_PROVIDER")
	if c.LLMProvider != "" && c.LLMProvider != "ollama" {
		errs = append(errs, errors.New("LLM_PROVIDER must be empty (off) or ollama"))
	}
	c.LLMURL = getenv("LLM_URL", "http://127.0.0.1:11434")
	c.LLMModel = getenv("LLM_MODEL", "qwen2.5-coder:7b")
	if c.Autofix, err = strconv.ParseBool(getenv("AUTOFIX", "false")); err != nil {
		errs = append(errs, errors.New("AUTOFIX must be true or false"))
	}
	c.MinIOEndpoint = os.Getenv("MINIO_ENDPOINT")
	c.MinIOAccessKey = os.Getenv("MINIO_ACCESS_KEY")
	c.MinIOSecretKey = os.Getenv("MINIO_SECRET_KEY")
	c.MinIOBucket = getenv("MINIO_BUCKET", "cerberus-artifacts")
	if c.MinIOSecure, err = strconv.ParseBool(getenv("MINIO_SECURE", "false")); err != nil {
		errs = append(errs, errors.New("MINIO_SECURE must be true or false"))
	}

	c.AuthMode = getenv("AUTH_MODE", "none")
	c.PublicURL = strings.TrimRight(getenv("PUBLIC_URL", "http://localhost:8080"), "/")
	c.GitHubClientID = os.Getenv("GITHUB_CLIENT_ID")
	c.GitHubClientSecret = os.Getenv("GITHUB_CLIENT_SECRET")
	c.SMTPAddr = os.Getenv("SMTP_ADDR")
	c.SMTPFrom = getenv("SMTP_FROM", "cerberus@localhost")
	if c.SessionInsecure, err = strconv.ParseBool(getenv("SESSION_INSECURE", "false")); err != nil {
		errs = append(errs, errors.New("SESSION_INSECURE must be true or false"))
	}
	if c.SessionIdle, err = time.ParseDuration(getenv("SESSION_IDLE_TIMEOUT", "12h")); err != nil || c.SessionIdle < time.Minute {
		errs = append(errs, errors.New("SESSION_IDLE_TIMEOUT must be a duration of at least 1m"))
	}
	if c.SessionMaxAge, err = time.ParseDuration(getenv("SESSION_MAX_AGE", "168h")); err != nil || c.SessionMaxAge < c.SessionIdle {
		errs = append(errs, errors.New("SESSION_MAX_AGE must be a duration no shorter than SESSION_IDLE_TIMEOUT"))
	}
	switch c.AuthMode {
	case "none":
	case "github":
		if c.GitHubClientID == "" || c.GitHubClientSecret == "" {
			errs = append(errs, errors.New("AUTH_MODE=github requires GITHUB_CLIENT_ID and GITHUB_CLIENT_SECRET"))
		}
		if !strings.HasPrefix(c.PublicURL, "https://") && !c.SessionInsecure {
			errs = append(errs, errors.New("PUBLIC_URL must be https:// unless SESSION_INSECURE=true"))
		}
	default:
		errs = append(errs, errors.New("AUTH_MODE must be github or none"))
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

// RequireGitHubApp reports which GitHub App settings are missing.
func (c Config) RequireGitHubApp() error {
	var errs []error
	if c.GitHubAppID == 0 {
		errs = append(errs, errors.New("GITHUB_APP_ID is required"))
	}
	if c.GitHubPrivateKeyPath == "" {
		errs = append(errs, errors.New("GITHUB_APP_PRIVATE_KEY_PATH is required"))
	}
	return errors.Join(errs...)
}

// RequireWebhookSecret reports a missing or weak webhook secret.
func (c Config) RequireWebhookSecret() error {
	if len(c.GitHubWebhookSecret) < 16 {
		return errors.New("GITHUB_WEBHOOK_SECRET is required (at least 16 characters)")
	}
	return nil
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
