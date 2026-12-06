package app

import (
	"context"
	"log/slog"

	"github.com/Monster-yk/cerberus/internal/artifacts"
	"github.com/Monster-yk/cerberus/internal/config"
	"github.com/Monster-yk/cerberus/internal/sca"
	"github.com/Monster-yk/cerberus/internal/sca/osv"
	"github.com/Monster-yk/cerberus/internal/store"
)

// Artifacts returns the configured object store, or nil when MinIO is not configured.
func Artifacts(ctx context.Context, cfg config.Config, log *slog.Logger) (artifacts.Store, error) {
	if cfg.MinIOEndpoint == "" {
		log.Info("MINIO_ENDPOINT not set; artifacts will not be uploaded")
		return nil, nil
	}
	return artifacts.NewMinIO(ctx, artifacts.MinIOConfig{
		Endpoint: cfg.MinIOEndpoint, AccessKey: cfg.MinIOAccessKey, SecretKey: cfg.MinIOSecretKey,
		Bucket: cfg.MinIOBucket, Secure: cfg.MinIOSecure,
	})
}

// DepsScanner builds the dependency scanner for the worker.
func DepsScanner(cfg config.Config, st *store.Store, blobs artifacts.Store, log *slog.Logger) *sca.Scanner {
	s := &sca.Scanner{Store: st, Exploits: st, Blobs: blobs, Logger: log, Version: "server"}
	if cfg.VulnSource == "osv" {
		s.Source = osv.NewClient()
	} else {
		s.Source = sca.SourceFunc(st.LookupVulns)
	}
	return s
}
