// Package app holds the startup plumbing shared by every Cerberus binary:
// config, logger, signal handling, database and queue connections, and a
// small HTTP server for health endpoints.
package app

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/Monster-yk/cerberus/internal/config"
	"github.com/Monster-yk/cerberus/internal/logx"
	"github.com/Monster-yk/cerberus/internal/queue"
	"github.com/Monster-yk/cerberus/internal/store"
	"github.com/Monster-yk/cerberus/internal/telemetry"
)

// Main runs fn with a cancellable context and exits non-zero on error.
func Main(name string, fn func(ctx context.Context, cfg config.Config, log *slog.Logger) error) {
	cfg, err := config.Load()
	if err != nil {
		slog.Error("invalid configuration", "service", name, "err", err)
		os.Exit(1)
	}
	log := logx.New(os.Stdout, cfg.LogLevel).With("service", name)
	slog.SetDefault(log)

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	shutdown := StartTelemetry(ctx, cfg, "cerberus-"+name, log)
	defer shutdown()

	if err := fn(ctx, cfg, log); err != nil && !errors.Is(err, context.Canceled) {
		log.Error("exited with error", "err", err)
		stop()
		os.Exit(1)
	}
	log.Info("stopped")
}

// Version is set at build time (-ldflags "-X .../internal/app.Version=v1.2.3").
var Version = "dev"

// StartTelemetry sets up tracing and the internal /metrics listener. The
// returned function flushes spans and stops the listener.
func StartTelemetry(ctx context.Context, cfg config.Config, service string, log *slog.Logger) func() {
	flush, err := telemetry.Setup(ctx, service, Version)
	if err != nil {
		log.Warn("tracing disabled", "err", err)
		flush = func(context.Context) error { return nil }
	}
	var srv *http.Server
	if cfg.MetricsAddr != "" {
		srv = telemetry.Serve(cfg.MetricsAddr)
		log.Info("metrics listening", "addr", cfg.MetricsAddr)
	}
	return func() {
		sctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = flush(sctx)
		if srv != nil {
			_ = srv.Shutdown(sctx)
		}
	}
}

// OpenDB connects the pool and, if configured, applies migrations.
func OpenDB(ctx context.Context, cfg config.Config, log *slog.Logger) (*pgxpool.Pool, error) {
	pool, err := store.NewPool(ctx, cfg.DatabaseURL, store.PoolOptions{MaxConns: cfg.DBMaxConns})
	if err != nil {
		return nil, err
	}
	if cfg.AutoMigrate {
		if err := store.MigrateUp(ctx, pool); err != nil {
			pool.Close()
			return nil, err
		}
		log.Info("migrations applied")
	}
	return pool, nil
}

// OpenQueue connects to NATS JetStream.
func OpenQueue(ctx context.Context, cfg config.Config, name string) (*queue.Conn, error) {
	return queue.Connect(ctx, cfg.NATSURL, name)
}

// Serve runs srv until ctx is cancelled, then shuts it down gracefully.
func Serve(ctx context.Context, srv *http.Server, log *slog.Logger) error {
	errCh := make(chan error, 1)
	go func() {
		log.Info("http listening", "addr", srv.Addr)
		errCh <- srv.ListenAndServe()
	}()
	select {
	case err := <-errCh:
		if errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		return err
	case <-ctx.Done():
	}
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := srv.Shutdown(shutdownCtx); err != nil {
		return err
	}
	if err := <-errCh; !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

// NewServer applies the standard timeouts to a handler.
func NewServer(addr string, h http.Handler) *http.Server {
	return &http.Server{
		Addr:              addr,
		Handler:           h,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
		ReadHeaderTimeout: 5 * time.Second,
		MaxHeaderBytes:    1 << 20,
	}
}
