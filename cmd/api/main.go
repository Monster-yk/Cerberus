// Package main starts the Cerberus API service.
package main

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/Monster-yk/cerberus/internal/api"
	"github.com/Monster-yk/cerberus/internal/config"
	"github.com/Monster-yk/cerberus/internal/httpx"
	"github.com/Monster-yk/cerberus/internal/logx"
	"github.com/Monster-yk/cerberus/internal/repos"
	"github.com/Monster-yk/cerberus/internal/scans"
	"github.com/Monster-yk/cerberus/internal/store"
)

func main() {
	if err := run(); err != nil {
		slog.Error("api exited with error", "err", err)
		os.Exit(1)
	}
}

// run holds the real startup so deferred cleanups execute before os.Exit.
func run() error {
	// Config first so a bad environment fails fast.
	cfg, err := config.Load()
	if err != nil {
		slog.Error("invalid configuration", "err", err)
		return err
	}

	logger := logx.New(os.Stdout, cfg.LogLevel)
	slog.SetDefault(logger)

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	// Database
	pool, err := store.NewPool(ctx, cfg.DatabaseURL, store.PoolOptions{MaxConns: cfg.DBMaxConns})
	if err != nil {
		return err
	}
	defer pool.Close()

	if cfg.AutoMigrate {
		if err := store.MigrateUp(ctx, pool); err != nil {
			return err
		}
		logger.Info("migrations applied")
	}

	st := store.New(pool)
	orgID, err := st.EnsureOrg(ctx, cfg.DefaultOrgSlug, cfg.DefaultOrgSlug)
	if err != nil {
		return err
	}

	// Services (handler -> service -> store)
	repoSvc := repos.NewService(st)
	scanSvc := scans.NewService(st, st.RepositoryExists)

	var limiter *httpx.RateLimiter
	if cfg.RateLimitRPS > 0 {
		limiter = httpx.NewRateLimiter(cfg.RateLimitRPS, cfg.RateLimitBurst)
		go limiter.Run(ctx)
	}

	handler := api.NewRouter(api.Deps{
		Logger:      logger,
		ReadyChecks: []httpx.Check{{Name: "postgres", Fn: st.Ping}},
		OrgID:       orgID,
		Repos:       repoSvc,
		Scans:       scanSvc,
		CORSOrigins: cfg.CORSOrigins,
		RateLimiter: limiter,
	})

	srv := &http.Server{
		Addr:              cfg.HTTPAddr,
		Handler:           handler,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
		ReadHeaderTimeout: 5 * time.Second,
		MaxHeaderBytes:    1 << 20,
	}

	errCh := make(chan error, 1)
	go func() {
		logger.Info("server starting", "addr", cfg.HTTPAddr)
		errCh <- srv.ListenAndServe()
	}()

	select {
	case err := <-errCh:
		if !errors.Is(err, http.ErrServerClosed) {
			return err
		}
		return nil
	case <-ctx.Done():
	}

	logger.Info("shutting down")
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
