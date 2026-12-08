// Package main starts the Cerberus API service.
package main

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/google/uuid"
	"google.golang.org/grpc"
	"google.golang.org/grpc/health"
	healthpb "google.golang.org/grpc/health/grpc_health_v1"

	"github.com/Monster-yk/cerberus/internal/api"
	"github.com/Monster-yk/cerberus/internal/app"
	"github.com/Monster-yk/cerberus/internal/auth"
	"github.com/Monster-yk/cerberus/internal/autofix"
	"github.com/Monster-yk/cerberus/internal/config"
	findingsv1 "github.com/Monster-yk/cerberus/internal/gen/cerberus/findings/v1"
	"github.com/Monster-yk/cerberus/internal/grpcx"
	"github.com/Monster-yk/cerberus/internal/httpx"
	"github.com/Monster-yk/cerberus/internal/llm"
	"github.com/Monster-yk/cerberus/internal/logx"
	"github.com/Monster-yk/cerberus/internal/notifier"
	"github.com/Monster-yk/cerberus/internal/quota"
	"github.com/Monster-yk/cerberus/internal/repos"
	"github.com/Monster-yk/cerberus/internal/scans"
	"github.com/Monster-yk/cerberus/internal/store"
	"github.com/Monster-yk/cerberus/web"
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
	defer app.StartTelemetry(ctx, cfg, "cerberus-api", logger)()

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
	repoSvc.Quota = func(ctx context.Context, org uuid.UUID) error { return st.CheckRepoQuota(ctx, org, quota.Defaults) }
	scanSvc := scans.NewService(st, st.RepositoryExists)
	scanSvc.Quota = func(ctx context.Context, org uuid.UUID) error { return st.CheckScanQuota(ctx, org, quota.Defaults) }

	var limiter *httpx.RateLimiter
	if cfg.RateLimitRPS > 0 {
		limiter = httpx.NewRateLimiter(cfg.RateLimitRPS, cfg.RateLimitBurst)
		go limiter.Run(ctx)
	}

	deps := api.Deps{
		Logger:      logger,
		ReadyChecks: []httpx.Check{{Name: "postgres", Fn: st.Ping}},
		OrgID:       orgID,
		Repos:       repoSvc,
		Scans:       scanSvc,
		Dashboard:   st,
		Web:         web.Handler(),
		CORSOrigins: cfg.CORSOrigins,
		RateLimiter: limiter,
		OrgLimiter:  quota.NewLimiter(st),
	}
	deps.Assist = assist(cfg, st, logger)
	if cfg.AuthMode == "github" {
		deps.Auth = &auth.Manager{Store: st, IdleTimeout: cfg.SessionIdle, MaxAge: cfg.SessionMaxAge, Insecure: cfg.SessionInsecure}
		deps.OAuth = &auth.GitHubOAuth{
			ClientID: cfg.GitHubClientID, ClientSecret: cfg.GitHubClientSecret,
			RedirectURL: cfg.PublicURL + "/auth/github/callback", APIURL: cfg.GitHubAPIURL,
			Users: st, Sessions: deps.Auth,
		}
		go pruneSessions(ctx, st, cfg.SessionIdle, logger)
	} else {
		logger.Warn("AUTH_MODE=none: every request acts as the default org with the owner role; do not expose this")
	}
	go refreshStats(ctx, st, logger)
	handler := api.NewRouter(deps)

	srv := &http.Server{
		Addr:              cfg.HTTPAddr,
		Handler:           handler,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
		ReadHeaderTimeout: 5 * time.Second,
		MaxHeaderBytes:    1 << 20,
	}

	// Internal gRPC Findings service.
	if cfg.InternalToken == "" {
		logger.Warn("INTERNAL_TOKEN is empty; gRPC Findings service is unauthenticated")
	}
	grpcSrv := grpc.NewServer(grpcx.ServerInterceptors(logger, cfg.InternalToken))
	findingsv1.RegisterFindingsServiceServer(grpcSrv, &grpcx.Server{Findings: notifier.PGFindings{Store: st}, Store: st})
	healthpb.RegisterHealthServer(grpcSrv, health.NewServer())
	grpcLis, err := net.Listen("tcp", cfg.GRPCAddr)
	if err != nil {
		return err
	}
	defer grpcSrv.GracefulStop()
	go func() {
		logger.Info("grpc server starting", "addr", cfg.GRPCAddr)
		if err := grpcSrv.Serve(grpcLis); err != nil {
			logger.Error("grpc server stopped", "err", err)
		}
	}()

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

func pruneSessions(ctx context.Context, st *store.Store, idle time.Duration, log *slog.Logger) {
	t := time.NewTicker(time.Hour)
	defer t.Stop()
	for {
		if n, err := st.PruneSessions(ctx, time.Now().Add(-idle)); err != nil {
			log.Warn("prune sessions", "err", err)
		} else if n > 0 {
			log.Info("pruned sessions", "count", n)
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// refreshStats keeps the trend materialized view fresh. CONCURRENTLY lets
// readers continue; several API replicas refreshing is harmless.
func refreshStats(ctx context.Context, st *store.Store, log *slog.Logger) {
	t := time.NewTicker(15 * time.Minute)
	defer t.Stop()
	for {
		if err := st.RefreshStats(ctx); err != nil && ctx.Err() == nil {
			log.Warn("refresh finding stats", "err", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// assist builds the optional AI-explanation and autofix services.
func assist(cfg config.Config, st *store.Store, log *slog.Logger) *api.Assist {
	a := &api.Assist{Store: st}
	if cfg.LLMProvider == "ollama" {
		a.Explainer = &llm.Explainer{
			Provider: &llm.Ollama{BaseURL: cfg.LLMURL, Model: cfg.LLMModel, HTTP: httpx.NewClient(120 * time.Second)},
			Cache:    store.ExplanationCache{S: st},
		}
		log.Info("AI explanations enabled", "provider", cfg.LLMProvider, "model", cfg.LLMModel)
	}
	if cfg.Autofix {
		gh, err := app.GitHubClient(cfg)
		if err != nil {
			log.Warn("AUTOFIX=true but the GitHub App is not configured; autofix disabled", "err", err)
		} else {
			a.Fixes = &autofix.Service{GH: gh}
		}
	}
	return a
}
