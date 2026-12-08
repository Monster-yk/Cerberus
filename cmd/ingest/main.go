// Package main runs the ingest service: it receives GitHub webhooks and
// turns them into ScanRequested messages through the transactional outbox.
package main

import (
	"context"
	"log/slog"
	"time"

	"github.com/go-chi/chi/v5"
	"go.opentelemetry.io/contrib/instrumentation/net/http/otelhttp"

	"github.com/Monster-yk/cerberus/internal/app"
	"github.com/Monster-yk/cerberus/internal/config"
	"github.com/Monster-yk/cerberus/internal/httpx"
	"github.com/Monster-yk/cerberus/internal/ingest"
	"github.com/Monster-yk/cerberus/internal/outbox"
	"github.com/Monster-yk/cerberus/internal/store"
	"github.com/Monster-yk/cerberus/internal/telemetry"
)

func main() {
	app.Main("ingest", run)
}

func run(ctx context.Context, cfg config.Config, log *slog.Logger) error {
	if err := cfg.RequireWebhookSecret(); err != nil {
		return err
	}
	pool, err := app.OpenDB(ctx, cfg, log)
	if err != nil {
		return err
	}
	defer pool.Close()
	st := store.New(pool)

	q, err := app.OpenQueue(ctx, cfg, "cerberus-ingest")
	if err != nil {
		return err
	}
	defer q.Close()

	relay := &outbox.Relay{Store: st, Publisher: q, Logger: log}
	go relay.Run(ctx)
	go pruneDeliveries(ctx, st, log)

	r := chi.NewRouter()
	// The webhook span is the root of each scan's trace: webhook -> outbox ->
	// scheduler -> worker -> notifier.
	r.Use(otelhttp.NewMiddleware("webhook"), telemetry.HTTPMetrics)
	r.Use(httpx.RequestID, httpx.WithLogger(log), httpx.RequestLogger, httpx.Recoverer)
	r.NotFound(httpx.NotFound)
	r.Get("/healthz", httpx.Healthz)
	r.Get("/readyz", httpx.Readyz(
		httpx.Check{Name: "postgres", Fn: st.Ping},
		httpx.Check{Name: "nats", Fn: q.Ping},
	))
	r.Method("POST", "/webhooks/github", ingest.Handler{
		Secret: []byte(cfg.GitHubWebhookSecret),
		Store:  ingest.PGStore{Store: st},
	})

	return app.Serve(ctx, app.NewServer(cfg.HTTPAddr, r), log)
}

// pruneDeliveries forgets delivery IDs older than a week; GitHub only
// redelivers recent events.
func pruneDeliveries(ctx context.Context, st *store.Store, log *slog.Logger) {
	t := time.NewTicker(time.Hour)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if n, err := st.PruneDeliveries(ctx, time.Now().Add(-7*24*time.Hour)); err != nil {
				log.Warn("prune deliveries failed", "err", err)
			} else if n > 0 {
				log.Info("pruned webhook deliveries", "count", n)
			}
		}
	}
}
