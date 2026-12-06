package app

import (
	"context"
	"log/slog"

	"github.com/go-chi/chi/v5"

	"github.com/Monster-yk/cerberus/internal/httpx"
)

// ServeHealth runs a tiny HTTP server with /healthz and /readyz for
// background services, so orchestrators can probe them.
func ServeHealth(ctx context.Context, addr string, log *slog.Logger, checks ...httpx.Check) error {
	r := chi.NewRouter()
	r.Use(httpx.RequestID, httpx.WithLogger(log), httpx.Recoverer)
	r.Get("/healthz", httpx.Healthz)
	r.Get("/readyz", httpx.Readyz(checks...))
	return Serve(ctx, NewServer(addr, r), log)
}
