// Package api wires HTTP routes to handlers for the Cerberus API service.
package api

import (
	"log/slog"
	"net/http"

	"github.com/go-chi/chi/v5"

	"github.com/Monster-yk/cerberus/internal/httpx"
)

// Deps holds everything the router needs. main builds it; tests build fakes.
type Deps struct {
	Logger      *slog.Logger
	ReadyChecks []httpx.Check
}

// NewRouter builds the full HTTP handler for the API.
func NewRouter(d Deps) http.Handler {
	if d.Logger == nil {
		d.Logger = slog.Default()
	}

	r := chi.NewRouter()
	r.Use(httpx.RequestID)
	r.Use(httpx.WithLogger(d.Logger))
	r.Use(httpx.RequestLogger)
	r.Use(httpx.Recoverer)

	r.NotFound(httpx.NotFound)
	r.MethodNotAllowed(httpx.MethodNotAllowed)

	// Health endpoints live outside /v1 so they never need auth.
	r.Get("/healthz", httpx.Healthz)
	r.Get("/readyz", httpx.Readyz(d.ReadyChecks...))

	r.Route("/v1", func(r chi.Router) {
		r.Get("/repositories", listRepositories)
		r.Post("/repositories", createRepository)
		r.Get("/repositories/{id}", getRepository)
	})

	return r
}
