// Package api wires HTTP routes to handlers for the Cerberus API service.
package api

import (
	"log/slog"
	"net/http"

	"github.com/go-chi/chi/v5"
	"github.com/go-chi/cors"
	"github.com/google/uuid"

	"github.com/Monster-yk/cerberus/internal/httpx"
)

// Deps holds everything the router needs. main builds the real ones; tests pass fakes.
type Deps struct {
	Logger      *slog.Logger
	ReadyChecks []httpx.Check

	// OrgID is the tenant every request acts as until authentication lands (Phase 6).
	OrgID uuid.UUID
	Repos RepoService
	Scans ScanService

	// CORSOrigins lists browser origins allowed to call the API (e.g. the dashboard).
	CORSOrigins []string
	// RateLimiter is optional; nil disables rate limiting.
	RateLimiter *httpx.RateLimiter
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
	r.Use(httpx.SecurityHeaders)
	r.Use(cors.Handler(cors.Options{
		AllowedOrigins:   d.CORSOrigins,
		AllowedMethods:   []string{http.MethodGet, http.MethodPost, http.MethodPatch, http.MethodDelete, http.MethodOptions},
		AllowedHeaders:   []string{"Content-Type", "Authorization", "Idempotency-Key", "X-Request-ID"},
		ExposedHeaders:   []string{"X-Request-ID", "Location", "Idempotent-Replayed", "Retry-After"},
		AllowCredentials: true,
		MaxAge:           300,
	}))

	r.NotFound(httpx.NotFound)
	r.MethodNotAllowed(httpx.MethodNotAllowed)

	// Health and docs live outside /v1: no auth, no rate limit.
	r.Get("/healthz", httpx.Healthz)
	r.Get("/readyz", httpx.Readyz(d.ReadyChecks...))
	r.Get("/openapi.yaml", serveSpec)
	r.Get("/docs", serveDocs)

	r.Route("/v1", func(r chi.Router) {
		if d.RateLimiter != nil {
			r.Use(d.RateLimiter.Middleware)
		}

		repo := repoHandlers{svc: d.Repos, orgID: d.OrgID}
		scan := scanHandlers{svc: d.Scans, orgID: d.OrgID}

		r.Get("/repositories", repo.list)
		r.Post("/repositories", repo.create)
		r.Get("/repositories/{id}", repo.get)
		r.Patch("/repositories/{id}", repo.update)
		r.Delete("/repositories/{id}", repo.delete)
		r.Get("/repositories/{id}/scans", scan.listForRepo)
		r.Post("/repositories/{id}/scans", scan.create)
		r.Get("/scans/{id}", scan.get)
	})

	return r
}
