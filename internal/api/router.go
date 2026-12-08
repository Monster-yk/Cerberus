// Package api wires HTTP routes to handlers for the Cerberus API service.
package api

import (
	"log/slog"
	"net/http"

	"github.com/go-chi/chi/v5"
	"github.com/go-chi/cors"
	"github.com/google/uuid"
	"go.opentelemetry.io/contrib/instrumentation/net/http/otelhttp"

	"github.com/Monster-yk/cerberus/internal/auth"
	"github.com/Monster-yk/cerberus/internal/httpx"
	"github.com/Monster-yk/cerberus/internal/quota"
	"github.com/Monster-yk/cerberus/internal/telemetry"
	"github.com/Monster-yk/cerberus/internal/tenant"
)

// Deps holds everything the router needs. main builds the real ones; tests pass fakes.
type Deps struct {
	Logger      *slog.Logger
	ReadyChecks []httpx.Check

	// OrgID is the tenant every request acts as when Auth is nil (tests and
	// single-tenant dev). With Auth set, the principal's org is used.
	OrgID uuid.UUID
	// Auth authenticates /v1 with sessions or API keys; nil uses OrgID.
	Auth *auth.Manager
	// OAuth serves /auth/github/*; nil disables browser login.
	OAuth *auth.GitHubOAuth
	// Dashboard backs the dashboard endpoints; nil leaves them unmounted.
	Dashboard DashboardStore
	// Web serves the dashboard SPA for every other GET; nil disables it.
	Web   http.Handler
	Repos RepoService
	Scans ScanService

	// CORSOrigins lists browser origins allowed to call the API (e.g. the dashboard).
	CORSOrigins []string
	// RateLimiter is optional; nil disables rate limiting.
	RateLimiter *httpx.RateLimiter
	// OrgLimiter enforces per-org API quotas after authentication; nil disables it.
	OrgLimiter *quota.Limiter
	// Assist enables AI explanations and autofix PRs; nil leaves them unmounted.
	Assist *Assist
}

// tenantScope scopes database access for the rest of the request to the
// principal's org, so Postgres row-level security backs up every org_id
// filter in the queries.
func tenantScope(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if org := auth.OrgID(r.Context()); org != uuid.Nil {
			r = r.WithContext(tenant.With(r.Context(), org))
		}
		next.ServeHTTP(w, r)
	})
}

// NewRouter builds the full HTTP handler for the API.
func NewRouter(d Deps) http.Handler {
	if d.Logger == nil {
		d.Logger = slog.Default()
	}

	r := chi.NewRouter()
	// Server spans for every request (continuing an incoming traceparent),
	// then latency metrics; both are named by route after routing.
	r.Use(otelhttp.NewMiddleware("http.server", otelhttp.WithFilter(func(req *http.Request) bool {
		return req.URL.Path != "/healthz" && req.URL.Path != "/readyz"
	})))
	r.Use(telemetry.HTTPMetrics)
	r.Use(httpx.RequestID)
	r.Use(httpx.WithLogger(d.Logger))
	r.Use(httpx.RequestLogger)
	r.Use(httpx.Recoverer)
	r.Use(httpx.SecurityHeaders)
	r.Use(cors.Handler(cors.Options{
		AllowedOrigins:   d.CORSOrigins,
		AllowedMethods:   []string{http.MethodGet, http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete, http.MethodOptions},
		AllowedHeaders:   []string{"Content-Type", "Authorization", "Idempotency-Key", "X-Request-ID", "X-Requested-By"},
		ExposedHeaders:   []string{"X-Request-ID", "Location", "Idempotent-Replayed", "Retry-After"},
		AllowCredentials: true,
		MaxAge:           300,
	}))

	if d.Web != nil {
		r.NotFound(d.Web.ServeHTTP)
	} else {
		r.NotFound(httpx.NotFound)
	}
	r.MethodNotAllowed(httpx.MethodNotAllowed)

	// Health and docs live outside /v1: no auth, no rate limit.
	r.Get("/healthz", httpx.Healthz)
	r.Get("/readyz", httpx.Readyz(d.ReadyChecks...))
	r.Get("/openapi.yaml", serveSpec)
	r.Get("/docs", serveDocs)

	if d.OAuth != nil && d.Auth != nil {
		r.Route("/auth", func(r chi.Router) {
			if d.RateLimiter != nil {
				r.Use(d.RateLimiter.Middleware)
			}
			r.Get("/github/login", d.OAuth.Login)
			r.Get("/github/callback", d.OAuth.Callback)
			r.Post("/logout", func(w http.ResponseWriter, r *http.Request) {
				if r.Header.Get("X-Requested-By") == "" {
					httpx.Forbidden(w, r, "Missing X-Requested-By header.")
					return
				}
				d.Auth.EndSession(w, r)
				w.WriteHeader(http.StatusNoContent)
			})
		})
	}

	r.Route("/v1", func(r chi.Router) {
		if d.RateLimiter != nil {
			r.Use(d.RateLimiter.Middleware)
		}
		if d.Auth != nil {
			r.Use(d.Auth.Middleware)
		} else {
			r.Use(auth.Static(d.OrgID))
		}
		r.Use(tenantScope)
		if d.OrgLimiter != nil {
			r.Use(d.OrgLimiter.Middleware)
		}
		if d.Dashboard != nil {
			dh := dash{st: d.Dashboard, sessions: d.Auth}
			dh.mount(r)
			if d.Assist != nil {
				assist{dash: dh, a: d.Assist}.mount(r)
			}
		}

		repo := repoHandlers{svc: d.Repos}
		scan := scanHandlers{svc: d.Scans}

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
