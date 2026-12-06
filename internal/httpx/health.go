package httpx

import (
	"context"
	"net/http"
	"time"
)

// readyTimeout bounds how long all readiness checks may take together.
const readyTimeout = 2 * time.Second

// Check is a named readiness probe, for example a database ping.
type Check struct {
	Name string
	Fn   func(context.Context) error
}

// Healthz reports that the process is alive. It never touches dependencies.
func Healthz(w http.ResponseWriter, _ *http.Request) {
	WriteJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

// Readyz returns a handler that runs every check under a shared timeout and
// answers 503 naming the first failing check. Error details are only logged.
func Readyz(checks ...Check) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		ctx, cancel := context.WithTimeout(r.Context(), readyTimeout)
		defer cancel()

		for _, c := range checks {
			if err := c.Fn(ctx); err != nil {
				LoggerFrom(r.Context()).Warn("readiness check failed", "check", c.Name, "err", err)
				WriteJSON(w, http.StatusServiceUnavailable, map[string]string{
					"status": "unavailable",
					"check":  c.Name,
				})
				return
			}
		}
		WriteJSON(w, http.StatusOK, map[string]string{"status": "ok"})
	}
}
