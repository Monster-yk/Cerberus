package api

import (
	"errors"
	"net/http"

	"github.com/Monster-yk/cerberus/internal/apperr"
	"github.com/Monster-yk/cerberus/internal/httpx"
	"github.com/Monster-yk/cerberus/internal/quota"
)

// writeError maps service errors to problem responses. Unknown errors are
// logged with the request ID and returned as a generic 500.
func writeError(w http.ResponseWriter, r *http.Request, err error) {
	var invalid *apperr.InvalidError
	switch {
	case errors.As(err, &invalid):
		httpx.BadRequest(w, r, "One or more fields failed validation",
			[]httpx.FieldError{{Field: invalid.Field, Message: invalid.Message}})
	case errors.Is(err, apperr.ErrNotFound):
		httpx.NotFound(w, r)
	case errors.Is(err, apperr.ErrUnauthorized):
		httpx.Unauthorized(w, r)
	case errors.Is(err, apperr.ErrForbidden):
		httpx.Forbidden(w, r, "Your role does not allow this action.")
	case errors.Is(err, quota.ErrExceeded):
		httpx.WriteProblem(w, r, http.StatusTooManyRequests, "Quota exceeded", err.Error(), nil)
	case errors.Is(err, apperr.ErrConflict):
		httpx.Conflict(w, r, "The request conflicts with an existing resource.")
	default:
		httpx.LoggerFrom(r.Context()).Error("request failed", "err", err)
		httpx.Internal(w, r)
	}
}
