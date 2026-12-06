package api

import (
	"net/http"
	"strconv"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"

	"github.com/Monster-yk/cerberus/internal/apperr"
)

// uuidParam reads a UUID path parameter. A malformed ID is reported as not
// found, so callers can't tell "bad format" from "doesn't exist".
func uuidParam(r *http.Request, name string) (uuid.UUID, error) {
	id, err := uuid.Parse(chi.URLParam(r, name))
	if err != nil {
		return uuid.Nil, apperr.ErrNotFound
	}
	return id, nil
}

// pageParams reads ?limit= and ?cursor=.
func pageParams(r *http.Request) (cursor string, limit int, err error) {
	q := r.URL.Query()
	if s := q.Get("limit"); s != "" {
		limit, err = strconv.Atoi(s)
		if err != nil || limit < 1 {
			return "", 0, apperr.Invalid("limit", "must be a positive integer")
		}
	}
	return q.Get("cursor"), limit, nil
}
