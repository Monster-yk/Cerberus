package main

import (
	"net/http"
	"strings"

	"github.com/go-chi/chi/v5"

	"github.com/Monster-yk/cerberus/internal/httpx"
)

// CreateRepoRequest is the body for POST /v1/repositories.
type CreateRepoRequest struct {
	Name string `json:"name"`
	URL  string `json:"url"`
}

// Validate checks required fields and length limits.
func (r CreateRepoRequest) Validate() []httpx.FieldError {
	var errs []httpx.FieldError

	switch name := strings.TrimSpace(r.Name); {
	case name == "":
		errs = append(errs, httpx.FieldError{Field: "name", Message: "required"})
	case len(name) > 100:
		errs = append(errs, httpx.FieldError{Field: "name", Message: "must be at most 100 characters"})
	}

	switch url := strings.TrimSpace(r.URL); {
	case url == "":
		errs = append(errs, httpx.FieldError{Field: "url", Message: "required"})
	case len(url) > 2048:
		errs = append(errs, httpx.FieldError{Field: "url", Message: "must be at most 2048 characters"})
	}

	return errs
}

func listRepositories(w http.ResponseWriter, _ *http.Request) {
	httpx.WriteJSON(w, http.StatusOK, []string{})
}

func getRepository(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	httpx.WriteJSON(w, http.StatusOK, map[string]string{"id": id})
}

func createRepository(w http.ResponseWriter, r *http.Request) {
	var input CreateRepoRequest

	fieldErrors := httpx.DecodeJSONWithValidation(w, r, &input)
	if len(fieldErrors) > 0 {
		httpx.BadRequest(
			w,
			r,
			"One or more fields failed validation",
			fieldErrors,
		)
		return
	}
	httpx.WriteJSON(w, http.StatusCreated, input)
}
