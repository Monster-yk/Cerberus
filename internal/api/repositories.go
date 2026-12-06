package api

import (
	"context"
	"net/http"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/Monster-yk/cerberus/internal/auth"
	"github.com/Monster-yk/cerberus/internal/httpx"
	"github.com/Monster-yk/cerberus/internal/page"
	"github.com/Monster-yk/cerberus/internal/repos"
)

// RepoService is what the repository handlers need. Defined here, where it is used.
type RepoService interface {
	Create(ctx context.Context, orgID uuid.UUID, in repos.CreateInput) (repos.Repository, error)
	Get(ctx context.Context, orgID, id uuid.UUID) (repos.Repository, error)
	List(ctx context.Context, orgID uuid.UUID, cursor string, limit int) (page.Page[repos.Repository], error)
	Delete(ctx context.Context, orgID, id uuid.UUID) error
	SetFailOn(ctx context.Context, orgID, id uuid.UUID, failOn string) (repos.Repository, error)
}

// UpdateRepoRequest is the body for PATCH /v1/repositories/{id}.
type UpdateRepoRequest struct {
	FailOn string `json:"fail_on"`
}

// Validate checks required fields.
func (r UpdateRepoRequest) Validate() []httpx.FieldError {
	if r.FailOn == "" {
		return []httpx.FieldError{{Field: "fail_on", Message: "required"}}
	}
	return nil
}

// CreateRepoRequest is the body for POST /v1/repositories.
type CreateRepoRequest struct {
	Name          string `json:"name"`
	URL           string `json:"url"`
	DefaultBranch string `json:"default_branch"`
}

// Validate checks presence and length; the service checks URL semantics.
func (r CreateRepoRequest) Validate() []httpx.FieldError {
	var errs []httpx.FieldError
	if len(strings.TrimSpace(r.Name)) > 200 {
		errs = append(errs, httpx.FieldError{Field: "name", Message: "must be at most 200 characters"})
	}
	switch u := strings.TrimSpace(r.URL); {
	case u == "":
		errs = append(errs, httpx.FieldError{Field: "url", Message: "required"})
	case len(u) > 2048:
		errs = append(errs, httpx.FieldError{Field: "url", Message: "must be at most 2048 characters"})
	}
	if len(r.DefaultBranch) > 255 {
		errs = append(errs, httpx.FieldError{Field: "default_branch", Message: "must be at most 255 characters"})
	}
	return errs
}

type repoResponse struct {
	ID            uuid.UUID `json:"id"`
	Name          string    `json:"name"`
	URL           string    `json:"url"`
	DefaultBranch string    `json:"default_branch"`
	FailOn        string    `json:"fail_on"`
	CreatedAt     time.Time `json:"created_at"`
	UpdatedAt     time.Time `json:"updated_at"`
}

func toRepoResponse(r repos.Repository) repoResponse {
	return repoResponse{
		ID: r.ID, Name: r.FullName, URL: r.URL, DefaultBranch: r.DefaultBranch, FailOn: r.FailOn,
		CreatedAt: r.CreatedAt, UpdatedAt: r.UpdatedAt,
	}
}

type listResponse[T any] struct {
	Items      []T    `json:"items"`
	NextCursor string `json:"next_cursor,omitempty"`
}

type repoHandlers struct {
	svc RepoService
}

func (h repoHandlers) create(w http.ResponseWriter, r *http.Request) {
	if err := auth.Require(r.Context(), auth.RoleAdmin, "admin"); err != nil {
		writeError(w, r, err)
		return
	}
	var in CreateRepoRequest
	if fe := httpx.DecodeJSONWithValidation(w, r, &in); len(fe) > 0 {
		httpx.BadRequest(w, r, "One or more fields failed validation", fe)
		return
	}
	repo, err := h.svc.Create(r.Context(), auth.OrgID(r.Context()), repos.CreateInput{
		FullName: in.Name, URL: in.URL, DefaultBranch: in.DefaultBranch,
	})
	if err != nil {
		writeError(w, r, err)
		return
	}
	w.Header().Set("Location", "/v1/repositories/"+repo.ID.String())
	httpx.WriteJSON(w, http.StatusCreated, toRepoResponse(repo))
}

func (h repoHandlers) list(w http.ResponseWriter, r *http.Request) {
	cursor, limit, err := pageParams(r)
	if err != nil {
		writeError(w, r, err)
		return
	}
	p, err := h.svc.List(r.Context(), auth.OrgID(r.Context()), cursor, limit)
	if err != nil {
		writeError(w, r, err)
		return
	}
	out := listResponse[repoResponse]{Items: make([]repoResponse, len(p.Items)), NextCursor: p.NextCursor}
	for i, repo := range p.Items {
		out.Items[i] = toRepoResponse(repo)
	}
	httpx.WriteJSON(w, http.StatusOK, out)
}

func (h repoHandlers) get(w http.ResponseWriter, r *http.Request) {
	id, err := uuidParam(r, "id")
	if err != nil {
		writeError(w, r, err)
		return
	}
	repo, err := h.svc.Get(r.Context(), auth.OrgID(r.Context()), id)
	if err != nil {
		writeError(w, r, err)
		return
	}
	httpx.WriteJSON(w, http.StatusOK, toRepoResponse(repo))
}

func (h repoHandlers) update(w http.ResponseWriter, r *http.Request) {
	if err := auth.Require(r.Context(), auth.RoleAdmin, "admin"); err != nil {
		writeError(w, r, err)
		return
	}
	id, err := uuidParam(r, "id")
	if err != nil {
		writeError(w, r, err)
		return
	}
	var in UpdateRepoRequest
	if fe := httpx.DecodeJSONWithValidation(w, r, &in); len(fe) > 0 {
		httpx.BadRequest(w, r, "One or more fields failed validation", fe)
		return
	}
	repo, err := h.svc.SetFailOn(r.Context(), auth.OrgID(r.Context()), id, in.FailOn)
	if err != nil {
		writeError(w, r, err)
		return
	}
	httpx.WriteJSON(w, http.StatusOK, toRepoResponse(repo))
}

func (h repoHandlers) delete(w http.ResponseWriter, r *http.Request) {
	if err := auth.Require(r.Context(), auth.RoleAdmin, "admin"); err != nil {
		writeError(w, r, err)
		return
	}
	id, err := uuidParam(r, "id")
	if err != nil {
		writeError(w, r, err)
		return
	}
	if err := h.svc.Delete(r.Context(), auth.OrgID(r.Context()), id); err != nil {
		writeError(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
