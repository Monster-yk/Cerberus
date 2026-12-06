package api

import (
	"context"
	"net/http"
	"time"

	"github.com/google/uuid"

	"github.com/Monster-yk/cerberus/internal/auth"
	"github.com/Monster-yk/cerberus/internal/httpx"
	"github.com/Monster-yk/cerberus/internal/page"
	"github.com/Monster-yk/cerberus/internal/scans"
)

// ScanService is what the scan handlers need.
type ScanService interface {
	Create(ctx context.Context, orgID uuid.UUID, in scans.NewScan) (scans.Scan, bool, error)
	Get(ctx context.Context, orgID, id uuid.UUID) (scans.Scan, error)
	List(ctx context.Context, orgID, repoID uuid.UUID, cursor string, limit int) (page.Page[scans.Scan], error)
}

// CreateScanRequest is the body for POST /v1/repositories/{id}/scans.
type CreateScanRequest struct {
	CommitSHA string `json:"commit_sha"`
}

// Validate checks required fields.
func (r CreateScanRequest) Validate() []httpx.FieldError {
	if r.CommitSHA == "" {
		return []httpx.FieldError{{Field: "commit_sha", Message: "required"}}
	}
	return nil
}

type scanResponse struct {
	ID           uuid.UUID  `json:"id"`
	RepositoryID uuid.UUID  `json:"repository_id"`
	CommitSHA    string     `json:"commit_sha"`
	Status       string     `json:"status"`
	Trigger      string     `json:"trigger"`
	StartedAt    *time.Time `json:"started_at,omitempty"`
	FinishedAt   *time.Time `json:"finished_at,omitempty"`
	CreatedAt    time.Time  `json:"created_at"`
	UpdatedAt    time.Time  `json:"updated_at"`
}

func toScanResponse(s scans.Scan) scanResponse {
	return scanResponse{
		ID: s.ID, RepositoryID: s.RepositoryID, CommitSHA: s.CommitSHA, Status: s.Status,
		Trigger: s.Trigger, StartedAt: s.StartedAt, FinishedAt: s.FinishedAt,
		CreatedAt: s.CreatedAt, UpdatedAt: s.UpdatedAt,
	}
}

type scanHandlers struct {
	svc ScanService
}

// create queues a scan. A retry with the same Idempotency-Key returns the
// original scan with 200 and Idempotent-Replayed: true instead of a new 201.
func (h scanHandlers) create(w http.ResponseWriter, r *http.Request) {
	if err := auth.Require(r.Context(), auth.RoleMember, "write"); err != nil {
		writeError(w, r, err)
		return
	}
	repoID, err := uuidParam(r, "id")
	if err != nil {
		writeError(w, r, err)
		return
	}
	var in CreateScanRequest
	if fe := httpx.DecodeJSONWithValidation(w, r, &in); len(fe) > 0 {
		httpx.BadRequest(w, r, "One or more fields failed validation", fe)
		return
	}

	scan, created, err := h.svc.Create(r.Context(), auth.OrgID(r.Context()), scans.NewScan{
		RepositoryID:   repoID,
		CommitSHA:      in.CommitSHA,
		Trigger:        scans.TriggerManual,
		IdempotencyKey: r.Header.Get("Idempotency-Key"),
	})
	if err != nil {
		writeError(w, r, err)
		return
	}

	w.Header().Set("Location", "/v1/scans/"+scan.ID.String())
	status := http.StatusCreated
	if !created {
		status = http.StatusOK
		w.Header().Set("Idempotent-Replayed", "true")
	}
	httpx.WriteJSON(w, status, toScanResponse(scan))
}

func (h scanHandlers) listForRepo(w http.ResponseWriter, r *http.Request) {
	repoID, err := uuidParam(r, "id")
	if err != nil {
		writeError(w, r, err)
		return
	}
	cursor, limit, err := pageParams(r)
	if err != nil {
		writeError(w, r, err)
		return
	}
	p, err := h.svc.List(r.Context(), auth.OrgID(r.Context()), repoID, cursor, limit)
	if err != nil {
		writeError(w, r, err)
		return
	}
	out := listResponse[scanResponse]{Items: make([]scanResponse, len(p.Items)), NextCursor: p.NextCursor}
	for i, s := range p.Items {
		out.Items[i] = toScanResponse(s)
	}
	httpx.WriteJSON(w, http.StatusOK, out)
}

func (h scanHandlers) get(w http.ResponseWriter, r *http.Request) {
	id, err := uuidParam(r, "id")
	if err != nil {
		writeError(w, r, err)
		return
	}
	scan, err := h.svc.Get(r.Context(), auth.OrgID(r.Context()), id)
	if err != nil {
		writeError(w, r, err)
		return
	}
	httpx.WriteJSON(w, http.StatusOK, toScanResponse(scan))
}
