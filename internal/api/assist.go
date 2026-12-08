package api

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"

	"github.com/Monster-yk/cerberus/internal/auth"
	"github.com/Monster-yk/cerberus/internal/autofix"
	"github.com/Monster-yk/cerberus/internal/finding"
	"github.com/Monster-yk/cerberus/internal/httpx"
	"github.com/Monster-yk/cerberus/internal/llm"
	"github.com/Monster-yk/cerberus/internal/store"
)

// AssistStore is what explain/fix need beyond the dashboard store.
type AssistStore interface {
	RepoFixTarget(ctx context.Context, org, repo uuid.UUID) (store.FixTarget, error)
	RecordFixPR(ctx context.Context, org, findingID uuid.UUID, number int, url string, by *uuid.UUID) error
}

// Assist configures the AI explanation and autofix endpoints. Either
// part may be nil; its endpoint then answers 503.
type Assist struct {
	Explainer *llm.Explainer
	Fixes     *autofix.Service
	Store     AssistStore
}

type assist struct {
	dash
	a *Assist
}

func (h assist) mount(r chi.Router) {
	r.Post("/findings/{id}/explain", h.explain)
	r.Get("/findings/{id}/fix", h.previewFix)
	r.Post("/findings/{id}/fix", h.openFix)
}

// toFinding converts a stored row back into the scanner model.
func toFinding(row store.FindingRow) finding.Finding {
	f := finding.Finding{
		Scanner: row.Scanner, RuleID: row.RuleID, Title: row.Title, Severity: row.Severity, File: row.File,
		StartLine: int(row.Line), EndLine: int(row.EndLine), Snippet: row.Snippet, Message: row.Message,
		Remediation: row.Remediation, CWE: row.CWE, Fingerprint: row.Fingerprint,
	}
	if len(row.Trace) > 0 {
		_ = json.Unmarshal(row.Trace, &f.Trace)
	}
	return f
}

func (h assist) load(w http.ResponseWriter, r *http.Request, action auth.Action) (store.FindingRow, bool) {
	if err := auth.Authorize(r.Context(), action); err != nil {
		writeError(w, r, err)
		return store.FindingRow{}, false
	}
	id, err := uuidParam(r, "id")
	if err != nil {
		writeError(w, r, err)
		return store.FindingRow{}, false
	}
	row, err := h.st.GetFinding(r.Context(), auth.OrgID(r.Context()), id)
	if err != nil {
		writeError(w, r, err)
		return store.FindingRow{}, false
	}
	return row, true
}

func unavailable(w http.ResponseWriter, r *http.Request, what string) {
	httpx.WriteProblem(w, r, http.StatusServiceUnavailable, what+" is not configured", "", nil)
}

func (h assist) explain(w http.ResponseWriter, r *http.Request) {
	row, ok := h.load(w, r, auth.FindingsExplain)
	if !ok {
		return
	}
	if h.a.Explainer == nil {
		unavailable(w, r, "AI explanation")
		return
	}
	e, err := h.a.Explainer.Explain(r.Context(), auth.OrgID(r.Context()).String(), toFinding(row))
	switch {
	case errors.Is(err, llm.ErrNotAllowed):
		httpx.WriteProblem(w, r, http.StatusUnprocessableEntity, "Not available for this finding",
			"Secret findings are never sent to a language model. Rotate the credential.", nil)
		return
	case err != nil:
		httpx.LoggerFrom(r.Context()).Warn("explain failed", "err", err)
		httpx.WriteProblem(w, r, http.StatusBadGateway, "The model did not return a usable explanation", "", nil)
		return
	}
	if !e.Cached {
		h.audit1(r, "finding.explain", "finding", row.ID.String(), map[string]any{"model": e.Model})
	}
	httpx.WriteJSON(w, http.StatusOK, e)
}

type fixPreview struct {
	Title       string   `json:"title"`
	Description string   `json:"description"`
	Files       []string `json:"files"`
	Diff        string   `json:"diff"`
}

func (h assist) compute(w http.ResponseWriter, r *http.Request, action auth.Action) (store.FindingRow, autofix.Target, autofix.Fix, bool) {
	row, ok := h.load(w, r, action)
	if !ok {
		return row, autofix.Target{}, autofix.Fix{}, false
	}
	if h.a.Fixes == nil || h.a.Store == nil {
		unavailable(w, r, "Autofix")
		return row, autofix.Target{}, autofix.Fix{}, false
	}
	t, err := h.a.Store.RepoFixTarget(r.Context(), auth.OrgID(r.Context()), row.RepositoryID)
	if err != nil {
		writeError(w, r, err)
		return row, t2(t), autofix.Fix{}, false
	}
	if t.InstallationID == 0 {
		httpx.WriteProblem(w, r, http.StatusUnprocessableEntity, "Repository is not connected through the GitHub App", "", nil)
		return row, t2(t), autofix.Fix{}, false
	}
	fix, err := h.a.Fixes.Compute(r.Context(), t2(t), toFinding(row))
	if errors.Is(err, autofix.ErrNoFix) {
		httpx.WriteProblem(w, r, http.StatusUnprocessableEntity, "No automatic fix", err.Error(), nil)
		return row, t2(t), fix, false
	}
	if err != nil {
		httpx.LoggerFrom(r.Context()).Warn("autofix failed", "err", err)
		httpx.WriteProblem(w, r, http.StatusBadGateway, "Could not compute the fix", "", nil)
		return row, t2(t), fix, false
	}
	return row, t2(t), fix, true
}

func t2(t store.FixTarget) autofix.Target {
	return autofix.Target{Repo: t.FullName, Branch: t.DefaultBranch, InstallationID: t.InstallationID}
}

func preview(f autofix.Fix) fixPreview {
	p := fixPreview{Title: f.Title, Description: f.Description}
	for _, e := range f.Edits {
		p.Files = append(p.Files, e.Path)
		p.Diff += autofix.Diff(e)
	}
	return p
}

func (h assist) previewFix(w http.ResponseWriter, r *http.Request) {
	if _, _, fix, ok := h.compute(w, r, auth.FindingsRead); ok {
		httpx.WriteJSON(w, http.StatusOK, preview(fix))
	}
}

func (h assist) openFix(w http.ResponseWriter, r *http.Request) {
	row, t, fix, ok := h.compute(w, r, auth.FixesCreate)
	if !ok {
		return
	}
	pr, err := autofix.PRCreator{GH: h.a.Fixes.GH}.Open(r.Context(), t.InstallationID, t.Repo, t.Branch, fix,
		"Fixes Cerberus finding `"+row.RuleID+"` at `"+row.File+"`.")
	if err != nil {
		httpx.LoggerFrom(r.Context()).Warn("fix PR failed", "err", err)
		httpx.WriteProblem(w, r, http.StatusBadGateway, "Could not open the pull request", err.Error(), nil)
		return
	}
	p := principal(r)
	if err := h.a.Store.RecordFixPR(r.Context(), p.OrgID, row.ID, pr.Number, pr.HTMLURL, p.UserID); err != nil {
		httpx.LoggerFrom(r.Context()).Warn("record fix PR", "err", err)
	}
	h.audit1(r, "finding.fix_pr", "finding", row.ID.String(), map[string]any{"pr": pr.HTMLURL})
	httpx.WriteJSON(w, http.StatusCreated, map[string]any{"number": pr.Number, "url": pr.HTMLURL, "preview": preview(fix)})
}
