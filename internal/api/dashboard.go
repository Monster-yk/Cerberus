package api

import (
	"context"
	"encoding/json"
	"fmt"
	sastrules "github.com/Monster-yk/cerberus/internal/scanner/sast/rules"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"

	"github.com/Monster-yk/cerberus/internal/apperr"
	"github.com/Monster-yk/cerberus/internal/auth"
	"github.com/Monster-yk/cerberus/internal/httpx"
	"github.com/Monster-yk/cerberus/internal/sca/deps"
	"github.com/Monster-yk/cerberus/internal/scanner/secrets"
	"github.com/Monster-yk/cerberus/internal/store"
	"github.com/Monster-yk/cerberus/internal/store/db"
)

// DashboardStore is the persistence behind the dashboard endpoints;
// *store.Store implements it.
type DashboardStore interface {
	GetUser(ctx context.Context, id uuid.UUID) (db.User, error)
	Memberships(ctx context.Context, userID uuid.UUID) ([]store.Membership, error)
	Role(ctx context.Context, orgID, userID uuid.UUID) (string, error)
	SetSessionOrg(ctx context.Context, id string, orgID uuid.UUID) error

	ListFindings(ctx context.Context, f store.FindingFilter) ([]store.FindingRow, int, error)
	GetFinding(ctx context.Context, orgID, id uuid.UUID) (store.FindingRow, error)
	SetFindingStatus(ctx context.Context, c store.TriageChange) (string, error)
	BulkSetFindingStatus(ctx context.Context, orgID uuid.UUID, ids []uuid.UUID, actor *uuid.UUID, status, comment string) (int, error)
	FindingEvents(ctx context.Context, orgID, findingID uuid.UUID) ([]store.FindingEvent, error)

	Overview(ctx context.Context, orgID uuid.UUID) (store.Overview, error)
	Trend(ctx context.Context, orgID uuid.UUID, since time.Time) ([]store.TrendPoint, error)
	RepoSummaries(ctx context.Context, orgID uuid.UUID) ([]store.RepoSummary, error)
	ListScanRows(ctx context.Context, orgID uuid.UUID, repoID *uuid.UUID, status string, limit, offset int) ([]store.ScanRow, error)
	ScanState(ctx context.Context, orgID, scanID uuid.UUID) (store.ScanState, error)
	ListScanPackages(ctx context.Context, scanID uuid.UUID) ([]deps.Package, error)

	Audit(ctx context.Context, e store.AuditEntry) error
	ListAudit(ctx context.Context, orgID uuid.UUID, action string, beforeID *int64, limit int) ([]store.AuditRow, error)

	CreateAPIKey(ctx context.Context, orgID uuid.UUID, by *uuid.UUID, name, key, prefix string, scopes []string, expires *time.Time) (uuid.UUID, time.Time, error)
	ListAPIKeys(ctx context.Context, orgID uuid.UUID) ([]store.APIKeyRow, error)
	RevokeAPIKey(ctx context.Context, orgID, id uuid.UUID) error

	GetNotificationSettings(ctx context.Context, orgID uuid.UUID) (store.NotificationSettings, error)
	SaveNotificationSettings(ctx context.Context, orgID uuid.UUID, n store.NotificationSettings) error
	GetRepoSettings(ctx context.Context, orgID, repoID uuid.UUID) (store.RepoSettings, error)
	SaveRepoSettings(ctx context.Context, orgID, repoID uuid.UUID, rs store.RepoSettings) error
	SetRule(ctx context.Context, orgID, repoID uuid.UUID, ruleID string, enabled bool) error
}

type dash struct {
	st       DashboardStore
	sessions *auth.Manager
}

func (h dash) mount(r chi.Router) {
	r.Get("/me", h.me)
	r.Post("/session/org", h.switchOrg)

	r.Get("/findings", h.listFindings)
	r.Post("/findings/bulk", h.bulkTriage)
	r.Get("/findings/{id}", h.getFinding)
	r.Patch("/findings/{id}", h.triage)
	r.Get("/findings/{id}/events", h.findingEvents)

	r.Get("/dashboard/overview", h.overview)
	r.Get("/dashboard/trend", h.trend)
	r.Get("/dashboard/repositories", h.repoSummaries)
	r.Get("/scan-history", h.scanHistory)
	r.Get("/scans/{id}/stream", h.scanStream)
	r.Get("/scans/{id}/packages", h.packages)

	r.Get("/audit", h.audit)
	r.Get("/api-keys", h.listKeys)
	r.Post("/api-keys", h.createKey)
	r.Delete("/api-keys/{id}", h.revokeKey)
	r.Get("/settings/notifications", h.getNotifications)
	r.Put("/settings/notifications", h.putNotifications)
	r.Get("/repositories/{id}/settings", h.getRepoSettings)
	r.Put("/repositories/{id}/settings", h.putRepoSettings)
	r.Put("/repositories/{id}/rules/{rule}", h.putRule)
	r.Get("/rules", h.rules)
	if ts, ok := h.st.(TenancyStore); ok {
		tenancy{dash: h, ts: ts}.mount(r)
	}
	if gs, ok := h.st.(GovernanceStore); ok {
		governance{dash: h, gs: gs}.mount(r)
	}
}

// findingFilter parses the shared findings query parameters.
func findingFilter(r *http.Request) (store.FindingFilter, error) {
	f := store.FindingFilter{OrgID: auth.OrgID(r.Context()), Query: r.URL.Query().Get("q"), Sort: r.URL.Query().Get("sort")}
	var err error
	if f.ScanID, err = optUUID(r, "scan_id"); err == nil {
		f.RepositoryID, err = optUUID(r, "repository_id")
	}
	if err == nil {
		f.Severity, err = listParam(r, "severity", severities)
	}
	if err == nil {
		f.Status, err = listParam(r, "status", store.TriageStatuses)
	}
	if err == nil {
		f.Scanner, err = listParam(r, "scanner", nil)
	}
	if err == nil {
		f.Limit, err = intParam(r, "limit", 50, 1, 500)
	}
	if err == nil {
		f.Offset, err = intParam(r, "offset", 0, 0, 100000)
	}
	return f, err
}

// RuleInfo describes a built-in rule.
type RuleInfo struct {
	ID          string `json:"id"`
	Scanner     string `json:"scanner"`
	Severity    string `json:"severity"`
	Description string `json:"description"`
	CWE         string `json:"cwe,omitempty"`
}

// Catalog lists built-in rules for the rules page. Scanners add theirs at startup.
var Catalog []RuleInfo

func init() {
	for _, r := range secrets.DefaultRules() {
		Catalog = append(Catalog, RuleInfo{ID: r.ID, Scanner: "secrets", Severity: r.Severity, Description: r.Description, CWE: r.CWE})
	}
	for _, r := range sastrules.MustBuiltin().Rules {
		Catalog = append(Catalog, RuleInfo{ID: r.ID, Scanner: "sast", Severity: r.Severity, Description: r.Title + ": " + r.Message, CWE: r.CWE})
	}
}

func (h dash) rules(w http.ResponseWriter, _ *http.Request) {
	httpx.WriteJSON(w, http.StatusOK, map[string]any{"items": Catalog})
}

// ---- helpers ----

func principal(r *http.Request) auth.Principal {
	p, _ := auth.From(r.Context())
	return p
}

func (h dash) audit1(r *http.Request, action, targetType, targetID string, meta map[string]any) {
	p := principal(r)
	org := p.OrgID
	err := h.st.Audit(r.Context(), store.AuditEntry{
		OrgID: &org, ActorID: p.UserID, APIKeyID: p.APIKeyID, Action: action, TargetType: targetType,
		TargetID: targetID, Metadata: meta, IP: auth.ClientIP(r), RequestID: httpx.RequestIDFrom(r.Context()),
	})
	if err != nil {
		httpx.LoggerFrom(r.Context()).Error("audit write failed", "action", action, "err", err)
	}
}

func listParam(r *http.Request, name string, allowed map[string]bool) ([]string, error) {
	v := r.URL.Query().Get(name)
	if v == "" {
		return nil, nil
	}
	var out []string
	for _, s := range strings.Split(v, ",") {
		s = strings.TrimSpace(s)
		if allowed != nil && !allowed[s] {
			return nil, apperr.Invalid(name, fmt.Sprintf("unknown value %q", s))
		}
		out = append(out, s)
	}
	return out, nil
}

func intParam(r *http.Request, name string, def, lo, hi int) (int, error) {
	v := r.URL.Query().Get(name)
	if v == "" {
		return def, nil
	}
	n, err := strconv.Atoi(v)
	if err != nil || n < lo || n > hi {
		return 0, apperr.Invalid(name, fmt.Sprintf("must be an integer between %d and %d", lo, hi))
	}
	return n, nil
}

func optUUID(r *http.Request, name string) (*uuid.UUID, error) {
	v := r.URL.Query().Get(name)
	if v == "" {
		return nil, nil
	}
	id, err := uuid.Parse(v)
	if err != nil {
		return nil, apperr.Invalid(name, "must be a UUID")
	}
	return &id, nil
}

var severities = map[string]bool{"critical": true, "high": true, "medium": true, "low": true, "info": true}

// ---- identity ----

type meResponse struct {
	ID        *uuid.UUID        `json:"id"`
	Login     string            `json:"login,omitempty"`
	Name      string            `json:"name,omitempty"`
	AvatarURL string            `json:"avatar_url,omitempty"`
	OrgID     uuid.UUID         `json:"org_id"`
	Role      string            `json:"role"`
	Orgs      []orgMembershipJS `json:"orgs"`
	APIKey    bool              `json:"api_key"`
}

type orgMembershipJS struct {
	ID   uuid.UUID `json:"id"`
	Slug string    `json:"slug"`
	Name string    `json:"name"`
	Role string    `json:"role"`
}

func (h dash) me(w http.ResponseWriter, r *http.Request) {
	p := principal(r)
	out := meResponse{ID: p.UserID, OrgID: p.OrgID, Role: p.Role, APIKey: p.APIKeyID != nil, Orgs: []orgMembershipJS{}}
	if p.UserID != nil {
		u, err := h.st.GetUser(r.Context(), *p.UserID)
		if err != nil {
			writeError(w, r, err)
			return
		}
		out.Login, out.Name, out.AvatarURL = u.Login, u.Name, u.AvatarUrl
		ms, err := h.st.Memberships(r.Context(), *p.UserID)
		if err != nil {
			writeError(w, r, err)
			return
		}
		for _, m := range ms {
			out.Orgs = append(out.Orgs, orgMembershipJS{ID: m.ID, Slug: m.Slug, Name: m.Name, Role: m.Role})
		}
	}
	httpx.WriteJSON(w, http.StatusOK, out)
}

func (h dash) switchOrg(w http.ResponseWriter, r *http.Request) {
	p := principal(r)
	if p.UserID == nil || p.SessionID == "" {
		writeError(w, r, apperr.ErrForbidden)
		return
	}
	var in struct {
		OrgID uuid.UUID `json:"org_id"`
	}
	if err := httpx.DecodeJSON(w, r, &in); err != nil {
		httpx.BadRequest(w, r, err.Error(), nil)
		return
	}
	if _, err := h.st.Role(r.Context(), in.OrgID, *p.UserID); err != nil {
		writeError(w, r, err) // not a member -> 404, never reveal the org exists
		return
	}
	if err := h.st.SetSessionOrg(r.Context(), p.SessionID, in.OrgID); err != nil {
		writeError(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// ---- findings ----

func (h dash) listFindings(w http.ResponseWriter, r *http.Request) {
	f, err := findingFilter(r)
	if err != nil {
		writeError(w, r, err)
		return
	}
	rows, total, err := h.st.ListFindings(r.Context(), f)
	if err != nil {
		writeError(w, r, err)
		return
	}
	if rows == nil {
		rows = []store.FindingRow{}
	}
	httpx.WriteJSON(w, http.StatusOK, map[string]any{"items": rows, "total": total, "limit": f.Limit, "offset": f.Offset})
}

func (h dash) getFinding(w http.ResponseWriter, r *http.Request) {
	id, err := uuidParam(r, "id")
	if err != nil {
		writeError(w, r, err)
		return
	}
	f, err := h.st.GetFinding(r.Context(), auth.OrgID(r.Context()), id)
	if err != nil {
		writeError(w, r, err)
		return
	}
	httpx.WriteJSON(w, http.StatusOK, f)
}

type triageRequest struct {
	Status  string `json:"status"`
	Comment string `json:"comment"`
}

func (in triageRequest) validate() error {
	if !store.TriageStatuses[in.Status] {
		return apperr.Invalid("status", "must be one of open, acknowledged, false_positive, wont_fix, fixed")
	}
	if len(in.Comment) > 2000 {
		return apperr.Invalid("comment", "must be at most 2000 characters")
	}
	return nil
}

func (h dash) triage(w http.ResponseWriter, r *http.Request) {
	if err := auth.Authorize(r.Context(), auth.FindingsTriage); err != nil {
		writeError(w, r, err)
		return
	}
	id, err := uuidParam(r, "id")
	if err != nil {
		writeError(w, r, err)
		return
	}
	var in triageRequest
	if err := httpx.DecodeJSON(w, r, &in); err != nil {
		httpx.BadRequest(w, r, err.Error(), nil)
		return
	}
	if err := in.validate(); err != nil {
		writeError(w, r, err)
		return
	}
	p := principal(r)
	from, err := h.st.SetFindingStatus(r.Context(), store.TriageChange{OrgID: p.OrgID, FindingID: id, ActorID: p.UserID, Status: in.Status, Comment: in.Comment})
	if err != nil {
		writeError(w, r, err)
		return
	}
	h.audit1(r, "finding.triage", "finding", id.String(), map[string]any{"from": from, "to": in.Status})
	f, err := h.st.GetFinding(r.Context(), p.OrgID, id)
	if err != nil {
		writeError(w, r, err)
		return
	}
	httpx.WriteJSON(w, http.StatusOK, f)
}

func (h dash) bulkTriage(w http.ResponseWriter, r *http.Request) {
	if err := auth.Authorize(r.Context(), auth.FindingsTriage); err != nil {
		writeError(w, r, err)
		return
	}
	var in struct {
		triageRequest
		IDs []uuid.UUID `json:"ids"`
	}
	if err := httpx.DecodeJSON(w, r, &in); err != nil {
		httpx.BadRequest(w, r, err.Error(), nil)
		return
	}
	if err := in.validate(); err != nil {
		writeError(w, r, err)
		return
	}
	p := principal(r)
	n, err := h.st.BulkSetFindingStatus(r.Context(), p.OrgID, in.IDs, p.UserID, in.Status, in.Comment)
	if err != nil {
		writeError(w, r, err)
		return
	}
	h.audit1(r, "finding.bulk_triage", "finding", "", map[string]any{"count": len(in.IDs), "changed": n, "to": in.Status})
	httpx.WriteJSON(w, http.StatusOK, map[string]int{"updated": n})
}

func (h dash) findingEvents(w http.ResponseWriter, r *http.Request) {
	id, err := uuidParam(r, "id")
	if err != nil {
		writeError(w, r, err)
		return
	}
	ev, err := h.st.FindingEvents(r.Context(), auth.OrgID(r.Context()), id)
	if err != nil {
		writeError(w, r, err)
		return
	}
	type event struct {
		Actor     string    `json:"actor"`
		From      string    `json:"from"`
		To        string    `json:"to"`
		Comment   string    `json:"comment"`
		CreatedAt time.Time `json:"created_at"`
	}
	out := make([]event, len(ev))
	for i, e := range ev {
		out[i] = event{Actor: e.ActorLogin, From: e.FromStatus, To: e.ToStatus, Comment: e.Comment, CreatedAt: e.CreatedAt}
	}
	httpx.WriteJSON(w, http.StatusOK, map[string]any{"items": out})
}

// ---- dashboard ----

func (h dash) overview(w http.ResponseWriter, r *http.Request) {
	o, err := h.st.Overview(r.Context(), auth.OrgID(r.Context()))
	if err != nil {
		writeError(w, r, err)
		return
	}
	httpx.WriteJSON(w, http.StatusOK, o)
}

func (h dash) trend(w http.ResponseWriter, r *http.Request) {
	days, err := intParam(r, "days", 30, 1, 365)
	if err != nil {
		writeError(w, r, err)
		return
	}
	pts, err := h.st.Trend(r.Context(), auth.OrgID(r.Context()), time.Now().AddDate(0, 0, -days))
	if err != nil {
		writeError(w, r, err)
		return
	}
	type point struct {
		Day      string `json:"day"`
		Severity string `json:"severity"`
		Open     int64  `json:"open"`
		New      int64  `json:"new"`
	}
	out := make([]point, len(pts))
	for i, p := range pts {
		out[i] = point{Day: p.Day.Time.Format("2006-01-02"), Severity: p.Severity, Open: p.TotalCount, New: p.NewCount}
	}
	httpx.WriteJSON(w, http.StatusOK, map[string]any{"items": out})
}

func (h dash) repoSummaries(w http.ResponseWriter, r *http.Request) {
	rows, err := h.st.RepoSummaries(r.Context(), auth.OrgID(r.Context()))
	if err != nil {
		writeError(w, r, err)
		return
	}
	if rows == nil {
		rows = []store.RepoSummary{}
	}
	httpx.WriteJSON(w, http.StatusOK, map[string]any{"items": rows})
}

var scanStatuses = map[string]bool{"queued": true, "running": true, "succeeded": true, "failed": true, "cancelled": true}

func (h dash) scanHistory(w http.ResponseWriter, r *http.Request) {
	repo, err := optUUID(r, "repository_id")
	status := r.URL.Query().Get("status")
	if err == nil && status != "" && !scanStatuses[status] {
		err = apperr.Invalid("status", "unknown scan status")
	}
	limit, offset := 50, 0
	if err == nil {
		limit, err = intParam(r, "limit", 50, 1, 200)
	}
	if err == nil {
		offset, err = intParam(r, "offset", 0, 0, 100000)
	}
	if err != nil {
		writeError(w, r, err)
		return
	}
	rows, err := h.st.ListScanRows(r.Context(), auth.OrgID(r.Context()), repo, status, limit, offset)
	if err != nil {
		writeError(w, r, err)
		return
	}
	if rows == nil {
		rows = []store.ScanRow{}
	}
	httpx.WriteJSON(w, http.StatusOK, map[string]any{"items": rows})
}

// scanStream pushes the scan's status as Server-Sent Events until it ends.
// Polling Postgres every second keeps this stateless across API replicas.
func (h dash) scanStream(w http.ResponseWriter, r *http.Request) {
	id, err := uuidParam(r, "id")
	if err != nil {
		writeError(w, r, err)
		return
	}
	org := auth.OrgID(r.Context())
	st, err := h.st.ScanState(r.Context(), org, id)
	if err != nil {
		writeError(w, r, err)
		return
	}
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Accel-Buffering", "no")
	w.WriteHeader(http.StatusOK)
	rc := http.NewResponseController(w)
	last := ""
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	deadline := time.After(30 * time.Minute)
	for {
		b, _ := json.Marshal(map[string]any{"id": id, "status": st.Status, "jobs_done": st.JobsDone, "jobs_total": st.JobsTotal, "findings": st.Findings})
		_ = rc.SetWriteDeadline(time.Now().Add(30 * time.Second)) // the server's WriteTimeout would cut the stream
		if s := string(b); s != last {
			_, _ = fmt.Fprintf(w, "event: scan\ndata: %s\n\n", s)
			_ = rc.Flush()
			last = s
		}
		if st.Status != "queued" && st.Status != "running" {
			return
		}
		select {
		case <-r.Context().Done():
			return
		case <-deadline:
			return
		case <-tick.C:
		}
		if st, err = h.st.ScanState(r.Context(), org, id); err != nil {
			return
		}
	}
}

func (h dash) packages(w http.ResponseWriter, r *http.Request) {
	id, err := uuidParam(r, "id")
	if err != nil {
		writeError(w, r, err)
		return
	}
	if _, err := h.st.ScanState(r.Context(), auth.OrgID(r.Context()), id); err != nil {
		writeError(w, r, err) // org check
		return
	}
	pkgs, err := h.st.ListScanPackages(r.Context(), id)
	if err != nil {
		writeError(w, r, err)
		return
	}
	type node struct {
		ID        string   `json:"id"`
		Ecosystem string   `json:"ecosystem"`
		Name      string   `json:"name"`
		Version   string   `json:"version"`
		Direct    bool     `json:"direct"`
		Dev       bool     `json:"dev"`
		License   string   `json:"license"`
		Parents   []string `json:"parents"`
	}
	out := make([]node, len(pkgs))
	for i, p := range pkgs {
		out[i] = node{ID: p.Ecosystem + ":" + p.Name + "@" + p.Version, Ecosystem: p.Ecosystem, Name: p.Name, Version: p.Version,
			Direct: p.Direct, Dev: p.Dev, License: p.License, Parents: append([]string{}, p.Parents...)}
	}
	httpx.WriteJSON(w, http.StatusOK, map[string]any{"items": out})
}

// ---- audit, keys, settings ----

func (h dash) audit(w http.ResponseWriter, r *http.Request) {
	if err := auth.Authorize(r.Context(), auth.AuditRead); err != nil {
		writeError(w, r, err)
		return
	}
	limit, err := intParam(r, "limit", 50, 1, 200)
	if err != nil {
		writeError(w, r, err)
		return
	}
	var before *int64
	if v := r.URL.Query().Get("before"); v != "" {
		n, err := strconv.ParseInt(v, 10, 64)
		if err != nil {
			writeError(w, r, apperr.Invalid("before", "must be an integer"))
			return
		}
		before = &n
	}
	rows, err := h.st.ListAudit(r.Context(), auth.OrgID(r.Context()), r.URL.Query().Get("action"), before, limit)
	if err != nil {
		writeError(w, r, err)
		return
	}
	type entry struct {
		ID         int64           `json:"id"`
		Actor      string          `json:"actor"`
		APIKey     bool            `json:"api_key"`
		Action     string          `json:"action"`
		TargetType string          `json:"target_type"`
		TargetID   string          `json:"target_id"`
		Metadata   json.RawMessage `json:"metadata"`
		IP         string          `json:"ip"`
		RequestID  string          `json:"request_id"`
		CreatedAt  time.Time       `json:"created_at"`
	}
	out := make([]entry, len(rows))
	for i, e := range rows {
		meta := json.RawMessage(e.Metadata)
		if !json.Valid(meta) {
			meta = json.RawMessage("{}")
		}
		out[i] = entry{ID: e.ID, Actor: e.ActorLogin, APIKey: e.ApiKeyID != nil, Action: e.Action, TargetType: e.TargetType,
			TargetID: e.TargetID, Metadata: meta, IP: e.Ip, RequestID: e.RequestID, CreatedAt: e.CreatedAt}
	}
	httpx.WriteJSON(w, http.StatusOK, map[string]any{"items": out})
}

var keyScopes = map[string]bool{"read": true, "write": true, "admin": true}

func (h dash) listKeys(w http.ResponseWriter, r *http.Request) {
	if err := auth.Authorize(r.Context(), auth.KeysManage); err != nil {
		writeError(w, r, err)
		return
	}
	rows, err := h.st.ListAPIKeys(r.Context(), auth.OrgID(r.Context()))
	if err != nil {
		writeError(w, r, err)
		return
	}
	type key struct {
		ID         uuid.UUID  `json:"id"`
		Name       string     `json:"name"`
		Prefix     string     `json:"prefix"`
		Scopes     []string   `json:"scopes"`
		LastUsedAt *time.Time `json:"last_used_at"`
		ExpiresAt  *time.Time `json:"expires_at"`
		RevokedAt  *time.Time `json:"revoked_at"`
		CreatedAt  time.Time  `json:"created_at"`
	}
	out := make([]key, len(rows))
	for i, k := range rows {
		out[i] = key{ID: k.ID, Name: k.Name, Prefix: k.Prefix, Scopes: k.Scopes, LastUsedAt: k.LastUsedAt, ExpiresAt: k.ExpiresAt, RevokedAt: k.RevokedAt, CreatedAt: k.CreatedAt}
	}
	httpx.WriteJSON(w, http.StatusOK, map[string]any{"items": out})
}

func (h dash) createKey(w http.ResponseWriter, r *http.Request) {
	if err := auth.Authorize(r.Context(), auth.KeysManage); err != nil {
		writeError(w, r, err)
		return
	}
	var in struct {
		Name          string   `json:"name"`
		Scopes        []string `json:"scopes"`
		ExpiresInDays int      `json:"expires_in_days"`
	}
	if err := httpx.DecodeJSON(w, r, &in); err != nil {
		httpx.BadRequest(w, r, err.Error(), nil)
		return
	}
	in.Name = strings.TrimSpace(in.Name)
	if in.Name == "" || len(in.Name) > 100 {
		writeError(w, r, apperr.Invalid("name", "must be 1 to 100 characters"))
		return
	}
	if len(in.Scopes) == 0 {
		in.Scopes = []string{"read"}
	}
	for _, s := range in.Scopes {
		if !keyScopes[s] {
			writeError(w, r, apperr.Invalid("scopes", "allowed scopes are read, write, admin"))
			return
		}
	}
	if in.ExpiresInDays < 0 || in.ExpiresInDays > 365 {
		writeError(w, r, apperr.Invalid("expires_in_days", "must be between 0 (never) and 365"))
		return
	}
	var exp *time.Time
	if in.ExpiresInDays > 0 {
		t := time.Now().AddDate(0, 0, in.ExpiresInDays)
		exp = &t
	}
	secret := auth.APIKeyPrefix + auth.RandomToken(30)
	prefix := secret[:len(auth.APIKeyPrefix)+6]
	p := principal(r)
	id, created, err := h.st.CreateAPIKey(r.Context(), p.OrgID, p.UserID, in.Name, secret, prefix, in.Scopes, exp)
	if err != nil {
		writeError(w, r, err)
		return
	}
	h.audit1(r, "api_key.create", "api_key", id.String(), map[string]any{"name": in.Name, "scopes": in.Scopes})
	// The secret is returned exactly once.
	httpx.WriteJSON(w, http.StatusCreated, map[string]any{"id": id, "name": in.Name, "prefix": prefix, "scopes": in.Scopes,
		"expires_at": exp, "created_at": created, "key": secret})
}

func (h dash) revokeKey(w http.ResponseWriter, r *http.Request) {
	if err := auth.Authorize(r.Context(), auth.KeysManage); err != nil {
		writeError(w, r, err)
		return
	}
	id, err := uuidParam(r, "id")
	if err != nil {
		writeError(w, r, err)
		return
	}
	if err := h.st.RevokeAPIKey(r.Context(), auth.OrgID(r.Context()), id); err != nil {
		writeError(w, r, err)
		return
	}
	h.audit1(r, "api_key.revoke", "api_key", id.String(), nil)
	w.WriteHeader(http.StatusNoContent)
}

type notificationsJS struct {
	Enabled         bool     `json:"enabled"`
	MinSeverity     string   `json:"min_severity"`
	SlackWebhook    *string  `json:"slack_webhook,omitempty"` // write-only
	SlackConfigured bool     `json:"slack_configured"`
	EmailTo         []string `json:"email_to"`
}

func (h dash) getNotifications(w http.ResponseWriter, r *http.Request) {
	n, err := h.st.GetNotificationSettings(r.Context(), auth.OrgID(r.Context()))
	if err != nil {
		writeError(w, r, err)
		return
	}
	httpx.WriteJSON(w, http.StatusOK, notificationsJS{Enabled: n.Enabled, MinSeverity: n.MinSeverity, SlackConfigured: n.SlackWebhook != "", EmailTo: n.EmailTo})
}

var emailRE = regexp.MustCompile(`^[^@\s]+@[^@\s]+\.[^@\s]+$`)

func (h dash) putNotifications(w http.ResponseWriter, r *http.Request) {
	if err := auth.Authorize(r.Context(), auth.NotifyWrite); err != nil {
		writeError(w, r, err)
		return
	}
	var in notificationsJS
	if err := httpx.DecodeJSON(w, r, &in); err != nil {
		httpx.BadRequest(w, r, err.Error(), nil)
		return
	}
	if !severities[in.MinSeverity] {
		writeError(w, r, apperr.Invalid("min_severity", "must be critical, high, medium, low or info"))
		return
	}
	if len(in.EmailTo) > 20 {
		writeError(w, r, apperr.Invalid("email_to", "at most 20 addresses"))
		return
	}
	for _, e := range in.EmailTo {
		if !emailRE.MatchString(e) {
			writeError(w, r, apperr.Invalid("email_to", "invalid address"))
			return
		}
	}
	org := auth.OrgID(r.Context())
	cur, err := h.st.GetNotificationSettings(r.Context(), org)
	if err != nil {
		writeError(w, r, err)
		return
	}
	n := store.NotificationSettings{Enabled: in.Enabled, MinSeverity: in.MinSeverity, EmailTo: in.EmailTo, SlackWebhook: cur.SlackWebhook}
	if in.SlackWebhook != nil {
		if *in.SlackWebhook != "" && !strings.HasPrefix(*in.SlackWebhook, "https://hooks.slack.com/") {
			writeError(w, r, apperr.Invalid("slack_webhook", "must be a https://hooks.slack.com/ URL"))
			return
		}
		n.SlackWebhook = *in.SlackWebhook
	}
	if err := h.st.SaveNotificationSettings(r.Context(), org, n); err != nil {
		writeError(w, r, err)
		return
	}
	h.audit1(r, "settings.notifications", "org", org.String(), map[string]any{"enabled": n.Enabled, "min_severity": n.MinSeverity})
	w.WriteHeader(http.StatusNoContent)
}

func (h dash) getRepoSettings(w http.ResponseWriter, r *http.Request) {
	id, err := uuidParam(r, "id")
	if err != nil {
		writeError(w, r, err)
		return
	}
	rs, err := h.st.GetRepoSettings(r.Context(), auth.OrgID(r.Context()), id)
	if err != nil {
		writeError(w, r, err)
		return
	}
	disabled := make([]string, 0, len(rs.DisabledRules))
	for k := range rs.DisabledRules {
		disabled = append(disabled, k)
	}
	httpx.WriteJSON(w, http.StatusOK, map[string]any{"fail_on": rs.FailOn, "enabled_scanners": rs.EnabledScanners,
		"ignored_paths": rs.IgnoredPaths, "disabled_rules": disabled})
}

var failOnValues = map[string]bool{"critical": true, "high": true, "medium": true, "low": true, "info": true, "never": true}

func (h dash) putRepoSettings(w http.ResponseWriter, r *http.Request) {
	if err := auth.Authorize(r.Context(), auth.ReposSettings); err != nil {
		writeError(w, r, err)
		return
	}
	id, err := uuidParam(r, "id")
	if err != nil {
		writeError(w, r, err)
		return
	}
	var in store.RepoSettings
	if err := httpx.DecodeJSON(w, r, &in); err != nil {
		httpx.BadRequest(w, r, err.Error(), nil)
		return
	}
	if !failOnValues[in.FailOn] {
		writeError(w, r, apperr.Invalid("fail_on", "must be critical, high, medium, low, info or never"))
		return
	}
	if len(in.IgnoredPaths) > 100 {
		writeError(w, r, apperr.Invalid("ignored_paths", "at most 100 patterns"))
		return
	}
	if err := h.st.SaveRepoSettings(r.Context(), auth.OrgID(r.Context()), id, in); err != nil {
		writeError(w, r, err)
		return
	}
	h.audit1(r, "repository.settings", "repository", id.String(), map[string]any{"fail_on": in.FailOn, "scanners": in.EnabledScanners})
	w.WriteHeader(http.StatusNoContent)
}

var ruleIDRE = regexp.MustCompile(`^[A-Za-z0-9._:/-]{1,200}$`)

func (h dash) putRule(w http.ResponseWriter, r *http.Request) {
	if err := auth.Authorize(r.Context(), auth.RulesWrite); err != nil {
		writeError(w, r, err)
		return
	}
	id, err := uuidParam(r, "id")
	if err != nil {
		writeError(w, r, err)
		return
	}
	rule := chi.URLParam(r, "rule")
	if !ruleIDRE.MatchString(rule) {
		writeError(w, r, apperr.Invalid("rule", "invalid rule ID"))
		return
	}
	var in struct {
		Enabled bool `json:"enabled"`
	}
	if err := httpx.DecodeJSON(w, r, &in); err != nil {
		httpx.BadRequest(w, r, err.Error(), nil)
		return
	}
	if err := h.st.SetRule(r.Context(), auth.OrgID(r.Context()), id, rule, in.Enabled); err != nil {
		writeError(w, r, err)
		return
	}
	h.audit1(r, "rule.toggle", "repository", id.String(), map[string]any{"rule": rule, "enabled": in.Enabled})
	w.WriteHeader(http.StatusNoContent)
}
