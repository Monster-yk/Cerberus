package api

import (
	"context"
	"net/http"
	"regexp"
	"strings"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"

	"github.com/Monster-yk/cerberus/internal/apperr"
	"github.com/Monster-yk/cerberus/internal/auth"
	"github.com/Monster-yk/cerberus/internal/httpx"
	"github.com/Monster-yk/cerberus/internal/quota"
	"github.com/Monster-yk/cerberus/internal/store"
)

// TenancyStore backs members, invitations and quotas. *store.Store
// implements it; the dashboard mounts these routes when its store does.
type TenancyStore interface {
	ListMembers(ctx context.Context, org uuid.UUID) ([]store.Member, error)
	SetMemberRole(ctx context.Context, org, user uuid.UUID, role string) error
	RemoveMember(ctx context.Context, org, user uuid.UUID) error
	CreateInvitation(ctx context.Context, org uuid.UUID, login, role string, by *uuid.UUID) (store.Invitation, error)
	ListInvitations(ctx context.Context, org uuid.UUID) ([]store.Invitation, error)
	RevokeInvitation(ctx context.Context, org, id uuid.UUID) error
	OrgQuota(ctx context.Context, org uuid.UUID) (quota.Limits, error)
	SetOrgQuota(ctx context.Context, org uuid.UUID, l quota.Limits) error
}

type tenancy struct {
	dash
	ts TenancyStore
}

func (h tenancy) mount(r chi.Router) {
	r.Get("/members", h.members)
	r.Patch("/members/{user_id}", h.setRole)
	r.Delete("/members/{user_id}", h.removeMember)
	r.Get("/invitations", h.invitations)
	r.Post("/invitations", h.invite)
	r.Delete("/invitations/{id}", h.revokeInvite)
	r.Get("/quotas", h.getQuotas)
	r.Put("/quotas", h.putQuotas)
	r.Get("/permissions", h.permissions)
}

var (
	githubLoginRE = regexp.MustCompile(`^[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})$`)
	memberRoles   = map[string]bool{auth.RoleViewer: true, auth.RoleMember: true, auth.RoleAdmin: true, auth.RoleOwner: true}
)

func (h tenancy) members(w http.ResponseWriter, r *http.Request) {
	if err := auth.Authorize(r.Context(), auth.MembersRead); err != nil {
		writeError(w, r, err)
		return
	}
	ms, err := h.ts.ListMembers(r.Context(), auth.OrgID(r.Context()))
	if err != nil {
		writeError(w, r, err)
		return
	}
	httpx.WriteJSON(w, http.StatusOK, map[string]any{"items": nonNil(ms)})
}

func (h tenancy) setRole(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Role string `json:"role"`
	}
	if err := httpx.DecodeJSON(w, r, &in); err != nil {
		httpx.BadRequest(w, r, err.Error(), nil)
		return
	}
	if !memberRoles[in.Role] {
		writeError(w, r, apperr.Invalid("role", "must be viewer, member, admin or owner"))
		return
	}
	// Granting or taking away ownership needs an owner; other changes an admin.
	need := auth.MembersInvite
	if in.Role == auth.RoleOwner {
		need = auth.MembersSetOwner
	}
	if err := auth.Authorize(r.Context(), need); err != nil {
		writeError(w, r, err)
		return
	}
	user, err := uuidParam(r, "user_id")
	if err != nil {
		writeError(w, r, err)
		return
	}
	org := auth.OrgID(r.Context())
	if !h.mayChange(r, org, user) {
		writeError(w, r, apperr.ErrForbidden)
		return
	}
	if err := h.ts.SetMemberRole(r.Context(), org, user, in.Role); err != nil {
		writeError(w, r, err)
		return
	}
	h.audit1(r, "member.role", "user", user.String(), map[string]any{"role": in.Role})
	w.WriteHeader(http.StatusNoContent)
}

// mayChange stops admins from editing owners: only owners touch owners.
func (h tenancy) mayChange(r *http.Request, org, user uuid.UUID) bool {
	p := principal(r)
	if p.Role == auth.RoleOwner {
		return true
	}
	ms, err := h.ts.ListMembers(r.Context(), org)
	if err != nil {
		return false
	}
	for _, m := range ms {
		if m.UserID == user {
			return m.Role != auth.RoleOwner
		}
	}
	return true // not a member: the store reports 404
}

func (h tenancy) removeMember(w http.ResponseWriter, r *http.Request) {
	if err := auth.Authorize(r.Context(), auth.MembersRemove); err != nil {
		writeError(w, r, err)
		return
	}
	user, err := uuidParam(r, "user_id")
	if err != nil {
		writeError(w, r, err)
		return
	}
	org := auth.OrgID(r.Context())
	if !h.mayChange(r, org, user) {
		writeError(w, r, apperr.ErrForbidden)
		return
	}
	if err := h.ts.RemoveMember(r.Context(), org, user); err != nil {
		writeError(w, r, err)
		return
	}
	h.audit1(r, "member.remove", "user", user.String(), nil)
	w.WriteHeader(http.StatusNoContent)
}

func (h tenancy) invitations(w http.ResponseWriter, r *http.Request) {
	if err := auth.Authorize(r.Context(), auth.MembersRead); err != nil {
		writeError(w, r, err)
		return
	}
	inv, err := h.ts.ListInvitations(r.Context(), auth.OrgID(r.Context()))
	if err != nil {
		writeError(w, r, err)
		return
	}
	httpx.WriteJSON(w, http.StatusOK, map[string]any{"items": nonNil(inv)})
}

func (h tenancy) invite(w http.ResponseWriter, r *http.Request) {
	if err := auth.Authorize(r.Context(), auth.MembersInvite); err != nil {
		writeError(w, r, err)
		return
	}
	var in struct {
		GitHubLogin string `json:"github_login"`
		Role        string `json:"role"`
	}
	if err := httpx.DecodeJSON(w, r, &in); err != nil {
		httpx.BadRequest(w, r, err.Error(), nil)
		return
	}
	in.GitHubLogin = strings.TrimPrefix(strings.TrimSpace(in.GitHubLogin), "@")
	if !githubLoginRE.MatchString(in.GitHubLogin) {
		writeError(w, r, apperr.Invalid("github_login", "must be a GitHub username"))
		return
	}
	if in.Role == "" {
		in.Role = auth.RoleMember
	}
	if !memberRoles[in.Role] || in.Role == auth.RoleOwner {
		writeError(w, r, apperr.Invalid("role", "must be viewer, member or admin (promote to owner after joining)"))
		return
	}
	p := principal(r)
	inv, err := h.ts.CreateInvitation(r.Context(), p.OrgID, in.GitHubLogin, in.Role, p.UserID)
	if err != nil {
		writeError(w, r, err)
		return
	}
	h.audit1(r, "member.invite", "invitation", inv.ID.String(), map[string]any{"login": in.GitHubLogin, "role": in.Role})
	httpx.WriteJSON(w, http.StatusCreated, inv)
}

func (h tenancy) revokeInvite(w http.ResponseWriter, r *http.Request) {
	if err := auth.Authorize(r.Context(), auth.MembersInvite); err != nil {
		writeError(w, r, err)
		return
	}
	id, err := uuidParam(r, "id")
	if err != nil {
		writeError(w, r, err)
		return
	}
	if err := h.ts.RevokeInvitation(r.Context(), auth.OrgID(r.Context()), id); err != nil {
		writeError(w, r, err)
		return
	}
	h.audit1(r, "member.invite_revoke", "invitation", id.String(), nil)
	w.WriteHeader(http.StatusNoContent)
}

func (h tenancy) getQuotas(w http.ResponseWriter, r *http.Request) {
	if err := auth.Authorize(r.Context(), auth.MembersRead); err != nil {
		writeError(w, r, err)
		return
	}
	l, err := h.ts.OrgQuota(r.Context(), auth.OrgID(r.Context()))
	if err != nil {
		writeError(w, r, err)
		return
	}
	httpx.WriteJSON(w, http.StatusOK, map[string]any{"overrides": l, "effective": l.Merge(quota.Defaults), "defaults": quota.Defaults})
}

func (h tenancy) putQuotas(w http.ResponseWriter, r *http.Request) {
	if err := auth.Authorize(r.Context(), auth.QuotasWrite); err != nil {
		writeError(w, r, err)
		return
	}
	var in quota.Limits
	if err := httpx.DecodeJSON(w, r, &in); err != nil {
		httpx.BadRequest(w, r, err.Error(), nil)
		return
	}
	for name, v := range map[string]int{"scans_per_day": in.ScansPerDay, "max_repos": in.MaxRepos, "api_rpm": in.APIRPM} {
		if v < 0 || v > 1_000_000 {
			writeError(w, r, apperr.Invalid(name, "must be between 0 (default) and 1000000"))
			return
		}
	}
	if err := h.ts.SetOrgQuota(r.Context(), auth.OrgID(r.Context()), in); err != nil {
		writeError(w, r, err)
		return
	}
	h.audit1(r, "org.quotas", "org", auth.OrgID(r.Context()).String(), map[string]any{"quotas": in})
	w.WriteHeader(http.StatusNoContent)
}

func (h tenancy) permissions(w http.ResponseWriter, r *http.Request) {
	p := principal(r)
	type row struct {
		Action  string `json:"action"`
		MinRole string `json:"min_role"`
		Scope   string `json:"key_scope"`
		Allowed bool   `json:"allowed"`
	}
	var out []row
	for _, m := range auth.Matrix() {
		out = append(out, row{m.Action, m.MinRole, m.Scope, auth.Can(p, auth.Action(m.Action))})
	}
	httpx.WriteJSON(w, http.StatusOK, map[string]any{"role": p.Role, "items": out})
}

func nonNil[T any](s []T) []T {
	if s == nil {
		return []T{}
	}
	return s
}
