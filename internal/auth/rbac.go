package auth

import (
	"context"
	"sort"

	"github.com/Monster-yk/cerberus/internal/apperr"
)

// Action is a permission checked by Can. The matrix below is the single
// source of truth; docs/rbac.md is generated from the same table by a test.
type Action string

// Actions, grouped by resource.
const (
	FindingsRead    Action = "findings:read"
	FindingsTriage  Action = "findings:triage"
	ScansTrigger    Action = "scans:trigger"
	ReposSettings   Action = "repos:settings"
	RulesWrite      Action = "rules:write"
	PolicyRead      Action = "policy:read"
	PolicyWrite     Action = "policy:write"
	NotifyWrite     Action = "notifications:write"
	KeysManage      Action = "keys:manage"
	AuditRead       Action = "audit:read"
	MembersRead     Action = "members:read"
	MembersInvite   Action = "members:invite"
	MembersRemove   Action = "members:remove"
	MembersSetOwner Action = "members:set-owner"
	ReportsRead     Action = "reports:read"
	QuotasWrite     Action = "quotas:write"
	FindingsExplain Action = "findings:explain"
	FixesCreate     Action = "fixes:create"
)

// minRole is the weakest role allowed to perform each action.
var minRole = map[Action]string{
	FindingsRead:    RoleViewer,
	PolicyRead:      RoleViewer,
	ReportsRead:     RoleViewer,
	MembersRead:     RoleViewer,
	FindingsTriage:  RoleMember,
	ScansTrigger:    RoleMember,
	FindingsExplain: RoleMember,
	FixesCreate:     RoleMember,
	ReposSettings:   RoleAdmin,
	RulesWrite:      RoleAdmin,
	PolicyWrite:     RoleAdmin,
	NotifyWrite:     RoleAdmin,
	KeysManage:      RoleAdmin,
	AuditRead:       RoleAdmin,
	MembersInvite:   RoleAdmin,
	MembersRemove:   RoleAdmin,
	MembersSetOwner: RoleOwner,
	QuotasWrite:     RoleOwner,
}

// scopeFor is the API-key scope an action needs.
var scopeFor = map[Action]string{
	FindingsRead: "read", PolicyRead: "read", ReportsRead: "read", MembersRead: "read",
	FindingsTriage: "write", ScansTrigger: "write", FindingsExplain: "write", FixesCreate: "write",
}

// Can reports whether p may perform action. Unknown actions are denied.
func Can(p Principal, a Action) bool {
	need, ok := minRole[a]
	if !ok || !AtLeast(p.Role, need) {
		return false
	}
	scope := scopeFor[a]
	if scope == "" {
		scope = "admin"
	}
	return p.HasScope(scope)
}

// Authorize is Can for the request's principal, returning
// apperr.ErrUnauthorized (no principal) or apperr.ErrForbidden.
func Authorize(ctx context.Context, a Action) error {
	p, ok := From(ctx)
	if !ok {
		return apperr.ErrUnauthorized
	}
	if !Can(p, a) {
		return apperr.ErrForbidden
	}
	return nil
}

// Matrix returns every action with its minimum role and key scope, sorted,
// for docs and the admin UI.
func Matrix() []struct{ Action, MinRole, Scope string } {
	out := make([]struct{ Action, MinRole, Scope string }, 0, len(minRole))
	for a, r := range minRole {
		s := scopeFor[a]
		if s == "" {
			s = "admin"
		}
		out = append(out, struct{ Action, MinRole, Scope string }{string(a), r, s})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Action < out[j].Action })
	return out
}
