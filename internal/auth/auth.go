// Package auth authenticates dashboard and API requests: GitHub OAuth login,
// Postgres-backed sessions, API keys, roles and CSRF protection.
package auth

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"net/http"

	"github.com/google/uuid"

	"github.com/Monster-yk/cerberus/internal/apperr"
)

// Roles, weakest first.
const (
	RoleViewer = "viewer"
	RoleMember = "member"
	RoleAdmin  = "admin"
	RoleOwner  = "owner"
)

var roleRank = map[string]int{RoleViewer: 1, RoleMember: 2, RoleAdmin: 3, RoleOwner: 4}

// AtLeast reports whether role is at least minRole.
func AtLeast(role, minRole string) bool {
	return roleRank[role] >= roleRank[minRole] && roleRank[minRole] > 0
}

// Principal is who a request acts as.
type Principal struct {
	UserID    *uuid.UUID // nil for API keys and the static dev principal
	OrgID     uuid.UUID
	Role      string
	APIKeyID  *uuid.UUID
	Scopes    []string // API key scopes; empty for sessions (role decides)
	SessionID string   // raw session ID (never logged)
}

// HasScope reports whether an API key principal holds scope. Sessions have
// every scope their role allows.
func (p Principal) HasScope(scope string) bool {
	if p.APIKeyID == nil {
		return true
	}
	for _, s := range p.Scopes {
		if s == scope || s == "*" {
			return true
		}
	}
	return false
}

type ctxKey struct{}

// With stores p in ctx.
func With(ctx context.Context, p Principal) context.Context {
	return context.WithValue(ctx, ctxKey{}, p)
}

// From returns the request's principal.
func From(ctx context.Context) (Principal, bool) {
	p, ok := ctx.Value(ctxKey{}).(Principal)
	return p, ok
}

// OrgID returns the principal's org, or uuid.Nil.
func OrgID(ctx context.Context) uuid.UUID {
	p, _ := From(ctx)
	return p.OrgID
}

// Require checks that the principal has at least minRole and, for API keys,
// the scope. It returns apperr.ErrUnauthorized or apperr.ErrForbidden.
func Require(ctx context.Context, minRole, scope string) error {
	p, ok := From(ctx)
	if !ok {
		return apperr.ErrUnauthorized
	}
	if !AtLeast(p.Role, minRole) || (scope != "" && !p.HasScope(scope)) {
		return apperr.ErrForbidden
	}
	return nil
}

// Static returns middleware that makes every request act as a fixed org with
// the owner role. It is for tests and single-tenant dev setups only.
func Static(orgID uuid.UUID) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			next.ServeHTTP(w, r.WithContext(With(r.Context(), Principal{OrgID: orgID, Role: RoleOwner})))
		})
	}
}

// RandomToken returns n random bytes, base64url-encoded.
func RandomToken(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic("crypto/rand failed: " + err.Error())
	}
	return base64.RawURLEncoding.EncodeToString(b)
}
