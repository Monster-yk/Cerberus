package auth

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/Monster-yk/cerberus/internal/apperr"
	"github.com/Monster-yk/cerberus/internal/httpx"
	"github.com/Monster-yk/cerberus/internal/store"
)

// SessionStore is what the middleware and handlers need.
type SessionStore interface {
	CreateSession(ctx context.Context, id string, userID uuid.UUID, orgID *uuid.UUID, expires time.Time, ip, ua string) error
	GetSession(ctx context.Context, id string) (store.Session, error)
	TouchSession(ctx context.Context, id string) error
	SetSessionOrg(ctx context.Context, id string, orgID uuid.UUID) error
	DeleteSession(ctx context.Context, id string) error
	Role(ctx context.Context, orgID, userID uuid.UUID) (string, error)
	APIKeyByHash(ctx context.Context, hash []byte) (store.APIKey, error)
	TouchAPIKey(ctx context.Context, id uuid.UUID) error
}

// CookieName is the session cookie. The __Host- prefix forces Secure, Path=/
// and no Domain, so subdomains cannot set or read it.
const CookieName = "__Host-cerberus_session"

// APIKeyPrefix starts every API key, so leaked keys are easy to scan for.
const APIKeyPrefix = "cerb_"

// Manager authenticates requests.
type Manager struct {
	Store       SessionStore
	IdleTimeout time.Duration // default 12h
	MaxAge      time.Duration // absolute lifetime, default 7d
	// Insecure drops the Secure flag and __Host- prefix for http://localhost dev.
	Insecure bool
	Now      func() time.Time
}

func (m *Manager) now() time.Time {
	if m.Now != nil {
		return m.Now()
	}
	return time.Now()
}

func (m *Manager) idle() time.Duration {
	if m.IdleTimeout > 0 {
		return m.IdleTimeout
	}
	return 12 * time.Hour
}

func (m *Manager) maxAge() time.Duration {
	if m.MaxAge > 0 {
		return m.MaxAge
	}
	return 7 * 24 * time.Hour
}

func (m *Manager) cookieName() string {
	if m.Insecure {
		return "cerberus_session"
	}
	return CookieName
}

// StartSession creates a fresh session (a new ID on every login, so a fixated
// ID is never upgraded) and sets the cookie.
func (m *Manager) StartSession(w http.ResponseWriter, r *http.Request, userID uuid.UUID, orgID *uuid.UUID) error {
	if c, err := r.Cookie(m.cookieName()); err == nil {
		_ = m.Store.DeleteSession(r.Context(), c.Value)
	}
	id := RandomToken(32)
	exp := m.now().Add(m.maxAge())
	if err := m.Store.CreateSession(r.Context(), id, userID, orgID, exp, clientIP(r), r.UserAgent()); err != nil {
		return err
	}
	http.SetCookie(w, &http.Cookie{
		Name: m.cookieName(), Value: id, Path: "/", Expires: exp, HttpOnly: true,
		Secure: !m.Insecure, SameSite: http.SameSiteLaxMode,
	})
	return nil
}

// EndSession deletes the session and clears the cookie.
func (m *Manager) EndSession(w http.ResponseWriter, r *http.Request) {
	if c, err := r.Cookie(m.cookieName()); err == nil {
		_ = m.Store.DeleteSession(r.Context(), c.Value)
	}
	http.SetCookie(w, &http.Cookie{Name: m.cookieName(), Value: "", Path: "/", MaxAge: -1, HttpOnly: true, Secure: !m.Insecure, SameSite: http.SameSiteLaxMode})
}

// Middleware authenticates with a Bearer API key or the session cookie and
// rejects unauthenticated requests with 401. Cookie-authenticated requests
// that change state must carry X-Requested-By (a header a cross-site form
// cannot send), which together with SameSite=Lax blocks CSRF.
func (m *Manager) Middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p, viaCookie, err := m.authenticate(r)
		if err != nil {
			if errors.Is(err, apperr.ErrForbidden) {
				httpx.Forbidden(w, r, "No access to an organization. Install the GitHub App or ask an admin for access.")
				return
			}
			if !errors.Is(err, apperr.ErrUnauthorized) {
				httpx.LoggerFrom(r.Context()).Error("authentication failed", "err", err)
				httpx.Internal(w, r)
				return
			}
			httpx.Unauthorized(w, r)
			return
		}
		if viaCookie && !safeMethod(r.Method) && r.Header.Get("X-Requested-By") == "" {
			httpx.Forbidden(w, r, "Missing X-Requested-By header.")
			return
		}
		next.ServeHTTP(w, r.WithContext(With(r.Context(), p)))
	})
}

func safeMethod(m string) bool {
	return m == http.MethodGet || m == http.MethodHead || m == http.MethodOptions
}

func (m *Manager) authenticate(r *http.Request) (Principal, bool, error) {
	ctx := r.Context()
	if h := r.Header.Get("Authorization"); h != "" {
		token, ok := strings.CutPrefix(h, "Bearer ")
		if !ok || !strings.HasPrefix(token, APIKeyPrefix) {
			return Principal{}, false, apperr.ErrUnauthorized
		}
		k, err := m.Store.APIKeyByHash(ctx, store.HashToken(token))
		if errors.Is(err, apperr.ErrNotFound) {
			return Principal{}, false, apperr.ErrUnauthorized
		}
		if err != nil {
			return Principal{}, false, err
		}
		if k.RevokedAt != nil || (k.ExpiresAt != nil && m.now().After(*k.ExpiresAt)) {
			return Principal{}, false, apperr.ErrUnauthorized
		}
		_ = m.Store.TouchAPIKey(ctx, k.ID)
		id := k.ID
		role := RoleMember
		if contains(k.Scopes, "admin") {
			role = RoleAdmin
		}
		return Principal{OrgID: k.OrgID, Role: role, APIKeyID: &id, Scopes: k.Scopes}, false, nil
	}

	c, err := r.Cookie(m.cookieName())
	if err != nil || c.Value == "" {
		return Principal{}, false, apperr.ErrUnauthorized
	}
	s, err := m.Store.GetSession(ctx, c.Value)
	if errors.Is(err, apperr.ErrNotFound) {
		return Principal{}, true, apperr.ErrUnauthorized
	}
	if err != nil {
		return Principal{}, true, err
	}
	now := m.now()
	if now.After(s.ExpiresAt) || now.Sub(s.LastSeenAt) > m.idle() {
		_ = m.Store.DeleteSession(ctx, c.Value)
		return Principal{}, true, apperr.ErrUnauthorized
	}
	if now.Sub(s.LastSeenAt) > time.Minute {
		_ = m.Store.TouchSession(ctx, c.Value)
	}
	uid := s.UserID
	p := Principal{UserID: &uid, SessionID: c.Value}
	if s.OrgID == nil {
		return p, true, apperr.ErrForbidden
	}
	role, err := m.Store.Role(ctx, *s.OrgID, s.UserID)
	if errors.Is(err, apperr.ErrNotFound) {
		return p, true, apperr.ErrForbidden
	}
	if err != nil {
		return p, true, err
	}
	p.OrgID, p.Role = *s.OrgID, role
	return p, true, nil
}

func contains(xs []string, x string) bool {
	for _, v := range xs {
		if v == x {
			return true
		}
	}
	return false
}

func clientIP(r *http.Request) string {
	host := r.RemoteAddr
	if i := strings.LastIndexByte(host, ':'); i > 0 {
		host = host[:i]
	}
	return strings.Trim(host, "[]")
}

// ClientIP returns the peer address without the port.
func ClientIP(r *http.Request) string { return clientIP(r) }
