package auth

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/Monster-yk/cerberus/internal/apperr"
	"github.com/Monster-yk/cerberus/internal/store"
	"github.com/Monster-yk/cerberus/internal/store/db"
)

type fakeStore struct {
	mu       sync.Mutex
	sessions map[string]store.Session
	roles    map[[2]uuid.UUID]string
	keys     map[string]store.APIKey
	users    map[int64]db.User
	orgs     map[int64]uuid.UUID
}

func newFake() *fakeStore {
	return &fakeStore{sessions: map[string]store.Session{}, roles: map[[2]uuid.UUID]string{}, keys: map[string]store.APIKey{},
		users: map[int64]db.User{}, orgs: map[int64]uuid.UUID{}}
}

func (f *fakeStore) CreateSession(_ context.Context, id string, u uuid.UUID, o *uuid.UUID, exp time.Time, _, _ string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.sessions[id] = store.Session{UserID: u, OrgID: o, ExpiresAt: exp, LastSeenAt: time.Now(), CreatedAt: time.Now()}
	return nil
}
func (f *fakeStore) GetSession(_ context.Context, id string) (store.Session, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	s, ok := f.sessions[id]
	if !ok {
		return s, apperr.ErrNotFound
	}
	return s, nil
}
func (f *fakeStore) TouchSession(context.Context, string) error { return nil }
func (f *fakeStore) SetSessionOrg(_ context.Context, id string, o uuid.UUID) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	s := f.sessions[id]
	s.OrgID = &o
	f.sessions[id] = s
	return nil
}
func (f *fakeStore) DeleteSession(_ context.Context, id string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	delete(f.sessions, id)
	return nil
}
func (f *fakeStore) Role(_ context.Context, o, u uuid.UUID) (string, error) {
	r, ok := f.roles[[2]uuid.UUID{o, u}]
	if !ok {
		return "", apperr.ErrNotFound
	}
	return r, nil
}
func (f *fakeStore) APIKeyByHash(_ context.Context, h []byte) (store.APIKey, error) {
	k, ok := f.keys[string(h)]
	if !ok {
		return k, apperr.ErrNotFound
	}
	return k, nil
}
func (f *fakeStore) TouchAPIKey(context.Context, uuid.UUID) error { return nil }
func (f *fakeStore) UpsertGitHubUser(_ context.Context, u store.GitHubUser) (db.User, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if x, ok := f.users[u.ID]; ok {
		return x, nil
	}
	x := db.User{ID: uuid.New(), Login: u.Login}
	f.users[u.ID] = x
	return x, nil
}
func (f *fakeStore) OrgForInstallation(_ context.Context, id int64) (uuid.UUID, error) {
	o, ok := f.orgs[id]
	if !ok {
		return o, apperr.ErrNotFound
	}
	return o, nil
}
func (f *fakeStore) EnsureMembership(_ context.Context, o, u uuid.UUID, role string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if _, ok := f.roles[[2]uuid.UUID{o, u}]; !ok {
		f.roles[[2]uuid.UUID{o, u}] = role
	}
	return nil
}
func (f *fakeStore) Memberships(_ context.Context, u uuid.UUID) ([]store.Membership, error) {
	var out []store.Membership
	for k, r := range f.roles {
		if k[1] == u {
			out = append(out, store.Membership{ID: k[0], Role: r})
		}
	}
	return out, nil
}

func protected(m *Manager) http.Handler {
	return m.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p, _ := From(r.Context())
		_ = json.NewEncoder(w).Encode(map[string]any{"org": p.OrgID, "role": p.Role})
	}))
}

func TestMiddlewareRejectsAnonymous(t *testing.T) {
	m := &Manager{Store: newFake(), Insecure: true}
	rec := httptest.NewRecorder()
	protected(m).ServeHTTP(rec, httptest.NewRequest("GET", "/x", nil))
	if rec.Code != 401 {
		t.Fatalf("got %d", rec.Code)
	}
}

func TestSessionLifecycle(t *testing.T) {
	f := newFake()
	now := time.Now()
	m := &Manager{Store: f, Insecure: true, IdleTimeout: time.Hour, Now: func() time.Time { return now }}
	org, user := uuid.New(), uuid.New()
	f.roles[[2]uuid.UUID{org, user}] = RoleAdmin

	rec := httptest.NewRecorder()
	if err := m.StartSession(rec, httptest.NewRequest("GET", "/", nil), user, &org); err != nil {
		t.Fatal(err)
	}
	cookie := rec.Result().Cookies()[0]
	if !cookie.HttpOnly || cookie.SameSite != http.SameSiteLaxMode {
		t.Fatalf("weak cookie: %+v", cookie)
	}
	for id := range f.sessions {
		if id != cookie.Value {
			t.Fatal("stored ID must be the cookie value (the store hashes it)")
		}
	}

	get := func(method string, hdr bool) int {
		req := httptest.NewRequest(method, "/x", nil)
		req.AddCookie(cookie)
		if hdr {
			req.Header.Set("X-Requested-By", "cerberus")
		}
		rec := httptest.NewRecorder()
		protected(m).ServeHTTP(rec, req)
		return rec.Code
	}
	if c := get("GET", false); c != 200 {
		t.Fatalf("GET with session: %d", c)
	}
	if c := get("POST", false); c != 403 {
		t.Fatalf("POST without CSRF header: %d", c)
	}
	if c := get("POST", true); c != 200 {
		t.Fatalf("POST with CSRF header: %d", c)
	}

	// Login again rotates the ID and kills the old one.
	req := httptest.NewRequest("GET", "/", nil)
	req.AddCookie(cookie)
	rec = httptest.NewRecorder()
	_ = m.StartSession(rec, req, user, &org)
	if _, ok := f.sessions[cookie.Value]; ok {
		t.Fatal("old session survived re-login")
	}
	cookie = rec.Result().Cookies()[0]

	now = now.Add(2 * time.Hour) // idle timeout
	if c := get("GET", false); c != 401 {
		t.Fatalf("idle session accepted: %d", c)
	}
}

func TestSessionWithoutOrgIsForbidden(t *testing.T) {
	f := newFake()
	m := &Manager{Store: f, Insecure: true}
	rec := httptest.NewRecorder()
	_ = m.StartSession(rec, httptest.NewRequest("GET", "/", nil), uuid.New(), nil)
	req := httptest.NewRequest("GET", "/x", nil)
	req.AddCookie(rec.Result().Cookies()[0])
	rec = httptest.NewRecorder()
	protected(m).ServeHTTP(rec, req)
	if rec.Code != 403 {
		t.Fatalf("got %d", rec.Code)
	}
}

func TestAPIKeys(t *testing.T) {
	f := newFake()
	m := &Manager{Store: f}
	org := uuid.New()
	past := time.Now().Add(-time.Hour)
	f.keys[string(store.HashToken("cerb_good"))] = store.APIKey{ID: uuid.New(), OrgID: org, Scopes: []string{"read"}}
	f.keys[string(store.HashToken("cerb_revoked"))] = store.APIKey{ID: uuid.New(), OrgID: org, RevokedAt: &past}
	f.keys[string(store.HashToken("cerb_expired"))] = store.APIKey{ID: uuid.New(), OrgID: org, ExpiresAt: &past}
	for tok, want := range map[string]int{"cerb_good": 200, "cerb_revoked": 401, "cerb_expired": 401, "cerb_nope": 401, "ghp_x": 401} {
		req := httptest.NewRequest("POST", "/x", nil) // keys need no CSRF header
		req.Header.Set("Authorization", "Bearer "+tok)
		rec := httptest.NewRecorder()
		protected(m).ServeHTTP(rec, req)
		if rec.Code != want {
			t.Errorf("%s: got %d want %d", tok, rec.Code, want)
		}
	}
}

func TestRequire(t *testing.T) {
	key := uuid.New()
	ctx := With(context.Background(), Principal{Role: RoleMember, APIKeyID: &key, Scopes: []string{"read"}})
	if err := Require(ctx, RoleViewer, "read"); err != nil {
		t.Fatal(err)
	}
	if err := Require(ctx, RoleMember, "write"); err != apperr.ErrForbidden {
		t.Fatal("missing scope allowed")
	}
	if err := Require(ctx, RoleAdmin, ""); err != apperr.ErrForbidden {
		t.Fatal("low role allowed")
	}
	if err := Require(context.Background(), RoleViewer, ""); err != apperr.ErrUnauthorized {
		t.Fatal("anonymous allowed")
	}
}

func TestOAuthFlow(t *testing.T) {
	f := newFake()
	org := uuid.New()
	f.orgs[77] = org
	var gotVerifier string
	gh := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/login/oauth/access_token":
			_ = r.ParseForm()
			gotVerifier = r.Form.Get("code_verifier")
			if r.Form.Get("code") != "the-code" {
				_, _ = w.Write([]byte(`{"error":"bad_verification_code"}`))
				return
			}
			_, _ = w.Write([]byte(`{"access_token":"gho_x"}`))
		case "/user":
			_, _ = w.Write([]byte(`{"id":42,"login":"octo","avatar_url":"a"}`))
		case "/user/installations":
			_, _ = w.Write([]byte(`{"installations":[{"id":77},{"id":99}]}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer gh.Close()
	m := &Manager{Store: f, Insecure: true}
	o := &GitHubOAuth{ClientID: "cid", ClientSecret: "s", RedirectURL: "http://x/cb", WebURL: gh.URL, APIURL: gh.URL, Users: f, Sessions: m}

	rec := httptest.NewRecorder()
	o.Login(rec, httptest.NewRequest("GET", "/auth/github/login", nil))
	loc, _ := url.Parse(rec.Header().Get("Location"))
	state := loc.Query().Get("state")
	if loc.Query().Get("code_challenge_method") != "S256" || state == "" {
		t.Fatalf("bad authorize URL %s", loc)
	}
	sc := rec.Result().Cookies()[0]

	// Wrong state is rejected.
	req := httptest.NewRequest("GET", "/auth/github/callback?code=the-code&state=evil", nil)
	req.AddCookie(sc)
	rec = httptest.NewRecorder()
	o.Callback(rec, req)
	if rec.Code != 400 {
		t.Fatalf("state mismatch accepted: %d", rec.Code)
	}

	req = httptest.NewRequest("GET", "/auth/github/callback?code=the-code&state="+state, nil)
	req.AddCookie(sc)
	rec = httptest.NewRecorder()
	o.Callback(rec, req)
	if rec.Code != 302 {
		t.Fatalf("callback: %d %s", rec.Code, rec.Body)
	}
	if !strings.HasSuffix(sc.Value, gotVerifier) || gotVerifier == "" {
		t.Fatal("PKCE verifier not sent")
	}
	var session *http.Cookie
	for _, c := range rec.Result().Cookies() {
		if c.Name == "cerberus_session" {
			session = c
		}
	}
	if session == nil {
		t.Fatal("no session cookie")
	}
	req = httptest.NewRequest("GET", "/x", nil)
	req.AddCookie(session)
	rec = httptest.NewRecorder()
	protected(m).ServeHTTP(rec, req)
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), org.String()) || !strings.Contains(rec.Body.String(), RoleMember) {
		t.Fatalf("after login: %d %s", rec.Code, rec.Body)
	}
}
