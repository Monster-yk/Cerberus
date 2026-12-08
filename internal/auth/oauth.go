package auth

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/Monster-yk/cerberus/internal/apperr"
	"github.com/Monster-yk/cerberus/internal/httpx"
	"github.com/Monster-yk/cerberus/internal/store"
	"github.com/Monster-yk/cerberus/internal/store/db"
)

// UserStore is what login needs beyond sessions.
type UserStore interface {
	UpsertGitHubUser(ctx context.Context, u store.GitHubUser) (db.User, error)
	OrgForInstallation(ctx context.Context, installationID int64) (uuid.UUID, error)
	EnsureMembership(ctx context.Context, orgID, userID uuid.UUID, role string) error
	Memberships(ctx context.Context, userID uuid.UUID) ([]store.Membership, error)
}

// InvitationAcceptor is implemented by stores that support invitations.
type InvitationAcceptor interface {
	AcceptInvitations(ctx context.Context, userID uuid.UUID, githubLogin string) (int, error)
}

// GitHubOAuth implements "Sign in with GitHub" for a GitHub App's user
// authorization flow, with a state cookie and PKCE (S256).
type GitHubOAuth struct {
	ClientID     string
	ClientSecret string
	RedirectURL  string // e.g. https://cerberus.example.com/auth/github/callback
	AfterLogin   string // where to send the browser afterwards, default "/"
	WebURL       string // https://github.com (tests point this at a fake)
	APIURL       string // https://api.github.com
	HTTP         *http.Client
	Users        UserStore
	Sessions     *Manager
}

const stateCookie = "cerberus_oauth"

func (o *GitHubOAuth) web() string { return strings.TrimRight(or(o.WebURL, "https://github.com"), "/") }
func (o *GitHubOAuth) api() string {
	return strings.TrimRight(or(o.APIURL, "https://api.github.com"), "/")
}

func or(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

// Login redirects to GitHub's consent page.
func (o *GitHubOAuth) Login(w http.ResponseWriter, r *http.Request) {
	state, verifier := RandomToken(24), RandomToken(48)
	http.SetCookie(w, &http.Cookie{
		Name: stateCookie, Value: state + "." + verifier, Path: "/auth/github", MaxAge: 600,
		HttpOnly: true, Secure: !o.Sessions.Insecure, SameSite: http.SameSiteLaxMode,
	})
	sum := sha256.Sum256([]byte(verifier))
	q := url.Values{
		"client_id":             {o.ClientID},
		"redirect_uri":          {o.RedirectURL},
		"state":                 {state},
		"code_challenge":        {base64.RawURLEncoding.EncodeToString(sum[:])},
		"code_challenge_method": {"S256"},
		"allow_signup":          {"false"},
	}
	http.Redirect(w, r, o.web()+"/login/oauth/authorize?"+q.Encode(), http.StatusFound)
}

// Callback exchanges the code, upserts the user, links their orgs via the
// App installations they can see and starts a session.
func (o *GitHubOAuth) Callback(w http.ResponseWriter, r *http.Request) {
	log := httpx.LoggerFrom(r.Context())
	c, err := r.Cookie(stateCookie)
	http.SetCookie(w, &http.Cookie{Name: stateCookie, Path: "/auth/github", MaxAge: -1, HttpOnly: true, Secure: !o.Sessions.Insecure})
	if err != nil {
		httpx.BadRequest(w, r, "Login expired; start again.", nil)
		return
	}
	state, verifier, _ := strings.Cut(c.Value, ".")
	got := r.URL.Query().Get("state")
	if state == "" || subtle.ConstantTimeCompare([]byte(state), []byte(got)) != 1 {
		httpx.BadRequest(w, r, "Login state mismatch; start again.", nil)
		return
	}
	if e := r.URL.Query().Get("error"); e != "" {
		httpx.BadRequest(w, r, "GitHub denied the login.", nil)
		return
	}
	token, err := o.exchange(r.Context(), r.URL.Query().Get("code"), verifier)
	if err != nil {
		log.Warn("oauth exchange failed", "err", err)
		httpx.BadRequest(w, r, "Could not complete login with GitHub.", nil)
		return
	}
	gu, err := o.profile(r.Context(), token)
	if err != nil {
		log.Error("github profile", "err", err)
		httpx.Internal(w, r)
		return
	}
	u, err := o.Users.UpsertGitHubUser(r.Context(), gu)
	if err != nil {
		log.Error("upsert user", "err", err)
		httpx.Internal(w, r)
		return
	}
	insts, err := o.installations(r.Context(), token)
	if err != nil {
		log.Warn("list installations", "err", err)
	}
	for _, id := range insts {
		orgID, err := o.Users.OrgForInstallation(r.Context(), id)
		if errors.Is(err, apperr.ErrNotFound) {
			continue
		}
		if err != nil {
			log.Error("installation org", "err", err)
			continue
		}
		if err := o.Users.EnsureMembership(r.Context(), orgID, u.ID, RoleMember); err != nil {
			log.Error("ensure membership", "err", err)
		}
	}
	// Open invitations for this GitHub login become memberships now.
	if acc, ok := o.Users.(InvitationAcceptor); ok {
		if n, err := acc.AcceptInvitations(r.Context(), u.ID, u.Login); err != nil {
			log.Error("accept invitations", "err", err)
		} else if n > 0 {
			log.Info("invitations accepted", "count", n)
		}
	}
	var active *uuid.UUID
	if ms, err := o.Users.Memberships(r.Context(), u.ID); err == nil && len(ms) > 0 {
		id := ms[0].ID
		active = &id
	}
	if err := o.Sessions.StartSession(w, r, u.ID, active); err != nil {
		log.Error("start session", "err", err)
		httpx.Internal(w, r)
		return
	}
	http.Redirect(w, r, or(o.AfterLogin, "/"), http.StatusFound)
}

func (o *GitHubOAuth) client() *http.Client {
	if o.HTTP != nil {
		return o.HTTP
	}
	return httpx.NewClient(15 * time.Second)
}

func (o *GitHubOAuth) exchange(ctx context.Context, code, verifier string) (string, error) {
	if code == "" {
		return "", errors.New("missing code")
	}
	form := url.Values{
		"client_id": {o.ClientID}, "client_secret": {o.ClientSecret}, "code": {code},
		"redirect_uri": {o.RedirectURL}, "code_verifier": {verifier},
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, o.web()+"/login/oauth/access_token", strings.NewReader(form.Encode()))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	var out struct {
		AccessToken string `json:"access_token"`
		Error       string `json:"error"`
	}
	if err := o.do(req, &out); err != nil {
		return "", err
	}
	if out.AccessToken == "" {
		return "", fmt.Errorf("token exchange: %s", or(out.Error, "no token"))
	}
	return out.AccessToken, nil
}

func (o *GitHubOAuth) get(ctx context.Context, token, path string, v any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, o.api()+path, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Accept", "application/vnd.github+json")
	return o.do(req, v)
}

func (o *GitHubOAuth) do(req *http.Request, v any) error {
	resp, err := o.client().Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode/100 != 2 {
		return fmt.Errorf("%s %s: status %d", req.Method, req.URL.Path, resp.StatusCode)
	}
	return json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(v)
}

func (o *GitHubOAuth) profile(ctx context.Context, token string) (store.GitHubUser, error) {
	var u struct {
		ID        int64  `json:"id"`
		Login     string `json:"login"`
		Name      string `json:"name"`
		Email     string `json:"email"`
		AvatarURL string `json:"avatar_url"`
	}
	if err := o.get(ctx, token, "/user", &u); err != nil {
		return store.GitHubUser{}, err
	}
	if u.ID == 0 || u.Login == "" {
		return store.GitHubUser{}, errors.New("github returned an empty profile")
	}
	return store.GitHubUser{ID: u.ID, Login: u.Login, Name: u.Name, Email: u.Email, AvatarURL: u.AvatarURL}, nil
}

func (o *GitHubOAuth) installations(ctx context.Context, token string) ([]int64, error) {
	var out struct {
		Installations []struct {
			ID int64 `json:"id"`
		} `json:"installations"`
	}
	if err := o.get(ctx, token, "/user/installations?per_page=100", &out); err != nil {
		return nil, err
	}
	ids := make([]int64, len(out.Installations))
	for i, in := range out.Installations {
		ids[i] = in.ID
	}
	return ids, nil
}
