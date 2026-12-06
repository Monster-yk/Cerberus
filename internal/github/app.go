package github

import (
	"context"
	"crypto/rsa"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"strconv"
	"sync"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

// AppAuth mints App JWTs and caches installation access tokens.
type AppAuth struct {
	appID   int64
	key     *rsa.PrivateKey
	baseURL string
	http    *http.Client
	now     func() time.Time

	mu     sync.Mutex
	tokens map[int64]cachedToken
}

type cachedToken struct {
	token   string
	expires time.Time
}

// tokenSkew refreshes installation tokens this long before they expire.
const tokenSkew = 5 * time.Minute

// LoadPrivateKey reads a PEM-encoded RSA key from disk. The path comes from
// config; the key itself never lives in the repository.
func LoadPrivateKey(path string) (*rsa.PrivateKey, error) {
	b, err := os.ReadFile(path) //nolint:gosec // path is operator-supplied config
	if err != nil {
		return nil, fmt.Errorf("read github app key: %w", err)
	}
	key, err := jwt.ParseRSAPrivateKeyFromPEM(b)
	if err != nil {
		return nil, fmt.Errorf("parse github app key: %w", err)
	}
	return key, nil
}

// NewAppAuth builds an AppAuth. baseURL is "https://api.github.com" in
// production and an httptest server in tests.
func NewAppAuth(appID int64, key *rsa.PrivateKey, baseURL string, hc *http.Client) *AppAuth {
	return &AppAuth{
		appID: appID, key: key, baseURL: baseURL, http: hc,
		now:    time.Now,
		tokens: map[int64]cachedToken{},
	}
}

// JWT returns a short-lived RS256 token that authenticates as the App itself.
// iat is backdated 60s to tolerate clock drift; GitHub caps exp at 10 minutes.
func (a *AppAuth) JWT() (string, error) {
	now := a.now()
	claims := jwt.RegisteredClaims{
		Issuer:    strconv.FormatInt(a.appID, 10),
		IssuedAt:  jwt.NewNumericDate(now.Add(-60 * time.Second)),
		ExpiresAt: jwt.NewNumericDate(now.Add(9 * time.Minute)),
	}
	return jwt.NewWithClaims(jwt.SigningMethodRS256, claims).SignedString(a.key)
}

// InstallationToken returns a cached token for the installation, fetching a
// new one when missing or about to expire. Tokens last about an hour.
func (a *AppAuth) InstallationToken(ctx context.Context, installationID int64) (string, error) {
	a.mu.Lock()
	if t, ok := a.tokens[installationID]; ok && a.now().Add(tokenSkew).Before(t.expires) {
		a.mu.Unlock()
		return t.token, nil
	}
	a.mu.Unlock()

	appJWT, err := a.JWT()
	if err != nil {
		return "", err
	}
	url := fmt.Sprintf("%s/app/installations/%d/access_tokens", a.baseURL, installationID)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, nil)
	if err != nil {
		return "", err
	}
	setHeaders(req, "Bearer "+appJWT)

	resp, err := a.http.Do(req)
	if err != nil {
		return "", err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusCreated {
		return "", apiError(resp)
	}
	var out struct {
		Token     string    `json:"token"`
		ExpiresAt time.Time `json:"expires_at"`
	}
	if err := json.NewDecoder(limitBody(resp)).Decode(&out); err != nil {
		return "", fmt.Errorf("decode installation token: %w", err)
	}

	a.mu.Lock()
	a.tokens[installationID] = cachedToken{token: out.Token, expires: out.ExpiresAt}
	a.mu.Unlock()
	return out.Token, nil
}

// Forget drops a cached token, e.g. after GitHub answers 401.
func (a *AppAuth) Forget(installationID int64) {
	a.mu.Lock()
	delete(a.tokens, installationID)
	a.mu.Unlock()
}
