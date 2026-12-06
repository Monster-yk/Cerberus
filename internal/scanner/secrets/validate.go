package secrets

import (
	"context"
	"net/http"
	"sync"
	"time"
)

// GitHubValidator checks whether a leaked GitHub token still works by calling
// GET /user on the GitHub API with it. It is OFF by default and only enabled
// with --validate, because:
//   - it sends the secret to a network service (only ever to its own provider);
//   - it uses the credential, which may show up in the owner's audit log;
//   - it is a request on someone else's behalf: only run it on code you own.
//
// Calls are rate-limited and results cached per secret.
type GitHubValidator struct {
	APIURL string       // default https://api.github.com
	Client *http.Client // default 10s timeout
	Every  time.Duration

	mu    sync.Mutex
	last  time.Time
	cache map[string]bool
}

var githubRules = map[string]bool{"github-pat": true, "github-fine-grained-pat": true, "github-app-token": true}

// Validate implements Validator.
func (v *GitHubValidator) Validate(ctx context.Context, ruleID, secret string) (bool, error) {
	if !githubRules[ruleID] {
		return false, nil
	}
	v.mu.Lock()
	if v.cache == nil {
		v.cache = map[string]bool{}
	}
	if ok, seen := v.cache[secret]; seen {
		v.mu.Unlock()
		return ok, nil
	}
	every := v.Every
	if every <= 0 {
		every = time.Second
	}
	if wait := time.Until(v.last.Add(every)); wait > 0 {
		v.mu.Unlock()
		select {
		case <-time.After(wait):
		case <-ctx.Done():
			return false, ctx.Err()
		}
		v.mu.Lock()
	}
	v.last = time.Now()
	v.mu.Unlock()

	api, client := v.APIURL, v.Client
	if api == "" {
		api = "https://api.github.com"
	}
	if client == nil {
		client = &http.Client{Timeout: 10 * time.Second}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, api+"/user", nil)
	if err != nil {
		return false, err
	}
	req.Header.Set("Authorization", "Bearer "+secret)
	req.Header.Set("Accept", "application/vnd.github+json")
	resp, err := client.Do(req)
	if err != nil {
		return false, err
	}
	_ = resp.Body.Close()
	ok := resp.StatusCode == http.StatusOK
	v.mu.Lock()
	v.cache[secret] = ok
	v.mu.Unlock()
	return ok, nil
}
