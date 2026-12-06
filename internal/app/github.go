package app

import (
	"time"

	"github.com/Monster-yk/cerberus/internal/config"
	"github.com/Monster-yk/cerberus/internal/github"
	"github.com/Monster-yk/cerberus/internal/httpx"
)

// GitHubClient builds an App-authenticated GitHub client from config.
func GitHubClient(cfg config.Config) (*github.Client, error) {
	if err := cfg.RequireGitHubApp(); err != nil {
		return nil, err
	}
	key, err := github.LoadPrivateKey(cfg.GitHubPrivateKeyPath)
	if err != nil {
		return nil, err
	}
	// API calls are bounded by their context (job deadline); the transport
	// still has connect/TLS timeouts. Token minting gets a short fixed timeout.
	api := httpx.NewClient(0)
	auth := github.NewAppAuth(cfg.GitHubAppID, key, cfg.GitHubAPIURL, httpx.NewClient(30*time.Second))
	return github.NewClient(auth, cfg.GitHubAPIURL, api), nil
}
