package github

import (
	"encoding/json"
	"strings"
)

// Account is a GitHub user or organisation.
type Account struct {
	ID    int64  `json:"id"`
	Login string `json:"login"`
	Type  string `json:"type"`
}

// Repo is the subset of a repository object Cerberus uses.
type Repo struct {
	ID            int64   `json:"id"`
	FullName      string  `json:"full_name"`
	Private       bool    `json:"private"`
	HTMLURL       string  `json:"html_url"`
	DefaultBranch string  `json:"default_branch"`
	Owner         Account `json:"owner"`
}

// OwnerLogin returns the owner login from FullName.
func (r Repo) OwnerLogin() string {
	o, _, _ := strings.Cut(r.FullName, "/")
	return o
}

// InstallationRef is the installation stub carried by most events.
type InstallationRef struct {
	ID int64 `json:"id"`
}

// Ref is a branch tip in a pull request.
type Ref struct {
	Ref  string `json:"ref"`
	SHA  string `json:"sha"`
	Repo Repo   `json:"repo"`
}

// PullRequestEvent is the "pull_request" webhook payload.
type PullRequestEvent struct {
	Action      string `json:"action"`
	Number      int    `json:"number"`
	PullRequest struct {
		Number int    `json:"number"`
		Head   Ref    `json:"head"`
		Base   Ref    `json:"base"`
		Draft  bool   `json:"draft"`
		State  string `json:"state"`
	} `json:"pull_request"`
	Repository   Repo            `json:"repository"`
	Installation InstallationRef `json:"installation"`
}

// ShouldScan reports whether the action changes the code under review.
func (e PullRequestEvent) ShouldScan() bool {
	switch e.Action {
	case "opened", "synchronize", "reopened":
		return true
	}
	return false
}

// PushEvent is the "push" webhook payload.
type PushEvent struct {
	Ref          string          `json:"ref"`
	Before       string          `json:"before"`
	After        string          `json:"after"`
	Deleted      bool            `json:"deleted"`
	Repository   Repo            `json:"repository"`
	Installation InstallationRef `json:"installation"`
}

// IsDefaultBranch reports whether the push updated the repository's default branch.
func (e PushEvent) IsDefaultBranch() bool {
	return !e.Deleted && e.Ref == "refs/heads/"+e.Repository.DefaultBranch
}

// InstallationEvent is the "installation" webhook payload.
type InstallationEvent struct {
	Action       string `json:"action"` // created, deleted, suspend, unsuspend, new_permissions_accepted
	Installation struct {
		ID      int64   `json:"id"`
		Account Account `json:"account"`
	} `json:"installation"`
	Repositories []InstalledRepo `json:"repositories"`
}

// InstalledRepo is the short repository form in installation events.
type InstalledRepo struct {
	ID       int64  `json:"id"`
	FullName string `json:"full_name"`
	Private  bool   `json:"private"`
}

// InstallationRepositoriesEvent is the "installation_repositories" payload.
type InstallationRepositoriesEvent struct {
	Action       string `json:"action"` // added, removed
	Installation struct {
		ID      int64   `json:"id"`
		Account Account `json:"account"`
	} `json:"installation"`
	RepositoriesAdded   []InstalledRepo `json:"repositories_added"`
	RepositoriesRemoved []InstalledRepo `json:"repositories_removed"`
}

// Parse decodes an event body into the matching struct. Unknown events
// return (nil, nil) so callers can acknowledge and ignore them.
func Parse(event string, body []byte) (any, error) {
	var v any
	switch event {
	case "pull_request":
		v = &PullRequestEvent{}
	case "push":
		v = &PushEvent{}
	case "installation":
		v = &InstallationEvent{}
	case "installation_repositories":
		v = &InstallationRepositoriesEvent{}
	default:
		return nil, nil
	}
	if err := json.Unmarshal(body, v); err != nil {
		return nil, err
	}
	return v, nil
}
