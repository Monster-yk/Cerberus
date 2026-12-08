package github

import (
	"context"
	"encoding/base64"
	"fmt"
	"net/http"
	"net/url"
	"strings"
)

// RepoFile is a file read through the contents API.
type RepoFile struct {
	Path    string
	SHA     string // blob SHA, needed to update the file
	Content []byte
}

// GetFile reads path at ref (branch, tag or commit).
func (c *Client) GetFile(ctx context.Context, installationID int64, repo, path, ref string) (RepoFile, error) {
	if err := checkRepo(repo); err != nil {
		return RepoFile{}, err
	}
	var out struct {
		Path, SHA, Content, Encoding string
	}
	p := fmt.Sprintf("/repos/%s/contents/%s?ref=%s", repo, escapePath(path), url.QueryEscape(ref))
	if err := c.do(ctx, installationID, http.MethodGet, p, nil, &out); err != nil {
		return RepoFile{}, err
	}
	if out.Encoding != "base64" {
		return RepoFile{}, fmt.Errorf("github: %s: unexpected encoding %q", path, out.Encoding)
	}
	b, err := base64.StdEncoding.DecodeString(strings.ReplaceAll(out.Content, "\n", ""))
	if err != nil {
		return RepoFile{}, err
	}
	return RepoFile{Path: out.Path, SHA: out.SHA, Content: b}, nil
}

func escapePath(p string) string {
	parts := strings.Split(strings.TrimPrefix(p, "/"), "/")
	for i, s := range parts {
		parts[i] = url.PathEscape(s)
	}
	return strings.Join(parts, "/")
}

// BranchSHA returns the commit a branch points at.
func (c *Client) BranchSHA(ctx context.Context, installationID int64, repo, branch string) (string, error) {
	if err := checkRepo(repo); err != nil {
		return "", err
	}
	var out struct {
		Object struct {
			SHA string `json:"sha"`
		} `json:"object"`
	}
	err := c.do(ctx, installationID, http.MethodGet, fmt.Sprintf("/repos/%s/git/ref/heads/%s", repo, escapePath(branch)), nil, &out)
	return out.Object.SHA, err
}

// CreateBranch creates branch at sha.
func (c *Client) CreateBranch(ctx context.Context, installationID int64, repo, branch, sha string) error {
	if err := checkRepo(repo); err != nil {
		return err
	}
	return c.do(ctx, installationID, http.MethodPost, fmt.Sprintf("/repos/%s/git/refs", repo),
		map[string]string{"ref": "refs/heads/" + branch, "sha": sha}, nil, http.StatusCreated)
}

// PutFile commits new content for path on branch. blobSHA is the current
// blob (from GetFile) or "" to create the file.
func (c *Client) PutFile(ctx context.Context, installationID int64, repo, branch, path, message string, content []byte, blobSHA string) error {
	if err := checkRepo(repo); err != nil {
		return err
	}
	body := map[string]string{"message": message, "content": base64.StdEncoding.EncodeToString(content), "branch": branch}
	if blobSHA != "" {
		body["sha"] = blobSHA
	}
	return c.do(ctx, installationID, http.MethodPut, fmt.Sprintf("/repos/%s/contents/%s", repo, escapePath(path)), body, nil, http.StatusOK, http.StatusCreated)
}

// PullRequest is a created PR.
type PullRequest struct {
	Number  int    `json:"number"`
	HTMLURL string `json:"html_url"`
}

// CreatePullRequest opens a PR from head into base.
func (c *Client) CreatePullRequest(ctx context.Context, installationID int64, repo, head, base, title, body string) (PullRequest, error) {
	if err := checkRepo(repo); err != nil {
		return PullRequest{}, err
	}
	var pr PullRequest
	err := c.do(ctx, installationID, http.MethodPost, fmt.Sprintf("/repos/%s/pulls", repo),
		map[string]any{"head": head, "base": base, "title": title, "body": body, "maintainer_can_modify": true}, &pr, http.StatusCreated)
	return pr, err
}
