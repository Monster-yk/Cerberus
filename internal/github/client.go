package github

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strings"
	"time"

	"github.com/Monster-yk/cerberus/internal/retry"
)

// DefaultBaseURL is the public GitHub REST API.
const DefaultBaseURL = "https://api.github.com"

const maxJSONBytes = 10 << 20

var (
	repoNameRe = regexp.MustCompile(`^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$`)
	shaRe      = regexp.MustCompile(`^[0-9a-fA-F]{7,64}$`)
)

// ErrTooLarge is returned when a download exceeds its byte cap.
var ErrTooLarge = errors.New("github: download exceeds size limit")

// APIError is a non-2xx response from GitHub.
type APIError struct {
	Status  int
	Message string
}

func (e *APIError) Error() string {
	return fmt.Sprintf("github api: %d %s", e.Status, e.Message)
}

// Client calls the GitHub REST API as a GitHub App installation.
type Client struct {
	auth    *AppAuth
	baseURL string
	http    *http.Client
	retry   retry.Policy
}

// NewClient builds a Client. Reuse one per process.
func NewClient(auth *AppAuth, baseURL string, hc *http.Client) *Client {
	return &Client{
		auth: auth, baseURL: strings.TrimRight(baseURL, "/"), http: hc,
		retry: retry.Policy{Attempts: 4, Base: 500 * time.Millisecond, Max: 8 * time.Second},
	}
}

func setHeaders(req *http.Request, authz string) {
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("X-GitHub-Api-Version", "2022-11-28")
	req.Header.Set("User-Agent", "cerberus-app")
	if authz != "" {
		req.Header.Set("Authorization", authz)
	}
}

func limitBody(resp *http.Response) io.Reader {
	return io.LimitReader(resp.Body, maxJSONBytes)
}

func apiError(resp *http.Response) error {
	var body struct {
		Message string `json:"message"`
	}
	_ = json.NewDecoder(io.LimitReader(resp.Body, 64<<10)).Decode(&body)
	return &APIError{Status: resp.StatusCode, Message: body.Message}
}

// retryable reports whether a failed call is worth repeating.
func retryable(resp *http.Response) bool {
	switch {
	case resp.StatusCode == http.StatusTooManyRequests, resp.StatusCode >= 500:
		return true
	case resp.StatusCode == http.StatusForbidden && resp.Header.Get("X-RateLimit-Remaining") == "0":
		return true
	}
	return false
}

func checkRepo(full string) error {
	if !repoNameRe.MatchString(full) {
		return fmt.Errorf("github: invalid repository name %q", full)
	}
	return nil
}

// do sends a JSON request as the installation and decodes a JSON reply into
// out (if non-nil). It retries transient failures and refreshes the token on 401.
func (c *Client) do(ctx context.Context, installationID int64, method, path string, in, out any, wantStatus ...int) error {
	var payload []byte
	if in != nil {
		var err error
		if payload, err = json.Marshal(in); err != nil {
			return err
		}
	}
	return retry.Do(ctx, c.retry, func(ctx context.Context) error {
		token, err := c.auth.InstallationToken(ctx, installationID)
		if err != nil {
			return err
		}
		req, err := http.NewRequestWithContext(ctx, method, c.baseURL+path, bytes.NewReader(payload))
		if err != nil {
			return retry.Permanent(err)
		}
		setHeaders(req, "token "+token)
		if in != nil {
			req.Header.Set("Content-Type", "application/json")
		}

		resp, err := c.http.Do(req)
		if err != nil {
			return err // network errors are retried
		}
		defer func() { _ = resp.Body.Close() }()

		if !statusOK(resp.StatusCode, wantStatus) {
			apiErr := apiError(resp)
			if resp.StatusCode == http.StatusUnauthorized {
				c.auth.Forget(installationID)
				return apiErr
			}
			if retryable(resp) {
				return apiErr
			}
			return retry.Permanent(apiErr)
		}
		if out == nil {
			_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxJSONBytes))
			return nil
		}
		if err := json.NewDecoder(limitBody(resp)).Decode(out); err != nil {
			return retry.Permanent(fmt.Errorf("decode %s %s: %w", method, path, err))
		}
		return nil
	})
}

func statusOK(code int, want []int) bool {
	if len(want) == 0 {
		return code >= 200 && code < 300
	}
	for _, w := range want {
		if code == w {
			return true
		}
	}
	return false
}

// App is the authenticated GitHub App.
type App struct {
	ID   int64  `json:"id"`
	Slug string `json:"slug"`
	Name string `json:"name"`
}

// GetApp returns the App itself (authenticates with the App JWT).
func (c *Client) GetApp(ctx context.Context) (App, error) {
	appJWT, err := c.auth.JWT()
	if err != nil {
		return App{}, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.baseURL+"/app", nil)
	if err != nil {
		return App{}, err
	}
	setHeaders(req, "Bearer "+appJWT)
	resp, err := c.http.Do(req)
	if err != nil {
		return App{}, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return App{}, apiError(resp)
	}
	var a App
	return a, json.NewDecoder(limitBody(resp)).Decode(&a)
}

// PRFile is one changed file in a pull request. Patch is the unified diff
// hunk text (absent for binary or very large files).
type PRFile struct {
	Filename string `json:"filename"`
	Status   string `json:"status"`
	Patch    string `json:"patch"`
}

// ListPullRequestFiles returns every changed file (GitHub caps this at 3000).
func (c *Client) ListPullRequestFiles(ctx context.Context, installationID int64, repo string, number int) ([]PRFile, error) {
	if err := checkRepo(repo); err != nil {
		return nil, err
	}
	var all []PRFile
	for page := 1; page <= 30; page++ {
		var batch []PRFile
		path := fmt.Sprintf("/repos/%s/pulls/%d/files?per_page=100&page=%d", repo, number, page)
		if err := c.do(ctx, installationID, http.MethodGet, path, nil, &batch); err != nil {
			return nil, err
		}
		all = append(all, batch...)
		if len(batch) < 100 {
			break
		}
	}
	return all, nil
}

// DownloadTarball streams the repository at sha into w, refusing more than
// maxBytes. GitHub redirects to codeload; Go's client drops the Authorization
// header on that cross-host redirect, which is what we want.
func (c *Client) DownloadTarball(ctx context.Context, installationID int64, repo, sha string, w io.Writer, maxBytes int64) (int64, error) {
	if err := checkRepo(repo); err != nil {
		return 0, err
	}
	if !shaRe.MatchString(sha) {
		return 0, fmt.Errorf("github: invalid sha %q", sha)
	}
	token, err := c.auth.InstallationToken(ctx, installationID)
	if err != nil {
		return 0, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, fmt.Sprintf("%s/repos/%s/tarball/%s", c.baseURL, repo, sha), nil)
	if err != nil {
		return 0, err
	}
	setHeaders(req, "token "+token)
	resp, err := c.http.Do(req)
	if err != nil {
		return 0, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return 0, apiError(resp)
	}
	if resp.ContentLength > maxBytes {
		return 0, ErrTooLarge
	}
	n, err := io.Copy(w, io.LimitReader(resp.Body, maxBytes+1))
	if err != nil {
		return n, err
	}
	if n > maxBytes {
		return n, ErrTooLarge
	}
	return n, nil
}

// Annotation marks a line range in a check run.
type Annotation struct {
	Path            string `json:"path"`
	StartLine       int    `json:"start_line"`
	EndLine         int    `json:"end_line"`
	AnnotationLevel string `json:"annotation_level"` // notice, warning, failure
	Title           string `json:"title,omitempty"`
	Message         string `json:"message"`
}

// CheckOutput is the visible body of a check run.
type CheckOutput struct {
	Title       string       `json:"title"`
	Summary     string       `json:"summary"`
	Annotations []Annotation `json:"annotations,omitempty"`
}

// CheckRun is the create/update payload for a check run.
type CheckRun struct {
	Name        string       `json:"name,omitempty"`
	HeadSHA     string       `json:"head_sha,omitempty"`
	Status      string       `json:"status,omitempty"`     // queued, in_progress, completed
	Conclusion  string       `json:"conclusion,omitempty"` // success, failure, neutral, cancelled
	ExternalID  string       `json:"external_id,omitempty"`
	StartedAt   *time.Time   `json:"started_at,omitempty"`
	CompletedAt *time.Time   `json:"completed_at,omitempty"`
	Output      *CheckOutput `json:"output,omitempty"`
}

// MaxAnnotationsPerRequest is GitHub's per-call annotation limit.
const MaxAnnotationsPerRequest = 50

// CreateCheckRun creates a check run and returns its ID.
func (c *Client) CreateCheckRun(ctx context.Context, installationID int64, repo string, run CheckRun) (int64, error) {
	if err := checkRepo(repo); err != nil {
		return 0, err
	}
	var out struct {
		ID int64 `json:"id"`
	}
	err := c.do(ctx, installationID, http.MethodPost, "/repos/"+repo+"/check-runs", run, &out, http.StatusCreated)
	return out.ID, err
}

// UpdateCheckRun updates a check run. Annotations are sent in batches of 50;
// GitHub appends each batch to those already on the run.
func (c *Client) UpdateCheckRun(ctx context.Context, installationID int64, repo string, id int64, run CheckRun) error {
	if err := checkRepo(repo); err != nil {
		return err
	}
	path := fmt.Sprintf("/repos/%s/check-runs/%d", repo, id)
	var annotations []Annotation
	if run.Output != nil {
		annotations = run.Output.Annotations
	}
	first := true
	for first || len(annotations) > 0 {
		batch := annotations[:min(len(annotations), MaxAnnotationsPerRequest)]
		annotations = annotations[len(batch):]
		payload := run
		if run.Output != nil {
			out := *run.Output
			out.Annotations = batch
			payload.Output = &out
		}
		if !first {
			// Later batches only add annotations; keep status/conclusion from the first call.
			payload = CheckRun{Output: payload.Output}
		}
		if err := c.do(ctx, installationID, http.MethodPatch, path, payload, nil); err != nil {
			return err
		}
		first = false
	}
	return nil
}

// IssueComment is a PR conversation comment.
type IssueComment struct {
	ID   int64  `json:"id"`
	Body string `json:"body"`
}

// UpsertComment edits the PR comment containing marker, or creates one, so a
// PR gets a single Cerberus comment no matter how many times it is pushed.
func (c *Client) UpsertComment(ctx context.Context, installationID int64, repo string, number int, marker, body string) (int64, error) {
	if err := checkRepo(repo); err != nil {
		return 0, err
	}
	if !strings.Contains(body, marker) {
		body = marker + "\n" + body
	}
	for page := 1; page <= 20; page++ {
		var comments []IssueComment
		path := fmt.Sprintf("/repos/%s/issues/%d/comments?per_page=100&page=%d", repo, number, page)
		if err := c.do(ctx, installationID, http.MethodGet, path, nil, &comments); err != nil {
			return 0, err
		}
		for _, cm := range comments {
			if strings.Contains(cm.Body, marker) {
				err := c.do(ctx, installationID, http.MethodPatch,
					fmt.Sprintf("/repos/%s/issues/comments/%d", repo, cm.ID), map[string]string{"body": body}, nil)
				return cm.ID, err
			}
		}
		if len(comments) < 100 {
			break
		}
	}
	var created IssueComment
	err := c.do(ctx, installationID, http.MethodPost, fmt.Sprintf("/repos/%s/issues/%d/comments", repo, number),
		map[string]string{"body": body}, &created, http.StatusCreated)
	return created.ID, err
}
