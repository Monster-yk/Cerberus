package autofix

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
	"strings"

	"github.com/Monster-yk/cerberus/internal/github"
)

// GitHub is the API the PR creator needs (github.Client implements it).
type GitHub interface {
	BranchSHA(ctx context.Context, inst int64, repo, branch string) (string, error)
	CreateBranch(ctx context.Context, inst int64, repo, branch, sha string) error
	GetFile(ctx context.Context, inst int64, repo, path, ref string) (github.RepoFile, error)
	PutFile(ctx context.Context, inst int64, repo, branch, path, msg string, content []byte, blobSHA string) error
	CreatePullRequest(ctx context.Context, inst int64, repo, head, base, title, body string) (github.PullRequest, error)
}

var _ GitHub = (*github.Client)(nil)

// PRCreator opens fix pull requests.
type PRCreator struct {
	GH GitHub
}

var safePath = regexp.MustCompile(`^[A-Za-z0-9._/@+-]+$`)

// BranchName is deterministic per fix so a retry reuses (and fails on)
// the same branch instead of opening duplicates.
func BranchName(f Fix) string {
	h := sha256.New()
	h.Write([]byte(f.Title))
	for _, e := range f.Edits {
		h.Write([]byte(e.Path))
		h.Write(e.New)
	}
	return "cerberus/fix-" + hex.EncodeToString(h.Sum(nil))[:12]
}

// Open creates a branch from base, commits each edit (refusing if the file
// changed since the fix was computed), and opens a PR.
func (p PRCreator) Open(ctx context.Context, inst int64, repo, base string, f Fix, extra string) (github.PullRequest, error) {
	if len(f.Edits) == 0 {
		return github.PullRequest{}, ErrNoFix
	}
	for _, e := range f.Edits {
		if !safePath.MatchString(e.Path) || strings.Contains(e.Path, "..") || strings.HasPrefix(e.Path, "/") || strings.HasPrefix(e.Path, ".github/") {
			return github.PullRequest{}, fmt.Errorf("autofix: refusing to edit %q", e.Path)
		}
	}
	sha, err := p.GH.BranchSHA(ctx, inst, repo, base)
	if err != nil {
		return github.PullRequest{}, fmt.Errorf("base branch: %w", err)
	}
	branch := BranchName(f)
	if err := p.GH.CreateBranch(ctx, inst, repo, branch, sha); err != nil {
		return github.PullRequest{}, fmt.Errorf("create branch: %w", err)
	}
	var diffs []string
	for _, e := range f.Edits {
		cur, err := p.GH.GetFile(ctx, inst, repo, e.Path, branch)
		if err != nil {
			return github.PullRequest{}, fmt.Errorf("read %s: %w", e.Path, err)
		}
		if !bytes.Equal(cur.Content, e.Old) {
			return github.PullRequest{}, fmt.Errorf("autofix: %s changed since the scan; rescan and retry", e.Path)
		}
		if err := p.GH.PutFile(ctx, inst, repo, branch, e.Path, f.Title, e.New, cur.SHA); err != nil {
			return github.PullRequest{}, fmt.Errorf("commit %s: %w", e.Path, err)
		}
		diffs = append(diffs, Diff(e))
	}
	body := fmt.Sprintf("%s\n\n%s\n\n```diff\n%s```\n\n_Opened by Cerberus autofix. Review the change and run the tests before merging; nothing is merged automatically._",
		f.Description, extra, strings.Join(diffs, "\n"))
	pr, err := p.GH.CreatePullRequest(ctx, inst, repo, branch, base, f.Title, body)
	if err != nil {
		return pr, fmt.Errorf("open PR: %w", err)
	}
	return pr, nil
}

// ErrStale is returned when the file changed.
var ErrStale = errors.New("autofix: file changed since the scan")
