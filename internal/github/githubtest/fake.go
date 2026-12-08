// Package githubtest provides an in-memory fake of the parts of the GitHub
// REST API that Cerberus uses, for offline tests.
package githubtest

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

// CheckRun is a check run as stored by the fake.
type CheckRun struct {
	ID          int64
	Repo        string
	Name        string
	HeadSHA     string
	Status      string
	Conclusion  string
	Title       string
	Summary     string
	Annotations []map[string]any
}

// Comment is a PR comment as stored by the fake.
type Comment struct {
	ID     int64
	Repo   string
	Number int
	Body   string
}

// Server is a fake GitHub. All fields are guarded by mu; use the accessor methods.
type Server struct {
	*httptest.Server
	Key *rsa.PrivateKey

	mu         sync.Mutex
	nextID     int64
	tokenCalls int
	checkRuns  map[int64]*CheckRun
	comments   map[int64]*Comment
	files      map[string][]map[string]any // "repo#number" -> PR files
	tarballs   map[string][]byte           // "repo@sha" -> tar.gz
	branches   map[string]string           // "repo:branch" -> sha
	contents   map[string][]byte           // "repo:branch:path" -> content
	pulls      []PullRequest
	// FailNext makes the next N API calls answer 502, to test retries.
	FailNext int
}

// New starts a fake GitHub and a fresh RSA key for the App.
func New() *Server {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		panic(err)
	}
	s := &Server{
		Key: key, nextID: 1000,
		checkRuns: map[int64]*CheckRun{}, comments: map[int64]*Comment{},
		files: map[string][]map[string]any{}, tarballs: map[string][]byte{},
		branches: map[string]string{}, contents: map[string][]byte{},
	}
	s.Server = httptest.NewServer(http.HandlerFunc(s.serve))
	return s
}

// PullRequest is a PR opened through the fake.
type PullRequest struct {
	Repo, Head, Base, Title, Body string
	Number                        int
}

// SetFile puts a file on a branch (creating the branch at "base-sha").
func (s *Server) SetFile(repo, branch, path string, content []byte) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.branches[repo+":"+branch]; !ok {
		s.branches[repo+":"+branch] = "base-sha"
	}
	s.contents[repo+":"+branch+":"+path] = content
}

// File returns a file's content on a branch.
func (s *Server) File(repo, branch, path string) ([]byte, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	b, ok := s.contents[repo+":"+branch+":"+path]
	return b, ok
}

// Pulls returns the PRs opened so far.
func (s *Server) Pulls() []PullRequest {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]PullRequest(nil), s.pulls...)
}

// SetPRFiles registers the changed files (name -> unified diff patch) of a PR.
func (s *Server) SetPRFiles(repo string, number int, patches map[string]string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var list []map[string]any
	for name, patch := range patches {
		list = append(list, map[string]any{"filename": name, "status": "modified", "patch": patch})
	}
	s.files[fmt.Sprintf("%s#%d", repo, number)] = list
}

// SetTarball registers repository content (path -> body) for a commit.
func (s *Server) SetTarball(repo, sha string, files map[string]string) {
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	root := strings.ReplaceAll(repo, "/", "-") + "-" + sha[:7] + "/"
	_ = tw.WriteHeader(&tar.Header{Name: root, Typeflag: tar.TypeDir, Mode: 0o755})
	for name, body := range files {
		_ = tw.WriteHeader(&tar.Header{Name: root + name, Typeflag: tar.TypeReg, Mode: 0o644, Size: int64(len(body))})
		_, _ = tw.Write([]byte(body))
	}
	_ = tw.Close()
	_ = gz.Close()
	s.mu.Lock()
	s.tarballs[repo+"@"+sha] = buf.Bytes()
	s.mu.Unlock()
}

// CheckRuns returns a snapshot of all check runs.
func (s *Server) CheckRuns() []CheckRun {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []CheckRun
	for _, c := range s.checkRuns {
		cp := *c
		cp.Annotations = append([]map[string]any(nil), c.Annotations...)
		out = append(out, cp)
	}
	return out
}

// Comments returns a snapshot of all PR comments.
func (s *Server) Comments() []Comment {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []Comment
	for _, c := range s.comments {
		out = append(out, *c)
	}
	return out
}

// TokenCalls reports how many installation tokens were minted.
func (s *Server) TokenCalls() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.tokenCalls
}

var (
	tokenPath    = regexp.MustCompile(`^/app/installations/(\d+)/access_tokens$`)
	filesPath    = regexp.MustCompile(`^/repos/([^/]+/[^/]+)/pulls/(\d+)/files$`)
	tarPath      = regexp.MustCompile(`^/repos/([^/]+/[^/]+)/tarball/([0-9a-fA-F]+)$`)
	checksPath   = regexp.MustCompile(`^/repos/([^/]+/[^/]+)/check-runs$`)
	checkPath    = regexp.MustCompile(`^/repos/([^/]+/[^/]+)/check-runs/(\d+)$`)
	commentsPath = regexp.MustCompile(`^/repos/([^/]+/[^/]+)/issues/(\d+)/comments$`)
	commentPath  = regexp.MustCompile(`^/repos/([^/]+/[^/]+)/issues/comments/(\d+)$`)
	refPath      = regexp.MustCompile(`^/repos/([^/]+/[^/]+)/git/ref/heads/(.+)$`)
	refsPath     = regexp.MustCompile(`^/repos/([^/]+/[^/]+)/git/refs$`)
	contentsPath = regexp.MustCompile(`^/repos/([^/]+/[^/]+)/contents/(.+)$`)
	pullsPath    = regexp.MustCompile(`^/repos/([^/]+/[^/]+)/pulls$`)
)

func (s *Server) serve(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.FailNext > 0 && !strings.HasPrefix(r.URL.Path, "/app") {
		s.FailNext--
		w.WriteHeader(http.StatusBadGateway)
		return
	}
	auth := r.Header.Get("Authorization")
	p := r.URL.Path

	switch {
	case p == "/app" && r.Method == http.MethodGet:
		if !strings.HasPrefix(auth, "Bearer ") {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		writeJSON(w, 200, map[string]any{"id": 1, "slug": "cerberus-test", "name": "Cerberus Test"})

	case tokenPath.MatchString(p) && r.Method == http.MethodPost:
		if !strings.HasPrefix(auth, "Bearer ") {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		s.tokenCalls++
		writeJSON(w, 201, map[string]any{"token": "ghs_fake" + strconv.Itoa(s.tokenCalls), "expires_at": time.Now().Add(time.Hour)})

	case !strings.HasPrefix(auth, "token ghs_fake"):
		w.WriteHeader(http.StatusUnauthorized)

	case refPath.MatchString(p) && r.Method == http.MethodGet:
		m := refPath.FindStringSubmatch(p)
		sha, ok := s.branches[m[1]+":"+m[2]]
		if !ok {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		writeJSON(w, 200, map[string]any{"object": map[string]string{"sha": sha}})

	case refsPath.MatchString(p) && r.Method == http.MethodPost:
		m := refsPath.FindStringSubmatch(p)
		var in struct{ Ref, SHA string }
		if !decode(w, r, &in) {
			return
		}
		b := strings.TrimPrefix(in.Ref, "refs/heads/")
		if _, ok := s.branches[m[1]+":"+b]; ok {
			w.WriteHeader(http.StatusUnprocessableEntity)
			return
		}
		s.branches[m[1]+":"+b] = in.SHA
		// The new branch starts with the base branch's files.
		for k, v := range s.contents {
			if parts := strings.SplitN(k, ":", 3); parts[0] == m[1] && s.branches[parts[0]+":"+parts[1]] == in.SHA && parts[1] != b {
				s.contents[m[1]+":"+b+":"+parts[2]] = v
			}
		}
		writeJSON(w, 201, map[string]any{"ref": in.Ref})

	case contentsPath.MatchString(p) && r.Method == http.MethodGet:
		m := contentsPath.FindStringSubmatch(p)
		b, ok := s.contents[m[1]+":"+r.URL.Query().Get("ref")+":"+m[2]]
		if !ok {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		writeJSON(w, 200, map[string]any{"path": m[2], "sha": fmt.Sprintf("blob-%d", len(b)), "encoding": "base64", "content": base64.StdEncoding.EncodeToString(b)})

	case contentsPath.MatchString(p) && r.Method == http.MethodPut:
		m := contentsPath.FindStringSubmatch(p)
		var in struct{ Message, Content, Branch, SHA string }
		if !decode(w, r, &in) {
			return
		}
		b, err := base64.StdEncoding.DecodeString(in.Content)
		if err != nil || in.Message == "" {
			w.WriteHeader(http.StatusUnprocessableEntity)
			return
		}
		s.contents[m[1]+":"+in.Branch+":"+m[2]] = b
		writeJSON(w, 200, map[string]any{})

	case pullsPath.MatchString(p) && r.Method == http.MethodPost:
		m := pullsPath.FindStringSubmatch(p)
		var in struct{ Head, Base, Title, Body string }
		if !decode(w, r, &in) {
			return
		}
		s.nextID++
		pr := PullRequest{Repo: m[1], Head: in.Head, Base: in.Base, Title: in.Title, Body: in.Body, Number: int(s.nextID)}
		s.pulls = append(s.pulls, pr)
		writeJSON(w, 201, map[string]any{"number": pr.Number, "html_url": fmt.Sprintf("https://github.test/%s/pull/%d", m[1], pr.Number)})

	case filesPath.MatchString(p) && r.Method == http.MethodGet:
		m := filesPath.FindStringSubmatch(p)
		files := s.files[m[1]+"#"+m[2]]
		if r.URL.Query().Get("page") != "1" && r.URL.Query().Get("page") != "" {
			files = nil
		}
		if files == nil {
			files = []map[string]any{}
		}
		writeJSON(w, 200, files)

	case tarPath.MatchString(p) && r.Method == http.MethodGet:
		m := tarPath.FindStringSubmatch(p)
		b, ok := s.tarballs[m[1]+"@"+m[2]]
		if !ok {
			writeJSON(w, 404, map[string]string{"message": "Not Found"})
			return
		}
		w.Header().Set("Content-Type", "application/x-gzip")
		_, _ = w.Write(b)

	case checksPath.MatchString(p) && r.Method == http.MethodPost:
		var in struct {
			Name, HeadSHA, Status, Conclusion string
			Output                            *struct {
				Title, Summary string
				Annotations    []map[string]any
			}
		}
		if !decode(w, r, &in) {
			return
		}
		s.nextID++
		run := &CheckRun{ID: s.nextID, Repo: checksPath.FindStringSubmatch(p)[1], Name: in.Name, HeadSHA: in.HeadSHA, Status: in.Status, Conclusion: in.Conclusion}
		if in.Output != nil {
			run.Title, run.Summary, run.Annotations = in.Output.Title, in.Output.Summary, in.Output.Annotations
		}
		s.checkRuns[run.ID] = run
		writeJSON(w, 201, map[string]any{"id": run.ID})

	case checkPath.MatchString(p) && r.Method == http.MethodPatch:
		id, _ := strconv.ParseInt(checkPath.FindStringSubmatch(p)[2], 10, 64)
		run, ok := s.checkRuns[id]
		if !ok {
			writeJSON(w, 404, map[string]string{"message": "Not Found"})
			return
		}
		var in struct {
			Status, Conclusion string
			Output             *struct {
				Title, Summary string
				Annotations    []map[string]any
			}
		}
		if !decode(w, r, &in) {
			return
		}
		if in.Output != nil && len(in.Output.Annotations) > 50 {
			writeJSON(w, 422, map[string]string{"message": "too many annotations"})
			return
		}
		if in.Status != "" {
			run.Status = in.Status
		}
		if in.Conclusion != "" {
			run.Conclusion = in.Conclusion
		}
		if in.Output != nil {
			if in.Output.Title != "" {
				run.Title, run.Summary = in.Output.Title, in.Output.Summary
			}
			run.Annotations = append(run.Annotations, in.Output.Annotations...)
		}
		writeJSON(w, 200, map[string]any{"id": id})

	case commentsPath.MatchString(p) && r.Method == http.MethodGet:
		m := commentsPath.FindStringSubmatch(p)
		n, _ := strconv.Atoi(m[2])
		out := []map[string]any{}
		for _, c := range s.comments {
			if c.Repo == m[1] && c.Number == n {
				out = append(out, map[string]any{"id": c.ID, "body": c.Body})
			}
		}
		writeJSON(w, 200, out)

	case commentsPath.MatchString(p) && r.Method == http.MethodPost:
		m := commentsPath.FindStringSubmatch(p)
		n, _ := strconv.Atoi(m[2])
		var in struct{ Body string }
		if !decode(w, r, &in) {
			return
		}
		s.nextID++
		s.comments[s.nextID] = &Comment{ID: s.nextID, Repo: m[1], Number: n, Body: in.Body}
		writeJSON(w, 201, map[string]any{"id": s.nextID, "body": in.Body})

	case commentPath.MatchString(p) && r.Method == http.MethodPatch:
		id, _ := strconv.ParseInt(commentPath.FindStringSubmatch(p)[2], 10, 64)
		c, ok := s.comments[id]
		if !ok {
			writeJSON(w, 404, map[string]string{"message": "Not Found"})
			return
		}
		var in struct{ Body string }
		if !decode(w, r, &in) {
			return
		}
		c.Body = in.Body
		writeJSON(w, 200, map[string]any{"id": id, "body": c.Body})

	default:
		writeJSON(w, 404, map[string]string{"message": "Not Found"})
	}
}

func decode(w http.ResponseWriter, r *http.Request, v any) bool {
	b, _ := io.ReadAll(r.Body)
	if err := json.Unmarshal(b, v); err != nil {
		writeJSON(w, 400, map[string]string{"message": err.Error()})
		return false
	}
	return true
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
