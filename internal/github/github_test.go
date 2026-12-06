package github_test

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/golang-jwt/jwt/v5"

	"github.com/Monster-yk/cerberus/internal/github"
	"github.com/Monster-yk/cerberus/internal/github/githubtest"
)

func TestVerifySignature(t *testing.T) {
	secret := []byte("s3cret")
	body := []byte(`{"action":"opened"}`)
	good := github.Sign(secret, body)

	cases := []struct {
		name   string
		secret []byte
		body   []byte
		header string
		want   error
	}{
		{"valid", secret, body, good, nil},
		{"wrong secret", []byte("other"), body, good, github.ErrBadSignature},
		{"tampered body", secret, []byte(`{"action":"closed"}`), good, github.ErrBadSignature},
		{"missing header", secret, body, "", github.ErrMissingSignature},
		{"wrong prefix", secret, body, strings.Replace(good, "sha256=", "sha1=", 1), github.ErrBadSignature},
		{"truncated", secret, body, good[:len(good)-2], github.ErrBadSignature},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if err := github.VerifySignature(tc.secret, tc.body, tc.header); !errors.Is(err, tc.want) {
				t.Fatalf("got %v want %v", err, tc.want)
			}
		})
	}
}

func TestReadDelivery(t *testing.T) {
	secret := []byte("s")
	body := `{"zen":"hi"}`
	req := httptest.NewRequest(http.MethodPost, "/webhooks/github", strings.NewReader(body))
	req.Header.Set("X-Hub-Signature-256", github.Sign(secret, []byte(body)))
	req.Header.Set("X-GitHub-Delivery", "d-1")
	req.Header.Set("X-GitHub-Event", "ping")
	d, err := github.ReadDelivery(req, secret)
	if err != nil || d.ID != "d-1" || d.Event != "ping" || string(d.Body) != body {
		t.Fatalf("%+v %v", d, err)
	}
}

func TestParsePullRequest(t *testing.T) {
	body := []byte(`{"action":"synchronize","number":7,
	  "pull_request":{"number":7,"head":{"ref":"feat","sha":"abc1234"},"base":{"ref":"main","sha":"def5678"}},
	  "repository":{"id":42,"full_name":"acme/api","default_branch":"main","owner":{"login":"acme"}},
	  "installation":{"id":99}}`)
	v, err := github.Parse("pull_request", body)
	if err != nil {
		t.Fatal(err)
	}
	pr := v.(*github.PullRequestEvent)
	if !pr.ShouldScan() || pr.PullRequest.Head.SHA != "abc1234" || pr.Installation.ID != 99 || pr.Repository.OwnerLogin() != "acme" {
		t.Fatalf("%+v", pr)
	}
	if v, _ := github.Parse("star", body); v != nil {
		t.Fatal("unknown event should parse to nil")
	}
}

func TestPushIsDefaultBranch(t *testing.T) {
	e := github.PushEvent{Ref: "refs/heads/main"}
	e.Repository.DefaultBranch = "main"
	if !e.IsDefaultBranch() {
		t.Fatal("main push should count")
	}
	e.Deleted = true
	if e.IsDefaultBranch() {
		t.Fatal("branch deletion should not count")
	}
}

func newClient(t *testing.T) (*github.Client, *githubtest.Server) {
	t.Helper()
	fake := githubtest.New()
	t.Cleanup(fake.Close)
	auth := github.NewAppAuth(1, fake.Key, fake.URL, fake.Client())
	return github.NewClient(auth, fake.URL, fake.Client()), fake
}

func TestAppJWT(t *testing.T) {
	fake := githubtest.New()
	defer fake.Close()
	auth := github.NewAppAuth(12345, fake.Key, fake.URL, fake.Client())
	tok, err := auth.JWT()
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := jwt.Parse(tok, func(*jwt.Token) (any, error) { return &fake.Key.PublicKey, nil },
		jwt.WithValidMethods([]string{"RS256"}))
	if err != nil || !parsed.Valid {
		t.Fatalf("invalid JWT: %v", err)
	}
	if iss, _ := parsed.Claims.GetIssuer(); iss != "12345" {
		t.Fatalf("iss = %q", iss)
	}

	c := github.NewClient(auth, fake.URL, fake.Client())
	app, err := c.GetApp(context.Background())
	if err != nil || app.Slug != "cerberus-test" {
		t.Fatalf("%+v %v", app, err)
	}
}

func TestInstallationTokenIsCached(t *testing.T) {
	c, fake := newClient(t)
	ctx := context.Background()
	fake.SetPRFiles("acme/api", 1, map[string]string{"a.go": "@@ -1 +1 @@\n-a\n+b"})
	for i := 0; i < 3; i++ {
		if _, err := c.ListPullRequestFiles(ctx, 7, "acme/api", 1); err != nil {
			t.Fatal(err)
		}
	}
	if n := fake.TokenCalls(); n != 1 {
		t.Fatalf("token minted %d times, want 1", n)
	}
}

func TestRetriesTransientErrors(t *testing.T) {
	c, fake := newClient(t)
	fake.SetPRFiles("acme/api", 1, map[string]string{"a.go": ""})
	fake.FailNext = 2
	files, err := c.ListPullRequestFiles(context.Background(), 7, "acme/api", 1)
	if err != nil || len(files) != 1 {
		t.Fatalf("%v %v", files, err)
	}
}

func TestDownloadTarballCap(t *testing.T) {
	c, fake := newClient(t)
	fake.SetTarball("acme/api", "abc1234", map[string]string{"big.txt": strings.Repeat("x", 100_000)})

	var buf bytes.Buffer
	if _, err := c.DownloadTarball(context.Background(), 7, "acme/api", "abc1234", &buf, 10<<20); err != nil {
		t.Fatal(err)
	}
	if _, err := c.DownloadTarball(context.Background(), 7, "acme/api", "abc1234", &bytes.Buffer{}, 100); !errors.Is(err, github.ErrTooLarge) {
		t.Fatalf("want ErrTooLarge, got %v", err)
	}
	if _, err := c.DownloadTarball(context.Background(), 7, "../etc", "abc1234", &buf, 100); err == nil {
		t.Fatal("bad repo name accepted")
	}
}

func TestCheckRunAnnotationsAreBatched(t *testing.T) {
	c, fake := newClient(t)
	ctx := context.Background()
	id, err := c.CreateCheckRun(ctx, 7, "acme/api", github.CheckRun{Name: "Cerberus", HeadSHA: "abc1234", Status: "in_progress"})
	if err != nil {
		t.Fatal(err)
	}
	var anns []github.Annotation
	for i := 1; i <= 120; i++ {
		anns = append(anns, github.Annotation{Path: "a.go", StartLine: i, EndLine: i, AnnotationLevel: "warning", Message: "m"})
	}
	err = c.UpdateCheckRun(ctx, 7, "acme/api", id, github.CheckRun{
		Status: "completed", Conclusion: "failure",
		Output: &github.CheckOutput{Title: "3 findings", Summary: "s", Annotations: anns},
	})
	if err != nil {
		t.Fatal(err)
	}
	runs := fake.CheckRuns()
	if len(runs) != 1 || len(runs[0].Annotations) != 120 || runs[0].Conclusion != "failure" || runs[0].Status != "completed" {
		t.Fatalf("%+v", runs)
	}
}

func TestUpsertCommentEditsInPlace(t *testing.T) {
	c, fake := newClient(t)
	ctx := context.Background()
	marker := "<!-- cerberus -->"
	id1, err := c.UpsertComment(ctx, 7, "acme/api", 3, marker, "first")
	if err != nil {
		t.Fatal(err)
	}
	id2, err := c.UpsertComment(ctx, 7, "acme/api", 3, marker, "second")
	if err != nil {
		t.Fatal(err)
	}
	comments := fake.Comments()
	if id1 != id2 || len(comments) != 1 || !strings.Contains(comments[0].Body, "second") {
		t.Fatalf("ids %d %d, comments %+v", id1, id2, comments)
	}
}
