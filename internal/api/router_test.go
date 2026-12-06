package api

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/google/uuid"

	"github.com/Monster-yk/cerberus/internal/httpx"
	"github.com/Monster-yk/cerberus/internal/repos"
	"github.com/Monster-yk/cerberus/internal/scans"
	"github.com/Monster-yk/cerberus/internal/store/memstore"
)

func quietLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

// testRouter wires real services to the in-memory fake store.
func testRouter(t *testing.T, mutate ...func(*Deps)) http.Handler {
	t.Helper()
	st := memstore.New()
	d := Deps{
		Logger:      quietLogger(),
		OrgID:       uuid.New(),
		Repos:       repos.NewService(st),
		Scans:       scans.NewService(st, st.RepositoryExists),
		CORSOrigins: []string{"http://localhost:5173"},
	}
	for _, m := range mutate {
		m(&d)
	}
	return NewRouter(d)
}

type call struct {
	method, path, body string
	header             map[string]string
}

func do(t *testing.T, h http.Handler, c call) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(c.method, c.path, strings.NewReader(c.body))
	for k, v := range c.header {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func decode[T any](t *testing.T, rec *httptest.ResponseRecorder) T {
	t.Helper()
	var v T
	if err := json.Unmarshal(rec.Body.Bytes(), &v); err != nil {
		t.Fatalf("decode %q: %v", rec.Body, err)
	}
	return v
}

func createRepo(t *testing.T, h http.Handler, url string) repoResponse {
	t.Helper()
	rec := do(t, h, call{method: http.MethodPost, path: "/v1/repositories", body: `{"url":"` + url + `"}`})
	if rec.Code != http.StatusCreated {
		t.Fatalf("create repo: %d %s", rec.Code, rec.Body)
	}
	return decode[repoResponse](t, rec)
}

func TestRoutes(t *testing.T) {
	h := testRouter(t)
	repo := createRepo(t, h, "https://github.com/acme/api")
	repoPath := "/v1/repositories/" + repo.ID.String()

	tests := []struct {
		name       string
		call       call
		wantStatus int
		wantType   string
		wantInBody string
	}{
		{"healthz", call{method: http.MethodGet, path: "/healthz"}, 200, "application/json", `"ok"`},
		{"readyz", call{method: http.MethodGet, path: "/readyz"}, 200, "application/json", `"ok"`},
		{"openapi", call{method: http.MethodGet, path: "/openapi.yaml"}, 200, "application/yaml", "openapi: 3.1.0"},
		{"docs", call{method: http.MethodGet, path: "/docs"}, 200, "text/html; charset=utf-8", "swagger-ui"},
		{"list repos", call{method: http.MethodGet, path: "/v1/repositories"}, 200, "application/json", `"acme/api"`},
		{"get repo", call{method: http.MethodGet, path: repoPath}, 200, "application/json", repo.ID.String()},
		{"get repo bad uuid", call{method: http.MethodGet, path: "/v1/repositories/abc"}, 404, "application/problem+json", "Not Found"},
		{"get repo missing", call{method: http.MethodGet, path: "/v1/repositories/" + uuid.NewString()}, 404, "application/problem+json", "Not Found"},
		{"create named", call{method: http.MethodPost, path: "/v1/repositories", body: `{"name":"acme/web","url":"https://github.com/acme/web"}`}, 201, "application/json", `"acme/web"`},
		{"create duplicate", call{method: http.MethodPost, path: "/v1/repositories", body: `{"url":"https://github.com/acme/api"}`}, 409, "application/problem+json", "Conflict"},
		{"create missing url", call{method: http.MethodPost, path: "/v1/repositories", body: `{"name":"x"}`}, 400, "application/problem+json", `"url"`},
		{"create bad scheme", call{method: http.MethodPost, path: "/v1/repositories", body: `{"url":"file:///etc/passwd"}`}, 400, "application/problem+json", `"url"`},
		{"create bad json", call{method: http.MethodPost, path: "/v1/repositories", body: `{not json`}, 400, "application/problem+json", `"body"`},
		{"create unknown field", call{method: http.MethodPost, path: "/v1/repositories", body: `{"url":"https://x/y","admin":true}`}, 400, "application/problem+json", `"body"`},
		{"list bad limit", call{method: http.MethodGet, path: "/v1/repositories?limit=-3"}, 400, "application/problem+json", `"limit"`},
		{"list bad cursor", call{method: http.MethodGet, path: "/v1/repositories?cursor=not-a-cursor"}, 400, "application/problem+json", `"cursor"`},
		{"set fail_on", call{method: http.MethodPatch, path: repoPath, body: `{"fail_on":"medium"}`}, 200, "application/json", `"fail_on":"medium"`},
		{"set bad fail_on", call{method: http.MethodPatch, path: repoPath, body: `{"fail_on":"whenever"}`}, 400, "application/problem+json", `"fail_on"`},
		{"create scan", call{method: http.MethodPost, path: repoPath + "/scans", body: `{"commit_sha":"abc1234"}`}, 201, "application/json", `"queued"`},
		{"create scan bad sha", call{method: http.MethodPost, path: repoPath + "/scans", body: `{"commit_sha":"zzz"}`}, 400, "application/problem+json", `"commit_sha"`},
		{"create scan missing repo", call{method: http.MethodPost, path: "/v1/repositories/" + uuid.NewString() + "/scans", body: `{"commit_sha":"abc1234"}`}, 404, "application/problem+json", "Not Found"},
		{"list scans", call{method: http.MethodGet, path: repoPath + "/scans"}, 200, "application/json", `"abc1234"`},
		{"get scan missing", call{method: http.MethodGet, path: "/v1/scans/" + uuid.NewString()}, 404, "application/problem+json", "Not Found"},
		{"not found", call{method: http.MethodGet, path: "/nope"}, 404, "application/problem+json", "Not Found"},
		{"method not allowed", call{method: http.MethodPut, path: "/healthz"}, 405, "application/problem+json", "Method Not Allowed"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			rec := do(t, h, tc.call)
			if rec.Code != tc.wantStatus {
				t.Fatalf("status: got %d want %d (body %s)", rec.Code, tc.wantStatus, rec.Body)
			}
			if got := rec.Header().Get("Content-Type"); got != tc.wantType {
				t.Errorf("content-type: got %q want %q", got, tc.wantType)
			}
			if !strings.Contains(rec.Body.String(), tc.wantInBody) {
				t.Errorf("body %q does not contain %q", rec.Body, tc.wantInBody)
			}
			if rec.Header().Get("X-Request-ID") == "" {
				t.Error("missing X-Request-ID header")
			}
			if rec.Header().Get("X-Content-Type-Options") != "nosniff" {
				t.Error("missing security headers")
			}
		})
	}
}

func TestDeleteRepository(t *testing.T) {
	h := testRouter(t)
	repo := createRepo(t, h, "https://github.com/acme/api")
	path := "/v1/repositories/" + repo.ID.String()

	if rec := do(t, h, call{method: http.MethodDelete, path: path}); rec.Code != http.StatusNoContent {
		t.Fatalf("delete: %d", rec.Code)
	}
	if rec := do(t, h, call{method: http.MethodGet, path: path}); rec.Code != http.StatusNotFound {
		t.Fatalf("after delete: %d", rec.Code)
	}
}

func TestScanIdempotencyOverHTTP(t *testing.T) {
	h := testRouter(t)
	repo := createRepo(t, h, "https://github.com/acme/api")
	c := call{
		method: http.MethodPost,
		path:   "/v1/repositories/" + repo.ID.String() + "/scans",
		body:   `{"commit_sha":"abc1234"}`,
		header: map[string]string{"Idempotency-Key": "k-1"},
	}

	first := do(t, h, c)
	second := do(t, h, c)
	if first.Code != http.StatusCreated || second.Code != http.StatusOK {
		t.Fatalf("codes: %d then %d", first.Code, second.Code)
	}
	if second.Header().Get("Idempotent-Replayed") != "true" {
		t.Error("replay header missing")
	}
	a, b := decode[scanResponse](t, first), decode[scanResponse](t, second)
	if a.ID != b.ID {
		t.Fatalf("two scans created: %s %s", a.ID, b.ID)
	}

	list := decode[listResponse[scanResponse]](t, do(t, h, call{method: http.MethodGet, path: "/v1/repositories/" + repo.ID.String() + "/scans"}))
	if len(list.Items) != 1 {
		t.Fatalf("want 1 scan, got %d", len(list.Items))
	}

	if rec := do(t, h, call{method: http.MethodGet, path: "/v1/scans/" + a.ID.String()}); rec.Code != http.StatusOK {
		t.Fatalf("get scan: %d", rec.Code)
	}

	c.body = `{"commit_sha":"def5678"}`
	if rec := do(t, h, c); rec.Code != http.StatusConflict {
		t.Fatalf("key reuse with new body: %d", rec.Code)
	}
}

func TestPaginationOverHTTP(t *testing.T) {
	h := testRouter(t)
	for i := 0; i < 25; i++ {
		createRepo(t, h, "https://github.com/acme/r"+string(rune('a'+i)))
	}
	seen, cursor := 0, ""
	for {
		rec := do(t, h, call{method: http.MethodGet, path: "/v1/repositories?limit=10&cursor=" + cursor})
		p := decode[listResponse[repoResponse]](t, rec)
		seen += len(p.Items)
		if p.NextCursor == "" {
			break
		}
		cursor = p.NextCursor
	}
	if seen != 25 {
		t.Fatalf("saw %d of 25", seen)
	}
}

func TestTenantIsolationOverHTTP(t *testing.T) {
	st := memstore.New()
	mk := func(org uuid.UUID) http.Handler {
		return NewRouter(Deps{Logger: quietLogger(), OrgID: org, Repos: repos.NewService(st), Scans: scans.NewService(st, st.RepositoryExists)})
	}
	acme, evil := mk(uuid.New()), mk(uuid.New())
	repo := createRepo(t, acme, "https://github.com/acme/secret")

	if rec := do(t, evil, call{method: http.MethodGet, path: "/v1/repositories/" + repo.ID.String()}); rec.Code != http.StatusNotFound {
		t.Fatalf("other tenant read: %d", rec.Code)
	}
	if rec := do(t, evil, call{method: http.MethodDelete, path: "/v1/repositories/" + repo.ID.String()}); rec.Code != http.StatusNotFound {
		t.Fatalf("other tenant delete: %d", rec.Code)
	}
}

func TestProblemShape(t *testing.T) {
	rec := do(t, testRouter(t), call{method: http.MethodGet, path: "/nope"})
	p := decode[httpx.Problem](t, rec)
	if p.Type == "" || p.Title == "" || p.Status != http.StatusNotFound || p.Detail == "" {
		t.Fatalf("incomplete problem: %+v", p)
	}
}

func TestReadyzFailingCheck(t *testing.T) {
	h := testRouter(t, func(d *Deps) {
		d.ReadyChecks = []httpx.Check{
			{Name: "ok", Fn: func(context.Context) error { return nil }},
			{Name: "postgres", Fn: func(context.Context) error { return errors.New("dial tcp: refused") }},
		}
	})
	rec := do(t, h, call{method: http.MethodGet, path: "/readyz"})
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("got %d want 503", rec.Code)
	}
	if !strings.Contains(rec.Body.String(), `"postgres"`) || strings.Contains(rec.Body.String(), "refused") {
		t.Errorf("should name check without detail: %s", rec.Body)
	}
}

func TestCORS(t *testing.T) {
	h := testRouter(t)
	preflight := func(origin string) *httptest.ResponseRecorder {
		return do(t, h, call{method: http.MethodOptions, path: "/v1/repositories", header: map[string]string{
			"Origin": origin, "Access-Control-Request-Method": "POST",
		}})
	}
	if got := preflight("http://localhost:5173").Header().Get("Access-Control-Allow-Origin"); got != "http://localhost:5173" {
		t.Errorf("dashboard origin not allowed: %q", got)
	}
	if got := preflight("https://evil.example").Header().Get("Access-Control-Allow-Origin"); got != "" {
		t.Errorf("foreign origin allowed: %q", got)
	}
}

func TestRateLimitOnlyOnV1(t *testing.T) {
	h := testRouter(t, func(d *Deps) { d.RateLimiter = httpx.NewRateLimiter(0.001, 2) })
	codes := []int{}
	for i := 0; i < 3; i++ {
		codes = append(codes, do(t, h, call{method: http.MethodGet, path: "/v1/repositories"}).Code)
	}
	if codes[2] != http.StatusTooManyRequests {
		t.Fatalf("third call should be limited: %v", codes)
	}
	if rec := do(t, h, call{method: http.MethodGet, path: "/healthz"}); rec.Code != http.StatusOK {
		t.Fatalf("health must not be rate limited: %d", rec.Code)
	}
}

func TestRecovererReturns500(t *testing.T) {
	h := httpx.Recoverer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { panic("boom") }))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/", nil))
	if rec.Code != http.StatusInternalServerError || strings.Contains(rec.Body.String(), "boom") {
		t.Fatalf("got %d %s", rec.Code, rec.Body)
	}
}

func TestRequestIDPropagates(t *testing.T) {
	rec := do(t, testRouter(t), call{method: http.MethodGet, path: "/healthz", header: map[string]string{"X-Request-ID": "fixed-id"}})
	if got := rec.Header().Get("X-Request-ID"); got != "fixed-id" {
		t.Fatalf("got %q want fixed-id", got)
	}
}

func TestBodyTooLarge(t *testing.T) {
	big := `{"url":"https://x/` + strings.Repeat("a", 2<<20) + `"}`
	rec := do(t, testRouter(t), call{method: http.MethodPost, path: "/v1/repositories", body: big})
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("2MB body: got %d want 400", rec.Code)
	}
}

func TestRoutesOverRealServer(t *testing.T) {
	srv := httptest.NewServer(testRouter(t))
	defer srv.Close()

	resp, err := srv.Client().Get(srv.URL + "/healthz")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("got %d want 200", resp.StatusCode)
	}
}
