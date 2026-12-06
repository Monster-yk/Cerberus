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

	"github.com/Monster-yk/cerberus/internal/httpx"
)

func quietLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

func TestRoutes(t *testing.T) {
	router := NewRouter(Deps{Logger: quietLogger()})

	tests := []struct {
		name       string
		method     string
		path       string
		body       string
		wantStatus int
		wantType   string
		wantInBody string
	}{
		{"healthz", http.MethodGet, "/healthz", "", http.StatusOK, "application/json", `"ok"`},
		{"readyz no checks", http.MethodGet, "/readyz", "", http.StatusOK, "application/json", `"ok"`},
		{"list repositories", http.MethodGet, "/v1/repositories", "", http.StatusOK, "application/json", "["},
		{"get repository", http.MethodGet, "/v1/repositories/abc", "", http.StatusOK, "application/json", `"abc"`},
		{"create valid", http.MethodPost, "/v1/repositories", `{"name":"cerberus","url":"https://github.com/x/y"}`, http.StatusCreated, "application/json", `"cerberus"`},
		{"create missing name", http.MethodPost, "/v1/repositories", `{"name":"","url":"u"}`, http.StatusBadRequest, "application/problem+json", `"name"`},
		{"create bad json", http.MethodPost, "/v1/repositories", `{not json`, http.StatusBadRequest, "application/problem+json", `"body"`},
		{"create unknown field", http.MethodPost, "/v1/repositories", `{"name":"a","url":"b","admin":true}`, http.StatusBadRequest, "application/problem+json", `"body"`},
		{"not found", http.MethodGet, "/nope", "", http.StatusNotFound, "application/problem+json", "Not Found"},
		{"method not allowed", http.MethodDelete, "/healthz", "", http.StatusMethodNotAllowed, "application/problem+json", "Method Not Allowed"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			rec := httptest.NewRecorder()
			req := httptest.NewRequest(tc.method, tc.path, strings.NewReader(tc.body))
			router.ServeHTTP(rec, req)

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
		})
	}
}

func TestProblemShape(t *testing.T) {
	router := NewRouter(Deps{Logger: quietLogger()})
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/nope", nil))

	var p httpx.Problem
	if err := json.NewDecoder(rec.Body).Decode(&p); err != nil {
		t.Fatalf("decode problem: %v", err)
	}
	if p.Type == "" || p.Title == "" || p.Status != http.StatusNotFound || p.Detail == "" {
		t.Fatalf("incomplete problem: %+v", p)
	}
}

func TestReadyzFailingCheck(t *testing.T) {
	router := NewRouter(Deps{
		Logger: quietLogger(),
		ReadyChecks: []httpx.Check{
			{Name: "ok", Fn: func(context.Context) error { return nil }},
			{Name: "postgres", Fn: func(context.Context) error { return errors.New("dial tcp: refused") }},
		},
	})
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/readyz", nil))

	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("got %d want 503", rec.Code)
	}
	if !strings.Contains(rec.Body.String(), `"postgres"`) {
		t.Errorf("body should name failing check: %s", rec.Body)
	}
	if strings.Contains(rec.Body.String(), "refused") {
		t.Errorf("body leaks error detail: %s", rec.Body)
	}
}

func TestRecovererReturns500(t *testing.T) {
	h := httpx.Recoverer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		panic("boom")
	}))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/", nil))
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("got %d want 500", rec.Code)
	}
}

func TestRequestIDPropagates(t *testing.T) {
	router := NewRouter(Deps{Logger: quietLogger()})
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/healthz", nil)
	req.Header.Set("X-Request-ID", "fixed-id")
	router.ServeHTTP(rec, req)
	if got := rec.Header().Get("X-Request-ID"); got != "fixed-id" {
		t.Fatalf("got %q want fixed-id", got)
	}
}

func TestRoutesOverRealServer(t *testing.T) {
	srv := httptest.NewServer(NewRouter(Deps{Logger: quietLogger()}))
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
