package api

import (
	"context"
	"encoding/json"
	"net/http"
	"testing"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"

	"github.com/Monster-yk/cerberus/internal/auth"
	"github.com/Monster-yk/cerberus/internal/llm"
	"github.com/Monster-yk/cerberus/internal/store"
)

type stubModel struct{ calls int }

func (s *stubModel) Name() string { return "stub" }
func (s *stubModel) Complete(context.Context, llm.Request) ([]byte, error) {
	s.calls++
	return []byte(`{"summary":"s","impact":"i","exploitability":"low","fix_steps":["f"]}`), nil
}

type assistFake struct {
	*fakeDash
	scanner string
}

func (a assistFake) GetFinding(_ context.Context, _, id uuid.UUID) (store.FindingRow, error) {
	return store.FindingRow{ID: id, Scanner: a.scanner, RuleID: "r", Fingerprint: "fp", Severity: "high"}, nil
}

func assistRouter(st DashboardStore, a *Assist, role string) http.Handler {
	r := chi.NewRouter()
	r.Use(func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			next.ServeHTTP(w, req.WithContext(auth.With(req.Context(), auth.Principal{OrgID: uuid.New(), Role: role})))
		})
	})
	assist{dash: dash{st: st}, a: a}.mount(r)
	return r
}

func TestExplainEndpoint(t *testing.T) {
	f := &fakeDash{org: uuid.New(), statuses: map[uuid.UUID]string{}}
	m := &stubModel{}
	a := &Assist{Explainer: &llm.Explainer{Provider: m, Cache: llm.NewMemoryCache(10)}}
	id := uuid.New().String()

	if rec := dreq(assistRouter(assistFake{f, "sast"}, a, auth.RoleViewer), "POST", "/findings/"+id+"/explain", ""); rec.Code != 403 {
		t.Errorf("viewer: %d", rec.Code)
	}
	rec := dreq(assistRouter(assistFake{f, "sast"}, a, auth.RoleMember), "POST", "/findings/"+id+"/explain", "")
	var e llm.Explanation
	if rec.Code != 200 || json.Unmarshal(rec.Body.Bytes(), &e) != nil || e.Summary != "s" || len(f.audits) != 1 {
		t.Fatalf("%d %s audits=%v", rec.Code, rec.Body, f.audits)
	}
	if rec := dreq(assistRouter(assistFake{f, "secrets"}, a, auth.RoleMember), "POST", "/findings/"+id+"/explain", ""); rec.Code != 422 || m.calls != 1 {
		t.Errorf("secret: %d calls=%d", rec.Code, m.calls)
	}
	if rec := dreq(assistRouter(assistFake{f, "sast"}, &Assist{}, auth.RoleMember), "POST", "/findings/"+id+"/explain", ""); rec.Code != 503 {
		t.Errorf("unconfigured: %d", rec.Code)
	}
	if rec := dreq(assistRouter(assistFake{f, "sast"}, &Assist{}, auth.RoleMember), "GET", "/findings/"+id+"/fix", ""); rec.Code != 503 {
		t.Errorf("fix unconfigured: %d", rec.Code)
	}
}
