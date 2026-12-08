package api

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"

	"github.com/Monster-yk/cerberus/internal/apperr"
	"github.com/Monster-yk/cerberus/internal/auth"
	"github.com/Monster-yk/cerberus/internal/store"
)

// fakeDash implements only what the tests call; the embedded nil interface
// panics on anything else, which flags untested paths loudly.
type fakeDash struct {
	DashboardStore
	org      uuid.UUID
	filter   store.FindingFilter
	statuses map[uuid.UUID]string
	audits   []string
	keys     int
	notif    store.NotificationSettings
}

func (f *fakeDash) ListFindings(_ context.Context, ff store.FindingFilter) ([]store.FindingRow, int, error) {
	if ff.Sort != "" {
		if _, ok := store.FindingSorts[strings.TrimPrefix(ff.Sort, "-")]; !ok {
			return nil, 0, apperr.Invalid("sort", "unknown sort key")
		}
	}
	f.filter = ff
	return []store.FindingRow{{ID: uuid.New(), Severity: "high"}}, 1, nil
}

func (f *fakeDash) SetFindingStatus(_ context.Context, c store.TriageChange) (string, error) {
	if c.OrgID != f.org {
		return "", apperr.ErrNotFound
	}
	old := f.statuses[c.FindingID]
	f.statuses[c.FindingID] = c.Status
	return old, nil
}

func (f *fakeDash) GetFinding(_ context.Context, _, id uuid.UUID) (store.FindingRow, error) {
	return store.FindingRow{ID: id, Status: f.statuses[id]}, nil
}

func (f *fakeDash) Audit(_ context.Context, e store.AuditEntry) error {
	f.audits = append(f.audits, e.Action)
	return nil
}

func (f *fakeDash) CreateAPIKey(context.Context, uuid.UUID, *uuid.UUID, string, string, string, []string, *time.Time) (uuid.UUID, time.Time, error) {
	f.keys++
	return uuid.New(), time.Now(), nil
}

func (f *fakeDash) GetNotificationSettings(context.Context, uuid.UUID) (store.NotificationSettings, error) {
	return f.notif, nil
}

func (f *fakeDash) SaveNotificationSettings(_ context.Context, _ uuid.UUID, n store.NotificationSettings) error {
	f.notif = n
	return nil
}

func dashRouter(f *fakeDash, role string) http.Handler { return dashRouterFor(f, f.org, role) }

func dashRouterFor(st DashboardStore, org uuid.UUID, role string) http.Handler {
	r := chi.NewRouter()
	r.Use(func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			next.ServeHTTP(w, req.WithContext(auth.With(req.Context(), auth.Principal{OrgID: org, Role: role})))
		})
	})
	dash{st: st}.mount(r)
	return r
}

func dreq(h http.Handler, method, path, body string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func TestFindingsListParsesFilters(t *testing.T) {
	f := &fakeDash{org: uuid.New()}
	h := dashRouter(f, auth.RoleViewer)
	rec := dreq(h, "GET", "/findings?severity=critical,high&status=open&q=aws&sort=-severity&limit=10", "")
	if rec.Code != 200 {
		t.Fatalf("%d %s", rec.Code, rec.Body)
	}
	if len(f.filter.Severity) != 2 || f.filter.Status[0] != "open" || f.filter.Limit != 10 || f.filter.OrgID != f.org {
		t.Fatalf("filter %+v", f.filter)
	}
	for _, bad := range []string{"severity=urgent", "sort=password", "limit=0", "status=closed", "scan_id=x"} {
		if rec := dreq(h, "GET", "/findings?"+bad, ""); rec.Code != 400 {
			t.Errorf("%s: got %d", bad, rec.Code)
		}
	}
}

func TestTriageRequiresMemberAndAudits(t *testing.T) {
	f := &fakeDash{org: uuid.New(), statuses: map[uuid.UUID]string{}}
	id := uuid.New()
	body := `{"status":"false_positive","comment":"test fixture"}`
	if rec := dreq(dashRouter(f, auth.RoleViewer), "PATCH", "/findings/"+id.String(), body); rec.Code != 403 {
		t.Fatalf("viewer triaged: %d", rec.Code)
	}
	rec := dreq(dashRouter(f, auth.RoleMember), "PATCH", "/findings/"+id.String(), body)
	if rec.Code != 200 || f.statuses[id] != "false_positive" {
		t.Fatalf("%d %s", rec.Code, rec.Body)
	}
	if len(f.audits) != 1 || f.audits[0] != "finding.triage" {
		t.Fatalf("audits %v", f.audits)
	}
	if rec := dreq(dashRouter(f, auth.RoleMember), "PATCH", "/findings/"+id.String(), `{"status":"gone"}`); rec.Code != 400 {
		t.Fatalf("bad status accepted: %d", rec.Code)
	}
}

func TestAPIKeyCreateReturnsSecretOnce(t *testing.T) {
	f := &fakeDash{org: uuid.New()}
	if rec := dreq(dashRouter(f, auth.RoleMember), "POST", "/api-keys", `{"name":"ci"}`); rec.Code != 403 {
		t.Fatalf("member created key: %d", rec.Code)
	}
	rec := dreq(dashRouter(f, auth.RoleAdmin), "POST", "/api-keys", `{"name":"ci","scopes":["read","write"]}`)
	if rec.Code != 201 {
		t.Fatalf("%d %s", rec.Code, rec.Body)
	}
	var out struct{ Key, Prefix string }
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	if !strings.HasPrefix(out.Key, auth.APIKeyPrefix) || !strings.HasPrefix(out.Key, out.Prefix) || len(out.Key) < 40 {
		t.Fatalf("key %q prefix %q", out.Key, out.Prefix)
	}
	if rec := dreq(dashRouter(f, auth.RoleAdmin), "POST", "/api-keys", `{"name":"x","scopes":["root"]}`); rec.Code != 400 {
		t.Fatalf("bad scope accepted: %d", rec.Code)
	}
}

func TestNotificationWebhookIsWriteOnly(t *testing.T) {
	f := &fakeDash{org: uuid.New()}
	h := dashRouter(f, auth.RoleAdmin)
	if rec := dreq(h, "PUT", "/settings/notifications", `{"enabled":true,"min_severity":"high","slack_webhook":"https://evil.example/x"}`); rec.Code != 400 {
		t.Fatalf("non-slack webhook accepted: %d", rec.Code)
	}
	if rec := dreq(h, "PUT", "/settings/notifications", `{"enabled":true,"min_severity":"high","slack_webhook":"https://hooks.slack.com/services/T/B/x","email_to":["a@b.co"]}`); rec.Code != 204 {
		t.Fatalf("%d %s", rec.Code, rec.Body)
	}
	rec := dreq(h, "GET", "/settings/notifications", "")
	if strings.Contains(rec.Body.String(), "hooks.slack.com") || !strings.Contains(rec.Body.String(), `"slack_configured":true`) {
		t.Fatalf("webhook leaked or missing: %s", rec.Body)
	}
	// Omitting the webhook keeps the stored one.
	_ = dreq(h, "PUT", "/settings/notifications", `{"enabled":false,"min_severity":"critical"}`)
	if f.notif.SlackWebhook == "" {
		t.Fatal("webhook dropped")
	}
}
