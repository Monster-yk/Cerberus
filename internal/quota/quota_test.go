package quota

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/Monster-yk/cerberus/internal/tenant"
)

type fakeSrc map[uuid.UUID]Limits

func (f fakeSrc) OrgQuota(_ context.Context, o uuid.UUID) (Limits, error) { return f[o], nil }

func TestPerOrgBuckets(t *testing.T) {
	a, b := uuid.New(), uuid.New()
	now := time.Unix(1000, 0)
	l := NewLimiter(fakeSrc{a: {APIRPM: 2}})
	l.Now = func() time.Time { return now }
	ctx := context.Background()
	for i, want := range []bool{true, true, false} {
		if ok, _ := l.Allow(ctx, a); ok != want {
			t.Fatalf("a call %d: %v", i, ok)
		}
	}
	// Org b has the default (600/min) and is unaffected by a.
	if ok, _ := l.Allow(ctx, b); !ok {
		t.Fatal("b limited")
	}
	_, wait := l.Allow(ctx, a)
	if wait <= 0 || wait > 30*time.Second {
		t.Fatalf("wait %v", wait)
	}
	now = now.Add(31 * time.Second) // 2/min refills one token in 30s
	if ok, _ := l.Allow(ctx, a); !ok {
		t.Fatal("not refilled")
	}
}

func TestMiddleware(t *testing.T) {
	org := uuid.New()
	l := NewLimiter(fakeSrc{org: {APIRPM: 1}})
	h := l.Middleware(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	codes := []int{}
	for range 2 {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "/", nil)
		req = req.WithContext(tenant.With(req.Context(), org))
		h.ServeHTTP(rec, req)
		codes = append(codes, rec.Code)
		if rec.Code == http.StatusTooManyRequests && rec.Header().Get("Retry-After") == "" {
			t.Fatal("no Retry-After")
		}
	}
	if codes[0] != 200 || codes[1] != 429 {
		t.Fatal(codes)
	}
}

func TestExceededAndMerge(t *testing.T) {
	err := Exceeded("scans per day", 5)
	if !errors.Is(err, ErrExceeded) {
		t.Fatal(err)
	}
	if got := (Limits{APIRPM: 5}).Merge(Defaults); got.APIRPM != 5 || got.ScansPerDay != Defaults.ScansPerDay {
		t.Fatal(got)
	}
}
