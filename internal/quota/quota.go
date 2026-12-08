// Package quota enforces per-organisation limits: API calls per minute
// (in-memory token buckets) and scans per day / repositories (checked
// against the database by the services that create them).
package quota

import (
	"context"
	"errors"
	"fmt"
	"math"
	"net/http"
	"strconv"
	"sync"
	"time"

	"github.com/google/uuid"

	"github.com/Monster-yk/cerberus/internal/httpx"
	"github.com/Monster-yk/cerberus/internal/tenant"
)

// Limits are one org's quotas. Zero fields mean "use the default".
type Limits struct {
	ScansPerDay int `json:"scans_per_day"`
	MaxRepos    int `json:"max_repos"`
	APIRPM      int `json:"api_rpm"`
}

// Defaults apply when an org has no override.
var Defaults = Limits{ScansPerDay: 500, MaxRepos: 200, APIRPM: 600}

// Merge fills zero fields of l from d.
func (l Limits) Merge(d Limits) Limits {
	if l.ScansPerDay == 0 {
		l.ScansPerDay = d.ScansPerDay
	}
	if l.MaxRepos == 0 {
		l.MaxRepos = d.MaxRepos
	}
	if l.APIRPM == 0 {
		l.APIRPM = d.APIRPM
	}
	return l
}

// ErrExceeded is returned (wrapped) when a quota is used up. The API maps it
// to 429 with a message naming the quota.
var ErrExceeded = errors.New("quota exceeded")

// Exceeded builds a descriptive ErrExceeded.
func Exceeded(what string, limit int) error {
	return fmt.Errorf("%w: %s (limit %d); ask an org owner to raise it", ErrExceeded, what, limit)
}

// Source returns an org's overrides.
type Source interface {
	OrgQuota(ctx context.Context, org uuid.UUID) (Limits, error)
}

// Limiter is a per-org token bucket for API requests. Limits are cached
// for a minute so the hot path never touches the database.
type Limiter struct {
	Src      Source
	Defaults Limits
	Now      func() time.Time

	mu      sync.Mutex
	buckets map[uuid.UUID]*bucket
}

type bucket struct {
	tokens   float64
	last     time.Time
	rpm      int
	loadedAt time.Time
}

// NewLimiter returns a limiter using src for per-org overrides.
func NewLimiter(src Source) *Limiter {
	return &Limiter{Src: src, Defaults: Defaults, Now: time.Now, buckets: map[uuid.UUID]*bucket{}}
}

// Allow takes one token for org and reports whether the request may proceed
// and, if not, how long to wait.
func (l *Limiter) Allow(ctx context.Context, org uuid.UUID) (bool, time.Duration) {
	now := l.Now()
	l.mu.Lock()
	b := l.buckets[org]
	stale := b == nil || now.Sub(b.loadedAt) > time.Minute
	l.mu.Unlock()
	if stale {
		lim := l.Defaults
		if l.Src != nil {
			if o, err := l.Src.OrgQuota(ctx, org); err == nil {
				lim = o.Merge(l.Defaults)
			}
		}
		l.mu.Lock()
		if b = l.buckets[org]; b == nil {
			b = &bucket{tokens: float64(lim.APIRPM), last: now}
			l.buckets[org] = b
		}
		b.rpm, b.loadedAt = lim.APIRPM, now
		l.mu.Unlock()
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	rate := float64(b.rpm) / 60 // tokens per second
	b.tokens = math.Min(float64(b.rpm), b.tokens+now.Sub(b.last).Seconds()*rate)
	b.last = now
	if b.tokens >= 1 {
		b.tokens--
		return true, 0
	}
	wait := time.Duration((1 - b.tokens) / rate * float64(time.Second))
	return false, wait
}

// Middleware rejects requests over the org's API quota with 429. It must
// run after the tenant is known (tenant.With).
func (l *Limiter) Middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		org, ok := tenant.From(r.Context())
		if !ok {
			next.ServeHTTP(w, r)
			return
		}
		if ok, wait := l.Allow(r.Context(), org); !ok {
			w.Header().Set("Retry-After", strconv.Itoa(int(math.Ceil(wait.Seconds()))))
			httpx.WriteProblem(w, r, http.StatusTooManyRequests, "Quota exceeded", "This organisation has used its API quota for this minute.", nil)
			return
		}
		next.ServeHTTP(w, r)
	})
}
