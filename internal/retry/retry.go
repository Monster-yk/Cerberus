// Package retry implements exponential backoff with full jitter.
//
// Delays grow 1s, 2s, 4s, ... up to Max, and each actual wait is a random
// value in [0, delay] so that many clients failing together don't retry in
// lock-step (the "thundering herd").
package retry

import (
	"context"
	"errors"
	"math/rand/v2"
	"time"
)

// Policy configures Do.
type Policy struct {
	Attempts int           // total tries including the first; <=0 means 3
	Base     time.Duration // first delay; <=0 means 1s
	Max      time.Duration // cap per delay; <=0 means 30s
}

// permanent marks an error that must not be retried.
type permanent struct{ err error }

func (p permanent) Error() string { return p.err.Error() }
func (p permanent) Unwrap() error { return p.err }

// Permanent wraps err so Do stops immediately and returns it.
func Permanent(err error) error {
	if err == nil {
		return nil
	}
	return permanent{err}
}

// IsPermanent reports whether err (or anything it wraps) was marked Permanent.
func IsPermanent(err error) bool {
	var p permanent
	return errors.As(err, &p)
}

// Backoff returns the un-jittered delay before retry number attempt (0-based).
func (p Policy) Backoff(attempt int) time.Duration {
	base, maxD := p.Base, p.Max
	if base <= 0 {
		base = time.Second
	}
	if maxD <= 0 {
		maxD = 30 * time.Second
	}
	d := base
	for i := 0; i < attempt && d < maxD; i++ {
		d *= 2
	}
	return min(d, maxD)
}

// Jittered returns a random delay in [0, Backoff(attempt)].
func (p Policy) Jittered(attempt int) time.Duration {
	d := p.Backoff(attempt)
	if d <= 0 {
		return 0
	}
	return time.Duration(rand.Int64N(int64(d) + 1)) //nolint:gosec // jitter needs no crypto randomness
}

// Do calls fn until it succeeds, returns a Permanent error, the attempts run
// out, or ctx is cancelled. It returns the last error.
func Do(ctx context.Context, p Policy, fn func(ctx context.Context) error) error {
	attempts := p.Attempts
	if attempts <= 0 {
		attempts = 3
	}
	var err error
	for i := 0; i < attempts; i++ {
		if err = fn(ctx); err == nil {
			return nil
		}
		var perm permanent
		if errors.As(err, &perm) {
			return perm.err
		}
		if i == attempts-1 {
			break
		}
		t := time.NewTimer(p.Jittered(i))
		select {
		case <-ctx.Done():
			t.Stop()
			return errors.Join(err, ctx.Err())
		case <-t.C:
		}
	}
	return err
}
