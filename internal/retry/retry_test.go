package retry

import (
	"context"
	"errors"
	"testing"
	"time"
)

func TestBackoffDoublesAndCaps(t *testing.T) {
	p := Policy{Base: time.Second, Max: 5 * time.Second}
	want := []time.Duration{1, 2, 4, 5, 5}
	for i, w := range want {
		if got := p.Backoff(i); got != w*time.Second {
			t.Errorf("Backoff(%d) = %s want %s", i, got, w*time.Second)
		}
	}
}

func TestJitterWithinBounds(t *testing.T) {
	p := Policy{Base: 100 * time.Millisecond}
	for i := 0; i < 1000; i++ {
		if d := p.Jittered(2); d < 0 || d > 400*time.Millisecond {
			t.Fatalf("jitter out of range: %s", d)
		}
	}
}

func TestFlakyEventuallySucceeds(t *testing.T) {
	calls := 0
	err := Do(context.Background(), Policy{Attempts: 5, Base: time.Millisecond}, func(context.Context) error {
		calls++
		if calls < 3 {
			return errors.New("flaky")
		}
		return nil
	})
	if err != nil || calls != 3 {
		t.Fatalf("err=%v calls=%d", err, calls)
	}
}

func TestPermanentStopsImmediately(t *testing.T) {
	calls := 0
	sentinel := errors.New("bad request")
	err := Do(context.Background(), Policy{Attempts: 5, Base: time.Millisecond}, func(context.Context) error {
		calls++
		return Permanent(sentinel)
	})
	if !errors.Is(err, sentinel) || calls != 1 {
		t.Fatalf("err=%v calls=%d", err, calls)
	}
}

func TestGivesUpAfterAttempts(t *testing.T) {
	calls := 0
	err := Do(context.Background(), Policy{Attempts: 3, Base: time.Millisecond}, func(context.Context) error {
		calls++
		return errors.New("down")
	})
	if err == nil || calls != 3 {
		t.Fatalf("err=%v calls=%d", err, calls)
	}
}

func TestContextCancelStopsWaiting(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	start := time.Now()
	_ = Do(ctx, Policy{Attempts: 10, Base: time.Hour, Max: time.Hour}, func(context.Context) error {
		return errors.New("down")
	})
	if time.Since(start) > time.Second {
		t.Fatal("did not stop on cancel")
	}
}
