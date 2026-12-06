package queue_test

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Monster-yk/cerberus/internal/queue"
	"github.com/Monster-yk/cerberus/internal/queue/natstest"
	"github.com/Monster-yk/cerberus/internal/retry"
)

func connect(t *testing.T, url string) *queue.Conn {
	t.Helper()
	c, err := queue.Connect(context.Background(), url, t.Name())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(c.Close)
	return c
}

// consume runs Consume in the background until the returned stop is called.
func consume(t *testing.T, c *queue.Conn, opts queue.ConsumeOptions, h queue.Handler) (stop func()) {
	t.Helper()
	opts.Backoff = retry.Policy{Base: 10 * time.Millisecond, Max: 20 * time.Millisecond}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		if err := c.Consume(ctx, opts, h); err != nil {
			t.Error(err)
		}
	}()
	return func() { cancel(); <-done }
}

func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func spec(name, subject string) []queue.ConsumerSpec {
	return []queue.ConsumerSpec{{Durable: name, Subject: subject, MaxDeliver: 3, AckWait: 2 * time.Second}}
}

func TestDurableConsumerSurvivesRestart(t *testing.T) {
	url := natstest.Start(t)
	c := connect(t, url)
	ctx := context.Background()

	var got atomic.Int32
	h := func(context.Context, queue.Msg) error { got.Add(1); return nil }

	stop := consume(t, c, queue.ConsumeOptions{Consumers: spec("d1", queue.SubjectScanRequested)}, h)
	if err := c.Publish(ctx, queue.SubjectScanRequested, "m1", queue.ScanRequested{Version: 1}); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "first message", func() bool { return got.Load() == 1 })
	stop()

	// Consumer is down: messages are kept by the stream.
	for _, id := range []string{"m2", "m3"} {
		if err := c.Publish(ctx, queue.SubjectScanRequested, id, queue.ScanRequested{Version: 1}); err != nil {
			t.Fatal(err)
		}
	}
	stop = consume(t, c, queue.ConsumeOptions{Consumers: spec("d1", queue.SubjectScanRequested)}, h)
	defer stop()
	waitFor(t, "messages published while down", func() bool { return got.Load() == 3 })
}

func TestPublishDeduplicatesByMsgID(t *testing.T) {
	c := connect(t, natstest.Start(t))
	ctx := context.Background()
	var got atomic.Int32
	for i := 0; i < 3; i++ {
		if err := c.Publish(ctx, queue.SubjectScanRequested, "same-id", queue.ScanRequested{}); err != nil {
			t.Fatal(err)
		}
	}
	stop := consume(t, c, queue.ConsumeOptions{Consumers: spec("dedupe", queue.SubjectScanRequested)},
		func(context.Context, queue.Msg) error { got.Add(1); return nil })
	defer stop()
	time.Sleep(500 * time.Millisecond)
	if n := got.Load(); n != 1 {
		t.Fatalf("got %d deliveries, want 1", n)
	}
}

func TestFailingHandlerRetriesThenDeadLetters(t *testing.T) {
	c := connect(t, natstest.Start(t))
	ctx := context.Background()

	var attempts atomic.Int32
	var deliveries sync.Map
	stopMain := consume(t, c, queue.ConsumeOptions{Consumers: spec("poison", queue.SubjectScanRequested)},
		func(_ context.Context, m queue.Msg) error {
			deliveries.Store(m.Deliveries, true)
			attempts.Add(1)
			return errors.New("always fails")
		})
	defer stopMain()

	var dead atomic.Pointer[queue.DeadLetter]
	stopDead := consume(t, c, queue.ConsumeOptions{Consumers: spec("dead", queue.SubjectDead)},
		func(_ context.Context, m queue.Msg) error {
			var dl queue.DeadLetter
			if err := m.Decode(&dl); err != nil {
				return err
			}
			dead.Store(&dl)
			return nil
		})
	defer stopDead()

	if err := c.Publish(ctx, queue.SubjectScanRequested, "bad", map[string]string{"x": "y"}); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "dead letter", func() bool { return dead.Load() != nil })
	if n := attempts.Load(); n != 3 {
		t.Fatalf("attempts = %d, want MaxDeliver=3", n)
	}
	dl := dead.Load()
	if dl.Subject != queue.SubjectScanRequested || dl.Deliveries != 3 || dl.Error != "always fails" {
		t.Fatalf("%+v", dl)
	}
}

func TestPermanentErrorDeadLettersImmediately(t *testing.T) {
	c := connect(t, natstest.Start(t))
	var attempts atomic.Int32
	stop := consume(t, c, queue.ConsumeOptions{Consumers: spec("perm", queue.SubjectScanRequested)},
		func(context.Context, queue.Msg) error {
			attempts.Add(1)
			return retry.Permanent(errors.New("bad version"))
		})
	defer stop()
	if err := c.Publish(context.Background(), queue.SubjectScanRequested, "p", queue.ScanRequested{}); err != nil {
		t.Fatal(err)
	}
	time.Sleep(500 * time.Millisecond)
	if n := attempts.Load(); n != 1 {
		t.Fatalf("attempts = %d, want 1", n)
	}
}

func TestPanicIsContained(t *testing.T) {
	c := connect(t, natstest.Start(t))
	var after atomic.Int32
	stop := consume(t, c, queue.ConsumeOptions{Consumers: spec("panic", queue.SubjectScanRequested), Concurrency: 1},
		func(_ context.Context, m queue.Msg) error {
			if string(m.Data) == `"boom"` {
				panic("handler bug")
			}
			after.Add(1)
			return nil
		})
	defer stop()
	ctx := context.Background()
	_ = c.Publish(ctx, queue.SubjectScanRequested, "1", "boom")
	_ = c.Publish(ctx, queue.SubjectScanRequested, "2", "fine")
	waitFor(t, "message after panic", func() bool { return after.Load() == 1 })
}

func TestDelayRedelivers(t *testing.T) {
	c := connect(t, natstest.Start(t))
	var calls atomic.Int32
	stop := consume(t, c, queue.ConsumeOptions{Consumers: spec("delay", queue.SubjectScanRequested)},
		func(context.Context, queue.Msg) error {
			if calls.Add(1) == 1 {
				return &queue.Delay{After: 50 * time.Millisecond}
			}
			return nil
		})
	defer stop()
	_ = c.Publish(context.Background(), queue.SubjectScanRequested, "d", queue.ScanRequested{})
	waitFor(t, "redelivery", func() bool { return calls.Load() == 2 })
}

func TestPriorityPrefersHighQueue(t *testing.T) {
	c := connect(t, natstest.Start(t))
	ctx := context.Background()
	for i := 0; i < 5; i++ {
		_ = c.Publish(ctx, queue.SubjectJobsLow, "", "low")
	}
	for i := 0; i < 5; i++ {
		_ = c.Publish(ctx, queue.SubjectJobsHigh, "", "high")
	}

	var mu sync.Mutex
	var order []string
	stop := consume(t, c, queue.ConsumeOptions{
		Concurrency: 1,
		Consumers: []queue.ConsumerSpec{
			{Durable: "w-high", Subject: queue.SubjectJobsHigh},
			{Durable: "w-low", Subject: queue.SubjectJobsLow},
		},
	}, func(_ context.Context, m queue.Msg) error {
		mu.Lock()
		order = append(order, m.Subject)
		mu.Unlock()
		return nil
	})
	defer stop()
	waitFor(t, "all jobs", func() bool { mu.Lock(); defer mu.Unlock(); return len(order) == 10 })
	for i := 0; i < 5; i++ {
		if order[i] != queue.SubjectJobsHigh {
			t.Fatalf("high-priority jobs should run first: %v", order)
		}
	}
}
