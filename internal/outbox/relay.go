// Package outbox runs the relay half of the transactional outbox pattern.
//
// Problem: a handler commits a database change and then publishes an event.
// If the publish fails (NATS down, process killed) the event is lost.
// Fix: the event is written to the outbox table in the same transaction as
// the change; this relay publishes pending rows and marks them sent. A crash
// between publish and mark re-publishes the row, and JetStream drops the
// duplicate because the Nats-Msg-Id is the same.
package outbox

import (
	"context"
	"log/slog"
	"time"

	"github.com/Monster-yk/cerberus/internal/store"
	"github.com/Monster-yk/cerberus/internal/telemetry"
)

// Store is the outbox persistence the relay needs.
type Store interface {
	RelayOutbox(ctx context.Context, limit int, publish func(store.OutboxMessage) error) (int, error)
	PruneOutbox(ctx context.Context, cutoff time.Time) (int64, error)
}

// Publisher sends raw bytes with a de-duplication ID.
type Publisher interface {
	PublishRaw(ctx context.Context, subject, msgID string, data []byte) error
}

// Relay moves outbox rows to the queue.
type Relay struct {
	Store     Store
	Publisher Publisher
	Logger    *slog.Logger
	Interval  time.Duration // poll period when idle; default 500ms
	Batch     int           // rows per transaction; default 100
	Retention time.Duration // keep published rows this long; default 24h
}

// Run relays until ctx is cancelled.
func (r *Relay) Run(ctx context.Context) {
	if r.Interval <= 0 {
		r.Interval = 500 * time.Millisecond
	}
	if r.Batch <= 0 {
		r.Batch = 100
	}
	if r.Retention <= 0 {
		r.Retention = 24 * time.Hour
	}
	if r.Logger == nil {
		r.Logger = slog.Default()
	}
	lastPrune := time.Time{}
	for ctx.Err() == nil {
		n, err := r.Once(ctx)
		if err != nil && ctx.Err() == nil {
			r.Logger.Warn("outbox relay failed", "err", err)
		}
		if time.Since(lastPrune) > time.Hour {
			if _, err := r.Store.PruneOutbox(ctx, time.Now().Add(-r.Retention)); err != nil && ctx.Err() == nil {
				r.Logger.Warn("outbox prune failed", "err", err)
			}
			lastPrune = time.Now()
		}
		if n == r.Batch {
			continue // more waiting; don't sleep
		}
		t := time.NewTimer(r.Interval)
		select {
		case <-ctx.Done():
			t.Stop()
		case <-t.C:
		}
	}
}

// Once relays one batch and returns how many messages were published.
func (r *Relay) Once(ctx context.Context) (int, error) {
	batch := r.Batch
	if batch <= 0 {
		batch = 100
	}
	return r.Store.RelayOutbox(ctx, batch, func(m store.OutboxMessage) error {
		pctx, cancel := context.WithTimeout(telemetry.WithTraceParent(ctx, m.TraceParent), 5*time.Second)
		defer cancel()
		if err := r.Publisher.PublishRaw(pctx, m.Subject, m.MsgID, m.Payload); err != nil {
			return err
		}
		telemetry.OutboxPublished.Inc()
		return nil
	})
}
