package store

import (
	"context"
	"time"

	"github.com/Monster-yk/cerberus/internal/store/db"
)

// OutboxMessage is a pending message claimed by the relay.
type OutboxMessage struct {
	ID      int64
	MsgID   string
	Subject string
	Payload []byte
	// TraceParent is the W3C trace context of the writer ("" if none).
	TraceParent string
}

// RelayOutbox claims up to limit unpublished messages (FOR UPDATE SKIP LOCKED,
// so concurrent relays never take the same row), calls publish for each in
// order, and marks the successful ones published, all in one transaction.
// It stops at the first publish error; the rest stay pending for the next run.
// Returns how many were published.
func (s *Store) RelayOutbox(ctx context.Context, limit int, publish func(OutboxMessage) error) (int, error) {
	published := 0
	err := s.InTx(ctx, func(q *db.Queries) error {
		rows, err := q.ClaimOutbox(ctx, int32(limit)) //nolint:gosec // small constant
		if err != nil {
			return err
		}
		var done []int64
		for _, r := range rows {
			if err := publish(OutboxMessage{ID: r.ID, MsgID: r.MsgID, Subject: r.Subject, Payload: r.Payload, TraceParent: r.TraceParent}); err != nil {
				_ = q.BumpOutboxAttempts(ctx, r.ID)
				break
			}
			done = append(done, r.ID)
		}
		if len(done) == 0 {
			return nil
		}
		published = len(done)
		return q.MarkOutboxPublished(ctx, done)
	})
	return published, mapErr(err)
}

// PruneOutbox deletes messages published before cutoff.
func (s *Store) PruneOutbox(ctx context.Context, cutoff time.Time) (int64, error) {
	n, err := s.q.PruneOutbox(ctx, &cutoff)
	return n, mapErr(err)
}

// PruneDeliveries deletes webhook delivery records older than cutoff. GitHub
// only redelivers recent events, so old IDs are no longer needed for dedupe.
func (s *Store) PruneDeliveries(ctx context.Context, cutoff time.Time) (int64, error) {
	n, err := s.q.PruneDeliveries(ctx, cutoff)
	return n, mapErr(err)
}
