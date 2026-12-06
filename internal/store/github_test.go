package store

import (
	"context"
	"errors"
	"testing"
	"time"
)

func TestProcessDeliveryOnceAndAtomic(t *testing.T) {
	s, pool := newTestStore(t)
	ctx := context.Background()

	run := func(id string, fail bool) (bool, error) {
		return s.ProcessDelivery(ctx, id, "pull_request", func(tx *Tx) error {
			org, err := tx.UpsertInstallation(ctx, 99, GitHubAccount{ID: 9, Login: "Acme", Type: "Organization"})
			if err != nil {
				return err
			}
			if _, err := tx.UpsertRepo(ctx, org, 99, GitHubRepo{ID: 42, FullName: "acme/api", DefaultBranch: "main"}); err != nil {
				return err
			}
			if err := tx.Enqueue(ctx, "scans.requested", "req-"+id, map[string]string{"id": id}); err != nil {
				return err
			}
			if fail {
				return errors.New("boom")
			}
			return nil
		})
	}

	if _, err := run("d1", true); err == nil {
		t.Fatal("want error")
	}
	count := func(q string) int {
		var n int
		if err := pool.QueryRow(ctx, q).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	if count("SELECT count(*) FROM webhook_deliveries")+count("SELECT count(*) FROM outbox")+count("SELECT count(*) FROM repositories") != 0 {
		t.Fatal("failed delivery left rows behind")
	}

	if dup, err := run("d1", false); err != nil || dup {
		t.Fatalf("first: dup=%v err=%v", dup, err)
	}
	if dup, err := run("d1", false); err != nil || !dup {
		t.Fatalf("redelivery: dup=%v err=%v", dup, err)
	}
	if n := count("SELECT count(*) FROM outbox"); n != 1 {
		t.Fatalf("outbox rows = %d", n)
	}
	if n := count("SELECT count(*) FROM orgs WHERE slug = 'gh-acme'"); n != 1 {
		t.Fatalf("org rows = %d", n)
	}
}

func TestRelayOutboxStopsAtFailure(t *testing.T) {
	s, _ := newTestStore(t)
	ctx := context.Background()
	_, err := s.ProcessDelivery(ctx, "d", "push", func(tx *Tx) error {
		for _, id := range []string{"a", "b", "c"} {
			if err := tx.Enqueue(ctx, "scans.requested", id, id); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}

	var sent []string
	n, err := s.RelayOutbox(ctx, 10, func(m OutboxMessage) error {
		if m.MsgID == "b" {
			return errors.New("nats down")
		}
		sent = append(sent, m.MsgID)
		return nil
	})
	if err != nil || n != 1 || len(sent) != 1 {
		t.Fatalf("n=%d sent=%v err=%v", n, sent, err)
	}

	sent = nil
	n, err = s.RelayOutbox(ctx, 10, func(m OutboxMessage) error { sent = append(sent, m.MsgID); return nil })
	if err != nil || n != 2 || sent[0] != "b" || sent[1] != "c" {
		t.Fatalf("second relay: n=%d sent=%v err=%v", n, sent, err)
	}
	if n, _ := s.RelayOutbox(ctx, 10, func(OutboxMessage) error { return nil }); n != 0 {
		t.Fatalf("published rows relayed again: %d", n)
	}
	if _, err := s.PruneOutbox(ctx, time.Now().Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
}
