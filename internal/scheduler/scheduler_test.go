package scheduler

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/Monster-yk/cerberus/internal/queue"
	"github.com/Monster-yk/cerberus/internal/retry"
	"github.com/Monster-yk/cerberus/internal/store"
)

type fakeStore struct{ calls []queue.ScanRequested }

func (f *fakeStore) ScheduleScan(_ context.Context, r queue.ScanRequested, s []string, _ time.Duration) (store.ScheduleResult, error) {
	f.calls = append(f.calls, r)
	return store.ScheduleResult{ScanID: uuid.New(), Jobs: len(s)}, nil
}

func TestHandle(t *testing.T) {
	st := &fakeStore{}
	s := &Scheduler{Store: st, Scanners: []string{"fake"}, JobTimeout: time.Minute, Logger: slog.New(slog.NewTextHandler(io.Discard, nil))}

	good, _ := json.Marshal(queue.ScanRequested{Version: queue.Version, RequestID: "d1", CommitSHA: "abc1234"})
	if err := s.Handle(context.Background(), queue.Msg{Data: good}); err != nil || len(st.calls) != 1 {
		t.Fatalf("err=%v calls=%d", err, len(st.calls))
	}

	future, _ := json.Marshal(queue.ScanRequested{Version: 99})
	if err := s.Handle(context.Background(), queue.Msg{Data: future}); !retry.IsPermanent(err) {
		t.Fatalf("unknown version should be permanent, got %v", err)
	}
	if err := s.Handle(context.Background(), queue.Msg{Data: []byte("{")}); !retry.IsPermanent(err) {
		t.Fatalf("garbage should be permanent, got %v", err)
	}
}
