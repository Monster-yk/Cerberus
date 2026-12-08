package queue

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"time"

	"github.com/nats-io/nats.go"
	"github.com/nats-io/nats.go/jetstream"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/trace"

	"github.com/Monster-yk/cerberus/internal/retry"
	"github.com/Monster-yk/cerberus/internal/telemetry"
)

// Conn is a JetStream connection.
type Conn struct {
	nc *nats.Conn
	js jetstream.JetStream
}

// Connect dials NATS and makes sure the stream exists.
func Connect(ctx context.Context, url, name string) (*Conn, error) {
	nc, err := nats.Connect(url,
		nats.Name(name),
		nats.MaxReconnects(-1),
		nats.ReconnectWait(time.Second),
	)
	if err != nil {
		return nil, fmt.Errorf("nats connect: %w", err)
	}
	js, err := jetstream.New(nc)
	if err != nil {
		nc.Close()
		return nil, err
	}
	c := &Conn{nc: nc, js: js}
	if err := c.ensureStream(ctx); err != nil {
		nc.Close()
		return nil, err
	}
	return c, nil
}

// Close drains and closes the connection.
func (c *Conn) Close() { _ = c.nc.Drain() }

// Ping reports whether the connection is up; used by /readyz.
func (c *Conn) Ping(context.Context) error {
	if !c.nc.IsConnected() {
		return errors.New("nats disconnected")
	}
	return nil
}

func (c *Conn) ensureStream(ctx context.Context) error {
	_, err := c.js.CreateOrUpdateStream(ctx, jetstream.StreamConfig{
		Name:     Stream,
		Subjects: []string{"scans.>"},
		Storage:  jetstream.FileStorage,
		// Keep messages a week so dead letters and history can be inspected.
		Retention: jetstream.LimitsPolicy,
		MaxAge:    7 * 24 * time.Hour,
		// Publishes with the same Nats-Msg-Id inside this window are dropped,
		// which makes outbox re-publishes after a crash harmless.
		Duplicates: 10 * time.Minute,
	})
	if err != nil {
		return fmt.Errorf("create stream: %w", err)
	}
	return nil
}

// Publish sends v as JSON. msgID enables JetStream de-duplication.
func (c *Conn) Publish(ctx context.Context, subject, msgID string, v any) error {
	data, err := json.Marshal(v)
	if err != nil {
		return err
	}
	return c.PublishRaw(ctx, subject, msgID, data)
}

// PublishRaw sends pre-encoded bytes (used by the outbox relay).
func (c *Conn) PublishRaw(ctx context.Context, subject, msgID string, data []byte) error {
	var opts []jetstream.PublishOpt
	if msgID != "" {
		opts = append(opts, jetstream.WithMsgID(msgID))
	}
	ctx, span := telemetry.Tracer().Start(ctx, "publish "+subject, trace.WithSpanKind(trace.SpanKindProducer),
		trace.WithAttributes(attribute.String("messaging.system", "nats"), attribute.String("messaging.destination.name", subject)))
	defer span.End()
	msg := &nats.Msg{Subject: subject, Data: data, Header: nats.Header{}}
	telemetry.Inject(ctx, msg.Header)
	_, err := c.js.PublishMsg(ctx, msg, opts...)
	if err != nil {
		span.SetStatus(codes.Error, err.Error())
	}
	return err
}

// Msg is a delivered message.
type Msg struct {
	Subject    string
	Data       []byte
	Deliveries uint64 // 1 on first delivery
}

// Decode unmarshals the payload.
func (m Msg) Decode(v any) error { return json.Unmarshal(m.Data, v) }

// Handler processes one message. Return nil to ack. Return an error to retry
// later with backoff; wrap it with retry.Permanent to dead-letter immediately.
// Return a *Delay to put the message back without counting it as a failure.
type Handler func(ctx context.Context, m Msg) error

// Delay asks for redelivery after After (e.g. a tenant is at its job limit).
type Delay struct{ After time.Duration }

func (d *Delay) Error() string { return fmt.Sprintf("delay %s", d.After) }

// ConsumerSpec describes one durable consumer.
type ConsumerSpec struct {
	Durable    string
	Subject    string
	MaxDeliver int           // total attempts before dead-lettering; default 5
	AckWait    time.Duration // redeliver if not acked in time; default 30s
}

// ConsumeOptions configures Consume.
type ConsumeOptions struct {
	// Consumers in priority order: a free slot always takes from the first
	// consumer that has a message.
	Consumers   []ConsumerSpec
	Concurrency int // parallel handlers; default 4
	Backoff     retry.Policy
	Logger      *slog.Logger
}

// Consume runs handlers until ctx is cancelled, then waits for in-flight
// messages to finish.
func (c *Conn) Consume(ctx context.Context, opts ConsumeOptions, h Handler) error {
	if len(opts.Consumers) == 0 {
		return errors.New("queue: no consumers")
	}
	if opts.Concurrency <= 0 {
		opts.Concurrency = 4
	}
	if opts.Logger == nil {
		opts.Logger = slog.Default()
	}
	if opts.Backoff.Base == 0 {
		opts.Backoff = retry.Policy{Base: time.Second, Max: time.Minute}
	}

	type bound struct {
		spec ConsumerSpec
		cons jetstream.Consumer
	}
	var consumers []bound
	for _, spec := range opts.Consumers {
		if spec.MaxDeliver <= 0 {
			spec.MaxDeliver = 5
		}
		if spec.AckWait <= 0 {
			spec.AckWait = 30 * time.Second
		}
		cons, err := c.js.CreateOrUpdateConsumer(ctx, Stream, jetstream.ConsumerConfig{
			Durable:       spec.Durable,
			FilterSubject: spec.Subject,
			AckPolicy:     jetstream.AckExplicitPolicy,
			AckWait:       spec.AckWait,
			MaxDeliver:    spec.MaxDeliver,
			MaxAckPending: opts.Concurrency * 4,
			DeliverPolicy: jetstream.DeliverAllPolicy,
		})
		if err != nil {
			return fmt.Errorf("create consumer %s: %w", spec.Durable, err)
		}
		consumers = append(consumers, bound{spec, cons})
	}

	// Export each consumer's backlog for autoscaling and alerts.
	go func() {
		t := time.NewTicker(10 * time.Second)
		defer t.Stop()
		for {
			for _, b := range consumers {
				ictx, cancel := context.WithTimeout(ctx, 3*time.Second)
				if info, err := b.cons.Info(ictx); err == nil {
					telemetry.QueuePending.WithLabelValues(b.spec.Durable).Set(float64(info.NumPending + uint64(info.NumAckPending)))
				}
				cancel()
			}
			select {
			case <-ctx.Done():
				return
			case <-t.C:
			}
		}
	}()

	var wg sync.WaitGroup
	for i := 0; i < opts.Concurrency; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for ctx.Err() == nil {
				got := false
				for idx, b := range consumers {
					var batch jetstream.MessageBatch
					var err error
					if idx == len(consumers)-1 && len(consumers) == 1 {
						batch, err = b.cons.Fetch(1, jetstream.FetchMaxWait(time.Second))
					} else {
						batch, err = b.cons.FetchNoWait(1)
					}
					if err != nil {
						if ctx.Err() == nil && !errors.Is(err, jetstream.ErrNoMessages) {
							opts.Logger.Warn("fetch failed", "consumer", b.spec.Durable, "err", err)
							sleep(ctx, time.Second)
						}
						continue
					}
					for m := range batch.Messages() {
						got = true
						c.handle(ctx, b.spec, opts, h, m)
					}
					if got {
						break // re-check from the highest priority
					}
				}
				if !got && len(consumers) > 1 {
					sleep(ctx, 200*time.Millisecond)
				}
			}
		}()
	}
	wg.Wait()
	return nil
}

func sleep(ctx context.Context, d time.Duration) {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
	case <-t.C:
	}
}

func (c *Conn) handle(ctx context.Context, spec ConsumerSpec, opts ConsumeOptions, h Handler, m jetstream.Msg) {
	meta, err := m.Metadata()
	deliveries := uint64(1)
	if err == nil {
		deliveries = meta.NumDelivered
	}
	log := opts.Logger.With("subject", m.Subject(), "consumer", spec.Durable, "delivery", deliveries)

	// Keep the message from being redelivered while a long handler runs.
	hctx, cancel := context.WithCancel(context.WithoutCancel(ctx))
	defer cancel()
	go func() {
		t := time.NewTicker(spec.AckWait / 2)
		defer t.Stop()
		for {
			select {
			case <-hctx.Done():
				return
			case <-t.C:
				_ = m.InProgress()
			}
		}
	}()

	// Continue the publisher's trace (webhook -> ingest -> scheduler -> worker -> notifier).
	tctx := hctx // separate variable: the InProgress goroutine reads hctx
	if hdr := m.Headers(); hdr != nil {
		tctx = telemetry.Extract(tctx, hdr)
	}
	tctx, span := telemetry.Tracer().Start(tctx, "process "+m.Subject(), trace.WithSpanKind(trace.SpanKindConsumer),
		trace.WithAttributes(attribute.String("messaging.system", "nats"), attribute.String("messaging.destination.name", m.Subject()),
			attribute.String("messaging.consumer.group.name", spec.Durable), attribute.Int64("messaging.delivery", int64(deliveries))))
	herr := safeCall(tctx, h, Msg{Subject: m.Subject(), Data: m.Data(), Deliveries: deliveries})
	if herr != nil {
		span.RecordError(herr)
		span.SetStatus(codes.Error, herr.Error())
	}
	span.End()
	cancel()

	var delay *Delay
	switch {
	case herr == nil:
		if err := m.Ack(); err != nil {
			log.Warn("ack failed", "err", err)
		}
	case errors.As(herr, &delay):
		_ = m.NakWithDelay(delay.After)
	case retry.IsPermanent(herr) || deliveries >= uint64(spec.MaxDeliver):
		log.Error("message dead-lettered", "err", herr)
		telemetry.DeadLetters.WithLabelValues(m.Subject()).Inc()
		dl := DeadLetter{Subject: m.Subject(), Data: m.Data(), Error: herr.Error(), Deliveries: deliveries, FailedAt: time.Now().UTC()}
		if err := c.Publish(context.WithoutCancel(ctx), SubjectDead, "", dl); err != nil {
			log.Error("dead-letter publish failed", "err", err)
			_ = m.NakWithDelay(opts.Backoff.Max)
			return
		}
		_ = m.Term()
	default:
		d := opts.Backoff.Jittered(int(deliveries) - 1)
		log.Warn("handler failed, will retry", "err", herr, "retry_in", d)
		telemetry.JobRetries.WithLabelValues(m.Subject()).Inc()
		_ = m.NakWithDelay(d)
	}
}

// safeCall turns a handler panic into an error so one bad message can't kill the process.
func safeCall(ctx context.Context, h Handler, m Msg) (err error) {
	defer func() {
		if r := recover(); r != nil {
			err = retry.Permanent(fmt.Errorf("handler panic: %v", r))
		}
	}()
	return h(ctx, m)
}
