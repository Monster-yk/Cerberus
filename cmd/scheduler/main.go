// Package main runs the scheduler: ScanRequested -> scan + one job per scanner.
package main

import (
	"context"
	"github.com/Monster-yk/cerberus/internal/quota"
	"github.com/google/uuid"
	"log/slog"

	"github.com/Monster-yk/cerberus/internal/app"
	"github.com/Monster-yk/cerberus/internal/config"
	"github.com/Monster-yk/cerberus/internal/httpx"
	"github.com/Monster-yk/cerberus/internal/outbox"
	"github.com/Monster-yk/cerberus/internal/queue"
	"github.com/Monster-yk/cerberus/internal/scheduler"
	"github.com/Monster-yk/cerberus/internal/store"
)

func main() {
	app.Main("scheduler", run)
}

func run(ctx context.Context, cfg config.Config, log *slog.Logger) error {
	pool, err := app.OpenDB(ctx, cfg, log)
	if err != nil {
		return err
	}
	defer pool.Close()
	st := store.New(pool)

	q, err := app.OpenQueue(ctx, cfg, "cerberus-scheduler")
	if err != nil {
		return err
	}
	defer q.Close()

	go (&outbox.Relay{Store: st, Publisher: q, Logger: log}).Run(ctx)
	go func() {
		if err := app.ServeHealth(ctx, cfg.HTTPAddr, log,
			httpx.Check{Name: "postgres", Fn: st.Ping}, httpx.Check{Name: "nats", Fn: q.Ping}); err != nil {
			log.Error("health server failed", "err", err)
		}
	}()

	s := &scheduler.Scheduler{Store: st, Scanners: cfg.Scanners, JobTimeout: cfg.JobTimeout, Logger: log,
		Quota: func(ctx context.Context, org uuid.UUID) error { return st.CheckScanQuota(ctx, org, quota.Defaults) }}
	log.Info("scheduler started", "scanners", cfg.Scanners)
	return q.Consume(ctx, queue.ConsumeOptions{
		Consumers:   []queue.ConsumerSpec{{Durable: "scheduler", Subject: queue.SubjectScanRequested, MaxDeliver: 10}},
		Concurrency: 4,
		Logger:      log,
	}, s.Handle)
}
