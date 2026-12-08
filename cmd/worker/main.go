// Package main runs a worker: it executes scanner jobs with bounded
// concurrency, default-branch jobs first.
package main

import (
	"context"
	"log/slog"
	"time"

	"github.com/Monster-yk/cerberus/internal/app"
	"github.com/Monster-yk/cerberus/internal/archive"
	"github.com/Monster-yk/cerberus/internal/config"
	"github.com/Monster-yk/cerberus/internal/httpx"
	"github.com/Monster-yk/cerberus/internal/outbox"
	"github.com/Monster-yk/cerberus/internal/queue"
	"github.com/Monster-yk/cerberus/internal/scanner"
	"github.com/Monster-yk/cerberus/internal/scanner/fake"
	"github.com/Monster-yk/cerberus/internal/scanner/iac"
	"github.com/Monster-yk/cerberus/internal/scanner/sast"
	"github.com/Monster-yk/cerberus/internal/scanner/sast/rules"
	"github.com/Monster-yk/cerberus/internal/scanner/secrets"
	"github.com/Monster-yk/cerberus/internal/store"
	"github.com/Monster-yk/cerberus/internal/worker"
)

const maxDeliver = 4

func main() {
	app.Main("worker", run)
}

// registry lists every scanner this worker can run.
func registry(extra ...scanner.Scanner) *scanner.Registry {
	return scanner.NewRegistry(append([]scanner.Scanner{fake.Scanner{}, secrets.New(nil)}, extra...)...)
}

func run(ctx context.Context, cfg config.Config, log *slog.Logger) error {
	gh, err := app.GitHubClient(cfg)
	if err != nil {
		return err
	}
	pool, err := app.OpenDB(ctx, cfg, log)
	if err != nil {
		return err
	}
	defer pool.Close()
	st := store.New(pool)

	q, err := app.OpenQueue(ctx, cfg, "cerberus-worker")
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

	blobs, err := app.Artifacts(ctx, cfg, log)
	if err != nil {
		return err
	}
	reg := registry(app.DepsScanner(cfg, st, blobs, log), sast.New(rules.MustBuiltin(), sast.Options{Logger: log}), iac.Scanner{})
	w := &worker.Worker{
		Store:       st,
		Fetcher:     worker.GitHubFetcher{Client: gh, MaxBytes: cfg.MaxRepoBytes, Limits: archive.DefaultLimits},
		Scanners:    reg,
		Settings:    st,
		RepoPolicy:  st,
		Logger:      log,
		OrgJobLimit: cfg.OrgJobLimit,
		MaxDeliver:  maxDeliver,
	}
	log.Info("worker started", "scanners", reg.Names(), "concurrency", cfg.WorkerConcurrency)

	// AckWait is short because the handler heartbeats with InProgress while it runs.
	return q.Consume(ctx, queue.ConsumeOptions{
		Consumers: []queue.ConsumerSpec{
			{Durable: "worker-high", Subject: queue.SubjectJobsHigh, MaxDeliver: maxDeliver, AckWait: time.Minute},
			{Durable: "worker-low", Subject: queue.SubjectJobsLow, MaxDeliver: maxDeliver, AckWait: time.Minute},
		},
		Concurrency: cfg.WorkerConcurrency,
		Logger:      log,
	}, w.Handle)
}
