// Package main runs the notifier: scan events -> GitHub check runs and PR comments.
package main

import (
	"context"
	"log/slog"

	"github.com/Monster-yk/cerberus/internal/alert"
	"github.com/Monster-yk/cerberus/internal/app"
	"github.com/Monster-yk/cerberus/internal/config"
	"github.com/Monster-yk/cerberus/internal/httpx"
	"github.com/Monster-yk/cerberus/internal/notifier"
	"github.com/Monster-yk/cerberus/internal/queue"
	"github.com/Monster-yk/cerberus/internal/store"
)

func main() {
	app.Main("notifier", run)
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

	q, err := app.OpenQueue(ctx, cfg, "cerberus-notifier")
	if err != nil {
		return err
	}
	defer q.Close()

	findings, closeFindings, err := app.FindingsSource(ctx, cfg, st, log)
	if err != nil {
		return err
	}
	defer closeFindings()

	go func() {
		if err := app.ServeHealth(ctx, cfg.HTTPAddr, log,
			httpx.Check{Name: "postgres", Fn: st.Ping}, httpx.Check{Name: "nats", Fn: q.Ping}); err != nil {
			log.Error("health server failed", "err", err)
		}
	}()

	n := &notifier.Notifier{Store: st, Findings: findings, GitHub: gh, CheckName: cfg.CheckName, Logger: log, PublicURL: cfg.PublicURL,
		Alerter:  &alert.Alerter{Settings: st, SMTPAddr: cfg.SMTPAddr, From: cfg.SMTPFrom, Logger: log},
		Policies: &notifier.Policies{Store: st}}
	return q.Consume(ctx, queue.ConsumeOptions{
		Consumers: []queue.ConsumerSpec{
			{Durable: "notifier-started", Subject: queue.SubjectScanStarted, MaxDeliver: 8},
			{Durable: "notifier-completed", Subject: queue.SubjectScanCompleted, MaxDeliver: 8},
		},
		Concurrency: 4,
		Logger:      log,
	}, n.Handle)
}
