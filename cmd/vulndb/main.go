// Package main keeps the offline vulnerability database fresh: OSV dumps
// per ecosystem, FIRST EPSS scores and the CISA KEV catalogue.
//
//	vulndb          run forever, syncing every VULNDB_SYNC_INTERVAL
//	vulndb once     sync once and exit (for cron jobs and CI)
package main

import (
	"context"
	"log/slog"
	"os"

	"github.com/Monster-yk/cerberus/internal/app"
	"github.com/Monster-yk/cerberus/internal/config"
	"github.com/Monster-yk/cerberus/internal/httpx"
	"github.com/Monster-yk/cerberus/internal/sca/vulndb"
	"github.com/Monster-yk/cerberus/internal/store"
)

func main() {
	app.Main("vulndb", run)
}

func run(ctx context.Context, cfg config.Config, log *slog.Logger) error {
	pool, err := app.OpenDB(ctx, cfg, log)
	if err != nil {
		return err
	}
	defer pool.Close()
	st := store.New(pool)
	s := &vulndb.Syncer{Store: st, Logger: log, Ecosystems: cfg.VulnEcosystems}

	if len(os.Args) > 1 && os.Args[1] == "once" {
		return s.SyncAll(ctx)
	}
	go func() {
		if err := app.ServeHealth(ctx, cfg.HTTPAddr, log, httpx.Check{Name: "postgres", Fn: st.Ping}); err != nil {
			log.Error("health server failed", "err", err)
		}
	}()
	log.Info("vulndb sync started", "every", cfg.VulnSyncInterval, "ecosystems", cfg.VulnEcosystems)
	s.Run(ctx, cfg.VulnSyncInterval)
	return nil
}
