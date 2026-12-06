// Package main applies or rolls back database migrations.
//
// Usage: migrate [up|down|reset|status]   (reads DATABASE_URL)
package main

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"time"

	"github.com/Monster-yk/cerberus/internal/store"
)

func main() {
	if err := run(); err != nil {
		slog.Error("migrate failed", "err", err)
		os.Exit(1)
	}
}

func run() error {
	cmd := "up"
	if len(os.Args) > 1 {
		cmd = os.Args[1]
	}
	url := os.Getenv("DATABASE_URL")
	if url == "" {
		return fmt.Errorf("DATABASE_URL is required")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()

	pool, err := store.NewPool(ctx, url, store.PoolOptions{MaxConns: 2})
	if err != nil {
		return err
	}
	defer pool.Close()

	switch cmd {
	case "up":
		err = store.MigrateUp(ctx, pool)
	case "down":
		err = store.MigrateDown(ctx, pool)
	case "reset":
		err = store.MigrateReset(ctx, pool)
	case "status":
		var lines []string
		if lines, err = store.MigrationStatus(ctx, pool); err == nil {
			for _, l := range lines {
				fmt.Println(l)
			}
		}
	default:
		return fmt.Errorf("unknown command %q (want up|down|reset|status)", cmd)
	}
	if err == nil {
		slog.Info("migrate done", "cmd", cmd)
	}
	return err
}
