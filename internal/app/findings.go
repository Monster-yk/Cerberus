package app

import (
	"context"
	"log/slog"

	"github.com/Monster-yk/cerberus/internal/config"
	"github.com/Monster-yk/cerberus/internal/notifier"
	"github.com/Monster-yk/cerberus/internal/store"
)

// FindingsSource returns where the notifier reads findings from.
func FindingsSource(_ context.Context, _ config.Config, st *store.Store, _ *slog.Logger) (notifier.Findings, func(), error) {
	return notifier.PGFindings{Store: st}, func() {}, nil
}
