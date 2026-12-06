package app

import (
	"context"
	"log/slog"

	"github.com/Monster-yk/cerberus/internal/config"
	"github.com/Monster-yk/cerberus/internal/grpcx"
	"github.com/Monster-yk/cerberus/internal/notifier"
	"github.com/Monster-yk/cerberus/internal/store"
)

// FindingsSource returns where the notifier reads findings from: the API's
// gRPC Findings service when FINDINGS_ADDR is set, otherwise Postgres.
func FindingsSource(_ context.Context, cfg config.Config, st *store.Store, log *slog.Logger) (notifier.Findings, func(), error) {
	if cfg.FindingsAddr == "" {
		return notifier.PGFindings{Store: st}, func() {}, nil
	}
	cc, err := grpcx.Dial(cfg.FindingsAddr, cfg.InternalToken)
	if err != nil {
		return nil, nil, err
	}
	log.Info("reading findings over gRPC", "addr", cfg.FindingsAddr)
	return grpcx.NewClient(cc), func() { _ = cc.Close() }, nil
}
