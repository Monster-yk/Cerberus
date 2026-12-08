// Package store implements persistence on PostgreSQL using pgx and sqlc-generated queries.
package store

import (
	"context"
	"fmt"
	"sync"
	"time"

	"github.com/exaring/otelpgx"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/Monster-yk/cerberus/internal/tenant"
)

// PoolOptions tunes the connection pool. Zero values pick sensible defaults.
type PoolOptions struct {
	MaxConns int32
}

// NewPool opens a pgx connection pool and verifies it with a ping.
// One pool is created per process and shared; never one per request.
func NewPool(ctx context.Context, url string, opts PoolOptions) (*pgxpool.Pool, error) {
	cfg, err := pgxpool.ParseConfig(url)
	if err != nil {
		// Do not wrap err: it can echo the URL, which contains the password.
		return nil, fmt.Errorf("parse database url: invalid format")
	}
	cfg.MaxConns = 10
	if opts.MaxConns > 0 {
		cfg.MaxConns = opts.MaxConns
	}
	cfg.MaxConnIdleTime = 5 * time.Minute
	cfg.HealthCheckPeriod = 30 * time.Second
	// Spans for queries (statement text without arguments; values never
	// leave the process).
	cfg.ConnConfig.Tracer = otelpgx.NewTracer()
	cfg.PrepareConn = scopeConn
	cfg.BeforeClose = func(c *pgx.Conn) { connOrg.Delete(c) }

	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		return nil, fmt.Errorf("create pool: %w", err)
	}

	pingCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	if err := pool.Ping(pingCtx); err != nil {
		pool.Close()
		return nil, fmt.Errorf("ping database: %w", err)
	}
	return pool, nil
}

// connOrg remembers which org each pooled connection is scoped to, so the
// common case (same scope as last time) costs no round trip.
var connOrg sync.Map // *pgx.Conn -> uuid.UUID (uuid.Nil = system scope)

// scopeConn sets app.current_org for row-level security from the context:
// a tenant request sees only its org; no tenant means system scope.
func scopeConn(ctx context.Context, c *pgx.Conn) (bool, error) {
	want, _ := tenant.From(ctx)
	if prev, ok := connOrg.Load(c); ok && prev.(uuid.UUID) == want {
		return true, nil
	}
	val := ""
	if want != uuid.Nil {
		val = want.String()
	}
	if _, err := c.Exec(ctx, "SELECT set_config('app.current_org', $1, false)", val); err != nil {
		connOrg.Delete(c)
		return false, err // destroy the connection rather than risk a wrong scope
	}
	connOrg.Store(c, want)
	return true, nil
}
