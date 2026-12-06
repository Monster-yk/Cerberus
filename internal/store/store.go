package store

import (
	"context"
	"fmt"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/Monster-yk/cerberus/internal/store/db"
)

// Store is the Postgres implementation of every service's Store interface.
type Store struct {
	pool *pgxpool.Pool
	q    *db.Queries
}

// New wraps a pool.
func New(pool *pgxpool.Pool) *Store {
	return &Store{pool: pool, q: db.New(pool)}
}

// Ping checks the database is reachable; used by /readyz.
func (s *Store) Ping(ctx context.Context) error {
	return s.pool.Ping(ctx)
}

// InTx runs fn inside a transaction. If fn returns an error, or panics, every
// statement is rolled back. Always use the *db.Queries passed to fn, never s.q,
// or the statements run outside the transaction.
func (s *Store) InTx(ctx context.Context, fn func(q *db.Queries) error) error {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("begin tx: %w", err)
	}
	// Safe after Commit: rollback of a committed tx is a no-op.
	defer func() { _ = tx.Rollback(ctx) }()

	if err := fn(s.q.WithTx(tx)); err != nil {
		return err
	}
	return tx.Commit(ctx)
}
