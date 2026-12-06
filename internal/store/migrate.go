package store

import (
	"context"
	"fmt"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/jackc/pgx/v5/stdlib"
	"github.com/pressly/goose/v3"

	"github.com/Monster-yk/cerberus/migrations"
)

func newMigrator(pool *pgxpool.Pool) (*goose.Provider, func() error, error) {
	db := stdlib.OpenDBFromPool(pool)
	p, err := goose.NewProvider(goose.DialectPostgres, db, migrations.FS)
	if err != nil {
		_ = db.Close()
		return nil, nil, fmt.Errorf("init migrations: %w", err)
	}
	return p, db.Close, nil
}

// MigrateUp applies every pending migration.
func MigrateUp(ctx context.Context, pool *pgxpool.Pool) error {
	p, closeDB, err := newMigrator(pool)
	if err != nil {
		return err
	}
	defer func() { _ = closeDB() }()
	_, err = p.Up(ctx)
	return err
}

// MigrateDown rolls back the most recent migration.
func MigrateDown(ctx context.Context, pool *pgxpool.Pool) error {
	p, closeDB, err := newMigrator(pool)
	if err != nil {
		return err
	}
	defer func() { _ = closeDB() }()
	_, err = p.Down(ctx)
	return err
}

// MigrateReset rolls back every migration. Only for tests and local dev.
func MigrateReset(ctx context.Context, pool *pgxpool.Pool) error {
	p, closeDB, err := newMigrator(pool)
	if err != nil {
		return err
	}
	defer func() { _ = closeDB() }()
	_, err = p.DownTo(ctx, 0)
	return err
}

// MigrationStatus returns "version applied/pending" lines for each migration.
func MigrationStatus(ctx context.Context, pool *pgxpool.Pool) ([]string, error) {
	p, closeDB, err := newMigrator(pool)
	if err != nil {
		return nil, err
	}
	defer func() { _ = closeDB() }()
	st, err := p.Status(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]string, 0, len(st))
	for _, s := range st {
		out = append(out, fmt.Sprintf("%05d %-8s %s", s.Source.Version, s.State, s.Source.Path))
	}
	return out, nil
}
