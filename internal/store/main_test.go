package store

import (
	"context"
	"flag"
	"fmt"
	"os"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/testcontainers/testcontainers-go"
	tcpostgres "github.com/testcontainers/testcontainers-go/modules/postgres"
)

// testDBURL is set by TestMain: from CERBERUS_TEST_DATABASE_URL, or from a
// throwaway testcontainers Postgres when Docker is available. Empty = skip.
var testDBURL string

func TestMain(m *testing.M) {
	os.Exit(run(m))
}

func run(m *testing.M) int {
	flag.Parse()
	testDBURL = os.Getenv("CERBERUS_TEST_DATABASE_URL")
	if testDBURL != "" || testing.Short() {
		return m.Run()
	}

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()

	c, err := startPostgres(ctx)
	if err != nil {
		fmt.Fprintf(os.Stderr, "store tests: no database (%v); DB tests will be skipped\n", err)
		return m.Run()
	}
	defer func() { _ = testcontainers.TerminateContainer(c) }()

	testDBURL, err = c.ConnectionString(ctx, "sslmode=disable")
	if err != nil {
		fmt.Fprintf(os.Stderr, "store tests: %v\n", err)
		return 1
	}
	return m.Run()
}

func startPostgres(ctx context.Context) (c *tcpostgres.PostgresContainer, err error) {
	// testcontainers panics in some environments without Docker; treat that as "no Docker".
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("docker unavailable: %v", r)
		}
	}()
	return tcpostgres.Run(ctx, "postgres:17-alpine",
		tcpostgres.WithDatabase("cerberus_test"),
		tcpostgres.WithUsername("cerberus"),
		tcpostgres.WithPassword("test"),
		tcpostgres.BasicWaitStrategies(),
	)
}

// newTestStore gives each test a freshly migrated, empty schema.
// Tests using it must not run in parallel with each other.
func newTestStore(t *testing.T) (*Store, *pgxpool.Pool) {
	t.Helper()
	if testDBURL == "" {
		t.Skip("no test database: set CERBERUS_TEST_DATABASE_URL or run Docker")
	}
	ctx := context.Background()

	pool, err := NewPool(ctx, testDBURL, PoolOptions{MaxConns: 5})
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	t.Cleanup(pool.Close)

	if err := MigrateReset(ctx, pool); err != nil {
		t.Fatalf("reset: %v", err)
	}
	if err := MigrateUp(ctx, pool); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	return New(pool), pool
}
