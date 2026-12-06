package store

import (
	"errors"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/Monster-yk/cerberus/internal/apperr"
)

// Postgres error codes we translate. See https://www.postgresql.org/docs/current/errcodes-appendix.html
const (
	pgUniqueViolation     = "23505"
	pgForeignKeyViolation = "23503"
	pgCheckViolation      = "23514"
)

// mapErr turns driver errors into the shared apperr vocabulary so services and
// handlers never import pgx.
func mapErr(err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, pgx.ErrNoRows) {
		return apperr.ErrNotFound
	}
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) {
		switch pgErr.Code {
		case pgUniqueViolation:
			return apperr.ErrConflict
		case pgForeignKeyViolation:
			return apperr.ErrNotFound
		case pgCheckViolation:
			return apperr.Invalid(pgErr.ColumnName, "violates constraint "+pgErr.ConstraintName)
		}
	}
	return err
}

func isNotFound(err error) bool {
	return errors.Is(err, pgx.ErrNoRows)
}
