// Package tenant carries the current organisation through a request so the
// database layer can enforce row-level security without every query having
// to remember it.
package tenant

import (
	"context"

	"github.com/google/uuid"
)

type ctxKey struct{}

// With marks ctx as acting for org. Database connections acquired with this
// context only see that org's rows (Postgres RLS).
func With(ctx context.Context, org uuid.UUID) context.Context {
	return context.WithValue(ctx, ctxKey{}, org)
}

// From returns the org set by With.
func From(ctx context.Context) (uuid.UUID, bool) {
	o, ok := ctx.Value(ctxKey{}).(uuid.UUID)
	return o, ok && o != uuid.Nil
}
