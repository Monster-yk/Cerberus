// Package apperr defines the error vocabulary shared by services, stores and handlers.
// Stores translate driver errors into these; handlers translate these into HTTP.
package apperr

import (
	"errors"
	"fmt"
)

var (
	// ErrNotFound means the resource does not exist (or is not visible to the caller's org).
	ErrNotFound = errors.New("not found")
	// ErrConflict means the request clashes with existing state, such as a duplicate name.
	ErrConflict = errors.New("conflict")
	// ErrUnauthorized means the caller is not authenticated.
	ErrUnauthorized = errors.New("unauthorized")
	// ErrForbidden means the caller is authenticated but lacks the role or scope.
	ErrForbidden = errors.New("forbidden")
)

// InvalidError reports a bad value in a named input field.
type InvalidError struct {
	Field   string
	Message string
}

func (e *InvalidError) Error() string {
	return fmt.Sprintf("invalid %s: %s", e.Field, e.Message)
}

// Invalid builds an InvalidError.
func Invalid(field, message string) error {
	return &InvalidError{Field: field, Message: message}
}
