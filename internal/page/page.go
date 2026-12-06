// Package page implements opaque keyset-pagination cursors.
//
// A cursor encodes the (created_at, id) of the last item on a page. The next
// page asks for rows strictly "older" than it, which stays correct and fast
// even while new rows are inserted, unlike OFFSET.
package page

import (
	"encoding/base64"
	"errors"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
)

const (
	// DefaultLimit is used when the client sends no limit.
	DefaultLimit = 50
	// MaxLimit caps the page size a client may request.
	MaxLimit = 200
)

// ErrBadCursor is returned for a cursor that was not produced by Encode.
var ErrBadCursor = errors.New("invalid cursor")

// Cursor marks a position in a list ordered by created_at DESC, id DESC.
type Cursor struct {
	CreatedAt time.Time
	ID        uuid.UUID
}

// Page is one page of results plus the cursor for the next page ("" when done).
type Page[T any] struct {
	Items      []T
	NextCursor string
}

// Encode turns a cursor into an opaque URL-safe string.
func Encode(c Cursor) string {
	raw := strconv.FormatInt(c.CreatedAt.UnixNano(), 10) + "|" + c.ID.String()
	return base64.RawURLEncoding.EncodeToString([]byte(raw))
}

// Decode parses a cursor string. An empty string means "first page" and returns nil.
func Decode(s string) (*Cursor, error) {
	if s == "" {
		return nil, nil
	}
	raw, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil {
		return nil, ErrBadCursor
	}
	nanos, idStr, ok := strings.Cut(string(raw), "|")
	if !ok {
		return nil, ErrBadCursor
	}
	n, err := strconv.ParseInt(nanos, 10, 64)
	if err != nil {
		return nil, ErrBadCursor
	}
	id, err := uuid.Parse(idStr)
	if err != nil {
		return nil, ErrBadCursor
	}
	return &Cursor{CreatedAt: time.Unix(0, n).UTC(), ID: id}, nil
}

// ClampLimit applies the default and the maximum to a requested page size.
func ClampLimit(n int) int {
	switch {
	case n <= 0:
		return DefaultLimit
	case n > MaxLimit:
		return MaxLimit
	default:
		return n
	}
}

// Build trims a result fetched with limit+1 rows into a page. The extra row,
// if present, proves there is a next page; key extracts each item's cursor.
func Build[T any](rows []T, limit int, key func(T) Cursor) Page[T] {
	if len(rows) <= limit {
		return Page[T]{Items: rows}
	}
	items := rows[:limit]
	return Page[T]{Items: items, NextCursor: Encode(key(items[len(items)-1]))}
}
